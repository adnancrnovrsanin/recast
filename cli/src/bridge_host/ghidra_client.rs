use std::fs::{self, File};
use std::io::{BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{RecastError, Result};
use crate::setup_doctor::config::load_user_config;

const STUB_STARTUP_POLL_TIMEOUT: Duration = Duration::from_secs(10);
const PYGHIDRA_STARTUP_POLL_TIMEOUT: Duration = Duration::from_secs(180);
const DAEMON_LOG_TAIL_BYTES: usize = 2048;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const HEALTH_CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
const HEALTH_IO_TIMEOUT: Duration = Duration::from_secs(2);
const QUERY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const QUERY_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GhidraRuntimeDescriptor {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub binary_sha256: String,
    pub started_at: String,
    pub idle_timeout_secs: f64,
}

/// Client managing the lifecycle and loopback JSON-RPC 2.0 queries for `pyghidra_daemon`.
#[derive(Debug, Clone)]
pub struct GhidraClient {
    runtime_path: PathBuf,
    cache_dir: PathBuf,
    vault_dir: PathBuf,
    python_exe: PathBuf,
    backend: String,
}

impl GhidraClient {
    pub fn new(
        runtime_path: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
        vault_dir: impl Into<PathBuf>,
        python_exe: impl Into<PathBuf>,
        backend: impl Into<String>,
    ) -> Self {
        Self {
            runtime_path: runtime_path.into(),
            cache_dir: cache_dir.into(),
            vault_dir: vault_dir.into(),
            python_exe: python_exe.into(),
            backend: backend.into(),
        }
    }

    pub fn runtime_path(&self) -> &Path {
        &self.runtime_path
    }

    pub fn startup_poll_timeout(&self) -> Duration {
        if self.backend == "pyghidra" {
            PYGHIDRA_STARTUP_POLL_TIMEOUT
        } else {
            STUB_STARTUP_POLL_TIMEOUT
        }
    }

    /// Ensure a healthy daemon is running for `binary_path`, reusing an existing matching
    /// SHA-256 daemon or cleaning up stale PID descriptors before spawning a detached daemon.
    pub fn ensure_started(
        &self,
        binary_path: &Path,
        idle_timeout_secs: u64,
    ) -> Result<GhidraRuntimeDescriptor> {
        if !binary_path.is_file() {
            return Err(RecastError::ToolError {
                tool: "pyghidra_daemon".to_string(),
                message: format!("target binary does not exist: {}", binary_path.display()),
            });
        }
        if idle_timeout_secs == 0 {
            return Err(RecastError::SchemaInvalid {
                message: "idle_timeout_secs must be > 0".to_string(),
            });
        }
        if self.backend != "pyghidra" && self.backend != "stub" {
            return Err(RecastError::SchemaInvalid {
                message: format!(
                    "unsupported ghidra backend '{}'; expected 'pyghidra' or 'stub'",
                    self.backend
                ),
            });
        }

        let binary_sha256 = compute_file_sha256(binary_path)?;

        if let Some(existing) = self.read_descriptor_opt() {
            if existing.port > 0 {
                if let Ok(health) =
                    probe_health(existing.port, &existing.token, existing.pid)
                {
                    let same_sha = existing.binary_sha256 == binary_sha256;
                    let same_backend = health
                        .get("backend")
                        .and_then(|v| v.as_str())
                        .is_none_or(|b| b == self.backend);
                    if same_sha && same_backend {
                        return Ok(existing);
                    }
                    let _ = send_json_rpc(
                        existing.port,
                        &existing.token,
                        "shutdown",
                        json!({}),
                        HEALTH_CONNECT_TIMEOUT,
                        HEALTH_IO_TIMEOUT,
                    );
                }
            }
            let _ = fs::remove_file(&self.runtime_path);
        } else if self.runtime_path.exists() {
            let _ = fs::remove_file(&self.runtime_path);
        }

        if let Some(parent) = self.runtime_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir_all(&self.cache_dir)?;
        fs::create_dir_all(&self.vault_dir)?;

        let log_path = self.cache_dir.join("daemon.log");
        let (stdout_stdio, stderr_stdio) = open_daemon_log_stdio(&log_path);

        let mut cmd = Command::new(&self.python_exe);
        cmd.args([
            "-m",
            "recast_bridges.pyghidra_daemon",
            "--binary",
            &binary_path.to_string_lossy(),
            "--vault-dir",
            &self.vault_dir.to_string_lossy(),
            "--runtime-file",
            &self.runtime_path.to_string_lossy(),
            "--cache-dir",
            &self.cache_dir.to_string_lossy(),
            "--idle-timeout",
            &idle_timeout_secs.to_string(),
            "--backend",
            &self.backend,
        ])
        .stdin(Stdio::null())
        .stdout(stdout_stdio)
        .stderr(stderr_stdio);

        apply_user_ghidra_env(&mut cmd);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            disable_std_handle_inheritance();
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|err| RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!(
                "failed to spawn pyghidra_daemon via '{}': {err}",
                self.python_exe.display()
            ),
        })?;

        let startup_timeout = self.startup_poll_timeout();
        let deadline = Instant::now() + startup_timeout;
        loop {
            if let Some(status) = child.try_wait().map_err(|err| RecastError::ToolError {
                tool: "pyghidra_daemon".to_string(),
                message: format!("failed polling pyghidra_daemon child: {err}"),
            })? {
                let detail = format_daemon_log_detail(&log_path);
                return Err(RecastError::ToolError {
                    tool: "pyghidra_daemon".to_string(),
                    message: format!("pyghidra_daemon exited early with status {status}{detail}"),
                });
            }

            if let Some(desc) = self.read_descriptor_opt() {
                if desc.binary_sha256 == binary_sha256
                    && desc.port > 0
                    && probe_health(desc.port, &desc.token, desc.pid).is_ok()
                {
                    return Ok(desc);
                }
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let detail = format_daemon_log_detail(&log_path);
                return Err(RecastError::Timeout {
                    message: format!(
                        "timed out waiting for pyghidra_daemon health check after {}s{detail}",
                        startup_timeout.as_secs()
                    ),
                });
            }
            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Inspect daemon liveness via `health`, cleaning up stale runtime descriptors.
    pub fn status(&self) -> Result<Option<Value>> {
        if !self.runtime_path.is_file() {
            return Ok(None);
        }
        let Some(desc) = self.read_descriptor_opt() else {
            let _ = fs::remove_file(&self.runtime_path);
            return Ok(None);
        };
        if desc.port == 0 {
            let _ = fs::remove_file(&self.runtime_path);
            return Ok(None);
        }
        match probe_health(desc.port, &desc.token, desc.pid) {
            Ok(health) => Ok(Some(json!({
                "status": health.get("status").cloned().unwrap_or_else(|| json!("ok")),
                "pid": desc.pid,
                "port": desc.port,
                "binary_sha256": desc.binary_sha256,
                "started_at": desc.started_at,
                "idle_timeout_secs": desc.idle_timeout_secs,
                "backend": health.get("backend").cloned().unwrap_or(Value::Null),
                "cache_hit": health.get("cache_hit").cloned().unwrap_or(Value::Null),
            }))),
            Err(_) => {
                let _ = fs::remove_file(&self.runtime_path);
                Ok(None)
            }
        }
    }

    /// Execute a JSON-RPC 2.0 query against the running daemon over `127.0.0.1`.
    pub fn query(&self, method: &str, params: Value) -> Result<Value> {
        if method.trim().is_empty() {
            return Err(RecastError::SchemaInvalid {
                message: "ghidra query method must not be blank".to_string(),
            });
        }
        let desc = self.load_descriptor_required()?;
        send_json_rpc(
            desc.port,
            &desc.token,
            method,
            params,
            QUERY_CONNECT_TIMEOUT,
            QUERY_IO_TIMEOUT,
        )
    }

    /// Gracefully shut down the running daemon and remove stale descriptor files.
    pub fn stop(&self) -> Result<bool> {
        if !self.runtime_path.is_file() {
            return Ok(false);
        }
        let Some(desc) = self.read_descriptor_opt() else {
            let _ = fs::remove_file(&self.runtime_path);
            return Ok(false);
        };
        if desc.port == 0 {
            let _ = fs::remove_file(&self.runtime_path);
            return Ok(false);
        }

        let res = send_json_rpc(
            desc.port,
            &desc.token,
            "shutdown",
            json!({}),
            HEALTH_CONNECT_TIMEOUT,
            HEALTH_IO_TIMEOUT,
        );
        match res {
            Ok(_) => {
                let deadline = Instant::now() + Duration::from_secs(2);
                while self.runtime_path.exists() && Instant::now() < deadline {
                    thread::sleep(POLL_INTERVAL);
                }
                if self.runtime_path.exists() {
                    let _ = fs::remove_file(&self.runtime_path);
                }
                Ok(true)
            }
            Err(_) => {
                let _ = fs::remove_file(&self.runtime_path);
                Ok(false)
            }
        }
    }

    fn read_descriptor_opt(&self) -> Option<GhidraRuntimeDescriptor> {
        let raw = fs::read_to_string(&self.runtime_path).ok()?;
        serde_json::from_str::<GhidraRuntimeDescriptor>(&raw).ok()
    }

    fn load_descriptor_required(&self) -> Result<GhidraRuntimeDescriptor> {
        if !self.runtime_path.is_file() {
            return Err(RecastError::ToolError {
                tool: "pyghidra_daemon".to_string(),
                message: "ghidra daemon is not running; start it with 'recast ghidra start'"
                    .to_string(),
            });
        }
        let raw = fs::read_to_string(&self.runtime_path)?;
        serde_json::from_str::<GhidraRuntimeDescriptor>(&raw).map_err(|err| RecastError::SchemaInvalid {
            message: format!(
                "invalid ghidra runtime descriptor {}: {err}",
                self.runtime_path.display()
            ),
        })
    }
}

#[cfg(windows)]
fn disable_std_handle_inheritance() {
    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const STD_ERROR_HANDLE: u32 = (-12i32) as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn SetHandleInformation(h_object: isize, dw_mask: u32, dw_flags: u32) -> i32;
    }

    for std_id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: Clearing HANDLE_FLAG_INHERIT on our own standard handles prevents
        // the detached daemon child from inheriting parent stdout/stderr pipes.
        unsafe {
            let handle = GetStdHandle(std_id);
            if handle != 0 && handle != -1 {
                let _ = SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

fn open_daemon_log_stdio(log_path: &Path) -> (Stdio, Stdio) {
    let Ok(file) = File::create(log_path) else {
        return (Stdio::null(), Stdio::null());
    };
    let Ok(err_file) = file.try_clone() else {
        return (Stdio::from(file), Stdio::null());
    };
    (Stdio::from(file), Stdio::from(err_file))
}

fn format_daemon_log_detail(log_path: &Path) -> String {
    let Ok(bytes) = fs::read(log_path) else {
        return String::new();
    };
    if bytes.is_empty() {
        return format!(" (empty log at {})", log_path.display());
    }
    let slice = if bytes.len() > DAEMON_LOG_TAIL_BYTES {
        &bytes[bytes.len() - DAEMON_LOG_TAIL_BYTES..]
    } else {
        &bytes[..]
    };
    let text = String::from_utf8_lossy(slice);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        format!(" (empty log at {})", log_path.display())
    } else {
        format!(" (see {}):\n{trimmed}", log_path.display())
    }
}

fn apply_user_ghidra_env(cmd: &mut Command) {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    let Some(home_dir) = home else {
        return;
    };
    let Ok(cfg) = load_user_config(&home_dir) else {
        return;
    };
    if std::env::var_os("GHIDRA_INSTALL_DIR")
        .filter(|v| !v.is_empty())
        .is_none()
    {
        if let Some(dir) = cfg.ghidra_install_dir.filter(|p| p.is_dir()) {
            cmd.env("GHIDRA_INSTALL_DIR", dir);
        }
    }
    // An explicit jdk_home configured via `recast setup --jdk-home` takes
    // precedence over an ambient OS JAVA_HOME (which often points to an older JDK).
    if let Some(jdk) = cfg.jdk_home.filter(|p| p.is_dir()) {
        let bin_dir = jdk.join("bin");
        cmd.env("JAVA_HOME", &jdk);
        if bin_dir.is_dir() {
            let mut paths = vec![bin_dir];
            if let Some(existing) = std::env::var_os("PATH") {
                paths.extend(std::env::split_paths(&existing));
            }
            if let Ok(joined) = std::env::join_paths(paths) {
                cmd.env("PATH", joined);
            }
        }
    }
}

fn compute_file_sha256(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn probe_health(port: u16, token: &str, expected_pid: u32) -> Result<Value> {
    let health = send_json_rpc(
        port,
        token,
        "health",
        json!({}),
        HEALTH_CONNECT_TIMEOUT,
        HEALTH_IO_TIMEOUT,
    )?;
    if health.get("pid").and_then(|v| v.as_u64()) != Some(expected_pid as u64) {
        return Err(RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: "health PID mismatch on loopback port".to_string(),
        });
    }
    Ok(health)
}

/// Send an HTTP/1.1 JSON-RPC 2.0 POST directly over `127.0.0.1:<port>` using `TcpStream`
/// so system HTTP proxy environment variables can never intercept loopback traffic.
fn send_json_rpc(
    port: u16,
    token: &str,
    method: &str,
    params: Value,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<Value> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, connect_timeout).map_err(|err| RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!("failed connecting to loopback daemon at {addr}: {err}"),
        })?;
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));

    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }))?;

    let mut req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(&body);
    stream.write_all(&req)?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    parse_http_json_rpc_response(&raw)
}

fn parse_http_json_rpc_response(raw: &[u8]) -> Result<Value> {
    let (header_bytes, body_bytes) = if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        return Err(RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: "malformed HTTP response from pyghidra_daemon".to_string(),
        });
    };

    let header_str = String::from_utf8_lossy(header_bytes);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!("invalid HTTP status line: '{status_line}'"),
        })?;

    if status_code == 401 {
        return Err(RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: "unauthorized bearer token for pyghidra_daemon".to_string(),
        });
    }

    let payload: Value =
        serde_json::from_slice(body_bytes).map_err(|err| RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!("invalid JSON-RPC response (HTTP {status_code}): {err}"),
        })?;

    if let Some(err_obj) = payload.get("error").filter(|v| !v.is_null()) {
        let code = err_obj
            .get("code")
            .and_then(|v| v.as_i64())
            .unwrap_or(-32000);
        let msg = err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown JSON-RPC error");
        return Err(RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!("RPC error ({code}): {msg}"),
        });
    }

    if status_code != 200 {
        return Err(RecastError::ToolError {
            tool: "pyghidra_daemon".to_string(),
            message: format!("pyghidra_daemon returned HTTP {status_code}"),
        });
    }

    Ok(payload.get("result").cloned().unwrap_or(Value::Null))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use std::net::{Shutdown, TcpListener};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn loopback_json_rpc_sends_bearer_token_and_parses_result_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut req_bytes = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&buf[..n]);
                    if let Some(hdr_end) = find_subslice(&req_bytes, b"\r\n\r\n") {
                        let hdrs = String::from_utf8_lossy(&req_bytes[..hdr_end]);
                        let content_len = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_bytes.len() >= hdr_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes).into_owned();
                assert!(req.contains("Authorization: Bearer secret-tok"));
                let resp_body = if idx == 0 {
                    r#"{"jsonrpc":"2.0","id":1,"result":{"items":["ok"]}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                sock.write_all(resp.as_bytes()).unwrap();
                let _ = sock.shutdown(Shutdown::Write);
            }
        });

        let ok = send_json_rpc(
            port,
            "secret-tok",
            "list_functions",
            json!({}),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(ok["items"][0], "ok");

        let err = send_json_rpc(
            port,
            "secret-tok",
            "missing",
            json!({}),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains("method not found"));

        server.join().unwrap();
    }

    #[test]
    fn status_and_stop_clean_stale_descriptor() {
        let dir = TempDir::new().unwrap();
        let runtime = dir.path().join("runtime/ghidra.json");
        fs::create_dir_all(runtime.parent().unwrap()).unwrap();
        fs::write(
            &runtime,
            r#"{"pid":999999,"port":1,"token":"stale","binary_sha256":"0","started_at":"2026-01-01T00:00:00Z","idle_timeout_secs":60}"#,
        )
        .unwrap();

        let client = GhidraClient::new(
            &runtime,
            dir.path().join("cache"),
            dir.path().join("vault"),
            "python",
            "stub",
        );
        assert!(client.status().unwrap().is_none());
        assert!(!runtime.exists());
        assert!(!client.stop().unwrap());
    }

    #[test]
    fn startup_poll_timeout_allows_120s_for_pyghidra_and_10s_for_stub() {
        let dir = TempDir::new().unwrap();
        let pyghidra = GhidraClient::new(
            dir.path().join("r1.json"),
            dir.path().join("c"),
            dir.path().join("v"),
            "python",
            "pyghidra",
        );
        let stub = GhidraClient::new(
            dir.path().join("r2.json"),
            dir.path().join("c"),
            dir.path().join("v"),
            "python",
            "stub",
        );
        assert!(pyghidra.startup_poll_timeout() >= Duration::from_secs(120));
        assert_eq!(stub.startup_poll_timeout(), Duration::from_secs(10));
    }

    #[test]
    fn ensure_started_writes_daemon_log_and_surfaces_stderr_tail_on_early_exit() {
        let dir = TempDir::new().unwrap();
        let binary = dir.path().join("sample.bin");
        fs::write(&binary, b"MZ\x90\x00").unwrap();

        #[cfg(windows)]
        let fake_py = {
            let p = dir.path().join("fail_py.cmd");
            fs::write(&p, "@echo off\r\necho BOOM_DAEMON_STDERR 1>&2\r\nexit /b 1\r\n").unwrap();
            p
        };
        #[cfg(not(windows))]
        let fake_py = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join("fail_py.sh");
            fs::write(&p, "#!/bin/sh\necho BOOM_DAEMON_STDERR >&2\nexit 1\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let cache_dir = dir.path().join("cache");
        let client = GhidraClient::new(
            dir.path().join("runtime/ghidra.json"),
            &cache_dir,
            dir.path().join("vault"),
            &fake_py,
            "stub",
        );
        let err = client.ensure_started(&binary, 30).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("daemon.log"), "missing log path in error: {msg}");
        assert!(
            msg.contains("BOOM_DAEMON_STDERR"),
            "missing stderr tail in error: {msg}"
        );
        let log_contents = fs::read_to_string(cache_dir.join("daemon.log")).unwrap();
        assert!(log_contents.contains("BOOM_DAEMON_STDERR"));
    }
}
