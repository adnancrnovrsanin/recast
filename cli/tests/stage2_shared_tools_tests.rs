use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;

use serde_json::json;
use tempfile::TempDir;

use recast::bridge_host::BridgeHost;
use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::profile_registry::desktop_native::DesktopNativeAdapter;
use recast::profile_registry::vault_io::{
    ok_response, resolve_safe_extract_path, validate_archive_entry_path, validate_symlink_target,
    write_vault_artifact,
};
use recast::profile_registry::web::WebAdapter;
use recast::profile_registry::{ActionContext, ProfileAdapter};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::recon::TriageResult;
use recast::setup_doctor::config::{save_user_config, UserConfig};
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;

struct FakeProbe {
    bins: HashMap<String, PathBuf>,
    which_calls: Mutex<Vec<String>>,
}

impl FakeProbe {
    fn empty() -> Self {
        Self {
            bins: HashMap::new(),
            which_calls: Mutex::new(Vec::new()),
        }
    }

    fn with_bins(pairs: &[(&str, &str)]) -> Self {
        let bins = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), PathBuf::from(v)))
            .collect();
        Self {
            bins,
            which_calls: Mutex::new(Vec::new()),
        }
    }

    fn which_calls(&self) -> Vec<String> {
        self.which_calls.lock().unwrap().clone()
    }
}

impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        self.which_calls.lock().unwrap().push(bin.to_string());
        self.bins.get(bin).cloned()
    }

    fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
        None
    }

    fn platform(&self) -> &str {
        if cfg!(windows) {
            "windows"
        } else {
            "macos"
        }
    }
}

const SYNTHETIC_PCAP_HEADER: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
];

struct ScriptedRunner {
    calls: Mutex<Vec<CommandRequest>>,
    mode: ScriptMode,
}

enum ScriptMode {
    Tshark,
    Rea,
    WebCdp,
}

impl ScriptedRunner {
    fn new(mode: ScriptMode) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            mode,
        }
    }

    fn calls(&self) -> Vec<CommandRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.clone());
        match self.mode {
            ScriptMode::Tshark => {
                if let Some(pos) = req.args.iter().position(|a| a == "-w") {
                    if let Some(out_path) = req.args.get(pos + 1) {
                        let path = Path::new(out_path);
                        if let Some(parent) = path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(path, SYNTHETIC_PCAP_HEADER)?;
                    }
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                }
                if req.args.windows(2).any(|w| w == ["-T", "fields"]) {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: "10.0.0.1\t80\n".to_string(),
                        stderr: String::new(),
                    });
                }
                if req.args.windows(2).any(|w| w == ["-T", "json"]) {
                    let payload = json!([{
                        "_source": {
                            "layers": {
                                "frame": { "frame.protocols": "eth:ethertype:ip:tcp:http" },
                                "ip": { "ip.src": "10.0.0.1", "ip.dst": "10.0.0.2" },
                                "tcp": { "tcp.srcport": "51234", "tcp.dstport": "80" },
                                "http": {}
                            }
                        }
                    }]);
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: serde_json::to_string(&payload).unwrap(),
                        stderr: String::new(),
                    });
                }
                if req.args.iter().any(|a| a.starts_with("follow,")) {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_string(),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            ScriptMode::Rea => {
                if req.args.first().map(String::as_str) == Some("providers") {
                    return Ok(CommandOutput {
                        exit_code: 0,
                        stdout: r#"{"providers":[{"name":"ghidra","available":false},{"name":"radare2","available":true}]}"#.to_string(),
                        stderr: String::new(),
                    });
                }
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: r#"{"functions":[{"name":"main"},{"name":"verify_license"}],"imports":[{"library":"libcrypto.so","name":"SHA256"}]}"#.to_string(),
                    stderr: String::new(),
                })
            }
            ScriptMode::WebCdp => Ok(CommandOutput {
                exit_code: 0,
                stdout: r#"{"ok":true,"summary":{"title":"Demo App","url":"http://127.0.0.1:8080/"},"vault_artifacts":[]}"#.to_string(),
                stderr: String::new(),
            }),
        }
    }
}

fn make_project(profile: &str, subprofile: &str, kind: &str, location: &str, trust: TrustLevel) -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        trust,
        profile,
        subprofile,
        kind,
        location,
    )
}

#[test]
fn tshark_allows_offline_inspect_and_follow_enforces_allowlists_and_gates_capture_before_probe() {
    let dir = TempDir::new().unwrap();
    let pcap_path = dir.path().join("sample.pcap");
    fs::write(&pcap_path, SYNTHETIC_PCAP_HEADER).unwrap();

    let web_sandbox = make_project("web", "web", "web", "http://127.0.0.1:8080", TrustLevel::SandboxOnly);
    let desktop_trusted = make_project("desktop", "desktop:native", "binary", "app.exe", TrustLevel::Trusted);

    let probe_missing = FakeProbe::empty();
    let runner_missing = ScriptedRunner::new(ScriptMode::Tshark);
    let ctx_sandbox_no_bin = ActionContext {
        project: &web_sandbox,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_missing,
        confirmation: Confirmation::None,
        probe: &probe_missing,
        home_dir: None,
    };

    // 1. Dynamic capture returns TrustDenied BEFORE probing PATH.
    assert!(matches!(
        WebAdapter
            .execute(
                "tshark_capture",
                json!({"interface": "eth0", "duration_secs": 10}),
                &ctx_sandbox_no_bin
            )
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert!(probe_missing.which_calls().is_empty());
    assert!(runner_missing.calls().is_empty());

    // 2. Static inspect fails ToolError (exit 2) when tshark is missing.
    assert!(matches!(
        WebAdapter
            .execute(
                "tshark_inspect",
                json!({"pcap_path": "sample.pcap"}),
                &ctx_sandbox_no_bin
            )
            .unwrap_err(),
        RecastError::ToolError { .. }
    ));

    // With tshark present on PATH under sandbox-only:
    let probe_ok = FakeProbe::with_bins(&[("tshark", "/usr/bin/tshark")]);
    let runner_ok = ScriptedRunner::new(ScriptMode::Tshark);
    let ctx_sandbox_ok = ActionContext {
        project: &web_sandbox,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_ok,
        confirmation: Confirmation::None,
        probe: &probe_ok,
        home_dir: None,
    };

    let res = WebAdapter
        .execute(
            "tshark_inspect",
            json!({"pcap_path": "sample.pcap", "display_filter": "http", "max_packets": 10}),
            &ctx_sandbox_ok,
        )
        .unwrap();
    assert_eq!(
        (
            res["summary"]["packet_count"].as_u64(),
            res["summary"]["mode"].as_str()
        ),
        (Some(1), Some("json"))
    );
    assert_eq!(
        res["summary"]["protocols"],
        json!(["eth", "http", "ip", "tcp"])
    );
    assert_eq!(
        res["summary"]["endpoints"],
        json!(["10.0.0.1", "10.0.0.2"])
    );
    let vault_rel = res["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(vault_rel.starts_with(".recast/vault/network/"));
    assert!(dir.path().join(vault_rel).is_file());

    let fields = WebAdapter
        .execute(
            "tshark_inspect",
            json!({"pcap_path": "sample.pcap", "fields": ["ip.src", "tcp.dstport"]}),
            &ctx_sandbox_ok,
        )
        .unwrap();
    assert_eq!(fields["summary"]["mode"], "fields");
    let calls = runner_ok.calls();
    let last_args = &calls.last().unwrap().args;
    assert!(
        last_args.windows(2).any(|w| w == ["-T", "fields"])
            && last_args.windows(2).any(|w| w == ["-e", "ip.src"])
    );

    // Allowlist rejection on tshark_follow_stream (bad protocol, bad mode, negative index -> SchemaInvalid exit 2).
    for bad in [
        json!({"pcap_path": "sample.pcap", "protocol": "icmp", "mode": "ascii", "stream_index": 0}),
        json!({"pcap_path": "sample.pcap", "protocol": "tcp", "mode": "yaml", "stream_index": 0}),
        json!({"pcap_path": "sample.pcap", "protocol": "tcp", "mode": "ascii", "stream_index": -1}),
    ] {
        assert!(matches!(
            WebAdapter
                .execute("tshark_follow_stream", bad, &ctx_sandbox_ok)
                .unwrap_err(),
            RecastError::SchemaInvalid { .. }
        ));
    }
    let fol = WebAdapter
        .execute(
            "tshark_follow_stream",
            json!({"pcap_path": "sample.pcap", "protocol": "tcp", "mode": "ascii", "stream_index": 2}),
            &ctx_sandbox_ok,
        )
        .unwrap();
    assert_eq!(fol["ok"], true);
    let calls = runner_ok.calls();
    let last_args = &calls.last().unwrap().args;
    assert!(last_args.contains(&"follow,tcp,ascii,2".to_string()));

    // Trusted capture enforces 1..=300 duration and sets timeout_secs = duration + 15.
    let runner_trusted = ScriptedRunner::new(ScriptMode::Tshark);
    let ctx_trusted = ActionContext {
        project: &desktop_trusted,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_trusted,
        confirmation: Confirmation::None,
        probe: &probe_ok,
        home_dir: None,
    };
    assert_eq!(
        DesktopNativeAdapter
            .execute(
                "tshark_capture",
                json!({"interface": "lo0", "duration_secs": 301}),
                &ctx_trusted
            )
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        DesktopNativeAdapter
            .execute(
                "tshark_capture",
                json!({"interface": "lo0", "duration_secs": 0}),
                &ctx_trusted
            )
            .unwrap_err()
            .exit_code(),
        2
    );
    assert!(matches!(
        DesktopNativeAdapter
            .execute(
                "tshark_capture",
                json!({"interface": "-bad", "duration_secs": 10}),
                &ctx_trusted
            )
            .unwrap_err(),
        RecastError::SchemaInvalid { .. }
    ));
    let cap = DesktopNativeAdapter
        .execute(
            "tshark_capture",
            json!({"interface": "lo0", "duration_secs": 20}),
            &ctx_trusted,
        )
        .unwrap();
    let cap_vault = cap["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(cap_vault.starts_with(".recast/vault/network/") && cap_vault.ends_with(".pcapng"));
    assert_eq!(fs::read(dir.path().join(cap_vault)).unwrap(), SYNTHETIC_PCAP_HEADER);
    let last_req = runner_trusted.calls().last().unwrap().clone();
    assert_eq!(last_req.timeout_secs, 35);
    assert!(last_req.args.contains(&"duration:20".to_string()));
}

#[test]
fn desktop_native_rea_fallback_runs_only_when_ghidra_absent_and_never_invokes_npx() {
    let dir = TempDir::new().unwrap();
    let bin_path = dir.path().join("app.exe");
    fs::write(&bin_path, b"MZ\0\0").unwrap();
    let project = make_project(
        "desktop",
        "desktop:native",
        "binary",
        "app.exe",
        TrustLevel::SandboxOnly,
    );
    let triage = TriageResult {
        tool: "rust-headers".to_string(),
        format: "pe64".to_string(),
        arch: "x86_64".to_string(),
        subprofile: "desktop:native".to_string(),
        compiler_or_runtime: None,
        bundle_id: None,
        details: json!({}),
    };

    // Missing rea fails direct rea_analyze with exit 2 and spawns zero commands.
    let probe_no_rea = FakeProbe::empty();
    let runner_no_rea = ScriptedRunner::new(ScriptMode::Rea);
    let home_empty = TempDir::new().unwrap();
    let ctx_no_rea = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_no_rea,
        confirmation: Confirmation::None,
        probe: &probe_no_rea,
        home_dir: Some(home_empty.path()),
    };
    assert_eq!(
        DesktopNativeAdapter
            .execute("rea_analyze", json!({}), &ctx_no_rea)
            .unwrap_err()
            .exit_code(),
        2
    );
    assert!(runner_no_rea.calls().is_empty());

    // rea on PATH + no Ghidra config -> recon_probe runs rea analyze and extracts subsystems + dependencies.
    let probe_rea = FakeProbe::with_bins(&[("rea", "/usr/local/bin/rea")]);
    let runner_rea = ScriptedRunner::new(ScriptMode::Rea);
    let ctx_rea_no_ghidra = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_rea,
        confirmation: Confirmation::None,
        probe: &probe_rea,
        home_dir: Some(home_empty.path()),
    };
    let out = DesktopNativeAdapter
        .recon_probe(&ctx_rea_no_ghidra, &triage)
        .unwrap();
    assert!(!out.subsystems.is_empty() && out.dependencies.contains(&"libcrypto.so".to_string()));
    assert!(runner_rea
        .calls()
        .iter()
        .all(|c| !c.program.contains("npx") && c.program.contains("rea")));

    // Direct rea_providers also works under sandbox-only and writes under .recast/vault/rea/.
    let prov = DesktopNativeAdapter
        .execute("rea_providers", json!({}), &ctx_rea_no_ghidra)
        .unwrap();
    assert_eq!(prov["ok"], true);
    assert!(prov["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/rea/"));

    // Ghidra configured in UserConfig -> recon_probe skips rea completely (0 runner calls).
    let home_with_ghidra = TempDir::new().unwrap();
    let cfg = UserConfig {
        ghidra_install_dir: Some(home_with_ghidra.path().join("ghidra_11.2")),
        ..UserConfig::default()
    };
    save_user_config(home_with_ghidra.path(), &cfg).unwrap();
    let runner_with_ghidra = ScriptedRunner::new(ScriptMode::Rea);
    let ctx_rea_with_ghidra_cfg = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_with_ghidra,
        confirmation: Confirmation::None,
        probe: &probe_rea,
        home_dir: Some(home_with_ghidra.path()),
    };
    let skipped = DesktopNativeAdapter
        .recon_probe(&ctx_rea_with_ghidra_cfg, &triage)
        .unwrap();
    assert!(skipped.subsystems.is_empty() && runner_with_ghidra.calls().is_empty());

    // Live Ghidra daemon running -> recon_probe queries Ghidra primary and skips rea (0 runner calls).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let pid = std::process::id();
    let runtime_file = dir.path().join(".recast/runtime/ghidra.json");
    fs::create_dir_all(runtime_file.parent().unwrap()).unwrap();
    fs::write(
        &runtime_file,
        json!({
            "pid": pid,
            "port": port,
            "token": "tok-test",
            "binary_sha256": "abc",
            "started_at": "2026-12-08T00:00:00Z",
            "idle_timeout_secs": 1800.0
        })
        .to_string(),
    )
    .unwrap();

    let server = thread::spawn(move || {
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let mut req_bytes = Vec::new();
            loop {
                let n = sock.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(&req_bytes[..pos]);
                    let len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if req_bytes.len() >= pos + 4 + len {
                        break;
                    }
                }
            }
            let body_pos = req_bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let req_json: serde_json::Value =
                serde_json::from_slice(&req_bytes[body_pos..]).unwrap();
            let result = match req_json["method"].as_str().unwrap_or("") {
                "health" => json!({"status": "ok", "pid": pid, "backend": "pyghidra"}),
                "list_functions" => json!({"items": [{"name": "entry_main"}]}),
                "list_imports" => json!({"items": [{"library": "kernel32.dll", "name": "ExitProcess"}]}),
                _ => json!({}),
            };
            let resp_body = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).unwrap();
            let _ = sock.shutdown(Shutdown::Write);
        }
    });

    let runner_live_ghidra = ScriptedRunner::new(ScriptMode::Rea);
    let ctx_live_ghidra = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner_live_ghidra,
        confirmation: Confirmation::None,
        probe: &probe_rea,
        home_dir: Some(home_empty.path()),
    };
    let live_out = DesktopNativeAdapter
        .recon_probe(&ctx_live_ghidra, &triage)
        .unwrap();
    server.join().unwrap();
    assert_eq!(live_out.subsystems[0].entry_points, vec!["entry_main".to_string()]);
    assert_eq!(live_out.dependencies, vec!["kernel32.dll".to_string()]);
    assert!(runner_live_ghidra.calls().is_empty());
}

#[test]
fn vault_io_rejects_path_traversal_and_symlink_escapes() {
    let dir = TempDir::new().unwrap();
    for bad in [
        "../escape.txt",
        "/etc/passwd",
        r"C:\Windows\win.ini",
        "a/../../b",
        "bad\0name",
    ] {
        assert!(matches!(
            validate_archive_entry_path(bad).unwrap_err(),
            RecastError::PathTraversal { .. }
        ));
        assert!(matches!(
            resolve_safe_extract_path(dir.path(), bad).unwrap_err(),
            RecastError::PathTraversal { .. }
        ));
    }
    assert!(matches!(
        validate_symlink_target(dir.path(), "sub/link", "../../outside").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(dir.path(), "link", "/etc/shadow").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(validate_symlink_target(dir.path(), "sub/link", "../sibling/ok.txt").is_ok());

    let vault_dir = dir.path().join(".recast/vault");
    let art = write_vault_artifact(&vault_dir, "network", "sample trace.txt", b"hello", "trace").unwrap();
    assert!(art.vault_path.starts_with(".recast/vault/network/"));
    assert!(art.vault_path.ends_with("-sample_trace.txt"));
    assert_eq!(art.bytes, 5);
    assert!(dir.path().join(&art.vault_path).is_file());

    assert!(matches!(
        write_vault_artifact(&vault_dir, "../escape", "a.txt", b"x", "trace").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        write_vault_artifact(&vault_dir, "network", "../escape.txt", b"x", "trace").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));

    let resp = ok_response(json!({"count": 1}), vec![art]).unwrap();
    assert_eq!(resp["ok"], true);
    assert_eq!(resp["summary"]["count"], 1);
}

fn create_test_dir_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target, link).is_err() {
            let resolved = if target.is_relative() {
                link.parent().unwrap().join(target)
            } else {
                target.to_path_buf()
            };
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &resolved.to_string_lossy(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "failed creating symlink or junction at {}", link.display());
        }
    }
}

#[test]
fn vault_io_rejects_ancestor_symlinks_and_popped_symlink_escapes() {
    let outside = TempDir::new().unwrap();
    let root = TempDir::new().unwrap();

    // Bypass 1: existing escaping ancestor symlink `sub -> outside` even when `..` pops `sub`.
    create_test_dir_symlink(outside.path(), &root.path().join("sub"));
    assert!(matches!(
        resolve_safe_extract_path(root.path(), "sub/file.txt").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(root.path(), "sub/link", "../foo").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(root.path(), "other_link", "sub/file.txt").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));

    // Bypass 2: existing internal depth-aliasing symlink `a/up -> ..` (resolves inside root).
    fs::create_dir_all(root.path().join("a")).unwrap();
    create_test_dir_symlink(Path::new(".."), &root.path().join("a/up"));
    assert!(matches!(
        resolve_safe_extract_path(root.path(), "a/up/file.txt").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(root.path(), "a/up/escape", "../../outside").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));

    // Normal existing subdirectory remains allowed.
    fs::create_dir_all(root.path().join("real_sub")).unwrap();
    assert!(resolve_safe_extract_path(root.path(), "real_sub/ok.txt").is_ok());
    assert!(validate_symlink_target(root.path(), "real_sub/link", "../sibling/ok.txt").is_ok());
}

#[test]
fn vault_io_rejects_symlink_dest_root_but_allows_symlinked_parent_dir() {
    let outside = TempDir::new().unwrap();
    let holder = TempDir::new().unwrap();

    // dest_root itself is a symlink/junction -> must be rejected.
    let sym_root = holder.path().join("sym_root");
    create_test_dir_symlink(outside.path(), &sym_root);
    assert!(matches!(
        resolve_safe_extract_path(&sym_root, "ok.txt").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(&sym_root, "link", "ok.txt").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));

    // Parent directory of dest_root is a symlink (like macOS /var -> /private/var),
    // while dest_root itself is a real directory -> must stay allowed.
    let real_parent = holder.path().join("real_parent");
    fs::create_dir_all(real_parent.join("nested_root")).unwrap();
    let sym_parent = holder.path().join("sym_parent");
    create_test_dir_symlink(&real_parent, &sym_parent);
    let nested_via_sym_parent = sym_parent.join("nested_root");
    assert!(resolve_safe_extract_path(&nested_via_sym_parent, "ok.txt").is_ok());
    assert!(validate_symlink_target(&nested_via_sym_parent, "sub/link", "../sibling/ok.txt").is_ok());
}

#[test]
fn vault_io_rejects_popped_intermediate_symlink_in_symlink_target() {
    let outside = TempDir::new().unwrap();
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("a/real_c")).unwrap();
    create_test_dir_symlink(outside.path(), &root.path().join("a/c"));
    create_test_dir_symlink(Path::new(".."), &root.path().join("a/up"));

    assert!(matches!(
        validate_symlink_target(root.path(), "a/link", "c/../d").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(root.path(), "a/link", "c/e/../../d").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(matches!(
        validate_symlink_target(root.path(), "a/link", "up/../d").unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(validate_symlink_target(root.path(), "a/link", "real_c/../d").is_ok());
}

#[test]
fn adapters_expose_shared_actions_and_web_recon_probe() {
    let dir = TempDir::new().unwrap();
    let host = BridgeHost {
        python_exe: PathBuf::from("python"),
    };
    let probe = FakeProbe::empty();
    let runner = ScriptedRunner::new(ScriptMode::WebCdp);
    let project = make_project(
        "web",
        "web",
        "web",
        "http://127.0.0.1:8080",
        TrustLevel::Trusted,
    );
    let triage = TriageResult {
        tool: "web-target".to_string(),
        format: "web".to_string(),
        arch: "web".to_string(),
        subprofile: "web".to_string(),
        compiler_or_runtime: None,
        bundle_id: None,
        details: json!({}),
    };
    let ctx = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: Some(&host),
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };

    assert!(WebAdapter.supported_actions().contains(&"tshark_inspect"));
    assert!(DesktopNativeAdapter.supported_actions().contains(&"rea_analyze"));
    assert!(DesktopNativeAdapter.supported_actions().contains(&"tshark_capture"));
    assert!(DesktopNativeAdapter.supported_actions().contains(&"ui_tree_snapshot"));

    let web_recon = WebAdapter.recon_probe(&ctx, &triage).unwrap();
    assert_eq!(web_recon.subsystems.len(), 1);
    assert_eq!(web_recon.subsystems[0].name, "web_surface");
    assert_eq!(
        web_recon.subsystems[0].entry_points,
        vec!["http://127.0.0.1:8080/".to_string()]
    );

    let tools = DesktopNativeAdapter.probe_tools(&probe, dir.path()).unwrap();
    assert!(tools.iter().any(|t| t.name == "diec" && t.required));
    assert!(tools.iter().any(|t| t.name == "rea" && !t.required));
}

#[test]
fn tshark_resolves_standard_wireshark_fallback_and_rea_surfaces_stdout_errors() {
    struct WinFallbackProbe;
    impl ToolProbe for WinFallbackProbe {
        fn which(&self, bin: &str) -> Option<PathBuf> {
            match bin {
                r"C:\Program Files\Wireshark\tshark.exe" => Some(PathBuf::from(bin)),
                "rea" => Some(PathBuf::from(r"C:\nvm4w\nodejs\rea.cmd")),
                _ => None,
            }
        }
        fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
            None
        }
        fn platform(&self) -> &str {
            "windows"
        }
    }

    struct StdoutFailReaRunner;
    impl CommandRunner for StdoutFailReaRunner {
        fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
            if req.program.ends_with("tshark.exe") {
                return Ok(CommandOutput {
                    exit_code: 0,
                    stdout: "[]".to_string(),
                    stderr: String::new(),
                });
            }
            Ok(CommandOutput {
                exit_code: 1,
                stdout: r#"{"error":"Analysis failed","code":"provider_unavailable"}"#.to_string(),
                stderr: String::new(),
            })
        }
    }

    let dir = TempDir::new().unwrap();
    let pcap = dir.path().join("sample.pcap");
    fs::write(&pcap, [0xd4u8, 0xc3, 0xb2, 0xa1, 0, 0, 0, 0]).unwrap();
    let bin_file = dir.path().join("app.exe");
    fs::write(&bin_file, b"MZ").unwrap();

    let project = make_project(
        "desktop",
        "desktop:native",
        "binary",
        "app.exe",
        TrustLevel::SandboxOnly,
    );
    let probe = WinFallbackProbe;
    let runner = StdoutFailReaRunner;
    let ctx = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &dir.path().join(".recast/vault"),
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };

    let inspected = DesktopNativeAdapter
        .execute("tshark_inspect", json!({"pcap_path": "sample.pcap"}), &ctx)
        .unwrap();
    assert_eq!(inspected["ok"], true);
    assert_eq!(inspected["summary"]["packet_count"], 0);

    let rea_err = DesktopNativeAdapter
        .execute("rea_analyze", json!({}), &ctx)
        .unwrap_err();
    match rea_err {
        RecastError::ToolError { tool, message } => {
            assert_eq!(tool, "rea");
            assert!(
                message.contains("provider_unavailable"),
                "expected stdout diagnostic in error message, got: {message}"
            );
        }
        other => panic!("expected ToolError, got {other:?}"),
    }
}
