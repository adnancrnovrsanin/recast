pub mod ghidra_client;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::check_runner::{CommandRequest, CommandRunner};
use crate::error::{RecastError, Result};
use crate::setup_doctor::config::load_user_config;
use crate::setup_doctor::{OsToolProbe, ToolProbe};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultArtifactRef {
    pub kind: String,
    pub vault_path: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BridgeResponse {
    pub ok: bool,
    #[serde(default)]
    pub summary: Value,
    #[serde(default)]
    pub vault_artifacts: Vec<VaultArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Discovers the Python interpreter for Recast bridges and invokes one-shot stdin/stdout modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeHost {
    pub python_exe: PathBuf,
}

fn venv_python_candidate(venv_dir: &Path) -> Option<PathBuf> {
    if cfg!(windows) {
        let p = venv_dir.join("Scripts").join("python.exe");
        p.is_file().then_some(p)
    } else {
        for name in ["python", "python3"] {
            let p = venv_dir.join("bin").join(name);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }
}

impl BridgeHost {
    /// Discover the Python interpreter, preferring `override_python`, then `RECAST_PYTHON`,
    /// then `~/.recast/venv` (or `venv_dir` from `~/.recast/config.json`), and finally PATH.
    pub fn discover(home_dir: &Path, override_python: Option<PathBuf>) -> Result<Self> {
        Self::discover_with_env(
            home_dir,
            override_python,
            std::env::var_os("RECAST_PYTHON"),
            &OsToolProbe,
        )
    }

    pub(crate) fn discover_with_env(
        home_dir: &Path,
        override_python: Option<PathBuf>,
        env_python: Option<OsString>,
        probe: &dyn ToolProbe,
    ) -> Result<Self> {
        if let Some(py) = override_python {
            if !py.as_os_str().is_empty() {
                let resolved = probe.which(&py.to_string_lossy()).ok_or_else(|| {
                    RecastError::ToolError {
                        tool: "python".to_string(),
                        message: format!("override python executable not found: {}", py.display()),
                    }
                })?;
                return Ok(Self {
                    python_exe: resolved,
                });
            }
        }

        if let Some(py) = env_python.filter(|v| !v.is_empty()) {
            let py_str = py.to_string_lossy();
            let resolved = probe.which(&py_str).ok_or_else(|| RecastError::ToolError {
                tool: "python".to_string(),
                message: format!("RECAST_PYTHON executable not found: {py_str}"),
            })?;
            return Ok(Self {
                python_exe: resolved,
            });
        }

        let cfg = load_user_config(home_dir)?;
        let venv_dir = cfg
            .venv_dir
            .unwrap_or_else(|| home_dir.join(".recast").join("venv"));
        if let Some(venv_py) = venv_python_candidate(&venv_dir) {
            return Ok(Self {
                python_exe: venv_py,
            });
        }

        if let Some(path_py) = probe.which("python").or_else(|| probe.which("python3")) {
            return Ok(Self {
                python_exe: path_py,
            });
        }

        Err(RecastError::ToolError {
            tool: "python".to_string(),
            message: format!(
                "no Python interpreter found (checked RECAST_PYTHON, {}, and PATH)",
                venv_dir.display()
            ),
        })
    }

    /// Invoke a one-shot Python bridge module (`python -m <module>`) over stdin/stdout JSON.
    pub fn invoke_one_shot(
        &self,
        runner: &dyn CommandRunner,
        module: &str,
        action: &str,
        params: Value,
        vault_dir: &Path,
        timeout_secs: u64,
    ) -> Result<BridgeResponse> {
        if module.trim().is_empty() || action.trim().is_empty() {
            return Err(RecastError::ToolError {
                tool: "bridge_host".to_string(),
                message: "bridge module and action must not be empty".to_string(),
            });
        }

        let payload = json!({
            "action": action,
            "params": params,
            "vault_dir": vault_dir.to_string_lossy(),
        });
        let stdin_bytes = serde_json::to_vec(&payload)?;

        let cwd = vault_dir
            .parent()
            .and_then(|p| p.parent())
            .filter(|p| p.is_dir())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let req = CommandRequest {
            program: self.python_exe.to_string_lossy().into_owned(),
            args: vec!["-m".to_string(), module.to_string()],
            cwd,
            timeout_secs: timeout_secs.max(1),
            stdin: Some(stdin_bytes),
            env: Vec::new(),
        };

        let out = runner.run(&req)?;
        let parsed = serde_json::from_str::<BridgeResponse>(out.stdout.trim());

        match parsed {
            Ok(resp) => {
                if resp.ok && out.exit_code == 0 {
                    Ok(resp)
                } else {
                    let code = resp.error_code.as_deref().unwrap_or("bridge_error");
                    let msg = resp
                        .message
                        .as_deref()
                        .filter(|m| !m.is_empty())
                        .or_else(|| {
                            let err = out.stderr.trim();
                            (!err.is_empty()).then_some(err)
                        })
                        .unwrap_or("bridge command failed");
                    if code == "unsafe_path" {
                        Err(RecastError::PathTraversal {
                            message: msg.to_string(),
                        })
                    } else {
                        Err(RecastError::ToolError {
                            tool: module.to_string(),
                            message: format!("[{code}] {msg}"),
                        })
                    }
                }
            }
            Err(parse_err) => {
                let detail = if !out.stderr.trim().is_empty() {
                    out.stderr.trim().to_string()
                } else {
                    format!("invalid bridge JSON output: {parse_err}")
                };
                Err(RecastError::ToolError {
                    tool: module.to_string(),
                    message: format!("bridge exited with {}: {detail}", out.exit_code),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::sync::Mutex;

    use tempfile::TempDir;

    use super::*;
    use crate::check_runner::CommandOutput;

    struct MapProbe(HashMap<String, PathBuf>);
    impl ToolProbe for MapProbe {
        fn which(&self, bin: &str) -> Option<PathBuf> {
            self.0.get(bin).cloned()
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

    struct MockBridgeRunner {
        response: CommandOutput,
        last_req: Mutex<Option<CommandRequest>>,
    }
    impl CommandRunner for MockBridgeRunner {
        fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
            *self.last_req.lock().unwrap() = Some(req.clone());
            Ok(self.response.clone())
        }
    }

    #[test]
    fn discover_prefers_override_then_env_then_venv_then_path() {
        let home = TempDir::new().unwrap();
        let venv_py = if cfg!(windows) {
            home.path().join(".recast/venv/Scripts/python.exe")
        } else {
            home.path().join(".recast/venv/bin/python")
        };
        fs::create_dir_all(venv_py.parent().unwrap()).unwrap();
        fs::write(&venv_py, b"").unwrap();

        let probe = MapProbe(HashMap::from([
            ("python".into(), PathBuf::from("/usr/bin/python")),
            ("/custom/python".into(), PathBuf::from("/custom/python")),
            ("/env/python".into(), PathBuf::from("/env/python")),
        ]));

        let h1 = BridgeHost::discover_with_env(
            home.path(),
            Some(PathBuf::from("/custom/python")),
            Some(OsString::from("/env/python")),
            &probe,
        )
        .unwrap();
        assert_eq!(h1.python_exe, PathBuf::from("/custom/python"));

        let h2 = BridgeHost::discover_with_env(
            home.path(),
            None,
            Some(OsString::from("/env/python")),
            &probe,
        )
        .unwrap();
        assert_eq!(h2.python_exe, PathBuf::from("/env/python"));

        let h3 = BridgeHost::discover_with_env(home.path(), None, None, &probe).unwrap();
        assert_eq!(h3.python_exe, venv_py);

        let empty_home = TempDir::new().unwrap();
        let h4 = BridgeHost::discover_with_env(empty_home.path(), None, None, &probe).unwrap();
        assert_eq!(h4.python_exe, PathBuf::from("/usr/bin/python"));

        let err = BridgeHost::discover_with_env(
            empty_home.path(),
            None,
            Some(OsString::from("/missing/python")),
            &probe,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn invoke_one_shot_serializes_stdin_and_maps_errors() {
        let host = BridgeHost {
            python_exe: PathBuf::from("python"),
        };
        let vault = TempDir::new().unwrap();

        let ok_runner = MockBridgeRunner {
            response: CommandOutput {
                exit_code: 0,
                stdout: r#"{"ok":true,"summary":{"count":2},"vault_artifacts":[{"kind":"dom_snapshot","vault_path":".recast/vault/web_dom/a.html","sha256":"abc","bytes":10}]}"#.into(),
                stderr: String::new(),
            },
            last_req: Mutex::new(None),
        };

        let resp = host
            .invoke_one_shot(
                &ok_runner,
                "recast_bridges.web_cdp",
                "inspect",
                json!({"url": "http://127.0.0.1:8080"}),
                vault.path(),
                15,
            )
            .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.summary["count"], 2);
        assert_eq!(resp.vault_artifacts.len(), 1);
        let req = ok_runner.last_req.lock().unwrap().clone().unwrap();
        assert_eq!(req.args, vec!["-m", "recast_bridges.web_cdp"]);
        let sent: Value = serde_json::from_slice(req.stdin.as_deref().unwrap()).unwrap();
        assert_eq!(sent["action"], "inspect");

        let err_runner = MockBridgeRunner {
            response: CommandOutput {
                exit_code: 2,
                stdout: r#"{"ok":false,"error_code":"invalid_params","message":"missing url"}"#
                    .into(),
                stderr: String::new(),
            },
            last_req: Mutex::new(None),
        };
        let err = host
            .invoke_one_shot(
                &err_runner,
                "recast_bridges.web_cdp",
                "inspect",
                json!({}),
                vault.path(),
                15,
            )
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
