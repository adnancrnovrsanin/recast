use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::bridge_host::ghidra_client::GhidraClient;
use crate::error::{RecastError, Result};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::setup_doctor::config::load_user_config;
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::rea::{execute_rea, is_rea_action, probe_rea_recon};
use super::tshark::{execute_tshark, is_tshark_action};
use super::ui_tree::{execute_ui_tree, is_ui_tree_action};
use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, require_bridge_host,
    resolve_target_path, ActionContext, ProfileAdapter, ReconProbeOutput,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "frida_runner",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
    "rea",
    "rea_analyze",
    "rea_providers",
];

#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopNativeAdapter;

impl ProfileAdapter for DesktopNativeAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:native"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop:native", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "frida_runner" => {
                let mut map = ensure_object_params(params, action)?;
                if !map.contains_key("target") {
                    map.insert(
                        "target".to_string(),
                        Value::String(ctx.project.target.location.clone()),
                    );
                }
                let params = Value::Object(map);
                authorize_dynamic_action(
                    ctx,
                    "frida_runner",
                    "attach Frida dynamic instrumentation to Target",
                    params.get("target").and_then(|v| v.as_str()),
                )?;
                let bridge_host = require_bridge_host(ctx, action)?;
                let timeout = extract_timeout_secs(&params, 10, 10);
                let resp = bridge_host.invoke_one_shot(
                    ctx.runner,
                    "recast_bridges.frida_runner",
                    "trace",
                    params,
                    ctx.vault_dir,
                    timeout,
                )?;
                Ok(serde_json::to_value(resp)?)
            }
            a if is_ui_tree_action(a) => execute_ui_tree(a, params, ctx),
            a if is_tshark_action(a) => execute_tshark(a, params, ctx),
            a if is_rea_action(a) => execute_rea(a, params, ctx),
            _ => Err(RecastError::ToolError {
                tool: self.subprofile().to_string(),
                message: format!(
                    "unsupported action '{action}' for '{}' (supported: {})",
                    self.subprofile(),
                    SUPPORTED_ACTIONS.join(", ")
                ),
            }),
        }
    }

    fn recon_probe(
        &self,
        ctx: &ActionContext<'_>,
        _triage: &TriageResult,
    ) -> Result<ReconProbeOutput> {
        let user_cfg = ctx
            .home_dir
            .and_then(|home| load_user_config(home).ok())
            .unwrap_or_default();
        let ghidra_configured = user_cfg.ghidra_install_dir.is_some();
        let target_path = resolve_target_path(ctx, None);
        let runtime_path = ctx
            .workspace_root
            .join(".recast")
            .join("runtime")
            .join("ghidra.json");
        let cache_dir = ctx
            .workspace_root
            .join(".recast")
            .join("cache")
            .join("ghidra");
        let python_exe = ctx
            .bridge_host
            .map(|b| b.python_exe.clone())
            .unwrap_or_else(|| PathBuf::from("python"));
        let client = GhidraClient::new(
            &runtime_path,
            cache_dir,
            ctx.vault_dir,
            &python_exe,
            "pyghidra",
        );

        let daemon_ready = if client.status()?.is_some() {
            true
        } else if ctx.bridge_host.is_some()
            && user_cfg
                .ghidra_install_dir
                .as_ref()
                .is_some_and(|p| p.is_dir())
            && target_path.is_file()
        {
            client.ensure_started(&target_path, 1800)?;
            true
        } else {
            false
        };

        if daemon_ready {
            let mut subsystems = Vec::new();
            let mut dependencies = Vec::new();
            if let Ok(funcs) = client.query("list_functions", json!({"limit": 50})) {
                let entries = funcs
                    .get("items")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| item.get("name").and_then(Value::as_str))
                            .map(String::from)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let total = funcs
                    .get("total")
                    .and_then(Value::as_u64)
                    .unwrap_or(entries.len() as u64);
                let summary = if total as usize > entries.len() {
                    format!(
                        "Discovered {total} function(s) via Ghidra (showing first {})",
                        entries.len()
                    )
                } else {
                    format!("Discovered {total} function(s) via Ghidra")
                };
                subsystems.push(SubsystemSummary {
                    name: "binary_core".to_string(),
                    summary,
                    entry_points: entries,
                });
            }
            if let Ok(imports) = client.query("list_imports", json!({"limit": 2000})) {
                if let Some(items) = imports.get("items").and_then(Value::as_array) {
                    for item in items {
                        if let Some(lib) = item.get("library").and_then(Value::as_str) {
                            if !lib.is_empty() && !dependencies.iter().any(|d| d == lib) {
                                dependencies.push(lib.to_string());
                            }
                        }
                    }
                }
            }
            return Ok(ReconProbeOutput {
                subsystems,
                dependencies,
            });
        }

        if !ghidra_configured {
            return Ok(probe_rea_recon(ctx));
        }

        Ok(ReconProbeOutput::default())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::bridge_host::BridgeHost;
    use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use crate::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
    use crate::setup_doctor::OsToolProbe;
    use crate::trust_guard::Confirmation;

    struct RecordingRunner {
        calls: Mutex<Vec<CommandRequest>>,
    }
    impl RecordingRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
    }
    impl CommandRunner for RecordingRunner {
        fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
            self.calls.lock().unwrap().push(req.clone());
            Ok(CommandOutput {
                exit_code: 0,
                stdout: r#"{"ok":true,"summary":{"performed":true},"vault_artifacts":[]}"#.into(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn desktop_native_enforces_trust_on_frida_and_ui_interact_but_allows_raw_tree() {
        let dir = TempDir::new().unwrap();
        let host = BridgeHost {
            python_exe: PathBuf::from("python"),
        };
        let runner = RecordingRunner::new();
        let adapter = DesktopNativeAdapter;

        let sandbox_project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::CleanRoom,
            TrustLevel::SandboxOnly,
            "desktop",
            "desktop:native",
            "binary",
            "app.exe",
        );
        let probe = OsToolProbe;
        let ctx_sandbox = ActionContext {
            project: &sandbox_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::ExplicitFlag,
            probe: &probe,
            home_dir: None,
        };

        let frida_err = adapter
            .execute("frida_runner", json!({"hooks": []}), &ctx_sandbox)
            .unwrap_err();
        assert_eq!(frida_err.exit_code(), 2);
        assert!(runner.calls.lock().unwrap().is_empty());

        let ui_err = adapter
            .execute(
                "ui_tree",
                json!({"action": "interact", "backend": "stub"}),
                &ctx_sandbox,
            )
            .unwrap_err();
        assert_eq!(ui_err.exit_code(), 2);
        assert!(runner.calls.lock().unwrap().is_empty());

        // Offline raw_tree normalization succeeds even under sandbox-only.
        let raw_ok = adapter
            .execute(
                "ui_tree",
                json!({"action": "snapshot", "raw_tree": {"ControlTypeName": "ButtonControl", "Name": "OK"}}),
                &ctx_sandbox,
            )
            .unwrap();
        assert_eq!(raw_ok["ok"], true);
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn desktop_native_denies_screenshot_even_with_raw_tree_under_sandbox_and_unconfirmed_prompt() {
        let dir = TempDir::new().unwrap();
        let host = BridgeHost {
            python_exe: PathBuf::from("python"),
        };
        let runner = RecordingRunner::new();
        let adapter = DesktopNativeAdapter;

        let sandbox_project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::CleanRoom,
            TrustLevel::SandboxOnly,
            "desktop",
            "desktop:native",
            "binary",
            "app.exe",
        );
        let probe = OsToolProbe;
        let ctx_sandbox = ActionContext {
            project: &sandbox_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::ExplicitFlag,
            probe: &probe,
            home_dir: None,
        };
        let err_sandbox = adapter
            .execute(
                "ui_tree",
                json!({"action": "screenshot", "raw_tree": {}}),
                &ctx_sandbox,
            )
            .unwrap_err();
        assert!(matches!(err_sandbox, RecastError::TrustDenied { .. }));
        assert_eq!(err_sandbox.exit_code(), 2);

        let prompt_project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::CleanRoom,
            TrustLevel::Prompt,
            "desktop",
            "desktop:native",
            "binary",
            "app.exe",
        );
        let ctx_prompt_unconfirmed = ActionContext {
            project: &prompt_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::None,
            probe: &probe,
            home_dir: None,
        };
        let err_prompt = adapter
            .execute(
                "ui_tree",
                json!({"action": "screenshot", "raw_tree": {}}),
                &ctx_prompt_unconfirmed,
            )
            .unwrap_err();
        assert!(matches!(err_prompt, RecastError::TrustDenied { .. }));
        assert_eq!(err_prompt.exit_code(), 2);

        let err_direct = adapter
            .execute("ui_tree_screenshot", json!({"raw_tree": {}}), &ctx_sandbox)
            .unwrap_err();
        assert!(matches!(err_direct, RecastError::TrustDenied { .. }));
        assert_eq!(err_direct.exit_code(), 2);

        // Non-object raw_tree on snapshot must NOT exempt trust_guard.
        let err_bad_raw = adapter
            .execute(
                "ui_tree",
                json!({"action": "snapshot", "raw_tree": null}),
                &ctx_sandbox,
            )
            .unwrap_err();
        assert!(matches!(err_bad_raw, RecastError::TrustDenied { .. }));
        assert!(runner.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn recon_probe_surfaces_daemon_startup_error_when_ghidra_is_configured() {
        use crate::setup_doctor::config::{save_user_config, UserConfig};

        let dir = TempDir::new().unwrap();
        let home = dir.path().join("home");
        let ghidra_dir = home.join("ghidra_12.2");
        fs::create_dir_all(&ghidra_dir).unwrap();
        save_user_config(
            &home,
            &UserConfig {
                ghidra_install_dir: Some(ghidra_dir),
                ..UserConfig::default()
            },
        )
        .unwrap();

        let target_bin = dir.path().join("app.exe");
        fs::write(&target_bin, b"MZ\x90\x00").unwrap();

        #[cfg(windows)]
        let failing_py = {
            let p = dir.path().join("bad_py.cmd");
            fs::write(&p, "@echo off\r\necho SIMULATED_GHIDRA_FAIL 1>&2\r\nexit /b 1\r\n")
                .unwrap();
            p
        };
        #[cfg(not(windows))]
        let failing_py = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.path().join("bad_py.sh");
            fs::write(&p, "#!/bin/sh\necho SIMULATED_GHIDRA_FAIL >&2\nexit 1\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        let host = BridgeHost {
            python_exe: failing_py,
        };
        let runner = RecordingRunner::new();
        let probe = OsToolProbe;
        let project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::CleanRoom,
            TrustLevel::SandboxOnly,
            "desktop",
            "desktop:native",
            "binary",
            target_bin.to_string_lossy().into_owned(),
        );
        let ctx = ActionContext {
            project: &project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::None,
            probe: &probe,
            home_dir: Some(&home),
        };
        let triage = TriageResult {
            tool: "rust-headers".into(),
            format: "pe64".into(),
            arch: "x86_64".into(),
            subprofile: "desktop:native".into(),
            compiler_or_runtime: None,
            bundle_id: None,
            details: Value::Null,
        };

        let err = DesktopNativeAdapter
            .recon_probe(&ctx, &triage)
            .unwrap_err();
        let msg = err.to_string();
        assert_eq!(err.exit_code(), 2);
        assert!(
            msg.contains("SIMULATED_GHIDRA_FAIL"),
            "expected daemon stderr surfaced in recon_probe error, got: {msg}"
        );
    }
}
