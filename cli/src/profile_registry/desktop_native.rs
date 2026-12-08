use std::path::Path;

use serde_json::Value;

use crate::error::{RecastError, Result};
use crate::schema::recon::TriageResult;
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, require_bridge_host,
    ActionContext, ProfileAdapter,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "frida_runner",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
];

#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopNativeAdapter;

impl ProfileAdapter for DesktopNativeAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:native"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop", probe, home_dir)?.tools)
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
            "ui_tree" | "ui_tree_snapshot" | "ui_tree_screenshot" | "ui_tree_interact" => {
                let mut map = ensure_object_params(params, action)?;
                let sub_action = match action {
                    "ui_tree_snapshot" => "snapshot".to_string(),
                    "ui_tree_screenshot" => "screenshot".to_string(),
                    "ui_tree_interact" => "interact".to_string(),
                    _ => map
                        .remove("action")
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_else(|| "snapshot".to_string()),
                };

                let params = Value::Object(map);
                let is_stub = params.get("backend").and_then(|v| v.as_str()) == Some("stub");
                let has_raw_tree = params
                    .get("raw_tree")
                    .is_some_and(serde_json::Value::is_object);
                let launches_target =
                    params.get("launch").and_then(|v| v.as_bool()).unwrap_or(false);
                let requires_trust = match sub_action.as_str() {
                    "interact" | "launch" => true,
                    "snapshot" => !has_raw_tree && !is_stub,
                    "screenshot" => !is_stub,
                    _ => launches_target,
                };
                if requires_trust {
                    authorize_dynamic_action(
                        ctx,
                        "ui_tree",
                        &format!("run live ui_tree '{sub_action}' on Target"),
                        None,
                    )?;
                }

                let bridge_host = require_bridge_host(ctx, action)?;
                let timeout = extract_timeout_secs(&params, 30, 10);
                let resp = bridge_host.invoke_one_shot(
                    ctx.runner,
                    "recast_bridges.ui_tree",
                    &sub_action,
                    params,
                    ctx.vault_dir,
                    timeout,
                )?;
                Ok(serde_json::to_value(resp)?)
            }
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
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::bridge_host::BridgeHost;
    use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use crate::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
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
        let ctx_sandbox = ActionContext {
            project: &sandbox_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::ExplicitFlag,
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
        let ctx_sandbox = ActionContext {
            project: &sandbox_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::ExplicitFlag,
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
}
