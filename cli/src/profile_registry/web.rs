use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use crate::error::{RecastError, Result};
use crate::http_parity::import::{import_har_file, import_summary};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::rea::rea_har_inspect;
use super::tshark::{execute_tshark, is_tshark_action};
use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, optional_safe_string,
    require_bridge_host, require_safe_string, resolve_target_path, ActionContext, ProfileAdapter, ReconProbeOutput,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "web_cdp",
    "web_proxy",
    "web_proxy_parse_har",
    "web_proxy_record",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
    "har_to_exchanges",
    "rea_har_inspect",
    "har_record",
];

/// `har_to_exchanges`: the `recast http import-har` parameters as JSON (`har`, `origins`, `out`,
/// `include_static`, `include_path`). Offline: it reads a HAR and writes fixtures, so it is not
/// trust-gated.
fn har_to_exchanges(params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let map = ensure_object_params(params, "har_to_exchanges")?;
    let har = resolve_target_path(ctx, Some(&require_safe_string(&map, "har")?));
    let out = resolve_target_path(ctx, Some(&require_safe_string(&map, "out")?));
    let origins: BTreeMap<String, String> = match map.get("origins") {
        Some(Value::Object(o)) if !o.is_empty() => o
            .iter()
            .map(|(k, v)| match v.as_str() {
                Some(url) if !url.is_empty() => Ok((k.clone(), url.to_string())),
                _ => Err(RecastError::SchemaInvalid { message: format!("origin '{k}' must be a non-empty URL string") }),
            })
            .collect::<Result<_>>()?,
        _ => return Err(RecastError::SchemaInvalid { message: "parameter 'origins' must be a non-empty object of key to URL".to_string() }),
    };
    let include_static = map.get("include_static").and_then(Value::as_bool).unwrap_or(false);
    let include_path = optional_safe_string(&map, "include_path")?;
    let report = import_har_file(&har, origins, include_static, include_path.as_deref(), &out)?;
    Ok(import_summary(&report, &out))
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WebAdapter;

impl ProfileAdapter for WebAdapter {
    fn subprofile(&self) -> &'static str {
        "web"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("web", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "web_cdp" => {
                let mut map = ensure_object_params(params, action)?;
                if !map.contains_key("url") {
                    map.insert(
                        "url".to_string(),
                        Value::String(ctx.project.target.location.clone()),
                    );
                }
                let params = Value::Object(map);
                authorize_dynamic_action(
                    ctx,
                    "web_cdp",
                    "inspect live web Target via web_cdp",
                    params.get("url").and_then(|v| v.as_str()),
                )?;
                let bridge_host = require_bridge_host(ctx, action)?;
                let timeout = extract_timeout_secs(&params, 30, 10);
                let resp = bridge_host.invoke_one_shot(
                    ctx.runner,
                    "recast_bridges.web_cdp",
                    "inspect",
                    params,
                    ctx.vault_dir,
                    timeout,
                )?;
                Ok(serde_json::to_value(resp)?)
            }
            "har_record" => {
                let mut map = ensure_object_params(params, action)?;
                if !map.contains_key("url") {
                    map.insert("url".to_string(), Value::String(ctx.project.target.location.clone()));
                }
                let params = Value::Object(map);
                authorize_dynamic_action(
                    ctx,
                    "har_record",
                    "record live web traffic in a browser via web_cdp",
                    params.get("url").and_then(|v| v.as_str()),
                )?;
                let bridge_host = require_bridge_host(ctx, action)?;
                // The bridge waits up to `timeout_secs` (default one hour) for the page to close.
                let timeout = extract_timeout_secs(&params, 3600, 60);
                let resp = bridge_host.invoke_one_shot(
                    ctx.runner,
                    "recast_bridges.web_cdp",
                    "har_record",
                    params,
                    ctx.vault_dir,
                    timeout,
                )?;
                Ok(serde_json::to_value(resp)?)
            }
            "web_proxy" | "web_proxy_parse_har" | "web_proxy_record" => {
                let mut map = ensure_object_params(params, action)?;
                let proxy_action = match action {
                    "web_proxy_parse_har" => "parse_har".to_string(),
                    "web_proxy_record" => "record".to_string(),
                    _ => map
                        .remove("action")
                        .and_then(|v| v.as_str().map(String::from))
                        .unwrap_or_else(|| {
                            if map.contains_key("har_doc") || map.contains_key("har_path") {
                                "parse_har".to_string()
                            } else {
                                "record".to_string()
                            }
                        }),
                };

                let params = Value::Object(map);
                if matches!(proxy_action.as_str(), "record" | "record_proxy_session") {
                    authorize_dynamic_action(
                        ctx,
                        "web_proxy",
                        "record live web traffic via mitmproxy",
                        None,
                    )?;
                }

                let bridge_host = require_bridge_host(ctx, action)?;
                let timeout = extract_timeout_secs(&params, 15, 10);
                let resp = bridge_host.invoke_one_shot(
                    ctx.runner,
                    "recast_bridges.web_proxy",
                    &proxy_action,
                    params,
                    ctx.vault_dir,
                    timeout,
                )?;
                Ok(serde_json::to_value(resp)?)
            }
            "har_to_exchanges" => har_to_exchanges(params, ctx),
            "rea_har_inspect" => {
                let map = ensure_object_params(params, action)?;
                let har = require_safe_string(&map, "har")?;
                rea_har_inspect(ctx, &resolve_target_path(ctx, Some(&har)))
            }
            a if is_tshark_action(a) => execute_tshark(a, params, ctx),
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
        if ctx.project.target.sources.as_ref().is_some_and(|s| s.url.is_none()) {
            return Ok(ReconProbeOutput::default());
        }
        let res = self.execute("web_cdp", json!({"url": ctx.project.target.location}), ctx)?;
        let title = res
            .pointer("/summary/title")
            .and_then(Value::as_str)
            .unwrap_or("Web Application");
        let url = res
            .pointer("/summary/url")
            .and_then(Value::as_str)
            .unwrap_or(&ctx.project.target.location);
        Ok(ReconProbeOutput {
            subsystems: vec![SubsystemSummary {
                name: "web_surface".to_string(),
                summary: format!("Inspected page '{title}'"),
                entry_points: vec![url.to_string()],
            }],
            dependencies: Vec::new(),
        })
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
                stdout: r#"{"ok":true,"summary":{"endpoint_count":1},"vault_artifacts":[]}"#.into(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn web_adapter_gates_cdp_and_live_record_but_allows_parse_har() {
        let dir = TempDir::new().unwrap();
        let host = BridgeHost {
            python_exe: PathBuf::from("python"),
        };
        let runner = RecordingRunner::new();
        let adapter = WebAdapter;

        let prompt_project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::LegacyPort,
            TrustLevel::Prompt,
            "web",
            "web",
            "web",
            "http://127.0.0.1:8080",
        );
        let probe = OsToolProbe;
        let ctx_no_confirm = ActionContext {
            project: &prompt_project,
            workspace_root: dir.path(),
            vault_dir: &dir.path().join(".recast/vault"),
            bridge_host: Some(&host),
            runner: &runner,
            confirmation: Confirmation::None,
            probe: &probe,
            home_dir: None,
        };

        assert_eq!(
            adapter
                .execute("web_cdp", json!({}), &ctx_no_confirm)
                .unwrap_err()
                .exit_code(),
            2
        );
        assert_eq!(
            adapter
                .execute("web_proxy", json!({"action": "record"}), &ctx_no_confirm)
                .unwrap_err()
                .exit_code(),
            2
        );
        assert!(runner.calls.lock().unwrap().is_empty());

        // Offline HAR parsing does not require live target execution trust.
        let har_res = adapter
            .execute("web_proxy", json!({"har_doc": {"log": {"entries": []}}}), &ctx_no_confirm)
            .unwrap();
        assert_eq!(har_res["ok"], true);
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn har_record_is_a_trust_gated_web_action_that_runs_the_web_cdp_bridge() {
        let dir = TempDir::new().unwrap();
        let host = BridgeHost { python_exe: PathBuf::from("python") };
        let runner = RecordingRunner::new();
        let adapter = WebAdapter;
        assert!(adapter.supported_actions().contains(&"har_record"));
        let project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::LegacyPort,
            TrustLevel::Prompt,
            "web",
            "web",
            "web",
            "http://127.0.0.1:8080",
        );
        let probe = OsToolProbe;
        let vault = dir.path().join(".recast/vault");
        let ctx = |confirmation| ActionContext {
            project: &project,
            workspace_root: dir.path(),
            vault_dir: &vault,
            bridge_host: Some(&host),
            runner: &runner,
            confirmation,
            probe: &probe,
            home_dir: None,
        };
        let denied = adapter.execute("har_record", json!({}), &ctx(Confirmation::None)).unwrap_err();
        assert_eq!(denied.exit_code(), 2);
        assert!(runner.calls.lock().unwrap().is_empty(), "the gate runs before any process");

        adapter.execute("har_record", json!({"timeout_secs": 90}), &ctx(Confirmation::ExplicitFlag)).unwrap();
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls[0].args, ["-m", "recast_bridges.web_cdp"]);
        assert_eq!(calls[0].timeout_secs, 150);
        let payload: serde_json::Value = serde_json::from_slice(calls[0].stdin.as_ref().unwrap()).unwrap();
        assert_eq!(payload["action"], "har_record");
        assert_eq!(payload["params"]["url"], "http://127.0.0.1:8080");
    }
}
