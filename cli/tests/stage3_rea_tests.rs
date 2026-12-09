use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::Value;
use tempfile::TempDir;

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::Result;
use recast::profile_registry::rea::{
    api_contract_inspect, rea_endpoints_compare, rea_js_analyze, select_record,
};
use recast::profile_registry::ActionContext;
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;

struct FakeProbe {
    bins: HashMap<String, PathBuf>,
}

impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        self.bins.get(bin).cloned()
    }
    fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
        None
    }
    fn platform(&self) -> &str {
        "windows"
    }
}

struct ScriptedRea {
    version: String,
    queue: Mutex<Vec<(String, Option<String>)>>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl ScriptedRea {
    fn last_args(&self) -> Vec<String> {
        self.calls.lock().unwrap().last().cloned().unwrap()
    }
    fn arg_after(&self, args: &[String], flag: &str) -> String {
        let pos = args.iter().position(|a| a == flag).unwrap();
        args[pos + 1].clone()
    }
}

impl CommandRunner for ScriptedRea {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        if req.args == ["--version"] {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: self.version.clone(),
                stderr: String::new(),
            });
        }
        self.calls.lock().unwrap().push(req.args.clone());
        let (stdout, fixture) = self.queue.lock().unwrap().remove(0);
        if let Some(pos) = req.args.iter().position(|a| a == "--evidence_output") {
            if let Some(name) = fixture {
                let src = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../fixtures/stage3_samples/rea")
                    .join(name);
                fs::copy(src, &req.args[pos + 1]).unwrap();
            }
        }
        Ok(CommandOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

fn harness(
    version: &str,
    queue: Vec<(&str, Option<&str>)>,
) -> (TempDir, ScriptedRea, FakeProbe, ProjectConfig) {
    let tmp = TempDir::new().unwrap();
    let runner = ScriptedRea {
        version: version.to_string(),
        queue: Mutex::new(
            queue
                .into_iter()
                .map(|(s, f)| (s.to_string(), f.map(str::to_string)))
                .collect(),
        ),
        calls: Mutex::new(Vec::new()),
    };
    let mut bins = HashMap::new();
    bins.insert("rea".to_string(), PathBuf::from("rea"));
    let project = ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        TrustLevel::SandboxOnly,
        "web",
        "web:node",
        "web",
        "http://127.0.0.1:3000",
    );
    (tmp, runner, FakeProbe { bins }, project)
}

fn ctx_for<'a>(
    tmp: &'a TempDir,
    runner: &'a ScriptedRea,
    probe: &'a FakeProbe,
    project: &'a ProjectConfig,
) -> ActionContext<'a> {
    let vault: &'a Path = Box::leak(tmp.path().join(".recast/vault").into_boxed_path());
    ActionContext {
        project,
        workspace_root: tmp.path(),
        vault_dir: vault,
        bridge_host: None,
        runner,
        confirmation: Confirmation::None,
        probe,
        home_dir: None,
    }
}

#[test]
fn version_gate_rejects_rea_6() {
    let (tmp, runner, probe, project) = harness("6.9.0\n", vec![]);
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let err = rea_js_analyze(&ctx, tmp.path(), false).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("7.0.0"));
    assert!(err.to_string().contains("6.9.0"));
}

#[test]
fn missing_rea_keeps_install_hint() {
    let (tmp, runner, mut probe, project) = harness("7.0.0\n", vec![]);
    probe.bins.clear();
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let err = rea_js_analyze(&ctx, tmp.path(), false).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("npm install -g rea-agents"));
}

#[test]
fn js_analyze_requests_structure_only_and_vault_evidence() {
    let (tmp, runner, probe, project) = harness(
        "7.0.0\n",
        vec![("{\"summary\":{\"ok\":true}}", Some("js-bundle.json"))],
    );
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let out = rea_js_analyze(&ctx, tmp.path(), false).unwrap();
    let args = runner.last_args();
    assert_eq!(args[0], "analyze-javascript-application");
    assert!(args
        .windows(2)
        .any(|w| w == ["--semantic-analysis", "structure-only"]));
    assert!(args.windows(2).any(|w| w == ["--detail", "summary"]));
    assert_eq!(out["summary"]["ok"], true);
    let ev = out["evidence_vault_path"]
        .as_str()
        .unwrap()
        .replace('\\', "/");
    assert!(ev.contains("/.recast/vault/rea/js-") && Path::new(&ev).is_file());
}

#[test]
fn api_contract_inspect_returns_operations() {
    let (tmp, runner, probe, project) = harness(
        "7.0.0\n",
        vec![(
            include_str!("../../fixtures/stage3_samples/rea/api-contract.json"),
            None,
        )],
    );
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let out = api_contract_inspect(&ctx, &tmp.path().join("openapi.json")).unwrap();
    assert_eq!(out["operations"].as_array().unwrap().len(), 3);
    assert_eq!(out["operations"][2]["path"], "/orders/{id}");
}

#[test]
fn endpoints_compare_selects_records_and_parses_static_endpoints() {
    let (tmp, runner, probe, project) =
        harness("7.0.0\n", vec![("{}", Some("compare-bundle.json"))]);
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea");
    let out = rea_endpoints_compare(
        &ctx,
        &fx.join("js-bundle.json"),
        &fx.join("har-bundle.json"),
        "http://127.0.0.1:3000",
    )
    .unwrap();
    assert_eq!(out["static_endpoints"][1]["status"], "not-observed-in-capture");
    assert_eq!(out["observed"][0]["path_template"], "/api/orders");
    let args = runner.last_args();
    let input: Value = serde_json::from_str(
        &fs::read_to_string(runner.arg_after(&args, "compare-static-and-observed-endpoints"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        input["application"]["operation"],
        "analyze_javascript_application"
    );
    assert_eq!(input["origin"], "http://127.0.0.1:3000");
}

#[test]
fn select_record_falls_back_to_the_only_record() {
    let one = serde_json::json!({"records":[{"operation":"x"}]});
    assert_eq!(select_record(&one, "y").unwrap()["operation"], "x");
    let two = serde_json::json!({"records":[{"operation":"x"},{"operation":"y"}]});
    assert_eq!(select_record(&two, "y").unwrap()["operation"], "y");
    assert!(select_record(&two, "z").is_none());
}
