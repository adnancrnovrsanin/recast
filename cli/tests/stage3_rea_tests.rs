use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::Value;
use tempfile::TempDir;

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::Result;
use recast::profile_registry::rea::{
    api_contract_inspect, rea_endpoints_compare, rea_har_inspect, rea_js_analyze, select_record,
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

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|w| w[0] == flag && w[1] == value)
}

#[test]
fn js_analyze_complete_requests_complete_semantic_analysis() {
    let (tmp, runner, probe, project) = harness(
        "7.0.0\n",
        vec![("{\"summary\":{}}", Some("js-bundle.json"))],
    );
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    rea_js_analyze(&ctx, tmp.path(), true).unwrap();
    let args = runner.last_args();
    assert!(has_pair(&args, "--semantic-analysis", "complete"));
    assert!(has_flag(&args, "--json"));
    assert!(has_flag(&args, "--evidence_output"));
}

#[test]
fn api_contract_inspect_passes_only_json_flag() {
    let (tmp, runner, probe, project) = harness(
        "7.0.0\n",
        vec![(
            include_str!("../../fixtures/stage3_samples/rea/api-contract.json"),
            None,
        )],
    );
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let spec = tmp.path().join("openapi.json");
    api_contract_inspect(&ctx, &spec).unwrap();
    let args = runner.last_args();
    assert_eq!(args[0], "inspect-api-contract");
    assert_eq!(args[1], spec.to_string_lossy());
    assert!(has_flag(&args, "--json"));
    assert!(!has_flag(&args, "--evidence_output"));
    assert!(!has_flag(&args, "--detail"));
}

#[test]
fn har_inspect_passes_har_kind_detail_and_vault_evidence() {
    let (tmp, runner, probe, project) = harness("7.0.0\n", vec![("{}", Some("har-bundle.json"))]);
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let har = tmp.path().join("capture.har");
    let out = rea_har_inspect(&ctx, &har).unwrap();
    let args = runner.last_args();
    assert_eq!(args[0], "inspect-web-network-capture");
    assert_eq!(args[1], har.to_string_lossy());
    assert_eq!(args[2], "har");
    assert!(has_flag(&args, "--json"));
    assert!(has_pair(&args, "--detail", "summary"));
    let ev = out["evidence_vault_path"].as_str().unwrap();
    assert!(has_pair(&args, "--evidence_output", ev));
    let ev = ev.replace('\\', "/");
    assert!(ev.contains("/.recast/vault/rea/har-") && Path::new(&ev).is_file());
}

#[test]
fn endpoints_compare_passes_detail_and_vault_evidence() {
    let (tmp, runner, probe, project) =
        harness("7.0.0\n", vec![("{}", Some("compare-bundle.json"))]);
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea");
    rea_endpoints_compare(
        &ctx,
        &fx.join("js-bundle.json"),
        &fx.join("har-bundle.json"),
        "http://127.0.0.1:3000",
    )
    .unwrap();
    let args = runner.last_args();
    assert_eq!(args[0], "compare-static-and-observed-endpoints");
    assert!(has_flag(&args, "--json"));
    assert!(has_pair(&args, "--detail", "summary"));
    let ev = runner
        .arg_after(&args, "--evidence_output")
        .replace('\\', "/");
    assert!(ev.contains("/.recast/vault/rea/") && Path::new(&ev).is_file());
}

#[test]
fn endpoints_compare_rejects_input_bundle_without_matching_record() {
    let (tmp, runner, probe, project) = harness("7.0.0\n", vec![]);
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea");
    let empty = tmp.path().join("empty-bundle.json");
    fs::write(&empty, "{\"records\":[]}").unwrap();
    let err =
        rea_endpoints_compare(&ctx, &empty, &fx.join("har-bundle.json"), "http://x").unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let msg = err.to_string();
    assert!(msg.contains("analyze_javascript_application") && msg.contains("empty-bundle.json"));
    assert!(runner.calls.lock().unwrap().is_empty(), "rea must not run");
    let err =
        rea_endpoints_compare(&ctx, &fx.join("js-bundle.json"), &empty, "http://x").unwrap_err();
    assert!(err.to_string().contains("inspect_web_network_capture"));
}

#[test]
fn endpoints_compare_rejects_output_without_record_or_normalized_result() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea");
    for (body, needle) in [
        (
            "{\"records\":[{\"operation\":\"a\"},{\"operation\":\"b\"}]}",
            "no 'compare_static_and_observed_endpoints' record",
        ),
        (
            "{\"records\":[{\"operation\":\"compare_static_and_observed_endpoints\"}]}",
            "no normalized_result",
        ),
    ] {
        let tmp_src = TempDir::new().unwrap();
        let bad = tmp_src.path().join("bad.json");
        fs::write(&bad, body).unwrap();
        let (tmp, runner, probe, project) =
            harness("7.0.0\n", vec![("{}", Some(bad.to_str().unwrap()))]);
        let ctx = ctx_for(&tmp, &runner, &probe, &project);
        let err = rea_endpoints_compare(
            &ctx,
            &fx.join("js-bundle.json"),
            &fx.join("har-bundle.json"),
            "http://x",
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(err.to_string().contains(needle), "{err}");
    }
}

#[test]
fn endpoints_compare_preserves_raw_float_digits_in_compare_input() {
    let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea");
    let (tmp, runner, probe, project) = harness(
        "7.0.0\n",
        vec![("{}", Some(fx.join("compare-bundle.json").to_str().unwrap()))],
    );
    let ctx = ctx_for(&tmp, &runner, &probe, &project);
    let har_with_float = tmp.path().join("har-float-bundle.json");
    let exact_float = "1.8296241760253906";
    fs::write(
        &har_with_float,
        format!(
            "{{\"records\":[{{\"operation\":\"inspect_web_network_capture\",\"normalized_result\":{{\"timings\":{{\"wait\":{exact_float}}}}}}}]}}"
        ),
    )
    .unwrap();
    rea_endpoints_compare(&ctx, &fx.join("js-bundle.json"), &har_with_float, "http://127.0.0.1:8080")
        .unwrap();
    let args = runner.last_args();
    let compare_input = fs::read_to_string(&args[1]).unwrap();
    assert!(
        compare_input.contains(exact_float),
        "float digits must pass through verbatim without 1-ULP serde_json rounding: {compare_input}"
    );
}
