use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Value};
use tempfile::TempDir;

use recast::bridge_host::BridgeHost;
use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::profile_registry::pyinstaller::DesktopPyinstallerAdapter;
use recast::profile_registry::tshark::TSHARK_ACTIONS;
use recast::profile_registry::ui_tree::UI_TREE_ACTIONS;
use recast::profile_registry::{ActionContext, ProfileAdapter};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::recon::TriageResult;
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;

struct FakeProbe {
    bins: HashMap<String, PathBuf>,
}

impl FakeProbe {
    fn empty() -> Self {
        Self {
            bins: HashMap::new(),
        }
    }

    fn with_python() -> Self {
        Self {
            bins: HashMap::from([("python".to_string(), PathBuf::from("python"))]),
        }
    }
}

impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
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

struct QueuedBridgeRunner {
    calls: Mutex<Vec<CommandRequest>>,
    responses: Mutex<VecDeque<CommandOutput>>,
}

impl QueuedBridgeRunner {
    fn with_outputs(outputs: Vec<CommandOutput>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(outputs.into()),
        }
    }

    fn calls(&self) -> Vec<CommandRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for QueuedBridgeRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.clone());
        let out = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("queued mock response exhausted");
        Ok(out)
    }
}

fn make_pyinstaller_project(location: &str, trust: TrustLevel) -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        trust,
        "desktop",
        "desktop:pyinstaller",
        "binary",
        location,
    )
}

fn make_triage() -> TriageResult {
    TriageResult {
        tool: "rust-headers".to_string(),
        format: "pe64".to_string(),
        arch: "x86_64".to_string(),
        subprofile: "desktop:pyinstaller".to_string(),
        compiler_or_runtime: Some("PyInstaller".to_string()),
        bundle_id: None,
        details: json!({}),
    }
}

#[test]
fn pyinstaller_adapter_dispatches_static_actions_maps_unsafe_path_and_seeds_recon() {
    let dir = TempDir::new().unwrap();
    let vault_dir = dir.path().join(".recast/vault");
    let project = make_pyinstaller_project("frozen.exe", TrustLevel::SandboxOnly);
    let triage = make_triage();
    let probe = FakeProbe::with_python();
    let host = BridgeHost {
        python_exe: PathBuf::from("python"),
    };

    let list_json = json!({
        "ok": true,
        "summary": {
            "layout": "onefile",
            "script_entries": ["app"],
            "pyz_modules": ["pkg.mod", "requests.api"],
            "pyz_module_count": 2
        },
        "vault_artifacts": [{
            "kind": "pyinstaller_toc",
            "vault_path": ".recast/vault/pyinstaller/abc123456789-frozen-toc.json",
            "sha256": "abc123",
            "bytes": 42
        }]
    })
    .to_string();

    let runner_ok = QueuedBridgeRunner::with_outputs(vec![
        CommandOutput {
            exit_code: 0,
            stdout: list_json.clone(),
            stderr: String::new(),
        },
        CommandOutput {
            exit_code: 0,
            stdout: list_json,
            stderr: String::new(),
        },
    ]);

    let ctx_ok = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner_ok,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };

    let listed = DesktopPyinstallerAdapter
        .execute("pyinstaller_list", json!({}), &ctx_ok)
        .unwrap();
    assert_eq!(listed["ok"], true);
    let calls = runner_ok.calls();
    let last_req = calls.last().unwrap();
    assert_eq!(
        last_req.args,
        vec!["-m", "recast_bridges.pyinstaller_inspector"]
    );
    let sent_stdin: Value = serde_json::from_slice(last_req.stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent_stdin["action"], "pyinstaller_list");
    assert_eq!(
        PathBuf::from(sent_stdin["params"]["target"].as_str().unwrap()),
        dir.path().join("frozen.exe")
    );

    let recon = DesktopPyinstallerAdapter
        .recon_probe(&ctx_ok, &triage)
        .unwrap();
    assert!(recon
        .subsystems
        .iter()
        .any(|s| s.entry_points.contains(&"app".to_string())));
    assert!(recon.dependencies.contains(&"requests".to_string()));

    // Bridge error_code "unsafe_path" maps to RecastError::PathTraversal (exit 2).
    let runner_unsafe = QueuedBridgeRunner::with_outputs(vec![CommandOutput {
        exit_code: 2,
        stdout: json!({
            "ok": false,
            "error_code": "unsafe_path",
            "message": "archive entry escapes destination root"
        })
        .to_string(),
        stderr: String::new(),
    }]);
    let ctx_unsafe = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner_unsafe,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("pyinstaller_extract", json!({}), &ctx_unsafe)
            .unwrap_err(),
        RecastError::PathTraversal { .. }
    ));

    // Dynamic tshark_capture remains trust-gated under sandbox-only.
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("tshark_capture", json!({"interface": "eth0"}), &ctx_ok)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
}

#[test]
fn pyinstaller_adapter_composes_tools_validates_params_and_degrades_recon_gracefully() {
    let dir = TempDir::new().unwrap();
    let vault_dir = dir.path().join(".recast/vault");
    let home_dir = dir.path().join("home");
    let project = make_pyinstaller_project("app.exe", TrustLevel::SandboxOnly);
    let triage = make_triage();
    let probe = FakeProbe::with_python();
    let host = BridgeHost {
        python_exe: PathBuf::from("python"),
    };

    assert_eq!(DesktopPyinstallerAdapter.subprofile(), "desktop:pyinstaller");
    let tools = DesktopPyinstallerAdapter
        .probe_tools(&probe, &home_dir)
        .unwrap();
    assert!(tools
        .iter()
        .any(|t| t.name == "python" && t.required && t.installed));
    assert!(tools.iter().any(|t| t.name == "pycdc" && !t.required));
    assert!(tools.iter().any(|t| t.name == "tshark" && !t.required));

    let actions = DesktopPyinstallerAdapter.supported_actions();
    for a in UI_TREE_ACTIONS.iter().chain(TSHARK_ACTIONS.iter()) {
        assert!(actions.contains(a), "missing shared action {a}");
    }

    // Without BridgeHost, recon_probe degrades to empty output, while direct action fails exit 2.
    let runner_no_host = QueuedBridgeRunner::with_outputs(vec![]);
    let ctx_no_host = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner_no_host,
        confirmation: Confirmation::None,
        probe: &FakeProbe::empty(),
        home_dir: Some(&home_dir),
    };
    let empty_recon = DesktopPyinstallerAdapter
        .recon_probe(&ctx_no_host, &triage)
        .unwrap();
    assert!(empty_recon.subsystems.is_empty());
    assert!(empty_recon.dependencies.is_empty());
    assert_eq!(
        DesktopPyinstallerAdapter
            .execute("pyinstaller_list", json!({}), &ctx_no_host)
            .unwrap_err()
            .exit_code(),
        2
    );

    // Bridge errors degrade gracefully in recon_probe.
    let runner_err = QueuedBridgeRunner::with_outputs(vec![CommandOutput {
        exit_code: 2,
        stdout: json!({"ok": false, "error_code": "not_pyinstaller", "message": "no cookie"}).to_string(),
        stderr: String::new(),
    }]);
    let ctx_err = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner_err,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: Some(&home_dir),
    };
    let err_recon = DesktopPyinstallerAdapter
        .recon_probe(&ctx_err, &triage)
        .unwrap();
    assert!(err_recon.subsystems.is_empty());

    // pyinstaller_inspect_pyc resolves relative pyc_path, honors pycdc_timeout_secs, and runs under sandbox-only.
    let runner_pyc = QueuedBridgeRunner::with_outputs(vec![
        CommandOutput {
            exit_code: 0,
            stdout: json!({"ok": true, "summary": {"decompiler": "dis_fallback"}, "vault_artifacts": []})
                .to_string(),
            stderr: String::new(),
        },
        CommandOutput {
            exit_code: 0,
            stdout: json!({"ok": true, "summary": {"nodes": 1}, "vault_artifacts": []})
                .to_string(),
            stderr: String::new(),
        },
    ]);
    let ctx_pyc = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner_pyc,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: Some(&home_dir),
    };

    let inspected = DesktopPyinstallerAdapter
        .execute(
            "pyinstaller_inspect_pyc",
            json!({"pyc_path": "extracted/app.pyc", "pycdc_timeout_secs": 45}),
            &ctx_pyc,
        )
        .unwrap();
    assert_eq!(inspected["ok"], true);
    let calls = runner_pyc.calls();
    assert_eq!(calls[0].timeout_secs, 60);
    let sent: Value = serde_json::from_slice(calls[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(sent["action"], "pyinstaller_inspect_pyc");
    assert_eq!(
        PathBuf::from(sent["params"]["pyc_path"].as_str().unwrap()),
        dir.path().join("extracted/app.pyc")
    );

    // Offline ui_tree snapshot with raw_tree object works under sandbox-only; screenshot/interact fail TrustDenied.
    let raw_snap = DesktopPyinstallerAdapter
        .execute(
            "ui_tree_snapshot",
            json!({"raw_tree": {"ControlTypeName": "ButtonControl", "Name": "OK"}}),
            &ctx_pyc,
        )
        .unwrap();
    assert_eq!(raw_snap["ok"], true);
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("ui_tree_screenshot", json!({"raw_tree": {}}), &ctx_pyc)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));

    // Invalid params and unsupported action exit 2.
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("pyinstaller_list", json!(["bad"]), &ctx_pyc)
            .unwrap_err(),
        RecastError::SchemaInvalid { .. }
    ));
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("pyinstaller_list", json!({"target": ""}), &ctx_pyc)
            .unwrap_err(),
        RecastError::SchemaInvalid { .. }
    ));
    assert!(matches!(
        DesktopPyinstallerAdapter
            .execute("unknown_action", json!({}), &ctx_pyc)
            .unwrap_err(),
        RecastError::ToolError { .. }
    ));
}
