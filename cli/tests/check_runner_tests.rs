use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use tempfile::TempDir;
use recast::check_runner::{run_slice_checks, CommandOutput, CommandRequest, CommandRunner, OsCommandRunner};
use recast::error::{RecastError, Result};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel, UiCheckCmdConfig};
use recast::schema::slice::{CheckKind, CheckSpec, SliceRecord, UiCheckBlock, Viewport};
use recast::trust_guard::Confirmation;

struct FakeRunner(Mutex<VecDeque<Result<CommandOutput>>>);
impl CommandRunner for FakeRunner {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> { self.0.lock().unwrap().pop_front().unwrap() }
}

fn check_spec(id: &str, baseline: Option<&str>, fixtures: &std::path::Path) -> CheckSpec {
    CheckSpec {
        id: id.into(), kind: CheckKind::Parity, command: vec!["cand".into()],
        baseline_command: baseline.map(|b| vec![b.into()]),
        fixtures_dir: fixtures.to_string_lossy().into(), timeout_secs: 5, ui: None,
    }
}

#[test]
fn routes_baseline_drift_vs_candidate_failure_and_gives_exit2_precedence_and_enforces_trust() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("baseline.golden"), "ok\n").unwrap();
    let proj = ProjectConfig::new(ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::Trusted, "desktop", "desktop:native", "binary", "app.exe");

    let mut s = SliceRecord::planned("s1", "g1", 1, vec![]);
    s.checks = vec![check_spec("c1", Some("base"), dir.path())];

    // Baseline drift alone -> exit 1, baseline_drifted = true.
    let drifted = run_slice_checks(&FakeRunner(Mutex::new(VecDeque::from([
        Ok(CommandOutput { exit_code: 0, stdout: "changed\n".into(), stderr: String::new() }),
    ]))), &proj, &s, dir.path(), Confirmation::None).unwrap();
    assert_eq!((drifted.exit_code, drifted.baseline_drifted), (1, true));

    // Stable baseline + failing candidate -> exit 1, baseline_drifted = false.
    let cand_fail = run_slice_checks(&FakeRunner(Mutex::new(VecDeque::from([
        Ok(CommandOutput { exit_code: 0, stdout: "ok\n".into(), stderr: String::new() }),
        Ok(CommandOutput { exit_code: 1, stdout: String::new(), stderr: "diff".into() }),
    ]))), &proj, &s, dir.path(), Confirmation::None).unwrap();
    assert_eq!((cand_fail.exit_code, cand_fail.baseline_drifted), (1, false));

    // Mixed exit 1 + exit 2 across two checks -> overall exit 2.
    s.checks.push(check_spec("c2", None, dir.path()));
    let mixed = run_slice_checks(&FakeRunner(Mutex::new(VecDeque::from([
        Ok(CommandOutput { exit_code: 0, stdout: "changed\n".into(), stderr: String::new() }),
        Ok(CommandOutput { exit_code: 2, stdout: String::new(), stderr: "tool crash".into() }),
    ]))), &proj, &s, dir.path(), Confirmation::None).unwrap();
    assert_eq!(mixed.exit_code, 2);

    // SandboxOnly denies baseline_command with exit 2.
    let mut locked = proj; locked.target.trust = TrustLevel::SandboxOnly;
    let err = run_slice_checks(&FakeRunner(Mutex::new(VecDeque::new())), &locked, &s, dir.path(), Confirmation::ExplicitFlag).unwrap_err();
    assert!(matches!(err, RecastError::TrustDenied { .. }));
}

#[test]
fn real_stub_ui_check_cmd_and_os_timeout_enforcement() {
    let dir = TempDir::new().unwrap();
    let stub = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stub_ui_check/stub_ui_check.py");
    let py = if cfg!(windows) { "python" } else { "python3" };
    let rubric = dir.path().join("rubric.json");

    for (mode, expected) in [("pass", 0), ("mismatch", 1), ("error", 2), ("malformed", 2)] {
        fs::write(&rubric, format!(r#"{{"mode":"{mode}"}}"#)).unwrap();
        let mut proj = ProjectConfig::new(ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::Trusted, "desktop", "desktop:native", "binary", "app.exe");
        proj.ui_check_cmd = Some(UiCheckCmdConfig { command: vec![py.into(), stub.to_string_lossy().into()], timeout_secs: 10 });
        let mut s = SliceRecord::planned("s-ui", "g1", 1, vec![]);
        s.checks = vec![CheckSpec {
            id: "ui-1".into(), kind: CheckKind::Ui, command: vec![], baseline_command: None,
            fixtures_dir: dir.path().to_string_lossy().into(), timeout_secs: 10,
            ui: Some(UiCheckBlock { baseline_image: "b.png".into(), candidate_image: "c.png".into(), rubric_path: rubric.to_string_lossy().into(), viewport: Some(Viewport { width: 1280, height: 800 }) }),
        }];
        assert_eq!(run_slice_checks(&OsCommandRunner, &proj, &s, dir.path(), Confirmation::None).unwrap().exit_code, expected, "mode {mode}");
    }

    // Timeout enforcement via OsCommandRunner.
    let err = OsCommandRunner.run(&CommandRequest {
        program: py.into(), args: vec!["-c".into(), "import time; time.sleep(5)".into()],
        cwd: dir.path().to_path_buf(), timeout_secs: 1, stdin: None,
    }).unwrap_err();
    assert!(matches!(err, RecastError::Timeout { .. }));
    assert_eq!(err.exit_code(), 2);
}
