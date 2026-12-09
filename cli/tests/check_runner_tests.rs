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
        cwd: dir.path().to_path_buf(), timeout_secs: 1, stdin: None, env: Vec::new(),
    }).unwrap_err();
    assert!(matches!(err, RecastError::Timeout { .. }));
    assert_eq!(err.exit_code(), 2);
}

#[cfg(windows)]
#[test]
fn os_command_runner_resolves_windows_cmd_shim_and_preserves_exit_codes() {
    use recast::state_store::StateStore;

    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    // Extensionless POSIX shim next to .cmd shim, mirroring npm/npx on Windows.
    fs::write(bin_dir.join("parity-tool"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        bin_dir.join("parity-tool.cmd"),
        "@echo off\r\nif \"%1\"==\"fail\" exit /b 1\r\necho ok\r\nexit /b 0\r\n",
    )
    .unwrap();

    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let test_path = format!(
        "{};{};{}",
        bin_dir.display(),
        PathBuf::from(&system_root).join("System32").display(),
        system_root
    );

    let store = StateStore::new(dir.path());
    store
        .init_workspace(ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::LegacyPort,
            TrustLevel::Trusted,
            "web",
            "web",
            "web",
            "http://127.0.0.1:3000",
        ))
        .unwrap();
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            let mut s = SliceRecord::planned("s1", "core", 1, vec![]);
            s.status = recast::schema::slice::SliceStatus::Build;
            s.checks.push(CheckSpec {
                id: "chk-cmd".into(),
                kind: CheckKind::Parity,
                command: vec!["parity-tool".into(), "pass".into()],
                baseline_command: None,
                fixtures_dir: ".".into(),
                timeout_secs: 10,
                ui: None,
            });
            snap.slices.insert("s1".into(), s);
            Ok(())
        })
        .unwrap();

    let out_pass = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("PATH", &test_path)
        .args(["slice", "check", "s1", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out_pass.status.code(),
        Some(0),
        "expected exit 0 for .cmd shim, got {:?}: {}",
        out_pass.status.code(),
        String::from_utf8_lossy(&out_pass.stdout)
    );

    store
        .mutate_atomically(|snap| {
            snap.slices.get_mut("s1").unwrap().checks[0].command =
                vec!["parity-tool".into(), "fail".into()];
            Ok(())
        })
        .unwrap();
    let out_fail = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("PATH", &test_path)
        .args(["slice", "check", "s1", "--json"])
        .output()
        .unwrap();
    assert_eq!(out_fail.status.code(), Some(1));
}

#[test]
fn os_command_runner_reaps_timeout_with_sleeping_grandchild_without_hanging() {
    use std::time::{Duration, Instant};

    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };

    #[cfg(windows)]
    let (program, args) = {
        let script = dir.path().join("hang_tree.cmd");
        let py_code = "import pathlib, subprocess, sys, time; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); pathlib.Path('grandchild.pid').write_text(str(p.pid)); time.sleep(10)";
        fs::write(&script, format!("@echo off\r\n{py} -c \"{py_code}\"\r\n")).unwrap();
        (script.to_string_lossy().into_owned(), Vec::<String>::new())
    };

    #[cfg(unix)]
    let (program, args) = {
        let py_code = "import pathlib, subprocess, sys, time; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)']); pathlib.Path('grandchild.pid').write_text(str(p.pid)); time.sleep(10)";
        (
            "sh".to_string(),
            vec!["-c".to_string(), format!("{py} -c \"{py_code}\"")],
        )
    };

    let start = Instant::now();
    let err = OsCommandRunner
        .run(&CommandRequest {
            program,
            args,
            cwd: dir.path().to_path_buf(),
            timeout_secs: 1,
            stdin: None,
            env: Vec::new(),
        })
        .unwrap_err();
    let elapsed = start.elapsed();

    assert!(matches!(err, RecastError::Timeout { .. }), "got {err:?}");
    assert_eq!(err.exit_code(), 2);
    assert!(
        elapsed < Duration::from_secs(4),
        "reap_and_drain hung on grandchild pipes for {elapsed:?}"
    );

    if let Ok(pid_raw) = fs::read_to_string(dir.path().join("grandchild.pid")) {
        let pid = pid_raw.trim();
        assert!(!pid.is_empty());
        #[cfg(windows)]
        {
            let tl = std::process::Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&tl.stdout);
            assert!(
                !stdout.contains(&format!("\"{pid}\"")),
                "grandchild PID {pid} survived timeout reap: {stdout}"
            );
        }
    }
}

#[test]
fn ui_check_runs_optional_candidate_capture_command_before_ui_check_cmd_and_halts_on_capture_error()
{
    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };

    let rubric = dir.path().join("rubric.json");
    fs::write(&rubric, r#"{"expectations":[{"id":"E1","text":"ok"}]}"#).unwrap();

    let ui_script = dir.path().join("verify_fresh.py");
    fs::write(
        &ui_script,
        r#"import json, sys
from pathlib import Path
req_path = Path(sys.argv[sys.argv.index("--input") + 1])
req = json.loads(req_path.read_text(encoding="utf-8"))
Path("judge_called.txt").write_text("yes", encoding="utf-8")
cand = Path(req["candidate_image"]).read_text(encoding="utf-8")
passed = cand == "fresh-capture"
print(json.dumps({
    "schema_version": 1,
    "passed": passed,
    "summary": "fresh candidate verified" if passed else f"stale candidate: {cand}",
    "findings": [] if passed else [{"id": "stale", "severity": "error", "actual": cand}],
}))
sys.exit(0 if passed else 1)
"#,
    )
    .unwrap();

    fs::write(dir.path().join("cand.png"), "stale-old-data").unwrap();

    let mut proj = ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        TrustLevel::Trusted,
        "web",
        "web",
        "url",
        "http://127.0.0.1:3000",
    );
    proj.ui_check_cmd = Some(UiCheckCmdConfig {
        command: vec![py.into(), ui_script.to_string_lossy().into()],
        timeout_secs: 15,
    });

    // 1. Successful capture command updates cand.png before ui_check_cmd executes.
    let mut s = SliceRecord::planned("s-ui-cap", "g1", 1, vec![]);
    s.checks = vec![CheckSpec {
        id: "ui-cap".into(),
        kind: CheckKind::Ui,
        command: vec![
            py.into(),
            "-c".into(),
            "from pathlib import Path; Path('cand.png').write_text('fresh-capture', encoding='utf-8')".into(),
        ],
        baseline_command: None,
        fixtures_dir: ".".into(),
        timeout_secs: 15,
        ui: Some(UiCheckBlock {
            baseline_image: "base.png".into(),
            candidate_image: "cand.png".into(),
            rubric_path: rubric.to_string_lossy().into(),
            viewport: Some(Viewport {
                width: 1280,
                height: 800,
            }),
        }),
    }];
    let ok_run = run_slice_checks(&OsCommandRunner, &proj, &s, dir.path(), Confirmation::None).unwrap();
    assert_eq!(ok_run.exit_code, 0, "expected pass after fresh capture: {ok_run:?}");
    assert!(dir.path().join("judge_called.txt").is_file());

    // 2. Failing capture command returns exit 2 and skips ui_check_cmd entirely.
    fs::remove_file(dir.path().join("judge_called.txt")).unwrap();
    s.checks[0].command = vec![
        py.into(),
        "-c".into(),
        "import sys; sys.stderr.write('browser failed to launch\\n'); sys.exit(1)".into(),
    ];
    let err_run =
        run_slice_checks(&OsCommandRunner, &proj, &s, dir.path(), Confirmation::None).unwrap();
    assert_eq!(err_run.exit_code, 2, "capture error must return exit 2: {err_run:?}");
    assert!(
        !dir.path().join("judge_called.txt").exists(),
        "ui_check_cmd must not run when candidate capture fails"
    );
    assert!(
        err_run.reports[0]
            .stderr
            .contains("UI candidate capture command"),
        "expected capture diagnostic in stderr: {:?}",
        err_run.reports[0].stderr
    );
    assert!(
        err_run.reports[0]
            .stderr
            .contains("browser failed to launch"),
        "expected capture stderr preserved: {:?}",
        err_run.reports[0].stderr
    );
}

struct Recorder {
    outs: Mutex<VecDeque<CommandOutput>>,
    reqs: Mutex<Vec<CommandRequest>>,
}
impl CommandRunner for Recorder {
    fn run(&self, req: &CommandRequest) -> recast::error::Result<CommandOutput> {
        self.reqs.lock().unwrap().push(req.clone());
        Ok(self.outs.lock().unwrap().pop_front().expect("unexpected command"))
    }
}
fn out(code: i32, stdout: &str) -> CommandOutput {
    CommandOutput { exit_code: code, stdout: stdout.to_string(), stderr: String::new() }
}
fn slice_with_baseline(dir: &std::path::Path, golden: &str) -> SliceRecord {
    std::fs::write(dir.join("baseline.golden"), golden).unwrap();
    let mut slice = SliceRecord::planned("s1", "core", 1, vec![]);
    slice.checks.push(CheckSpec {
        id: "chk-b".into(),
        kind: CheckKind::Parity,
        command: vec!["cand".into()],
        baseline_command: Some(vec!["base".into()]),
        fixtures_dir: dir.to_string_lossy().into_owned(),
        timeout_secs: 10,
        ui: None,
    });
    slice
}
fn prompt_project() -> ProjectConfig {
    ProjectConfig::new(ProjectMode::Migration, IsolationMode::LegacyPort, TrustLevel::Prompt, "web", "web", "web", "http://127.0.0.1:3000")
}

#[test]
fn baseline_child_receives_confirmation_env() {
    let dir = TempDir::new().unwrap();
    let slice = slice_with_baseline(dir.path(), "same\n");
    let r = Recorder { outs: Mutex::new(VecDeque::from([out(0, "same\n"), out(0, "")])), reqs: Mutex::new(vec![]) };
    let run = run_slice_checks(&r, &prompt_project(), &slice, dir.path(), Confirmation::ExplicitFlag).unwrap();
    assert_eq!(run.exit_code, 0);
    let reqs = r.reqs.lock().unwrap();
    assert!(reqs[0].env.contains(&("RECAST_CONFIRM_TARGET_EXEC".to_string(), "1".to_string())));
    assert!(reqs[1].env.is_empty());
}

#[test]
fn stable_baseline_drift_routes_to_analyst() {
    let dir = TempDir::new().unwrap();
    let slice = slice_with_baseline(dir.path(), "old\n");
    let r = Recorder { outs: Mutex::new(VecDeque::from([out(0, "new\n"), out(0, "new\r\n")])), reqs: Mutex::new(vec![]) };
    let run = run_slice_checks(&r, &prompt_project(), &slice, dir.path(), Confirmation::ExplicitFlag).unwrap();
    assert_eq!(run.exit_code, 1);
    assert!(run.baseline_drifted);
    assert_eq!(r.reqs.lock().unwrap().len(), 2, "two baseline runs, no candidate run");
}

#[test]
fn unstable_baseline_is_a_tool_error_without_routing() {
    let dir = TempDir::new().unwrap();
    let slice = slice_with_baseline(dir.path(), "old\n");
    let r = Recorder { outs: Mutex::new(VecDeque::from([out(0, "a\n"), out(0, "b\n")])), reqs: Mutex::new(vec![]) };
    let run = run_slice_checks(&r, &prompt_project(), &slice, dir.path(), Confirmation::ExplicitFlag).unwrap();
    assert_eq!(run.exit_code, 2);
    assert!(!run.baseline_drifted);
    assert!(run.reports[0].stderr.starts_with("baseline_unstable:"));
    assert_eq!(r.reqs.lock().unwrap().len(), 2);
}

#[test]
fn failing_second_baseline_run_is_a_tool_error() {
    let dir = TempDir::new().unwrap();
    let slice = slice_with_baseline(dir.path(), "old\n");
    let r = Recorder { outs: Mutex::new(VecDeque::from([out(0, "new\n"), out(3, "")])), reqs: Mutex::new(vec![]) };
    let run = run_slice_checks(&r, &prompt_project(), &slice, dir.path(), Confirmation::ExplicitFlag).unwrap();
    assert_eq!(run.exit_code, 2);
    assert!(!run.baseline_drifted);
    assert!(!run.reports[0].stderr.starts_with("baseline_unstable:"));
}
