use std::fs;
use std::process::Command;

use recast::schema::slice::{CheckKind, CheckSpec, SliceRecord};
use recast::state_store::StateStore;
use serde_json::Value;
use tempfile::TempDir;

fn run(cwd: &std::path::Path, args: &[&str]) -> (i32, String) {
    let (code, stdout, _) = run_full(cwd, args);
    (code, stdout)
}

fn run_full(cwd: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

#[test]
fn cli_init_evidence_study_isolation_and_full_slice_refutation_flow() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "desktop",
                "--subprofile",
                "desktop:native",
                "--json"
            ]
        )
        .0,
        0
    );

    // Study start/finish never arms migration active_run.
    assert_eq!(
        run(
            dir.path(),
            &[
                "study", "start", "--id", "st-1", "--target", "mod.dll", "--json"
            ]
        )
        .0,
        0
    );
    let (c, st) = run(dir.path(), &["status", "--json"]);
    assert_eq!(c, 0);
    assert!(serde_json::from_str::<Value>(&st).unwrap()["state"]["active_run"].is_null());

    let ev_file = dir.path().join("ev.txt");
    fs::write(&ev_file, "proof payload").unwrap();
    let (c, ev) = run(
        dir.path(),
        &[
            "evidence",
            "add",
            "--id",
            "ev-1",
            "--kind",
            "trace",
            "--file",
            ev_file.to_str().unwrap(),
            "--summary",
            "trace",
            "--json",
        ],
    );
    assert_eq!(c, 0);
    assert!(serde_json::from_str::<Value>(&ev).unwrap()["evidence"]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/"));
    assert_eq!(
        run(
            dir.path(),
            &[
                "study",
                "finish",
                "st-1",
                "--summary",
                "done",
                "--evidence",
                "ev-1",
                "--json"
            ]
        )
        .0,
        0
    );

    // Seed two slices with recon completed to exercise slice, claim, lint, check, verify, refute, and pause CLI.
    let store = StateStore::new(dir.path());
    let py = if cfg!(windows) { "python" } else { "python3" };
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            let mut s1 = SliceRecord::planned("s1", "core", 1, vec![]);
            s1.checks.push(CheckSpec {
                id: "chk-1".into(),
                kind: CheckKind::Parity,
                command: vec![py.into(), "-c".into(), "print('ok')".into()],
                baseline_command: None,
                fixtures_dir: dir.path().to_string_lossy().into(),
                timeout_secs: 5,
                ui: None,
            });
            snap.slices.insert("s1".into(), s1);
            snap.slices
                .insert("s2".into(), SliceRecord::planned("s2", "core", 2, vec!["s1"]));
            Ok(())
        })
        .unwrap();

    assert_eq!(run(dir.path(), &["slice", "list", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            dir.path(),
            &[
                "claim",
                "add",
                "--id",
                "c1",
                "--slice",
                "s1",
                "--statement",
                "exact rule",
                "--status",
                "inferred",
                "--json"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--behavior",
                "rule",
                "--kind",
                "parity",
                "--claim",
                "c1",
                "--json"
            ]
        )
        .0,
        0
    );

    // Leaky spec.md must fail slice build with exit 1; clean spec.md passes.
    let spec_path = store.slice_dir("s1").unwrap().join("spec.md");
    fs::write(&spec_path, "See .recast/vault/raw.c").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 1);
    fs::write(&spec_path, "# Neutral spec\nComputes exact rule.").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);

    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "verify", "s1", "--json"]).0, 1); // inferred parity claim blocks verify
    assert_eq!(
        run(
            dir.path(),
            &["claim", "prove", "c1", "--evidence", "ev-1", "--json"]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["slice", "verify", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 0); // clear after_first_slice

    // Refuting proven claim reopens s1 and requires strategy on pause resume.
    assert_eq!(
        run(
            dir.path(),
            &[
                "claim",
                "refute",
                "c1",
                "--by-slice",
                "s2",
                "--evidence",
                "ev-1",
                "--reason",
                "counterexample",
                "--json"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 1);
    assert_eq!(
        run(
            dir.path(),
            &[
                "pause",
                "resume",
                "--strategy",
                "reopened-first",
                "--json"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            dir.path(),
            &["slice", "reopen", "s1", "--to", "study", "--json"]
        )
        .0,
        0
    );
}

#[test]
fn cli_global_flags_workspace_json_errors_and_check_trust_exit_codes() {
    let ws = TempDir::new().unwrap();
    let other_cwd = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();

    // Global --workspace and --json work both before and after subcommands.
    assert_eq!(
        run(
            other_cwd.path(),
            &[
                "--workspace",
                ws_str,
                "--json",
                "init",
                "--target",
                "app.exe",
                "--trust",
                "prompt",
                "--isolation",
                "legacy-port",
            ]
        )
        .0,
        0
    );

    let (code, status_out) = run(
        other_cwd.path(),
        &["status", "--workspace", ws_str, "--json"],
    );
    assert_eq!(code, 0);
    let status_json: Value = serde_json::from_str(&status_out).unwrap();
    assert!(status_json["project"].is_object());
    assert!(status_json["state"].is_object());
    assert!(status_json["slices"].is_array());
    assert!(status_json["ledger"]["claims_total"].is_number());
    assert!(status_json["studies"].is_array());

    // Pause status when not paused.
    let (code, pause_out) = run(ws.path(), &["pause", "status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_str::<Value>(&pause_out).unwrap()["paused"], false);

    // Domain error in --json mode emits structured JSON with exit 1.
    let (code, err_out) = run(ws.path(), &["slice", "show", "missing", "--json"]);
    assert_eq!(code, 1);
    let err_json: Value = serde_json::from_str(&err_out).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error_code"], "not_found");
    assert_eq!(err_json["exit_code"], 1);

    let py = if cfg!(windows) { "python" } else { "python3" };
    let store = StateStore::new(ws.path());
    fs::write(ws.path().join("baseline.golden"), "ok\n").unwrap();
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            let mut s1 = SliceRecord::planned("s1", "core", 1, vec![]);
            s1.checks.push(CheckSpec {
                id: "chk-prompt".into(),
                kind: CheckKind::Parity,
                command: vec![py.into(), "-c".into(), "import sys; sys.exit(0)".into()],
                baseline_command: Some(vec![py.into(), "-c".into(), "print('ok')".into()]),
                fixtures_dir: ".".into(),
                timeout_secs: 5,
                ui: None,
            });
            snap.slices.insert("s1".into(), s1);
            Ok(())
        })
        .unwrap();

    assert_eq!(run(ws.path(), &["slice", "start", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            ws.path(),
            &[
                "claim",
                "add",
                "--slice",
                "s1",
                "--statement",
                "auto-id claim",
                "--status",
                "inferred",
                "--json"
            ]
        )
        .0,
        0
    );

    // Auto-generated decision ID dec-1, plus second decision dec-2 while already in Decide.
    let (c, dec1) = run(
        ws.path(),
        &[
            "slice",
            "decide",
            "s1",
            "--behavior",
            "b1",
            "--kind",
            "parity",
            "--claim",
            "c-1",
            "--json",
        ],
    );
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<Value>(&dec1).unwrap()["decision"]["id"], "dec-1");

    let (c, dec2) = run(
        ws.path(),
        &[
            "slice",
            "decide",
            "s1",
            "--behavior",
            "b2",
            "--kind",
            "improve",
            "--json",
        ],
    );
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<Value>(&dec2).unwrap()["decision"]["id"], "dec-2");

    // Waive claim c-1 and verify slice show reports it.
    assert_eq!(
        run(
            ws.path(),
            &[
                "claim",
                "waive",
                "c-1",
                "--reason",
                "approved diff",
                "--approved-by",
                "reviewer",
                "--json"
            ]
        )
        .0,
        0
    );
    let (c, show_out) = run(ws.path(), &["slice", "show", "s1", "--json"]);
    assert_eq!(c, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&show_out).unwrap()["claims"][0]["status"],
        "waived"
    );

    assert_eq!(run(ws.path(), &["slice", "build", "s1", "--json"]).0, 0);

    // Without --confirm-target-exec under TrustLevel::Prompt, slice check exits 2 with trust_denied.
    let (c, deny_out) = run(ws.path(), &["slice", "check", "s1", "--json"]);
    assert_eq!(c, 2);
    let deny_json: Value = serde_json::from_str(&deny_out).unwrap();
    assert_eq!(deny_json["ok"], false);
    assert_eq!(deny_json["error_code"], "trust_denied");
    assert_eq!(deny_json["exit_code"], 2);
    assert_eq!(store.load_slice("s1").unwrap().consecutive_check_failures, 0);

    // With --confirm-target-exec, check passes.
    let (c, pass_out) = run(
        ws.path(),
        &["slice", "check", "s1", "--confirm-target-exec", "--json"],
    );
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<Value>(&pass_out).unwrap()["ok"], true);

    // Check command returning exit 2 (tool error) exits 2 and never increments consecutive_check_failures.
    store
        .mutate_atomically(|snap| {
            let s1 = snap.slices.get_mut("s1").unwrap();
            s1.checks[0].command = vec![py.into(), "-c".into(), "import sys; sys.exit(2)".into()];
            Ok(())
        })
        .unwrap();
    let (c, tool_out) = run(
        ws.path(),
        &["slice", "check", "s1", "--confirm-target-exec", "--json"],
    );
    assert_eq!(c, 2);
    assert_eq!(
        serde_json::from_str::<Value>(&tool_out).unwrap()["error_code"],
        "tool_error"
    );
    assert_eq!(store.load_slice("s1").unwrap().consecutive_check_failures, 0);

    // A baseline that changes between two runs is reported as baseline_unstable (exit 2).
    fs::write(ws.path().join("baseline.golden"), "stale\n").unwrap();
    fs::write(ws.path().join("counter.txt"), "0").unwrap();
    store
        .mutate_atomically(|snap| {
            let s1 = snap.slices.get_mut("s1").unwrap();
            s1.checks[0].baseline_command = Some(vec![
                py.into(),
                "-c".into(),
                "p='counter.txt'; n=int(open(p).read())+1; open(p,'w').write(str(n)); print(n)".into(),
            ]);
            Ok(())
        })
        .unwrap();
    let (c, unstable_out) = run(
        ws.path(),
        &["slice", "check", "s1", "--confirm-target-exec", "--json"],
    );
    assert_eq!(c, 2);
    assert_eq!(
        serde_json::from_str::<Value>(&unstable_out).unwrap()["error_code"],
        "baseline_unstable"
    );
    assert_eq!(store.load_slice("s1").unwrap().consecutive_check_failures, 0);
    fs::write(ws.path().join("baseline.golden"), "ok\n").unwrap();
    store
        .mutate_atomically(|snap| {
            let s1 = snap.slices.get_mut("s1").unwrap();
            s1.checks[0].baseline_command =
                Some(vec![py.into(), "-c".into(), "print('ok')".into()]);
            Ok(())
        })
        .unwrap();

    // Check command returning exit 1 (parity failure) exits 1, increments failures, and routes to Build.
    store
        .mutate_atomically(|snap| {
            let s1 = snap.slices.get_mut("s1").unwrap();
            s1.checks[0].command = vec![py.into(), "-c".into(), "import sys; sys.exit(1)".into()];
            Ok(())
        })
        .unwrap();
    let (c, fail_out) = run(
        ws.path(),
        &["slice", "check", "s1", "--confirm-target-exec", "--json"],
    );
    assert_eq!(c, 1);
    let fail_json: Value = serde_json::from_str(&fail_out).unwrap();
    assert_eq!(fail_json["error_code"], "parity_mismatch");
    assert_eq!(fail_json["routed_to"], "builder");
    let s1_after = store.load_slice("s1").unwrap();
    assert_eq!(s1_after.consecutive_check_failures, 1);
    assert_eq!(format!("{:?}", s1_after.status), "Build");

    // Explicit slice route to Analyst moves back to Study.
    let (c, route_out) = run(
        ws.path(),
        &[
            "slice",
            "route",
            "s1",
            "--to",
            "analyst",
            "--reason",
            "recheck",
            "--json",
        ],
    );
    assert_eq!(c, 0);
    assert_eq!(
        serde_json::from_str::<Value>(&route_out).unwrap()["slice"]["status"],
        "study"
    );
}

#[test]
fn cli_slice_check_add_and_project_ui_check_enforce_locks_and_run_real_checks() {
    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60] = 0x40;
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
    fs::write(dir.path().join("app.exe"), &pe).unwrap();

    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "desktop",
                "--subprofile",
                "desktop:native",
                "--json",
            ]
        )
        .0,
        0
    );

    let draft = dir.path().join("recon.json");
    fs::write(
        &draft,
        r#"{"schema_version":1,"slices":[{"id":"s1","group":"core","order":1,"depends_on":[]},{"id":"s2","group":"ui","order":2,"depends_on":["s1"]}]}"#,
    )
    .unwrap();
    assert_eq!(
        run(
            dir.path(),
            &["recon", "--input", draft.to_str().unwrap(), "--skip-bridges", "--json"]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 0);

    let ev_file = dir.path().join("vec.txt");
    fs::write(&ev_file, "golden vector").unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "evidence",
                "add",
                "--id",
                "ev-1",
                "--kind",
                "fixture",
                "--file",
                ev_file.to_str().unwrap(),
                "--summary",
                "golden",
                "--json",
            ]
        )
        .0,
        0
    );

    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            dir.path(),
            &[
                "claim",
                "add",
                "--id",
                "c1",
                "--slice",
                "s1",
                "--statement",
                "exact output",
                "--status",
                "proven",
                "--evidence",
                "ev-1",
                "--json",
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--behavior",
                "exact output",
                "--kind",
                "parity",
                "--claim",
                "c1",
                "--json",
            ]
        )
        .0,
        0
    );
    let store = StateStore::new(dir.path());
    fs::write(store.slice_dir("s1").unwrap().join("spec.md"), "# Clean\nExact output.\n").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);

    // Declare Parity Check via CLI using trailing `-- <command>`.
    let (c, add_out) = run(
        dir.path(),
        &[
            "slice",
            "check-add",
            "s1",
            "--id",
            "chk-1",
            "--kind",
            "parity",
            "--fixtures-dir",
            ".",
            "--json",
            "--",
            py,
            "-c",
            "import sys; sys.exit(0)",
        ],
    );
    assert_eq!(c, 0, "check-add failed: {add_out}");
    assert_eq!(
        serde_json::from_str::<Value>(&add_out).unwrap()["check"]["id"],
        "chk-1"
    );

    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "verify", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 0);

    // Refuting c1 reopens s1 with checks_locked: true.
    assert_eq!(
        run(
            dir.path(),
            &[
                "claim",
                "refute",
                "c1",
                "--by-slice",
                "s2",
                "--evidence",
                "ev-1",
                "--reason",
                "missed edge",
                "--json",
            ]
        )
        .0,
        0
    );
    assert_eq!(
        run(
            dir.path(),
            &["pause", "resume", "--strategy", "reopened-first", "--json"]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["slice", "reopen", "s1", "--to", "build", "--json"]).0, 0);

    // Overwriting locked check chk-1 must be blocked (exit 1), while adding a new chk-2 succeeds.
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "check-add",
                "s1",
                "--id",
                "chk-1",
                "--json",
                "--",
                py,
                "-c",
                "import sys; sys.exit(0)",
            ]
        )
        .0,
        1
    );
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "check-add",
                "s1",
                "--id",
                "chk-2",
                "--kind",
                "regression",
                "--json",
                "--",
                py,
                "-c",
                "import sys; sys.exit(0)",
            ]
        )
        .0,
        0
    );

    // Configure project ui_check_cmd and attach a UI check to s2 via CLI.
    let stub = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/stub_ui_check/stub_ui_check.py");
    let rubric = dir.path().join("rubric.json");
    fs::write(&rubric, r#"{"mode":"pass"}"#).unwrap();
    let (c, ui_cfg_out) = run(
        dir.path(),
        &[
            "project",
            "ui-check",
            "--timeout-secs",
            "10",
            "--json",
            "--",
            py,
            stub.to_str().unwrap(),
        ],
    );
    assert_eq!(c, 0, "project ui-check failed: {ui_cfg_out}");
    let (c, ui_add_out) = run(
        dir.path(),
        &[
            "slice",
            "check-add",
            "s2",
            "--id",
            "chk-ui",
            "--kind",
            "ui",
            "--baseline-image",
            "base.png",
            "--candidate-image",
            "cand.png",
            "--rubric",
            rubric.to_str().unwrap(),
            "--viewport",
            "1280x800",
            "--json",
        ],
    );
    assert_eq!(c, 0, "ui check-add failed: {ui_add_out}");
    assert_eq!(
        serde_json::from_str::<Value>(&ui_add_out).unwrap()["check"]["ui"]["viewport"]["width"],
        1280
    );
}

#[test]
fn cli_claim_add_requires_evidence_for_proven_and_rejects_direct_waived_or_refuted() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "desktop",
                "--json"
            ]
        )
        .0,
        0
    );
    let store = StateStore::new(dir.path());
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            snap.slices
                .insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);

    for (status, expected_msg_part) in [
        ("proven", "evidence"),
        ("waived", "claim waive"),
        ("refuted", "claim refute"),
    ] {
        let (code, out) = run(
            dir.path(),
            &[
                "claim",
                "add",
                "--slice",
                "s1",
                "--statement",
                "some statement",
                "--status",
                status,
                "--json",
            ],
        );
        assert_eq!(code, 1, "status {status} should exit 1, got stdout: {out}");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["error_code"], "gate_blocked");
        assert!(
            parsed["message"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains(expected_msg_part),
            "expected '{expected_msg_part}' in error message: {out}"
        );
    }
}

#[test]
fn cli_slice_decide_no_target_claim_advances_net_new_slice_and_blocks_without_flag() {
    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "desktop",
                "--json"
            ]
        )
        .0,
        0
    );
    let store = StateStore::new(dir.path());
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            let mut s1 = SliceRecord::planned("s1", "net-new", 1, vec![]);
            s1.checks.push(CheckSpec {
                id: "chk-1".into(),
                kind: CheckKind::Regression,
                command: vec![py.into(), "-c".into(), "print('ok')".into()],
                baseline_command: None,
                fixtures_dir: ".".into(),
                timeout_secs: 5,
                ui: None,
            });
            snap.slices.insert("s1".into(), s1);
            Ok(())
        })
        .unwrap();

    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);

    // Without --no-target-claim and zero claims, Study -> Decide must be blocked (exit 1).
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--behavior",
                "net-new improvement",
                "--kind",
                "improve",
                "--json",
            ]
        )
        .0,
        1
    );

    // --no-target-claim is rejected with --kind parity (exit 1).
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--behavior",
                "parity claim",
                "--kind",
                "parity",
                "--no-target-claim",
                "--json",
            ]
        )
        .0,
        1
    );

    // With --no-target-claim on improve, Study -> Decide succeeds and persists no_target_claim=true.
    let (code, dec_out) = run(
        dir.path(),
        &[
            "slice",
            "decide",
            "s1",
            "--behavior",
            "net-new improvement",
            "--kind",
            "improve",
            "--no-target-claim",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stdout: {dec_out}");
    let dec_json: Value = serde_json::from_str(&dec_out).unwrap();
    assert_eq!(dec_json["slice"]["no_target_claim"], true);
    assert_eq!(dec_json["slice"]["status"], "decide");

    fs::write(store.slice_dir("s1").unwrap().join("spec.md"), "# Net-new\nImprovement spec.").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "verify", "s1", "--json"]).0, 0);
}

#[test]
fn cli_rejects_unsafe_ids_with_exit2_path_traversal_across_all_subcommands() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "desktop",
                "--json"
            ]
        )
        .0,
        0
    );
    let ev_file = dir.path().join("ev.txt");
    fs::write(&ev_file, "payload").unwrap();

    let cases: Vec<Vec<&str>> = vec![
        vec!["slice", "show", "../escape", "--json"],
        vec!["slice", "start", "../escape", "--json"],
        vec!["slice", "start", "a/b", "--json"],
        vec!["slice", "decide", "../escape", "--behavior", "b", "--kind", "improve", "--json"],
        vec!["slice", "decide", "s1", "--id", "../bad", "--behavior", "b", "--kind", "improve", "--json"],
        vec!["slice", "decide", "s1", "--behavior", "b", "--kind", "parity", "--claim", "a/b", "--json"],
        vec!["slice", "build", "../escape", "--json"],
        vec!["slice", "check-add", "../escape", "--cmd", "echo", "--json"],
        vec!["slice", "check-add", "s1", "--id", "a/b", "--cmd", "echo", "--json"],
        vec!["slice", "check", "../escape", "--json"],
        vec!["slice", "verify", "../escape", "--json"],
        vec!["slice", "route", "../escape", "--to", "builder", "--reason", "r", "--json"],
        vec!["slice", "reopen", "../escape", "--to", "study", "--json"],
        vec!["claim", "add", "--slice", "../escape", "--statement", "x", "--json"],
        vec!["claim", "add", "--id", "a/b", "--slice", "s1", "--statement", "x", "--json"],
        vec!["claim", "add", "--slice", "s1", "--statement", "x", "--evidence", "../ev", "--json"],
        vec!["claim", "prove", "../escape", "--evidence", "ev-1", "--json"],
        vec!["claim", "prove", "c1", "--evidence", "a/b", "--json"],
        vec!["claim", "waive", "../escape", "--reason", "r", "--approved-by", "a", "--json"],
        vec!["claim", "refute", "../escape", "--by-slice", "s1", "--evidence", "ev-1", "--reason", "r", "--json"],
        vec!["claim", "refute", "c1", "--by-slice", "a/b", "--evidence", "ev-1", "--reason", "r", "--json"],
        vec!["claim", "refute", "c1", "--by-slice", "s1", "--evidence", "../ev", "--reason", "r", "--json"],
        vec![
            "evidence",
            "add",
            "--id",
            "../escape",
            "--kind",
            "trace",
            "--file",
            ev_file.to_str().unwrap(),
            "--summary",
            "s",
            "--json",
        ],
        vec![
            "evidence",
            "add",
            "--kind",
            "trace",
            "--file",
            ev_file.to_str().unwrap(),
            "--summary",
            "s",
            "--subdir",
            "a/b",
            "--json",
        ],
    ];

    for args in cases {
        let (code, out) = run(dir.path(), &args);
        assert_eq!(code, 2, "args {args:?} expected exit 2, got {code}: {out}");
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            parsed["error_code"], "path_traversal",
            "args {args:?} expected path_traversal, got {out}"
        );
    }
}

#[test]
fn cli_ui_check_defaults_timeout_to_120_and_surfaces_findings_in_human_output() {
    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    let stub = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures/stub_ui_check/stub_ui_check.py");
    let target = dir.path().join("app.bin");
    fs::write(&target, b"dummy").unwrap();

    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                target.to_str().unwrap(),
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "trusted",
                "--profile",
                "web",
                "--json"
            ]
        )
        .0,
        0
    );
    let draft = dir.path().join("recon-draft.json");
    fs::write(
        &draft,
        r#"{"slices":[{"id":"s1","title":"UI Screen","group":"g1","order":1}]}"#,
    )
    .unwrap();
    assert_eq!(
        run(
            dir.path(),
            &["recon", "--input", draft.to_str().unwrap(), "--skip-bridges", "--json"]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--behavior",
                "redesign UI",
                "--kind",
                "improve",
                "--no-target-claim",
                "--json"
            ]
        )
        .0,
        0
    );
    fs::create_dir_all(dir.path().join(".recast/slices/s1")).unwrap();
    fs::write(dir.path().join(".recast/slices/s1/spec.md"), "# UI Screen\n").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);

    // 1. Default project ui-check timeout is 120s.
    let (code, cfg_out) = run(
        dir.path(),
        &[
            "project",
            "ui-check",
            "--json",
            "--",
            py,
            stub.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "project ui-check failed: {cfg_out}");
    let cfg_json: Value = serde_json::from_str(&cfg_out).unwrap();
    assert_eq!(cfg_json["project"]["ui_check_cmd"]["timeout_secs"], 120);

    // 2. Register --kind ui with an optional capture command and verify mismatch findings appear in human output.
    let rubric = dir.path().join(".recast/slices/s1/rubric.json");
    fs::write(&rubric, r#"{"mode":"mismatch"}"#).unwrap();
    let (code, add_out) = run(
        dir.path(),
        &[
            "slice",
            "check-add",
            "s1",
            "--id",
            "chk-ui",
            "--kind",
            "ui",
            "--baseline-image",
            "base.png",
            "--candidate-image",
            "cand.png",
            "--rubric",
            rubric.to_str().unwrap(),
            "--viewport",
            "1280x800",
            "--json",
            "--",
            py,
            "-c",
            "from pathlib import Path; Path('cand.png').write_text('captured', encoding='utf-8')",
        ],
    );
    assert_eq!(code, 0, "slice check-add failed: {add_out}");

    let (code, _, mismatch_human) = run_full(dir.path(), &["slice", "check", "s1"]);
    assert_eq!(code, 1, "expected mismatch exit 1: {mismatch_human}");
    assert!(dir.path().join("cand.png").is_file(), "capture command should have created cand.png");
    assert!(
        mismatch_human.contains("[ui:chk-ui] stub ui check mismatch"),
        "expected UI summary in human output: {mismatch_human}"
    );
    assert!(
        mismatch_human.contains("ui-mismatch-1 (error): region=main; expected=baseline; actual=candidate; hint=align layout"),
        "expected structured UI finding in human output: {mismatch_human}"
    );

    // 3. Tool error (exit 2) surfaces stderr details in human output and leaves failure count unchanged.
    fs::write(&rubric, r#"{"mode":"error"}"#).unwrap();
    let (code, _, err_human) = run_full(dir.path(), &["slice", "check", "s1"]);
    assert_eq!(code, 2, "expected tool error exit 2: {err_human}");
    assert!(
        err_human.contains("[chk-ui] stub ui check simulated runtime error"),
        "expected tool stderr in human output: {err_human}"
    );
    let (code, show_out) = run(dir.path(), &["slice", "show", "s1", "--json"]);
    assert_eq!(code, 0);
    let show_json: Value = serde_json::from_str(&show_out).unwrap();
    assert_eq!(
        show_json["slice"]["consecutive_check_failures"], 1,
        "exit 2 must not increment consecutive_check_failures"
    );
}

#[test]
fn cli_project_ui_check_lucy_resolves_look_compare_and_errors_when_missing() {
    let dir = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let target = dir.path().join("app.bin");
    fs::write(&target, b"dummy").unwrap();

    let run_with_home = |args: &[&str]| -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_recast"))
            .current_dir(dir.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env_remove("RECAST_LUCY_DIR")
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into(),
        )
    };

    assert_eq!(
        run_with_home(&[
            "init",
            "--target",
            target.to_str().unwrap(),
            "--kind",
            "binary",
            "--mode",
            "migration",
            "--isolation",
            "clean-room",
            "--trust",
            "trusted",
            "--profile",
            "web",
            "--json"
        ])
        .0,
        0
    );

    // Without Lucy installed, --lucy exits 2 with a helpful message.
    let (code, err_out) = run_with_home(&["project", "ui-check", "--lucy", "--json"]);
    assert_eq!(code, 2, "expected exit 2 without Lucy: {err_out}");
    assert!(err_out.contains("recast setup --install-lucy"), "got: {err_out}");

    // With Lucy present at ~/.recast/lucy, --lucy configures node + look-compare.mjs + extra args.
    let lucy_dir = home.path().join(".recast/lucy");
    fs::create_dir_all(lucy_dir.join("skills/using-lucy")).unwrap();
    fs::write(lucy_dir.join("skills/using-lucy/SKILL.md"), "# using-lucy\n").unwrap();
    fs::create_dir_all(lucy_dir.join("skills/look/scripts")).unwrap();
    let look_compare = lucy_dir.join("skills/look/scripts/look-compare.mjs");
    fs::write(&look_compare, "// stub\n").unwrap();

    let (code, ok_out) = run_with_home(&[
        "project",
        "ui-check",
        "--lucy",
        "--json",
        "--",
        "--judge",
        "claude",
        "--model",
        "sonnet",
    ]);
    assert_eq!(code, 0, "expected exit 0 with Lucy: {ok_out}");
    let parsed: Value = serde_json::from_str(&ok_out).unwrap();
    let cmd = parsed["project"]["ui_check_cmd"]["command"]
        .as_array()
        .unwrap();
    assert_eq!(cmd[0], "node");
    assert_eq!(
        std::path::Path::new(cmd[1].as_str().unwrap()),
        look_compare.as_path()
    );
    assert_eq!(cmd[2], "--judge");
    assert_eq!(cmd[3], "claude");
    assert_eq!(cmd[4], "--model");
    assert_eq!(cmd[5], "sonnet");
    assert_eq!(parsed["project"]["ui_check_cmd"]["timeout_secs"], 120);
}


#[test]
fn recon_triage_only_reports_binding_without_committing_state() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "https://app.example.invalid",
                "--kind",
                "web",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "sandbox-only",
                "--json",
            ]
        )
        .0,
        0
    );

    let (c, out, err) = run_full(dir.path(), &["recon", "--triage-only", "--json"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["triage"]["subprofile"], "web");
    assert_eq!(parsed["binding"]["profile"], "web");
    assert_eq!(parsed["binding"]["subprofile"], "web");
    assert_eq!(parsed["binding"]["auto_bound"], true);

    // Nothing is committed: no recon report, no pause, project stays generic.
    assert!(!dir.path().join(".recast").join("recon.json").exists());
    let (_, st) = run(dir.path(), &["status", "--json"]);
    let st: Value = serde_json::from_str(&st).unwrap();
    assert_eq!(st["state"]["recon_completed"], false);
    assert!(st["state"]["pause"].is_null());
    assert_eq!(st["project"]["subprofile"], "generic");

    // Triage-only and --input are mutually exclusive.
    let draft = dir.path().join("draft.json");
    fs::write(&draft, r#"{"schema_version":1}"#).unwrap();
    let (c, _, _) = run_full(
        dir.path(),
        &["recon", "--triage-only", "--input", draft.to_str().unwrap()],
    );
    assert_eq!(c, 2);

    // The real Recon still runs afterwards and binds the same Subprofile.
    let (c, out, err) = run_full(dir.path(), &["recon", "--skip-bridges", "--json"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["recon"]["triage"]["subprofile"], "web");
}

#[test]
fn cli_slice_redecide_and_decide_redecide_flag_amend_decisions_from_check() {
    let dir = TempDir::new().unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60] = 0x40;
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes());
    fs::write(dir.path().join("app.exe"), &pe).unwrap();
    assert_eq!(
        run(
            dir.path(),
            &[
                "init",
                "--target",
                "app.exe",
                "--kind",
                "binary",
                "--mode",
                "migration",
                "--isolation",
                "clean-room",
                "--trust",
                "sandbox-only",
                "--profile",
                "desktop",
                "--json"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["recon", "--skip-bridges", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["pause", "resume", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "decide",
                "s1",
                "--id",
                "dec-1",
                "--behavior",
                "initial behavior",
                "--kind",
                "improve",
                "--no-target-claim",
                "--json"
            ]
        )
        .0,
        0
    );
    fs::create_dir_all(dir.path().join(".recast/slices/s1")).unwrap();
    fs::write(dir.path().join(".recast/slices/s1/spec.md"), "# Clean spec\n").unwrap();
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
    assert_eq!(
        run(
            dir.path(),
            &[
                "slice",
                "check-add",
                "s1",
                "--id",
                "chk-1",
                "--json",
                "--",
                py,
                "-c",
                "import sys; sys.exit(0)"
            ]
        )
        .0,
        0
    );
    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);

    // Without --redecide, `slice decide` in Check fails with exit 1 and hints at redecide.
    let (c, err_out) = run(
        dir.path(),
        &[
            "slice",
            "decide",
            "s1",
            "--id",
            "dec-1",
            "--behavior",
            "amended",
            "--kind",
            "drop",
            "--json",
        ],
    );
    assert_eq!(c, 1);
    assert!(err_out.contains("redecide"), "expected redecide hint: {err_out}");

    // With --redecide, `slice decide` transitions Check -> Decide and updates dec-1 atomically.
    let (c, dec_out) = run(
        dir.path(),
        &[
            "slice",
            "decide",
            "s1",
            "--redecide",
            "--id",
            "dec-1",
            "--behavior",
            "amended behavior",
            "--kind",
            "drop",
            "--json",
        ],
    );
    assert_eq!(c, 0, "stdout: {dec_out}");
    let dec_json: Value = serde_json::from_str(&dec_out).unwrap();
    assert_eq!(dec_json["slice"]["status"], "decide");
    assert_eq!(dec_json["decision"]["kind"], "drop");

    // Build -> Check, then explicit `slice redecide s1` also returns Check -> Decide.
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);
    let (c, redec_out) = run(dir.path(), &["slice", "redecide", "s1", "--json"]);
    assert_eq!(c, 0, "stdout: {redec_out}");
    let redec_json: Value = serde_json::from_str(&redec_out).unwrap();
    assert_eq!(redec_json["slice"]["status"], "decide");
    assert_eq!(run(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "check", "s1", "--json"]).0, 0);
    assert_eq!(run(dir.path(), &["slice", "verify", "s1", "--json"]).0, 0);
}
