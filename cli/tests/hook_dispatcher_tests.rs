use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

use recast::hook_dispatcher::{canonical_state_hash, dispatch_session_start, dispatch_stop, HostKind};
use recast::schema::ledger::{Claim, ClaimStatus};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::slice::{SliceRecord, SliceStatus};
use recast::schema::state::{ActiveRun, PauseKind, PauseState, StopSessionEntry};
use recast::schema::study::{StudyRecord, StudyStatus};
use recast::schema::SCHEMA_VERSION;
use recast::state_store::{StateStore, WorkspaceSnapshot};

fn init_ws(dir: &TempDir, mode: ProjectMode) -> StateStore {
    let store = StateStore::new(dir.path());
    store
        .init_workspace(ProjectConfig::new(
            mode,
            IsolationMode::CleanRoom,
            TrustLevel::Trusted,
            "desktop",
            "desktop:native",
            "binary",
            "app.exe",
        ))
        .unwrap();
    store
}

fn run_hook_cli(cwd: &std::path::Path, args: &[&str], stdin_payload: &str) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn empty_outside_workspace_and_host_dialects_and_study_dormancy() {
    let empty = TempDir::new().unwrap();
    let ep = serde_json::json!({"cwd": empty.path()}).to_string();
    for h in [
        HostKind::Claude,
        HostKind::Codex,
        HostKind::OpenCode,
        HostKind::Antigravity,
    ] {
        assert_eq!(dispatch_session_start(h, &ep, empty.path()), "");
        assert_eq!(dispatch_stop(h, &ep, empty.path()), "");
    }

    // Study workspace: dormant until an active study exists; Stop never blocks.
    let sdir = TempDir::new().unwrap();
    let sstore = init_ws(&sdir, ProjectMode::Study);
    let sp = serde_json::json!({"cwd": sdir.path(), "session_id": "s1"}).to_string();
    assert_eq!(dispatch_session_start(HostKind::Claude, &sp, sdir.path()), "");
    sstore
        .save_study(&StudyRecord {
            schema_version: SCHEMA_VERSION,
            id: "st-1".into(),
            target: "a.dll".into(),
            status: StudyStatus::Active,
            evidence_ids: vec![],
            summary: "s".into(),
            started_at: "2026-12-08T00:00:00Z".into(),
            finished_at: None,
        })
        .unwrap();
    let agy: Value = serde_json::from_str(&dispatch_session_start(
        HostKind::Antigravity,
        &sp,
        sdir.path(),
    ))
    .unwrap();
    assert!(agy["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap()
        .contains("<RECAST-STATE>"));
    assert_eq!(dispatch_stop(HostKind::Antigravity, &sp, sdir.path()), "");

    // Migration workspace with open active_run: block vs continue, non-NO_TOOL_CALL allow, pause allow.
    let mdir = TempDir::new().unwrap();
    let mstore = init_ws(&mdir, ProjectMode::Migration);
    mstore
        .mutate_atomically(|snap| {
            snap.state.active_run = Some(ActiveRun {
                run_id: "r1".into(),
                active_slice_id: Some("s1".into()),
                phase: "build".into(),
                started_at: "2026-12-08T00:00:00Z".into(),
            });
            Ok(())
        })
        .unwrap();
    let mp = serde_json::json!({
        "cwd": mdir.path(),
        "session_id": "s1",
        "conversationId": "s1",
        "terminationReason": "NO_TOOL_CALL"
    })
    .to_string();
    assert_eq!(
        serde_json::from_str::<Value>(&dispatch_stop(HostKind::Claude, &mp, mdir.path())).unwrap()
            ["decision"],
        "block"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&dispatch_stop(HostKind::Antigravity, &mp, mdir.path()))
            .unwrap()["decision"],
        "continue"
    );
    assert_eq!(dispatch_stop(HostKind::OpenCode, &mp, mdir.path()), "");

    let canceled = serde_json::json!({
        "cwd": mdir.path(),
        "conversationId": "s1",
        "terminationReason": "USER_CANCELED"
    })
    .to_string();
    assert_eq!(
        dispatch_stop(HostKind::Antigravity, &canceled, mdir.path()),
        ""
    );

    mstore
        .mutate_atomically(|snap| {
            snap.state.pause = Some(PauseState {
                kind: PauseKind::Milestone,
                reason_code: "after_recon".into(),
                message: "review".into(),
                affected_slices: vec![],
                created_at: "2026-12-08T00:00:00Z".into(),
            });
            Ok(())
        })
        .unwrap();
    assert_eq!(dispatch_stop(HostKind::Claude, &mp, mdir.path()), "");
}

#[test]
fn six_block_loop_guard_ignores_timestamps_and_fails_open_on_corrupt_inputs() {
    let dir = TempDir::new().unwrap();
    let store = init_ws(&dir, ProjectMode::Migration);
    store
        .mutate_atomically(|snap| {
            snap.state.active_run = Some(ActiveRun {
                run_id: "r1".into(),
                active_slice_id: Some("s1".into()),
                phase: "study".into(),
                started_at: "2026-12-08T00:00:00Z".into(),
            });
            Ok(())
        })
        .unwrap();
    let p = serde_json::json!({"cwd": dir.path(), "session_id": "sess-1"}).to_string();

    for i in 1..=6 {
        store
            .mutate_atomically(|snap| {
                snap.state.active_run.as_mut().unwrap().started_at =
                    format!("2026-12-08T00:00:0{i}Z");
                Ok(())
            })
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&dispatch_stop(HostKind::Claude, &p, dir.path()))
                .unwrap()["decision"],
            "block"
        );
    }
    assert!(!dispatch_stop(HostKind::Claude, &p, dir.path()).contains("\"decision\":\"block\""));
    assert_eq!(dispatch_stop(HostKind::Claude, "{bad", dir.path()), "");
    fs::write(store.recast_dir().join("state.json"), "{corrupt").unwrap();
    assert_eq!(dispatch_stop(HostKind::Claude, &p, dir.path()), "");
}

#[test]
fn cli_hook_subcommands_handle_stdin_stdout_and_always_exit_zero() {
    // Outside a workspace: empty stdout (no trailing newline) and exit 0.
    let empty = TempDir::new().unwrap();
    let (code, out) = run_hook_cli(
        empty.path(),
        &["hook", "session-start", "--host", "claude"],
        &serde_json::json!({"cwd": empty.path()}).to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out, "");

    // Inside migration workspace with active_run: Claude session-start injects, Antigravity stop continues.
    let dir = TempDir::new().unwrap();
    let store = init_ws(&dir, ProjectMode::Migration);
    store
        .mutate_atomically(|snap| {
            snap.state.active_run = Some(ActiveRun {
                run_id: "r1".into(),
                active_slice_id: Some("s1".into()),
                phase: "build".into(),
                started_at: "2026-12-08T00:00:00Z".into(),
            });
            Ok(())
        })
        .unwrap();

    let (code, out) = run_hook_cli(
        dir.path(),
        &["hook", "session-start", "--host", "claude"],
        &serde_json::json!({"cwd": dir.path()}).to_string(),
    );
    assert_eq!(code, 0);
    let start_json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        start_json["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    assert!(start_json["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .contains("<RECAST-STATE>"));

    let (code, out) = run_hook_cli(
        dir.path(),
        &["hook", "stop", "--host", "antigravity"],
        &serde_json::json!({
            "cwd": dir.path(),
            "conversationId": "agy-1",
            "terminationReason": "NO_TOOL_CALL"
        })
        .to_string(),
    );
    assert_eq!(code, 0);
    let stop_json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(stop_json["decision"], "continue");

    // Malformed stdin and corrupt workspace files still produce empty stdout and exit 0.
    let (code, out) = run_hook_cli(
        dir.path(),
        &["hook", "stop", "--host", "antigravity"],
        "{not-json",
    );
    assert_eq!(code, 0);
    assert_eq!(out, "");

    fs::write(store.recast_dir().join("state.json"), "{corrupt").unwrap();
    let (code, out) = run_hook_cli(
        dir.path(),
        &["hook", "session-start", "--host", "claude"],
        &serde_json::json!({"cwd": dir.path()}).to_string(),
    );
    assert_eq!(code, 0);
    assert_eq!(out, "");
}

#[test]
fn loop_guard_resets_on_state_change_caps_64_sessions_and_host_fallbacks() {
    let dir = TempDir::new().unwrap();
    let store = init_ws(&dir, ProjectMode::Migration);
    store
        .mutate_atomically(|snap| {
            snap.state.active_run = Some(ActiveRun {
                run_id: "r1".into(),
                active_slice_id: Some("s1".into()),
                phase: "study".into(),
                started_at: "2026-12-08T00:00:00Z".into(),
            });
            snap.slices
                .insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            snap.ledger
                .claims
                .push(Claim::new("c2", "s1", "b", ClaimStatus::Unknown));
            snap.ledger
                .claims
                .push(Claim::new("c1", "s1", "a", ClaimStatus::Proven));
            for i in 0..65 {
                snap.state.stop_guard.sessions.insert(
                    format!("old-{i:02}"),
                    StopSessionEntry {
                        state_hash: "deadbeef".into(),
                        block_count: 1,
                        updated_at: format!("2026-12-08T00:00:{i:02}Z"),
                    },
                );
            }
            Ok(())
        })
        .unwrap();

    // Canonical state hash is 24 hex chars and invariant to claim ordering.
    let snap_a = WorkspaceSnapshot {
        project: store.load_project().unwrap(),
        ledger: store.load_ledger().unwrap(),
        state: store.load_state().unwrap(),
        slices: store.load_all_slices().unwrap(),
        recon: store.load_recon().unwrap(),
    };
    let mut snap_b = snap_a.clone();
    snap_b.ledger.claims.reverse();
    let h_a = canonical_state_hash(&snap_a);
    let h_b = canonical_state_hash(&snap_b);
    assert_eq!(h_a.len(), 24);
    assert!(h_a.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(h_a, h_b);

    // Antigravity non-NO_TOOL_CALL does not touch stop_guard or evict sessions.
    let cancel_payload = serde_json::json!({
        "workspacePaths": [dir.path()],
        "sessionId": "agy-cancel",
        "terminationReason": "ABORTED"
    })
    .to_string();
    assert_eq!(
        dispatch_stop(HostKind::Antigravity, &cancel_payload, dir.path()),
        ""
    );
    assert!(!store
        .load_state()
        .unwrap()
        .stop_guard
        .sessions
        .contains_key("agy-cancel"));

    // Codex and OpenCode SessionStart wire formats, using workspacePaths[0] and sessionId.
    let ws_payload = serde_json::json!({
        "workspacePaths": [dir.path()],
        "sessionId": "codex-1"
    })
    .to_string();
    let codex_start: Value =
        serde_json::from_str(&dispatch_session_start(HostKind::Codex, &ws_payload, dir.path()))
            .unwrap();
    assert_eq!(
        codex_start["hookSpecificOutput"]["hookEventName"],
        "SessionStart"
    );
    let opencode_start: Value = serde_json::from_str(&dispatch_session_start(
        HostKind::OpenCode,
        &ws_payload,
        dir.path(),
    ))
    .unwrap();
    assert!(opencode_start["context"]
        .as_str()
        .unwrap()
        .contains("<RECAST-STATE>"));

    // Triggering stop for "fresh-sess" evicts oldest entries down to 64.
    let agy_payload = serde_json::json!({
        "workspacePaths": [dir.path()],
        "conversationId": "fresh-sess",
        "terminationReason": "NO_TOOL_CALL"
    })
    .to_string();
    for _ in 0..6 {
        let resp: Value =
            serde_json::from_str(&dispatch_stop(HostKind::Antigravity, &agy_payload, dir.path()))
                .unwrap();
        assert_eq!(resp["decision"], "continue");
    }
    let state_after_6 = store.load_state().unwrap();
    assert_eq!(state_after_6.stop_guard.sessions.len(), 64);
    assert!(!state_after_6.stop_guard.sessions.contains_key("old-00"));
    assert!(!state_after_6.stop_guard.sessions.contains_key("old-01"));
    assert_eq!(
        state_after_6.stop_guard.sessions["fresh-sess"].block_count,
        6
    );

    // 7th block releases without decision=block or decision=continue.
    let release = dispatch_stop(HostKind::Antigravity, &agy_payload, dir.path());
    assert!(!release.contains("\"decision\":\"block\""));
    assert!(!release.contains("\"decision\":\"continue\""));

    // Changing meaningful state resets block_count to 1.
    store
        .mutate_atomically(|snap| {
            snap.slices.get_mut("s1").unwrap().status = SliceStatus::Decide;
            snap.state.active_run.as_mut().unwrap().phase = "decide".into();
            Ok(())
        })
        .unwrap();
    let after_change: Value =
        serde_json::from_str(&dispatch_stop(HostKind::Antigravity, &agy_payload, dir.path()))
            .unwrap();
    assert_eq!(after_change["decision"], "continue");
    assert_eq!(
        store.load_state().unwrap().stop_guard.sessions["fresh-sess"].block_count,
        1
    );
}

