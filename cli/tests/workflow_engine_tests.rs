use std::collections::BTreeMap;
use recast::error::RecastError;
use recast::schema::ledger::{Claim, ClaimStatus, Evidence, Ledger};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::slice::{Decision, DecisionKind, RouteTarget, SliceRecord, SliceStatus};
use recast::schema::state::{PauseKind, ResumeStrategy, RuntimeState};
use recast::workflow_engine::*;

const NOW: &str = "2026-12-08T00:00:00Z";

fn fixture() -> (ProjectConfig, Ledger, RuntimeState, BTreeMap<String, SliceRecord>) {
    let proj = ProjectConfig::new(ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::Trusted, "desktop", "desktop:native", "binary", "app.exe");
    let mut ledger = Ledger::empty();
    ledger.evidence.push(Evidence { id: "ev-1".into(), kind: "vec".into(), vault_path: ".recast/vault/v.json".into(), sha256: "a".repeat(64), summary: "v".into(), created_at: NOW.into() });
    (proj, ledger, RuntimeState::initial(), BTreeMap::new())
}

#[test]
fn enforces_recon_pause_parity_gates_and_milestones() {
    let (proj, mut ledger, mut state, mut slices) = fixture();
    start_recon(&mut state, "run-1", NOW).unwrap();
    complete_recon(&proj, &mut state, &mut slices, vec![
        SliceRecord::planned("s1", "core", 1, vec![]),
        SliceRecord::planned("s2", "core", 2, vec!["s1"]),
    ], NOW).unwrap();
    assert_eq!(state.pause.as_ref().unwrap().reason_code, "after_recon");
    assert!(matches!(advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW), Err(RecastError::Paused { .. })));
    resolve_pause(&mut state, &mut slices, None).unwrap();

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    assert!(matches!(advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW), Err(RecastError::GateBlocked { .. })));

    add_claim(&mut ledger, &slices, Claim::new("c1", "s1", "PPK MAC", ClaimStatus::Unknown)).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(&mut slices, "s1", Decision { id: "d1".into(), behavior: "MAC".into(), kind: DecisionKind::Parity, claim_ids: vec!["c1".into()], notes: String::new() }).unwrap();
    assert!(matches!(advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW), Err(RecastError::GateBlocked { .. })));

    ledger.claims[0].status = ClaimStatus::Inferred;
    assert!(matches!(advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("See .recast/vault/x.c"), NOW), Err(RecastError::LintFailed { .. })));
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();
    assert!(matches!(advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW), Err(RecastError::GateBlocked { .. })));

    prove_claim(&mut ledger, "c1", vec!["ev-1".into()]).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW).unwrap();
    assert!(slices["s1"].checks_locked && state.first_slice_verified);
    assert_eq!(state.pause.as_ref().unwrap().reason_code, "after_first_slice");
    resolve_pause(&mut state, &mut slices, None).unwrap();

    // Second slice completes group "core" with a waived parity claim -> fires group_boundary.
    add_claim(&mut ledger, &slices, Claim::new("c2", "s2", "edge", ClaimStatus::Inferred)).unwrap();
    waive_claim(&mut ledger, "c2", "owner approved".into(), "adnan".into(), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Study, None, NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(&mut slices, "s2", Decision { id: "d2".into(), behavior: "edge".into(), kind: DecisionKind::Parity, claim_ids: vec!["c2".into()], notes: String::new() }).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Check, None, NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Verified, None, NOW).unwrap();
    assert_eq!(state.pause.as_ref().unwrap().reason_code, "group_boundary");
}

#[test]
fn transitive_refutation_reopens_verified_slices_and_reverify_skips_first_slice_milestone() {
    let (proj, mut ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    state.first_slice_verified = true;
    for mut s in [
        SliceRecord::planned("s1", "g1", 1, vec![]),
        SliceRecord::planned("s2", "g1", 2, vec!["s1"]),
        SliceRecord::planned("s3", "g2", 3, vec!["s2"]),
        SliceRecord::planned("s4", "g2", 4, vec!["s3"]),
    ] {
        if s.id != "s4" { s.status = SliceStatus::Verified; s.checks_locked = true; }
        slices.insert(s.id.clone(), s);
    }
    ledger.claims.push(Claim::new("c1", "s1", "rule", ClaimStatus::Proven));

    let reopened = refute_claim(&mut ledger, &mut state, &mut slices, "c1", "s4", "ev-1", "bad".into(), NOW).unwrap();
    assert_eq!(reopened, vec!["s1", "s2", "s3"]);
    assert_eq!(slices["s4"].status, SliceStatus::Planned);
    assert!(slices["s1"].checks_locked && slices["s2"].checks_locked && slices["s3"].checks_locked);
    assert_eq!(state.pause.as_ref().unwrap().kind, PauseKind::Escalation);
    assert_eq!(state.pause.as_ref().unwrap().reason_code, "claim_refuted");
    assert!(resolve_pause(&mut state, &mut slices, None).is_err());
    resolve_pause(&mut state, &mut slices, Some(ResumeStrategy::ReopenedFirst)).unwrap();

    // Re-verifying reopened s1 (while s2 is still reopened) must not re-fire after_first_slice or group_boundary.
    reopen_slice(&mut state, &mut slices, "s1", SliceStatus::Study, NOW).unwrap();
    let mut c1b = Claim::new("c1b", "s1", "fixed rule", ClaimStatus::Proven);
    c1b.evidence_ids.push("ev-1".into());
    add_claim(&mut ledger, &slices, c1b).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(&mut slices, "s1", Decision { id: "d1b".into(), behavior: "rule".into(), kind: DecisionKind::Parity, claim_ids: vec!["c1b".into()], notes: String::new() }).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW).unwrap();
    assert!(state.pause.is_none());
}

#[test]
fn escalation_triggers_on_fourth_exit1_and_exit2_never_increments() {
    let (_, _, mut state, mut slices) = fixture();
    let mut s = SliceRecord::planned("s1", "g1", 1, vec![]);
    s.status = SliceStatus::Check;
    slices.insert("s1".into(), s);

    assert!(record_check_result(&mut state, &mut slices, "s1", &CheckOutcome { exit_code: 2, baseline_drifted: false, summary: "err".into() }, NOW).is_err());
    assert_eq!(slices["s1"].consecutive_check_failures, 0);

    let r1 = record_check_result(&mut state, &mut slices, "s1", &CheckOutcome { exit_code: 1, baseline_drifted: true, summary: "drift".into() }, NOW).unwrap();
    assert_eq!((r1, slices["s1"].status), (Some(RouteTarget::Analyst), SliceStatus::Study));
    for expected in 2..=4 {
        slices.get_mut("s1").unwrap().status = SliceStatus::Check;
        let r = record_check_result(&mut state, &mut slices, "s1", &CheckOutcome { exit_code: 1, baseline_drifted: false, summary: "fail".into() }, NOW).unwrap();
        assert_eq!((r, slices["s1"].consecutive_check_failures), (Some(RouteTarget::Builder), expected));
        assert_eq!(state.pause.is_some(), expected > 3);
    }
    assert_eq!(state.pause.as_ref().unwrap().reason_code, "check_failures_exceeded");
    resolve_pause(&mut state, &mut slices, None).unwrap();
    assert_eq!(slices["s1"].consecutive_check_failures, 0);
}

#[test]
fn claim_validation_legacy_port_bypass_and_check_reset() {
    let (mut proj, mut ledger, mut state, mut slices) = fixture();
    proj.isolation_mode = IsolationMode::LegacyPort;
    proj.milestones.after_recon = false;
    complete_recon(&proj, &mut state, &mut slices, vec![
        SliceRecord::planned("s1", "core", 1, vec![]),
        SliceRecord::planned("s2", "core", 2, vec!["s1"]),
    ], NOW).unwrap();
    assert!(state.pause.is_none());

    // Dependency gate blocks s2 until s1 is verified.
    assert!(matches!(
        advance_slice(&proj, &ledger, &mut state, &mut slices, "s2", SliceStatus::Study, None, NOW),
        Err(RecastError::GateBlocked { .. })
    ));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    add_claim(&mut ledger, &slices, Claim::new("c1", "s1", "rule", ClaimStatus::Inferred)).unwrap();

    // prove_claim rejects empty or missing evidence; waive_claim rejects blank reason/approver.
    assert!(matches!(prove_claim(&mut ledger, "c1", vec![]), Err(RecastError::GateBlocked { .. })));
    assert!(matches!(prove_claim(&mut ledger, "c1", vec!["ev-missing".into()]), Err(RecastError::NotFound { .. })));
    assert!(matches!(waive_claim(&mut ledger, "c1", "   ".into(), "adnan".into(), NOW), Err(RecastError::GateBlocked { .. })));
    assert!(matches!(waive_claim(&mut ledger, "c1", "valid".into(), "".into(), NOW), Err(RecastError::GateBlocked { .. })));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(&mut slices, "s1", Decision { id: "d1".into(), behavior: "b".into(), kind: DecisionKind::Parity, claim_ids: vec!["c1".into()], notes: String::new() }).unwrap();

    // LegacyPort bypasses clean-room spec lint even with Vault paths and decompiler tokens (or None).
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("See .recast/vault/raw.c FUN_00401234"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();

    // Exit 1 increments failures (blocking Verified), then exit 0 resets counter to 0.
    record_check_result(&mut state, &mut slices, "s1", &CheckOutcome { exit_code: 1, baseline_drifted: false, summary: "mismatch".into() }, NOW).unwrap();
    assert_eq!(slices["s1"].consecutive_check_failures, 1);
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();
    assert!(matches!(
        advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW),
        Err(RecastError::GateBlocked { .. })
    ));
    let pass = record_check_result(&mut state, &mut slices, "s1", &CheckOutcome { exit_code: 0, baseline_drifted: false, summary: "ok".into() }, NOW).unwrap();
    assert_eq!(pass, None);
    assert_eq!(slices["s1"].consecutive_check_failures, 0);
}

#[test]
fn reopen_targets_route_slice_and_finish_active_strategy() {
    let (_, mut ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    for (id, deps) in [("s1", vec![]), ("s2", vec!["s1"]), ("s3", vec!["s1"]), ("s4", vec![])] {
        let mut s = SliceRecord::planned(id, "g1", 1, deps);
        s.status = if id == "s4" { SliceStatus::Build } else { SliceStatus::Verified };
        s.checks_locked = id != "s4";
        slices.insert(id.into(), s);
    }
    state.active_run = Some(recast::schema::state::ActiveRun {
        run_id: "r1".into(),
        active_slice_id: Some("s4".into()),
        phase: "build".into(),
        started_at: NOW.into(),
    });
    ledger.claims.push(Claim::new("c1", "s1", "r1", ClaimStatus::Proven));

    // Refute c1 -> FinishActive preserves active_slice_id "s4".
    refute_claim(&mut ledger, &mut state, &mut slices, "c1", "s4", "ev-1", "drift".into(), NOW).unwrap();
    resolve_pause(&mut state, &mut slices, Some(ResumeStrategy::FinishActive)).unwrap();
    assert_eq!(state.active_run.as_ref().unwrap().active_slice_id.as_deref(), Some("s4"));

    // Reopen allows Study, Decide, Build (keeping checks_locked), and rejects Verified.
    reopen_slice(&mut state, &mut slices, "s1", SliceStatus::Study, NOW).unwrap();
    reopen_slice(&mut state, &mut slices, "s2", SliceStatus::Decide, NOW).unwrap();
    reopen_slice(&mut state, &mut slices, "s3", SliceStatus::Build, NOW).unwrap();
    assert!(slices["s1"].checks_locked && slices["s2"].checks_locked && slices["s3"].checks_locked);
    assert!(matches!(
        reopen_slice(&mut state, &mut slices, "s3", SliceStatus::Verified, NOW),
        Err(RecastError::InvalidTransition { .. })
    ));

    // route_slice moves active slice to Study/Build and records last_route.
    route_slice(&mut slices, "s4", RouteTarget::Analyst, "need trace".into(), NOW).unwrap();
    assert_eq!(slices["s4"].status, SliceStatus::Study);
    assert_eq!(slices["s4"].last_route.as_ref().unwrap().target, RouteTarget::Analyst);
}

#[test]
fn parity_decision_rejects_empty_claim_ids_at_record_build_and_verify() {
    let (proj, mut ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    slices.insert("s1".into(), SliceRecord::planned("s1", "g1", 1, vec![]));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    add_claim(&mut ledger, &slices, Claim::new("c1", "s1", "rule", ClaimStatus::Proven)).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();

    let empty_parity = Decision {
        id: "d-empty".into(),
        behavior: "exact rule".into(),
        kind: DecisionKind::Parity,
        claim_ids: vec![],
        notes: String::new(),
    };
    assert!(matches!(
        record_decision(&mut slices, "s1", empty_parity.clone()),
        Err(RecastError::GateBlocked { .. })
    ));

    // Even if an empty-claim parity decision is seeded directly on the Slice, Build and Verify block it.
    slices.get_mut("s1").unwrap().decisions.push(empty_parity);
    assert!(matches!(
        advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW),
        Err(RecastError::GateBlocked { .. })
    ));

    slices.get_mut("s1").unwrap().status = SliceStatus::Check;
    assert!(matches!(
        advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW),
        Err(RecastError::GateBlocked { .. })
    ));
}

#[test]
fn proven_parity_claim_without_evidence_blocks_verify() {
    let (proj, mut ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    add_claim(&mut ledger, &slices, Claim::new("c1", "s1", "rule", ClaimStatus::Proven)).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(
        &mut slices,
        "s1",
        Decision {
            id: "d1".into(),
            behavior: "rule".into(),
            kind: DecisionKind::Parity,
            claim_ids: vec!["c1".into()],
            notes: String::new(),
        },
    )
    .unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();

    let err = advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW)
        .unwrap_err();
    assert!(matches!(err, RecastError::GateBlocked { .. }), "expected GateBlocked, got {err:?}");
    assert_eq!(err.exit_code(), 1);

    prove_claim(&mut ledger, "c1", vec!["ev-1".into()]).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW).unwrap();
}

#[test]
fn study_to_decide_allows_no_target_claim_marker_for_net_new_improvements() {
    let (proj, ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    let s = SliceRecord::planned("s1", "net-new", 1, vec![]);
    assert!(!s.no_target_claim);
    slices.insert("s1".into(), s);

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    assert!(matches!(
        advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW),
        Err(RecastError::GateBlocked { .. })
    ));

    slices.get_mut("s1").unwrap().no_target_claim = true;
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();

    record_decision(
        &mut slices,
        "s1",
        Decision {
            id: "d1".into(),
            behavior: "net-new security hardening".into(),
            kind: DecisionKind::Improve,
            claim_ids: vec![],
            notes: "no legacy target behavior".into(),
        },
    )
    .unwrap();
    // Parity decisions still require claims even when no_target_claim is set.
    assert!(matches!(
        record_decision(
            &mut slices,
            "s1",
            Decision {
                id: "d2".into(),
                behavior: "legacy rule".into(),
                kind: DecisionKind::Parity,
                claim_ids: vec![],
                notes: String::new(),
            },
        ),
        Err(RecastError::GateBlocked { .. })
    ));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Net-new\nHardening."), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW).unwrap();
    assert_eq!(slices["s1"].status, SliceStatus::Verified);
}

#[test]
fn redecide_returns_build_or_check_slice_to_decide_without_revisiting_study() {
    let (proj, mut ledger, mut state, mut slices) = fixture();
    state.recon_completed = true;
    slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));

    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Study, None, NOW).unwrap();
    add_claim(&mut ledger, &slices, Claim::new("c1", "s1", "rule", ClaimStatus::Proven)).unwrap();
    prove_claim(&mut ledger, "c1", vec!["ev-1".into()]).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Decide, None, NOW).unwrap();
    record_decision(
        &mut slices,
        "s1",
        Decision {
            id: "d1".into(),
            behavior: "rule".into(),
            kind: DecisionKind::Parity,
            claim_ids: vec!["c1".into()],
            notes: String::new(),
        },
    )
    .unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();

    // Direct record_decision in Check still fails with a helpful redecide hint.
    let err = record_decision(
        &mut slices,
        "s1",
        Decision {
            id: "d1".into(),
            behavior: "rule".into(),
            kind: DecisionKind::Improve,
            claim_ids: vec![],
            notes: "changed".into(),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("redecide"));

    // redecide_slice moves Check -> Decide cleanly without dropping back to Study.
    recast::workflow_engine::redecide_slice(&mut state, &mut slices, "s1", NOW).unwrap();
    assert_eq!(slices["s1"].status, SliceStatus::Decide);
    assert_eq!(state.active_run.as_ref().unwrap().phase, "decide");

    // Updated decision can now be recorded, built, checked, and verified.
    record_decision(
        &mut slices,
        "s1",
        Decision {
            id: "d1".into(),
            behavior: "rule".into(),
            kind: DecisionKind::Improve,
            claim_ids: vec![],
            notes: "updated".into(),
        },
    )
    .unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();

    // Also works directly from Build.
    recast::workflow_engine::redecide_slice(&mut state, &mut slices, "s1", NOW).unwrap();
    assert_eq!(slices["s1"].status, SliceStatus::Decide);
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Build, Some("# Clean"), NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Check, None, NOW).unwrap();
    advance_slice(&proj, &ledger, &mut state, &mut slices, "s1", SliceStatus::Verified, None, NOW).unwrap();

    // Paused workspace blocks redecide; after clearing the milestone pause, Verified slices also reject redecide.
    assert!(matches!(
        recast::workflow_engine::redecide_slice(&mut state, &mut slices, "s1", NOW),
        Err(RecastError::Paused { .. })
    ));
    resolve_pause(&mut state, &mut slices, None).unwrap();
    assert!(matches!(
        recast::workflow_engine::redecide_slice(&mut state, &mut slices, "s1", NOW),
        Err(RecastError::InvalidTransition { .. })
    ));
}
