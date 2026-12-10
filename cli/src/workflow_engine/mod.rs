use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::{RecastError, Result};
use crate::schema::ledger::{Claim, ClaimStatus, Ledger, Refutation, Waiver};
use crate::schema::project::{IsolationMode, ProjectConfig};
use crate::schema::slice::{
    CheckKind, CheckSpec, Decision, DecisionKind, RouteRecord, RouteTarget, SliceRecord, SliceStatus,
};
use crate::schema::state::{ActiveRun, PauseKind, PauseState, ResumeStrategy, RuntimeState};
use crate::schema::validate_safe_id;
use crate::spec_linter::{lint_source_paths, lint_spec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    pub exit_code: i32,
    pub baseline_drifted: bool,
    pub summary: String,
}

fn ensure_not_paused(state: &RuntimeState) -> Result<()> {
    if let Some(pause) = &state.pause {
        return Err(RecastError::Paused {
            message: format!("workspace paused ({}): {}", pause.reason_code, pause.message),
        });
    }
    Ok(())
}

fn phase_label(status: SliceStatus) -> &'static str {
    match status {
        SliceStatus::Planned => "planned",
        SliceStatus::Study => "study",
        SliceStatus::Decide => "decide",
        SliceStatus::Build => "build",
        SliceStatus::Check => "check",
        SliceStatus::Verified => "verified",
        SliceStatus::Reopened => "reopened",
    }
}

fn set_active_slice_phase(state: &mut RuntimeState, slice_id: &str, status: SliceStatus, now: &str) {
    let phase = phase_label(status).to_string();
    if let Some(run) = state.active_run.as_mut() {
        run.active_slice_id = Some(slice_id.to_string());
        run.phase = phase;
    } else {
        state.active_run = Some(ActiveRun {
            run_id: format!("run-{now}"),
            active_slice_id: Some(slice_id.to_string()),
            phase,
            started_at: now.to_string(),
        });
    }
}

fn find_slice_mut<'a>(
    slices: &'a mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
) -> Result<&'a mut SliceRecord> {
    validate_safe_id(slice_id)?;
    slices.get_mut(slice_id).ok_or_else(|| RecastError::NotFound {
        message: format!("slice '{slice_id}' not found"),
    })
}

fn find_claim_mut<'a>(ledger: &'a mut Ledger, claim_id: &str) -> Result<&'a mut Claim> {
    validate_safe_id(claim_id)?;
    ledger
        .claims
        .iter_mut()
        .find(|c| c.id == claim_id)
        .ok_or_else(|| RecastError::NotFound {
            message: format!("claim '{claim_id}' not found"),
        })
}

fn check_parity_claims<F>(
    slice: &SliceRecord,
    ledger: &Ledger,
    mut validate_claim: F,
) -> Result<()>
where
    F: FnMut(&Decision, &Claim) -> Result<()>,
{
    for decision in &slice.decisions {
        if decision.kind != DecisionKind::Parity {
            continue;
        }
        if decision.claim_ids.is_empty() {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "parity decision '{}' requires at least one claim_id",
                    decision.id
                ),
            });
        }
        for claim_id in &decision.claim_ids {
            let claim = ledger
                .claims
                .iter()
                .find(|c| c.id == *claim_id)
                .ok_or_else(|| RecastError::GateBlocked {
                    message: format!(
                        "parity decision '{}' references missing claim '{}'",
                        decision.id, claim_id
                    ),
                })?;
            validate_claim(decision, claim)?;
        }
    }
    Ok(())
}

fn check_parity_claims_for_build(slice: &SliceRecord, ledger: &Ledger) -> Result<()> {
    check_parity_claims(slice, ledger, |decision, claim| {
        if matches!(claim.status, ClaimStatus::Unknown | ClaimStatus::Refuted) {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "parity decision '{}' cannot enter build with {:?} claim '{}'",
                    decision.id, claim.status, claim.id
                ),
            });
        }
        Ok(())
    })
}

fn check_parity_claims_for_verify(slice: &SliceRecord, ledger: &Ledger) -> Result<()> {
    check_parity_claims(slice, ledger, |_decision, claim| match claim.status {
        ClaimStatus::Proven => {
            if claim.evidence_ids.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "proven parity claim '{}' requires at least one evidence ID before verify",
                        claim.id
                    ),
                });
            }
            Ok(())
        }
        ClaimStatus::Waived => {
            let valid_waiver = claim
                .waiver
                .as_ref()
                .is_some_and(|w| !w.reason.trim().is_empty() && !w.approved_by.trim().is_empty());
            if !valid_waiver {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "waived parity claim '{}' is missing waiver reason or approver",
                        claim.id
                    ),
                });
            }
            Ok(())
        }
        other => Err(RecastError::GateBlocked {
            message: format!(
                "parity claim '{}' has status {:?}; must be proven or waived before verify",
                claim.id, other
            ),
        }),
    })
}

fn apply_verify_milestones(
    project: &ProjectConfig,
    state: &mut RuntimeState,
    slices: &BTreeMap<String, SliceRecord>,
    slice_id: &str,
    group: &str,
    now: &str,
) {
    if !state.first_slice_verified {
        state.first_slice_verified = true;
        if project.milestones.after_first_slice {
            state.pause = Some(PauseState {
                kind: PauseKind::Milestone,
                reason_code: "after_first_slice".to_string(),
                message: format!(
                    "First slice '{slice_id}' verified; review before continuing."
                ),
                affected_slices: vec![slice_id.to_string()],
                created_at: now.to_string(),
            });
            return;
        }
    }

    if project.milestones.group_boundaries {
        let group_slices: Vec<String> = slices
            .values()
            .filter(|s| s.group == group)
            .map(|s| s.id.clone())
            .collect();
        let all_group_verified = !group_slices.is_empty()
            && slices
                .values()
                .filter(|s| s.group == group)
                .all(|s| s.status == SliceStatus::Verified);
        if all_group_verified {
            state.pause = Some(PauseState {
                kind: PauseKind::Milestone,
                reason_code: "group_boundary".to_string(),
                message: format!("All slices in group '{group}' verified; review milestone."),
                affected_slices: group_slices,
                created_at: now.to_string(),
            });
        }
    }
}

/// Start a Recon run in runtime state.
pub fn start_recon(state: &mut RuntimeState, run_id: &str, now: &str) -> Result<()> {
    ensure_not_paused(state)?;
    validate_safe_id(run_id)?;
    if state.active_run.is_some() {
        return Err(RecastError::InvalidTransition {
            message: "an active run is already in progress".to_string(),
        });
    }
    state.active_run = Some(ActiveRun {
        run_id: run_id.to_string(),
        active_slice_id: None,
        phase: "recon".to_string(),
        started_at: now.to_string(),
    });
    Ok(())
}

/// Complete Recon, register the Slice Queue, and trigger `after_recon` if configured.
pub fn complete_recon(
    project: &ProjectConfig,
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    new_slices: Vec<SliceRecord>,
    now: &str,
) -> Result<()> {
    ensure_not_paused(state)?;

    let mut seen = BTreeSet::new();
    let mut added_ids = Vec::with_capacity(new_slices.len());
    for slice in &new_slices {
        validate_safe_id(&slice.id)?;
        if !seen.insert(slice.id.clone()) || slices.contains_key(&slice.id) {
            return Err(RecastError::InvalidTransition {
                message: format!("duplicate slice id '{}' in recon output", slice.id),
            });
        }
        added_ids.push(slice.id.clone());
    }

    for slice in new_slices {
        slices.insert(slice.id.clone(), slice);
    }

    state.recon_completed = true;
    if let Some(run) = state.active_run.as_mut() {
        run.active_slice_id = None;
        run.phase = "recon_complete".to_string();
    }

    if project.milestones.after_recon {
        state.pause = Some(PauseState {
            kind: PauseKind::Milestone,
            reason_code: "after_recon".to_string(),
            message: "Recon completed; review Slice Queue before starting slices.".to_string(),
            affected_slices: added_ids,
            created_at: now.to_string(),
        });
    }

    Ok(())
}

/// Advance a Slice across its state machine while enforcing gates, spec lint, and milestones.
#[allow(clippy::too_many_arguments)]
pub fn advance_slice(
    project: &ProjectConfig,
    ledger: &Ledger,
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    target: SliceStatus,
    spec_markdown: Option<&str>,
    now: &str,
) -> Result<()> {
    ensure_not_paused(state)?;
    validate_safe_id(slice_id)?;

    let slice = slices.get(slice_id).ok_or_else(|| RecastError::NotFound {
        message: format!("slice '{slice_id}' not found"),
    })?;
    let current = slice.status;

    match (current, target) {
        (SliceStatus::Planned, SliceStatus::Study) => {
            if !state.recon_completed {
                return Err(RecastError::GateBlocked {
                    message: "recon must be completed before starting a slice".to_string(),
                });
            }
            for dep in &slice.depends_on {
                let dep_ok = slices
                    .get(dep)
                    .is_some_and(|d| d.status == SliceStatus::Verified);
                if !dep_ok {
                    return Err(RecastError::GateBlocked {
                        message: format!(
                            "slice '{slice_id}' depends on '{dep}' which is not verified"
                        ),
                    });
                }
            }
        }
        (SliceStatus::Study, SliceStatus::Decide) => {
            let has_claim = ledger
                .claims
                .iter()
                .any(|c| c.slice_ids.iter().any(|sid| sid == slice_id));
            if !has_claim && !slice.no_target_claim {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "slice '{slice_id}' requires at least one recorded claim (or no_target_claim=true) before decide"
                    ),
                });
            }
        }
        (SliceStatus::Decide, SliceStatus::Build) => {
            if slice.decisions.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "slice '{slice_id}' requires at least one recorded decision before build"
                    ),
                });
            }
            check_parity_claims_for_build(slice, ledger)?;
            if project.isolation_mode == IsolationMode::CleanRoom {
                let md = spec_markdown.ok_or_else(|| RecastError::GateBlocked {
                    message: format!(
                        "clean-room build for slice '{slice_id}' requires spec.md"
                    ),
                })?;
                let mut violations = lint_spec(md, ".recast/vault");
                if let Some(sources) = &project.target.sources {
                    violations.extend(lint_source_paths(md, &sources.source_dirs, &[]));
                }
                if !violations.is_empty() {
                    let details: Vec<String> = violations
                        .iter()
                        .map(|v| format!("line {} [{}]: {}", v.line, v.rule, v.snippet))
                        .collect();
                    return Err(RecastError::LintFailed {
                        message: details.join("; "),
                    });
                }
            }
        }
        (SliceStatus::Build, SliceStatus::Check) => {}
        (SliceStatus::Check, SliceStatus::Verified) => {
            if slice.consecutive_check_failures > 0 {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "slice '{slice_id}' has {} unresolved check failure(s)",
                        slice.consecutive_check_failures
                    ),
                });
            }
            check_parity_claims_for_verify(slice, ledger)?;
        }
        _ => {
            return Err(RecastError::InvalidTransition {
                message: format!(
                    "cannot advance slice '{slice_id}' from {current:?} to {target:?}"
                ),
            });
        }
    }

    let group = {
        let slice_mut = find_slice_mut(slices, slice_id)?;
        slice_mut.status = target;
        if target == SliceStatus::Verified {
            slice_mut.checks_locked = true;
            slice_mut.consecutive_check_failures = 0;
        }
        slice_mut.group.clone()
    };

    if target == SliceStatus::Verified {
        let all_verified = slices.values().all(|s| s.status == SliceStatus::Verified);
        if all_verified {
            state.active_run = None;
        } else if let Some(run) = state.active_run.as_mut() {
            if run.active_slice_id.as_deref() == Some(slice_id) {
                run.active_slice_id = None;
                run.phase = "idle".to_string();
            }
        }
        apply_verify_milestones(project, state, slices, slice_id, &group, now);
    } else {
        set_active_slice_phase(state, slice_id, target, now);
    }

    Ok(())
}

/// Record or update a scope Decision on a Slice in the `Decide` phase.
pub fn record_decision(
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    decision: Decision,
) -> Result<()> {
    if decision.id.trim().is_empty() || decision.behavior.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "decision id and behavior must not be blank".to_string(),
        });
    }
    if decision.kind == DecisionKind::Parity && decision.claim_ids.is_empty() {
        return Err(RecastError::GateBlocked {
            message: format!(
                "parity decision '{}' requires at least one claim_id",
                decision.id
            ),
        });
    }
    let slice = find_slice_mut(slices, slice_id)?;
    if slice.status != SliceStatus::Decide {
        let hint = if matches!(slice.status, SliceStatus::Build | SliceStatus::Check) {
            " (run 'recast slice redecide <id>' or pass '--redecide' to 'recast slice decide')"
        } else {
            ""
        };
        return Err(RecastError::InvalidTransition {
            message: format!(
                "cannot record decision on slice '{slice_id}' while in {:?} (expected Decide){hint}",
                slice.status
            ),
        });
    }
    if let Some(existing) = slice.decisions.iter_mut().find(|d| d.id == decision.id) {
        *existing = decision;
    } else {
        slice.decisions.push(decision);
    }
    Ok(())
}

/// Add or update a `CheckSpec` on a Slice while enforcing `checks_locked` protection.
pub fn add_slice_check(
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    check: CheckSpec,
) -> Result<()> {
    validate_safe_id(&check.id)?;
    if check.timeout_secs == 0 {
        return Err(RecastError::GateBlocked {
            message: format!("check '{}' timeout_secs must be > 0", check.id),
        });
    }
    match check.kind {
        CheckKind::Ui => {
            let Some(ui) = check.ui.as_ref() else {
                return Err(RecastError::GateBlocked {
                    message: format!("ui check '{}' requires ui configuration", check.id),
                });
            };
            if ui.baseline_image.trim().is_empty()
                || ui.candidate_image.trim().is_empty()
                || ui.rubric_path.trim().is_empty()
            {
                return Err(RecastError::GateBlocked {
                    message: format!(
                        "ui check '{}' requires non-blank baseline_image, candidate_image, and rubric_path",
                        check.id
                    ),
                });
            }
        }
        CheckKind::Parity | CheckKind::Regression => {
            if check.command.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: format!("check '{}' requires a non-empty command", check.id),
                });
            }
        }
    }

    let slice = find_slice_mut(slices, slice_id)?;
    if let Some(existing) = slice.checks.iter_mut().find(|c| c.id == check.id) {
        if slice.checks_locked {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "cannot overwrite locked check '{}' on slice '{}'",
                    check.id, slice_id
                ),
            });
        }
        *existing = check;
    } else {
        slice.checks.push(check);
    }
    Ok(())
}

/// Add a Claim to the Ledger after validating referenced Slices and unique ID.
pub fn add_claim(
    ledger: &mut Ledger,
    slices: &BTreeMap<String, SliceRecord>,
    claim: Claim,
) -> Result<()> {
    validate_safe_id(&claim.id)?;
    if claim.statement.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "claim statement must not be blank".to_string(),
        });
    }
    if claim.slice_ids.is_empty() {
        return Err(RecastError::GateBlocked {
            message: "claim must reference at least one slice".to_string(),
        });
    }
    for sid in &claim.slice_ids {
        validate_safe_id(sid)?;
        if !slices.contains_key(sid) {
            return Err(RecastError::NotFound {
                message: format!("slice '{sid}' not found"),
            });
        }
    }
    for ev_id in &claim.evidence_ids {
        validate_safe_id(ev_id)?;
    }
    if ledger.claims.iter().any(|c| c.id == claim.id) {
        return Err(RecastError::InvalidTransition {
            message: format!("claim '{}' already exists", claim.id),
        });
    }
    ledger.claims.push(claim);
    Ok(())
}

/// Promote a Claim to `Proven` backed by one or more existing Evidence IDs.
pub fn prove_claim(
    ledger: &mut Ledger,
    claim_id: &str,
    evidence_ids: Vec<String>,
) -> Result<()> {
    validate_safe_id(claim_id)?;
    if evidence_ids.is_empty() {
        return Err(RecastError::GateBlocked {
            message: format!("prove_claim('{claim_id}') requires at least one evidence ID"),
        });
    }
    for ev_id in &evidence_ids {
        validate_safe_id(ev_id)?;
        if !ledger.evidence.iter().any(|e| e.id == *ev_id) {
            return Err(RecastError::NotFound {
                message: format!("evidence '{ev_id}' not found"),
            });
        }
    }
    let claim = find_claim_mut(ledger, claim_id)?;
    if claim.status == ClaimStatus::Refuted {
        return Err(RecastError::InvalidTransition {
            message: format!("cannot prove refuted claim '{claim_id}'"),
        });
    }
    claim.status = ClaimStatus::Proven;
    claim.waiver = None;
    for ev_id in evidence_ids {
        if !claim.evidence_ids.contains(&ev_id) {
            claim.evidence_ids.push(ev_id);
        }
    }
    Ok(())
}

/// Waive a Claim with a mandatory non-blank reason and approver.
pub fn waive_claim(
    ledger: &mut Ledger,
    claim_id: &str,
    reason: String,
    approved_by: String,
    now: &str,
) -> Result<()> {
    if reason.trim().is_empty() || approved_by.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "waive_claim requires non-blank reason and approved_by".to_string(),
        });
    }
    let claim = find_claim_mut(ledger, claim_id)?;
    if claim.status == ClaimStatus::Refuted {
        return Err(RecastError::InvalidTransition {
            message: format!("cannot waive refuted claim '{claim_id}'"),
        });
    }
    claim.status = ClaimStatus::Waived;
    claim.waiver = Some(Waiver {
        reason,
        approved_by,
        at: now.to_string(),
    });
    Ok(())
}

/// Refute a Claim, transitively reopen dependent `Verified` Slices while keeping
/// `checks_locked = true`, and raise an immediate `Escalation` pause.
#[allow(clippy::too_many_arguments)]
pub fn refute_claim(
    ledger: &mut Ledger,
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    claim_id: &str,
    by_slice_id: &str,
    evidence_id: &str,
    reason: String,
    now: &str,
) -> Result<Vec<String>> {
    validate_safe_id(claim_id)?;
    validate_safe_id(by_slice_id)?;
    validate_safe_id(evidence_id)?;
    if reason.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "refute_claim requires a non-blank reason".to_string(),
        });
    }
    if !slices.contains_key(by_slice_id) {
        return Err(RecastError::NotFound {
            message: format!("slice '{by_slice_id}' not found"),
        });
    }
    if !ledger.evidence.iter().any(|e| e.id == evidence_id) {
        return Err(RecastError::NotFound {
            message: format!("evidence '{evidence_id}' not found"),
        });
    }

    let root_slice_ids = {
        let claim = find_claim_mut(ledger, claim_id)?;
        if claim.status == ClaimStatus::Refuted {
            return Err(RecastError::InvalidTransition {
                message: format!("claim '{claim_id}' is already refuted"),
            });
        }
        claim.status = ClaimStatus::Refuted;
        claim.refutation = Some(Refutation {
            by_slice_id: by_slice_id.to_string(),
            evidence_id: evidence_id.to_string(),
            reason: reason.clone(),
            at: now.to_string(),
        });
        claim.slice_ids.clone()
    };

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for sid in root_slice_ids {
        if visited.insert(sid.clone()) {
            queue.push_back(sid);
        }
    }
    while let Some(curr) = queue.pop_front() {
        for (dep_id, dep_slice) in slices.iter() {
            if dep_slice.depends_on.iter().any(|d| d == &curr) && visited.insert(dep_id.clone()) {
                queue.push_back(dep_id.clone());
            }
        }
    }

    let mut reopened = Vec::new();
    for sid in visited {
        if let Some(slice) = slices.get_mut(&sid) {
            if slice.status == SliceStatus::Verified {
                slice.status = SliceStatus::Reopened;
                reopened.push(sid);
            }
        }
    }

    state.pause = Some(PauseState {
        kind: PauseKind::Escalation,
        reason_code: "claim_refuted".to_string(),
        message: format!("Claim '{claim_id}' refuted by '{by_slice_id}': {reason}"),
        affected_slices: reopened.clone(),
        created_at: now.to_string(),
    });

    Ok(reopened)
}

/// Record the outcome of a Slice's Parity Check run, routing failures and triggering
/// `check_failures_exceeded` on the fourth consecutive exit `1`.
pub fn record_check_result(
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    outcome: &CheckOutcome,
    now: &str,
) -> Result<Option<RouteTarget>> {
    ensure_not_paused(state)?;

    let slice = find_slice_mut(slices, slice_id)?;
    if slice.status != SliceStatus::Check {
        return Err(RecastError::InvalidTransition {
            message: format!(
                "cannot record check result on slice '{slice_id}' while in {:?} (expected Check)",
                slice.status
            ),
        });
    }

    match outcome.exit_code {
        0 => {
            slice.consecutive_check_failures = 0;
            Ok(None)
        }
        1 => {
            slice.consecutive_check_failures += 1;
            let (target, next_status) = if outcome.baseline_drifted {
                (RouteTarget::Analyst, SliceStatus::Study)
            } else {
                (RouteTarget::Builder, SliceStatus::Build)
            };
            slice.status = next_status;
            slice.last_route = Some(RouteRecord {
                target,
                reason: outcome.summary.clone(),
                at: now.to_string(),
            });
            let failures = slice.consecutive_check_failures;
            set_active_slice_phase(state, slice_id, next_status, now);

            if failures > 3 {
                state.pause = Some(PauseState {
                    kind: PauseKind::Escalation,
                    reason_code: "check_failures_exceeded".to_string(),
                    message: format!(
                        "Slice '{slice_id}' reached {failures} consecutive check failures: {}",
                        outcome.summary
                    ),
                    affected_slices: vec![slice_id.to_string()],
                    created_at: now.to_string(),
                });
            }
            Ok(Some(target))
        }
        other => Err(RecastError::ToolError {
            tool: "check_runner".to_string(),
            message: format!(
                "check execution failed with tool error exit {other}: {}",
                outcome.summary
            ),
        }),
    }
}

/// Route a Slice explicitly back to `Analyst` (`Study`) or `Builder` (`Build`).
pub fn route_slice(
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    target: RouteTarget,
    reason: String,
    now: &str,
) -> Result<()> {
    validate_safe_id(slice_id)?;
    if reason.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "route_slice requires a non-blank reason".to_string(),
        });
    }
    let slice = find_slice_mut(slices, slice_id)?;
    if matches!(slice.status, SliceStatus::Planned | SliceStatus::Verified) {
        return Err(RecastError::InvalidTransition {
            message: format!(
                "cannot route slice '{slice_id}' from {:?}",
                slice.status
            ),
        });
    }
    slice.status = match target {
        RouteTarget::Analyst => SliceStatus::Study,
        RouteTarget::Builder => SliceStatus::Build,
    };
    slice.last_route = Some(RouteRecord {
        target,
        reason,
        at: now.to_string(),
    });
    Ok(())
}

/// Move a Slice from `Build` or `Check` directly back to `Decide` so Decisions can be updated
/// without sending the Slice all the way back to `Study`.
pub fn redecide_slice(
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    now: &str,
) -> Result<()> {
    ensure_not_paused(state)?;
    let slice = find_slice_mut(slices, slice_id)?;
    if !matches!(slice.status, SliceStatus::Build | SliceStatus::Check) {
        return Err(RecastError::InvalidTransition {
            message: format!(
                "cannot redecide slice '{slice_id}' while in {:?} (expected Build or Check)",
                slice.status
            ),
        });
    }
    slice.status = SliceStatus::Decide;
    set_active_slice_phase(state, slice_id, SliceStatus::Decide, now);
    Ok(())
}

/// Move a `Reopened` Slice into `Study`, `Decide`, or `Build` while preserving `checks_locked`.
pub fn reopen_slice(
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    slice_id: &str,
    target_phase: SliceStatus,
    now: &str,
) -> Result<()> {
    ensure_not_paused(state)?;
    if !matches!(
        target_phase,
        SliceStatus::Study | SliceStatus::Decide | SliceStatus::Build
    ) {
        return Err(RecastError::InvalidTransition {
            message: format!(
                "reopen_slice target must be Study, Decide, or Build (got {target_phase:?})"
            ),
        });
    }
    let slice = find_slice_mut(slices, slice_id)?;
    if slice.status != SliceStatus::Reopened {
        return Err(RecastError::InvalidTransition {
            message: format!(
                "slice '{slice_id}' must be Reopened before entering {target_phase:?} (is {:?})",
                slice.status
            ),
        });
    }
    slice.status = target_phase;
    set_active_slice_phase(state, slice_id, target_phase, now);
    Ok(())
}

/// Resolve an active Milestone or Escalation pause, enforcing strategy selection and counter resets.
pub fn resolve_pause(
    state: &mut RuntimeState,
    slices: &mut BTreeMap<String, SliceRecord>,
    strategy: Option<ResumeStrategy>,
) -> Result<()> {
    let pause = state.pause.take().ok_or_else(|| RecastError::InvalidTransition {
        message: "no active pause to resolve".to_string(),
    })?;

    if pause.kind == PauseKind::Escalation && pause.reason_code == "claim_refuted" {
        let Some(chosen) = strategy else {
            state.pause = Some(pause);
            return Err(RecastError::GateBlocked {
                message: "claim_refuted escalation requires a resume strategy (reopened-first or finish-active)".to_string(),
            });
        };
        if chosen == ResumeStrategy::ReopenedFirst {
            if let Some(run) = state.active_run.as_mut() {
                run.active_slice_id = None;
                run.phase = "reopened_first".to_string();
            }
        }
    } else if pause.kind == PauseKind::Escalation && pause.reason_code == "check_failures_exceeded"
    {
        for sid in &pause.affected_slices {
            if let Some(slice) = slices.get_mut(sid) {
                slice.consecutive_check_failures = 0;
            }
        }
    }

    Ok(())
}
