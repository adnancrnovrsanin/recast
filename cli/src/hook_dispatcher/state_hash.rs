use serde::Serialize;

use crate::schema::ledger::ClaimStatus;
use crate::schema::project::ProjectMode;
use crate::schema::sha256_hex;
use crate::schema::slice::SliceStatus;
use crate::schema::state::PauseKind;
use crate::state_store::WorkspaceSnapshot;

#[derive(Serialize)]
struct CanonicalSlice<'a> {
    id: &'a str,
    status: SliceStatus,
    consecutive_check_failures: u32,
    checks_locked: bool,
}

#[derive(Serialize)]
struct CanonicalClaim<'a> {
    id: &'a str,
    status: ClaimStatus,
}

#[derive(Serialize)]
struct CanonicalPause<'a> {
    kind: PauseKind,
    reason_code: &'a str,
}

#[derive(Serialize)]
struct CanonicalActiveRun<'a> {
    active_slice_id: Option<&'a str>,
    phase: &'a str,
}

#[derive(Serialize)]
struct CanonicalState<'a> {
    project_mode: ProjectMode,
    recon_completed: bool,
    first_slice_verified: bool,
    active_run: Option<CanonicalActiveRun<'a>>,
    pause: Option<CanonicalPause<'a>>,
    slices: Vec<CanonicalSlice<'a>>,
    claims: Vec<CanonicalClaim<'a>>,
}

/// Computes a 24-character hex SHA-256 digest over canonical workspace state, ignoring timestamps.
pub fn canonical_state_hash(snapshot: &WorkspaceSnapshot) -> String {
    let slices: Vec<CanonicalSlice<'_>> = snapshot
        .slices
        .iter()
        .map(|(id, slice)| CanonicalSlice {
            id: id.as_str(),
            status: slice.status,
            consecutive_check_failures: slice.consecutive_check_failures,
            checks_locked: slice.checks_locked,
        })
        .collect();

    let mut claims: Vec<CanonicalClaim<'_>> = snapshot
        .ledger
        .claims
        .iter()
        .map(|claim| CanonicalClaim {
            id: claim.id.as_str(),
            status: claim.status,
        })
        .collect();
    claims.sort_by(|a, b| a.id.cmp(b.id));

    let active_run = snapshot
        .state
        .active_run
        .as_ref()
        .map(|run| CanonicalActiveRun {
            active_slice_id: run.active_slice_id.as_deref(),
            phase: run.phase.as_str(),
        });

    let pause = snapshot.state.pause.as_ref().map(|p| CanonicalPause {
        kind: p.kind,
        reason_code: p.reason_code.as_str(),
    });

    let canonical = CanonicalState {
        project_mode: snapshot.project.project_mode,
        recon_completed: snapshot.state.recon_completed,
        first_slice_verified: snapshot.state.first_slice_verified,
        active_run,
        pause,
        slices,
        claims,
    };

    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let full_hex = sha256_hex(&bytes);
    full_hex[..24].to_string()
}
