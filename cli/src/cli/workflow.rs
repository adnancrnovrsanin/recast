use std::fs;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::check_runner::{run_slice_checks, OsCommandRunner};
use crate::error::{RecastError, Result};
use crate::schema::ledger::{Claim, ClaimStatus};
use crate::schema::slice::{Decision, DecisionKind, RouteTarget, SliceRecord, SliceStatus};
use crate::schema::{now_rfc3339, validate_safe_id};
use crate::state_store::StateStore;
use crate::trust_guard::Confirmation;
use crate::workflow_engine::{self, CheckOutcome};

use super::CommandOutput;

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum DecisionKindArg {
    Parity,
    Improve,
    Drop,
}

impl From<DecisionKindArg> for DecisionKind {
    fn from(value: DecisionKindArg) -> Self {
        match value {
            DecisionKindArg::Parity => Self::Parity,
            DecisionKindArg::Improve => Self::Improve,
            DecisionKindArg::Drop => Self::Drop,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ClaimStatusArg {
    Proven,
    Inferred,
    Unknown,
    Waived,
    Refuted,
}

impl From<ClaimStatusArg> for ClaimStatus {
    fn from(value: ClaimStatusArg) -> Self {
        match value {
            ClaimStatusArg::Proven => Self::Proven,
            ClaimStatusArg::Inferred => Self::Inferred,
            ClaimStatusArg::Unknown => Self::Unknown,
            ClaimStatusArg::Waived => Self::Waived,
            ClaimStatusArg::Refuted => Self::Refuted,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum RouteTargetArg {
    Builder,
    Analyst,
}

impl From<RouteTargetArg> for RouteTarget {
    fn from(value: RouteTargetArg) -> Self {
        match value {
            RouteTargetArg::Builder => Self::Builder,
            RouteTargetArg::Analyst => Self::Analyst,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ReopenTargetArg {
    Study,
    Decide,
    Build,
}

impl From<ReopenTargetArg> for SliceStatus {
    fn from(value: ReopenTargetArg) -> Self {
        match value {
            ReopenTargetArg::Study => Self::Study,
            ReopenTargetArg::Decide => Self::Decide,
            ReopenTargetArg::Build => Self::Build,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SliceCommands {
    /// List all Slices in queue order
    List,

    /// Show details and associated Claims for a Slice
    Show(SliceIdArg),

    /// Advance a Planned Slice into Study
    Start(SliceIdArg),

    /// Advance Study -> Decide (if needed) and record a scope Decision on the Slice
    Decide(SliceDecideArgs),

    /// Lint clean-room spec.md (when configured) and advance Decide -> Build
    Build(SliceIdArg),

    /// Advance Build -> Check (if needed), execute Slice checks, and record outcomes
    Check(SliceCheckArgs),

    /// Enforce parity Claim proofs and advance Check -> Verified
    Verify(SliceIdArg),

    /// Explicitly route a Slice back to Analyst (Study) or Builder (Build)
    Route(SliceRouteArgs),

    /// Move a Reopened Slice back into Study, Decide, or Build
    Reopen(SliceReopenArgs),
}

#[derive(Debug, Args)]
pub struct SliceIdArg {
    /// Slice identifier
    pub id: String,
}

#[derive(Debug, Args)]
pub struct SliceDecideArgs {
    /// Slice identifier
    pub id: String,

    /// Decision identifier (auto-generated as dec-<n> if omitted)
    #[arg(long = "id")]
    pub decision_id: Option<String>,

    /// Target behavior description
    #[arg(long)]
    pub behavior: String,

    /// Decision kind
    #[arg(long, value_enum)]
    pub kind: DecisionKindArg,

    /// Associated Claim ID(s) (required for parity decisions)
    #[arg(long = "claim")]
    pub claims: Vec<String>,

    /// Optional notes
    #[arg(long, default_value = "")]
    pub notes: String,
}

#[derive(Debug, Args)]
pub struct SliceCheckArgs {
    /// Slice identifier
    pub id: String,

    /// Explicitly authorize running Target baseline_command under TrustLevel::Prompt
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct SliceRouteArgs {
    /// Slice identifier
    pub id: String,

    /// Destination role (analyst -> Study, builder -> Build)
    #[arg(long, value_enum)]
    pub to: RouteTargetArg,

    /// Reason for routing
    #[arg(long)]
    pub reason: String,
}

#[derive(Debug, Args)]
pub struct SliceReopenArgs {
    /// Slice identifier
    pub id: String,

    /// Target phase for the reopened Slice
    #[arg(long, value_enum)]
    pub to: ReopenTargetArg,
}

#[derive(Debug, Subcommand)]
pub enum ClaimCommands {
    /// Add a new Claim to the Ledger
    Add(ClaimAddArgs),

    /// Promote a Claim to Proven backed by Evidence ID(s)
    Prove(ClaimProveArgs),

    /// Waive a Claim with a reason and approver
    Waive(ClaimWaiveArgs),

    /// Refute a Claim, reopen dependent Verified Slices, and raise an Escalation pause
    Refute(ClaimRefuteArgs),
}

#[derive(Debug, Args)]
pub struct ClaimAddArgs {
    /// Claim identifier (auto-generated as c-<n> if omitted)
    #[arg(long)]
    pub id: Option<String>,

    /// Associated Slice ID(s)
    #[arg(long = "slice", required = true)]
    pub slices: Vec<String>,

    /// Claim statement
    #[arg(long)]
    pub statement: String,

    /// Initial claim status
    #[arg(long, value_enum, default_value_t = ClaimStatusArg::Unknown)]
    pub status: ClaimStatusArg,

    /// Optional supporting Evidence ID(s)
    #[arg(long = "evidence")]
    pub evidence: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ClaimProveArgs {
    /// Claim identifier
    pub id: String,

    /// Supporting Evidence ID(s)
    #[arg(long = "evidence")]
    pub evidence: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ClaimWaiveArgs {
    /// Claim identifier
    pub id: String,

    /// Reason for waiving the claim
    #[arg(long)]
    pub reason: String,

    /// Approver identity
    #[arg(long)]
    pub approved_by: String,
}

#[derive(Debug, Args)]
pub struct ClaimRefuteArgs {
    /// Claim identifier
    pub id: String,

    /// Slice ID where the counterexample was discovered
    #[arg(long)]
    pub by_slice: String,

    /// Evidence ID demonstrating the refutation
    #[arg(long)]
    pub evidence: String,

    /// Reason explaining the refutation
    #[arg(long)]
    pub reason: String,
}

pub(crate) fn cmd_slice(store: &StateStore, command: SliceCommands) -> Result<CommandOutput> {
    match command {
        SliceCommands::List => cmd_slice_list(store),
        SliceCommands::Show(arg) => cmd_slice_show(store, &arg.id),
        SliceCommands::Start(arg) => cmd_slice_advance(store, &arg.id, SliceStatus::Study),
        SliceCommands::Decide(args) => cmd_slice_decide(store, args),
        SliceCommands::Build(arg) => cmd_slice_build(store, &arg.id),
        SliceCommands::Check(args) => cmd_slice_check(store, args),
        SliceCommands::Verify(arg) => cmd_slice_advance(store, &arg.id, SliceStatus::Verified),
        SliceCommands::Route(args) => cmd_slice_route(store, args),
        SliceCommands::Reopen(args) => cmd_slice_reopen(store, args),
    }
}

fn cmd_slice_list(store: &StateStore) -> Result<CommandOutput> {
    let mut slices: Vec<SliceRecord> = store.load_all_slices()?.into_values().collect();
    slices.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
    let human = if slices.is_empty() {
        "No slices registered.".to_string()
    } else {
        slices
            .iter()
            .map(|s| format!("{} [{}] ({:?})", s.id, s.group, s.status))
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slices": slices,
        }),
        human,
    ))
}

fn cmd_slice_show(store: &StateStore, slice_id: &str) -> Result<CommandOutput> {
    let slice = store.load_slice(slice_id)?;
    let ledger = store.load_ledger()?;
    let claims: Vec<_> = ledger
        .claims
        .into_iter()
        .filter(|c| c.slice_ids.iter().any(|sid| sid == slice_id))
        .collect();
    let human = format!(
        "Slice '{}' ({:?}, group={}, order={}, decisions={}, checks={}, claims={})",
        slice.id,
        slice.status,
        slice.group,
        slice.order,
        slice.decisions.len(),
        slice.checks.len(),
        claims.len()
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "claims": claims,
        }),
        human,
    ))
}

fn cmd_slice_advance(
    store: &StateStore,
    slice_id: &str,
    target: SliceStatus,
) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let (slice, state) = store.mutate_atomically(|snap| {
        workflow_engine::advance_slice(
            &snap.project,
            &snap.ledger,
            &mut snap.state,
            &mut snap.slices,
            slice_id,
            target,
            None,
            &now,
        )?;
        let updated = snap
            .slices
            .get(slice_id)
            .cloned()
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{slice_id}' not found"),
            })?;
        Ok((updated, snap.state.clone()))
    })?;

    let human = format!("Slice '{}' is now {:?}", slice.id, slice.status);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "state": state,
        }),
        human,
    ))
}

fn cmd_slice_decide(store: &StateStore, args: SliceDecideArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let (slice, decision, state) = store.mutate_atomically(|snap| {
        let current_status = snap
            .slices
            .get(&args.id)
            .map(|s| s.status)
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{}' not found", args.id),
            })?;

        if current_status == SliceStatus::Study {
            workflow_engine::advance_slice(
                &snap.project,
                &snap.ledger,
                &mut snap.state,
                &mut snap.slices,
                &args.id,
                SliceStatus::Decide,
                None,
                &now,
            )?;
        }

        let decision_id = match args.decision_id {
            Some(id) => {
                validate_safe_id(&id)?;
                id
            }
            None => {
                let existing = &snap.slices[&args.id].decisions;
                let mut n = existing.len() + 1;
                while existing.iter().any(|d| d.id == format!("dec-{n}")) {
                    n += 1;
                }
                format!("dec-{n}")
            }
        };

        let decision = Decision {
            id: decision_id,
            behavior: args.behavior,
            kind: args.kind.into(),
            claim_ids: args.claims,
            notes: args.notes,
        };
        workflow_engine::record_decision(&mut snap.slices, &args.id, decision.clone())?;
        let updated = snap.slices[&args.id].clone();
        Ok((updated, decision, snap.state.clone()))
    })?;

    let human = format!(
        "Recorded {:?} decision '{}' on slice '{}'",
        decision.kind, decision.id, slice.id
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "decision": decision,
            "state": state,
        }),
        human,
    ))
}

fn cmd_slice_build(store: &StateStore, slice_id: &str) -> Result<CommandOutput> {
    let spec_path = store.slice_dir(slice_id)?.join("spec.md");
    let spec_md = if spec_path.exists() {
        Some(fs::read_to_string(&spec_path)?)
    } else {
        None
    };

    let now = now_rfc3339();
    let (slice, state) = store.mutate_atomically(|snap| {
        workflow_engine::advance_slice(
            &snap.project,
            &snap.ledger,
            &mut snap.state,
            &mut snap.slices,
            slice_id,
            SliceStatus::Build,
            spec_md.as_deref(),
            &now,
        )?;
        let updated = snap
            .slices
            .get(slice_id)
            .cloned()
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{slice_id}' not found"),
            })?;
        Ok((updated, snap.state.clone()))
    })?;

    let human = format!("Slice '{}' is now {:?}", slice.id, slice.status);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "state": state,
        }),
        human,
    ))
}

fn cmd_slice_check(store: &StateStore, args: SliceCheckArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let (project, slice) = store.mutate_atomically(|snap| {
        if let Some(pause) = &snap.state.pause {
            return Err(RecastError::Paused {
                message: format!("workspace paused ({}): {}", pause.reason_code, pause.message),
            });
        }
        let current = snap
            .slices
            .get(&args.id)
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{}' not found", args.id),
            })?;
        if current.status == SliceStatus::Build {
            workflow_engine::advance_slice(
                &snap.project,
                &snap.ledger,
                &mut snap.state,
                &mut snap.slices,
                &args.id,
                SliceStatus::Check,
                None,
                &now,
            )?;
        } else if current.status != SliceStatus::Check {
            return Err(RecastError::InvalidTransition {
                message: format!(
                    "cannot run checks on slice '{}' while in {:?} (expected Build or Check)",
                    args.id, current.status
                ),
            });
        }
        Ok((snap.project.clone(), snap.slices[&args.id].clone()))
    })?;

    let confirmation = if args.confirm_target_exec {
        Confirmation::ExplicitFlag
    } else {
        Confirmation::None
    };

    let run = run_slice_checks(&OsCommandRunner, &project, &slice, store.root(), confirmation)?;

    if run.exit_code != 0 && run.exit_code != 1 {
        return Ok(CommandOutput {
            exit_code: 2,
            json: json!({
                "ok": false,
                "error_code": "tool_error",
                "message": run.summary,
                "exit_code": 2,
                "check_run": run,
            }),
            human: format!("error [tool_error]: {}", run.summary),
        });
    }

    let record_now = now_rfc3339();
    let (updated_slice, routed_to, updated_state) = store.mutate_atomically(|snap| {
        let outcome = CheckOutcome {
            exit_code: run.exit_code,
            baseline_drifted: run.baseline_drifted,
            summary: run.summary.clone(),
        };
        let route = workflow_engine::record_check_result(
            &mut snap.state,
            &mut snap.slices,
            &args.id,
            &outcome,
            &record_now,
        )?;
        Ok((snap.slices[&args.id].clone(), route, snap.state.clone()))
    })?;

    if run.exit_code == 0 {
        Ok(CommandOutput::ok(
            json!({
                "ok": true,
                "slice": updated_slice,
                "state": updated_state,
                "check_run": run,
                "routed_to": routed_to,
            }),
            run.summary,
        ))
    } else {
        Ok(CommandOutput {
            exit_code: 1,
            json: json!({
                "ok": false,
                "error_code": "parity_mismatch",
                "message": run.summary,
                "exit_code": 1,
                "slice": updated_slice,
                "state": updated_state,
                "check_run": run,
                "routed_to": routed_to,
            }),
            human: format!("error [parity_mismatch]: {}", run.summary),
        })
    }
}

fn cmd_slice_route(store: &StateStore, args: SliceRouteArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let target: RouteTarget = args.to.into();
    let slice = store.mutate_atomically(|snap| {
        workflow_engine::route_slice(&mut snap.slices, &args.id, target, args.reason, &now)?;
        Ok(snap.slices[&args.id].clone())
    })?;
    let human = format!(
        "Routed slice '{}' to {:?} (status now {:?})",
        slice.id, target, slice.status
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
        }),
        human,
    ))
}

fn cmd_slice_reopen(store: &StateStore, args: SliceReopenArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let target_phase: SliceStatus = args.to.into();
    let (slice, state) = store.mutate_atomically(|snap| {
        workflow_engine::reopen_slice(
            &mut snap.state,
            &mut snap.slices,
            &args.id,
            target_phase,
            &now,
        )?;
        Ok((snap.slices[&args.id].clone(), snap.state.clone()))
    })?;
    let human = format!("Reopened slice '{}' into {:?}", slice.id, slice.status);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "state": state,
        }),
        human,
    ))
}

pub(crate) fn cmd_claim(store: &StateStore, command: ClaimCommands) -> Result<CommandOutput> {
    match command {
        ClaimCommands::Add(args) => cmd_claim_add(store, args),
        ClaimCommands::Prove(args) => cmd_claim_prove(store, args),
        ClaimCommands::Waive(args) => cmd_claim_waive(store, args),
        ClaimCommands::Refute(args) => cmd_claim_refute(store, args),
    }
}

fn find_claim_cloned(claims: &[Claim], claim_id: &str) -> Result<Claim> {
    claims
        .iter()
        .find(|c| c.id == claim_id)
        .cloned()
        .ok_or_else(|| RecastError::NotFound {
            message: format!("claim '{claim_id}' not found"),
        })
}

fn cmd_claim_add(store: &StateStore, args: ClaimAddArgs) -> Result<CommandOutput> {
    let claim = store.mutate_atomically(|snap| {
        let claim_id = match args.id {
            Some(id) => id,
            None => {
                let mut n = snap.ledger.claims.len() + 1;
                while snap.ledger.claims.iter().any(|c| c.id == format!("c-{n}")) {
                    n += 1;
                }
                format!("c-{n}")
            }
        };

        for ev_id in &args.evidence {
            if !snap.ledger.evidence.iter().any(|e| e.id == *ev_id) {
                return Err(RecastError::NotFound {
                    message: format!("evidence '{ev_id}' not found"),
                });
            }
        }

        let mut claim = Claim::new(
            claim_id,
            args.slices[0].clone(),
            args.statement,
            args.status.into(),
        );
        claim.slice_ids = args.slices;
        claim.evidence_ids = args.evidence;

        workflow_engine::add_claim(&mut snap.ledger, &snap.slices, claim.clone())?;
        Ok(claim)
    })?;

    let human = format!("Added claim '{}' ({:?})", claim.id, claim.status);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "claim": claim,
        }),
        human,
    ))
}

fn cmd_claim_prove(store: &StateStore, args: ClaimProveArgs) -> Result<CommandOutput> {
    let claim = store.mutate_atomically(|snap| {
        workflow_engine::prove_claim(&mut snap.ledger, &args.id, args.evidence)?;
        find_claim_cloned(&snap.ledger.claims, &args.id)
    })?;
    let human = format!("Proved claim '{}'", claim.id);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "claim": claim,
        }),
        human,
    ))
}

fn cmd_claim_waive(store: &StateStore, args: ClaimWaiveArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let claim = store.mutate_atomically(|snap| {
        workflow_engine::waive_claim(
            &mut snap.ledger,
            &args.id,
            args.reason,
            args.approved_by,
            &now,
        )?;
        find_claim_cloned(&snap.ledger.claims, &args.id)
    })?;
    let human = format!("Waived claim '{}'", claim.id);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "claim": claim,
        }),
        human,
    ))
}

fn cmd_claim_refute(store: &StateStore, args: ClaimRefuteArgs) -> Result<CommandOutput> {
    let now = now_rfc3339();
    let (claim, reopened, state) = store.mutate_atomically(|snap| {
        let reopened = workflow_engine::refute_claim(
            &mut snap.ledger,
            &mut snap.state,
            &mut snap.slices,
            &args.id,
            &args.by_slice,
            &args.evidence,
            args.reason,
            &now,
        )?;
        let claim = find_claim_cloned(&snap.ledger.claims, &args.id)?;
        Ok((claim, reopened, snap.state.clone()))
    })?;
    let human = format!(
        "Refuted claim '{}'; reopened {} slice(s): [{}]",
        claim.id,
        reopened.len(),
        reopened.join(", ")
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "claim": claim,
            "reopened_slices": reopened,
            "state": state,
        }),
        human,
    ))
}
