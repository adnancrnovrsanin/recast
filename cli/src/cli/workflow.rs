use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::json;

use crate::bridge_host::BridgeHost;
use crate::components::coverage::build_coverage;
use crate::check_runner::{run_slice_checks, OsCommandRunner, SingleCheckReport};
use crate::error::{RecastError, Result};
use crate::profile_registry::{ActionContext, ProfileRegistry};
use crate::schema::ledger::{Claim, ClaimStatus};
use crate::schema::project::IsolationMode;
use crate::spec_linter::{lint_source_paths, LintViolation};
use crate::schema::recon::{CrownJewel, ReconReport, SubsystemSummary};
use crate::schema::slice::{
    CheckKind, CheckSpec, Decision, DecisionKind, RouteTarget, SliceRecord, SliceStatus,
    UiCheckBlock, Viewport,
};
use crate::schema::ui_check::FindingSeverity;
use crate::schema::{now_rfc3339, validate_safe_id, validate_schema_version, SCHEMA_VERSION};
use crate::setup_doctor::OsToolProbe;
use crate::state_store::StateStore;
use crate::triage::triage_target;
use crate::trust_guard;
use crate::workflow_engine::{self, CheckOutcome};

use super::recon_web;
use super::workspace::resolve_home_dir;
use super::CommandOutput;

#[derive(Debug, Args)]
pub struct ReconArgs {
    /// Optional JSON draft specifying subsystems, dependencies, crown jewels, or initial slices
    #[arg(long, value_name = "FILE")]
    pub input: Option<PathBuf>,

    /// Skip optional Python bridge probes during Recon
    #[arg(long)]
    pub skip_bridges: bool,

    /// Explicitly authorize running Target bridges under TrustLevel::Prompt
    #[arg(long)]
    pub confirm_target_exec: bool,

    /// Print triage and the Subprofile Recon would bind, then exit without probes or state writes
    #[arg(long, conflicts_with = "input")]
    pub triage_only: bool,
}

#[derive(Debug, Deserialize, Default)]
struct ReconDraftInput {
    #[serde(default)]
    schema_version: Option<u32>,
    #[serde(default)]
    subsystems: Option<Vec<SubsystemSummary>>,
    #[serde(default)]
    dependencies: Option<Vec<String>>,
    #[serde(default)]
    crown_jewels: Option<Vec<CrownJewel>>,
    #[serde(default)]
    slices: Option<Vec<DraftSliceInput>>,
    #[serde(default)]
    slice_queue: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct DraftSliceInput {
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    order: Option<u32>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    components: Vec<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum CheckKindArg {
    Parity,
    Regression,
    Ui,
}

impl From<CheckKindArg> for CheckKind {
    fn from(value: CheckKindArg) -> Self {
        match value {
            CheckKindArg::Parity => Self::Parity,
            CheckKindArg::Regression => Self::Regression,
            CheckKindArg::Ui => Self::Ui,
        }
    }
}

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

    /// Return a Slice in Build or Check directly back to Decide to amend Decisions
    Redecide(SliceIdArg),

    /// Lint clean-room spec.md (when configured) and advance Decide -> Build
    Build(SliceIdArg),

    /// Add or update a Parity, Regression, or UI Check on a Slice
    CheckAdd(SliceCheckAddArgs),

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

    /// Explicit marker allowing Study -> Decide with zero Target claims for net-new improve/drop slices
    #[arg(long)]
    pub no_target_claim: bool,

    /// Return a Slice in Build or Check back to Decide before recording this Decision
    #[arg(long)]
    pub redecide: bool,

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
pub struct SliceCheckAddArgs {
    /// Slice identifier
    pub id: String,

    /// Check identifier (auto-generated as chk-<n> if omitted)
    #[arg(long = "id")]
    pub check_id: Option<String>,

    /// Check kind
    #[arg(long, value_enum, default_value_t = CheckKindArg::Parity)]
    pub kind: CheckKindArg,

    /// Directory holding fixtures and optional baseline.golden
    #[arg(long, default_value = ".")]
    pub fixtures_dir: String,

    /// Check execution timeout in seconds
    #[arg(long, default_value_t = 60)]
    pub timeout_secs: u64,

    /// Repeated baseline command arguments (optional)
    #[arg(long = "baseline-cmd", allow_hyphen_values = true, action = clap::ArgAction::Append)]
    pub baseline_command: Vec<String>,

    /// Repeated candidate check command arguments (alternative to trailing `-- <COMMAND>...`; optional candidate capture command for --kind ui)
    #[arg(long = "cmd", allow_hyphen_values = true, action = clap::ArgAction::Append)]
    pub cmd_args: Vec<String>,

    /// Baseline screenshot path (required for --kind ui)
    #[arg(long)]
    pub baseline_image: Option<String>,

    /// Candidate screenshot path (required for --kind ui)
    #[arg(long)]
    pub candidate_image: Option<String>,

    /// UI rubric JSON path (required for --kind ui)
    #[arg(long)]
    pub rubric: Option<String>,

    /// Optional UI viewport formatted as WIDTHxHEIGHT (e.g., 1280x800)
    #[arg(long)]
    pub viewport: Option<String>,

    /// Trailing command and arguments after `--` (optional candidate capture command for --kind ui)
    #[arg(last = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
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
        SliceCommands::Redecide(arg) => cmd_slice_redecide(store, &arg.id),
        SliceCommands::Build(arg) => cmd_slice_build(store, &arg.id),
        SliceCommands::CheckAdd(args) => cmd_slice_check_add(store, args),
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
    validate_safe_id(slice_id)?;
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
    validate_safe_id(&args.id)?;
    if let Some(ref dec_id) = args.decision_id {
        validate_safe_id(dec_id)?;
    }
    for cid in &args.claims {
        validate_safe_id(cid)?;
    }
    if args.no_target_claim && matches!(args.kind, DecisionKindArg::Parity) {
        return Err(RecastError::GateBlocked {
            message: "--no-target-claim is only valid for improve or drop decisions".to_string(),
        });
    }
    let now = now_rfc3339();
    let (slice, decision, state) = store.mutate_atomically(|snap| {
        let current_status = snap
            .slices
            .get(&args.id)
            .map(|s| s.status)
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{}' not found", args.id),
            })?;

        if args.no_target_claim {
            if let Some(slice_mut) = snap.slices.get_mut(&args.id) {
                slice_mut.no_target_claim = true;
            }
        }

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
        } else if args.redecide
            && matches!(current_status, SliceStatus::Build | SliceStatus::Check)
        {
            workflow_engine::redecide_slice(&mut snap.state, &mut snap.slices, &args.id, &now)?;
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

fn cmd_slice_redecide(store: &StateStore, slice_id: &str) -> Result<CommandOutput> {
    validate_safe_id(slice_id)?;
    let now = now_rfc3339();
    let (slice, state) = store.mutate_atomically(|snap| {
        workflow_engine::redecide_slice(&mut snap.state, &mut snap.slices, slice_id, &now)?;
        let updated = snap
            .slices
            .get(slice_id)
            .cloned()
            .ok_or_else(|| RecastError::NotFound {
                message: format!("slice '{slice_id}' not found"),
            })?;
        Ok((updated, snap.state.clone()))
    })?;

    let human = format!("Slice '{}' returned to Decide", slice.id);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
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
        let advanced = workflow_engine::advance_slice(
            &snap.project,
            &snap.ledger,
            &mut snap.state,
            &mut snap.slices,
            slice_id,
            SliceStatus::Build,
            spec_md.as_deref(),
            &now,
        );
        // An error here leaves nothing persisted: the snapshot is written only when this closure succeeds.
        let inventory_violations = match (&advanced, spec_md.as_deref()) {
            (Ok(()) | Err(RecastError::LintFailed { .. }), Some(md))
                if snap.project.isolation_mode == IsolationMode::CleanRoom =>
            {
                inventory_path_violations(store, &snap.ledger, md)?
            }
            _ => Vec::new(),
        };
        let inventory_details = inventory_violations
            .iter()
            .map(|v| format!("line {} [{}]: {}", v.line, v.rule, v.snippet))
            .collect::<Vec<_>>()
            .join("; ");
        match advanced {
            Err(RecastError::LintFailed { message }) if !inventory_details.is_empty() => {
                return Err(RecastError::LintFailed {
                    message: format!("{message}; {inventory_details}"),
                });
            }
            Err(err) => return Err(err),
            Ok(()) if !inventory_details.is_empty() => {
                return Err(RecastError::LintFailed { message: inventory_details });
            }
            Ok(()) => {}
        }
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

/// `source_file_path` violations for a clean-room spec, from every `source_inventory` Evidence.
/// An inventory that cannot be read fails closed: skipping it would let source paths through.
fn inventory_path_violations(
    store: &StateStore,
    ledger: &crate::schema::ledger::Ledger,
    spec_markdown: &str,
) -> Result<Vec<LintViolation>> {
    let mut paths: Vec<String> = Vec::new();
    for evidence in ledger.evidence.iter().filter(|e| e.kind == "source_inventory") {
        let unreadable = |reason: String| RecastError::SchemaInvalid {
            message: format!("source_inventory Evidence '{}' is unreadable: {reason}", evidence.id),
        };
        let file = store.validate_vault_path(&evidence.vault_path)?;
        let text = fs::read_to_string(&file).map_err(|err| unreadable(err.to_string()))?;
        let doc: serde_json::Value =
            serde_json::from_str(&text).map_err(|err| unreadable(err.to_string()))?;
        paths.extend(
            doc["files"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| f["path"].as_str())
                .map(str::to_string),
        );
    }
    Ok(lint_source_paths(spec_markdown, &[], &paths)
        .into_iter()
        .filter(|v| v.rule == "source_file_path")
        .collect())
}

fn parse_viewport(raw: &str) -> Result<Viewport> {
    let (w, h) = raw.split_once('x').ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("invalid --viewport '{raw}'; expected WIDTHxHEIGHT"),
    })?;
    let width = w.parse::<u32>().map_err(|_| RecastError::SchemaInvalid {
        message: format!("invalid viewport width in '{raw}'"),
    })?;
    let height = h.parse::<u32>().map_err(|_| RecastError::SchemaInvalid {
        message: format!("invalid viewport height in '{raw}'"),
    })?;
    if width == 0 || height == 0 {
        return Err(RecastError::SchemaInvalid {
            message: "viewport width and height must be > 0".to_string(),
        });
    }
    Ok(Viewport { width, height })
}

fn cmd_slice_check_add(store: &StateStore, args: SliceCheckAddArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.id)?;
    if let Some(ref check_id) = args.check_id {
        validate_safe_id(check_id)?;
    }
    if !args.cmd_args.is_empty() && !args.command.is_empty() {
        return Err(RecastError::GateBlocked {
            message: "pass either --cmd or trailing `-- <command>`, not both".to_string(),
        });
    }
    let command = if !args.command.is_empty() {
        args.command
    } else {
        args.cmd_args
    };
    let kind: CheckKind = args.kind.into();
    let ui = if kind == CheckKind::Ui {
        let baseline_image = args.baseline_image.ok_or_else(|| RecastError::GateBlocked {
            message: "--kind ui requires --baseline-image".to_string(),
        })?;
        let candidate_image = args.candidate_image.ok_or_else(|| RecastError::GateBlocked {
            message: "--kind ui requires --candidate-image".to_string(),
        })?;
        let rubric_path = args.rubric.ok_or_else(|| RecastError::GateBlocked {
            message: "--kind ui requires --rubric".to_string(),
        })?;
        let viewport = args.viewport.as_deref().map(parse_viewport).transpose()?;
        Some(UiCheckBlock {
            baseline_image,
            candidate_image,
            rubric_path,
            viewport,
        })
    } else {
        None
    };

    let (slice, check) = store.mutate_atomically(|snap| {
        let slice_existing = snap.slices.get(&args.id).ok_or_else(|| RecastError::NotFound {
            message: format!("slice '{}' not found", args.id),
        })?;
        let check_id = match args.check_id {
            Some(id) => {
                validate_safe_id(&id)?;
                id
            }
            None => {
                let mut n = slice_existing.checks.len() + 1;
                while slice_existing
                    .checks
                    .iter()
                    .any(|c| c.id == format!("chk-{n}"))
                {
                    n += 1;
                }
                format!("chk-{n}")
            }
        };

        let spec = CheckSpec {
            id: check_id,
            kind,
            command,
            baseline_command: (!args.baseline_command.is_empty()).then_some(args.baseline_command),
            fixtures_dir: args.fixtures_dir,
            timeout_secs: args.timeout_secs,
            ui,
        };
        workflow_engine::add_slice_check(&mut snap.slices, &args.id, spec.clone())?;
        Ok((snap.slices[&args.id].clone(), spec))
    })?;

    let human = format!(
        "Recorded {:?} check '{}' on slice '{}'",
        check.kind, check.id, slice.id
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "slice": slice,
            "check": check,
        }),
        human,
    ))
}

fn severity_label(severity: FindingSeverity) -> &'static str {
    match severity {
        FindingSeverity::Error => "error",
        FindingSeverity::Warning => "warning",
        FindingSeverity::Info => "info",
    }
}

fn format_check_failure_human(header: String, reports: &[SingleCheckReport]) -> String {
    let mut lines = vec![header];
    for report in reports {
        if report.exit_code == 0 {
            continue;
        }
        if let Some(resp) = &report.ui_response {
            lines.push(format!("  [ui:{}] {}", report.check_id, resp.summary));
            for finding in &resp.findings {
                let mut parts = Vec::new();
                if let Some(region) = &finding.region {
                    if !region.trim().is_empty() {
                        parts.push(format!("region={region}"));
                    }
                }
                if let Some(expected) = &finding.expected {
                    if !expected.trim().is_empty() {
                        parts.push(format!("expected={expected}"));
                    }
                }
                if let Some(actual) = &finding.actual {
                    if !actual.trim().is_empty() {
                        parts.push(format!("actual={actual}"));
                    }
                }
                if let Some(hint) = &finding.hint {
                    if !hint.trim().is_empty() {
                        parts.push(format!("hint={hint}"));
                    }
                }
                if parts.is_empty() {
                    lines.push(format!(
                        "    - {} ({})",
                        finding.id,
                        severity_label(finding.severity)
                    ));
                } else {
                    lines.push(format!(
                        "    - {} ({}): {}",
                        finding.id,
                        severity_label(finding.severity),
                        parts.join("; ")
                    ));
                }
            }
        } else if report.exit_code != 1 {
            let trimmed = report.stderr.trim();
            if !trimmed.is_empty() {
                let detail = trimmed.lines().take(4).collect::<Vec<_>>().join(" | ");
                lines.push(format!("  [{}] {}", report.check_id, detail));
            }
        }
    }
    lines.join("\n")
}

fn cmd_slice_check(store: &StateStore, args: SliceCheckArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.id)?;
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

    let confirmation = trust_guard::confirmation_from_process(args.confirm_target_exec);

    let run = run_slice_checks(&OsCommandRunner, &project, &slice, store.root(), confirmation)?;

    if run.exit_code != 0 && run.exit_code != 1 {
        let error_code = if run
            .reports
            .iter()
            .any(|r| r.stderr.starts_with("baseline_unstable:"))
        {
            "baseline_unstable"
        } else {
            "tool_error"
        };
        let human = format_check_failure_human(
            format!("error [{error_code}]: {}", run.summary),
            &run.reports,
        );
        return Ok(CommandOutput {
            raw: None,
            exit_code: 2,
            json: json!({
                "ok": false,
                "error_code": error_code,
                "message": run.summary,
                "exit_code": 2,
                "check_run": run,
            }),
            human,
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
        let human = format_check_failure_human(
            format!("error [parity_mismatch]: {}", run.summary),
            &run.reports,
        );
        Ok(CommandOutput {
            raw: None,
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
            human,
        })
    }
}

fn cmd_slice_route(store: &StateStore, args: SliceRouteArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.id)?;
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
    validate_safe_id(&args.id)?;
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
    if let Some(ref id) = args.id {
        validate_safe_id(id)?;
    }
    for sid in &args.slices {
        validate_safe_id(sid)?;
    }
    for ev_id in &args.evidence {
        validate_safe_id(ev_id)?;
    }

    match args.status {
        ClaimStatusArg::Proven if args.evidence.is_empty() => {
            return Err(RecastError::GateBlocked {
                message: "claim add --status proven requires at least one --evidence ID"
                    .to_string(),
            });
        }
        ClaimStatusArg::Waived => {
            return Err(RecastError::GateBlocked {
                message: "cannot create a waived claim directly with claim add; add as unknown or inferred and run 'recast claim waive'".to_string(),
            });
        }
        ClaimStatusArg::Refuted => {
            return Err(RecastError::GateBlocked {
                message: "cannot create a refuted claim directly with claim add; run 'recast claim refute'".to_string(),
            });
        }
        _ => {}
    }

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
    validate_safe_id(&args.id)?;
    for ev_id in &args.evidence {
        validate_safe_id(ev_id)?;
    }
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
    validate_safe_id(&args.id)?;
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
    validate_safe_id(&args.id)?;
    validate_safe_id(&args.by_slice)?;
    validate_safe_id(&args.evidence)?;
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

fn load_recon_draft(path: &PathBuf) -> Result<ReconDraftInput> {
    if !path.is_file() {
        return Err(RecastError::ToolError {
            tool: "recon".to_string(),
            message: format!("recon input file not found: {}", path.display()),
        });
    }
    let raw = fs::read_to_string(path)?;
    let draft: ReconDraftInput =
        serde_json::from_str(&raw).map_err(|err| RecastError::SchemaInvalid {
            message: format!("malformed JSON in {}: {err}", path.display()),
        })?;
    if let Some(version) = draft.schema_version {
        validate_schema_version(version, &path.display().to_string())?;
    }
    Ok(draft)
}

fn build_recon_slices(draft: &ReconDraftInput) -> Vec<SliceRecord> {
    if let Some(items) = &draft.slices {
        if !items.is_empty() {
            return items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let mut slice = SliceRecord::planned(
                        item.id.clone(),
                        item.group.clone().unwrap_or_else(|| "core".to_string()),
                        item.order.unwrap_or((idx + 1) as u32),
                        vec![],
                    );
                    if let Some(title) = &item.title {
                        if !title.trim().is_empty() {
                            slice.title = title.clone();
                        }
                    }
                    slice.depends_on = item.depends_on.clone();
                    slice.components = item.components.clone();
                    slice
                })
                .collect();
        }
    }
    if let Some(queue) = &draft.slice_queue {
        if !queue.is_empty() {
            return queue
                .iter()
                .enumerate()
                .map(|(idx, id)| SliceRecord::planned(id.clone(), "core", (idx + 1) as u32, vec![]))
                .collect();
        }
    }
    vec![SliceRecord::planned("s1", "core", 1, vec![])]
}

/// Resolve effective `(profile, subprofile, auto_bound)` during `Recon`.
///
/// Auto-binds generic `""`, `"generic"`, or `"desktop"` `project_subprofile` values to
/// `triaged_subprofile` whenever it is registered in `registry` (promoting `"generic"`/`""`
/// `project_profile` to `"desktop"` for `desktop:*` or `"web"` for `web`), while keeping
/// explicit `--subprofile` overrides intact.
pub fn resolve_recon_subprofile(
    project_profile: &str,
    project_subprofile: &str,
    triaged_subprofile: &str,
    registry: &ProfileRegistry,
) -> (String, String, bool) {
    let trimmed_sub = project_subprofile.trim();
    let is_generic_sub = matches!(trimmed_sub, "" | "generic" | "desktop");
    if !is_generic_sub || registry.get(triaged_subprofile).is_none() {
        return (
            project_profile.to_string(),
            project_subprofile.to_string(),
            false,
        );
    }

    let trimmed_prof = project_profile.trim();
    let bound_profile = if matches!(trimmed_prof, "" | "generic") {
        if triaged_subprofile.starts_with("desktop:") || triaged_subprofile == "desktop" {
            "desktop".to_string()
        } else if triaged_subprofile == "web" || triaged_subprofile.starts_with("web:") {
            "web".to_string()
        } else {
            project_profile.to_string()
        }
    } else {
        project_profile.to_string()
    };

    (bound_profile, triaged_subprofile.to_string(), true)
}

pub(crate) fn cmd_recon(store: &StateStore, args: ReconArgs) -> Result<CommandOutput> {
    let project = store.load_project()?;
    let initial_state = store.load_state()?;
    if let Some(pause) = &initial_state.pause {
        return Err(RecastError::Paused {
            message: format!("workspace paused ({}): {}", pause.reason_code, pause.message),
        });
    }
    if initial_state.recon_completed {
        return Err(RecastError::InvalidTransition {
            message: "recon has already been completed".to_string(),
        });
    }
    if initial_state.active_run.is_some() {
        return Err(RecastError::InvalidTransition {
            message: "an active run is already in progress".to_string(),
        });
    }

    let draft = match &args.input {
        Some(path) => load_recon_draft(path)?,
        None => ReconDraftInput::default(),
    };

    let runner = OsCommandRunner;
    let probe = OsToolProbe;
    let confirmation = trust_guard::confirmation_from_process(args.confirm_target_exec);
    let registry = ProfileRegistry::default_registry();
    let triage_ctx = ActionContext {
        project: &project,
        workspace_root: store.root(),
        vault_dir: &store.vault_dir(),
        bridge_host: None,
        runner: &runner,
        confirmation,
        probe: &probe,
        home_dir: None,
    };

    let triage = if let Some(adapter) = registry.get(&project.subprofile) {
        adapter.triage(&triage_ctx)?
    } else {
        triage_target(&project.target, &runner, store.root())?
    };

    let (bound_profile, bound_subprofile, auto_bound) = resolve_recon_subprofile(
        &project.profile,
        &project.subprofile,
        &triage.subprofile,
        &registry,
    );
    if args.triage_only {
        let human = format!(
            "Triage only (format={}, arch={}): Recon would bind profile={} subprofile={}{}. No state written.",
            triage.format,
            triage.arch,
            bound_profile,
            bound_subprofile,
            if auto_bound { " (auto-bound)" } else { "" }
        );
        let mut out = json!({
            "ok": true,
            "triage": triage,
            "binding": {
                "profile": bound_profile,
                "subprofile": bound_subprofile,
                "auto_bound": auto_bound,
            },
        });
        let sources = project.target.sources.as_ref().filter(|_| project.target.kind == "web");
        if let Some(sources) = sources {
            match super::components::discover_for_sources(sources, store) {
                Ok(preview) => out["components_preview"] = json!(preview),
                Err(err) => {
                    out["components_preview_error"] =
                        json!({"code": err.code(), "message": err.to_string()});
                }
            }
        }
        return Ok(CommandOutput::ok(out, human));
    }
    let mut effective_project = project.clone();
    if auto_bound {
        effective_project.profile = bound_profile.clone();
        effective_project.subprofile = bound_subprofile.clone();
    }

    let mut subsystems = draft.subsystems.clone().unwrap_or_default();
    let mut dependencies = draft.dependencies.clone().unwrap_or_default();
    let crown_jewels = draft.crown_jewels.clone().unwrap_or_default();
    let new_slices = build_recon_slices(&draft);

    let is_web = project.target.kind == "web" && project.target.sources.is_some();
    let resolved = recon_web::resolve_components(store, &project)?;
    recon_web::validate_draft_components(
        draft.slices.iter().flatten().flat_map(|s| s.components.iter()),
        &resolved.list,
    )?;
    let mut component_subsystems = std::collections::BTreeMap::new();
    let mut endpoints = recon_web::StaticEndpoints::default();
    let mut notes: Vec<String> = Vec::new();

    if args.skip_bridges {
        if is_web {
            notes.push("coverage limited: rea calls skipped (--skip-bridges); observed Exchanges only".to_string());
        }
    } else {
        let home_dir = resolve_home_dir()?;
        let bridge_host = BridgeHost::discover(&home_dir, None).ok();
        let probe_ctx = ActionContext {
            project: &effective_project,
            workspace_root: store.root(),
            vault_dir: &store.vault_dir(),
            bridge_host: bridge_host.as_ref(),
            runner: &runner,
            confirmation,
            probe: &probe,
            home_dir: Some(&home_dir),
        };
        if let Some(adapter) = registry.get(&effective_project.subprofile) {
            let probed = adapter.recon_probe(&probe_ctx, &triage)?;
            if subsystems.is_empty() {
                subsystems = probed.subsystems;
            }
            if dependencies.is_empty() {
                dependencies = probed.dependencies;
            }
        }
        if is_web {
            let (per_component, component_deps) = recon_web::probe_components(&probe_ctx, &resolved.list)?;
            component_subsystems = per_component;
            // The draft's dependencies win; probed names are merged only when it supplied none.
            if draft.dependencies.as_deref().unwrap_or_default().is_empty() {
                for dep in component_deps {
                    if !dependencies.contains(&dep) {
                        dependencies.push(dep);
                    }
                }
            }
            endpoints = recon_web::static_endpoints(&probe_ctx, store, &resolved.list);
            notes.append(&mut endpoints.notes);
        }
    }

    if subsystems.is_empty() {
        subsystems.push(SubsystemSummary {
            name: "core".to_string(),
            summary: format!(
                "Triaged {} target ({}, {})",
                triage.subprofile, triage.format, triage.arch
            ),
            entry_points: vec![project.target.location.clone()],
        });
    }

    let start_now = now_rfc3339();
    let run_id = format!("recon-{}", start_now.replace(':', "-"));
    let done_now = now_rfc3339();
    let slice_queue: Vec<String> = new_slices.iter().map(|s| s.id.clone()).collect();
    let (coverage, sensitive_files) = if is_web {
        let (observed, observed_notes) = recon_web::observed_endpoints(store.root());
        notes.extend(observed_notes);
        (
            build_coverage(&endpoints.contract, &endpoints.frontend, &observed),
            recon_web::sensitive_from_inventories(store),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let report = ReconReport {
        schema_version: SCHEMA_VERSION,
        triage,
        subsystems,
        dependencies,
        crown_jewels,
        slice_queue,
        completed_at: done_now.clone(),
        components: recon_web::summaries(&resolved.list),
        component_subsystems,
        topology: recon_web::topology(&resolved.list),
        coverage,
        sensitive_files,
        coverage_note: (!notes.is_empty()).then(|| notes.join("; ")),
    };
    if resolved.discovered {
        recon_web::commit_components(store, &resolved.list)?;
    }

    let (state, slices) = store.mutate_atomically(|snap| {
        if snap.state.recon_completed {
            return Err(RecastError::InvalidTransition {
                message: "recon has already been completed".to_string(),
            });
        }
        if auto_bound {
            snap.project.profile = bound_profile.clone();
            snap.project.subprofile = bound_subprofile.clone();
        }
        workflow_engine::start_recon(&mut snap.state, &run_id, &start_now)?;
        let project_cfg = snap.project.clone();
        workflow_engine::complete_recon(
            &project_cfg,
            &mut snap.state,
            &mut snap.slices,
            new_slices,
            &done_now,
        )?;
        snap.recon = Some(report.clone());
        let mut sorted: Vec<SliceRecord> = snap.slices.values().cloned().collect();
        sorted.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
        Ok((snap.state.clone(), sorted))
    })?;

    let human = format!(
        "Recon completed (subprofile={}, slices={}{}).",
        report.triage.subprofile,
        slices.len(),
        if state.pause.is_some() {
            ", paused at after_recon"
        } else {
            ""
        }
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "recon": report,
            "state": state,
            "slices": slices,
        }),
        human,
    ))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn recon_draft_rejects_bad_schema_version_and_seeds_slices() {
        let dir = TempDir::new().unwrap();
        let bad = dir.path().join("bad.json");
        fs::write(&bad, r#"{"schema_version":99}"#).unwrap();
        assert_eq!(load_recon_draft(&bad).unwrap_err().exit_code(), 2);

        let good = dir.path().join("good.json");
        fs::write(
            &good,
            r#"{"schema_version":1,"slices":[{"id":"auth","group":"security","order":2,"depends_on":[]}]}"#,
        )
        .unwrap();
        let draft = load_recon_draft(&good).unwrap();
        let slices = build_recon_slices(&draft);
        assert_eq!(slices.len(), 1);
        assert_eq!(slices[0].id, "auth");
        assert_eq!(slices[0].group, "security");
        assert_eq!(slices[0].order, 2);

        let default_slices = build_recon_slices(&ReconDraftInput::default());
        assert_eq!(default_slices.len(), 1);
        assert_eq!(default_slices[0].id, "s1");
    }
}
