use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;

use crate::check_runner::OsCommandRunner;
use crate::error::{RecastError, Result};
use crate::schema::ledger::{ClaimStatus, Evidence};
use crate::schema::project::{
    IsolationMode, ProjectConfig, ProjectMode, TargetSources, TrustLevel, UiCheckCmdConfig,
};
use crate::schema::slice::SliceRecord;
use crate::schema::stack::StackKind;
use crate::schema::state::ResumeStrategy;
use crate::schema::study::{StudyRecord, StudyStatus};
use crate::schema::{now_rfc3339, validate_safe_id, SCHEMA_VERSION};
use crate::setup_doctor::{
    resolve_lucy_look_compare, run_doctor, run_doctor_components, run_setup, DoctorReport, OsToolProbe,
    SetupOptions,
};
use crate::state_store::StateStore;
use crate::workflow_engine;

use super::CommandOutput;

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ProjectModeArg {
    Migration,
    Study,
}

impl From<ProjectModeArg> for ProjectMode {
    fn from(value: ProjectModeArg) -> Self {
        match value {
            ProjectModeArg::Migration => Self::Migration,
            ProjectModeArg::Study => Self::Study,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum IsolationModeArg {
    LegacyPort,
    CleanRoom,
}

impl From<IsolationModeArg> for IsolationMode {
    fn from(value: IsolationModeArg) -> Self {
        match value {
            IsolationModeArg::LegacyPort => Self::LegacyPort,
            IsolationModeArg::CleanRoom => Self::CleanRoom,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum TrustLevelArg {
    Prompt,
    Trusted,
    SandboxOnly,
}

impl From<TrustLevelArg> for TrustLevel {
    fn from(value: TrustLevelArg) -> Self {
        match value {
            TrustLevelArg::Prompt => Self::Prompt,
            TrustLevelArg::Trusted => Self::Trusted,
            TrustLevelArg::SandboxOnly => Self::SandboxOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum ResumeStrategyArg {
    ReopenedFirst,
    FinishActive,
}

impl From<ResumeStrategyArg> for ResumeStrategy {
    fn from(value: ResumeStrategyArg) -> Self {
        match value {
            ResumeStrategyArg::ReopenedFirst => Self::ReopenedFirst,
            ResumeStrategyArg::FinishActive => Self::FinishActive,
        }
    }
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Target binary, repository, artifact path, or http(s) URL (optional with a source flag)
    #[arg(long)]
    pub target: Option<String>,

    /// Target kind (e.g., binary, repo, dll, web); defaults to web with a source flag or URL
    #[arg(long)]
    pub kind: Option<String>,

    /// Web source directory (repeatable)
    #[arg(long)]
    pub source_dir: Vec<String>,

    /// Docker Compose file (repeatable)
    #[arg(long)]
    pub compose_file: Vec<String>,

    /// Docker Compose env file
    #[arg(long)]
    pub compose_env_file: Option<String>,

    /// Project mode
    #[arg(long, value_enum, default_value_t = ProjectModeArg::Migration)]
    pub mode: ProjectModeArg,

    /// Isolation mode
    #[arg(long, value_enum, default_value_t = IsolationModeArg::CleanRoom)]
    pub isolation: IsolationModeArg,

    /// Target execution trust level
    #[arg(long, value_enum, default_value_t = TrustLevelArg::Prompt)]
    pub trust: TrustLevelArg,

    /// Architecture/platform profile
    #[arg(long, default_value = "generic")]
    pub profile: String,

    /// Subprofile specialization (defaults to profile)
    #[arg(long)]
    pub subprofile: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceCommands {
    /// Ingest a file into .recast/vault/ and record an Evidence entry in the Ledger
    Add(EvidenceAddArgs),
}

#[derive(Debug, Args)]
pub struct EvidenceAddArgs {
    /// Evidence identifier (auto-generated as ev-<n> if omitted)
    #[arg(long)]
    pub id: Option<String>,

    /// Evidence kind (e.g., trace, disassembly, fixture, screenshot)
    #[arg(long)]
    pub kind: String,

    /// Source file to ingest into the Vault
    #[arg(long)]
    pub file: PathBuf,

    /// Concise summary of what this evidence establishes
    #[arg(long)]
    pub summary: String,

    /// Subdirectory inside .recast/vault/
    #[arg(long, default_value = "evidence")]
    pub subdir: String,
}

#[derive(Debug, Subcommand)]
pub enum PauseCommands {
    /// Show the current pause state, if any
    Status,

    /// Clear an active Milestone or Escalation pause
    Resume(PauseResumeArgs),
}

#[derive(Debug, Args)]
pub struct PauseResumeArgs {
    /// Required when resuming a claim_refuted escalation
    #[arg(long, value_enum)]
    pub strategy: Option<ResumeStrategyArg>,
}

#[derive(Debug, Subcommand)]
pub enum ProjectCommands {
    /// Configure external ui_check_cmd command and timeout on .recast/project.json
    UiCheck(ProjectUiCheckArgs),
}

#[derive(Debug, Args)]
pub struct ProjectUiCheckArgs {
    /// Timeout in seconds for ui_check_cmd (default 120s so vision judges report their own timeout first)
    #[arg(long, default_value_t = 120)]
    pub timeout_secs: u64,

    /// Auto-configure Lucy's skills/look/scripts/look-compare.mjs using the detected or configured Lucy checkout
    #[arg(long)]
    pub lucy: bool,

    /// Repeated command arguments (alternative to trailing `-- <COMMAND>...`)
    #[arg(long = "cmd", allow_hyphen_values = true, action = clap::ArgAction::Append)]
    pub cmd_args: Vec<String>,

    /// Trailing command and arguments after `--` (or extra look-compare flags when --lucy is set)
    #[arg(last = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum StudyCommands {
    /// Start an isolated Study session without touching RuntimeState.active_run
    Start(StudyStartArgs),

    /// Finish an active Study session with a summary and optional Evidence IDs
    Finish(StudyFinishArgs),
}

#[derive(Debug, Args)]
pub struct StudyStartArgs {
    /// Study identifier (auto-generated as st-<n> if omitted)
    #[arg(long)]
    pub id: Option<String>,

    /// Target module, symbol, or artifact being studied
    #[arg(long)]
    pub target: String,
}

#[derive(Debug, Args)]
pub struct StudyFinishArgs {
    /// Study identifier
    pub id: String,

    /// Concise findings summary
    #[arg(long)]
    pub summary: String,

    /// Supporting Evidence ID(s) in the Ledger
    #[arg(long = "evidence")]
    pub evidence: Vec<String>,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Target profile or subprofile scope (desktop, desktop:*, web, web:*, web:stack, or all)
    #[arg(long, default_value = "all")]
    pub profile: String,

    /// Check the union of tools needed by the workspace's Components (requires a workspace)
    #[arg(long, conflicts_with = "profile")]
    pub components: bool,
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Target profile or subprofile scope (desktop, desktop:native, desktop:dotnet, desktop:java, desktop:electron, desktop:pyinstaller, web, or all)
    #[arg(long, default_value = "all")]
    pub profile: String,

    /// Approve running system package managers (winget, brew, npm) and cloning Lucy for missing tools
    #[arg(long = "yes-pkg-mgr")]
    pub yes_pkg_mgr: bool,

    /// Approve cloning Lucy into ~/.recast/lucy (if missing) and wiring detected AI host plugins
    #[arg(long = "install-lucy")]
    pub install_lucy: bool,

    /// Path to an existing Ghidra installation directory
    #[arg(long = "ghidra-dir")]
    pub ghidra_dir: Option<PathBuf>,

    /// Path to an existing JDK home directory
    #[arg(long = "jdk-home")]
    pub jdk_home: Option<PathBuf>,

    /// Path to an existing CFR decompiler JAR file
    #[arg(long = "cfr-jar")]
    pub cfr_jar: Option<PathBuf>,

    /// Path to an existing Lucy checkout directory
    #[arg(long = "lucy-dir")]
    pub lucy_dir: Option<PathBuf>,

    /// Path to Recast Python bridges/ directory (containing pyproject.toml)
    #[arg(long = "bridges-dir")]
    pub bridges_dir: Option<PathBuf>,

    /// Plan setup actions without running installation commands
    #[arg(long)]
    pub dry_run: bool,
}

pub(crate) fn resolve_home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .ok_or_else(|| RecastError::ToolError {
            tool: "setup_doctor".to_string(),
            message: "could not determine home directory (HOME/USERPROFILE unset)".to_string(),
        })
}

fn doctor_components_report(store: &StateStore, probe: &OsToolProbe, home_dir: &std::path::Path) -> Result<DoctorReport> {
    let project = store.load_project()?;
    let components = match store.load_components()? {
        Some(doc) => doc.components,
        None => match project.target.sources.as_ref() {
            Some(sources) => super::components::discover_for_sources(sources, store)?,
            None => Vec::new(),
        },
    };
    let stacks_use_compose = [project.stacks.target.as_ref(), project.stacks.candidate.as_ref()]
        .into_iter()
        .flatten()
        .any(|stack| stack.kind == StackKind::Compose);
    run_doctor_components(&components, stacks_use_compose, probe, home_dir)
}

pub(crate) fn cmd_doctor(store: &StateStore, args: DoctorArgs) -> Result<CommandOutput> {
    let home_dir = resolve_home_dir()?;
    let probe = OsToolProbe;
    let report = if args.components {
        doctor_components_report(store, &probe, &home_dir)?
    } else {
        run_doctor(&args.profile, &probe, &home_dir)?
    };
    let exit_code = if report.ok { 0 } else { 1 };
    let missing: Vec<&str> = report
        .tools
        .iter()
        .filter(|t| !t.installed)
        .map(|t| t.name.as_str())
        .collect();
    let human = if missing.is_empty() {
        format!(
            "Doctor passed for profile '{}' ({} tools checked).",
            report.profile,
            report.tools.len()
        )
    } else {
        let header = if report.ok {
            format!(
                "Doctor passed required checks for profile '{}', but missing dependencies were found: {}",
                report.profile,
                missing.join(", ")
            )
        } else {
            format!(
                "Doctor found missing tools for profile '{}': {}",
                report.profile,
                missing.join(", ")
            )
        };
        let mut lines = vec![header];
        for tool in report.tools.iter().filter(|t| !t.installed) {
            if let Some(fix) = &tool.fix {
                let tag = if tool.required { "required" } else { "needed for full analysis" };
                lines.push(format!("  - {} ({tag}): {}", tool.name, fix));
            }
        }
        lines.join("\n")
    };
    Ok(CommandOutput {
        raw: None,
        exit_code,
        json: serde_json::to_value(&report)?,
        human,
    })
}

fn is_bridges_package_dir(dir: &std::path::Path) -> bool {
    dir.is_dir() && dir.join("pyproject.toml").is_file()
}

fn resolve_bridges_dir(
    workspace_root: &std::path::Path,
    explicit: Option<&std::path::Path>,
    current_exe: Option<&std::path::Path>,
    compile_manifest_dir: Option<&str>,
) -> Result<Option<PathBuf>> {
    if let Some(dir) = explicit {
        if !dir.is_dir() {
            return Err(RecastError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("bridges directory does not exist: {}", dir.display()),
            )));
        }
        return Ok(Some(dir.to_path_buf()));
    }

    let ws_bridges = workspace_root.join("bridges");
    if is_bridges_package_dir(&ws_bridges) {
        return Ok(Some(ws_bridges));
    }

    if let Some(exe) = current_exe {
        for ancestor in exe.ancestors() {
            let cand = ancestor.join("bridges");
            if is_bridges_package_dir(&cand) {
                return Ok(Some(cand));
            }
        }
    }

    if let Some(manifest_dir) = compile_manifest_dir {
        if let Some(parent) = std::path::Path::new(manifest_dir).parent() {
            let cand = parent.join("bridges");
            if is_bridges_package_dir(&cand) {
                return Ok(Some(cand));
            }
        }
    }

    Ok(None)
}

pub(crate) fn cmd_setup(store: &StateStore, args: SetupArgs) -> Result<CommandOutput> {
    let home_dir = resolve_home_dir()?;
    let probe = OsToolProbe;
    let runner = OsCommandRunner;
    let current_exe = std::env::current_exe().ok();
    let bridges_dir = resolve_bridges_dir(
        store.root(),
        args.bridges_dir.as_deref(),
        current_exe.as_deref(),
        option_env!("CARGO_MANIFEST_DIR"),
    )?;
    let opts = SetupOptions {
        profile: args.profile,
        approve_pkg_manager: args.yes_pkg_mgr,
        install_lucy: args.install_lucy,
        ghidra_dir: args.ghidra_dir,
        jdk_home: args.jdk_home,
        cfr_jar: args.cfr_jar,
        lucy_dir: args.lucy_dir,
        dry_run: args.dry_run,
    };
    let report = run_setup(&opts, &probe, &runner, &home_dir, bridges_dir.as_deref())?;
    let mut human = format!(
        "Setup {} for profile '{}' ({} action(s), venv={}).",
        if report.dry_run { "dry-run" } else { "completed" },
        report.profile,
        report.actions.len(),
        report.venv_dir.display()
    );
    for w in &report.warnings {
        human.push_str("\nwarning: ");
        human.push_str(w);
    }
    let mut json_val = serde_json::to_value(&report)?;
    if let Some(obj) = json_val.as_object_mut() {
        obj.insert("ok".to_string(), json!(true));
    }
    Ok(CommandOutput::ok(json_val, human))
}

#[derive(Debug, Serialize)]
struct LedgerSummary {
    evidence_count: usize,
    claims_total: usize,
    proven: usize,
    inferred: usize,
    unknown: usize,
    waived: usize,
    refuted: usize,
}

/// Canonicalizes an existing path and returns it with `/` separators and no `\?\` prefix.
pub(crate) fn canonical_existing(flag: &str, raw: &str, want_dir: bool) -> Result<String> {
    let path = PathBuf::from(raw);
    let ok = if want_dir { path.is_dir() } else { path.is_file() };
    if !ok {
        return Err(RecastError::SchemaInvalid {
            message: format!(
                "{flag} {raw} does not exist or is not a {}",
                if want_dir { "directory" } else { "file" }
            ),
        });
    }
    let canon = fs::canonicalize(&path).map_err(|err| RecastError::SchemaInvalid {
        message: format!("{flag} {raw} cannot be resolved: {err}"),
    })?;
    let text = canon.to_string_lossy().replace('\\', "/");
    Ok(text.strip_prefix("//?/").map(str::to_string).unwrap_or(text))
}

fn is_http_url(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

pub(crate) fn cmd_init(store: &StateStore, args: InitArgs) -> Result<CommandOutput> {
    let target = args.target.map(|t| t.trim().to_string());
    if target.as_deref() == Some("") {
        return Err(RecastError::GateBlocked {
            message: "init --target must not be blank".to_string(),
        });
    }
    if args.kind.as_deref().is_some_and(|k| k.trim().is_empty()) {
        return Err(RecastError::GateBlocked {
            message: "init --kind must not be blank".to_string(),
        });
    }
    let has_source = !args.source_dir.is_empty() || !args.compose_file.is_empty();
    if target.is_none() && !has_source {
        return Err(RecastError::GateBlocked {
            message: "init needs --target, --source-dir, or --compose-file".to_string(),
        });
    }
    let url_target = target.as_deref().is_some_and(is_http_url);
    let kind = match args.kind {
        Some(kind) => {
            if has_source && kind != "web" {
                return Err(RecastError::SchemaInvalid {
                    message: format!(
                        "--source-dir and --compose-file imply --kind web, not '{kind}'"
                    ),
                });
            }
            kind
        }
        None if has_source || url_target => "web".to_string(),
        None => "binary".to_string(),
    };

    let source_dirs = args
        .source_dir
        .iter()
        .map(|d| canonical_existing("--source-dir", d, true))
        .collect::<Result<Vec<_>>>()?;
    let compose_files = args
        .compose_file
        .iter()
        .map(|f| canonical_existing("--compose-file", f, false))
        .collect::<Result<Vec<_>>>()?;
    let compose_env_file = args
        .compose_env_file
        .as_deref()
        .map(|f| canonical_existing("--compose-env-file", f, false))
        .transpose()?;

    let location = target
        .clone()
        .or_else(|| compose_files.first().cloned())
        .or_else(|| source_dirs.first().cloned())
        .unwrap_or_default();
    let subprofile = args.subprofile.unwrap_or_else(|| args.profile.clone());
    let mut project = ProjectConfig::new(
        args.mode.into(),
        args.isolation.into(),
        args.trust.into(),
        args.profile,
        subprofile,
        kind.clone(),
        location,
    );
    if kind == "web" {
        let sources = TargetSources {
            url: target.filter(|t| is_http_url(t)),
            source_dirs,
            compose_files,
            compose_env_file,
            ..TargetSources::default()
        };
        if sources != TargetSources::default() {
            project.target.sources = Some(sources);
        }
    }
    store.init_workspace(project.clone())?;
    let human = format!(
        "Initialized recast workspace at {} (mode={:?}, isolation={:?}, trust={:?})",
        store.recast_dir().display(),
        project.project_mode,
        project.isolation_mode,
        project.target.trust
    );
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "workspace": store.root().to_string_lossy(),
            "project": project,
        }),
        human,
    ))
}

pub(crate) fn cmd_status(store: &StateStore) -> Result<CommandOutput> {
    let project = store.load_project()?;
    let state = store.load_state()?;
    let ledger = store.load_ledger()?;
    let mut slices: Vec<SliceRecord> = store.load_all_slices()?.into_values().collect();
    slices.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
    let studies: Vec<StudyRecord> = store.load_all_studies()?.into_values().collect();

    let summary = LedgerSummary {
        evidence_count: ledger.evidence.len(),
        claims_total: ledger.claims.len(),
        proven: ledger
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Proven)
            .count(),
        inferred: ledger
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Inferred)
            .count(),
        unknown: ledger
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Unknown)
            .count(),
        waived: ledger
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Waived)
            .count(),
        refuted: ledger
            .claims
            .iter()
            .filter(|c| c.status == ClaimStatus::Refuted)
            .count(),
    };

    let paused_str = match &state.pause {
        Some(p) => format!("paused ({})", p.reason_code),
        None => "active".to_string(),
    };
    let human = format!(
        "Workspace: {} | Status: {} | Recon: {} | Slices: {} | Claims: {} (proven {}) | Studies: {}",
        store.root().display(),
        paused_str,
        if state.recon_completed { "done" } else { "pending" },
        slices.len(),
        summary.claims_total,
        summary.proven,
        studies.len()
    );

    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "project": project,
            "state": state,
            "slices": slices,
            "ledger": summary,
            "studies": studies,
        }),
        human,
    ))
}

pub(crate) fn cmd_evidence(store: &StateStore, command: EvidenceCommands) -> Result<CommandOutput> {
    match command {
        EvidenceCommands::Add(args) => cmd_evidence_add(store, args),
    }
}

/// Ingest `bytes` into the Vault and record them as Evidence under an automatic `ev-N` ID.
pub(crate) fn register_evidence_bytes(
    store: &StateStore,
    subdir: &str,
    filename: &str,
    bytes: &[u8],
    kind: &str,
    summary: &str,
) -> Result<Evidence> {
    register_evidence_with_id(store, None, subdir, filename, bytes, kind, summary)
}

fn validate_evidence_args(id: Option<&str>, subdir: &str, kind: &str, summary: &str) -> Result<()> {
    validate_safe_id(subdir)?;
    if let Some(id) = id {
        validate_safe_id(id)?;
    }
    if kind.trim().is_empty() || summary.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "evidence add requires non-blank --kind and --summary".to_string(),
        });
    }
    Ok(())
}

fn register_evidence_with_id(
    store: &StateStore,
    id: Option<String>,
    subdir: &str,
    filename: &str,
    bytes: &[u8],
    kind: &str,
    summary: &str,
) -> Result<Evidence> {
    validate_evidence_args(id.as_deref(), subdir, kind, summary)?;

    let ledger = store.load_ledger()?;
    let ev_id = match id {
        Some(id) => {
            if ledger.evidence.iter().any(|e| e.id == id) {
                return Err(RecastError::InvalidTransition {
                    message: format!("evidence '{id}' already exists"),
                });
            }
            id
        }
        None => {
            let mut n = ledger.evidence.len() + 1;
            while ledger
                .evidence
                .iter()
                .any(|e| e.id == format!("ev-{n}"))
            {
                n += 1;
            }
            format!("ev-{n}")
        }
    };

    let (vault_path, sha256) = store.ingest_vault_bytes(subdir, filename, bytes)?;

    let evidence = Evidence {
        id: ev_id,
        kind: kind.to_string(),
        vault_path,
        sha256,
        summary: summary.to_string(),
        created_at: now_rfc3339(),
    };

    store.mutate_atomically(|snap| {
        if snap.ledger.evidence.iter().any(|e| e.id == evidence.id) {
            return Err(RecastError::InvalidTransition {
                message: format!("evidence '{}' already exists", evidence.id),
            });
        }
        snap.ledger.evidence.push(evidence.clone());
        Ok(evidence)
    })
}

fn cmd_evidence_add(store: &StateStore, args: EvidenceAddArgs) -> Result<CommandOutput> {
    validate_evidence_args(args.id.as_deref(), &args.subdir, &args.kind, &args.summary)?;
    let filename = args
        .file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RecastError::PathTraversal {
            message: format!("invalid evidence file path: {}", args.file.display()),
        })?
        .to_string();
    let bytes = fs::read(&args.file)?;
    let stored = register_evidence_with_id(
        store,
        args.id,
        &args.subdir,
        &filename,
        &bytes,
        &args.kind,
        &args.summary,
    )?;

    let human = format!("Recorded evidence '{}' at {}", stored.id, stored.vault_path);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "evidence": stored,
        }),
        human,
    ))
}

pub(crate) fn cmd_pause(store: &StateStore, command: PauseCommands) -> Result<CommandOutput> {
    match command {
        PauseCommands::Status => {
            let state = store.load_state()?;
            let human = match &state.pause {
                Some(p) => format!("Paused ({:?}: {}): {}", p.kind, p.reason_code, p.message),
                None => "Workspace is not paused.".to_string(),
            };
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "paused": state.pause.is_some(),
                    "pause": state.pause,
                }),
                human,
            ))
        }
        PauseCommands::Resume(args) => {
            let strategy = args.strategy.map(Into::into);
            let state = store.mutate_atomically(|snap| {
                workflow_engine::resolve_pause(&mut snap.state, &mut snap.slices, strategy)?;
                Ok(snap.state.clone())
            })?;
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "state": state,
                }),
                "Resumed workspace pause.",
            ))
        }
    }
}

pub(crate) fn cmd_project(store: &StateStore, command: ProjectCommands) -> Result<CommandOutput> {
    match command {
        ProjectCommands::UiCheck(args) => {
            if args.lucy && !args.cmd_args.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: "pass either --lucy or --cmd, not both".to_string(),
                });
            }
            if !args.lucy && !args.cmd_args.is_empty() && !args.command.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: "pass either --cmd or trailing `-- <command>`, not both".to_string(),
                });
            }
            let command = if args.lucy {
                let home_dir = resolve_home_dir()?;
                let script = resolve_lucy_look_compare(&home_dir, &OsToolProbe)?.ok_or_else(
                    || RecastError::ToolError {
                        tool: "lucy".to_string(),
                        message: "Lucy checkout not found; run 'recast setup --install-lucy' or 'recast setup --lucy-dir <path>' first".to_string(),
                    },
                )?;
                let mut cmd = vec![
                    "node".to_string(),
                    script.to_string_lossy().into_owned(),
                ];
                cmd.extend(args.command);
                cmd
            } else if !args.command.is_empty() {
                args.command
            } else {
                args.cmd_args
            };
            if command.is_empty() {
                return Err(RecastError::GateBlocked {
                    message: "project ui-check requires a non-empty command".to_string(),
                });
            }
            if args.timeout_secs == 0 {
                return Err(RecastError::GateBlocked {
                    message: "project ui-check --timeout-secs must be > 0".to_string(),
                });
            }
            let cfg = UiCheckCmdConfig {
                command,
                timeout_secs: args.timeout_secs,
            };
            let project = store.mutate_atomically(|snap| {
                snap.project.ui_check_cmd = Some(cfg.clone());
                Ok(snap.project.clone())
            })?;
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "project": project,
                }),
                format!("Configured project.ui_check_cmd ({}s timeout).", args.timeout_secs),
            ))
        }
    }
}

pub(crate) fn cmd_study(store: &StateStore, command: StudyCommands) -> Result<CommandOutput> {
    match command {
        StudyCommands::Start(args) => cmd_study_start(store, args),
        StudyCommands::Finish(args) => cmd_study_finish(store, args),
    }
}

fn cmd_study_start(store: &StateStore, args: StudyStartArgs) -> Result<CommandOutput> {
    if args.target.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "study start --target must not be blank".to_string(),
        });
    }
    let existing = store.load_all_studies()?;
    let study_id = match args.id {
        Some(id) => {
            validate_safe_id(&id)?;
            if existing.contains_key(&id) {
                return Err(RecastError::InvalidTransition {
                    message: format!("study '{id}' already exists"),
                });
            }
            id
        }
        None => {
            let mut n = existing.len() + 1;
            while existing.contains_key(&format!("st-{n}")) {
                n += 1;
            }
            format!("st-{n}")
        }
    };

    let study = StudyRecord {
        schema_version: SCHEMA_VERSION,
        id: study_id,
        target: args.target,
        status: StudyStatus::Active,
        evidence_ids: Vec::new(),
        summary: String::new(),
        started_at: now_rfc3339(),
        finished_at: None,
    };
    store.save_study(&study)?;

    let human = format!("Started study '{}' on target '{}'", study.id, study.target);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "study": study,
        }),
        human,
    ))
}

fn cmd_study_finish(store: &StateStore, args: StudyFinishArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.id)?;
    for ev_id in &args.evidence {
        validate_safe_id(ev_id)?;
    }
    if args.summary.trim().is_empty() {
        return Err(RecastError::GateBlocked {
            message: "study finish --summary must not be blank".to_string(),
        });
    }
    let mut study = store.load_study(&args.id)?;
    if study.status == StudyStatus::Finished {
        return Err(RecastError::InvalidTransition {
            message: format!("study '{}' is already finished", study.id),
        });
    }

    let ledger = store.load_ledger()?;
    for ev_id in &args.evidence {
        if !ledger.evidence.iter().any(|e| e.id == *ev_id) {
            return Err(RecastError::NotFound {
                message: format!("evidence '{ev_id}' not found"),
            });
        }
    }
    for ev_id in args.evidence {
        if !study.evidence_ids.contains(&ev_id) {
            study.evidence_ids.push(ev_id);
        }
    }

    study.status = StudyStatus::Finished;
    study.summary = args.summary;
    study.finished_at = Some(now_rfc3339());
    store.save_study(&study)?;

    let human = format!("Finished study '{}'", study.id);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "study": study,
        }),
        human,
    ))
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn resolve_bridges_dir_prefers_explicit_then_workspace_exe_and_manifest() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        let exe_root = dir.path().join("install");
        let exe_path = exe_root.join("bin/recast");
        let manifest_root = dir.path().join("repo");
        let manifest_cli = manifest_root.join("cli");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(exe_path.parent().unwrap()).unwrap();
        fs::create_dir_all(&manifest_cli).unwrap();

        // Missing explicit path returns exit 2 error.
        let err = resolve_bridges_dir(
            &ws,
            Some(&dir.path().join("missing")),
            Some(&exe_path),
            manifest_cli.to_str(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        // None when nothing has bridges/pyproject.toml.
        assert_eq!(
            resolve_bridges_dir(&ws, None, Some(&exe_path), manifest_cli.to_str()).unwrap(),
            None
        );

        // Falls back to compile-time manifest parent bridges/.
        let manifest_bridges = manifest_root.join("bridges");
        fs::create_dir_all(&manifest_bridges).unwrap();
        fs::write(manifest_bridges.join("pyproject.toml"), "[project]\n").unwrap();
        assert_eq!(
            resolve_bridges_dir(&ws, None, Some(&exe_path), manifest_cli.to_str()).unwrap(),
            Some(manifest_bridges.clone())
        );

        // Prefers exe ancestor sibling bridges/ over manifest fallback.
        let exe_bridges = exe_root.join("bridges");
        fs::create_dir_all(&exe_bridges).unwrap();
        fs::write(exe_bridges.join("pyproject.toml"), "[project]\n").unwrap();
        assert_eq!(
            resolve_bridges_dir(&ws, None, Some(&exe_path), manifest_cli.to_str()).unwrap(),
            Some(exe_bridges.clone())
        );

        // Prefers workspace bridges/ over exe ancestor.
        let ws_bridges = ws.join("bridges");
        fs::create_dir_all(&ws_bridges).unwrap();
        fs::write(ws_bridges.join("pyproject.toml"), "[project]\n").unwrap();
        assert_eq!(
            resolve_bridges_dir(&ws, None, Some(&exe_path), manifest_cli.to_str()).unwrap(),
            Some(ws_bridges.clone())
        );

        // Prefers explicit --bridges-dir over all.
        let explicit = dir.path().join("explicit");
        fs::create_dir_all(&explicit).unwrap();
        assert_eq!(
            resolve_bridges_dir(&ws, Some(&explicit), Some(&exe_path), manifest_cli.to_str())
                .unwrap(),
            Some(explicit)
        );
    }
}
