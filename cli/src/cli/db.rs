//! `recast db` subcommands: `schema`, `schema-diff`, `check-add`, `seed-export`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::check_runner::OsCommandRunner;
use crate::datastore::diff::{diff_schema, DiffLevel};
use crate::datastore::live::schema_dump;
use crate::datastore::model::{canonical_text, parse_golden, SchemaModel};
use crate::datastore::seed::seed_export;
use crate::error::{RecastError, Result};
use crate::schema::component::ComponentRecord;
use crate::schema::slice::{CheckKind, CheckSpec};
use crate::schema::validate_safe_id;
use crate::stacks::health::UreqHealthProbe;
use crate::stacks::process::OsProcessLauncher;
use crate::stacks::StackEnv;
use crate::state_store::StateStore;
use crate::trust_guard::confirmation_from_process;
use crate::workflow_engine;

use super::stacks::{side_of, SideArg};
use super::CommandOutput;

const CHECK_TIMEOUT_SECS: u64 = 300;
const DEFAULT_SEED_LIMIT: usize = 100;

#[derive(Debug, Subcommand)]
pub enum DbCommands {
    /// Dump a datastore's schema as the neutral model
    Schema(DbSchemaArgs),
    /// Compare a golden schema with a datastore's live schema (exit 0 on match, 1 on difference)
    SchemaDiff(DbSchemaDiffArgs),
    /// Add a schema parity check to a Slice from a golden schema file
    CheckAdd(DbCheckAddArgs),
    /// Export records of named entities as engine-neutral JSON (seed.json)
    SeedExport(DbSeedExportArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LevelArg {
    Full,
    Structure,
}

impl LevelArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Structure => "structure",
        }
    }
}

impl From<LevelArg> for DiffLevel {
    fn from(level: LevelArg) -> Self {
        match level {
            LevelArg::Full => DiffLevel::Full,
            LevelArg::Structure => DiffLevel::Structure,
        }
    }
}

#[derive(Debug, Args)]
pub struct DbSchemaArgs {
    /// Which Stack's datastore to read
    #[arg(long, value_enum)]
    pub side: SideArg,

    /// Datastore Component ID
    #[arg(long)]
    pub component: String,

    /// Write the canonical schema text to this file
    #[arg(long, value_name = "FILE")]
    pub out: Option<PathBuf>,

    /// Print the canonical schema text to stdout, with no extra newline
    #[arg(long)]
    pub emit: bool,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct DbSchemaDiffArgs {
    /// Golden schema file
    #[arg(long, value_name = "FILE")]
    pub golden: PathBuf,

    #[arg(long, value_enum)]
    pub side: SideArg,

    #[arg(long)]
    pub component: String,

    /// Comparison level
    #[arg(long, value_enum, default_value = "full")]
    pub level: LevelArg,

    /// Write the differences as JSON to this file
    #[arg(long, value_name = "FILE")]
    pub report: Option<PathBuf>,

    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct DbCheckAddArgs {
    /// Slice ID
    pub slice: String,

    #[arg(long)]
    pub component: String,

    /// Golden schema file (copied into the check directory)
    #[arg(long, value_name = "FILE")]
    pub golden: PathBuf,

    #[arg(long, value_enum, default_value = "full")]
    pub level: LevelArg,

    /// Check ID (defaults to the first unused `chk-N`)
    #[arg(long)]
    pub id: Option<String>,
}

#[derive(Debug, Args)]
pub struct DbSeedExportArgs {
    #[arg(long, value_enum)]
    pub side: SideArg,

    #[arg(long)]
    pub component: String,

    /// Comma-separated entity names
    #[arg(long, value_delimiter = ',', required = true)]
    pub entities: Vec<String>,

    /// Maximum records per entity
    #[arg(long, default_value_t = DEFAULT_SEED_LIMIT)]
    pub limit: usize,

    /// SQL filter for one entity as `entity:filter` (repeatable)
    #[arg(long = "where", value_name = "ENTITY:FILTER")]
    pub filters: Vec<String>,

    /// Secret-looking field to export anyway (repeatable)
    #[arg(long = "allow-field", value_name = "NAME")]
    pub allow_field: Vec<String>,

    /// Output file (seed.json)
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,

    #[arg(long)]
    pub confirm_target_exec: bool,
}

fn find_component(store: &StateStore, id: &str) -> Result<ComponentRecord> {
    let doc = store.load_components()?.ok_or_else(|| RecastError::NotFound {
        message: "components.json does not exist; run `recast component discover`".to_string(),
    })?;
    doc.components
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(|| RecastError::NotFound { message: format!("component '{id}' not found") })
}

fn with_env<T>(store: &StateStore, confirm: bool, f: impl FnOnce(&StackEnv) -> Result<T>) -> Result<T> {
    let project = store.load_project()?;
    let env = StackEnv {
        store,
        project: &project,
        runner: &OsCommandRunner,
        launcher: &OsProcessLauncher,
        health: &UreqHealthProbe,
        confirmation: confirmation_from_process(confirm),
    };
    f(&env)
}

fn write_file(path: &Path, text: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text)?;
    Ok(())
}

fn read_golden(path: &Path) -> Result<SchemaModel> {
    let text = fs::read_to_string(path).map_err(|e| RecastError::NotFound {
        message: format!("golden schema '{}' cannot be read: {e}", path.display()),
    })?;
    parse_golden(&text)
}

fn cmd_schema(store: &StateStore, args: DbSchemaArgs) -> Result<CommandOutput> {
    let component = find_component(store, &args.component)?;
    let side = side_of(args.side);
    let model = with_env(store, args.confirm_target_exec, |env| schema_dump(env, side, &component))?;
    let text = canonical_text(&model)?;
    if let Some(out) = &args.out {
        write_file(out, &text)?;
    }
    if args.emit {
        return Ok(CommandOutput::raw(text));
    }
    let human = format!(
        "{} schema of '{}': {} entities{}",
        side.as_str(),
        component.id,
        model.entities.len(),
        args.out.as_ref().map(|o| format!(", written to {}", o.display())).unwrap_or_default()
    );
    let json = json!({
        "ok": true,
        "side": side.as_str(),
        "component": component.id,
        "confidence": model.confidence,
        "entity_count": model.entities.len(),
        "out": args.out.as_ref().map(|o| o.to_string_lossy().into_owned()),
        "schema": serde_json::from_str::<serde_json::Value>(&text)?,
    });
    Ok(CommandOutput::ok(json, human))
}

/// Inside a check, a missing input is a tool error (exit 2), not a parity mismatch (exit 1).
fn input_error(err: RecastError) -> RecastError {
    match err {
        RecastError::NotFound { message } => RecastError::SchemaInvalid { message },
        other => other,
    }
}

fn cmd_schema_diff(store: &StateStore, args: DbSchemaDiffArgs) -> Result<CommandOutput> {
    let golden = read_golden(&args.golden).map_err(input_error)?;
    let component = find_component(store, &args.component).map_err(input_error)?;
    let side = side_of(args.side);
    let actual = with_env(store, args.confirm_target_exec, |env| schema_dump(env, side, &component))?;
    let differences = diff_schema(&golden, &actual, args.level.into());
    let rendered = serde_json::to_string_pretty(&differences)?;
    if let Some(report) = &args.report {
        write_file(report, &rendered)?;
    }
    if differences.is_empty() {
        let human = format!("Schema of '{}' matches the golden ({} level).", component.id, args.level.as_str());
        return Ok(CommandOutput::ok(json!({"ok": true, "differences": []}), human));
    }
    Ok(CommandOutput {
        exit_code: 1,
        json: json!({"ok": false, "error_code": "parity_mismatch", "exit_code": 1, "differences": differences}),
        human: rendered,
        raw: None,
    })
}

fn cmd_check_add(store: &StateStore, args: DbCheckAddArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.slice)?;
    if let Some(id) = &args.id {
        validate_safe_id(id)?;
    }
    let component = find_component(store, &args.component)?;
    let golden = read_golden(&args.golden)?;
    let existing = store.load_slice(&args.slice)?;
    let id = args.id.clone().unwrap_or_else(|| {
        (1..).map(|n| format!("chk-{n}")).find(|c| !existing.checks.iter().any(|e| &e.id == c)).unwrap_or_default()
    });
    validate_safe_id(&id)?;

    let dir = store.slice_dir(&args.slice)?.join("checks").join(&id);
    let relative_dir = format!(".recast/slices/{}/checks/{id}", args.slice);
    let copied = format!("{relative_dir}/schema.json");
    let baseline = canonical_text(&golden)?;

    let strings = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    let command = strings(&[
        "recast", "db", "schema-diff", "--golden", &copied, "--side", "candidate", "--component", &component.id,
        "--level", args.level.as_str(),
    ]);
    let baseline_command =
        strings(&["recast", "db", "schema", "--side", "target", "--component", &component.id, "--emit"]);
    let spec = CheckSpec {
        id: id.clone(),
        kind: CheckKind::Parity,
        command,
        baseline_command: Some(baseline_command),
        fixtures_dir: relative_dir,
        timeout_secs: CHECK_TIMEOUT_SECS,
        ui: None,
    };
    // The lock and duplicate-id checks run first; the files are written only once the check is accepted.
    store.mutate_atomically(|snap| {
        workflow_engine::add_slice_check(&mut snap.slices, &args.slice, spec.clone())?;
        fs::create_dir_all(&dir)?;
        write_file(&dir.join("schema.json"), &baseline)?;
        write_file(&dir.join("baseline.golden"), &baseline)
    })?;
    let human = format!("Recorded schema check '{id}' on slice '{}' ({} level).", args.slice, args.level.as_str());
    Ok(CommandOutput::ok(json!({"ok": true, "slice": args.slice, "check": spec}), human))
}

fn parse_filters(raw: &[String]) -> Result<BTreeMap<String, String>> {
    raw.iter()
        .map(|item| {
            item.split_once(':')
                .map(|(entity, filter)| (entity.trim().to_string(), filter.trim().to_string()))
                .ok_or_else(|| RecastError::SchemaInvalid {
                    message: format!("--where '{item}' must look like entity:filter"),
                })
        })
        .collect()
}

fn cmd_seed_export(store: &StateStore, args: DbSeedExportArgs) -> Result<CommandOutput> {
    let component = find_component(store, &args.component)?;
    let side = side_of(args.side);
    let filters = parse_filters(&args.filters)?;
    let seed = with_env(store, args.confirm_target_exec, |env| {
        seed_export(env, side, &component, &args.entities, args.limit, &filters, &args.allow_field)
    })?;
    write_file(&args.out, &serde_json::to_string_pretty(&seed)?)?;
    let counts: BTreeMap<String, usize> = seed["entities"]
        .as_object()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.as_array().map_or(0, Vec::len))).collect())
        .unwrap_or_default();
    let human = format!("Wrote seed for {} entities to {}", counts.len(), args.out.display());
    Ok(CommandOutput::ok(json!({"ok": true, "out": args.out.to_string_lossy(), "counts": counts}), human))
}

pub(crate) fn cmd_db(store: &StateStore, command: DbCommands) -> Result<CommandOutput> {
    match command {
        DbCommands::Schema(args) => cmd_schema(store, args),
        DbCommands::SchemaDiff(args) => cmd_schema_diff(store, args),
        DbCommands::CheckAdd(args) => cmd_check_add(store, args),
        DbCommands::SeedExport(args) => cmd_seed_export(store, args),
    }
}
