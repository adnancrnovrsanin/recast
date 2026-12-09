//! `recast stack` subcommands: `set`, `up`, `down`, `status`, `logs`, `reset`, `seed`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};

use crate::check_runner::{CommandRunner, OsCommandRunner};
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::stack::{ResetStrategy, SeedSpec, StackConfig, StackKind, StackSide};
use crate::stacks::health::UreqHealthProbe;
use crate::stacks::process::OsProcessLauncher;
use crate::stacks::{
    free_port, generate_target_override, project_name, stack_down, stack_logs, stack_reset, stack_seed,
    snapshot_restore, snapshot_take_for, stack_status, stack_up, GenerateInput, SnapshotSource, StackEnv,
};
use crate::state_store::StateStore;
use crate::trust_guard::confirmation_from_process;

use super::workspace::canonical_existing;
use super::CommandOutput;

const OVERRIDE_REL: &str = ".recast/stacks/target/override.yaml";

#[derive(Debug, Subcommand)]
pub enum StackCommands {
    /// Configure the Target or Candidate Stack (a managed Target Stack is generated for Compose)
    Set(Box<StackSetArgs>),
    /// Start a Stack and wait until it is healthy
    Up(StackOpArgs),
    /// Stop a Stack (idempotent); `--volumes` also removes a Compose Stack's volumes
    Down(StackDownArgs),
    /// Show whether a Stack is running
    Status(StackOpArgs),
    /// Copy a Stack's logs into the Vault
    Logs(StackOpArgs),
    /// Stop, reset, restart, and seed a Stack
    Reset(StackOpArgs),
    /// Run a Stack's seed command
    Seed(StackOpArgs),
    /// Take a Snapshot of the Target's datastores into `.recast/cache/snapshots/`
    Snapshot(StackSnapshotArgs),
    /// Load a Snapshot into a Stack's datastores
    Restore(StackRestoreArgs),
}

#[derive(Debug, Args)]
pub struct StackSnapshotArgs {
    /// Snapshots are taken from the Target side only
    #[arg(value_parser = ["target"])]
    pub side: String,

    /// Snapshot name (a safe identifier)
    #[arg(long)]
    pub name: String,

    /// `stack`, `dump:<file>`, or `running:<project>` (arrives in Phase B)
    #[arg(long, value_name = "SOURCE")]
    pub from: String,

    /// Limit the Snapshot to one datastore Component (needed with `dump:<file>` and several)
    #[arg(long, value_name = "ID")]
    pub component: Option<String>,

    /// Consent to reading data from a running or attached project
    #[arg(long)]
    pub consent_data: bool,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct StackRestoreArgs {
    #[command(flatten)]
    pub op: StackOpArgs,

    /// Name of the Snapshot to load
    #[arg(long, value_name = "NAME")]
    pub snapshot: String,
}

#[derive(Debug, Args)]
pub struct StackOpArgs {
    /// Which Stack to operate on
    #[arg(value_enum)]
    pub side: SideArg,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct StackDownArgs {
    #[command(flatten)]
    pub op: StackOpArgs,

    /// Also remove the Stack's own volumes (Compose Stacks)
    #[arg(long)]
    pub volumes: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SideArg {
    Target,
    Candidate,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    Compose,
    Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ResetArg {
    Recreate,
    Restore,
}

#[derive(Debug, Args)]
pub struct StackSetArgs {
    /// Which Stack to configure
    #[arg(value_enum)]
    pub side: SideArg,

    /// Stack kind
    #[arg(long, value_enum)]
    pub kind: KindArg,

    /// Compose file (repeatable); defaults to the Target's `compose_files` on `target`
    #[arg(long = "compose-file", value_name = "FILE")]
    pub compose_file: Vec<String>,

    /// Compose env file passed as `--env-file`
    #[arg(long = "compose-env-file", value_name = "FILE")]
    pub compose_env_file: Option<String>,

    /// Origin override as key=url (repeatable)
    #[arg(long, value_name = "KEY=URL")]
    pub origin: Vec<String>,

    /// Acknowledge an external dependency env name (repeatable)
    #[arg(long = "ack-external", value_name = "NAME")]
    pub ack_external: Vec<String>,

    /// Compose service the seed command runs in
    #[arg(long = "seed-component", value_name = "COMPONENT")]
    pub seed_component: Option<String>,

    /// One argument of the seed command (repeatable, in order)
    #[arg(long = "seed-cmd", value_name = "ARG", allow_hyphen_values = true)]
    pub seed_cmd: Vec<String>,

    /// Reset strategy
    #[arg(long, value_enum)]
    pub reset: Option<ResetArg>,

    /// Snapshot `reset: restore` loads
    #[arg(long, value_name = "NAME")]
    pub snapshot: Option<String>,

    /// Borrowed Component ID (repeatable)
    #[arg(long, value_name = "ID")]
    pub borrowed: Vec<String>,

    /// Working directory of a `command` Stack
    #[arg(long, value_name = "DIR")]
    pub cwd: Option<String>,

    /// Health URL polled until a non-5xx response (`command` Stacks)
    #[arg(long = "health-url", value_name = "URL")]
    pub health_url: Option<String>,

    /// One argument of the reset command (repeatable, in order; `command` Stacks)
    #[arg(long = "reset-command", value_name = "ARG", allow_hyphen_values = true)]
    pub reset_command: Vec<String>,

    /// `KEY=VALUE` env file loaded into a `command` Stack's process
    #[arg(long = "env-file", value_name = "FILE")]
    pub env_file: Option<String>,

    /// Env name holding the datastore DSN (`command` Stacks)
    #[arg(long = "datastore-dsn-env", value_name = "NAME")]
    pub datastore_dsn_env: Option<String>,

    /// `start` argv for `--kind command` (after `--`)
    #[arg(last = true)]
    pub argv: Vec<String>,
}

pub(super) fn side_of(arg: SideArg) -> StackSide {
    match arg {
        SideArg::Target => StackSide::Target,
        SideArg::Candidate => StackSide::Candidate,
    }
}

fn absolute_text(path: PathBuf) -> Result<String> {
    let abs = std::path::absolute(&path)?;
    Ok(abs.to_string_lossy().replace('\\', "/"))
}

fn parse_origins(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    pairs
        .iter()
        .map(|pair| match pair.split_once('=') {
            Some((key, url)) if !key.is_empty() && !url.is_empty() => Ok((key.to_string(), url.to_string())),
            _ => Err(RecastError::SchemaInvalid {
                message: format!("--origin expects key=url, got '{pair}'"),
            }),
        })
        .collect()
}

fn strategy(arg: Option<ResetArg>) -> ResetStrategy {
    match arg {
        Some(ResetArg::Restore) => ResetStrategy::Restore,
        _ => ResetStrategy::Recreate,
    }
}

fn base_config(args: &StackSetArgs, side: StackSide, root: &std::path::Path, kind: StackKind) -> StackConfig {
    let seed = (!args.seed_cmd.is_empty() || args.seed_component.is_some())
        .then(|| SeedSpec { component: args.seed_component.clone(), argv: args.seed_cmd.clone() });
    StackConfig {
        kind,
        managed: true,
        origins: BTreeMap::new(),
        reset: strategy(args.reset),
        snapshot: args.snapshot.clone(),
        seed,
        wait_timeout_secs: 180,
        compose_files: Vec::new(),
        compose_env_file: None,
        project_name: Some(project_name(root, side)),
        docker_context: None,
        external_env: Vec::new(),
        acknowledged_external: Vec::new(),
        borrowed: args.borrowed.clone(),
        port_map: BTreeMap::new(),
        cwd: None,
        start: Vec::new(),
        stop: None,
        reset_command: Vec::new(),
        env_file: None,
        health_url: None,
        datastore_dsn_env: None,
    }
}

fn cli_files(args: &StackSetArgs) -> Result<Vec<String>> {
    args.compose_file
        .iter()
        .map(|f| canonical_existing("--compose-file", f, false))
        .collect()
}

fn cli_env_file(args: &StackSetArgs) -> Result<Option<String>> {
    args.compose_env_file
        .as_deref()
        .map(|f| canonical_existing("--compose-env-file", f, false))
        .transpose()
}

/// Result of `stack set`: the JSON document and the human-readable summary.
#[derive(Debug)]
pub struct StackSetOutcome {
    pub json: serde_json::Value,
    pub human: String,
}

/// `stack set` with an injectable runner (for `docker compose config`) and port allocator.
pub fn stack_set_with(
    store: &StateStore,
    args: &StackSetArgs,
    runner: &dyn CommandRunner,
    alloc: &mut dyn FnMut(Option<u16>) -> Result<u16>,
) -> Result<StackSetOutcome> {
    if matches!(args.kind, KindArg::Command) {
        return command_stack_set(store, args);
    }
    if !args.argv.is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: "trailing `-- <argv...>` is only used by `--kind command`".to_string(),
        });
    }
    let side = side_of(args.side);
    let project = store.load_project()?;
    let origin_overrides = parse_origins(&args.origin)?;
    let mut config = base_config(args, side, store.root(), StackKind::Compose);
    let sources = project.target.sources.clone().unwrap_or_default();
    config.docker_context = sources.docker_context.clone();
    let user_files = {
        let given = cli_files(args)?;
        if given.is_empty() && side == StackSide::Target {
            sources.compose_files.clone()
        } else {
            given
        }
    };
    if user_files.is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: "stack set --kind compose needs --compose-file (or Target compose files)".to_string(),
        });
    }
    config.compose_env_file = match cli_env_file(args)? {
        Some(file) => Some(file),
        None if side == StackSide::Target => sources.compose_env_file.clone(),
        None => None,
    };
    config.compose_files = user_files.clone();

    if side == StackSide::Candidate {
        config.origins = origin_overrides;
        let saved = config.clone();
        store.mutate_atomically(|snap| {
            snap.project.stacks.candidate = Some(config);
            Ok(())
        })?;
        let human = format!("Candidate Stack stored ({} compose file(s)).", saved.compose_files.len());
        return Ok(StackSetOutcome { json: json!({"ok": true, "side": "candidate", "stack": saved}), human });
    }

    let previous = project.stacks.target.as_ref();
    let docker = DockerCli::new(runner, sources.docker_context.clone(), store.root().to_path_buf());
    let model = docker.compose_config(&user_files, config.compose_env_file.as_deref())?;
    let no_ports = BTreeMap::new();
    let generated = generate_target_override(
        &GenerateInput {
            model: &model,
            source_dirs: &sources.source_dirs,
            target_url: sources.url.as_deref(),
            previous_ports: previous.map_or(&no_ports, |s| &s.port_map),
        },
        alloc,
    )?;

    let override_path = absolute_text(store.root().join(OVERRIDE_REL))?;
    store.write_text_atomic(std::path::Path::new(&override_path), &generated.yaml)?;

    let mut acknowledged: BTreeSet<String> =
        previous.map(|s| s.acknowledged_external.clone()).unwrap_or_default().into_iter().collect();
    acknowledged.extend(args.ack_external.iter().cloned());
    let external_names: BTreeSet<String> = generated.external_env.iter().map(|e| e.name.clone()).collect();

    config.compose_files.push(override_path.clone());
    config.origins = generated.origins.clone();
    config.origins.extend(origin_overrides);
    config.port_map = generated.port_map.clone();
    config.external_env = external_names.into_iter().collect();
    config.acknowledged_external = acknowledged.into_iter().collect();
    let saved = config.clone();
    store.mutate_atomically(|snap| {
        snap.project.stacks.target = Some(config);
        Ok(())
    })?;

    let mut lines = vec![format!("Managed Target Stack override: {override_path}")];
    lines.extend(generated.port_map.iter().map(|(key, host)| format!("port: {key} -> 127.0.0.1:{host}")));
    let mut pending = Vec::new();
    for dep in &generated.external_env {
        if !saved.acknowledged_external.contains(&dep.name) {
            lines.push(format!(
                "external dependency: {}.{} -> {} (acknowledge with --ack-external {})",
                dep.service, dep.name, dep.host, dep.name
            ));
            pending.push(json!({"service": dep.service, "name": dep.name, "host": dep.host}));
        }
    }
    let json = json!({
        "ok": true,
        "side": "target",
        "override_path": override_path,
        "port_map": saved.port_map,
        "origins": saved.origins,
        "replaced_binds": generated.replaced_binds,
        "unacknowledged_external": pending,
        "stack": saved,
    });
    Ok(StackSetOutcome { json, human: lines.join("\n") })
}

/// `stack set --kind command`: the trailing `-- <argv...>` is the `start` command.
fn command_stack_set(store: &StateStore, args: &StackSetArgs) -> Result<StackSetOutcome> {
    let side = side_of(args.side);
    if args.argv.is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: "stack set --kind command needs the start command after `--`".to_string(),
        });
    }
    let project = store.load_project()?;
    let mut config = base_config(args, side, store.root(), StackKind::Command);
    config.project_name = None;
    config.borrowed = Vec::new();
    config.start = args.argv.clone();
    config.cwd = args.cwd.as_deref().map(|d| canonical_existing("--cwd", d, true)).transpose()?;
    config.health_url = args.health_url.clone();
    config.reset_command = args.reset_command.clone();
    config.env_file = args.env_file.as_deref().map(|f| canonical_existing("--env-file", f, false)).transpose()?;
    config.datastore_dsn_env = args.datastore_dsn_env.clone();
    config.origins = parse_origins(&args.origin)?;
    let mut acknowledged: BTreeSet<String> = project
        .stacks
        .get(side)
        .map(|s| s.acknowledged_external.clone())
        .unwrap_or_default()
        .into_iter()
        .collect();
    acknowledged.extend(args.ack_external.iter().cloned());
    config.acknowledged_external = acknowledged.into_iter().collect();
    let saved = config.clone();
    store.mutate_atomically(|snap| {
        match side {
            StackSide::Target => snap.project.stacks.target = Some(config),
            StackSide::Candidate => snap.project.stacks.candidate = Some(config),
        }
        Ok(())
    })?;
    let human = format!("{} command Stack stored (start: {}).", side.as_str(), saved.start.join(" "));
    Ok(StackSetOutcome { json: json!({"ok": true, "side": side.as_str(), "stack": saved}), human })
}

fn with_env<T>(
    store: &StateStore,
    args: &StackOpArgs,
    f: impl FnOnce(&StackEnv, StackSide) -> Result<T>,
) -> Result<T> {
    let project = store.load_project()?;
    let env = StackEnv {
        store,
        project: &project,
        runner: &OsCommandRunner,
        launcher: &OsProcessLauncher,
        health: &UreqHealthProbe,
        confirmation: confirmation_from_process(args.confirm_target_exec),
    };
    f(&env, side_of(args.side))
}

fn parse_snapshot_source(from: &str) -> Result<SnapshotSource> {
    match from.split_once(':') {
        None if from == "stack" => Ok(SnapshotSource::Stack),
        Some(("dump", file)) if !file.is_empty() => Ok(SnapshotSource::DumpFile(PathBuf::from(file))),
        Some(("running", _)) => Err(RecastError::GateBlocked {
            message: "attaching to running projects arrives in Phase B".to_string(),
        }),
        _ => Err(RecastError::SchemaInvalid {
            message: format!("--from expects stack, dump:<file>, or running:<project>, got '{from}'"),
        }),
    }
}

fn done(side: StackSide, op: &str) -> CommandOutput {
    CommandOutput::ok(json!({"ok": true, "side": side.as_str(), "op": op}), format!("{} Stack {op}: done.", side.as_str()))
}

pub fn format_stack_status_human(side: StackSide, json: &Value) -> String {
    let running = json["running"].as_bool().unwrap_or(false);
    if json["kind"] == "compose" {
        let services: Vec<String> = json["services"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .map(|s| {
                let name = s["Service"].as_str().unwrap_or("?");
                let state = s["State"].as_str().unwrap_or("unknown");
                match s["Health"].as_str().filter(|h| !h.is_empty()) {
                    Some(health) => format!("{name}={state} ({health})"),
                    None => format!("{name}={state}"),
                }
            })
            .collect();
        if services.is_empty() {
            format!("{} Stack running: {running} (no services)", side.as_str())
        } else {
            format!("{} Stack running: {running} ({})", side.as_str(), services.join(", "))
        }
    } else {
        format!("{} Stack running: {running}", side.as_str())
    }
}

pub(crate) fn cmd_stack(store: &StateStore, command: StackCommands) -> Result<CommandOutput> {
    match command {
        StackCommands::Set(args) => {
            let out = stack_set_with(store, &args, &OsCommandRunner, &mut free_port)?;
            Ok(CommandOutput::ok(out.json, out.human))
        }
        StackCommands::Up(args) => with_env(store, &args, |env, side| {
            let json = stack_up(env, side)?;
            let human = if json["already_running"] == true {
                format!("{} Stack already running.", side.as_str())
            } else {
                format!("{} Stack is up.", side.as_str())
            };
            Ok(CommandOutput::ok(json, human))
        }),
        StackCommands::Down(args) => with_env(store, &args.op, |env, side| {
            stack_down(env, side, args.volumes)?;
            Ok(done(side, "down"))
        }),
        StackCommands::Status(args) => with_env(store, &args, |env, side| {
            let json = stack_status(env, side)?;
            let human = format_stack_status_human(side, &json);
            Ok(CommandOutput::ok(json, human))
        }),
        StackCommands::Logs(args) => with_env(store, &args, |env, side| {
            let path = stack_logs(env, side)?;
            Ok(CommandOutput::ok(json!({"ok": true, "side": side.as_str(), "log": path}), format!("Logs stored at {path}")))
        }),
        StackCommands::Reset(args) => with_env(store, &args, |env, side| {
            stack_reset(env, side)?;
            Ok(done(side, "reset"))
        }),
        StackCommands::Seed(args) => with_env(store, &args, |env, side| {
            stack_seed(env, side)?;
            Ok(done(side, "seed"))
        }),
        StackCommands::Snapshot(args) => {
            let source = parse_snapshot_source(&args.from)?;
            let op = StackOpArgs { side: SideArg::Target, confirm_target_exec: args.confirm_target_exec };
            with_env(store, &op, |env, _| {
                let manifest =
                    snapshot_take_for(env, &args.name, source, args.consent_data, args.component.as_deref())?;
                let human = format!("Snapshot '{}' stored in .recast/cache/snapshots/{}/", args.name, args.name);
                Ok(CommandOutput::ok(json!({"ok": true, "snapshot": manifest}), human))
            })
        }
        StackCommands::Restore(args) => with_env(store, &args.op, |env, side| {
            snapshot_restore(env, side, &args.snapshot)?;
            Ok(CommandOutput::ok(
                json!({"ok": true, "side": side.as_str(), "op": "restore", "snapshot": args.snapshot}),
                format!("{} Stack restored from Snapshot '{}'.", side.as_str(), args.snapshot),
            ))
        }),
    }
}
