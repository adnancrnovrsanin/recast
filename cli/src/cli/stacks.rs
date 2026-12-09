//! `recast stack` subcommands: `set`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::check_runner::{CommandRunner, OsCommandRunner};
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::stack::{ResetStrategy, SeedSpec, StackConfig, StackKind, StackSide};
use crate::stacks::{free_port, generate_target_override, project_name, GenerateInput};
use crate::state_store::StateStore;

use super::workspace::canonical_existing;
use super::CommandOutput;

const OVERRIDE_REL: &str = ".recast/stacks/target/override.yaml";

#[derive(Debug, Subcommand)]
pub enum StackCommands {
    /// Configure the Target or Candidate Stack (a managed Target Stack is generated for Compose)
    Set(StackSetArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SideArg {
    Target,
    Candidate,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    Compose,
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

    /// Borrowed Component ID (repeatable)
    #[arg(long, value_name = "ID")]
    pub borrowed: Vec<String>,

    /// `start` argv for `--kind command` (after `--`)
    #[arg(last = true)]
    pub argv: Vec<String>,
}

fn side_of(arg: SideArg) -> StackSide {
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

fn base_config(args: &StackSetArgs, side: StackSide, root: &std::path::Path) -> StackConfig {
    let seed = (!args.seed_cmd.is_empty() || args.seed_component.is_some())
        .then(|| SeedSpec { component: args.seed_component.clone(), argv: args.seed_cmd.clone() });
    StackConfig {
        kind: StackKind::Compose,
        managed: true,
        origins: BTreeMap::new(),
        reset: strategy(args.reset),
        snapshot: None,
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
    if !args.argv.is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: "trailing `-- <argv...>` is only used by `--kind command`".to_string(),
        });
    }
    let side = side_of(args.side);
    let project = store.load_project()?;
    let origin_overrides = parse_origins(&args.origin)?;
    let mut config = base_config(args, side, store.root());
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

pub(crate) fn cmd_stack(store: &StateStore, command: StackCommands) -> Result<CommandOutput> {
    match command {
        StackCommands::Set(args) => {
            let out = stack_set_with(store, &args, &OsCommandRunner, &mut free_port)?;
            Ok(CommandOutput::ok(out.json, out.human))
        }
    }
}
