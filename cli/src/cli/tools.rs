use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};

use crate::bridge_host::ghidra_client::GhidraClient;
use crate::bridge_host::BridgeHost;
use crate::check_runner::OsCommandRunner;
use crate::diff::files::diff_directories;
use crate::diff::sqlite::diff_sqlite;
use crate::error::{RecastError, Result};
use crate::hook_dispatcher::{dispatch_session_start, dispatch_stop, HostKind};
use crate::profile_registry::{ActionContext, ProfileRegistry};
use crate::setup_doctor::OsToolProbe;
use crate::state_store::StateStore;
use crate::trust_guard;

use super::workspace::resolve_home_dir;
use super::CommandOutput;

#[derive(Debug, Clone, Copy, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum HostKindArg {
    Claude,
    Codex,
    OpenCode,
    Antigravity,
}

impl From<HostKindArg> for HostKind {
    fn from(value: HostKindArg) -> Self {
        match value {
            HostKindArg::Claude => Self::Claude,
            HostKindArg::Codex => Self::Codex,
            HostKindArg::OpenCode => Self::OpenCode,
            HostKindArg::Antigravity => Self::Antigravity,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum HookCommands {
    /// Dispatch a host SessionStart hook
    SessionStart(HookArgs),
    /// Dispatch a host Stop hook
    Stop(HookArgs),
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Target AI host dialect
    #[arg(long, value_enum)]
    pub host: HostKindArg,
}

pub(crate) fn run_hook(command: HookCommands, raw_stdin: &str, fallback_cwd: &Path) -> String {
    match command {
        HookCommands::SessionStart(args) => {
            dispatch_session_start(args.host.into(), raw_stdin, fallback_cwd)
        }
        HookCommands::Stop(args) => dispatch_stop(args.host.into(), raw_stdin, fallback_cwd),
    }
}

#[derive(Debug, Subcommand)]
pub enum DiffCommands {
    /// Deterministically diff two directory trees by relative path, SHA-256, and size
    Files(DiffPairArgs),
    /// Deterministically diff two SQLite databases by sorted tables and JSON-encoded rows
    Sqlite(DiffPairArgs),
}

#[derive(Debug, Args)]
pub struct DiffPairArgs {
    /// Baseline file or directory path
    pub baseline: PathBuf,
    /// Candidate file or directory path
    pub candidate: PathBuf,
}

pub(crate) fn cmd_diff(command: DiffCommands) -> Result<CommandOutput> {
    match command {
        DiffCommands::Files(args) => {
            let report = diff_directories(&args.baseline, &args.candidate)?;
            let exit_code = if report.identical { 0 } else { 1 };
            let human = if report.identical {
                format!(
                    "Directories are identical ({} vs {}).",
                    args.baseline.display(),
                    args.candidate.display()
                )
            } else {
                format!(
                    "Directories differ: {} changed/added/removed entry(ies).",
                    report.entries.len()
                )
            };
            Ok(CommandOutput {
                raw: None,
                exit_code,
                json: json!({
                    "ok": report.identical,
                    "schema_version": report.schema_version,
                    "identical": report.identical,
                    "entries": report.entries,
                }),
                human,
            })
        }
        DiffCommands::Sqlite(args) => {
            let report = diff_sqlite(&args.baseline, &args.candidate)?;
            let exit_code = if report.identical { 0 } else { 1 };
            let human = if report.identical {
                format!(
                    "SQLite databases are identical ({} vs {}).",
                    args.baseline.display(),
                    args.candidate.display()
                )
            } else {
                format!(
                    "SQLite databases differ across {} table(s).",
                    report.tables.len()
                )
            };
            Ok(CommandOutput {
                raw: None,
                exit_code,
                json: json!({
                    "ok": report.identical,
                    "schema_version": report.schema_version,
                    "identical": report.identical,
                    "tables": report.tables,
                }),
                human,
            })
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum GhidraCommands {
    /// Start or reuse the persistent loopback PyGhidra daemon
    Start(GhidraStartArgs),
    /// Check liveness and metadata of the running PyGhidra daemon
    Status,
    /// Query the running PyGhidra daemon via loopback JSON-RPC 2.0
    Query(GhidraQueryArgs),
    /// Stop the running PyGhidra daemon
    Stop,
}

#[derive(Debug, Args)]
pub struct GhidraStartArgs {
    /// Target binary path (defaults to project Target location)
    #[arg(long)]
    pub binary: Option<PathBuf>,

    /// Analysis backend: pyghidra or stub
    #[arg(long, default_value = "pyghidra")]
    pub backend: String,

    /// Idle auto-shutdown timeout in seconds
    #[arg(long, default_value_t = 1800)]
    pub idle_timeout: u64,
}

#[derive(Debug, Args)]
pub struct GhidraQueryArgs {
    /// JSON-RPC method (list_functions, list_strings, list_imports, list_exports, list_symbols, decompile, xrefs_to, xrefs_from, read_bytes)
    pub method: String,

    /// JSON object of method parameters
    #[arg(long, default_value = "{}")]
    pub params: String,
}

#[derive(Debug, Args)]
pub struct ToolArgs {
    /// Subprofile adapter name (e.g., desktop:native, web)
    pub adapter: String,

    /// Tool action to invoke (e.g., frida_runner, ui_tree, web_cdp, web_proxy)
    pub action: String,

    /// JSON object of action parameters
    #[arg(long, default_value = "{}")]
    pub params: String,

    /// Explicitly authorize running Target bridges under TrustLevel::Prompt
    #[arg(long)]
    pub confirm_target_exec: bool,
}

fn parse_json_object_arg(raw: &str, flag: &str) -> Result<Value> {
    let val: Value = serde_json::from_str(raw).map_err(|err| RecastError::SchemaInvalid {
        message: format!("malformed JSON in {flag}: {err}"),
    })?;
    if !val.is_object() {
        return Err(RecastError::SchemaInvalid {
            message: format!("{flag} must be a JSON object"),
        });
    }
    Ok(val)
}

fn build_ghidra_client(store: &StateStore, backend: &str) -> Result<GhidraClient> {
    let home_dir = resolve_home_dir()?;
    let bridge_host = BridgeHost::discover(&home_dir, None)?;
    Ok(GhidraClient::new(
        store.recast_dir().join("runtime").join("ghidra.json"),
        store.recast_dir().join("cache").join("ghidra"),
        store.vault_dir(),
        bridge_host.python_exe,
        backend,
    ))
}

pub(crate) fn cmd_ghidra(store: &StateStore, command: GhidraCommands) -> Result<CommandOutput> {
    let project = store.load_project()?;
    match command {
        GhidraCommands::Start(args) => {
            let binary_path = match args.binary {
                Some(p) if p.is_absolute() => p,
                Some(p) => store.root().join(p),
                None => {
                    let loc = PathBuf::from(&project.target.location);
                    if loc.is_absolute() {
                        loc
                    } else {
                        store.root().join(loc)
                    }
                }
            };
            let client = build_ghidra_client(store, &args.backend)?;
            let desc = client.ensure_started(&binary_path, args.idle_timeout)?;
            let human = format!(
                "PyGhidra daemon running on 127.0.0.1:{} (pid={}, backend={}).",
                desc.port, desc.pid, args.backend
            );
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "pid": desc.pid,
                    "port": desc.port,
                    "binary_sha256": desc.binary_sha256,
                    "started_at": desc.started_at,
                    "idle_timeout_secs": desc.idle_timeout_secs,
                    "backend": args.backend,
                }),
                human,
            ))
        }
        GhidraCommands::Status => {
            let client = build_ghidra_client(store, "pyghidra")?;
            let status = client.status()?;
            let running = status.is_some();
            let human = match &status {
                Some(info) => format!(
                    "PyGhidra daemon running on 127.0.0.1:{} (pid={}).",
                    info["port"], info["pid"]
                ),
                None => "PyGhidra daemon is not running.".to_string(),
            };
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "running": running,
                    "daemon": status,
                }),
                human,
            ))
        }
        GhidraCommands::Query(args) => {
            let params = parse_json_object_arg(&args.params, "--params")?;
            let client = build_ghidra_client(store, "pyghidra")?;
            let result = client.query(&args.method, params)?;
            let human = format!("Ghidra query '{}' succeeded.", args.method);
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "method": args.method,
                    "result": result,
                }),
                human,
            ))
        }
        GhidraCommands::Stop => {
            let client = build_ghidra_client(store, "pyghidra")?;
            let stopped = client.stop()?;
            let human = if stopped {
                "Stopped PyGhidra daemon.".to_string()
            } else {
                "PyGhidra daemon was not running.".to_string()
            };
            Ok(CommandOutput::ok(
                json!({
                    "ok": true,
                    "stopped": stopped,
                }),
                human,
            ))
        }
    }
}

pub(crate) fn cmd_tool(store: &StateStore, args: ToolArgs) -> Result<CommandOutput> {
    let project = store.load_project()?;
    let params = parse_json_object_arg(&args.params, "--params")?;
    let home_dir = resolve_home_dir()?;
    let bridge_host = BridgeHost::discover(&home_dir, None).ok();
    let runner = OsCommandRunner;
    let probe = OsToolProbe;
    let confirmation = trust_guard::confirmation_from_process(args.confirm_target_exec);

    let registry = ProfileRegistry::default_registry();
    let adapter = registry.require(&args.adapter)?;
    let ctx = ActionContext {
        project: &project,
        workspace_root: store.root(),
        vault_dir: &store.vault_dir(),
        bridge_host: bridge_host.as_ref(),
        runner: &runner,
        confirmation,
        probe: &probe,
        home_dir: Some(&home_dir),
    };

    let result = adapter.execute(&args.action, params, &ctx)?;
    let human = format!("Executed '{}.{}'.", args.adapter, args.action);
    Ok(CommandOutput::ok(
        json!({
            "ok": true,
            "adapter": args.adapter,
            "action": args.action,
            "result": result,
        }),
        human,
    ))
}
