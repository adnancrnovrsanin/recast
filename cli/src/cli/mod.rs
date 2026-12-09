pub mod components;
pub mod db;
pub mod http;
pub mod recon_web;
pub mod stacks;
pub mod tools;
pub mod workflow;
pub mod workspace;

use std::io::{Read as _, Write as _};
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::error::{RecastError, Result};
use crate::state_store::StateStore;

#[derive(Debug, Parser)]
#[command(name = "recast", version, about = "Evidence-led legacy software migration and study harness")]
pub struct Cli {
    /// Workspace root directory containing .recast/ (defaults to current working directory)
    #[arg(long, global = true, value_name = "PATH")]
    pub workspace: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize a new .recast/ workspace
    Init(workspace::InitArgs),

    /// Show project, runtime state, slices, ledger summary, and studies
    Status,

    /// Manage Slices across Study, Decide, Build, Check, Verify, Route, and Reopen
    Slice {
        #[command(subcommand)]
        command: workflow::SliceCommands,
    },

    /// Configure project-level settings in .recast/project.json
    Project {
        #[command(subcommand)]
        command: workspace::ProjectCommands,
    },

    /// Manage Claims in the Evidence Ledger
    Claim {
        #[command(subcommand)]
        command: workflow::ClaimCommands,
    },

    /// Manage Evidence artifacts in the Vault and Ledger
    Evidence {
        #[command(subcommand)]
        command: workspace::EvidenceCommands,
    },

    /// Inspect or resume Milestone and Escalation pauses
    Pause {
        #[command(subcommand)]
        command: workspace::PauseCommands,
    },

    /// Manage standalone Study sessions without arming Migration active_run
    Study {
        #[command(subcommand)]
        command: workspace::StudyCommands,
    },

    /// Dispatch host SessionStart and Stop hooks
    Hook {
        #[command(subcommand)]
        command: tools::HookCommands,
    },

    /// Inspect installed tools and versions for a Profile
    Doctor(workspace::DoctorArgs),

    /// Prepare ~/.recast/venv, Ghidra/JDK config, and gated package installs
    Setup(workspace::SetupArgs),

    /// Deterministic directory and SQLite diff utilities
    Diff {
        #[command(subcommand)]
        command: tools::DiffCommands,
    },

    /// Run Recon triage and optional bridge probes to populate the Slice Queue
    Recon(workflow::ReconArgs),

    /// Manage and query the persistent loopback PyGhidra daemon
    Ghidra {
        #[command(subcommand)]
        command: tools::GhidraCommands,
    },

    /// Discover, list, show, and adjust web Components
    Component {
        #[command(subcommand)]
        command: components::ComponentCommands,
    },

    /// Configure Target and Candidate Stacks
    Stack {
        #[command(subcommand)]
        command: stacks::StackCommands,
    },

    /// Dump, diff, and seed-export datastore schemas
    Db {
        #[command(subcommand)]
        command: db::DbCommands,
    },

    /// Replay recorded HTTP Exchanges and compare responses
    Http {
        #[command(subcommand)]
        command: http::HttpCommands,
    },

    /// Invoke a ProfileAdapter tool action (trust-gated for dynamic execution)
    Tool(tools::ToolArgs),
}

pub(crate) struct CommandOutput {
    pub exit_code: i32,
    pub json: Value,
    pub human: String,
    /// Text printed to stdout exactly as given, instead of `human` or the JSON envelope.
    pub raw: Option<String>,
}

impl CommandOutput {
    pub fn ok(json: Value, human: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            json,
            human: human.into(),
            raw: None,
        }
    }

    /// Output printed verbatim (no trailing newline added), e.g. `db schema --emit`.
    pub fn raw(text: String) -> Self {
        Self { exit_code: 0, json: Value::Null, human: String::new(), raw: Some(text) }
    }
}

fn resolve_store(workspace: Option<&PathBuf>) -> Result<StateStore> {
    let root = match workspace {
        Some(path) => path.clone(),
        None => std::env::current_dir()?,
    };
    Ok(StateStore::new(root))
}

fn dispatch(cli: Cli) -> Result<CommandOutput> {
    let store = resolve_store(cli.workspace.as_ref())?;
    match cli.command {
        Commands::Init(args) => workspace::cmd_init(&store, args),
        Commands::Status => workspace::cmd_status(&store),
        Commands::Slice { command } => workflow::cmd_slice(&store, command),
        Commands::Project { command } => workspace::cmd_project(&store, command),
        Commands::Claim { command } => workflow::cmd_claim(&store, command),
        Commands::Evidence { command } => workspace::cmd_evidence(&store, command),
        Commands::Pause { command } => workspace::cmd_pause(&store, command),
        Commands::Study { command } => workspace::cmd_study(&store, command),
        Commands::Doctor(args) => workspace::cmd_doctor(&store, args),
        Commands::Setup(args) => workspace::cmd_setup(&store, args),
        Commands::Diff { command } => tools::cmd_diff(command),
        Commands::Recon(args) => workflow::cmd_recon(&store, args),
        Commands::Ghidra { command } => tools::cmd_ghidra(&store, command),
        Commands::Component { command } => components::cmd_component(&store, command),
        Commands::Stack { command } => stacks::cmd_stack(&store, command),
        Commands::Db { command } => db::cmd_db(&store, command),
        Commands::Http { command } => http::cmd_http(&store, command),
        Commands::Tool(args) => tools::cmd_tool(&store, args),
        Commands::Hook { .. } => unreachable!("hook subcommand is dispatched before standard CLI output"),
    }
}

fn emit_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(rendered) => println!("{rendered}"),
        Err(err) => println!(
            "{{\"ok\":false,\"error_code\":\"json_error\",\"message\":\"{}\",\"exit_code\":2}}",
            err.to_string().replace('"', "\\\"")
        ),
    }
}

fn emit_error(json_mode: bool, err: &RecastError) -> i32 {
    let exit_code = err.exit_code();
    if json_mode {
        emit_json(&json!({
            "ok": false,
            "error_code": err.code(),
            "message": err.to_string(),
            "exit_code": exit_code,
        }));
    } else {
        eprintln!("error [{}]: {err}", err.code());
    }
    exit_code
}

/// Entry point for the `recast` binary, returning process exit code (`0`, `1`, or `2`).
pub fn run_from_env() -> i32 {
    let json_flag_hint = std::env::args_os().any(|arg| arg == "--json");
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if !err.use_stderr() {
                let _ = err.print();
                return 0;
            }
            if json_flag_hint {
                emit_json(&json!({
                    "ok": false,
                    "error_code": "invalid_arguments",
                    "message": err.to_string().trim(),
                    "exit_code": 2,
                }));
                return 2;
            }
            let _ = err.print();
            return 2;
        }
    };

    let json_mode = cli.json;
    if let Commands::Hook { command } = cli.command {
        let fallback_cwd = cli
            .workspace
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let mut raw_stdin = String::new();
        let _ = std::io::stdin().read_to_string(&mut raw_stdin);
        let output = tools::run_hook(command, &raw_stdin, &fallback_cwd);
        if !output.is_empty() {
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(output.as_bytes());
            let _ = stdout.flush();
        }
        return 0;
    }

    match dispatch(cli) {
        Ok(out) => {
            if let Some(raw) = &out.raw {
                print!("{raw}");
                let _ = std::io::stdout().flush();
            } else if json_mode {
                emit_json(&out.json);
            } else if out.exit_code == 0 {
                println!("{}", out.human);
            } else {
                eprintln!("{}", out.human);
            }
            out.exit_code
        }
        Err(err) => emit_error(json_mode, &err),
    }
}
