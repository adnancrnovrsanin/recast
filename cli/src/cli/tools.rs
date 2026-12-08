use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::diff::files::diff_directories;
use crate::diff::sqlite::diff_sqlite;
use crate::error::Result;
use crate::hook_dispatcher::{dispatch_session_start, dispatch_stop, HostKind};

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
