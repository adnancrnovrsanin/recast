use std::path::Path;

use clap::{Args, Subcommand, ValueEnum};

use crate::hook_dispatcher::{dispatch_session_start, dispatch_stop, HostKind};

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
