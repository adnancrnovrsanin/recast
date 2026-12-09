//! Managed `Stack` generation, configuration, and lifecycle.

pub mod command_stack;
pub mod compose_stack;
pub mod generate;
pub mod health;
pub mod process;
pub mod snapshot;
pub mod yaml;

use serde_json::Value;

use crate::check_runner::CommandRunner;
use crate::error::{RecastError, Result};
use crate::schema::project::ProjectConfig;
use crate::schema::stack::{ResetStrategy, StackConfig, StackKind, StackSide};
use crate::state_store::StateStore;
use crate::trust_guard::{self, Confirmation, TrustAction};

pub use generate::{
    free_port, generate_target_override, project_name, ExternalEnv, GenerateInput, GeneratedOverride,
};
pub use compose_stack::{compose_invocation, StackOp};
pub use snapshot::{snapshot_restore, snapshot_take, snapshot_take_for, SnapshotSource};
use health::HealthProbe;
use process::ProcessLauncher;

/// Precedes the Vault path of the stored unhealthy log tail in a `StackUnhealthy` message.
pub(crate) const UNHEALTHY_LOG_MARKER: &str = "; log tail stored at ";

/// The Vault path of the unhealthy log tail a `StackUnhealthy` message names, when one was stored.
pub fn unhealthy_log_path(message: &str) -> Option<String> {
    let rest = message.split_once(UNHEALTHY_LOG_MARKER)?.1;
    Some(rest.split(['\n', ';']).next().unwrap_or(rest).trim().to_string())
}

/// Everything a Stack operation needs, injected so tests can fake processes and HTTP.
pub struct StackEnv<'a> {
    pub store: &'a StateStore,
    pub project: &'a ProjectConfig,
    pub runner: &'a dyn CommandRunner,
    pub launcher: &'a dyn ProcessLauncher,
    pub health: &'a dyn HealthProbe,
    pub confirmation: Confirmation,
}

/// The configured Stack for `side`, after the `Trust Level` gate for operations that run code.
pub(crate) fn resolve<'a>(env: &StackEnv<'a>, side: StackSide, op: &str, gated: bool) -> Result<&'a StackConfig> {
    let config = env.project.stacks.get(side).ok_or_else(|| RecastError::GateBlocked {
        message: format!("no {0} Stack configured; run recast stack set {0}", side.as_str()),
    })?;
    // Candidate Stacks run Target code only through borrowed Components.
    let runs_target_code = side == StackSide::Target || !config.borrowed.is_empty();
    if gated && runs_target_code {
        trust_guard::authorize(
            env.project.target.trust,
            &TrustAction {
                tool: "stack".to_string(),
                description: format!("{op} Target Stack"),
                target: env.project.target.location.clone(),
            },
            env.confirmation,
        )?;
    }
    Ok(config)
}

pub fn stack_up(env: &StackEnv, side: StackSide) -> Result<Value> {
    let config = resolve(env, side, "up", true)?;
    match config.kind {
        StackKind::Command => command_stack::up(env, side, config),
        StackKind::Compose => compose_stack::up(env, side, config),
    }
}

pub fn stack_down(env: &StackEnv, side: StackSide, volumes: bool) -> Result<()> {
    let config = resolve(env, side, "down", false)?;
    match config.kind {
        StackKind::Command => command_stack::down(env, side, config),
        StackKind::Compose => compose_stack::down(env, side, volumes)
    }
}

/// Read-only: it reads the runtime file and probes a PID, so it needs no Trust gate.
pub fn stack_status(env: &StackEnv, side: StackSide) -> Result<Value> {
    let config = resolve(env, side, "status", false)?;
    match config.kind {
        StackKind::Command => command_stack::status(env, side, config),
        StackKind::Compose => compose_stack::status(env, side),
    }
}

/// Copies the stored logs into the `Vault` and returns the `Vault` path.
pub fn stack_logs(env: &StackEnv, side: StackSide) -> Result<String> {
    let config = resolve(env, side, "logs", true)?;
    match config.kind {
        StackKind::Command => command_stack::logs(env, side),
        StackKind::Compose => compose_stack::logs(env, side),
    }
}

pub fn stack_reset(env: &StackEnv, side: StackSide) -> Result<()> {
    let config = resolve(env, side, "reset", true)?;
    if config.reset == ResetStrategy::Restore {
        let name = config.snapshot.as_deref().ok_or_else(|| RecastError::GateBlocked {
            message: "reset: restore needs --snapshot; run recast stack set ... --snapshot <name>".to_string(),
        })?;
        return snapshot_restore(env, side, name);
    }
    match config.kind {
        StackKind::Command => command_stack::reset(env, side, config),
        StackKind::Compose => compose_stack::reset(env, side, config),
    }
}

pub fn stack_seed(env: &StackEnv, side: StackSide) -> Result<()> {
    let config = resolve(env, side, "seed", true)?;
    match config.kind {
        StackKind::Command => command_stack::seed(env, config),
        StackKind::Compose => compose_stack::seed(env, side, config),
    }
}
