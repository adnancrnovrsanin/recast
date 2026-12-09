//! Managed `Stack` generation, configuration, and lifecycle.

pub mod command_stack;
pub mod generate;
pub mod health;
pub mod process;
pub mod yaml;

use serde_json::Value;

use crate::check_runner::CommandRunner;
use crate::error::{RecastError, Result};
use crate::schema::project::ProjectConfig;
use crate::schema::stack::{StackConfig, StackKind, StackSide};
use crate::state_store::StateStore;
use crate::trust_guard::{self, Confirmation, TrustAction};

pub use generate::{
    free_port, generate_target_override, project_name, ExternalEnv, GenerateInput, GeneratedOverride,
};
use health::HealthProbe;
use process::ProcessLauncher;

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
fn resolve<'a>(env: &StackEnv<'a>, side: StackSide, op: &str, gated: bool) -> Result<&'a StackConfig> {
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

fn compose_pending(op: &str) -> RecastError {
    RecastError::GateBlocked { message: format!("compose Stack '{op}' is not available yet") }
}

pub fn stack_up(env: &StackEnv, side: StackSide) -> Result<Value> {
    let config = resolve(env, side, "up", true)?;
    match config.kind {
        StackKind::Command => command_stack::up(env, side, config),
        StackKind::Compose => Err(compose_pending("up")),
    }
}

pub fn stack_down(env: &StackEnv, side: StackSide, volumes: bool) -> Result<()> {
    let config = resolve(env, side, "down", false)?;
    match config.kind {
        StackKind::Command => command_stack::down(env, side, config),
        StackKind::Compose => {
            let _ = volumes;
            Err(compose_pending("down"))
        }
    }
}

/// Read-only: it reads the runtime file and probes a PID, so it needs no Trust gate.
pub fn stack_status(env: &StackEnv, side: StackSide) -> Result<Value> {
    let config = resolve(env, side, "status", false)?;
    match config.kind {
        StackKind::Command => command_stack::status(env, side, config),
        StackKind::Compose => Err(compose_pending("status")),
    }
}

/// Copies the stored logs into the `Vault` and returns the `Vault` path.
pub fn stack_logs(env: &StackEnv, side: StackSide) -> Result<String> {
    let config = resolve(env, side, "logs", true)?;
    match config.kind {
        StackKind::Command => command_stack::logs(env, side),
        StackKind::Compose => Err(compose_pending("logs")),
    }
}

pub fn stack_reset(env: &StackEnv, side: StackSide) -> Result<()> {
    let config = resolve(env, side, "reset", true)?;
    match config.kind {
        StackKind::Command => command_stack::reset(env, side, config),
        StackKind::Compose => Err(compose_pending("reset")),
    }
}

pub fn stack_seed(env: &StackEnv, side: StackSide) -> Result<()> {
    let config = resolve(env, side, "seed", true)?;
    match config.kind {
        StackKind::Command => command_stack::seed(env, config),
        StackKind::Compose => Err(compose_pending("seed")),
    }
}
