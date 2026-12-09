//! `compose` Stacks: Docker Compose projects driven through `DockerCli`.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::check_runner::CommandOutput;
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::stack::{StackConfig, StackSide};

use super::{StackEnv, UNHEALTHY_LOG_MARKER};

const UNHEALTHY_TAIL_LINES: u32 = 50;

/// What a caller is about to do with a Compose Stack; selects which guards apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackOp {
    Up,
    Down,
    Reset,
    Seed,
    Exec,
    Logs,
    Status,
    Snapshot,
    Restore,
}

fn runtime_path(env: &StackEnv, side: StackSide) -> PathBuf {
    env.store.recast_dir().join("runtime").join("stacks").join(format!("{}.json", side.as_str()))
}

fn config_of<'a>(env: &StackEnv<'a>, side: StackSide) -> Result<&'a StackConfig> {
    env.project.stacks.get(side).ok_or_else(|| RecastError::GateBlocked {
        message: format!("no {0} Stack configured; run recast stack set {0}", side.as_str()),
    })
}

fn port_free(port: u16) -> bool {
    match TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => {
            drop(listener);
            true
        }
        Err(err) => !matches!(err.kind(), std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied),
    }
}

/// Every `port_map` port, and on the candidate side every published port in its files, must
/// bind on loopback.
fn check_ports(
    docker: &DockerCli,
    config: &StackConfig,
    side: StackSide,
    files: &[String],
    env_file: Option<&str>,
) -> Result<()> {
    let mut ports: Vec<u16> = config.port_map.values().copied().collect();
    if side == StackSide::Candidate {
        let model = docker.compose_config(files, env_file)?;
        ports.extend(model.services.values().flat_map(|s| s.ports.iter().filter_map(|p| p.published)));
    }
    match ports.into_iter().find(|port| !port_free(*port)) {
        Some(port) => Err(RecastError::StackPortConflict {
            message: format!("host port {port} is already in use; free it or re-run recast stack set {}", side.as_str()),
        }),
        None => Ok(()),
    }
}

/// Applies the guards for `op`, then returns the Docker CLI, project name, files (override
/// last, as stored), and env file. Nothing reaches Docker before the guards pass. The Trust
/// gate runs earlier, in `stacks::resolve`.
pub fn compose_invocation<'a>(
    env: &StackEnv<'a>,
    side: StackSide,
    op: StackOp,
) -> Result<(DockerCli<'a>, String, Vec<String>, Option<String>)> {
    let config = config_of(env, side)?;
    if !config.managed && matches!(op, StackOp::Up | StackOp::Reset | StackOp::Down | StackOp::Restore | StackOp::Seed) {
        return Err(RecastError::GateBlocked {
            message: format!("unmanaged Stack '{}' is read-only", side.as_str()),
        });
    }
    let starts = matches!(op, StackOp::Up | StackOp::Reset);
    if starts && side == StackSide::Target {
        let missing: Vec<&str> = config
            .external_env
            .iter()
            .filter(|name| !config.acknowledged_external.contains(name))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "external dependencies not acknowledged: {}; run recast stack set target ... --ack-external <NAME>",
                    missing.join(", ")
                ),
            });
        }
    }
    let project = config.project_name.clone().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("{0} Stack has no project_name; run recast stack set {0}", side.as_str()),
    })?;
    let docker = DockerCli::new(env.runner, config.docker_context.clone(), env.store.root().to_path_buf());
    if !docker.daemon_available() {
        return Err(RecastError::DockerUnavailable { message: "the Docker daemon is not reachable".to_string() });
    }
    let files = config.compose_files.clone();
    let env_file = config.compose_env_file.clone();
    // A running Stack holds its own ports, so the check applies only to a fresh start.
    if starts && !runtime_path(env, side).exists() {
        check_ports(&docker, config, side, &files, env_file.as_deref())?;
    }
    Ok((docker, project, files, env_file))
}

fn write_runtime(env: &StackEnv, side: StackSide) -> Result<()> {
    let state = json!({"started_at": chrono::Utc::now().to_rfc3339()});
    env.store.write_text_atomic(&runtime_path(env, side), &serde_json::to_string_pretty(&state)?)
}

fn remove_runtime(env: &StackEnv, side: StackSide) -> Result<()> {
    match fs::remove_file(runtime_path(env, side)) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

fn combined(out: &CommandOutput) -> String {
    format!("{}{}", out.stdout, out.stderr)
}

fn tool_error(what: &str, out: &CommandOutput) -> RecastError {
    RecastError::ToolError {
        tool: "docker".to_string(),
        message: format!("{what} exited with {}: {}", out.exit_code, out.stderr.trim()),
    }
}

struct Invocation<'a> {
    docker: DockerCli<'a>,
    project: String,
    files: Vec<String>,
    env_file: Option<String>,
}

impl Invocation<'_> {
    fn up(&self, env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<Value> {
        // Build on the first target start (no runtime file yet); the candidate always rebuilds.
        let build = side == StackSide::Candidate || !runtime_path(env, side).exists();
        let out = self.docker.compose_up(
            &self.project,
            &self.files,
            self.env_file.as_deref(),
            build,
            true,
            config.wait_timeout_secs,
        )?;
        if out.exit_code != 0 {
            let tail = self
                .docker
                .compose_logs(&self.project, &self.files, self.env_file.as_deref(), None, Some(UNHEALTHY_TAIL_LINES))
                .map(|logs| combined(&logs))
                .unwrap_or_default();
            let stored = env.store.ingest_vault_bytes("stacks", &format!("{}-unhealthy.log", side.as_str()), tail.as_bytes());
            let mut message = format!("{} Stack did not become healthy: {}", side.as_str(), out.stderr.trim());
            match stored {
                Ok((rel, _)) => message = format!("{message}{UNHEALTHY_LOG_MARKER}{rel}"),
                Err(err) => message = format!("{message}; the log tail could not be stored: {err}"),
            }
            // Compose leaves the containers running; stop them so their ports are released.
            let stopped = match self.docker.compose_down(&self.project, &self.files, self.env_file.as_deref(), false) {
                Ok(down) if down.exit_code == 0 => Ok(()),
                Ok(down) => Err(tool_error("compose down", &down).to_string()),
                Err(err) => Err(err.to_string()),
            };
            if let Err(down_err) = stopped {
                let _ = write_runtime(env, side);
                message = format!("{message}; the containers could not be stopped: {down_err}; run recast stack down {}", side.as_str());
            }
            return Err(RecastError::StackUnhealthy { message });
        }
        write_runtime(env, side)?;
        Ok(json!({"ok": true, "side": side.as_str(), "project": self.project, "origins": config.origins}))
    }

    fn down(&self, env: &StackEnv, side: StackSide, volumes: bool) -> Result<()> {
        let out = self.docker.compose_down(&self.project, &self.files, self.env_file.as_deref(), volumes)?;
        if out.exit_code != 0 {
            return Err(tool_error("compose down", &out));
        }
        remove_runtime(env, side)
    }

    fn seed(&self, config: &StackConfig) -> Result<()> {
        let Some(seed) = config.seed.as_ref().filter(|seed| !seed.argv.is_empty()) else {
            return Ok(());
        };
        let service = seed.component.as_deref().ok_or_else(|| RecastError::SchemaInvalid {
            message: "seed has no component; run recast stack set ... --seed-component <id>".to_string(),
        })?;
        let out = self.docker.compose_exec(
            &self.project,
            &self.files,
            self.env_file.as_deref(),
            service,
            &seed.argv,
            None,
            config.wait_timeout_secs,
        )?;
        if out.exit_code != 0 {
            return Err(tool_error("seed command", &out));
        }
        Ok(())
    }
}

fn invoke<'a>(env: &StackEnv<'a>, side: StackSide, op: StackOp) -> Result<Invocation<'a>> {
    let (docker, project, files, env_file) = compose_invocation(env, side, op)?;
    Ok(Invocation { docker, project, files, env_file })
}

pub(super) fn up(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<Value> {
    invoke(env, side, StackOp::Up)?.up(env, side, config)
}

pub(super) fn down(env: &StackEnv, side: StackSide, volumes: bool) -> Result<()> {
    invoke(env, side, StackOp::Down)?.down(env, side, volumes)
}

pub(super) fn reset(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<()> {
    let inv = invoke(env, side, StackOp::Reset)?;
    inv.down(env, side, true)?;
    inv.up(env, side, config)?;
    inv.seed(config)
}

pub(super) fn seed(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<()> {
    invoke(env, side, StackOp::Seed)?.seed(config)
}

pub(super) fn status(env: &StackEnv, side: StackSide) -> Result<Value> {
    let inv = invoke(env, side, StackOp::Status)?;
    let rows = inv.docker.compose_ps(&inv.project, &inv.files, inv.env_file.as_deref())?;
    let services: Vec<Value> = rows
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|row| {
            json!({
                "Service": row.get("Service").cloned().unwrap_or(Value::Null),
                "State": row.get("State").cloned().unwrap_or(Value::Null),
                "Health": row.get("Health").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    Ok(json!({"ok": true, "side": side.as_str(), "kind": "compose", "services": services}))
}

pub(super) fn logs(env: &StackEnv, side: StackSide) -> Result<String> {
    let inv = invoke(env, side, StackOp::Logs)?;
    let out = inv.docker.compose_logs(&inv.project, &inv.files, inv.env_file.as_deref(), None, None)?;
    if out.exit_code != 0 {
        return Err(tool_error("compose logs", &out));
    }
    let (rel, _) = env.store.ingest_vault_bytes("stacks", &format!("{}.log", side.as_str()), combined(&out).as_bytes())?;
    Ok(rel)
}
