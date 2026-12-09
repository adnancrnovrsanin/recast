//! `command` Stacks: a detached process tree plus optional reset and seed commands.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::check_runner::CommandRequest;
use crate::docker_io::compose_model::env_value_host;
use crate::error::{RecastError, Result};
use crate::schema::stack::{StackConfig, StackSide};

use super::health::wait_healthy;
use super::{StackEnv, UNHEALTHY_LOG_MARKER};

const LOG_TAIL_LINES: usize = 50;

fn runtime_path(env: &StackEnv, side: StackSide) -> PathBuf {
    env.store.recast_dir().join("runtime").join("stacks").join(format!("{}.json", side.as_str()))
}

fn log_path(env: &StackEnv, side: StackSide) -> PathBuf {
    env.store.recast_dir().join("cache").join("stacks").join(format!("{}.log", side.as_str()))
}

fn stack_cwd(env: &StackEnv, config: &StackConfig) -> PathBuf {
    config.cwd.as_deref().map_or_else(|| env.store.root().to_path_buf(), PathBuf::from)
}

/// The PID and process identity in the runtime file, when it exists and parses.
fn recorded(env: &StackEnv, side: StackSide) -> Option<(u32, Option<String>)> {
    let text = fs::read_to_string(runtime_path(env, side)).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    let pid = value.get("pid")?.as_u64().and_then(|pid| u32::try_from(pid).ok())?;
    let identity = value.get("identity").and_then(Value::as_str).map(str::to_string);
    Some((pid, identity))
}

/// The recorded PID when that exact process (same identity) is still running; a PID reused by an
/// unrelated process counts as dead.
fn live_pid(env: &StackEnv, side: StackSide) -> Option<u32> {
    let (pid, identity) = recorded(env, side)?;
    let same_process = matches!(
        (identity, env.launcher.identity(pid)),
        (Some(expected), Some(actual)) if expected == actual
    );
    (env.launcher.is_alive(pid) && same_process).then_some(pid)
}

fn write_runtime(env: &StackEnv, side: StackSide, pid: u32, log: &Path) -> Result<()> {
    let state = json!({
        "pid": pid,
        "identity": env.launcher.identity(pid),
        "started_at": chrono::Utc::now().to_rfc3339(),
        "log": log.to_string_lossy().replace('\\', "/"),
    });
    env.store.write_text_atomic(&runtime_path(env, side), &serde_json::to_string_pretty(&state)?)
}

/// `KEY=VALUE` lines; blank lines and `#` comments are skipped, one pair of quotes is stripped.
fn parse_env_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (key, value) = line.strip_prefix("export ").unwrap_or(line).split_once('=')?;
            let value = value.trim();
            let unquoted = ['"', '\'']
                .iter()
                .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
                .unwrap_or(value);
            Some((key.trim().to_string(), unquoted.to_string()))
        })
        .collect()
}

fn load_env(config: &StackConfig) -> Result<Vec<(String, String)>> {
    match config.env_file.as_deref() {
        Some(file) => {
            let text = fs::read_to_string(file).map_err(|err| RecastError::SchemaInvalid {
                message: format!("cannot read env_file {file}: {err}"),
            })?;
            Ok(parse_env_file(&text))
        }
        None => Ok(Vec::new()),
    }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    host == "localhost" || host == "::1" || host == "0.0.0.0" || host.starts_with("127.")
}

/// Env values (from `env_file` and `datastore_dsn_env`) that point off the machine and are not
/// acknowledged block `up` and `reset`.
fn check_external_env(config: &StackConfig, env_pairs: &[(String, String)], side: StackSide) -> Result<()> {
    let mut pairs = env_pairs.to_vec();
    if let Some(name) = config.datastore_dsn_env.as_deref() {
        if !pairs.iter().any(|(k, _)| k == name) {
            if let Ok(value) = std::env::var(name) {
                pairs.push((name.to_string(), value));
            }
        }
    }
    for (name, value) in &pairs {
        if config.acknowledged_external.contains(name) {
            continue;
        }
        if let Some(host) = env_value_host(name, value).filter(|h| !is_loopback(h)) {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "{name} points to external host {host}; acknowledge it with recast stack set {} ... --ack-external {name}",
                    side.as_str()
                ),
            });
        }
    }
    Ok(())
}

fn run_argv(env: &StackEnv, config: &StackConfig, argv: &[String], env_pairs: &[(String, String)], what: &str) -> Result<()> {
    let Some((program, args)) = argv.split_first() else {
        return Ok(());
    };
    let out = env.runner.run(&CommandRequest {
        program: program.clone(),
        args: args.to_vec(),
        cwd: stack_cwd(env, config),
        timeout_secs: config.wait_timeout_secs,
        stdin: None,
        env: env_pairs.to_vec(),
    })?;
    if out.exit_code != 0 {
        return Err(RecastError::ToolError {
            tool: "stack".to_string(),
            message: format!("{what} exited with {}: {}", out.exit_code, out.stderr.trim()),
        });
    }
    Ok(())
}

fn tail_lines(text: &str, count: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(count);
    let mut out = lines[start..].join("\n");
    out.push('\n');
    out
}

/// Stops the unhealthy process first, then stores the log tail. A failed stop keeps the runtime
/// file so `down` can retry, and is reported in the error.
fn unhealthy(env: &StackEnv, side: StackSide, pid: u32, log: &Path, err: RecastError) -> RecastError {
    if !matches!(err, RecastError::StackUnhealthy { .. }) {
        let _ = env.launcher.kill_tree(pid);
        return err;
    }
    let killed = env.launcher.kill_tree(pid);
    let text = fs::read_to_string(log).unwrap_or_default();
    let tail = tail_lines(&text, LOG_TAIL_LINES);
    let stored = env.store.ingest_vault_bytes("stacks", &format!("{}-unhealthy.log", side.as_str()), tail.as_bytes());
    let mut message = err.to_string();
    if let Err(kill_err) = killed {
        let _ = write_runtime(env, side, pid, log);
        message = format!(
            "{message}; the process (PID {pid}) could not be stopped: {kill_err}; run recast stack down {}",
            side.as_str()
        );
    }
    match stored {
        Ok((rel, _)) => message = format!("{message}{UNHEALTHY_LOG_MARKER}{rel}"),
        Err(store_err) => message = format!("{message}; the log tail could not be stored: {store_err}"),
    }
    RecastError::StackUnhealthy { message }
}

pub(super) fn up(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<Value> {
    if let Some(pid) = live_pid(env, side) {
        return Ok(json!({"ok": true, "side": side.as_str(), "already_running": true, "pid": pid}));
    }
    let env_pairs = load_env(config)?;
    check_external_env(config, &env_pairs, side)?;
    if config.start.is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: format!("{} Stack has no start command; run recast stack set {}", side.as_str(), side.as_str()),
        });
    }
    let log = log_path(env, side);
    if log.exists() {
        fs::remove_file(&log)?;
    }
    let pid = env.launcher.spawn_detached(&config.start, &stack_cwd(env, config), &env_pairs, &log)?;
    if let Some(url) = config.health_url.as_deref() {
        if let Err(err) = wait_healthy(env.health, url, config.wait_timeout_secs) {
            return Err(unhealthy(env, side, pid, &log, err));
        }
    }
    write_runtime(env, side, pid, &log)?;
    Ok(json!({"ok": true, "side": side.as_str(), "already_running": false, "pid": pid, "origins": config.origins}))
}

pub(super) fn down(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<()> {
    if let Some(pid) = live_pid(env, side) {
        match config.stop.as_deref().filter(|argv| !argv.is_empty()) {
            Some(stop) => run_argv(env, config, stop, &load_env(config)?, "stop command")?,
            None => env.launcher.kill_tree(pid)?,
        }
    }
    remove_if_present(&runtime_path(env, side))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

pub(super) fn status(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<Value> {
    let pid = live_pid(env, side);
    Ok(json!({
        "ok": true,
        "side": side.as_str(),
        "kind": "command",
        "running": pid.is_some(),
        "pid": pid,
        "origins": config.origins,
    }))
}

pub(super) fn logs(env: &StackEnv, side: StackSide) -> Result<String> {
    let bytes = fs::read(log_path(env, side)).unwrap_or_default();
    let (rel, _) = env.store.ingest_vault_bytes("stacks", &format!("{}.log", side.as_str()), &bytes)?;
    Ok(rel)
}

pub(super) fn seed(env: &StackEnv, config: &StackConfig) -> Result<()> {
    match config.seed.as_ref().filter(|seed| !seed.argv.is_empty()) {
        Some(seed) => run_argv(env, config, &seed.argv, &load_env(config)?, "seed command"),
        None => Ok(()),
    }
}

pub(super) fn reset(env: &StackEnv, side: StackSide, config: &StackConfig) -> Result<()> {
    let env_pairs = load_env(config)?;
    check_external_env(config, &env_pairs, side)?;
    down(env, side, config)?;
    run_argv(env, config, &config.reset_command, &env_pairs, "reset command")?;
    up(env, side, config)?;
    seed(env, config)
}
