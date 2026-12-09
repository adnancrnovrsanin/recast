//! The only module that builds `docker` argument vectors.
//!
//! Every invocation goes through the `CommandRunner` seam with an explicit argv, so paths with
//! spaces and drive letters stay single elements. `--context` is applied uniformly.

pub mod compose_model;

use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use crate::error::{RecastError, Result};
use compose_model::{project_compose, ComposeModel};
use regex::Regex;
use serde_json::Value;
use std::path::PathBuf;

const DOCKER: &str = "docker";
const QUICK_TIMEOUT_SECS: u64 = 30;
const CONFIG_TIMEOUT_SECS: u64 = 60;
const COPY_TIMEOUT_SECS: u64 = 300;
const LOGS_TIMEOUT_SECS: u64 = 60;
const UP_BASE_TIMEOUT_SECS: u64 = 600;

/// Parses `docker compose version --short` output such as `2.24.4`, `v5.8.1`, or
/// `2.27.0-desktop.1` into `(major, minor, patch)`.
pub fn parse_compose_version(text: &str) -> Option<(u32, u32, u32)> {
    let line = text.lines().next()?.trim();
    let line = line.strip_prefix('v').unwrap_or(line);
    let mut parts = line.split('.').map(|part| {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    Some((parts.next()??, parts.next()??, parts.next()??))
}

fn missing_variable(stderr: &str) -> Option<String> {
    let re = Regex::new(r"required variable (\S+) is missing").expect("valid regex");
    re.captures(stderr)
        .map(|c| c[1].trim_end_matches(':').to_string())
}

pub struct DockerCli<'a> {
    runner: &'a dyn CommandRunner,
    context: Option<String>,
    cwd: PathBuf,
}

impl<'a> DockerCli<'a> {
    pub fn new(runner: &'a dyn CommandRunner, context: Option<String>, cwd: PathBuf) -> Self {
        Self {
            runner,
            context,
            cwd,
        }
    }

    fn base_args(&self) -> Vec<String> {
        match &self.context {
            Some(context) => vec!["--context".to_string(), context.clone()],
            None => Vec::new(),
        }
    }

    fn run(
        &self,
        args: Vec<String>,
        timeout_secs: u64,
        stdin: Option<Vec<u8>>,
    ) -> Result<CommandOutput> {
        let request = CommandRequest {
            program: DOCKER.to_string(),
            args,
            cwd: self.cwd.clone(),
            timeout_secs,
            stdin,
            env: Vec::new(),
        };
        self.runner.run(&request).map_err(|e| match e {
            RecastError::Timeout { .. } => e,
            other => RecastError::DockerUnavailable {
                message: format!("failed to run docker: {other}"),
            },
        })
    }

    /// `[--context C] compose -p P -f F... [--env-file E]`, shared by every project command.
    fn project_args(&self, project: &str, files: &[String], env_file: Option<&str>) -> Vec<String> {
        let mut args = self.base_args();
        args.extend(["compose".to_string(), "-p".to_string(), project.to_string()]);
        push_files(&mut args, files, env_file);
        args
    }

    pub fn compose_version(&self) -> Result<(u32, u32, u32)> {
        let mut args = self.base_args();
        args.extend(["compose", "version", "--short"].map(String::from));
        let out = self.run(args, QUICK_TIMEOUT_SECS, None)?;
        if out.exit_code != 0 {
            return Err(RecastError::DockerUnavailable {
                message: format!(
                    "`docker compose version` exited {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }
        parse_compose_version(&out.stdout).ok_or_else(|| RecastError::DockerUnavailable {
            message: format!("unrecognized docker compose version: {}", out.stdout.trim()),
        })
    }

    pub fn compose_config(&self, files: &[String], env_file: Option<&str>) -> Result<ComposeModel> {
        let mut args = self.base_args();
        args.extend(["compose", "--profile", "*"].map(String::from));
        push_files(&mut args, files, env_file);
        args.extend(["config", "--format", "json"].map(String::from));
        let out = self.run(args, CONFIG_TIMEOUT_SECS, None)?;
        if out.exit_code != 0 {
            let message = match missing_variable(&out.stderr) {
                Some(name) => format!(
                    "required variable {name} is not set; pass --compose-env-file with a value for {name}"
                ),
                None => out.stderr.trim().to_string(),
            };
            return Err(RecastError::ComposeInvalid { message });
        }
        let json: Value =
            serde_json::from_str(&out.stdout).map_err(|e| RecastError::ComposeInvalid {
                message: format!("compose config output is not valid JSON: {e}"),
            })?;
        project_compose(&json)
    }

    /// Raw `compose` invocation; callers map exit codes.
    pub fn compose(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        args: &[String],
        timeout_secs: u64,
    ) -> Result<CommandOutput> {
        let mut argv = self.project_args(project, files, env_file);
        argv.extend(args.iter().cloned());
        self.run(argv, timeout_secs, None)
    }

    pub fn daemon_available(&self) -> bool {
        let mut args = self.base_args();
        args.extend(["info", "--format", "{{.ServerVersion}}"].map(String::from));
        matches!(self.run(args, QUICK_TIMEOUT_SECS, None), Ok(out) if out.exit_code == 0)
    }

    pub fn compose_up(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        build: bool,
        wait: bool,
        wait_timeout_secs: u64,
    ) -> Result<CommandOutput> {
        let mut args = vec!["up".to_string(), "-d".to_string()];
        if build {
            args.push("--build".into());
        }
        if wait {
            args.extend([
                "--wait".to_string(),
                "--wait-timeout".to_string(),
                wait_timeout_secs.to_string(),
            ]);
        }
        let timeout = UP_BASE_TIMEOUT_SECS + if wait { wait_timeout_secs } else { 0 };
        self.compose(project, files, env_file, &args, timeout)
    }

    pub fn compose_down(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        volumes: bool,
    ) -> Result<CommandOutput> {
        let mut args = vec!["down".to_string()];
        if volumes {
            args.push("--volumes".into());
        }
        self.compose(project, files, env_file, &args, UP_BASE_TIMEOUT_SECS)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compose_exec(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        service: &str,
        argv: &[String],
        stdin: Option<Vec<u8>>,
        timeout_secs: u64,
    ) -> Result<CommandOutput> {
        let mut args = self.project_args(project, files, env_file);
        args.extend(["exec".to_string(), "-T".to_string(), service.to_string()]);
        args.extend(argv.iter().cloned());
        self.run(args, timeout_secs, stdin)
    }

    pub fn compose_cp(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        from: &str,
        to: &str,
    ) -> Result<CommandOutput> {
        let args = ["cp", from, to].map(String::from);
        self.compose(project, files, env_file, &args, COPY_TIMEOUT_SECS)
    }

    pub fn compose_logs(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
        service: Option<&str>,
        tail: Option<u32>,
    ) -> Result<CommandOutput> {
        let mut args = vec!["logs".to_string(), "--no-color".to_string()];
        if let Some(tail) = tail {
            args.extend(["--tail".to_string(), tail.to_string()]);
        }
        if let Some(service) = service {
            args.push(service.to_string());
        }
        self.compose(project, files, env_file, &args, LOGS_TIMEOUT_SECS)
    }

    /// `compose ps --all --format json`, normalized to a JSON array (Compose emits either an
    /// array or one object per line depending on version).
    pub fn compose_ps(
        &self,
        project: &str,
        files: &[String],
        env_file: Option<&str>,
    ) -> Result<Value> {
        let args = ["ps", "--all", "--format", "json"].map(String::from);
        let out = self.compose(project, files, env_file, &args, QUICK_TIMEOUT_SECS)?;
        if out.exit_code != 0 {
            return Err(RecastError::ComposeInvalid {
                message: format!(
                    "`docker compose ps` exited {}: {}",
                    out.exit_code,
                    out.stderr.trim()
                ),
            });
        }
        let text = out.stdout.trim();
        if text.is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            return Ok(match value {
                Value::Array(_) => value,
                single => Value::Array(vec![single]),
            });
        }
        let rows = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(serde_json::from_str::<Value>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| RecastError::ComposeInvalid {
                message: format!("compose ps output is not valid JSON: {e}"),
            })?;
        Ok(Value::Array(rows))
    }
}

fn push_files(args: &mut Vec<String>, files: &[String], env_file: Option<&str>) {
    for file in files {
        args.push("-f".to_string());
        args.push(file.clone());
    }
    if let Some(env_file) = env_file {
        args.push("--env-file".to_string());
        args.push(env_file.to_string());
    }
}
