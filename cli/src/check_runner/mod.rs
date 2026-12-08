mod ui_gate;

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wait_timeout::ChildExt as _;

use crate::error::{RecastError, Result};
use crate::schema::project::ProjectConfig;
use crate::schema::slice::{CheckKind, CheckSpec, SliceRecord};
use crate::schema::ui_check::UiCheckResponse;
use crate::schema::validate_safe_id;
use crate::setup_doctor::{wrap_command_for_platform, OsToolProbe, ToolProbe};
use crate::trust_guard::{self, Confirmation, TrustAction};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub timeout_secs: u64,
    pub stdin: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Seam for running subprocess checks with deterministic in-memory fakes in tests.
pub trait CommandRunner: Send + Sync {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput>;
}

/// Production `CommandRunner` executing OS subprocesses with pipe draining and timeout enforcement.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsCommandRunner;

fn spawn_reader_thread<R: std::io::Read + Send + 'static>(
    mut reader: R,
) -> thread::JoinHandle<std::io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        Ok(buf)
    })
}

fn join_output(handle: thread::JoinHandle<std::io::Result<Vec<u8>>>) -> String {
    match handle.join() {
        Ok(Ok(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(Err(err)) => format!("<stream read error: {err}>"),
        Err(_) => "<stream reader panicked>".to_string(),
    }
}

fn reap_and_drain(
    mut child: std::process::Child,
    stdin_handle: Option<thread::JoinHandle<std::io::Result<()>>>,
    stdout_handle: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
    stderr_handle: Option<thread::JoinHandle<std::io::Result<Vec<u8>>>>,
) {
    let _ = child.kill();
    let _ = child.wait();
    if let Some(h) = stdin_handle {
        let _ = h.join();
    }
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
}

impl CommandRunner for OsCommandRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        if req.program.trim().is_empty() {
            return Err(RecastError::ToolError {
                tool: "command_runner".to_string(),
                message: "command program must not be empty".to_string(),
            });
        }

        let probe = OsToolProbe;
        let prog_path = Path::new(&req.program);
        let resolved = if prog_path.is_relative()
            && (req.program.contains('/') || req.program.contains('\\'))
        {
            let joined = req.cwd.join(prog_path);
            probe.which(&joined.to_string_lossy()).unwrap_or(joined)
        } else {
            probe
                .which(&req.program)
                .unwrap_or_else(|| prog_path.to_path_buf())
        };
        let (spawn_prog, spawn_args) =
            wrap_command_for_platform(&resolved, &req.args, probe.platform());

        let mut cmd = Command::new(&spawn_prog);
        cmd.args(&spawn_args)
            .current_dir(&req.cwd)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if req.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });

        let mut child = cmd.spawn().map_err(|err| RecastError::ToolError {
            tool: req.program.clone(),
            message: format!("failed to spawn '{}': {err}", req.program),
        })?;

        let stdin_handle = req.stdin.as_ref().and_then(|bytes| {
            let mut pipe = child.stdin.take()?;
            let data = bytes.clone();
            Some(thread::spawn(move || {
                if let Err(err) = pipe.write_all(&data) {
                    if err.kind() != ErrorKind::BrokenPipe {
                        return Err(err);
                    }
                }
                Ok(())
            }))
        });

        let stdout_handle = child.stdout.take().map(spawn_reader_thread);
        let stderr_handle = child.stderr.take().map(spawn_reader_thread);

        let timeout = Duration::from_secs(req.timeout_secs);
        match child.wait_timeout(timeout) {
            Ok(Some(status)) => {
                if let Some(h) = stdin_handle {
                    if let Ok(Err(err)) = h.join() {
                        return Err(RecastError::ToolError {
                            tool: req.program.clone(),
                            message: format!("failed writing stdin to '{}': {err}", req.program),
                        });
                    }
                }
                let stdout = stdout_handle.map(join_output).unwrap_or_default();
                let stderr = stderr_handle.map(join_output).unwrap_or_default();
                Ok(CommandOutput {
                    exit_code: status.code().unwrap_or(2),
                    stdout,
                    stderr,
                })
            }
            Ok(None) => {
                reap_and_drain(child, stdin_handle, stdout_handle, stderr_handle);
                Err(RecastError::Timeout {
                    message: format!(
                        "command '{}' timed out after {}s",
                        req.program, req.timeout_secs
                    ),
                })
            }
            Err(err) => {
                reap_and_drain(child, stdin_handle, stdout_handle, stderr_handle);
                Err(RecastError::ToolError {
                    tool: req.program.clone(),
                    message: format!("failed waiting for '{}': {err}", req.program),
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SingleCheckReport {
    pub check_id: String,
    pub kind: CheckKind,
    pub exit_code: i32,
    pub baseline_drifted: bool,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_response: Option<UiCheckResponse>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceCheckRun {
    pub exit_code: i32,
    pub baseline_drifted: bool,
    pub summary: String,
    pub reports: Vec<SingleCheckReport>,
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn tool_error_report(check: &CheckSpec, stdout: String, stderr: String) -> SingleCheckReport {
    SingleCheckReport {
        check_id: check.id.clone(),
        kind: check.kind,
        exit_code: 2,
        baseline_drifted: false,
        stdout,
        stderr,
        ui_response: None,
    }
}

fn build_request(argv: &[String], cwd: &Path, timeout_secs: u64) -> Result<CommandRequest> {
    let Some((program, args)) = argv.split_first() else {
        return Err(RecastError::ToolError {
            tool: "check_runner".to_string(),
            message: "check command argv must not be empty".to_string(),
        });
    };
    Ok(CommandRequest {
        program: program.clone(),
        args: args.to_vec(),
        cwd: cwd.to_path_buf(),
        timeout_secs,
        stdin: None,
    })
}

fn run_baseline_gate(
    runner: &dyn CommandRunner,
    project: &ProjectConfig,
    check: &CheckSpec,
    baseline_argv: &[String],
    workspace_root: &Path,
    confirmation: Confirmation,
) -> Result<Option<SingleCheckReport>> {
    let action = TrustAction {
        tool: baseline_argv.first().cloned().unwrap_or_default(),
        description: format!("run baseline_command for check '{}'", check.id),
        target: project.target.location.clone(),
    };
    trust_guard::authorize(project.target.trust, &action, confirmation)?;

    let req = match build_request(baseline_argv, workspace_root, check.timeout_secs) {
        Ok(r) => r,
        Err(err) => return Ok(Some(tool_error_report(check, String::new(), err.to_string()))),
    };

    let baseline_out = match runner.run(&req) {
        Ok(out) => out,
        Err(err) => return Ok(Some(tool_error_report(check, String::new(), err.to_string()))),
    };

    if baseline_out.exit_code != 0 {
        let msg = format!(
            "baseline_command exited with {}: {}",
            baseline_out.exit_code, baseline_out.stderr
        );
        return Ok(Some(tool_error_report(check, baseline_out.stdout, msg)));
    }

    let fixtures_dir = ui_gate::resolve_path(workspace_root, &check.fixtures_dir);
    let golden_path = fixtures_dir.join("baseline.golden");
    let golden = match fs::read_to_string(&golden_path) {
        Ok(g) => g,
        Err(err) => {
            let msg = format!(
                "failed to read baseline golden '{}': {err}",
                golden_path.display()
            );
            return Ok(Some(tool_error_report(check, baseline_out.stdout, msg)));
        }
    };

    if normalize_newlines(&baseline_out.stdout) != normalize_newlines(&golden) {
        let stderr = if baseline_out.stderr.trim().is_empty() {
            format!(
                "baseline output drifted from golden '{}'",
                golden_path.display()
            )
        } else {
            format!(
                "{}\nbaseline output drifted from golden '{}'",
                baseline_out.stderr,
                golden_path.display()
            )
        };
        return Ok(Some(SingleCheckReport {
            check_id: check.id.clone(),
            kind: check.kind,
            exit_code: 1,
            baseline_drifted: true,
            stdout: baseline_out.stdout,
            stderr,
            ui_response: None,
        }));
    }

    Ok(None)
}

fn run_command_check(
    runner: &dyn CommandRunner,
    check: &CheckSpec,
    workspace_root: &Path,
) -> SingleCheckReport {
    let req = match build_request(&check.command, workspace_root, check.timeout_secs) {
        Ok(r) => r,
        Err(err) => return tool_error_report(check, String::new(), err.to_string()),
    };

    match runner.run(&req) {
        Ok(out) => {
            let exit_code = match out.exit_code {
                0 => 0,
                1 => 1,
                _ => 2,
            };
            SingleCheckReport {
                check_id: check.id.clone(),
                kind: check.kind,
                exit_code,
                baseline_drifted: false,
                stdout: out.stdout,
                stderr: out.stderr,
                ui_response: None,
            }
        }
        Err(err) => tool_error_report(check, String::new(), err.to_string()),
    }
}

fn summarize_reports(slice_id: &str, overall_exit: i32, reports: &[SingleCheckReport]) -> String {
    match overall_exit {
        0 => format!("all {} check(s) passed for slice '{slice_id}'", reports.len()),
        1 => {
            let drifted: Vec<&str> = reports
                .iter()
                .filter(|r| r.baseline_drifted)
                .map(|r| r.check_id.as_str())
                .collect();
            if !drifted.is_empty() {
                format!(
                    "baseline drift detected in check(s) [{}] for slice '{slice_id}'",
                    drifted.join(", ")
                )
            } else {
                let failed: Vec<&str> = reports
                    .iter()
                    .filter(|r| r.exit_code == 1)
                    .map(|r| r.check_id.as_str())
                    .collect();
                format!(
                    "parity check(s) [{}] failed for slice '{slice_id}'",
                    failed.join(", ")
                )
            }
        }
        _ => {
            let errored: Vec<&str> = reports
                .iter()
                .filter(|r| r.exit_code != 0 && r.exit_code != 1)
                .map(|r| r.check_id.as_str())
                .collect();
            format!(
                "tool or schema error in check(s) [{}] for slice '{slice_id}'",
                errored.join(", ")
            )
        }
    }
}

/// Run all declared checks on a Slice, enforcing `trust_guard` on `baseline_command`,
/// detecting baseline drift against `<fixtures_dir>/baseline.golden`, and routing
/// `CheckKind::Ui` through `ui_check_cmd`.
pub fn run_slice_checks(
    runner: &dyn CommandRunner,
    project: &ProjectConfig,
    slice: &SliceRecord,
    workspace_root: &Path,
    confirmation: Confirmation,
) -> Result<SliceCheckRun> {
    validate_safe_id(&slice.id)?;

    let mut reports = Vec::with_capacity(slice.checks.len());
    for check in &slice.checks {
        validate_safe_id(&check.id)?;

        if let Some(baseline_argv) = &check.baseline_command {
            if let Some(early_report) = run_baseline_gate(
                runner,
                project,
                check,
                baseline_argv,
                workspace_root,
                confirmation,
            )? {
                reports.push(early_report);
                continue;
            }
        }

        let report = match check.kind {
            CheckKind::Ui => ui_gate::run_ui_check(runner, project, slice, check, workspace_root)?,
            CheckKind::Parity | CheckKind::Regression => {
                run_command_check(runner, check, workspace_root)
            }
        };
        reports.push(report);
    }

    let mut exit_code = 0;
    for r in &reports {
        if r.exit_code != 0 && r.exit_code != 1 {
            exit_code = 2;
            break;
        } else if r.exit_code == 1 {
            exit_code = 1;
        }
    }

    let baseline_drifted = reports.iter().any(|r| r.baseline_drifted);
    let summary = summarize_reports(&slice.id, exit_code, &reports);

    Ok(SliceCheckRun {
        exit_code,
        baseline_drifted,
        summary,
        reports,
    })
}
