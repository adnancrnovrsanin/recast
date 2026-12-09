mod ui_gate;

use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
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
    /// Extra variables layered over the inherited parent environment.
    pub env: Vec<(String, String)>,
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

const REAP_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

#[cfg(windows)]
mod process_tree {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command, Stdio};

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> isize;
        fn SetInformationJobObject(
            h_job: isize,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: isize, h_process: isize) -> i32;
        fn TerminateJobObject(h_job: isize, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    pub(super) struct TreeGuard {
        job: isize,
        assigned: bool,
    }

    impl TreeGuard {
        pub(super) fn attach(child: &Child) -> Self {
            // SAFETY: Win32 handles and zero-initialized C-repr structs follow the Job Object API.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job == 0 || job == -1 {
                    return Self {
                        job: 0,
                        assigned: false,
                    };
                }
                let mut info: JobObjectExtendedLimitInformation = zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_info = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                let ok_assign = if ok_info != 0 {
                    AssignProcessToJobObject(job, child.as_raw_handle() as isize) != 0
                } else {
                    false
                };
                if !ok_assign {
                    let _ = CloseHandle(job);
                    return Self {
                        job: 0,
                        assigned: false,
                    };
                }
                Self {
                    job,
                    assigned: true,
                }
            }
        }

        pub(super) fn kill_tree(&mut self, child: &mut Child) {
            if self.assigned && self.job != 0 {
                // SAFETY: self.job is a valid Job Object handle owned by this guard.
                unsafe {
                    let _ = TerminateJobObject(self.job, 1);
                    let _ = CloseHandle(self.job);
                }
                self.job = 0;
                self.assigned = false;
            } else {
                use std::os::windows::process::CommandExt as _;
                let pid = child.id().to_string();
                let _ = Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &pid])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = child.kill();
        }
    }

    impl Drop for TreeGuard {
        fn drop(&mut self) {
            if self.job != 0 {
                // SAFETY: self.job is a valid open handle.
                unsafe {
                    let _ = CloseHandle(self.job);
                }
                self.job = 0;
            }
        }
    }

    pub(super) fn configure_command(_cmd: &mut Command) {}
}

#[cfg(unix)]
mod process_tree {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, Command};

    const SIGKILL: i32 = 9;

    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub(super) struct TreeGuard;

    impl TreeGuard {
        pub(super) fn attach(_child: &Child) -> Self {
            Self
        }

        pub(super) fn kill_tree(&mut self, child: &mut Child) {
            let pid = child.id();
            if pid > 0 {
                // SAFETY: Send SIGKILL to the child's process group (-pid) created via process_group(0).
                unsafe {
                    let _ = kill(-(pid as i32), SIGKILL);
                }
            }
            let _ = child.kill();
        }
    }

    pub(super) fn configure_command(cmd: &mut Command) {
        cmd.process_group(0);
    }
}

struct PipeReader {
    handle: thread::JoinHandle<()>,
    rx: mpsc::Receiver<std::io::Result<Vec<u8>>>,
}

struct StdinWriter {
    handle: thread::JoinHandle<()>,
    rx: mpsc::Receiver<std::io::Result<()>>,
}

fn spawn_reader_thread<R: std::io::Read + Send + 'static>(mut reader: R) -> PipeReader {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = reader.read_to_end(&mut buf).map(|_| buf);
        let _ = tx.send(res);
    });
    PipeReader { handle, rx }
}

fn join_output(pipe: PipeReader) -> String {
    let text = match pipe.rx.recv() {
        Ok(Ok(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
        Ok(Err(err)) => format!("<stream read error: {err}>"),
        Err(_) => "<stream reader panicked>".to_string(),
    };
    let _ = pipe.handle.join();
    text
}

fn drain_bounded<T>(rx: mpsc::Receiver<T>, handle: thread::JoinHandle<()>, timeout: Duration) {
    if rx.recv_timeout(timeout).is_ok() {
        let _ = handle.join();
    }
}

fn reap_and_drain(
    mut child: std::process::Child,
    mut tree: process_tree::TreeGuard,
    stdin_writer: Option<StdinWriter>,
    stdout_pipe: Option<PipeReader>,
    stderr_pipe: Option<PipeReader>,
) {
    tree.kill_tree(&mut child);
    let _ = child.wait();
    if let Some(w) = stdin_writer {
        drain_bounded(w.rx, w.handle, REAP_DRAIN_TIMEOUT);
    }
    if let Some(p) = stdout_pipe {
        drain_bounded(p.rx, p.handle, REAP_DRAIN_TIMEOUT);
    }
    if let Some(p) = stderr_pipe {
        drain_bounded(p.rx, p.handle, REAP_DRAIN_TIMEOUT);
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
            .envs(req.env.iter().map(|(k, v)| (k, v)))
            .current_dir(&req.cwd)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if req.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        process_tree::configure_command(&mut cmd);

        let mut child = cmd.spawn().map_err(|err| RecastError::ToolError {
            tool: req.program.clone(),
            message: format!("failed to spawn '{}': {err}", req.program),
        })?;
        let tree_guard = process_tree::TreeGuard::attach(&child);

        let stdin_writer = req.stdin.as_ref().and_then(|bytes| {
            let mut pipe = child.stdin.take()?;
            let data = bytes.clone();
            let (tx, rx) = mpsc::channel();
            let handle = thread::spawn(move || {
                let res = match pipe.write_all(&data) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
                    Err(err) => Err(err),
                };
                let _ = tx.send(res);
            });
            Some(StdinWriter { handle, rx })
        });

        let stdout_pipe = child.stdout.take().map(spawn_reader_thread);
        let stderr_pipe = child.stderr.take().map(spawn_reader_thread);

        let timeout = Duration::from_secs(req.timeout_secs);
        match child.wait_timeout(timeout) {
            Ok(Some(status)) => {
                if let Some(w) = stdin_writer {
                    if let Ok(Err(err)) = w.rx.recv() {
                        let _ = w.handle.join();
                        return Err(RecastError::ToolError {
                            tool: req.program.clone(),
                            message: format!("failed writing stdin to '{}': {err}", req.program),
                        });
                    }
                    let _ = w.handle.join();
                }
                let stdout = stdout_pipe.map(join_output).unwrap_or_default();
                let stderr = stderr_pipe.map(join_output).unwrap_or_default();
                Ok(CommandOutput {
                    exit_code: status.code().unwrap_or(2),
                    stdout,
                    stderr,
                })
            }
            Ok(None) => {
                reap_and_drain(child, tree_guard, stdin_writer, stdout_pipe, stderr_pipe);
                Err(RecastError::Timeout {
                    message: format!(
                        "command '{}' timed out after {}s",
                        req.program, req.timeout_secs
                    ),
                })
            }
            Err(err) => {
                reap_and_drain(child, tree_guard, stdin_writer, stdout_pipe, stderr_pipe);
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
        env: Vec::new(),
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

    let mut req = match build_request(baseline_argv, workspace_root, check.timeout_secs) {
        Ok(r) => r,
        Err(err) => return Ok(Some(tool_error_report(check, String::new(), err.to_string()))),
    };
    req.env.push((trust_guard::CONFIRM_TARGET_EXEC_ENV.to_string(), "1".to_string()));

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
        // Re-run once: only a stable difference counts as drift.
        let second = match runner.run(&req) {
            Ok(out) => out,
            Err(err) => {
                return Ok(Some(tool_error_report(check, baseline_out.stdout, err.to_string())))
            }
        };
        if second.exit_code != 0 {
            let msg = format!(
                "baseline_command exited with {} on re-run: {}",
                second.exit_code, second.stderr
            );
            return Ok(Some(tool_error_report(check, second.stdout, msg)));
        }
        if normalize_newlines(&baseline_out.stdout) != normalize_newlines(&second.stdout) {
            let msg = format!(
                "baseline_unstable: baseline_command for check '{}' produced different output on two consecutive runs",
                check.id
            );
            return Ok(Some(tool_error_report(check, second.stdout, msg)));
        }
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

#[cfg(all(test, windows))]
mod tests {
    use super::process_tree::TreeGuard;
    use std::process::{Command, Stdio};

    #[test]
    fn windows_job_object_attaches_to_spawned_child() {
        let mut child = Command::new("cmd")
            .args(["/C", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let guard = TreeGuard::attach(&child);
        let _ = child.wait();
        drop(guard);
    }
}
