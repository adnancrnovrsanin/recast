//! Detached process launching for `command` Stacks.

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};

use crate::error::{RecastError, Result};

/// Seam for starting, probing, and stopping a Stack's process tree.
pub trait ProcessLauncher: Send + Sync {
    /// Starts `argv` detached in `cwd` with `env` layered over the parent environment, appending
    /// stdout and stderr to `log_path`. Returns the process ID.
    fn spawn_detached(&self, argv: &[String], cwd: &Path, env: &[(String, String)], log_path: &Path) -> Result<u32>;
    fn is_alive(&self, pid: u32) -> bool;
    /// A token naming this exact process (its start time); a reused PID gives a different one.
    fn identity(&self, pid: u32) -> Option<String>;
    fn kill_tree(&self, pid: u32) -> Result<()>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OsProcessLauncher;

/// Keeps the daemon from inheriting this process's own standard handles, so a caller reading our
/// stdout or stderr until EOF is not held open by the long-running child.
#[cfg(windows)]
mod handles {
    const STD_HANDLES: [u32; 3] = [-10i32 as u32, -11i32 as u32, -12i32 as u32];
    const HANDLE_FLAG_INHERIT: u32 = 1;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn GetHandleInformation(h_object: isize, lp_dw_flags: *mut u32) -> i32;
        fn SetHandleInformation(h_object: isize, dw_mask: u32, dw_flags: u32) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn GetProcessTimes(process: isize, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
    }

    /// The process creation time (FILETIME ticks), or `None` when the process cannot be opened.
    pub(super) fn creation_time(pid: u32) -> Option<u64> {
        // SAFETY: the handle is checked before use and closed exactly once; FILETIME is a
        // little-endian pair of u32, so a u64 out-parameter has the right layout.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle == 0 {
                return None;
            }
            let (mut creation, mut exit, mut kernel, mut user) = (0u64, 0u64, 0u64, 0u64);
            let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
            CloseHandle(handle);
            (ok != 0).then_some(creation)
        }
    }

    pub(super) struct Guard(Vec<(isize, u32)>);

    impl Guard {
        pub(super) fn suppress() -> Self {
            let mut saved = Vec::new();
            for id in STD_HANDLES {
                // SAFETY: GetStdHandle returns this process's handle or 0/-1; both are filtered.
                unsafe {
                    let handle = GetStdHandle(id);
                    if handle == 0 || handle == -1 {
                        continue;
                    }
                    let mut flags = 0u32;
                    if GetHandleInformation(handle, &mut flags) != 0 && flags & HANDLE_FLAG_INHERIT != 0 {
                        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
                        saved.push((handle, flags));
                    }
                }
            }
            Self(saved)
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            for (handle, flags) in &self.0 {
                // SAFETY: restores the inherit flag on a handle that was valid when saved.
                unsafe {
                    SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, flags & HANDLE_FLAG_INHERIT);
                }
            }
        }
    }
}

fn tool_error(message: String) -> RecastError {
    RecastError::ToolError { tool: "stack".to_string(), message }
}

impl ProcessLauncher for OsProcessLauncher {
    fn spawn_detached(&self, argv: &[String], cwd: &Path, env: &[(String, String)], log_path: &Path) -> Result<u32> {
        let (program, args) = argv.split_first().ok_or_else(|| tool_error("empty start command".to_string()))?;
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let log = OpenOptions::new().create(true).append(true).open(log_path)?;
        let log_err = log.try_clone()?;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        let _inherit_guard = handles::Guard::suppress();
        let child = cmd.spawn().map_err(|err| tool_error(format!("cannot start '{program}': {err}")))?;
        Ok(child.id())
    }

    fn is_alive(&self, pid: u32) -> bool {
        #[cfg(windows)]
        {
            let out = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
                .stdin(Stdio::null())
                .output();
            match out {
                Ok(out) => String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\"")),
                Err(_) => false,
            }
        }
        #[cfg(unix)]
        {
            Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    }

    fn identity(&self, pid: u32) -> Option<String> {
        #[cfg(windows)]
        {
            handles::creation_time(pid).map(|t| t.to_string())
        }
        #[cfg(unix)]
        {
            unix_identity(pid)
        }
    }

    fn kill_tree(&self, pid: u32) -> Result<()> {
        #[cfg(windows)]
        {
            let out = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .output()
                .map_err(|err| tool_error(format!("cannot run taskkill: {err}")))?;
            if !out.status.success() && self.is_alive(pid) {
                return Err(tool_error(format!(
                    "taskkill failed for PID {pid}: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            Ok(())
        }
        #[cfg(unix)]
        {
            let group = format!("-{pid}");
            let signal = |name: &str| {
                let _ = Command::new("kill")
                    .args([name, "--", &group])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            };
            signal("-TERM");
            let deadline = Instant::now() + Duration::from_secs(5);
            while self.is_alive(pid) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(100));
            }
            if self.is_alive(pid) {
                signal("-KILL");
            }
            Ok(())
        }
    }
}

/// `/proc/<pid>/stat` field 22 (start time in ticks) where available, else `ps -o lstart=`.
#[cfg(unix)]
fn unix_identity(pid: u32) -> Option<String> {
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The command name may contain spaces and parentheses; fields resume after the last ')'.
        let rest = stat.rsplit_once(')')?.1;
        return rest.split_whitespace().nth(19).map(str::to_string);
    }
    let out = Command::new("ps").args(["-o", "lstart=", "-p", &pid.to_string()]).stdin(Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !text.is_empty()).then_some(text)
}
