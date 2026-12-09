//! Helpers shared by the Stage 3 integration tests.

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Mutex;

/// True when any file under `<workspace>/.recast/vault/<subdir>` contains `needle`.
pub fn vault_contains(workspace: &Path, subdir: &str, needle: &str) -> bool {
    let dir = workspace.join(".recast").join("vault").join(subdir);
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .any(|text| text.contains(needle))
}

/// A queued fake `CommandRunner` that records the argv of every call. An empty queue is an
/// error, so a test fails when the code under test makes an unexpected extra call.
pub struct DockerScript {
    queue: Mutex<VecDeque<CommandOutput>>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl DockerScript {
    pub fn new(outputs: Vec<CommandOutput>) -> Self {
        Self { queue: Mutex::new(outputs.into()), calls: Mutex::new(Vec::new()) }
    }

    /// The args (without the program) of every call so far.
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }

    /// The args of the first call that contains `sub` as an element; empty when none does.
    pub fn find_args(&self, sub: &str) -> Vec<String> {
        self.calls().into_iter().find(|args| args.iter().any(|a| a == sub)).unwrap_or_default()
    }
}

impl CommandRunner for DockerScript {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.args.clone());
        self.queue
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| RecastError::ToolError { tool: "docker".into(), message: "DockerScript queue is empty".into() })
    }
}

/// Exit `0` with stdout `stdout`.
pub fn ok(stdout: &str) -> CommandOutput {
    CommandOutput { exit_code: 0, stdout: stdout.to_string(), stderr: String::new() }
}

/// A non-zero exit with stderr `stderr`.
pub fn fail(code: i32, stderr: &str) -> CommandOutput {
    CommandOutput { exit_code: code, stdout: String::new(), stderr: stderr.to_string() }
}
