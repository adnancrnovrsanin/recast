mod common;

use common::stage3::vault_contains;
use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::stack::{ResetStrategy, SeedSpec, StackConfig, StackKind, StackSide};
use recast::stacks::health::{wait_healthy, HealthProbe};
use recast::stacks::process::ProcessLauncher;
use recast::stacks::{stack_down, stack_logs, stack_reset, stack_seed, stack_status, stack_up, StackEnv};
use recast::state_store::StateStore;
use recast::trust_guard::Confirmation;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Default)]
struct FakeLauncher {
    spawned: Mutex<Vec<Vec<String>>>,
    envs: Mutex<Vec<Vec<(String, String)>>>,
    killed: Mutex<Vec<u32>>,
    log_text: Option<String>,
    fail_kill: bool,
    no_identity: bool,
}

impl FakeLauncher {
    fn writing_log(text: &str) -> Self {
        Self { log_text: Some(text.to_string()), ..Self::default() }
    }
}

impl ProcessLauncher for FakeLauncher {
    fn spawn_detached(&self, argv: &[String], _cwd: &Path, env: &[(String, String)], log_path: &Path) -> Result<u32> {
        self.spawned.lock().unwrap().push(argv.to_vec());
        self.envs.lock().unwrap().push(env.to_vec());
        if let Some(text) = &self.log_text {
            fs::create_dir_all(log_path.parent().unwrap()).unwrap();
            fs::write(log_path, text).unwrap();
        }
        Ok(4242)
    }

    fn is_alive(&self, pid: u32) -> bool {
        // PID 4242 is the Stack's process once spawned; PID 777 is an unrelated live process.
        let ours = pid == 4242 && !self.spawned.lock().unwrap().is_empty();
        (ours || pid == 777) && !self.killed.lock().unwrap().contains(&pid)
    }

    fn identity(&self, pid: u32) -> Option<String> {
        (!self.no_identity && self.is_alive(pid)).then(|| format!("fake-start-{pid}"))
    }

    fn kill_tree(&self, pid: u32) -> Result<()> {
        self.killed.lock().unwrap().push(pid);
        if self.fail_kill {
            return Err(RecastError::ToolError { tool: "stack".into(), message: "access denied".into() });
        }
        Ok(())
    }
}

struct AlwaysOk(u16);
impl HealthProbe for AlwaysOk {
    fn status(&self, _url: &str, _timeout_secs: u64) -> Result<u16> {
        Ok(self.0)
    }
}

struct AlwaysErr;
impl HealthProbe for AlwaysErr {
    fn status(&self, _url: &str, _timeout_secs: u64) -> Result<u16> {
        Err(RecastError::HttpTransport { message: "refused".into() })
    }
}

struct SequenceProbe(Mutex<Vec<std::result::Result<u16, ()>>>);
impl SequenceProbe {
    fn new(items: &[std::result::Result<u16, ()>]) -> Self {
        Self(Mutex::new(items.iter().rev().cloned().collect()))
    }
}
impl HealthProbe for SequenceProbe {
    fn status(&self, _url: &str, _timeout_secs: u64) -> Result<u16> {
        match self.0.lock().unwrap().pop() {
            Some(Ok(code)) => Ok(code),
            _ => Err(RecastError::HttpTransport { message: "refused".into() }),
        }
    }
}

#[derive(Default)]
struct ScriptRunner {
    requests: Mutex<Vec<CommandRequest>>,
    exit_code: i32,
}

impl CommandRunner for ScriptRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(CommandOutput { exit_code: self.exit_code, stdout: String::new(), stderr: "failed loudly".into() })
    }
}

struct Ws {
    _tmp: tempfile::TempDir,
    ws: PathBuf,
    project: ProjectConfig,
    store: StateStore,
    runner: ScriptRunner,
}

impl Ws {
    fn env<'a>(
        &'a self,
        launcher: &'a dyn ProcessLauncher,
        health: &'a dyn HealthProbe,
        confirmation: Confirmation,
    ) -> StackEnv<'a> {
        StackEnv { store: &self.store, project: &self.project, runner: &self.runner, launcher, health, confirmation }
    }
}

fn command_config(timeout: u64) -> StackConfig {
    StackConfig {
        kind: StackKind::Command,
        managed: true,
        origins: BTreeMap::from([("app".to_string(), "http://127.0.0.1:9".to_string())]),
        reset: ResetStrategy::Recreate,
        snapshot: None,
        seed: None,
        wait_timeout_secs: timeout,
        compose_files: vec![],
        compose_env_file: None,
        project_name: None,
        docker_context: None,
        external_env: vec![],
        acknowledged_external: vec![],
        borrowed: vec![],
        port_map: BTreeMap::new(),
        cwd: None,
        start: vec!["srv".into()],
        stop: None,
        reset_command: vec![],
        env_file: None,
        health_url: Some("http://127.0.0.1:9/".into()),
        datastore_dsn_env: None,
    }
}

fn workspace(trust: TrustLevel, runner: ScriptRunner, edit: impl FnOnce(&mut StackConfig, &Path)) -> Ws {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let store = StateStore::new(&ws);
    let mut project = ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::LegacyPort,
        trust,
        "web",
        "web:stack",
        "web",
        "http://127.0.0.1:8080",
    );
    let mut cfg = command_config(5);
    edit(&mut cfg, &ws);
    project.stacks.target = Some(cfg.clone());
    project.stacks.candidate = Some(cfg);
    store.init_workspace(project.clone()).unwrap();
    Ws { _tmp: tmp, ws, project, store, runner }
}

fn command_stack_ws(trust: TrustLevel) -> Ws {
    workspace(trust, ScriptRunner::default(), |_, _| {})
}

fn command_stack_ws_with_timeout(trust: TrustLevel, secs: u64) -> Ws {
    workspace(trust, ScriptRunner::default(), move |cfg, _| cfg.wait_timeout_secs = secs)
}

#[test]
fn target_up_is_trust_gated_before_spawning() {
    let t = command_stack_ws(TrustLevel::Prompt);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    assert_eq!(stack_up(&env, StackSide::Target).unwrap_err().code(), "trust_denied");
    assert!(launcher.spawned.lock().unwrap().is_empty());
}

#[test]
fn up_waits_for_health_and_records_pid_then_down_kills_tree() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let probe = SequenceProbe::new(&[Err(()), Ok(503), Ok(200)]);
    let env = t.env(&launcher, &probe, Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
    let state: Value = serde_json::from_str(&fs::read_to_string(t.ws.join(".recast/runtime/stacks/target.json")).unwrap()).unwrap();
    assert_eq!(state["pid"], 4242);
    stack_down(&env, StackSide::Target, false).unwrap();
    assert_eq!(*launcher.killed.lock().unwrap(), vec![4242]);
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
}

#[test]
fn up_twice_is_a_no_op_while_the_pid_is_alive() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
    let again = stack_up(&env, StackSide::Target).unwrap();
    assert_eq!(again["already_running"], true);
    assert_eq!(launcher.spawned.lock().unwrap().len(), 1);
    let status = stack_status(&env, StackSide::Target).unwrap();
    assert_eq!(status["kind"], "command");
    assert_eq!(status["running"], true);
    assert_eq!(status["pid"], 4242);
}

#[test]
fn unhealthy_start_stores_log_tail_and_returns_stack_unhealthy() {
    let t = command_stack_ws_with_timeout(TrustLevel::Trusted, 1);
    let launcher = FakeLauncher::writing_log("boom line\n");
    let env = t.env(&launcher, &AlwaysErr, Confirmation::None);
    assert_eq!(stack_up(&env, StackSide::Target).unwrap_err().code(), "stack_unhealthy");
    assert!(vault_contains(&t.ws, "stacks", "boom line"));
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
    assert_eq!(*launcher.killed.lock().unwrap(), vec![4242], "the unhealthy process is stopped");
}

#[test]
fn unhealthy_start_with_failed_kill_keeps_runtime_file_and_reports_the_kill_error() {
    let t = command_stack_ws_with_timeout(TrustLevel::Trusted, 1);
    let launcher = FakeLauncher { fail_kill: true, ..FakeLauncher::writing_log("boom line\n") };
    let env = t.env(&launcher, &AlwaysErr, Confirmation::None);
    let err = stack_up(&env, StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "stack_unhealthy");
    assert!(err.to_string().contains("access denied") && err.to_string().contains("4242"), "{err}");
    assert!(vault_contains(&t.ws, "stacks", "boom line"), "the log tail is stored even after a failed kill");
    assert!(t.ws.join(".recast/runtime/stacks/target.json").is_file(), "down can retry");
}

fn write_runtime(t: &Ws, pid: u32, identity: &str) {
    let dir = t.ws.join(".recast/runtime/stacks");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("target.json"), format!("{{\"pid\": {pid}, \"identity\": \"{identity}\"}}")).unwrap();
}

#[test]
fn stale_runtime_file_with_reused_pid_is_dead_for_down_and_up() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    // PID 777 is alive but belongs to an unrelated process (different identity).
    write_runtime(&t, 777, "started-long-ago");
    assert_eq!(stack_status(&env, StackSide::Target).unwrap()["running"], false);
    stack_down(&env, StackSide::Target, false).unwrap();
    assert!(launcher.killed.lock().unwrap().is_empty(), "never kill a process we did not start");
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());

    write_runtime(&t, 777, "started-long-ago");
    let up = stack_up(&env, StackSide::Target).unwrap();
    assert_eq!(up["already_running"], false);
    assert_eq!(launcher.spawned.lock().unwrap().len(), 1, "up starts fresh");
}

#[test]
fn stale_runtime_file_naming_a_dead_pid_is_cleared_by_down() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    write_runtime(&t, 31337, "fake-start-31337");
    stack_down(&env, StackSide::Target, false).unwrap();
    assert!(launcher.killed.lock().unwrap().is_empty());
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
}

#[test]
fn none_identities_never_match_for_down_or_status() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher { no_identity: true, ..FakeLauncher::default() };
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    let dir = t.ws.join(".recast/runtime/stacks");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("target.json"), r#"{"pid": 777, "identity": null}"#).unwrap();

    assert_eq!(stack_status(&env, StackSide::Target).unwrap()["running"], false);
    stack_down(&env, StackSide::Target, false).unwrap();
    assert!(launcher.killed.lock().unwrap().is_empty(), "must never kill PID when both identities are None");
    assert!(!dir.join("target.json").exists(), "runtime state must still be cleared");
}

#[test]
fn down_and_status_are_not_trust_gated_but_logs_is() {
    let t = command_stack_ws(TrustLevel::Prompt);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_down(&env, StackSide::Target, false).unwrap();
    assert_eq!(stack_status(&env, StackSide::Target).unwrap()["running"], false);
    assert_eq!(stack_logs(&env, StackSide::Target).unwrap_err().code(), "trust_denied");
}

#[test]
fn down_without_running_process_is_idempotent() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_down(&env, StackSide::Target, false).unwrap();
    stack_down(&env, StackSide::Target, false).unwrap();
}

#[test]
fn missing_stack_is_gate_blocked() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let mut project = t.project.clone();
    project.stacks.candidate = None;
    let launcher = FakeLauncher::default();
    let env = StackEnv {
        store: &t.store,
        project: &project,
        runner: &t.runner,
        launcher: &launcher,
        health: &AlwaysOk(200),
        confirmation: Confirmation::None,
    };
    let err = stack_up(&env, StackSide::Candidate).unwrap_err();
    assert_eq!(err.code(), "gate_blocked");
    assert!(err.to_string().contains("no candidate Stack configured; run recast stack set candidate"));
}

#[test]
fn wait_healthy_times_out_with_stack_unhealthy() {
    let err = wait_healthy(&AlwaysErr, "http://127.0.0.1:9/", 1).unwrap_err();
    assert_eq!(err.code(), "stack_unhealthy");
    wait_healthy(&AlwaysOk(404), "http://127.0.0.1:9/", 1).unwrap();
}

#[test]
fn reset_runs_down_reset_command_up_then_seed_and_skips_empty_steps() {
    let t = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let dir = ws.join("work dir");
        fs::create_dir_all(&dir).unwrap();
        cfg.reset_command = vec!["wipe".into(), "--all".into()];
        cfg.seed = Some(SeedSpec { component: None, argv: vec!["load".into(), "seed.json".into()] });
        cfg.cwd = Some(dir.to_string_lossy().replace('\\', "/"));
    });
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
    stack_reset(&env, StackSide::Target).unwrap();
    assert_eq!(*launcher.killed.lock().unwrap(), vec![4242], "reset stops the running process first");
    assert_eq!(launcher.spawned.lock().unwrap().len(), 2, "reset starts the Stack again");
    let requests = t.runner.requests.lock().unwrap();
    let calls: Vec<_> = requests.iter().map(|r| (r.program.clone(), r.args.clone(), r.timeout_secs)).collect();
    assert_eq!(
        calls,
        vec![
            ("wipe".to_string(), vec!["--all".to_string()], 5),
            ("load".to_string(), vec!["seed.json".to_string()], 5),
        ]
    );
    assert!(requests[0].cwd.ends_with("work dir"));

    let bare = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::default();
    let env = bare.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_reset(&env, StackSide::Target).unwrap();
    assert!(bare.runner.requests.lock().unwrap().is_empty(), "empty reset_command and seed are skipped");
    assert_eq!(launcher.spawned.lock().unwrap().len(), 1);
}

#[test]
fn reset_command_failure_is_a_tool_error() {
    let runner = ScriptRunner { exit_code: 3, ..ScriptRunner::default() };
    let t = workspace(TrustLevel::Trusted, runner, |cfg, _| cfg.reset_command = vec!["wipe".into()]);
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    let err = stack_reset(&env, StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "tool_error");
    assert!(launcher.spawned.lock().unwrap().is_empty(), "no start after a failed reset command");
}

#[test]
fn seed_runs_argv_and_nonzero_exit_is_a_tool_error() {
    let t = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, _| {
        cfg.seed = Some(SeedSpec { component: None, argv: vec!["load".into(), "x".into()] });
    });
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_seed(&env, StackSide::Target).unwrap();
    assert_eq!(t.runner.requests.lock().unwrap()[0].program, "load");

    let failing = workspace(TrustLevel::Trusted, ScriptRunner { exit_code: 1, ..ScriptRunner::default() }, |cfg, _| {
        cfg.seed = Some(SeedSpec { component: None, argv: vec!["load".into()] });
    });
    let env = failing.env(&launcher, &AlwaysOk(200), Confirmation::None);
    assert_eq!(stack_seed(&env, StackSide::Target).unwrap_err().code(), "tool_error");
}

#[test]
fn logs_copy_the_live_log_into_the_vault() {
    let t = command_stack_ws(TrustLevel::Trusted);
    let launcher = FakeLauncher::writing_log("hello from the server\n");
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
    assert!(t.ws.join(".recast/cache/stacks/target.log").is_file(), "live logs live under cache/");
    let rel = stack_logs(&env, StackSide::Target).unwrap();
    assert!(rel.starts_with(".recast/vault/stacks/") && rel.ends_with("target.log"), "{rel}");
    assert!(vault_contains(&t.ws, "stacks", "hello from the server"));
}

#[test]
fn external_env_in_env_file_blocks_up_until_acknowledged() {
    let blocked = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let file = ws.join("app.env");
        fs::write(&file, "# comment\nLOCAL_URL=http://127.0.0.1:5000/x\nPAYMENTS_URL=https://pay.example.com/api\n").unwrap();
        cfg.env_file = Some(file.to_string_lossy().replace('\\', "/"));
    });
    let launcher = FakeLauncher::default();
    let env = blocked.env(&launcher, &AlwaysOk(200), Confirmation::None);
    let err = stack_up(&env, StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "gate_blocked");
    assert!(err.to_string().contains("PAYMENTS_URL"), "{err}");
    assert!(launcher.spawned.lock().unwrap().is_empty());
    assert_eq!(stack_reset(&env, StackSide::Target).unwrap_err().code(), "gate_blocked");

    let ok = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let file = ws.join("app.env");
        fs::write(&file, "PAYMENTS_URL=https://pay.example.com/api\nPLAIN=value\n").unwrap();
        cfg.env_file = Some(file.to_string_lossy().replace('\\', "/"));
        cfg.acknowledged_external = vec!["PAYMENTS_URL".into()];
    });
    let env = ok.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
    let envs = launcher.envs.lock().unwrap();
    assert!(envs[0].contains(&("PAYMENTS_URL".to_string(), "https://pay.example.com/api".to_string())));
    assert!(envs[0].contains(&("PLAIN".to_string(), "value".to_string())));
}

#[test]
fn host_valued_env_names_are_checked_like_compose() {
    let blocked = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let file = ws.join("app.env");
        fs::write(&file, "DB_HOST=db.prod.example.com\n").unwrap();
        cfg.env_file = Some(file.to_string_lossy().replace('\\', "/"));
    });
    let launcher = FakeLauncher::default();
    let env = blocked.env(&launcher, &AlwaysOk(200), Confirmation::None);
    let err = stack_up(&env, StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "gate_blocked");
    assert!(err.to_string().contains("DB_HOST"), "{err}");

    let allowed = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let file = ws.join("app.env");
        fs::write(&file, "DB_HOST=localhost\nCACHE_HOST=127.0.0.1\n").unwrap();
        cfg.env_file = Some(file.to_string_lossy().replace('\\', "/"));
    });
    let env = allowed.env(&launcher, &AlwaysOk(200), Confirmation::None);
    stack_up(&env, StackSide::Target).unwrap();
}

#[test]
fn external_datastore_dsn_env_blocks_up() {
    let t = workspace(TrustLevel::Trusted, ScriptRunner::default(), |cfg, ws| {
        let file = ws.join("app.env");
        fs::write(&file, "DATABASE_URL=postgres://u:p@db.prod.example.com:5432/app\n").unwrap();
        cfg.env_file = Some(file.to_string_lossy().replace('\\', "/"));
        cfg.datastore_dsn_env = Some("DATABASE_URL".into());
    });
    let launcher = FakeLauncher::default();
    let env = t.env(&launcher, &AlwaysOk(200), Confirmation::None);
    let err = stack_up(&env, StackSide::Candidate).unwrap_err();
    assert_eq!(err.code(), "gate_blocked");
    assert!(err.to_string().contains("DATABASE_URL"));
}

fn which_python() -> Option<String> {
    ["python", "python3"]
        .iter()
        .find(|p| {
            std::process::Command::new(p)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
        .map(|p| p.to_string())
}

fn recast(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_recast")).current_dir(cwd).args(args).output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

#[test]
fn command_stack_smoke_with_python_http_server() {
    let Some(python) = which_python() else {
        eprintln!("skip: python unavailable");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("ws");
    let serve = tmp.path().join("serve dir");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&serve).unwrap();
    let serve_text = serve.to_string_lossy().replace('\\', "/");
    let (code, _, err) = recast(&ws, &["init", "--source-dir", &serve_text]);
    assert_eq!(code, 0, "{err}");
    let port = recast::stacks::free_port(None).unwrap();
    let url = format!("http://127.0.0.1:{port}");
    let serve_text = serve.to_string_lossy().replace('\\', "/");
    let port_text = port.to_string();
    let origin = format!("app={url}");
    let health = format!("{url}/");
    let (code, _, err) = recast(
        &ws,
        &[
            "stack", "set", "candidate", "--kind", "command", "--cwd", &serve_text, "--health-url", &health,
            "--origin", &origin, "--", &python, "-I", "-m", "http.server", &port_text, "--bind", "127.0.0.1",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = recast(&ws, &["stack", "up", "candidate"]);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = recast(&ws, &["--json", "stack", "status", "candidate"]);
    assert_eq!(code, 0, "{err}");
    let status: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(status["running"], true, "{out}");
    let (code, _, err) = recast(&ws, &["stack", "down", "candidate"]);
    assert_eq!(code, 0, "{err}");
    let mut freed = false;
    for _ in 0..20 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            freed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(freed, "port {port} is free again after down");
    let (code, _, err) = recast(&ws, &["stack", "down", "candidate"]);
    assert_eq!(code, 0, "down is idempotent: {err}");
}
