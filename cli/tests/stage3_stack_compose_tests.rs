mod common;

use common::stage3::{fail, ok, vault_contains, DockerScript};
use recast::error::{RecastError, Result};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::stack::{ResetStrategy, SeedSpec, StackConfig, StackKind, StackSide};
use recast::stacks::health::HealthProbe;
use recast::stacks::process::ProcessLauncher;
use recast::stacks::{stack_down, stack_logs, stack_reset, stack_seed, stack_status, stack_up, StackEnv};
use recast::state_store::StateStore;
use recast::trust_guard::Confirmation;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

struct NoLauncher;
impl ProcessLauncher for NoLauncher {
    fn spawn_detached(&self, _: &[String], _: &Path, _: &[(String, String)], _: &Path) -> Result<u32> {
        panic!("compose Stacks never spawn host processes")
    }
    fn is_alive(&self, _: u32) -> bool {
        false
    }
    fn identity(&self, _: u32) -> Option<String> {
        None
    }
    fn kill_tree(&self, _: u32) -> Result<()> {
        Ok(())
    }
}

struct NoHealth;
impl HealthProbe for NoHealth {
    fn status(&self, _: &str, _: u64) -> Result<u16> {
        panic!("compose Stacks use --wait, not HTTP probes")
    }
}

struct Ws {
    _tmp: tempfile::TempDir,
    ws: PathBuf,
    project: ProjectConfig,
    store: StateStore,
}

impl Ws {
    fn env<'a>(&'a self, runner: &'a DockerScript) -> StackEnv<'a> {
        self.env_with(runner, Confirmation::None)
    }

    fn env_with<'a>(&'a self, runner: &'a DockerScript, confirmation: Confirmation) -> StackEnv<'a> {
        StackEnv { store: &self.store, project: &self.project, runner, launcher: &NoLauncher, health: &NoHealth, confirmation }
    }
}

fn compose_config(file: &str, override_file: &str) -> StackConfig {
    StackConfig {
        kind: StackKind::Compose,
        managed: true,
        origins: BTreeMap::new(),
        reset: ResetStrategy::Recreate,
        snapshot: None,
        seed: None,
        wait_timeout_secs: 30,
        compose_files: vec![file.to_string(), override_file.to_string()],
        compose_env_file: None,
        project_name: Some("recast-t-abc123".to_string()),
        docker_context: None,
        external_env: vec![],
        acknowledged_external: vec![],
        borrowed: vec![],
        port_map: BTreeMap::new(),
        cwd: None,
        start: vec![],
        stop: None,
        reset_command: vec![],
        env_file: None,
        health_url: None,
        datastore_dsn_env: None,
    }
}

/// Both sides get the same config, with the generated override path last as `stack set` stores it.
fn workspace(trust: TrustLevel, edit: impl Fn(&mut StackConfig)) -> Ws {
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
    for side in [StackSide::Target, StackSide::Candidate] {
        let override_path = ws.join(".recast").join("stacks").join(side.as_str()).join("override.yaml");
        let mut cfg = compose_config("c.yaml", &override_path.to_string_lossy());
        edit(&mut cfg);
        match side {
            StackSide::Target => project.stacks.target = Some(cfg),
            StackSide::Candidate => project.stacks.candidate = Some(cfg),
        }
    }
    store.init_workspace(project.clone()).unwrap();
    Ws { _tmp: tmp, ws, project, store }
}

fn compose_stack_ws(trust: TrustLevel, file: &str) -> Ws {
    workspace(trust, |cfg| cfg.compose_files[0] = file.to_string())
}

fn compose_stack_ws_with_external(trust: TrustLevel, name: &str) -> Ws {
    workspace(trust, |cfg| cfg.external_env = vec![name.to_string()])
}

fn compose_stack_ws_unmanaged() -> Ws {
    workspace(TrustLevel::Trusted, |cfg| cfg.managed = false)
}

fn compose_stack_ws_with_port(trust: TrustLevel, port: u16) -> Ws {
    workspace(trust, |cfg| cfg.port_map = BTreeMap::from([("web".to_string(), port)]))
}

fn candidate_with_borrowed(trust: TrustLevel, component: &str) -> Ws {
    workspace(trust, |cfg| cfg.borrowed = vec![component.to_string()])
}

fn compose_stack_ws_with_seed(trust: TrustLevel) -> Ws {
    workspace(trust, |cfg| {
        cfg.seed = Some(SeedSpec { component: Some("db".into()), argv: vec!["psql".into(), "-f".into(), "/seed.sql".into()] });
    })
}

fn run_op(env: &StackEnv, op: &str) -> std::result::Result<(), RecastError> {
    match op {
        "up" => stack_up(env, StackSide::Target).map(|_| ()),
        "reset" => stack_reset(env, StackSide::Target),
        "down" => stack_down(env, StackSide::Target, false),
        "seed" => stack_seed(env, StackSide::Target),
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn compose_invocation_passes_override_after_user_files() {
    let t = compose_stack_ws(TrustLevel::Trusted, "D:/code/my shop/compose.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("")]); // info, up, (none)
    let env = t.env(&runner);
    stack_up(&env, StackSide::Target).unwrap();
    let up = runner.find_args("up");
    let files: Vec<&str> = up.windows(2).filter(|w| w[0] == "-f").map(|w| w[1].as_str()).collect();
    assert_eq!(files[0], "D:/code/my shop/compose.yaml");
    assert!(files[1].replace('\\', "/").ends_with(".recast/stacks/target/override.yaml"));
    assert!(up.iter().any(|a| a == "--build") && up.iter().any(|a| a == "--wait"));
    assert!(up.windows(2).any(|w| w[0] == "-p" && w[1].starts_with("recast-t-")));
}

#[test]
fn unacknowledged_external_env_blocks_target_up_before_docker() {
    let t = compose_stack_ws_with_external(TrustLevel::Trusted, "PAYMENTS_API_URL");
    let runner = DockerScript::new(vec![]);
    assert_eq!(stack_up(&t.env(&runner), StackSide::Target).unwrap_err().exit_code(), 1);
    assert!(runner.calls().is_empty());
}

#[test]
fn unmanaged_stack_refuses_mutations() {
    let t = compose_stack_ws_unmanaged();
    let runner = DockerScript::new(vec![]);
    for op in ["up", "reset", "down", "seed"] {
        assert_eq!(run_op(&t.env(&runner), op).unwrap_err().code(), "gate_blocked", "{op}");
    }
    assert!(runner.calls().is_empty());
}

#[test]
fn borrowed_candidate_is_trust_gated() {
    let t = candidate_with_borrowed(TrustLevel::Prompt, "frontend");
    let runner = DockerScript::new(vec![]);
    assert_eq!(stack_up(&t.env_with(&runner, Confirmation::None), StackSide::Candidate).unwrap_err().code(), "trust_denied");
    assert!(runner.calls().is_empty());
}

#[test]
fn failed_up_stores_logs_and_returns_stack_unhealthy() {
    let t = compose_stack_ws(TrustLevel::Trusted, "c.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), fail(1, "dependency failed to start"), ok("api-1 | crash at boot\n")]);
    assert_eq!(stack_up(&t.env(&runner), StackSide::Target).unwrap_err().code(), "stack_unhealthy");
    assert!(vault_contains(&t.ws, "stacks", "crash at boot"));
}

#[test]
fn failed_up_stops_the_containers_without_removing_volumes() {
    let t = compose_stack_ws(TrustLevel::Trusted, "c.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), fail(1, "unhealthy"), ok("logs\n"), ok("")]);
    assert_eq!(stack_up(&t.env(&runner), StackSide::Target).unwrap_err().code(), "stack_unhealthy");
    let calls = runner.calls();
    let verbs: Vec<&str> = calls
        .iter()
        .skip(1)
        .map(|c| c.iter().find(|a| ["up", "logs", "down"].contains(&a.as_str())).unwrap().as_str())
        .collect();
    assert_eq!(verbs, ["up", "logs", "down"]);
    let down = runner.find_args("down");
    assert!(!down.iter().any(|a| a == "--volumes" || a == "-v"));
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
}

#[test]
fn failed_up_with_failed_cleanup_keeps_runtime_file_and_names_the_error() {
    let t = compose_stack_ws(TrustLevel::Trusted, "c.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), fail(1, "unhealthy"), ok("logs\n"), fail(1, "daemon went away")]);
    let err = stack_up(&t.env(&runner), StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "stack_unhealthy");
    assert!(err.to_string().contains("daemon went away"));
    assert!(err.to_string().contains("run recast stack down target"));
    assert!(t.ws.join(".recast/runtime/stacks/target.json").exists());
}

#[test]
fn compose_down_is_idempotent() {
    let t = compose_stack_ws(TrustLevel::Trusted, "c.yaml");
    let runtime = t.ws.join(".recast/runtime/stacks/target.json");
    fs::create_dir_all(runtime.parent().unwrap()).unwrap();
    fs::write(&runtime, "{}").unwrap();
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok("29.0.0"), ok("")]);
    stack_down(&t.env(&runner), StackSide::Target, true).unwrap();
    assert!(!runtime.exists());
    stack_down(&t.env(&runner), StackSide::Target, true).unwrap();
    assert!(runner.find_args("down").iter().any(|a| a == "--volumes"));
}

#[test]
fn port_conflict_is_reported_before_up() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = compose_stack_ws_with_port(TrustLevel::Trusted, port);
    let runner = DockerScript::new(vec![ok("29.0.0")]);
    let err = stack_up(&t.env(&runner), StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "stack_port_conflict");
    assert!(err.to_string().contains(&port.to_string()));
    assert!(runner.find_args("up").is_empty());
}

#[test]
fn reset_recreates_with_volumes_then_seeds_through_exec() {
    let t = compose_stack_ws_with_seed(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(""), ok(""), ok("")]); // info, down, up, exec
    stack_reset(&t.env(&runner), StackSide::Target).unwrap();
    let calls = runner.calls();
    let verbs: Vec<&str> = calls
        .iter()
        .skip(1)
        .map(|c| c.iter().find(|a| ["down", "up", "exec"].contains(&a.as_str())).unwrap().as_str())
        .collect();
    assert_eq!(verbs, ["down", "up", "exec"]);
    assert!(runner.find_args("down").iter().any(|a| a == "--volumes"));
    assert!(runner.find_args("up").iter().any(|a| a == "--build"));
}

#[test]
fn seed_runs_exec_t_in_the_seed_component() {
    let t = compose_stack_ws_with_seed(TrustLevel::Trusted);
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("")]);
    stack_seed(&t.env(&runner), StackSide::Target).unwrap();
    let exec = runner.find_args("exec");
    let at = exec.iter().position(|a| a == "exec").unwrap();
    assert_eq!(exec[at..], ["exec", "-T", "db", "psql", "-f", "/seed.sql"]);
}

#[test]
fn status_keeps_service_state_and_health_without_a_trust_gate() {
    let t = compose_stack_ws(TrustLevel::Prompt, "c.yaml");
    let rows = "{\"Service\":\"api\",\"State\":\"running\",\"Health\":\"healthy\",\"Image\":\"x\"}\n{\"Service\":\"db\",\"State\":\"exited\",\"Health\":\"\"}\n";
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(rows)]);
    let status = stack_status(&t.env(&runner), StackSide::Target).unwrap();
    assert_eq!(status["services"][0], serde_json::json!({"Service": "api", "State": "running", "Health": "healthy"}));
    assert_eq!(status["services"][1]["State"], "exited");
}

#[test]
fn logs_are_stored_in_the_vault() {
    let t = compose_stack_ws(TrustLevel::Trusted, "c.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("api-1 | listening on 8080\n")]);
    stack_logs(&t.env(&runner), StackSide::Target).unwrap();
    assert!(vault_contains(&t.ws, "stacks", "listening on 8080"));
    assert!(runner.find_args("logs").iter().any(|a| a == "--no-color"));
}

#[test]
fn down_is_not_trust_gated() {
    let t = compose_stack_ws(TrustLevel::Prompt, "c.yaml");
    let runner = DockerScript::new(vec![ok("29.0.0"), ok("")]);
    stack_down(&t.env(&runner), StackSide::Target, false).unwrap();
}

#[test]
fn port_conflict_catches_wildcard_zero_bind() {
    let listener = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = compose_stack_ws_with_port(TrustLevel::Trusted, port);
    let runner = DockerScript::new(vec![ok("29.0.0")]);
    let err = stack_up(&t.env(&runner), StackSide::Target).unwrap_err();
    assert_eq!(err.code(), "stack_port_conflict");
    assert!(err.to_string().contains(&port.to_string()));
    assert!(runner.find_args("up").is_empty());
}

#[test]
fn compose_status_reports_boolean_running_for_running_stopped_and_empty_services() {
    use recast::cli::stacks::format_stack_status_human;

    let t = compose_stack_ws(TrustLevel::Prompt, "c.yaml");
    let all_up = "{\"Service\":\"api\",\"State\":\"running\",\"Health\":\"healthy\"}\n{\"Service\":\"db\",\"State\":\"running\",\"Health\":\"\"}\n";
    let partial = "{\"Service\":\"api\",\"State\":\"running\",\"Health\":\"healthy\"}\n{\"Service\":\"db\",\"State\":\"exited\",\"Health\":\"\"}\n";
    let runner = DockerScript::new(vec![ok("29.0.0"), ok(all_up), ok("29.0.0"), ok(partial), ok("29.0.0"), ok("")]);

    let s_up = stack_status(&t.env(&runner), StackSide::Target).unwrap();
    assert_eq!(s_up["running"], serde_json::json!(true), "{s_up}");
    let h_up = format_stack_status_human(StackSide::Target, &s_up);
    assert!(h_up.contains("running: true") && h_up.contains("api=running (healthy)") && !h_up.contains("null"), "{h_up}");

    let s_partial = stack_status(&t.env(&runner), StackSide::Target).unwrap();
    assert_eq!(s_partial["running"], serde_json::json!(false), "{s_partial}");
    let h_partial = format_stack_status_human(StackSide::Target, &s_partial);
    assert!(h_partial.contains("running: false") && h_partial.contains("db=exited") && !h_partial.contains("null"), "{h_partial}");

    let s_empty = stack_status(&t.env(&runner), StackSide::Target).unwrap();
    assert_eq!(s_empty["running"], serde_json::json!(false), "{s_empty}");
    let h_empty = format_stack_status_human(StackSide::Target, &s_empty);
    assert!(h_empty.contains("running: false") && !h_empty.contains("null"), "{h_empty}");

    let h_cmd = format_stack_status_human(StackSide::Candidate, &serde_json::json!({"kind": "command", "running": true}));
    assert_eq!(h_cmd, "candidate Stack running: true");
}
