//! Helpers shared by the Stage 3 integration tests.

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::schema::component::{
    ComponentOrigin, ComponentRecord, ComponentRole, ComponentsDoc, DatastoreInfo, OriginKind, RuntimeInfo,
};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::stack::{ResetStrategy, StackConfig, StackKind, StackSide};
use recast::stacks::health::HealthProbe;
use recast::stacks::process::ProcessLauncher;
use recast::stacks::StackEnv;
use recast::state_store::StateStore;
use recast::trust_guard::Confirmation;
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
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
    requests: Mutex<Vec<CommandRequest>>,
    cp_text: Option<String>,
}

/// `service:/path` (a container reference) as opposed to a host path (`C:\...` has its colon at 1).
fn is_container_ref(text: &str) -> bool {
    text.find(':').is_some_and(|i| i != 1)
}

impl DockerScript {
    pub fn new(outputs: Vec<CommandOutput>) -> Self {
        Self {
            queue: Mutex::new(outputs.into()),
            calls: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            cp_text: None,
        }
    }

    /// Makes any `cp <container>:<path> <host>` call write `text` to `<host>`.
    pub fn on_cp_write(mut self, text: &str) -> Self {
        self.cp_text = Some(text.to_string());
        self
    }

    /// The args (without the program) of every call so far.
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }

    /// The args of the first call that contains `sub` as an element; empty when none does.
    pub fn find_args(&self, sub: &str) -> Vec<String> {
        self.calls().into_iter().find(|args| args.iter().any(|a| a == sub)).unwrap_or_default()
    }

    /// Every argument of every call, joined by newlines.
    pub fn all_args_text(&self) -> String {
        self.calls().into_iter().flatten().collect::<Vec<_>>().join("\n")
    }

    /// Every `NAME=value` env pair of every call, joined by newlines.
    pub fn all_env_text(&self) -> String {
        let requests = self.requests.lock().unwrap();
        requests.iter().flat_map(|r| r.env.iter().map(|(k, v)| format!("{k}={v}"))).collect::<Vec<_>>().join("\n")
    }

    /// The stdin of every call that had one.
    pub fn stdins(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests.iter().filter_map(|r| r.stdin.as_ref()).map(|b| String::from_utf8_lossy(b).into_owned()).collect()
    }

    /// The program name of every call.
    pub fn programs(&self) -> Vec<String> {
        self.requests.lock().unwrap().iter().map(|r| r.program.clone()).collect()
    }
}

impl CommandRunner for DockerScript {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.args.clone());
        self.requests.lock().unwrap().push(req.clone());
        if let (Some(text), Some(i)) = (&self.cp_text, req.args.iter().position(|a| a == "cp")) {
            if let (Some(from), Some(to)) = (req.args.get(i + 1), req.args.get(i + 2)) {
                if is_container_ref(from) && !is_container_ref(to) {
                    fs::write(to, text).unwrap();
                }
            }
        }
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

/// Reads a text fixture under `fixtures/stage3_samples/schema/`.
pub fn schema_fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/schema").join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub struct NoLauncher;
impl ProcessLauncher for NoLauncher {
    fn spawn_detached(&self, _: &[String], _: &Path, _: &[(String, String)], _: &Path) -> Result<u32> {
        panic!("datastore dumps never spawn host processes")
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

pub struct NoHealth;
impl HealthProbe for NoHealth {
    fn status(&self, _: &str, _: u64) -> Result<u16> {
        panic!("datastore dumps never probe HTTP health")
    }
}

/// A workspace with Stacks and one datastore `Component` named `db`.
pub struct DbWs {
    pub tmp: tempfile::TempDir,
    pub ws: PathBuf,
    pub project: ProjectConfig,
    pub store: StateStore,
    pub component: ComponentRecord,
}

impl DbWs {
    pub fn env<'a>(&'a self, runner: &'a dyn CommandRunner) -> StackEnv<'a> {
        self.env_with(runner, Confirmation::None)
    }

    pub fn env_with<'a>(&'a self, runner: &'a dyn CommandRunner, confirmation: Confirmation) -> StackEnv<'a> {
        StackEnv { store: &self.store, project: &self.project, runner, launcher: &NoLauncher, health: &NoHealth, confirmation }
    }

    pub fn db_component(&self) -> ComponentRecord {
        self.component.clone()
    }
}

pub fn datastore_component(engine: &str, path: Option<&str>) -> ComponentRecord {
    ComponentRecord {
        id: "db".into(),
        role: ComponentRole::Datastore,
        subprofile: "web:datastore".into(),
        runtime: RuntimeInfo { language: "sql".into(), framework: None, version: None, evidence: vec![] },
        origin: ComponentOrigin {
            kind: OriginKind::ComposeBuild,
            compose_service: Some("db".into()),
            source_dir: None,
            image_ref: None,
            image_digest: None,
            platform: None,
        },
        artifact_root: None,
        entrypoint: vec![],
        ports: vec![],
        depends_on: vec![],
        env_names: vec![],
        volumes: vec![],
        profiles: vec![],
        healthcheck: false,
        datastore: Some(DatastoreInfo { engine: engine.into(), version: None, path: path.map(String::from) }),
        notes: vec![],
    }
}

fn base_stack(kind: StackKind) -> StackConfig {
    StackConfig {
        kind,
        managed: true,
        origins: BTreeMap::new(),
        reset: ResetStrategy::Recreate,
        snapshot: None,
        seed: None,
        wait_timeout_secs: 30,
        compose_files: vec![],
        compose_env_file: None,
        project_name: None,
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

fn db_workspace(trust: TrustLevel, component: impl FnOnce(&Path) -> ComponentRecord, stack: Option<StackConfig>) -> DbWs {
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
    if let Some(stack) = stack {
        project.stacks.target = Some(stack.clone());
        project.stacks.candidate = Some(stack);
    }
    let component = component(&ws);
    store.init_workspace(project.clone()).unwrap();
    store.save_components(&ComponentsDoc { schema_version: 1, components: vec![component.clone()] }).unwrap();
    DbWs { tmp, ws, project, store, component }
}

/// A `compose` Stack whose `db` Component is Postgres; its Compose env file holds the password sentinel.
pub fn compose_ws_with_db(trust: TrustLevel) -> DbWs {
    compose_ws_with_engine(trust, "postgres")
}

/// Like `compose_ws_with_db`, with the `db` Component on `engine`.
pub fn compose_ws_with_engine(trust: TrustLevel, engine: &str) -> DbWs {
    let mut stack = base_stack(StackKind::Compose);
    stack.compose_files = vec!["c.yaml".into()];
    stack.project_name = Some("recast-t-abc123".into());
    let mut ws = db_workspace(trust, |_| datastore_component(engine, None), Some(stack));
    let env_file = ws.ws.join(".recast").join("compose.env");
    fs::write(&env_file, "POSTGRES_PASSWORD=SENTINEL_9F3A\n").unwrap();
    for side in [StackSide::Target, StackSide::Candidate] {
        let config = match side {
            StackSide::Target => ws.project.stacks.target.as_mut(),
            StackSide::Candidate => ws.project.stacks.candidate.as_mut(),
        };
        config.unwrap().compose_env_file = Some(env_file.to_string_lossy().into_owned());
    }
    ws
}

/// A `command` Stack whose database is reached through the DSN in the env var `dsn_env`.
pub fn command_ws_with_db(trust: TrustLevel, engine: &str, dsn_env: &str) -> DbWs {
    let mut stack = base_stack(StackKind::Command);
    stack.start = vec!["serve".into()];
    stack.datastore_dsn_env = Some(dsn_env.into());
    db_workspace(trust, |_| datastore_component(engine, None), Some(stack))
}

/// No Stack at all: a SQLite file `app.db` in the workspace (the caller creates it).
pub fn sqlite_ws() -> DbWs {
    db_workspace(
        TrustLevel::SandboxOnly,
        |ws| datastore_component("sqlite", Some(&ws.join("app.db").to_string_lossy())),
        None,
    )
}

/// `compose_ws_with_db` with `reset: restore` and the given Snapshot name on both Stacks.
pub fn compose_ws_with_db_reset_restore(trust: TrustLevel, snapshot: Option<&str>) -> DbWs {
    let mut ws = compose_ws_with_db(trust);
    for config in [ws.project.stacks.target.as_mut(), ws.project.stacks.candidate.as_mut()].into_iter().flatten() {
        config.reset = ResetStrategy::Restore;
        config.snapshot = snapshot.map(String::from);
    }
    ws
}

/// A `command` Stack whose `db` Component is the real SQLite file `app.db` in the workspace.
pub fn command_ws_with_sqlite(trust: TrustLevel) -> DbWs {
    let mut stack = base_stack(StackKind::Command);
    stack.start = vec!["serve".into()];
    let mut ws = db_workspace(trust, |ws| datastore_component("sqlite", Some(&ws.join("app.db").to_string_lossy())), Some(stack));
    ws.component.origin.kind = OriginKind::SourceDir;
    ws.component.origin.source_dir = Some(".".into());
    ws.component.origin.compose_service = None;
    ws.store.save_components(&ComponentsDoc { schema_version: 1, components: vec![ws.component.clone()] }).unwrap();
    ws
}

/// Writes `.recast/cache/snapshots/<name>/` with a manifest and a placeholder file for the `db` Component.
pub fn write_snapshot(ws: &Path, name: &str, engine: &str) {
    let dir = ws.join(".recast/cache/snapshots").join(name);
    fs::create_dir_all(&dir).unwrap();
    let file = match engine {
        "postgres" => "db.dump",
        "mysql" => "db.sql",
        _ => "db.db",
    };
    fs::write(dir.join(file), "snapshot-bytes").unwrap();
    let sha256 = recast::schema::sha256_hex(b"snapshot-bytes");
    let manifest = serde_json::json!({
        "name": name,
        "created_at": "2026-12-09T00:00:00Z",
        "entries": [{"component": "db", "engine": engine, "file": file, "sha256": sha256}],
    });
    fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
}
