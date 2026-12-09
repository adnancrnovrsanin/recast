//! Snapshots: data of every datastore `Component`, kept in `.recast/cache/snapshots/<name>/`.
//!
//! Snapshots can hold personal data, so they never enter the `Vault` or fixtures.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::datastore::live::{engine_of, sqlite_host_path, sqlite_on_compose, Engine, MYSQL_PRELUDE, PG_PRELUDE};
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::component::ComponentRecord;
use crate::schema::stack::{StackKind, StackSide};
use crate::schema::{now_rfc3339, sha256_hex, validate_safe_id};

use super::compose_stack::{compose_invocation, StackOp};
use super::{resolve, StackEnv};

const CLIENT_TIMEOUT_SECS: u64 = 600;
const PG_FILE: &str = "/tmp/recast.dump";
const MYSQL_FILE: &str = "/tmp/recast.sql";

/// Where the data of a Snapshot comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotSource {
    /// The managed `Target` `Stack`.
    Stack,
    /// A dump file the user already holds, copied for the single datastore `Component`.
    DumpFile(PathBuf),
}

fn engine_name(engine: Engine) -> &'static str {
    match engine {
        Engine::Postgres => "postgres",
        Engine::Mysql => "mysql",
        Engine::Sqlite => "sqlite",
    }
}

fn file_name(component: &ComponentRecord, engine: Engine) -> String {
    let ext = match engine {
        Engine::Postgres => "dump",
        Engine::Mysql => "sql",
        Engine::Sqlite => "db",
    };
    format!("{}.{ext}", component.id)
}

fn snapshot_dir(env: &StackEnv, name: &str) -> PathBuf {
    env.store.recast_dir().join("cache").join("snapshots").join(name)
}

fn tool_error(what: &str, out: &crate::check_runner::CommandOutput) -> RecastError {
    RecastError::ToolError {
        tool: "docker".to_string(),
        message: format!("{what} exited with {}: {}", out.exit_code, out.stderr.trim()),
    }
}

fn datastore_components(env: &StackEnv, only: Option<&str>) -> Result<Vec<ComponentRecord>> {
    let all = env.store.load_components()?.map(|doc| doc.components).unwrap_or_default();
    let found: Vec<ComponentRecord> = all
        .into_iter()
        .filter(|c| c.datastore.is_some() && only.is_none_or(|id| c.id == id))
        .collect();
    match (found.is_empty(), only) {
        (true, Some(id)) => Err(RecastError::NotFound { message: format!("no datastore Component '{id}'") }),
        (true, None) => Err(RecastError::SchemaInvalid {
            message: "no datastore Components to snapshot; run recast component discover".to_string(),
        }),
        _ => Ok(found),
    }
}

fn service_of(component: &ComponentRecord) -> String {
    component.origin.compose_service.clone().unwrap_or_else(|| component.id.clone())
}

fn container_dump_script(engine: Engine) -> String {
    match engine {
        Engine::Postgres => format!(r#"{PG_PRELUDE}pg_dump -Fc -U "$U" -d "$D" -f {PG_FILE}"#),
        _ => format!(
            r#"{MYSQL_PRELUDE}if command -v mysqldump >/dev/null 2>&1; then mysqldump --single-transaction --routines -u "$U" "$DB" > {MYSQL_FILE}; else mariadb-dump --single-transaction --routines -u "$U" "$DB" > {MYSQL_FILE}; fi"#
        ),
    }
}

fn container_restore_script(engine: Engine) -> String {
    match engine {
        Engine::Postgres => {
            format!(r#"{PG_PRELUDE}pg_restore --clean --if-exists --no-owner -U "$U" -d "$D" {PG_FILE}"#)
        }
        _ => format!(
            r#"{MYSQL_PRELUDE}if command -v mysql >/dev/null 2>&1; then mysql -u "$U" "$DB" < {MYSQL_FILE}; else mariadb -u "$U" "$DB" < {MYSQL_FILE}; fi"#
        ),
    }
}

fn container_file(engine: Engine) -> &'static str {
    if engine == Engine::Postgres {
        PG_FILE
    } else {
        MYSQL_FILE
    }
}

/// A Compose Stack's Docker handle, project, files, and env file.
struct Compose<'a> {
    docker: DockerCli<'a>,
    project: String,
    files: Vec<String>,
    env_file: Option<String>,
}

impl Compose<'_> {
    fn exec(&self, service: &str, script: String, what: &str) -> Result<()> {
        let argv = vec!["sh".to_string(), "-c".to_string(), script];
        let out = self.docker.compose_exec(
            &self.project,
            &self.files,
            self.env_file.as_deref(),
            service,
            &argv,
            None,
            CLIENT_TIMEOUT_SECS,
        )?;
        if out.exit_code != 0 {
            return Err(tool_error(what, &out));
        }
        Ok(())
    }

    fn cp(&self, from: &str, to: &str, what: &str) -> Result<()> {
        let out = self.docker.compose_cp(&self.project, &self.files, self.env_file.as_deref(), from, to)?;
        if out.exit_code != 0 {
            return Err(tool_error(what, &out));
        }
        Ok(())
    }
}

fn open_compose<'a>(env: &StackEnv<'a>, side: StackSide, op: StackOp) -> Result<Compose<'a>> {
    let (docker, project, files, env_file) = compose_invocation(env, side, op)?;
    Ok(Compose { docker, project, files, env_file })
}

fn host_only(component: &ComponentRecord, engine: Engine) -> RecastError {
    RecastError::GateBlocked {
        message: format!(
            "component '{}': Snapshots for host-DSN {} datastores are not supported yet; use reset: recreate",
            component.id,
            engine_name(engine)
        ),
    }
}

fn compose_sqlite_path(component: &ComponentRecord) -> Result<&str> {
    component
        .datastore
        .as_ref()
        .and_then(|d| d.path.as_deref())
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!(
                "component '{0}' has no SQLite path; run recast component set {0} --sqlite-path <file>",
                component.id
            ),
        })
}

/// Dumps one datastore of the managed Stack into `file`.
fn dump_from_stack(
    env: &StackEnv,
    compose: Option<&Compose>,
    component: &ComponentRecord,
    engine: Engine,
    file: &Path,
) -> Result<()> {
    if engine == Engine::Sqlite && !sqlite_on_compose(env, StackSide::Target, component) {
        fs::copy(sqlite_host_path(env, StackSide::Target, component)?, file)?;
        return Ok(());
    }
    let compose = compose.ok_or_else(|| host_only(component, engine))?;
    let service = service_of(component);
    let host = file.to_string_lossy();
    if engine == Engine::Sqlite {
        let path = compose_sqlite_path(component)?;
        return compose.cp(&format!("{service}:{path}"), &host, "copying the SQLite file out of the container");
    }
    compose.exec(&service, container_dump_script(engine), "snapshot dump")?;
    compose.cp(&format!("{service}:{}", container_file(engine)), &host, "copying the dump out of the container")
}

/// Takes a Snapshot of every datastore `Component` (see `snapshot_take_for`).
pub fn snapshot_take(env: &StackEnv, name: &str, from: SnapshotSource, consent_data: bool) -> Result<Value> {
    snapshot_take_for(env, name, from, consent_data, None)
}

/// Takes a Snapshot named `name` into `.recast/cache/snapshots/<name>/`, optionally limited to
/// the datastore `Component` `only`.
///
/// `consent_data` is the consent a Snapshot of an unmanaged (attached) `Stack` needs. A managed
/// `Stack` holds only data Recast put there and a dump file is the user's own, so neither needs
/// it; the CLI refuses `running:<project>` before reaching this function.
pub fn snapshot_take_for(
    env: &StackEnv,
    name: &str,
    from: SnapshotSource,
    consent_data: bool,
    only: Option<&str>,
) -> Result<Value> {
    validate_safe_id(name)?;
    let dest = snapshot_dir(env, name);
    if dest.exists() {
        return Err(RecastError::InvalidTransition {
            message: format!("Snapshot '{name}' already exists; choose another --name"),
        });
    }
    let components = datastore_components(env, only)?;
    // A name that cannot collide with a validated one (they never start with a dot).
    let staging = dest.with_file_name(format!(".{name}.partial"));
    let result = fill_snapshot(env, &staging, name, &from, &components, consent_data);
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
        return result;
    }
    fs::rename(&staging, &dest)?;
    result
}

fn fill_snapshot(
    env: &StackEnv,
    staging: &Path,
    name: &str,
    from: &SnapshotSource,
    components: &[ComponentRecord],
    consent_data: bool,
) -> Result<Value> {
    let compose = match from {
        SnapshotSource::Stack => {
            let config = resolve(env, StackSide::Target, "snapshot", true)?;
            if !config.managed && !consent_data {
                return Err(RecastError::GateBlocked {
                    message: "the Target Stack is unmanaged (attached); taking a Snapshot needs --consent-data"
                        .to_string(),
                });
            }
            match config.kind {
                StackKind::Compose => Some(open_compose(env, StackSide::Target, StackOp::Snapshot)?),
                StackKind::Command => None,
            }
        }
        SnapshotSource::DumpFile(path) => {
            if components.len() != 1 {
                return Err(RecastError::SchemaInvalid {
                    message: "a dump file fits one datastore Component; name it with --component".to_string(),
                });
            }
            if !path.is_file() {
                return Err(RecastError::NotFound { message: format!("dump file '{}' not found", path.display()) });
            }
            None
        }
    };
    match fs::remove_dir_all(staging) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
        _ => {}
    }
    fs::create_dir_all(staging)?;
    let mut entries = Vec::new();
    for component in components {
        validate_safe_id(&component.id)?;
        let engine = engine_of(component)?;
        let file = staging.join(file_name(component, engine));
        match from {
            SnapshotSource::Stack => dump_from_stack(env, compose.as_ref(), component, engine, &file)?,
            SnapshotSource::DumpFile(path) => {
                fs::copy(path, &file)?;
            }
        }
        entries.push(json!({
            "component": component.id,
            "engine": engine_name(engine),
            "file": file_name(component, engine),
            "sha256": sha256_hex(&fs::read(&file)?),
        }));
    }
    let manifest = json!({"name": name, "created_at": now_rfc3339(), "entries": entries});
    fs::write(staging.join("manifest.json"), serde_json::to_string_pretty(&manifest)?)?;
    Ok(manifest)
}

/// Loads Snapshot `name` into the datastores of the Stack on `side`. The `target` side (and a
/// Candidate with borrowed `Components`) is Trust-gated.
pub fn snapshot_restore(env: &StackEnv, side: StackSide, name: &str) -> Result<()> {
    validate_safe_id(name)?;
    let config = resolve(env, side, "restore", true)?;
    let dir = snapshot_dir(env, name);
    let manifest_path = dir.join("manifest.json");
    if !manifest_path.is_file() {
        return Err(RecastError::NotFound { message: format!("Snapshot '{name}' not found") });
    }
    let manifest: Value = serde_json::from_str(&fs::read_to_string(&manifest_path)?)?;
    let all = datastore_components(env, None)?;
    let planned = validate_entries(env, side, name, &dir, &manifest, &all)?;
    let compose = match config.kind {
        StackKind::Compose => Some(open_compose(env, side, StackOp::Restore)?),
        StackKind::Command => None,
    };
    for (component, engine, file) in planned {
        restore_one(env, side, compose.as_ref(), component, engine, &file)?;
    }
    Ok(())
}

/// Checks every manifest entry before anything is loaded: a Component, an engine, a file name,
/// a file, and a SHA-256 that all match, and a place on `side` the data can go.
fn validate_entries<'a>(
    env: &StackEnv,
    side: StackSide,
    name: &str,
    dir: &Path,
    manifest: &Value,
    all: &'a [ComponentRecord],
) -> Result<Vec<(&'a ComponentRecord, Engine, PathBuf)>> {
    let invalid = |message: String| RecastError::SchemaInvalid { message: format!("Snapshot '{name}': {message}") };
    let entries = manifest["entries"]
        .as_array()
        .filter(|e| !e.is_empty())
        .ok_or_else(|| invalid("has no entries".into()))?;
    let on_command = env.project.stacks.get(side).is_some_and(|c| c.kind == StackKind::Command);
    let mut planned = Vec::new();
    for entry in entries {
        let id = entry["component"].as_str().unwrap_or_default();
        let component = all
            .iter()
            .find(|c| c.id == id)
            .ok_or_else(|| invalid(format!("names datastore Component '{id}', which is not in components.json")))?;
        let engine = engine_of(component)?;
        if entry["engine"].as_str() != Some(engine_name(engine)) {
            return Err(invalid(format!("holds {} data for '{id}', not {}", entry["engine"], engine_name(engine))));
        }
        let expected = file_name(component, engine);
        if entry["file"].as_str() != Some(expected.as_str()) {
            return Err(invalid(format!("entry for '{id}' names file {}, expected {expected}", entry["file"])));
        }
        let file = dir.join(&expected);
        let bytes = fs::read(&file).map_err(|_| invalid(format!("is missing {expected}")))?;
        if entry["sha256"].as_str() != Some(sha256_hex(&bytes).as_str()) {
            return Err(invalid(format!("{expected} does not match its recorded sha256")));
        }
        if engine == Engine::Sqlite {
            if !sqlite_on_compose(env, side, component) {
                sqlite_host_path(env, side, component)?;
            } else {
                compose_sqlite_path(component)?;
            }
        } else if on_command {
            return Err(host_only(component, engine));
        }
        planned.push((component, engine, file));
    }
    Ok(planned)
}

fn restore_one(
    env: &StackEnv,
    side: StackSide,
    compose: Option<&Compose>,
    component: &ComponentRecord,
    engine: Engine,
    file: &Path,
) -> Result<()> {
    if engine == Engine::Sqlite && !sqlite_on_compose(env, side, component) {
        let target = sqlite_host_path(env, side, component)?;
        fs::copy(file, &target)?;
        for suffix in ["-wal", "-shm"] {
            let mut sidecar = target.as_os_str().to_os_string();
            sidecar.push(suffix);
            match fs::remove_file(PathBuf::from(sidecar)) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
        }
        return Ok(());
    }
    let compose = compose.ok_or_else(|| host_only(component, engine))?;
    let service = service_of(component);
    let host = file.to_string_lossy();
    if engine == Engine::Sqlite {
        let path = compose_sqlite_path(component)?;
        return compose.cp(&host, &format!("{service}:{path}"), "copying the SQLite file into the container");
    }
    compose.cp(&host, &format!("{service}:{}", container_file(engine)), "copying the dump into the container")?;
    compose.exec(&service, container_restore_script(engine), "snapshot restore")
}
