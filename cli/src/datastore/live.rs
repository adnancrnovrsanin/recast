//! Live schema dumps: Postgres and MySQL/MariaDB catalogs read through a container or a host client,
//! and SQLite files read through `rusqlite`.
//!
//! Credentials never reach argv. Container dumps expand them inside the container; host dumps pass
//! them through `CommandRequest.env` and redact them from error text.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::json;

use super::model::{
    default_kind, type_family_with_enums, Entity, Field, Index, Reference, SchemaModel, TypeFamily,
};
use super::sqlite_schema::sqlite_schema;
use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::component::{ComponentRecord, OriginKind};
use crate::schema::stack::{StackKind, StackSide};
use crate::stacks::{compose_invocation, resolve, StackEnv, StackOp};

pub const PG_SECTIONS: [&str; 5] = ["@@columns", "@@constraints", "@@indexes", "@@enums", "@@views"];

const CLIENT_TIMEOUT_SECS: u64 = 120;
const SYSTEM_SCHEMAS: &str = "('pg_catalog', 'information_schema')";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mysql,
    Sqlite,
}

/// The datastore engine of a `Component`, from its `datastore.engine` (image base name).
pub fn engine_of(component: &ComponentRecord) -> Result<Engine> {
    let info = component.datastore.as_ref().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("component '{}' is not a datastore (no datastore.engine)", component.id),
    })?;
    match info.engine.to_ascii_lowercase().as_str() {
        "postgres" | "postgresql" | "postgis" => Ok(Engine::Postgres),
        "mysql" | "mariadb" => Ok(Engine::Mysql),
        "sqlite" => Ok(Engine::Sqlite),
        other => Err(RecastError::SchemaInvalid {
            message: format!("component '{}': engine '{other}' has no live schema dump in this phase", component.id),
        }),
    }
}

// ---- Section queries -------------------------------------------------------------------------

fn pg_sql() -> String {
    [
        "SELECT '@@columns';".to_string(),
        format!(
            "SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.udt_name, c.is_nullable, \
             COALESCE(c.column_default, ''), c.ordinal_position \
             FROM information_schema.columns c WHERE c.table_schema NOT IN {SYSTEM_SCHEMAS} \
             ORDER BY c.table_schema, c.table_name, c.ordinal_position;"
        ),
        "SELECT '@@constraints';".to_string(),
        format!(
            "SELECT tc.table_schema, tc.table_name, tc.constraint_name, tc.constraint_type, kcu.column_name, \
             kcu.ordinal_position, COALESCE(ukcu.table_name, ''), COALESCE(ukcu.column_name, '') \
             FROM information_schema.table_constraints tc \
             JOIN information_schema.key_column_usage kcu ON kcu.constraint_schema = tc.constraint_schema \
              AND kcu.constraint_name = tc.constraint_name AND kcu.table_schema = tc.table_schema \
              AND kcu.table_name = tc.table_name \
             LEFT JOIN information_schema.referential_constraints rc ON rc.constraint_schema = tc.constraint_schema \
              AND rc.constraint_name = tc.constraint_name \
             LEFT JOIN information_schema.key_column_usage ukcu ON ukcu.constraint_schema = rc.unique_constraint_schema \
              AND ukcu.constraint_name = rc.unique_constraint_name \
              AND ukcu.ordinal_position = kcu.position_in_unique_constraint \
             WHERE tc.constraint_type IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY') \
              AND tc.table_schema NOT IN {SYSTEM_SCHEMAS} \
             ORDER BY tc.table_schema, tc.table_name, tc.constraint_name, kcu.ordinal_position;"
        ),
        "SELECT '@@indexes';".to_string(),
        format!(
            "SELECT schemaname, tablename, indexname, indexdef FROM pg_indexes \
             WHERE schemaname NOT IN {SYSTEM_SCHEMAS} ORDER BY schemaname, tablename, indexname;"
        ),
        "SELECT '@@enums';".to_string(),
        "SELECT t.typname, e.enumlabel FROM pg_type t JOIN pg_enum e ON e.enumtypid = t.oid \
         ORDER BY t.typname, e.enumsortorder;"
            .to_string(),
        "SELECT '@@views';".to_string(),
        format!(
            "SELECT table_schema, table_name FROM information_schema.views \
             WHERE table_schema NOT IN {SYSTEM_SCHEMAS} ORDER BY table_schema, table_name;"
        ),
    ]
    .join("\n")
        + "\n"
}

fn mysql_sql() -> String {
    [
        "SELECT '@@columns';",
        "SELECT c.table_schema, c.table_name, c.column_name, c.data_type, c.column_type, \
         IF(c.is_nullable = 'YES', 'YES', 'NO'), \
         CASE WHEN c.extra LIKE '%auto_increment%' THEN 'nextval(auto_increment)' \
              WHEN c.column_default IS NULL THEN '' \
              WHEN c.data_type IN ('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext') \
                THEN QUOTE(c.column_default) \
              ELSE c.column_default END, \
         c.ordinal_position \
         FROM information_schema.columns c WHERE c.table_schema = DATABASE() \
         ORDER BY c.table_name, c.ordinal_position;",
        "SELECT '@@constraints';",
        "SELECT tc.table_schema, tc.table_name, tc.constraint_name, tc.constraint_type, kcu.column_name, \
         kcu.ordinal_position, COALESCE(kcu.referenced_table_name, ''), COALESCE(kcu.referenced_column_name, '') \
         FROM information_schema.table_constraints tc \
         JOIN information_schema.key_column_usage kcu ON kcu.constraint_schema = tc.constraint_schema \
          AND kcu.constraint_name = tc.constraint_name AND kcu.table_name = tc.table_name \
         WHERE tc.table_schema = DATABASE() AND tc.constraint_type IN ('PRIMARY KEY', 'UNIQUE', 'FOREIGN KEY') \
         ORDER BY tc.table_name, tc.constraint_name, kcu.ordinal_position;",
        "SELECT '@@indexes';",
        "SELECT table_schema, table_name, index_name, \
         CONCAT(IF(MIN(non_unique) = 0, 'UNIQUE ', ''), '(', \
                GROUP_CONCAT(column_name ORDER BY seq_in_index SEPARATOR ','), ')') \
         FROM information_schema.statistics WHERE table_schema = DATABASE() \
         GROUP BY table_schema, table_name, index_name ORDER BY table_name, index_name;",
        "SELECT '@@enums';",
        "SELECT '@@views';",
        "SELECT table_schema, table_name FROM information_schema.views WHERE table_schema = DATABASE() \
         ORDER BY table_name;",
    ]
    .join("\n")
        + "\n"
}

pub(crate) fn schema_sql(engine: Engine) -> String {
    match engine {
        Engine::Mysql => mysql_sql(),
        _ => pg_sql(),
    }
}

// ---- Parsing ---------------------------------------------------------------------------------

type Rows<'a> = Vec<Vec<&'a str>>;

fn split_sections(output: &str) -> Result<BTreeMap<&'static str, Rows<'_>>> {
    let mut sections: BTreeMap<&'static str, Rows> = BTreeMap::new();
    let mut current: Option<&'static str> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(marker) = PG_SECTIONS.iter().find(|m| **m == trimmed) {
            sections.entry(marker).or_default();
            current = Some(marker);
            continue;
        }
        match current {
            Some(section) => sections.entry(section).or_default().push(line.split('\t').collect()),
            None => {
                return Err(RecastError::SchemaInvalid {
                    message: "schema dump has output before the first @@ section marker".to_string(),
                })
            }
        }
    }
    for marker in PG_SECTIONS {
        if !sections.contains_key(marker) {
            return Err(RecastError::SchemaInvalid { message: format!("schema dump is missing the {marker} section") });
        }
    }
    Ok(sections)
}

fn cell<'a>(row: &[&'a str], i: usize) -> &'a str {
    row.get(i).copied().unwrap_or("")
}

fn ordinal(row: &[&str], i: usize) -> usize {
    cell(row, i).trim().parse().unwrap_or(0)
}

fn entity_name(engine: Engine, schema: &str, table: &str) -> String {
    if engine == Engine::Postgres && schema != "public" && !schema.is_empty() {
        format!("{schema}.{table}")
    } else {
        table.to_string()
    }
}

/// Values of a MySQL `enum('a','b')` column type.
fn mysql_enum_values(column_type: &str) -> Vec<String> {
    let lower = column_type.trim().to_ascii_lowercase();
    if !lower.starts_with("enum(") {
        return vec![];
    }
    let inner = &column_type.trim()[5..column_type.trim().len().saturating_sub(1)];
    let mut values = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' if in_quote && chars.peek() == Some(&'\'') => {
                current.push('\'');
                chars.next();
            }
            '\'' => {
                if in_quote {
                    values.push(std::mem::take(&mut current));
                }
                in_quote = !in_quote;
            }
            _ if in_quote => current.push(c),
            _ => {}
        }
    }
    values
}

/// The column list of an index definition: the first parenthesized group after `USING <method>`.
fn index_columns(def: &str) -> Vec<String> {
    let rest = match def.find(" USING ") {
        Some(i) => &def[i + 7..],
        None => def,
    };
    let Some(open) = rest.find('(') else {
        return vec![];
    };
    let mut depth = 0usize;
    let mut items: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in rest[open..].chars() {
        match c {
            '(' => {
                depth += 1;
                if depth > 1 {
                    current.push(c);
                }
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
                current.push(c);
            }
            ',' if depth == 1 => items.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    items.push(current);
    items
        .into_iter()
        .map(|item| {
            let item = item.trim();
            if item.contains('(') {
                item.to_string()
            } else {
                item.split_whitespace().next().unwrap_or("").trim_matches('"').to_string()
            }
        })
        .filter(|c| !c.is_empty())
        .collect()
}

fn build_model(engine: Engine, output: &str) -> Result<SchemaModel> {
    let sections = split_sections(output)?;
    let mut enums: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in &sections["@@enums"] {
        enums.entry(cell(row, 0).to_string()).or_default().push(cell(row, 1).to_string());
    }
    let enum_names: Vec<String> = enums.keys().cloned().collect();
    let views: BTreeSet<(String, String)> =
        sections["@@views"].iter().map(|r| (cell(r, 0).to_string(), cell(r, 1).to_string())).collect();

    let mut entities: Vec<Entity> = Vec::new();
    let mut index_of: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut raw_types = serde_json::Map::new();
    let mut columns: Vec<(&Vec<&str>, usize)> = sections["@@columns"].iter().map(|r| (r, ordinal(r, 7))).collect();
    columns.sort_by_key(|(_, ord)| *ord);
    for (row, _) in columns {
        let (schema, table, column) = (cell(row, 0), cell(row, 1), cell(row, 2));
        let slot = *index_of.entry((schema.to_string(), table.to_string())).or_insert_with(|| {
            let kind = if views.contains(&(schema.to_string(), table.to_string())) { "view" } else { "table" };
            entities.push(Entity::new(entity_name(engine, schema, table), kind));
            entities.len() - 1
        });
        let (data_type, udt) = (cell(row, 3), cell(row, 4));
        let raw_type = match engine {
            Engine::Mysql => udt,
            _ if data_type == "USER-DEFINED" => udt,
            _ if data_type == "ARRAY" => udt.trim_start_matches('_'),
            _ => data_type,
        };
        let family = type_family_with_enums(raw_type, &enum_names);
        let enum_values = match (family, engine) {
            (TypeFamily::Enum, Engine::Mysql) => mysql_enum_values(udt),
            (TypeFamily::Enum, _) => enums.get(raw_type).cloned().unwrap_or_default(),
            _ => vec![],
        };
        let default = cell(row, 6);
        raw_types.insert(format!("{}.{column}", entities[slot].name), json!(raw_type));
        entities[slot].fields.push(Field {
            name: column.to_string(),
            type_family: family,
            nullable: cell(row, 5) == "YES",
            default: (!default.is_empty()).then(|| default_kind(default)),
            enum_values,
        });
    }

    type Key = (String, String, String);
    type KeyColumn = (usize, String, String, String);
    let mut constraints: BTreeMap<Key, (String, Vec<KeyColumn>)> = BTreeMap::new();
    for row in &sections["@@constraints"] {
        let key = (cell(row, 0).to_string(), cell(row, 1).to_string(), cell(row, 2).to_string());
        let entry = constraints.entry(key).or_insert_with(|| (cell(row, 3).to_string(), Vec::new()));
        entry.1.push((ordinal(row, 5), cell(row, 4).to_string(), cell(row, 6).to_string(), cell(row, 7).to_string()));
    }
    let mut key_names: BTreeSet<(usize, String)> = BTreeSet::new();
    for ((schema, table, name), (kind, mut cols)) in constraints {
        let Some(&slot) = index_of.get(&(schema.clone(), table)) else {
            continue;
        };
        key_names.insert((slot, name));
        cols.sort_by_key(|c| c.0);
        let fields: Vec<String> = cols.iter().map(|c| c.1.clone()).collect();
        match kind.as_str() {
            "PRIMARY KEY" => entities[slot].primary_key = fields,
            "UNIQUE" => entities[slot].unique.push(fields),
            "FOREIGN KEY" => {
                let target = cols.first().map(|c| c.2.clone()).unwrap_or_default();
                entities[slot].references.push(Reference {
                    fields,
                    to_entity: entity_name(engine, &schema, &target),
                    to_fields: cols.iter().map(|c| c.3.clone()).filter(|c| !c.is_empty()).collect(),
                });
            }
            _ => {}
        }
    }

    for row in &sections["@@indexes"] {
        let Some(&slot) = index_of.get(&(cell(row, 0).to_string(), cell(row, 1).to_string())) else {
            continue;
        };
        let name = cell(row, 2);
        if name == "PRIMARY" || key_names.contains(&(slot, name.to_string())) {
            continue;
        }
        let def = cell(row, 3);
        let upper = def.to_ascii_uppercase();
        entities[slot].indexes.push(Index {
            name: name.to_string(),
            fields: index_columns(def),
            unique: upper.starts_with("UNIQUE") || upper.contains("CREATE UNIQUE"),
        });
    }

    let mut model = SchemaModel::new("live", entities);
    let engine_name = if engine == Engine::Postgres { "postgres" } else { "mysql" };
    model.engine_detail = Some(json!({"engine": engine_name, "types": raw_types}));
    Ok(model)
}

/// Builds a live model from the `@@`-sectioned output of the Postgres queries.
pub fn model_from_psql(output: &str) -> Result<SchemaModel> {
    build_model(Engine::Postgres, output)
}

/// Builds a live model from the `@@`-sectioned output of the MySQL/MariaDB queries.
pub fn model_from_mysql(output: &str) -> Result<SchemaModel> {
    build_model(Engine::Mysql, output)
}

// ---- Connections -----------------------------------------------------------------------------

struct HostConn {
    host: String,
    port: Option<String>,
    user: String,
    password: String,
    database: String,
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = (bytes[i] == b'%').then(|| bytes.get(i + 1..i + 3)).flatten();
        match hex.and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `scheme://[user[:password]@]host[:port]/database`. Errors never contain the DSN.
fn parse_dsn(dsn: &str, var: &str) -> Result<HostConn> {
    let invalid = || RecastError::SchemaInvalid {
        message: format!("the DSN in {var} is not a scheme://user:password@host:port/database URL"),
    };
    let (_, rest) = dsn.trim().split_once("://").ok_or_else(invalid)?;
    let (authority, path) = rest.split_once('/').ok_or_else(invalid)?;
    let database = path.split(['?', '#']).next().unwrap_or("");
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", authority),
    };
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let (host, port) = match hostport.strip_prefix('[') {
        Some(v6) => {
            let (addr, tail) = v6.split_once(']').ok_or_else(invalid)?;
            (addr, tail.strip_prefix(':').filter(|p| !p.is_empty()))
        }
        None => match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p).filter(|p| !p.is_empty())),
            None => (hostport, None),
        },
    };
    if host.is_empty() || database.is_empty() || port.is_some_and(|p| p.parse::<u16>().is_err()) {
        return Err(invalid());
    }
    Ok(HostConn {
        host: percent_decode(host),
        port: port.map(str::to_string),
        user: percent_decode(user),
        password: percent_decode(password),
        database: percent_decode(database),
    })
}

enum Link<'a> {
    Container { docker: DockerCli<'a>, project: String, files: Vec<String>, env_file: Option<String>, service: String },
    Host { conn: HostConn, secrets: Vec<String>, runner: &'a dyn CommandRunner, cwd: PathBuf },
    Sqlite(PathBuf),
}

/// An opened datastore: the engine plus how to reach it. One open is one Trust check and, for
/// Compose Stacks, one Docker daemon probe.
pub(crate) struct Live<'a> {
    pub engine: Engine,
    link: Link<'a>,
}

pub(crate) fn sqlite_path(env: &StackEnv, component: &ComponentRecord) -> Result<PathBuf> {
    let path = component.datastore.as_ref().and_then(|d| d.path.as_deref()).ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("component '{0}' has no SQLite path; run recast component set {0} --sqlite-path <file>", component.id),
    })?;
    let path = Path::new(path);
    Ok(if path.is_absolute() { path.to_path_buf() } else { env.store.root().join(path) })
}

/// The SQLite file to read. For a Component on a Compose Stack, `datastore.path` is a container
/// path: the file is copied out through `compose_cp` (Trust-gated like any dump) into
/// `.recast/cache/sqlite/<component>-<side>.db`. Command Stacks, source origins, and workspaces
/// without a Stack read the host path directly.
/// True when the SQLite file of `component` lives in a container of the Compose Stack on `side`.
pub(crate) fn sqlite_on_compose(env: &StackEnv, side: StackSide, component: &ComponentRecord) -> bool {
    env.project.stacks.get(side).is_some_and(|c| c.kind == StackKind::Compose)
        && component.origin.kind != OriginKind::SourceDir
}

/// The host SQLite file of `component`. `datastore.path` belongs to the Target, so the Candidate
/// side never reads or writes it on the host.
pub(crate) fn sqlite_host_path(env: &StackEnv, side: StackSide, component: &ComponentRecord) -> Result<PathBuf> {
    if side == StackSide::Candidate {
        return Err(RecastError::GateBlocked {
            message: "Candidate SQLite needs a compose Stack; the host path belongs to the Target".to_string(),
        });
    }
    sqlite_path(env, component)
}

fn sqlite_file_for(env: &StackEnv, side: StackSide, component: &ComponentRecord, op: &str) -> Result<PathBuf> {
    if !sqlite_on_compose(env, side, component) {
        return sqlite_host_path(env, side, component);
    }
    let container_path = component.datastore.as_ref().and_then(|d| d.path.as_deref()).ok_or_else(|| {
        RecastError::SchemaInvalid {
            message: format!(
                "component '{0}' has no SQLite path; run recast component set {0} --sqlite-path <file>",
                component.id
            ),
        }
    })?;
    resolve(env, side, op, true)?;
    let (docker, project, files, env_file) = compose_invocation(env, side, StackOp::Snapshot)?;
    let service = component.origin.compose_service.clone().unwrap_or_else(|| component.id.clone());
    let dest = env
        .store
        .recast_dir()
        .join("cache")
        .join("sqlite")
        .join(format!("{}-{}.db", component.id, side.as_str()));
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let from = format!("{service}:{container_path}");
    let out = docker.compose_cp(&project, &files, env_file.as_deref(), &from, &dest.to_string_lossy())?;
    if out.exit_code != 0 {
        return Err(tool_failure("docker", "copying the SQLite file out of the container", &out, &[]));
    }
    Ok(dest)
}

fn redact(text: &str, secrets: &[String]) -> String {
    secrets.iter().filter(|s| !s.is_empty()).fold(text.to_string(), |acc, s| acc.replace(s.as_str(), "***"))
}

fn tool_failure(tool: &str, what: &str, out: &CommandOutput, secrets: &[String]) -> RecastError {
    RecastError::ToolError {
        tool: tool.to_string(),
        message: redact(&format!("{what} exited with {}: {}", out.exit_code, out.stderr.trim()), secrets),
    }
}

pub(crate) const PG_PRELUDE: &str = r#"if [ -z "${POSTGRES_USER:-}" ] && [ -n "${POSTGRES_USER_FILE:-}" ]; then POSTGRES_USER="$(cat "$POSTGRES_USER_FILE")"; fi; if [ -z "${POSTGRES_DB:-}" ] && [ -n "${POSTGRES_DB_FILE:-}" ]; then POSTGRES_DB="$(cat "$POSTGRES_DB_FILE")"; fi; U="${POSTGRES_USER:-postgres}"; D="${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"; "#;

pub(crate) const MYSQL_PRELUDE: &str = r#"U="${MYSQL_USER:-${MARIADB_USER:-root}}"; DB="${MYSQL_DATABASE:-${MARIADB_DATABASE:-}}"; PW="${MYSQL_PASSWORD:-${MARIADB_PASSWORD:-$MYSQL_ROOT_PASSWORD}}"; if [ -z "$PW" ]; then PWF="${MYSQL_PASSWORD_FILE:-${MARIADB_PASSWORD_FILE:-${MYSQL_ROOT_PASSWORD_FILE:-}}}"; if [ -n "$PWF" ]; then PW="$(cat "$PWF")"; fi; fi; export MYSQL_PWD="$PW"; if [ -z "$DB" ]; then echo "no MYSQL_DATABASE or MARIADB_DATABASE is set in the container" >&2; exit 2; fi; "#;

fn container_script(engine: Engine, dump: bool) -> String {
    match (engine, dump) {
        (Engine::Postgres, false) => format!(
            r#"{PG_PRELUDE}exec psql -X -A -t -q -v ON_ERROR_STOP=1 -F "$(printf '\t')" -U "$U" -d "$D""#
        ),
        (Engine::Postgres, true) => {
            format!(r#"{PG_PRELUDE}exec pg_dump --schema-only --no-owner --no-privileges -U "$U" -d "$D""#)
        }
        (_, false) => format!(
            r#"{MYSQL_PRELUDE}if command -v mysql >/dev/null 2>&1; then C=mysql; else C=mariadb; fi; exec "$C" -N -B --raw -u "$U" "$DB""#
        ),
        (_, true) => format!(
            r#"{MYSQL_PRELUDE}if command -v mysqldump >/dev/null 2>&1; then C=mysqldump; else C=mariadb-dump; fi; exec "$C" --no-data --routines --triggers -u "$U" "$DB""#
        ),
    }
}

impl<'a> Live<'a> {
    /// Opens the datastore of `component` on `side`. SQLite is static and needs no Stack or Trust
    /// gate; every other engine runs code on the Stack, so the Trust gate runs first.
    pub(crate) fn open(env: &StackEnv<'a>, side: StackSide, component: &ComponentRecord, op: &str) -> Result<Self> {
        let engine = engine_of(component)?;
        if engine == Engine::Sqlite {
            return Ok(Self { engine, link: Link::Sqlite(sqlite_file_for(env, side, component, op)?) });
        }
        let config = resolve(env, side, op, true)?;
        let link = match config.kind {
            StackKind::Compose => {
                let (docker, project, files, env_file) = compose_invocation(env, side, StackOp::Exec)?;
                let service = component.origin.compose_service.clone().unwrap_or_else(|| component.id.clone());
                Link::Container { docker, project, files, env_file, service }
            }
            StackKind::Command => {
                let var = config.datastore_dsn_env.as_deref().ok_or_else(|| RecastError::SchemaInvalid {
                    message: format!("{0} Stack has no datastore_dsn_env; run recast stack set {0} --datastore-dsn-env <NAME>", side.as_str()),
                })?;
                let dsn = std::env::var(var).map_err(|_| RecastError::ToolError {
                    tool: "db".to_string(),
                    message: format!("environment variable {var} (datastore_dsn_env) is not set"),
                })?;
                let conn = parse_dsn(&dsn, var)?;
                let secrets = vec![dsn, conn.password.clone()];
                Link::Host { conn, secrets, runner: env.runner, cwd: env.store.root().to_path_buf() }
            }
        };
        Ok(Self { engine, link })
    }

    pub(crate) fn sqlite_file(&self) -> Option<&Path> {
        match &self.link {
            Link::Sqlite(path) => Some(path),
            _ => None,
        }
    }

    /// Runs `sql` through the engine's client (SQL on stdin) and returns stdout.
    pub(crate) fn query(&self, sql: &str) -> Result<String> {
        self.run(false, Some(sql.as_bytes().to_vec()))
    }

    /// Raw `pg_dump --schema-only ...` or `mysqldump --no-data ...` output.
    pub(crate) fn dump(&self) -> Result<String> {
        self.run(true, None)
    }

    /// The live model plus the raw section output (`None` for SQLite, which has no raw text).
    pub(crate) fn model(&self) -> Result<(SchemaModel, Option<String>)> {
        if let Some(path) = self.sqlite_file() {
            return Ok((sqlite_schema(path)?, None));
        }
        let raw = self.query(&schema_sql(self.engine))?;
        Ok((build_model(self.engine, &raw)?, Some(raw)))
    }

    fn run(&self, dump: bool, stdin: Option<Vec<u8>>) -> Result<String> {
        let engine = self.engine;
        let what = if dump { "schema dump" } else { "schema query" };
        match &self.link {
            Link::Sqlite(_) => Err(RecastError::ToolError {
                tool: "db".to_string(),
                message: "SQLite is read through rusqlite, not a client process".to_string(),
            }),
            Link::Container { docker, project, files, env_file, service } => {
                let argv = vec!["sh".to_string(), "-c".to_string(), container_script(engine, dump)];
                let out = docker.compose_exec(project, files, env_file.as_deref(), service, &argv, stdin, CLIENT_TIMEOUT_SECS)?;
                if out.exit_code != 0 {
                    return Err(tool_failure("docker", what, &out, &[]));
                }
                Ok(out.stdout)
            }
            Link::Host { conn, secrets, runner, cwd } => {
                let (program, args, env) = host_command(engine, conn, dump);
                let request = CommandRequest {
                    program: program.to_string(),
                    args,
                    cwd: cwd.clone(),
                    timeout_secs: CLIENT_TIMEOUT_SECS,
                    stdin,
                    env,
                };
                let out = runner.run(&request).map_err(|err| match err {
                    RecastError::ToolError { tool, message } => {
                        RecastError::ToolError { tool, message: redact(&message, secrets) }
                    }
                    other => other,
                })?;
                if out.exit_code != 0 {
                    return Err(tool_failure(program, what, &out, secrets));
                }
                Ok(out.stdout)
            }
        }
    }
}

/// The host client program, argv, and env. Credentials are only in the env.
fn host_command(engine: Engine, conn: &HostConn, dump: bool) -> (&'static str, Vec<String>, Vec<(String, String)>) {
    if engine == Engine::Postgres {
        let mut env = vec![
            ("PGHOST".to_string(), conn.host.clone()),
            ("PGUSER".to_string(), conn.user.clone()),
            ("PGDATABASE".to_string(), conn.database.clone()),
        ];
        if let Some(port) = &conn.port {
            env.push(("PGPORT".to_string(), port.clone()));
        }
        if !conn.password.is_empty() {
            env.push(("PGPASSWORD".to_string(), conn.password.clone()));
        }
        return if dump {
            ("pg_dump", ["--schema-only", "--no-owner", "--no-privileges"].map(String::from).to_vec(), env)
        } else {
            (
                "psql",
                ["-X", "-A", "-t", "-q", "-v", "ON_ERROR_STOP=1", "-F", "\t"].map(String::from).to_vec(),
                env,
            )
        };
    }
    let mut args: Vec<String> = if dump {
        ["--no-data", "--routines", "--triggers"].map(String::from).to_vec()
    } else {
        ["-N", "-B", "--raw"].map(String::from).to_vec()
    };
    args.extend(["-h".to_string(), conn.host.clone()]);
    if let Some(port) = &conn.port {
        args.extend(["-P".to_string(), port.clone()]);
    }
    args.extend(["-u".to_string(), conn.user.clone(), conn.database.clone()]);
    let env = if conn.password.is_empty() { vec![] } else { vec![("MYSQL_PWD".to_string(), conn.password.clone())] };
    (if dump { "mysqldump" } else { "mysql" }, args, env)
}

/// Dumps the live schema of `component` on `side`, storing the raw output in the `Vault` as
/// `schema/<component>-<side>.txt` and the raw dump as `.sql`. The `target` side is Trust-gated.
pub fn schema_dump(env: &StackEnv, side: StackSide, component: &ComponentRecord) -> Result<SchemaModel> {
    let live = Live::open(env, side, component, "schema_dump")?;
    let (model, raw) = live.model()?;
    let Some(raw) = raw else {
        return Ok(model);
    };
    let stem = format!("{}-{}", component.id, side.as_str());
    env.store.ingest_vault_bytes("schema", &format!("{stem}.txt"), raw.as_bytes())?;
    let dump = live.dump()?;
    env.store.ingest_vault_bytes("schema", &format!("{stem}.sql"), dump.as_bytes())?;
    Ok(model)
}
