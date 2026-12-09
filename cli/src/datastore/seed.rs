//! Seed export: read records of named entities from a datastore as engine-neutral JSON.
//!
//! The export refuses entities with secret-looking fields unless each one is named in
//! `allow_fields`, and never builds SQL from unvalidated names.

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{types::ValueRef, Connection, OpenFlags};
use serde_json::{json, Map, Value};

use super::live::{Engine, Live};
use super::model::Entity;
use crate::error::{RecastError, Result};
use crate::schema::component::ComponentRecord;
use crate::schema::stack::StackSide;
use crate::stacks::StackEnv;

const SECRET_MARKERS: [&str; 9] = ["password", "passwd", "secret", "token", "api_key", "apikey", "session", "salt", "otp"];
const ENTITY_MARKER: &str = "@@entity:";

fn valid_entity_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_secret_field(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_MARKERS.iter().any(|m| lower.contains(m))
}

fn schema_invalid(message: String) -> RecastError {
    RecastError::SchemaInvalid { message }
}

/// A filter is one SQL boolean expression: no statement separators, comments, client
/// meta-commands (backslash), line breaks, `UNION`/`SELECT` (which could read fields the secret gate never saw),
/// and unbalanced parentheses (which could close the `WHERE (...)` wrapper).
fn forbidden_filter_token(filter: &str) -> Option<&'static str> {
    for (token, label) in [
        (";", "';'"),
        ("\\", "a backslash"),
        ("\r", "a line break"),
        ("\n", "a line break"),
        ("--", "'--'"),
        ("/*", "'/*'"),
        ("*/", "'*/'"),
    ] {
        if filter.contains(token) {
            return Some(label);
        }
    }
    if filter.contains('#') {
        return Some("'#'");
    }
    let lower = filter.to_ascii_lowercase();
    if has_word(&lower, "union") {
        return Some("the word UNION");
    }
    if has_word(&lower, "select") {
        return Some("the word SELECT (subqueries)");
    }
    if !parentheses_balanced(filter) {
        return Some("unbalanced parentheses or an unterminated string literal");
    }
    None
}

fn has_word(lower: &str, word: &str) -> bool {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    lower.match_indices(word).any(|(i, w)| {
        !lower[..i].chars().next_back().is_some_and(is_word) && !lower[i + w.len()..].chars().next().is_some_and(is_word)
    })
}

/// Parentheses outside single-quoted literals must nest and close (an escaped `''` toggles the
/// literal twice); an unterminated literal fails. This keeps the filter inside its `WHERE (...)`.
fn parentheses_balanced(filter: &str) -> bool {
    let mut depth = 0usize;
    let mut in_literal = false;
    for c in filter.chars() {
        match c {
            '\'' => in_literal = !in_literal,
            '(' if !in_literal => depth += 1,
            ')' if !in_literal => match depth.checked_sub(1) {
                Some(d) => depth = d,
                None => return false,
            },
            _ => {}
        }
    }
    depth == 0 && !in_literal
}

fn validate(entities: &[String], limit: usize, filters: &BTreeMap<String, String>) -> Result<()> {
    if entities.is_empty() {
        return Err(schema_invalid("seed export needs at least one entity".to_string()));
    }
    if limit == 0 {
        return Err(schema_invalid("seed export --limit must be greater than 0".to_string()));
    }
    if let Some(bad) = entities.iter().find(|e| !valid_entity_name(e)) {
        return Err(schema_invalid(format!("entity name '{bad}' must match ^[A-Za-z_][A-Za-z0-9_]*$")));
    }
    for (entity, filter) in filters {
        if !entities.contains(entity) {
            return Err(schema_invalid(format!("--where names entity '{entity}', which is not in --entities")));
        }
        if let Some(token) = forbidden_filter_token(filter) {
            return Err(schema_invalid(format!("the filter for '{entity}' must not contain {token}")));
        }
    }
    Ok(())
}

fn allowed(allow_fields: &[String], entity: &str, field: &str) -> bool {
    allow_fields.iter().any(|a| a.eq_ignore_ascii_case(field) || a.eq_ignore_ascii_case(&format!("{entity}.{field}")))
}

fn sqlite_value(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(b) => Value::String(hex::encode(b)),
    }
}

fn sqlite_rows(path: &Path, entity: &str, filter: Option<&String>, limit: usize) -> Result<Vec<Value>> {
    let tool = |e: rusqlite::Error| RecastError::ToolError { tool: "sqlite".to_string(), message: e.to_string() };
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(tool)?;
    let where_clause = filter.map(|f| format!(" WHERE ({f})")).unwrap_or_default();
    let mut stmt = conn.prepare(&format!("SELECT * FROM \"{entity}\"{where_clause} LIMIT {limit}")).map_err(tool)?;
    let names: Vec<String> = stmt.column_names().iter().map(|n| n.to_string()).collect();
    let rows = stmt
        .query_map([], |row| {
            let mut object = Map::new();
            for (i, name) in names.iter().enumerate() {
                object.insert(name.clone(), sqlite_value(row.get_ref(i)?));
            }
            Ok(Value::Object(object))
        })
        .map_err(tool)?;
    rows.collect::<std::result::Result<Vec<_>, _>>().map_err(tool)
}

fn mysql_quote(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn live_statements(engine: Engine, entities: &[(&Entity, Option<&String>)], limit: usize) -> String {
    let mut sql = match engine {
        Engine::Mysql => "SET SESSION TRANSACTION READ ONLY;\n".to_string(),
        _ => "SET default_transaction_read_only = on;\n".to_string(),
    };
    for (entity, filter) in entities {
        let name = &entity.name;
        let where_clause = filter.map(|f| format!(" WHERE ({f})")).unwrap_or_default();
        sql.push_str(&format!("SELECT '{ENTITY_MARKER}{name}';\n"));
        if engine == Engine::Mysql {
            let pairs: Vec<String> = entity
                .fields
                .iter()
                .map(|f| format!("'{}', {}", f.name.replace('\'', "''").replace('\\', "\\\\"), mysql_quote(&f.name)))
                .collect();
            sql.push_str(&format!(
                "SELECT JSON_OBJECT({}) FROM {}{where_clause} LIMIT {limit};\n",
                pairs.join(", "),
                mysql_quote(name)
            ));
        } else {
            sql.push_str(&format!(
                "SELECT row_to_json(t) FROM (SELECT * FROM \"{name}\"{where_clause} LIMIT {limit}) t;\n"
            ));
        }
    }
    sql
}

fn parse_rows(output: &str) -> Result<BTreeMap<String, Vec<Value>>> {
    let mut by_entity: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in output.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix(ENTITY_MARKER) {
            by_entity.entry(name.to_string()).or_default();
            current = Some(name.to_string());
            continue;
        }
        let entity = current.as_ref().ok_or_else(|| schema_invalid("seed export output has a row before any entity marker".to_string()))?;
        let row: Value = serde_json::from_str(line)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| schema_invalid(format!("seed export row for '{entity}' is not a JSON object")))?;
        by_entity.entry(entity.clone()).or_default().push(row);
    }
    Ok(by_entity)
}

/// Exports up to `limit` records of each entity as `{"schema_version":1,"entities":{...}}`.
///
/// `filters` maps an entity to a SQL filter (no `;`). Fields whose names look like secrets make the
/// export fail with `GateBlocked` unless named in `allow_fields` (`field` or `entity.field`).
pub fn seed_export(
    env: &StackEnv,
    side: StackSide,
    component: &ComponentRecord,
    entities: &[String],
    limit: usize,
    filters: &BTreeMap<String, String>,
    allow_fields: &[String],
) -> Result<Value> {
    validate(entities, limit, filters)?;
    let live = Live::open(env, side, component, "seed_export")?;
    let (model, _) = live.model()?;
    let mut selected: Vec<(&Entity, Option<&String>)> = Vec::new();
    for name in entities {
        let entity = model.entities.iter().find(|e| &e.name == name).ok_or_else(|| RecastError::NotFound {
            message: format!("entity '{name}' is not in the live schema of component '{}'", component.id),
        })?;
        selected.push((entity, filters.get(name)));
    }
    let blocked: Vec<String> = selected
        .iter()
        .flat_map(|(e, _)| e.fields.iter().map(move |f| (e.name.as_str(), f.name.as_str())))
        .filter(|(entity, field)| is_secret_field(field) && !allowed(allow_fields, entity, field))
        .map(|(entity, field)| format!("{entity}.{field}"))
        .collect();
    if !blocked.is_empty() {
        return Err(RecastError::GateBlocked {
            message: format!(
                "seed export refuses secret-looking fields: {}; pass --allow-field <name> for each one you accept",
                blocked.join(", ")
            ),
        });
    }

    let mut out = Map::new();
    if let Some(path) = live.sqlite_file() {
        for (entity, filter) in &selected {
            out.insert(entity.name.clone(), Value::Array(sqlite_rows(path, &entity.name, *filter, limit)?));
        }
    } else {
        let mut rows = parse_rows(&live.query(&live_statements(live.engine, &selected, limit))?)?;
        for (entity, _) in &selected {
            out.insert(entity.name.clone(), Value::Array(rows.remove(&entity.name).unwrap_or_default()));
        }
    }
    Ok(json!({"schema_version": 1, "entities": out}))
}
