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

const FILTER_KEYWORDS: [&str; 10] = ["AND", "OR", "NOT", "IN", "IS", "NULL", "LIKE", "BETWEEN", "TRUE", "FALSE"];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Ident,
    Keyword,
    Literal,
    Number,
    Operator,
    Open,
    Close,
    Comma,
}

/// One validated filter token. `text` is the token as typed (a literal with its quotes);
/// `value` is a keyword in uppercase or a literal's unescaped content, otherwise `text`.
#[derive(Debug)]
struct FilterToken {
    kind: Kind,
    text: String,
    value: String,
}

impl FilterToken {
    fn new(kind: Kind, text: String) -> Self {
        let value = if kind == Kind::Keyword { text.to_ascii_uppercase() } else { text.clone() };
        Self { kind, text, value }
    }

    /// The token quoted for an error message.
    fn shown(&self) -> String {
        if self.kind == Kind::Literal {
            self.text.clone()
        } else {
            format!("'{}'", self.text)
        }
    }

    fn is_value_keyword(&self) -> bool {
        self.kind == Kind::Keyword && matches!(self.value.as_str(), "NULL" | "TRUE" | "FALSE")
    }

    fn ends_operand(&self) -> bool {
        matches!(self.kind, Kind::Ident | Kind::Literal | Kind::Number | Kind::Close) || self.is_value_keyword()
    }

    fn starts_operand(&self) -> bool {
        matches!(self.kind, Kind::Ident | Kind::Literal | Kind::Number | Kind::Open) || self.is_value_keyword()
    }
}

/// Splits a `--where` filter into whitelisted tokens: identifiers, single-quoted literals (only
/// `''` escapes; no backslash or control character), numbers, a fixed keyword set, comparison operators, balanced parentheses, and
/// commas inside `IN (...)`. An identifier directly followed by `(` or a string literal (a
/// function call or typed literal) and an operand directly after an operand (`select id`,
/// `TABLE admins`) are rejected. Anything else fails naming the offending token. Column names
/// are resolved separately against the entity.
fn tokenize_filter(entity: &str, filter: &str) -> Result<Vec<FilterToken>> {
    let bad = |what: &str| schema_invalid(format!("the filter for '{entity}' contains unsupported token {what}"));
    let chars: Vec<char> = filter.chars().collect();
    let mut tokens: Vec<FilterToken> = Vec::new();
    // One entry per open parenthesis: true when it opens an `IN (...)` list.
    let mut parens: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            ' ' | '\t' => i += 1,
            '\'' => {
                let start = i;
                let mut content = String::new();
                i += 1;
                loop {
                    match (chars.get(i), chars.get(i + 1)) {
                        (None, _) => {
                            let text: String = chars[start..].iter().collect();
                            return Err(bad(&format!("{text} (an unterminated string literal)")));
                        }
                        (Some(ch), _) if *ch == '\\' || ch.is_control() => return Err(bad(&format!("{ch:?}"))),
                        (Some('\''), Some('\'')) => {
                            content.push('\'');
                            i += 2;
                        }
                        (Some('\''), _) => break,
                        (Some(ch), _) => {
                            content.push(*ch);
                            i += 1;
                        }
                    }
                }
                i += 1;
                tokens.push(FilterToken {
                    kind: Kind::Literal,
                    text: chars[start..i].iter().collect(),
                    value: content,
                });
            }
            '0'..='9' | '-' if c != '-' || next.is_some_and(|n| n.is_ascii_digit()) => {
                let start = i;
                i += 1;
                while chars.get(i).is_some_and(char::is_ascii_digit) {
                    i += 1;
                }
                if chars.get(i) == Some(&'.') && chars.get(i + 1).is_some_and(char::is_ascii_digit) {
                    i += 1;
                    while chars.get(i).is_some_and(char::is_ascii_digit) {
                        i += 1;
                    }
                }
                if let Some(n) = chars.get(i).filter(|n| n.is_ascii_alphabetic() || **n == '_') {
                    let text: String = chars[start..i].iter().chain(std::iter::once(n)).collect();
                    return Err(bad(&format!("'{text}'")));
                }
                tokens.push(FilterToken::new(Kind::Number, chars[start..i].iter().collect()));
            }
            'a'..='z' | 'A'..='Z' | '_' => {
                let start = i;
                while chars.get(i).is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                let kind = if FILTER_KEYWORDS.contains(&word.to_ascii_uppercase().as_str()) { Kind::Keyword } else { Kind::Ident };
                tokens.push(FilterToken::new(kind, word));
            }
            '=' => {
                tokens.push(FilterToken::new(Kind::Operator, "=".to_string()));
                i += 1;
            }
            '<' | '>' | '!' => {
                let two = matches!((c, next), ('<', Some('=' | '>')) | ('>', Some('=')) | ('!', Some('=')));
                if c == '!' && !two {
                    return Err(bad("'!'"));
                }
                let len = if two { 2 } else { 1 };
                tokens.push(FilterToken::new(Kind::Operator, chars[i..i + len].iter().collect()));
                i += len;
            }
            '(' => {
                parens.push(matches!(tokens.last(), Some(t) if t.kind == Kind::Keyword && t.value == "IN"));
                tokens.push(FilterToken::new(Kind::Open, "(".to_string()));
                i += 1;
            }
            ')' => {
                if parens.pop().is_none() {
                    return Err(bad("')' (unbalanced parentheses)"));
                }
                tokens.push(FilterToken::new(Kind::Close, ")".to_string()));
                i += 1;
            }
            ',' => {
                if parens.last() != Some(&true) {
                    return Err(bad("',' outside an IN (...) list"));
                }
                tokens.push(FilterToken::new(Kind::Comma, ",".to_string()));
                i += 1;
            }
            other => return Err(bad(&format!("{other:?}"))),
        }
        // Check each new token against the one before it, so the first problem in reading
        // order is the one reported.
        if let [.., a, b] = tokens.as_slice() {
            if let Some(what) = misplaced(a, b) {
                return Err(bad(&what));
            }
        }
    }
    if !parens.is_empty() {
        return Err(bad("'(' (unbalanced parentheses)"));
    }
    Ok(tokens)
}

/// Why `b` cannot follow `a`: an identifier directly followed by `(` or a string literal is a
/// function call or typed literal, and an operand directly after an operand is not a filter.
fn misplaced(a: &FilterToken, b: &FilterToken) -> Option<String> {
    if a.kind == Kind::Ident && matches!(b.kind, Kind::Open | Kind::Literal) {
        return Some(format!("{} (an identifier cannot be followed by '(' or a string literal)", a.shown()));
    }
    (a.ends_operand() && b.starts_operand()).then(|| format!("{} after {}", b.shown(), a.shown()))
}

/// The engine's quoted form of an exact column name: backquotes for MySQL, double quotes
/// otherwise, with the quote character doubled inside.
fn quote_ident(engine: Engine, name: &str) -> String {
    match engine {
        Engine::Mysql => mysql_quote(name),
        Engine::Postgres | Engine::Sqlite => format!("\"{}\"", name.replace('"', "\"\"")),
    }
}

/// The column an identifier names: the exact name, else the only case-insensitive match.
fn resolve_column<'e>(entity: &'e Entity, ident: &str) -> std::result::Result<&'e str, String> {
    if let Some(f) = entity.fields.iter().find(|f| f.name == ident) {
        return Ok(&f.name);
    }
    let matches: Vec<&str> =
        entity.fields.iter().filter(|f| f.name.eq_ignore_ascii_case(ident)).map(|f| f.name.as_str()).collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err("not a column of the entity".to_string()),
        several => Err(format!("matches several columns: {}", several.join(", "))),
    }
}

/// Validates a filter against the entity and rebuilds it from its tokens: identifiers become the
/// schema's exact column names quoted for `engine`, keywords are uppercase, literals are
/// re-quoted with `''` escaping. The raw filter text never reaches the statement. A
/// secret-looking column needs `--allow-field`, so a filter cannot probe values the secret gate
/// hides.
fn rebuild_filter(engine: Engine, entity: &Entity, filter: &str, allow_fields: &[String]) -> Result<String> {
    let mut out = String::new();
    let mut after_open = true;
    for token in tokenize_filter(&entity.name, filter)? {
        let piece = match token.kind {
            Kind::Ident => {
                let column = resolve_column(entity, &token.text).map_err(|why| {
                    schema_invalid(format!(
                        "the filter for '{}' contains unsupported token {} ({why})",
                        entity.name,
                        token.shown()
                    ))
                })?;
                if is_secret_field(column) && !allowed(allow_fields, &entity.name, column) {
                    return Err(schema_invalid(format!(
                        "the filter for '{0}' uses secret-looking column '{column}'; pass --allow-field {column} to accept it",
                        entity.name
                    )));
                }
                quote_ident(engine, column)
            }
            Kind::Literal => format!("'{}'", token.value.replace('\'', "''")),
            _ => token.value.clone(),
        };
        if !after_open && !matches!(token.kind, Kind::Close | Kind::Comma) {
            out.push(' ');
        }
        out.push_str(&piece);
        after_open = token.kind == Kind::Open;
    }
    Ok(out)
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
        tokenize_filter(entity, filter)?;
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

fn sqlite_rows(path: &Path, entity: &str, filter: Option<&str>, limit: usize) -> Result<Vec<Value>> {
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

fn live_statements(engine: Engine, entities: &[(&Entity, Option<String>)], limit: usize) -> String {
    let mut sql = match engine {
        Engine::Mysql => "SET SESSION TRANSACTION READ ONLY;\n".to_string(),
        _ => "SET default_transaction_read_only = on;\n".to_string(),
    };
    for (entity, filter) in entities {
        let name = &entity.name;
        let where_clause = filter.as_ref().map(|f| format!(" WHERE ({f})")).unwrap_or_default();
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
/// `filters` maps an entity to a filter in the restricted `--where` grammar; it is rebuilt from
/// validated tokens with identifiers quoted as the entity's exact column names. Fields whose
/// names look like secrets make the export fail with `GateBlocked` unless named in
/// `allow_fields` (`field` or `entity.field`).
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
    let mut selected: Vec<(&Entity, Option<String>)> = Vec::new();
    for name in entities {
        let entity = model.entities.iter().find(|e| &e.name == name).ok_or_else(|| RecastError::NotFound {
            message: format!("entity '{name}' is not in the live schema of component '{}'", component.id),
        })?;
        let filter = filters.get(name).map(|f| rebuild_filter(live.engine, entity, f, allow_fields)).transpose()?;
        selected.push((entity, filter));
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
            out.insert(entity.name.clone(), Value::Array(sqlite_rows(path, &entity.name, filter.as_deref(), limit)?));
        }
    } else {
        let mut rows = parse_rows(&live.query(&live_statements(live.engine, &selected, limit))?)?;
        for (entity, _) in &selected {
            out.insert(entity.name.clone(), Value::Array(rows.remove(&entity.name).unwrap_or_default()));
        }
    }
    Ok(json!({"schema_version": 1, "entities": out}))
}
