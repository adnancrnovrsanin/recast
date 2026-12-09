//! Declarative schema sources: Prisma, Rails `schema.rb`, and SQL DDL (including Flyway-style migrations).
//!
//! Each parser returns a `confidence: "declarative"` model and `SchemaInvalid` on unparseable input.
//! Unquoted identifiers keep the case they are written in, and schema qualifiers (`public.t`) are dropped.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::model::{
    default_kind, type_family_with_enums, DefaultKind, Entity, Field, Index, Reference, SchemaModel, TypeFamily,
};
use crate::error::{RecastError, Result};

macro_rules! re {
    ($pat:expr) => {{
        static R: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("static regex"));
        &*R
    }};
}

macro_rules! ident {
    () => {
        r#"(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[\w$]+)"#
    };
}

macro_rules! qualified {
    () => {
        concat!(ident!(), r"(?:\s*\.\s*", ident!(), ")*")
    };
}

fn invalid(message: impl Into<String>) -> RecastError {
    RecastError::SchemaInvalid { message: message.into() }
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    for (open, close) in [('"', '"'), ('`', '`'), ('[', ']')] {
        if s.len() >= 2 && s.starts_with(open) && s.ends_with(close) {
            let inner = &s[1..s.len() - 1];
            return inner.replace(&format!("{close}{close}"), &close.to_string());
        }
    }
    s.to_string()
}

fn find_entity<'a>(entities: &'a mut [Entity], name: &str) -> Option<&'a mut Entity> {
    entities.iter_mut().find(|e| e.name == name)
}

fn mark_not_null(entity: &mut Entity, columns: &[String]) {
    for f in entity.fields.iter_mut().filter(|f| columns.contains(&f.name)) {
        f.nullable = false;
    }
}

fn generated_index_name(table: &str, fields: &[String]) -> String {
    format!("{table}_{}_idx", fields.join("_"))
}

// ---------------------------------------------------------------------------------------------
// Prisma
// ---------------------------------------------------------------------------------------------

fn strip_line_comment(line: &str) -> &str {
    let mut quote = false;
    let mut prev = ' ';
    for (i, c) in line.char_indices() {
        if c == '"' {
            quote = !quote;
        } else if c == '/' && prev == '/' && !quote {
            return &line[..i - 1];
        }
        prev = c;
    }
    line
}

/// The text between the parentheses of `@name(...)` in `attrs`, balanced.
fn attr_args(attrs: &str, name: &str) -> Option<String> {
    let start = attrs.find(&format!("@{name}("))? + name.len() + 2;
    let end = matching_paren(attrs, start - 1)?;
    Some(attrs[start..end].to_string())
}

fn has_attr(attrs: &str, name: &str) -> bool {
    attrs.split_whitespace().any(|w| w == format!("@{name}") || w.starts_with(&format!("@{name}(")))
}

/// Names in `key: [a, b]` of an attribute argument string.
fn named_list(args: &str, key: &str) -> Result<Vec<String>> {
    let Some(pos) = args.find(&format!("{key}:")) else { return Ok(vec![]) };
    bracket_list(&args[pos + key.len() + 1..])
}

/// The items of the first `[...]` list in `text`; `SchemaInvalid` when it is missing or unclosed.
fn bracket_list(text: &str) -> Result<Vec<String>> {
    let open = text.find('[').ok_or_else(|| invalid(format!("expected a [list] in '{text}'")))?;
    let close = text[open + 1..]
        .find(']')
        .ok_or_else(|| invalid(format!("unclosed [list] in '{text}'")))?;
    let inner = &text[open + 1..open + 1 + close];
    if text[..open].contains(']') || inner.contains('[') {
        return Err(invalid(format!("malformed [list] in '{text}'")));
    }
    Ok(list_items(inner))
}

fn list_items(inner: &str) -> Vec<String> {
    inner
        .split(',')
        .map(|s| unquote(s.split('(').next().unwrap_or("").trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn prisma_scalar(ty: &str) -> TypeFamily {
    match ty {
        "Int" | "BigInt" => TypeFamily::Integer,
        "Decimal" => TypeFamily::Decimal,
        "Float" => TypeFamily::Float,
        "Boolean" => TypeFamily::Boolean,
        "DateTime" => TypeFamily::Timestamp,
        "Json" => TypeFamily::Json,
        "Bytes" => TypeFamily::Bytes,
        _ => TypeFamily::Text,
    }
}

pub fn parse_prisma(text: &str) -> Result<SchemaModel> {
    let mut blocks: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut current: Option<(String, String, Vec<String>)> = None;
    for raw in text.lines() {
        let line = strip_line_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        match current.as_mut() {
            None => {
                let caps = re!(r"^(model|enum|view|type|datasource|generator)\s+(\w+)\s*\{$")
                    .captures(line)
                    .ok_or_else(|| invalid(format!("unexpected Prisma line '{line}'")))?;
                current = Some((caps[1].to_string(), caps[2].to_string(), vec![]));
            }
            Some(block) if line == "}" => {
                blocks.push(std::mem::take(block));
                current = None;
            }
            Some(block) => block.2.push(line.to_string()),
        }
    }
    if let Some((_, name, _)) = current {
        return Err(invalid(format!("Prisma block '{name}' is not closed")));
    }

    let enums: Vec<(String, Vec<String>)> = blocks
        .iter()
        .filter(|(kind, ..)| kind == "enum")
        .map(|(_, name, lines)| {
            let values = lines.iter().filter(|l| !l.starts_with('@')).filter_map(|l| l.split_whitespace().next());
            (name.clone(), values.map(str::to_string).collect())
        })
        .collect();
    let models: Vec<&str> =
        blocks.iter().filter(|(k, ..)| k == "model" || k == "view").map(|(_, n, _)| n.as_str()).collect();

    let mut entities = Vec::new();
    for (kind, name, lines) in blocks.iter().filter(|(k, ..)| k == "model" || k == "view") {
        let mut entity = Entity::new(name, if kind == "view" { "view" } else { "table" });
        for line in lines {
            if line.starts_with("@@") {
                prisma_block_attribute(&mut entity, line)?;
                continue;
            }
            prisma_field(&mut entity, line, &models, &enums)?;
        }
        entities.push(entity);
    }
    if entities.is_empty() {
        return Err(invalid("no Prisma models found"));
    }
    Ok(SchemaModel::new("declarative", entities))
}

fn prisma_block_attribute(entity: &mut Entity, line: &str) -> Result<()> {
    let columns = |name: &str| {
        let args = attr_args(line, name).ok_or_else(|| invalid(format!("malformed Prisma attribute '{line}'")))?;
        bracket_list(&args)
    };
    if line.starts_with("@@id") {
        entity.primary_key = columns("@id")?;
        let key = entity.primary_key.clone();
        mark_not_null(entity, &key);
    } else if line.starts_with("@@unique") {
        entity.unique.push(columns("@unique")?);
    } else if line.starts_with("@@index") {
        let fields = columns("@index")?;
        let name = attr_args(line, "@index")
            .and_then(|a| re!(r#"name:\s*"([^"]+)""#).captures(&a).map(|c| c[1].to_string()))
            .unwrap_or_else(|| generated_index_name(&entity.name, &fields));
        entity.indexes.push(Index { name, fields, unique: false });
    }
    Ok(())
}

fn prisma_field(entity: &mut Entity, line: &str, models: &[&str], enums: &[(String, Vec<String>)]) -> Result<()> {
    let caps = re!(r"^(\w+)\s+(\S+)\s*(.*)$")
        .captures(line)
        .ok_or_else(|| invalid(format!("cannot parse Prisma field '{line}' in model '{}'", entity.name)))?;
    let (name, raw_type, attrs) = (caps[1].to_string(), &caps[2], &caps[3]);
    let nullable = raw_type.ends_with('?');
    let is_list = raw_type.ends_with("[]");
    let base = raw_type.trim_end_matches('?').trim_end_matches("[]");

    if models.contains(&base) {
        if let (false, Some(args)) = (is_list, attr_args(attrs, "relation")) {
            let fields = named_list(&args, "fields")?;
            if !fields.is_empty() {
                entity.references.push(Reference {
                    fields,
                    to_entity: base.to_string(),
                    to_fields: named_list(&args, "references")?,
                });
            }
        }
        return Ok(());
    }

    let enum_values = enums.iter().find(|(n, _)| n == base).map(|(_, v)| v.clone());
    let type_family = if enum_values.is_some() { TypeFamily::Enum } else { prisma_scalar(base) };
    let default = attr_args(attrs, "default").map(|d| {
        if enum_values.is_some() && !d.contains('(') {
            DefaultKind::Literal
        } else {
            default_kind(&d)
        }
    });
    let is_pk = has_attr(attrs, "id");
    if is_pk {
        entity.primary_key = vec![name.clone()];
    }
    if has_attr(attrs, "unique") {
        entity.unique.push(vec![name.clone()]);
    }
    entity.fields.push(Field {
        name,
        type_family,
        nullable: nullable && !is_pk,
        default,
        enum_values: enum_values.unwrap_or_default(),
    });
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Rails schema.rb
// ---------------------------------------------------------------------------------------------

pub fn parse_rails_schema(text: &str) -> Result<SchemaModel> {
    let mut entities: Vec<Entity> = Vec::new();
    let mut open: Option<Entity> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(entity) = open.as_mut() {
            if line == "end" {
                entities.push(open.take().expect("table is open"));
            } else {
                rails_table_line(entity, line);
            }
        } else if let Some(c) = re!(r#"^create_table\s+["']([^"']+)["']\s*(?:,\s*(.*?))?\s*do\s*\|\w+\|$"#).captures(line)
        {
            open = Some(rails_table(&c[1], c.get(2).map_or("", |m| m.as_str())));
        } else if let Some(c) =
            re!(r#"^add_foreign_key\s+["']([^"']+)["']\s*,\s*["']([^"']+)["'](?:\s*,\s*(.*))?$"#).captures(line)
        {
            let opts = c.get(3).map_or("", |m| m.as_str());
            let column = re!(r#"column:\s*["']([^"']+)["']"#)
                .captures(opts)
                .map_or_else(|| format!("{}_id", singular(&c[2])), |m| m[1].to_string());
            let target = re!(r#"primary_key:\s*["']([^"']+)["']"#).captures(opts).map(|m| vec![m[1].to_string()]);
            let entity = find_entity(&mut entities, &c[1])
                .ok_or_else(|| invalid(format!("add_foreign_key references unknown table '{}'", &c[1])))?;
            entity.references.push(Reference {
                fields: vec![column],
                to_entity: c[2].to_string(),
                to_fields: target.unwrap_or_default(),
            });
        }
    }
    if let Some(entity) = open {
        return Err(invalid(format!("create_table \"{}\" is not closed", entity.name)));
    }
    if entities.is_empty() {
        return Err(invalid("no create_table blocks found"));
    }
    Ok(SchemaModel::new("declarative", entities))
}

fn singular(table: &str) -> String {
    if let Some(stem) = table.strip_suffix("ies") {
        format!("{stem}y")
    } else {
        table.strip_suffix('s').unwrap_or(table).to_string()
    }
}

fn rails_table(name: &str, opts: &str) -> Entity {
    let mut entity = Entity::new(name, "table");
    if !opts.contains("id: false") {
        let pk = re!(r#"primary_key:\s*["']([^"']+)["']"#).captures(opts).map_or("id".to_string(), |c| c[1].to_string());
        let uuid = opts.contains("id: :uuid");
        entity.fields.push(Field {
            name: pk.clone(),
            type_family: if uuid { TypeFamily::Uuid } else { TypeFamily::Integer },
            nullable: false,
            default: (!uuid).then_some(DefaultKind::Sequence),
            enum_values: vec![],
        });
        entity.primary_key = vec![pk];
    }
    entity
}

fn rails_table_line(entity: &mut Entity, line: &str) {
    if let Some(c) = re!(r"^t\.index\s+\[([^\]]*)\](?:,\s*(.*))?$").captures(line) {
        let fields: Vec<String> = list_items(&c[1]).into_iter().map(|f| f.trim_matches('\'').to_string()).collect();
        let opts = c.get(2).map_or("", |m| m.as_str());
        let name = re!(r#"name:\s*["']([^"']+)["']"#)
            .captures(opts)
            .map_or_else(|| generated_index_name(&entity.name, &fields), |m| m[1].to_string());
        entity.indexes.push(Index { name, fields, unique: re!(r"unique:\s*true").is_match(opts) });
    } else if let Some(c) = re!(r#"^t\.(\w+)\s+["']([^"']+)["']\s*(?:,\s*(.*))?$"#).captures(line) {
        let opts = c.get(3).map_or("", |m| m.as_str());
        let default = re!(r"default:\s*(.+?)(?:,\s*\w+:|$)")
            .captures(opts)
            .map(|d| d[1].trim().to_string())
            .filter(|d| d != "nil")
            .map(|d| default_kind(&d));
        entity.fields.push(Field {
            name: c[2].to_string(),
            type_family: type_family_with_enums(&c[1], &[]),
            nullable: !re!(r"null:\s*false").is_match(opts),
            default,
            enum_values: vec![],
        });
    }
}

// ---------------------------------------------------------------------------------------------
// SQL DDL
// ---------------------------------------------------------------------------------------------

/// Index of the `)` matching the `(` at `open`, skipping quoted text.
fn matching_paren(s: &str, open: usize) -> Option<usize> {
    let mut depth = 0;
    let mut quote: Option<char> = None;
    for (i, c) in s.char_indices().skip_while(|(i, _)| *i < open) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => quote = Some(c),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits on `sep` outside quotes and parentheses.
fn split_top(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0;
    let mut quote: Option<char> = None;
    for c in s.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth -= 1;
                cur.push(c);
            }
            c if c == sep && depth == 0 => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Statements split on `;` outside quotes, with `--` and `/* */` comments removed.
fn split_statements(text: &str) -> Result<Vec<String>> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
        } else if c == '-' && chars.get(i + 1) == Some(&'-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                i += 1;
            }
            i += 2;
            cur.push(' ');
            continue;
        } else if c == ';' {
            out.push(std::mem::take(&mut cur));
        } else {
            if matches!(c, '\'' | '"' | '`') {
                quote = Some(c);
            }
            cur.push(c);
        }
        i += 1;
    }
    if quote.is_some() {
        return Err(invalid("unterminated quote in SQL"));
    }
    out.push(cur);
    Ok(out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
}

/// Whitespace-separated tokens; quoted text and parenthesized groups stay whole, and a group that
/// follows whitespace is attached to the previous token.
fn tokens(s: &str) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0;
    let mut quote: Option<char> = None;
    for c in s.chars() {
        if let Some(q) = quote {
            cur.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                cur.push(c);
            }
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth -= 1;
                cur.push(c);
            }
            c if c.is_whitespace() && depth <= 0 => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }
    let mut merged: Vec<String> = Vec::new();
    for t in raw {
        match merged.last_mut() {
            Some(last) if t.starts_with('(') => last.push_str(&t),
            _ => merged.push(t),
        }
    }
    merged
}

fn word(token: &str) -> String {
    token.split('(').next().unwrap_or("").to_ascii_uppercase()
}

const COLUMN_KEYWORDS: &[&str] = &[
    "NOT", "NULL", "DEFAULT", "PRIMARY", "REFERENCES", "UNIQUE", "CHECK", "CONSTRAINT", "GENERATED",
    "AUTO_INCREMENT", "AUTOINCREMENT", "COLLATE", "COMMENT", "IDENTITY", "ON", "AS",
];
const DEFAULT_STOPS: &[&str] = &[
    "NOT", "NULL", "PRIMARY", "REFERENCES", "UNIQUE", "CHECK", "CONSTRAINT", "GENERATED", "AUTO_INCREMENT",
    "AUTOINCREMENT", "COLLATE", "COMMENT", "IDENTITY", "ON", "AS",
];

/// Columns named in a parenthesized list such as `(a, b DESC)`.
fn column_list(inner: &str) -> Vec<String> {
    split_top(inner, ',')
        .iter()
        .map(|item| {
            let item = item.trim();
            match re!(concat!(r"^(", ident!(), r")\s*(.*)$")).captures(item) {
                Some(c) => {
                    let rest = c[2].trim();
                    let prefix_length = rest.strip_prefix('(').and_then(|r| r.strip_suffix(')'));
                    if rest.starts_with('(') && !prefix_length.is_some_and(|p| p.trim().chars().all(|d| d.is_ascii_digit())) {
                        item.to_string()
                    } else {
                        unquote(&c[1])
                    }
                }
                None => item.to_string(),
            }
        })
        .filter(|c| !c.is_empty())
        .collect()
}

/// The text inside the first parenthesized group of `s`, and what follows it.
fn first_group(s: &str) -> Option<(String, &str)> {
    let open = s.find('(')?;
    let close = matching_paren(s, open)?;
    Some((s[open + 1..close].to_string(), &s[close + 1..]))
}

fn last_segment(qualified: &str) -> String {
    unquote(split_top(qualified, '.').last().map_or("", |s| s.trim()))
}

struct Column {
    field: Field,
    primary_key: bool,
    unique: bool,
    reference: Option<(String, Vec<String>)>,
}

fn quoted_values(text: &str) -> Vec<String> {
    re!(r"'((?:[^']|'')*)'").captures_iter(text).map(|c| c[1].replace("''", "'")).collect()
}

/// The family of a SQL type and, for enums, its values (inline `enum(...)` or a `CREATE TYPE`).
fn family_and_values(type_text: &str, enums: &[(String, Vec<String>)]) -> (TypeFamily, Vec<String>) {
    let enum_names: Vec<String> = enums.iter().map(|(n, _)| n.clone()).collect();
    let type_family = type_family_with_enums(type_text, &enum_names);
    let values = if type_family != TypeFamily::Enum {
        vec![]
    } else if let Some((_, values)) = enums.iter().find(|(n, _)| n.eq_ignore_ascii_case(type_text.trim_matches('"'))) {
        values.clone()
    } else {
        quoted_values(type_text)
    };
    (type_family, values)
}

fn parse_column(def: &str, enums: &[(String, Vec<String>)]) -> Result<Column> {
    // MySQL column position suffix (`FIRST`, `AFTER x`) is not part of the definition.
    let def = re!(concat!(r"(?is)\s+(?:first|after\s+", ident!(), r")\s*$")).replace(def, "");
    let toks = tokens(&def);
    let Some(name_token) = toks.first() else { return Err(invalid("empty column definition")) };
    let rest = &toks[1..];
    let type_end = rest.iter().position(|t| COLUMN_KEYWORDS.contains(&word(t).as_str())).unwrap_or(rest.len());
    let type_text = rest[..type_end].join(" ");
    let constraints = &rest[type_end..];

    let (mut nullable, mut primary_key, mut unique, mut sequence) = (true, false, false, false);
    let (mut default_expr, mut reference) = (None::<String>, None);
    let mut i = 0;
    while i < constraints.len() {
        match word(&constraints[i]).as_str() {
            "NOT" if constraints.get(i + 1).is_some_and(|t| word(t) == "NULL") => {
                nullable = false;
                i += 2;
            }
            "PRIMARY" => {
                primary_key = true;
                i += 2;
            }
            "UNIQUE" => {
                unique = true;
                i += 1;
            }
            "REFERENCES" => {
                let target = constraints.get(i + 1).ok_or_else(|| invalid(format!("REFERENCES without a table in '{def}'")))?;
                let to_fields = first_group(target).map(|(g, _)| column_list(&g)).unwrap_or_default();
                reference = Some((last_segment(target.split('(').next().unwrap_or("")), to_fields));
                i += 2;
            }
            "DEFAULT" if i > 0 && word(&constraints[i - 1]) == "BY" => i += 1,
            "DEFAULT" => {
                let mut j = i + 1;
                let mut expr = Vec::new();
                while j < constraints.len() && (j == i + 1 || !DEFAULT_STOPS.contains(&word(&constraints[j]).as_str())) {
                    expr.push(constraints[j].as_str());
                    j += 1;
                }
                let expr = expr.join(" ");
                default_expr = (!expr.eq_ignore_ascii_case("null") && !expr.is_empty()).then_some(expr);
                i = j;
            }
            "AUTO_INCREMENT" | "AUTOINCREMENT" | "IDENTITY" => {
                sequence = true;
                i += 1;
            }
            "CONSTRAINT" => i += 2,
            _ => i += 1,
        }
    }

    let lower_type = type_text.to_ascii_lowercase();
    if lower_type.starts_with("serial") || lower_type.starts_with("bigserial") || lower_type.starts_with("smallserial") {
        sequence = true;
        nullable = false;
    }
    let (type_family, enum_values) = family_and_values(&type_text, enums);
    let default = if sequence { Some(DefaultKind::Sequence) } else { default_expr.as_deref().map(default_kind) };
    Ok(Column {
        field: Field {
            name: unquote(name_token),
            type_family,
            nullable: nullable && !primary_key,
            default,
            enum_values,
        },
        primary_key,
        unique,
        reference,
    })
}

/// A table constraint that was named (explicitly, or by the engine's default naming) so a later
/// `DROP CONSTRAINT` can remove it.
enum Named {
    PrimaryKey,
    Reference(Reference),
    Unique(Vec<String>),
    Other,
}

#[derive(Default)]
struct SqlSchema {
    entities: Vec<Entity>,
    enums: Vec<(String, Vec<String>)>,
    /// `(table, constraint name, constraint)`.
    named: Vec<(String, String, Named)>,
}

fn unsupported(stmt: &str) -> RecastError {
    invalid(format!("unsupported schema change '{}'", preview(stmt)))
}

fn swap_column(columns: &mut [String], from: &str, to: &str) {
    for c in columns.iter_mut().filter(|c| *c == from) {
        *c = to.to_string();
    }
}

fn rename_in_reference(r: &mut Reference, owns_fields: bool, table: &str, from: &str, to: &str) {
    if owns_fields {
        swap_column(&mut r.fields, from, to);
    }
    if r.to_entity == table {
        swap_column(&mut r.to_fields, from, to);
    }
}

impl SqlSchema {
    fn statement(&mut self, stmt: &str) -> Result<()> {
        if re!(r"(?is)^create\s+(?:or\s+replace\s+)?(?:(?:global\s+|local\s+)?(?:temp|temporary)\s+|unlogged\s+)?table\b").is_match(stmt) {
            return self.create_table(stmt);
        }
        if let Some(c) = re!(concat!(r"(?is)^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(", qualified!(), r")\s+(.*)$")).captures(stmt) {
            return self.alter_table(&last_segment(&c[1]), &c[2], stmt);
        }
        if let Some(c) = re!(r"(?is)^drop\s+(table|view|materialized\s+view|index|type)\s+(?:concurrently\s+)?(if\s+exists\s+)?(.*)$").captures(stmt) {
            return self.drop_objects(&c[1].to_ascii_lowercase(), c.get(2).is_some(), &c[3], stmt);
        }
        if re!(r"(?is)^drop\s+(?:sequence|trigger|function|procedure|extension|policy|rule|role|user|aggregate|operator|cast|collation)\b").is_match(stmt) {
            return Ok(());
        }
        if re!(r"(?is)^drop\b").is_match(stmt) {
            return Err(unsupported(stmt));
        }
        if let Some(c) = re!(r"(?is)^rename\s+table\s+(.*)$").captures(stmt) {
            for pair in split_top(&c[1], ',') {
                let m = re!(concat!(r"(?is)^\s*(", qualified!(), r")\s+to\s+(", qualified!(), r")\s*$"))
                    .captures(&pair)
                    .ok_or_else(|| unsupported(stmt))?;
                self.rename_table(&last_segment(&m[1]), &last_segment(&m[2]))?;
            }
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^alter\s+index\s+(?:if\s+exists\s+)?(", qualified!(), r")\s+rename\s+to\s+(", ident!(), r")\s*$")).captures(stmt) {
            let (from, to) = (last_segment(&c[1]), unquote(&c[2]));
            let index = self.entities.iter_mut().flat_map(|e| e.indexes.iter_mut()).find(|i| i.name == from);
            index.ok_or_else(|| invalid(format!("ALTER INDEX references unknown index '{from}'")))?.name = to;
            return Ok(());
        }
        if re!(r"(?is)^rename\b").is_match(stmt) {
            return Err(unsupported(stmt));
        }
        if let Some(c) = re!(concat!(
            r"(?is)^create\s+(unique\s+)?index\s+(?:concurrently\s+)?(?:if\s+not\s+exists\s+)?(?:(",
            ident!(),
            r")\s+)?on\s+(?:only\s+)?(",
            qualified!(),
            r")\s*(?:using\s+\w+\s*)?\((.*)$"
        ))
        .captures(stmt)
        {
            return self.create_index(&c, stmt);
        }
        if let Some(c) = re!(concat!(
            r"(?is)^create\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|materialized|recursive)\s+)*view\s+(?:if\s+not\s+exists\s+)?(",
            qualified!(),
            ")"
        ))
        .captures(stmt)
        {
            self.upsert(Entity::new(last_segment(&c[1]), "view"));
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^create\s+type\s+(", qualified!(), r")\s+as\s+enum\s*\((.*)\)\s*$")).captures(stmt) {
            self.enums.push((last_segment(&c[1]), quoted_values(&c[2])));
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^alter\s+type\s+(", qualified!(), r")\s+(.*)$")).captures(stmt) {
            return self.alter_type(&last_segment(&c[1]), c[2].trim(), stmt);
        }
        if let Some(c) = re!(concat!(r"(?is)^alter\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(", qualified!(), r")\s+(.*)$")).captures(stmt) {
            let action = c[2].trim();
            if let Some(to) = re!(concat!(r"(?is)^rename\s+to\s+(", qualified!(), r")$")).captures(action) {
                return self.rename_table(&last_segment(&c[1]), &last_segment(&to[1]));
            }
            return if re!(r"(?is)^(?:owner\s+to|set\b|reset\b|alter\s+column\s+\S+\s+(?:set|drop)\s+default)").is_match(action) { Ok(()) } else { Err(unsupported(stmt)) };
        }
        // Objects that never appear in the schema model.
        if re!(concat!(
            r"(?is)^(?:alter\s+(?:sequence|function|procedure|role|user|schema|database|system|default\s+privileges|extension|policy|trigger|rule|aggregate|operator|collation|publication|subscription|tablespace|language|server|statistics|group|event|index)\b",
            r"|create\s+(?:or\s+replace\s+)?(?:definer\s*=\s*\S+\s+)?(?:constraint\s+)?(?:(?:temp|temporary)\s+)?(?:sequence|function|procedure|trigger|extension|schema|role|user|policy|rule|aggregate|operator|cast|collation|database|event|publication|subscription|tablespace|language|server|foreign\s+data|text\s+search|statistics|transform|access\s+method)\b)"
        ))
        .is_match(stmt)
        {
            return Ok(());
        }
        // Anything else that would change the schema must not be skipped silently.
        if re!(r"(?is)^(?:alter|drop|rename|create)\b").is_match(stmt) {
            return Err(unsupported(stmt));
        }
        Ok(())
    }

    fn alter_type(&mut self, name: &str, action: &str, stmt: &str) -> Result<()> {
        let at = self
            .enums
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
            .ok_or_else(|| invalid(format!("'{}' references unknown enum type '{name}'", preview(stmt))))?;
        let old = self.enums[at].1.clone();
        let mut new = old.clone();
        if let Some(c) = re!(r"(?is)^add\s+value\s+(if\s+not\s+exists\s+)?'((?:[^']|'')*)'(?:\s+(before|after)\s+'((?:[^']|'')*)')?$").captures(action) {
            let value = c[2].replace("''", "'");
            if old.contains(&value) {
                return if c.get(1).is_some() { Ok(()) } else { Err(invalid(format!("'{}' adds existing enum value '{value}'", preview(stmt)))) };
            }
            match (c.get(3), c.get(4)) {
                (Some(pos), Some(anchor)) => {
                    let anchor = anchor.as_str().replace("''", "'");
                    let i = old
                        .iter()
                        .position(|v| *v == anchor)
                        .ok_or_else(|| invalid(format!("'{}' references unknown enum value '{anchor}'", preview(stmt))))?;
                    new.insert(if pos.as_str().eq_ignore_ascii_case("before") { i } else { i + 1 }, value);
                }
                _ => new.push(value),
            }
        } else if let Some(c) = re!(r"(?is)^rename\s+value\s+'((?:[^']|'')*)'\s+to\s+'((?:[^']|'')*)'$").captures(action) {
            let (from, to) = (c[1].replace("''", "'"), c[2].replace("''", "'"));
            let i = old
                .iter()
                .position(|v| *v == from)
                .ok_or_else(|| invalid(format!("'{}' renames unknown enum value '{from}'", preview(stmt))))?;
            new[i] = to;
        } else if let Some(c) = re!(concat!(r"(?is)^rename\s+to\s+(", ident!(), r")$")).captures(action) {
            self.enums[at].0 = unquote(&c[1]);
            return Ok(());
        } else if re!(r"(?is)^(?:owner\s+to|set\s+schema)\b").is_match(action) {
            return Ok(());
        } else {
            return Err(unsupported(stmt));
        }
        // Fields keep their values, not the type name, so the fields of this enum are those still
        // holding its previous values.
        for f in self.entities.iter_mut().flat_map(|e| e.fields.iter_mut()) {
            if f.type_family == TypeFamily::Enum && f.enum_values == old {
                f.enum_values = new.clone();
            }
        }
        self.enums[at].1 = new;
        Ok(())
    }

    fn upsert(&mut self, entity: Entity) {
        match self.entities.iter().position(|e| e.name == entity.name) {
            Some(i) => self.entities[i] = entity,
            None => self.entities.push(entity),
        }
    }

    fn position(&self, table: &str, stmt: &str) -> Result<usize> {
        self.entities
            .iter()
            .position(|e| e.name == table)
            .ok_or_else(|| invalid(format!("'{}' references unknown table '{table}'", preview(stmt))))
    }

    fn create_table(&mut self, stmt: &str) -> Result<()> {
        let head = re!(concat!(r"(?is)^create\s+.*?table\s+(?:if\s+not\s+exists\s+)?(", qualified!(), r")\s*\("))
            .captures(stmt)
            .ok_or_else(|| invalid(format!("cannot parse CREATE TABLE statement '{}'", preview(stmt))))?;
        let open = head.get(0).map_or(0, |m| m.end()).saturating_sub(1);
        let close = matching_paren(stmt, open)
            .ok_or_else(|| invalid(format!("unbalanced parentheses in CREATE TABLE '{}'", &head[1])))?;
        let mut entity = Entity::new(last_segment(&head[1]), "table");
        self.named.retain(|(t, ..)| *t != entity.name);
        for item in split_top(&stmt[open + 1..close], ',') {
            let item = item.trim();
            if !item.is_empty() {
                self.table_item(&mut entity, item, false)?;
            }
        }
        self.upsert(entity);
        Ok(())
    }

    fn alter_table(&mut self, table: &str, clauses: &str, stmt: &str) -> Result<()> {
        let mut table = table.to_string();
        self.position(&table, stmt)?;
        for clause in split_top(clauses, ',') {
            let clause = clause.trim();
            if !clause.is_empty() {
                self.alter_clause(&mut table, clause, stmt)?;
            }
        }
        Ok(())
    }

    fn alter_clause(&mut self, table: &mut String, clause: &str, stmt: &str) -> Result<()> {
        let idx = self.position(table, stmt)?;
        if let Some(c) = re!(r"(?is)^add\s+(column\s+)?(?:if\s+not\s+exists\s+)?(.*)$").captures(clause) {
            let mut entity = self.entities[idx].clone();
            self.table_item(&mut entity, c[2].trim(), c.get(1).is_some())?;
            self.entities[idx] = entity;
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^rename\s+(?:to|as)\s+(", qualified!(), r")$")).captures(clause) {
            let to = last_segment(&c[1]);
            self.rename_table(table, &to)?;
            *table = to;
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^rename\s+(?:column\s+)?(", ident!(), r")\s+to\s+(", ident!(), r")$")).captures(clause) {
            return self.rename_column(table, &unquote(&c[1]), &unquote(&c[2]), stmt);
        }
        if let Some(c) = re!(concat!(r"(?is)^drop\s+(?:constraint|foreign\s+key|check)\s+(?:if\s+exists\s+)?(", ident!(), r")(?:\s+(?:cascade|restrict))?$")).captures(clause) {
            return self.drop_constraint(table, &unquote(&c[1]), stmt);
        }
        if re!(r"(?is)^drop\s+primary\s+key$").is_match(clause) {
            self.entities[idx].primary_key.clear();
            self.named.retain(|(t, _, n)| t != table || !matches!(n, Named::PrimaryKey));
            return Ok(());
        }
        if let Some(c) = re!(concat!(r"(?is)^drop\s+(?:index|key)\s+(", ident!(), r")$")).captures(clause) {
            let name = unquote(&c[1]);
            let indexes = &mut self.entities[idx].indexes;
            let before = indexes.len();
            indexes.retain(|i| i.name != name);
            return if indexes.len() < before { Ok(()) } else { Err(invalid(format!("'{}' drops unknown index '{name}'", preview(stmt)))) };
        }
        if let Some(c) = re!(concat!(r"(?is)^drop\s+(?:column\s+)?(?:if\s+exists\s+)?(", ident!(), r")(?:\s+(?:cascade|restrict))?$")).captures(clause) {
            return self.drop_column(table, &unquote(&c[1]), clause.to_ascii_lowercase().contains("if exists"), stmt);
        }
        if let Some(c) = re!(concat!(r"(?is)^alter\s+(?:column\s+)?(", ident!(), r")\s+(.*)$")).captures(clause) {
            return self.alter_column(idx, &unquote(&c[1]), c[2].trim(), stmt);
        }
        if let Some(c) = re!(r"(?is)^modify\s+(?:column\s+)?(?:if\s+exists\s+)?(.*)$").captures(clause) {
            let column = parse_column(c[1].trim(), &self.enums)?;
            return self.replace_column(idx, column, stmt);
        }
        if let Some(c) = re!(concat!(r"(?is)^change\s+(?:column\s+)?(?:if\s+exists\s+)?(", ident!(), r")\s+(.*)$")).captures(clause) {
            let column = parse_column(c[2].trim(), &self.enums)?;
            let old = unquote(&c[1]);
            if old != column.field.name {
                self.rename_column(table, &old, &column.field.name, stmt)?;
            }
            return self.replace_column(idx, column, stmt);
        }
        if re!(concat!(
            r"(?is)^(?:owner\s+to|enable|disable|force|no\s+force|validate\s+constraint|cluster\s+on|set\s+(?:tablespace|schema|logged|unlogged|access\s+method|without|with)",
            r"|engine\b|comment\b|auto_increment\b|convert\s+to|(?:default\s+)?(?:character\s+set|charset|collate)\b|row_format|algorithm|lock\b|replica\s+identity|inherit|no\s+inherit)"
        ))
        .is_match(clause)
        {
            return Ok(());
        }
        Err(unsupported(stmt))
    }

    fn alter_column(&mut self, idx: usize, column: &str, action: &str, stmt: &str) -> Result<()> {
        let enums = self.enums.clone();
        let entity = &mut self.entities[idx];
        let field = entity
            .fields
            .iter_mut()
            .find(|f| f.name == column)
            .ok_or_else(|| invalid(format!("'{}' references unknown column '{column}'", preview(stmt))))?;
        if let Some(c) = re!(r"(?is)^(?:set\s+data\s+)?type\s+(.*)$").captures(action) {
            let toks = tokens(&c[1]);
            let end = toks
                .iter()
                .position(|t| COLUMN_KEYWORDS.contains(&word(t).as_str()) || matches!(word(t).as_str(), "USING" | "COLLATE"))
                .unwrap_or(toks.len());
            let (type_family, enum_values) = family_and_values(&toks[..end].join(" "), &enums);
            field.type_family = type_family;
            field.enum_values = enum_values;
        } else if re!(r"(?is)^set\s+not\s+null$").is_match(action) {
            field.nullable = false;
        } else if re!(r"(?is)^drop\s+not\s+null$").is_match(action) {
            field.nullable = true;
        } else if let Some(c) = re!(r"(?is)^set\s+default\s+(.*)$").captures(action) {
            field.default = (!c[1].trim().eq_ignore_ascii_case("null")).then(|| default_kind(&c[1]));
        } else if re!(r"(?is)^(?:drop\s+default|drop\s+identity.*)$").is_match(action) {
            field.default = None;
        } else if re!(r"(?is)^add\s+generated\b.*identity").is_match(action) {
            field.default = Some(DefaultKind::Sequence);
        } else if !re!(r"(?is)^(?:set\s+(?:statistics|storage|compression)|drop\s+expression)").is_match(action) {
            return Err(unsupported(stmt));
        }
        Ok(())
    }

    /// MySQL `MODIFY`/`CHANGE`: the column is redefined in place.
    fn replace_column(&mut self, idx: usize, column: Column, stmt: &str) -> Result<()> {
        let name = column.field.name.clone();
        let entity = &mut self.entities[idx];
        let slot = entity
            .fields
            .iter_mut()
            .find(|f| f.name == name)
            .ok_or_else(|| invalid(format!("'{}' references unknown column '{name}'", preview(stmt))))?;
        *slot = column.field;
        if column.primary_key {
            entity.primary_key = vec![name.clone()];
        }
        if column.unique && !entity.unique.contains(&vec![name.clone()]) {
            entity.unique.push(vec![name]);
        }
        Ok(())
    }

    fn rename_table(&mut self, from: &str, to: &str) -> Result<()> {
        if !self.entities.iter().any(|e| e.name == from) {
            return Err(invalid(format!("RENAME references unknown table '{from}'")));
        }
        if self.entities.iter().any(|e| e.name == to) {
            return Err(invalid(format!("RENAME target table '{to}' already exists")));
        }
        for e in &mut self.entities {
            if e.name == from {
                e.name = to.to_string();
            }
            for r in e.references.iter_mut().filter(|r| r.to_entity == from) {
                r.to_entity = to.to_string();
            }
        }
        for (t, _, n) in &mut self.named {
            if t == from {
                *t = to.to_string();
            }
            if let Named::Reference(r) = n {
                if r.to_entity == from {
                    r.to_entity = to.to_string();
                }
            }
        }
        Ok(())
    }

    fn rename_column(&mut self, table: &str, from: &str, to: &str, stmt: &str) -> Result<()> {
        let idx = self.position(table, stmt)?;
        let field = self.entities[idx]
            .fields
            .iter_mut()
            .find(|f| f.name == from)
            .ok_or_else(|| invalid(format!("'{}' renames unknown column '{from}'", preview(stmt))))?;
        field.name = to.to_string();
        for e in &mut self.entities {
            let own = e.name == table;
            for r in &mut e.references {
                rename_in_reference(r, own, table, from, to);
            }
            if own {
                swap_column(&mut e.primary_key, from, to);
                e.unique.iter_mut().for_each(|u| swap_column(u, from, to));
                e.indexes.iter_mut().for_each(|i| swap_column(&mut i.fields, from, to));
            }
        }
        for (t, _, n) in &mut self.named {
            match n {
                Named::Reference(r) => rename_in_reference(r, t == table, table, from, to),
                Named::Unique(u) if t == table => swap_column(u, from, to),
                _ => {}
            }
        }
        Ok(())
    }

    fn drop_column(&mut self, table: &str, column: &str, if_exists: bool, stmt: &str) -> Result<()> {
        let idx = self.position(table, stmt)?;
        let entity = &mut self.entities[idx];
        let Some(at) = entity.fields.iter().position(|f| f.name == column) else {
            return if if_exists { Ok(()) } else { Err(invalid(format!("'{}' drops unknown column '{column}'", preview(stmt)))) };
        };
        entity.fields.remove(at);
        let touches = |cols: &[String]| cols.iter().any(|c| c == column);
        if touches(&entity.primary_key) {
            entity.primary_key.clear();
        }
        entity.references.retain(|r| !touches(&r.fields));
        entity.unique.retain(|u| !touches(u));
        entity.indexes.retain(|i| !touches(&i.fields));
        for e in &mut self.entities {
            e.references.retain(|r| !(r.to_entity == table && touches(&r.to_fields)));
        }
        self.prune_named();
        Ok(())
    }

    fn drop_constraint(&mut self, table: &str, name: &str, stmt: &str) -> Result<()> {
        let idx = self.position(table, stmt)?;
        let at = self
            .named
            .iter()
            .position(|(t, n, _)| t == table && n == name)
            .ok_or_else(|| invalid(format!("'{}' drops unknown constraint '{name}'", preview(stmt))))?;
        let (_, _, constraint) = self.named.remove(at);
        let entity = &mut self.entities[idx];
        match constraint {
            Named::PrimaryKey => entity.primary_key.clear(),
            Named::Reference(r) => entity.references.retain(|x| *x != r),
            Named::Unique(u) => entity.unique.retain(|x| *x != u),
            Named::Other => {}
        }
        Ok(())
    }

    /// Forgets named constraints whose definition no longer exists on their table.
    fn prune_named(&mut self) {
        let entities = &self.entities;
        self.named.retain(|(t, _, n)| {
            let Some(e) = entities.iter().find(|e| e.name == *t) else { return false };
            match n {
                Named::Reference(r) => e.references.contains(r),
                Named::Unique(u) => e.unique.contains(u),
                Named::PrimaryKey => !e.primary_key.is_empty(),
                Named::Other => true,
            }
        });
    }

    fn drop_objects(&mut self, kind: &str, if_exists: bool, names: &str, stmt: &str) -> Result<()> {
        let names = re!(r"(?is)\s+(?:cascade|restrict)\s*$").replace(names, "");
        let names = if kind == "index" { re!(concat!(r"(?is)\s+on\s+", qualified!(), r".*$")).replace(&names, "").into_owned() } else { names.into_owned() };
        for name in split_top(&names, ',') {
            let name = last_segment(&name);
            match kind {
                "type" => self.enums.retain(|(n, _)| *n != name),
                "index" => {
                    let owner = self.entities.iter_mut().find(|e| e.indexes.iter().any(|i| i.name == name));
                    match owner {
                        Some(e) => e.indexes.retain(|i| i.name != name),
                        None if if_exists => {}
                        None => return Err(invalid(format!("'{}' drops unknown index '{name}'", preview(stmt)))),
                    }
                }
                _ => {
                    if !self.entities.iter().any(|e| e.name == name) {
                        if if_exists {
                            continue;
                        }
                        return Err(invalid(format!("'{}' drops unknown table or view '{name}'", preview(stmt))));
                    }
                    self.entities.retain(|e| e.name != name);
                    for e in &mut self.entities {
                        e.references.retain(|r| r.to_entity != name);
                    }
                    self.prune_named();
                }
            }
        }
        Ok(())
    }

    /// One CREATE TABLE body item or ALTER TABLE ADD clause; records the constraint it adds.
    fn table_item(&mut self, entity: &mut Entity, item: &str, force_column: bool) -> Result<()> {
        let explicit = match re!(concat!(r"(?is)^constraint\s+(", ident!(), r")\s+")).captures(item) {
            Some(c) if !force_column => Some(unquote(&c[1])),
            _ => None,
        };
        let before = (entity.primary_key.clone(), entity.references.len(), entity.unique.len());
        self.table_item_inner(entity, item, force_column)?;
        let table = entity.name.clone();
        let mut added: Vec<(String, Named)> = Vec::new();
        if entity.primary_key != before.0 && !entity.primary_key.is_empty() {
            added.push((format!("{table}_pkey"), Named::PrimaryKey));
        }
        for r in &entity.references[before.1..] {
            added.push((format!("{table}_{}_fkey", r.fields.join("_")), Named::Reference(r.clone())));
        }
        for u in &entity.unique[before.2..] {
            added.push((format!("{table}_{}_key", u.join("_")), Named::Unique(u.clone())));
        }
        if added.is_empty() && explicit.is_some() {
            added.push((String::new(), Named::Other));
        }
        if let (Some(name), Some(first)) = (explicit, added.first_mut()) {
            first.0 = name;
        }
        self.named.extend(added.into_iter().map(|(n, c)| (table.clone(), n, c)));
        Ok(())
    }

    fn table_item_inner(&self, entity: &mut Entity, item: &str, force_column: bool) -> Result<()> {
        let item = match re!(concat!(r"(?is)^constraint\s+", ident!(), r"\s+(.*)$")).captures(item) {
            Some(c) if !force_column => c.get(1).map_or(item, |m| m.as_str()),
            _ => item,
        };
        if !force_column {
            if re!(r"(?is)^primary\s+key\b").is_match(item) {
                let (inner, _) = first_group(item).ok_or_else(|| invalid(format!("PRIMARY KEY without columns in '{}'", entity.name)))?;
                entity.primary_key = column_list(&inner);
                let key = entity.primary_key.clone();
                mark_not_null(entity, &key);
                return Ok(());
            }
            if re!(r"(?is)^unique\b").is_match(item) {
                let (inner, _) = first_group(item).ok_or_else(|| invalid(format!("UNIQUE without columns in '{}'", entity.name)))?;
                entity.unique.push(column_list(&inner));
                return Ok(());
            }
            if re!(r"(?is)^foreign\s+key\b").is_match(item) {
                let (inner, after) = first_group(item).ok_or_else(|| invalid(format!("FOREIGN KEY without columns in '{}'", entity.name)))?;
                let target = re!(concat!(r"(?is)^\s*references\s+(", qualified!(), r")\s*(.*)$"))
                    .captures(after)
                    .ok_or_else(|| invalid(format!("FOREIGN KEY without REFERENCES in '{}'", entity.name)))?;
                entity.references.push(Reference {
                    fields: column_list(&inner),
                    to_entity: last_segment(&target[1]),
                    to_fields: first_group(&target[2]).map(|(g, _)| column_list(&g)).unwrap_or_default(),
                });
                return Ok(());
            }
            if re!(r"(?is)^(?:check|exclude|fulltext|spatial)\b").is_match(item) {
                return Ok(());
            }
            if re!(concat!(r"(?is)^(?:key|index)\s*(?:", ident!(), r"\s*)?\(")).is_match(item) {
                let name = re!(concat!(r"(?is)^(?:key|index)\s+(", ident!(), r")\s*\(")).captures(item).map(|c| unquote(&c[1]));
                let (inner, _) = first_group(item).ok_or_else(|| invalid(format!("index without columns in '{}'", entity.name)))?;
                let fields = column_list(&inner);
                let name = name.unwrap_or_else(|| generated_index_name(&entity.name, &fields));
                entity.indexes.push(Index { name, fields, unique: false });
                return Ok(());
            }
        }
        let column = parse_column(item, &self.enums)?;
        let name = column.field.name.clone();
        entity.fields.retain(|f| f.name != name);
        entity.fields.push(column.field);
        if column.primary_key {
            entity.primary_key = vec![name.clone()];
        }
        if column.unique {
            entity.unique.push(vec![name.clone()]);
        }
        if let Some((to_entity, to_fields)) = column.reference {
            entity.references.push(Reference { fields: vec![name], to_entity, to_fields });
        }
        Ok(())
    }

    fn create_index(&mut self, c: &regex::Captures<'_>, stmt: &str) -> Result<()> {
        let table = last_segment(&c[3]);
        let open = c.get(4).map_or(0, |m| m.start()).saturating_sub(1);
        let close = matching_paren(stmt, open).ok_or_else(|| invalid(format!("unbalanced parentheses in CREATE INDEX on '{table}'")))?;
        let fields = column_list(&stmt[open + 1..close]);
        let name = c.get(2).map_or_else(|| generated_index_name(&table, &fields), |m| unquote(m.as_str()));
        let entity = find_entity(&mut self.entities, &table)
            .ok_or_else(|| invalid(format!("CREATE INDEX references unknown table '{table}'")))?;
        entity.indexes.push(Index { name, fields, unique: c.get(1).is_some() });
        Ok(())
    }
}

fn preview(stmt: &str) -> String {
    stmt.chars().take(80).collect()
}

pub fn parse_sql_ddl(text: &str) -> Result<SchemaModel> {
    let mut schema = SqlSchema::default();
    for stmt in split_statements(text)? {
        schema.statement(&stmt)?;
    }
    if schema.entities.is_empty() {
        return Err(invalid("no CREATE TABLE or CREATE VIEW statements found"));
    }
    Ok(SchemaModel::new("declarative", schema.entities))
}

/// Applies `V<version>__*.sql` files in ascending numeric version order (`V2` before `V10`), then
/// `R__*.sql` files in name order; with neither, every `*.sql` file in name order.
pub fn parse_sql_migrations(dir: &Path) -> Result<SchemaModel> {
    if !dir.is_dir() {
        return Err(RecastError::NotFound { message: format!("migrations directory '{}' does not exist", dir.display()) });
    }
    let mut versioned: Vec<(Vec<u64>, String)> = Vec::new();
    let mut repeatable: Vec<String> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !entry.path().is_file() || !name.to_ascii_lowercase().ends_with(".sql") {
            continue;
        }
        match re!(r"^V(\d+(?:[._]\d+)*)__.*\.sql$").captures(&name) {
            Some(c) => {
                let version = c[1].split(['.', '_']).map(|p| p.parse().unwrap_or(u64::MAX)).collect();
                versioned.push((version, name));
            }
            None if name.starts_with("R__") => repeatable.push(name),
            None => plain.push(name),
        }
    }
    versioned.sort();
    repeatable.sort();
    plain.sort();
    // As Flyway does: versioned files in version order, then repeatable files in name order; other
    // files are ignored once either kind exists.
    let ordered: Vec<String> = if versioned.is_empty() && repeatable.is_empty() {
        plain
    } else {
        versioned.into_iter().map(|(_, n)| n).chain(repeatable).collect()
    };
    if ordered.is_empty() {
        return Err(invalid(format!("no .sql files in '{}'", dir.display())));
    }
    let mut schema = SqlSchema::default();
    for name in ordered {
        let text = fs::read_to_string(dir.join(&name))?;
        for stmt in split_statements(&text).map_err(|e| invalid(format!("{name}: {e}")))? {
            schema.statement(&stmt).map_err(|e| invalid(format!("{name}: {e}")))?;
        }
    }
    if schema.entities.is_empty() {
        return Err(invalid("migrations define no tables or views"));
    }
    Ok(SchemaModel::new("declarative", schema.entities))
}
