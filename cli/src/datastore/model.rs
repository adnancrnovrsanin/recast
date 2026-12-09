//! Neutral datastore schema model: entities, fields with type families, keys, references, indexes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{RecastError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeFamily {
    Integer,
    Decimal,
    Float,
    Text,
    Boolean,
    Date,
    Timestamp,
    Uuid,
    Json,
    Bytes,
    Enum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultKind {
    Literal,
    Sequence,
    Now,
    Expression,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub type_family: TypeFamily,
    pub nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reference {
    pub fields: Vec<String>,
    pub to_entity: String,
    pub to_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Index {
    pub name: String,
    pub fields: Vec<String>,
    pub unique: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entity {
    pub name: String,
    /// `"table"` or `"view"`.
    pub kind: String,
    pub fields: Vec<Field>,
    #[serde(default)]
    pub primary_key: Vec<String>,
    #[serde(default)]
    pub references: Vec<Reference>,
    #[serde(default)]
    pub unique: Vec<Vec<String>>,
    #[serde(default)]
    pub indexes: Vec<Index>,
}

impl Entity {
    pub fn new(name: impl Into<String>, kind: &str) -> Self {
        Self {
            name: name.into(),
            kind: kind.to_string(),
            fields: vec![],
            primary_key: vec![],
            references: vec![],
            unique: vec![],
            indexes: vec![],
        }
    }
}

fn default_confidence() -> String {
    "file".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchemaModel {
    pub schema_version: u32,
    /// `"live"`, `"declarative"`, or `"file"`.
    #[serde(default = "default_confidence")]
    pub confidence: String,
    pub entities: Vec<Entity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_detail: Option<Value>,
}

impl SchemaModel {
    /// Sorts entities by name and fills reference targets that name no column with the target's primary key.
    pub fn new(confidence: &str, mut entities: Vec<Entity>) -> Self {
        entities.sort_by(|a, b| a.name.cmp(&b.name));
        let keys: Vec<(String, Vec<String>)> =
            entities.iter().map(|e| (e.name.clone(), e.primary_key.clone())).collect();
        for reference in entities.iter_mut().flat_map(|e| e.references.iter_mut()) {
            if reference.to_fields.is_empty() {
                if let Some((_, pk)) = keys.iter().find(|(n, _)| *n == reference.to_entity) {
                    reference.to_fields = pk.clone();
                }
            }
        }
        Self { schema_version: 1, confidence: confidence.to_string(), entities, engine_detail: None }
    }
}

pub fn without_engine_detail(m: &SchemaModel) -> SchemaModel {
    SchemaModel { engine_detail: None, ..m.clone() }
}

/// The canonical text of a schema: pretty JSON without `confidence` or `engine_detail` and without
/// a trailing newline. `db schema --emit`, golden files, and `baseline.golden` all use it.
pub fn canonical_text(m: &SchemaModel) -> Result<String> {
    let mut value = serde_json::to_value(m)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("confidence");
        map.remove("engine_detail");
    }
    Ok(serde_json::to_string_pretty(&value)?)
}

/// Parses a golden schema file: a full model or the canonical text (which has no `confidence`).
pub fn parse_golden(text: &str) -> Result<SchemaModel> {
    let mut value: Value = serde_json::from_str(text)
        .map_err(|e| RecastError::SchemaInvalid { message: format!("golden schema is not valid JSON: {e}") })?;
    if let Some(map) = value.as_object_mut() {
        map.entry("confidence").or_insert_with(|| Value::String("file".to_string()));
    }
    serde_json::from_value(value)
        .map_err(|e| RecastError::SchemaInvalid { message: format!("golden schema is not a schema model: {e}") })
}

/// Maps a SQL type name to its family. Case-insensitive; parameters are ignored.
pub fn type_family(sql_type: &str) -> TypeFamily {
    type_family_with_enums(sql_type, &[])
}

/// Like [`type_family`], with user-defined enum type names supplied by the caller.
pub fn type_family_with_enums(sql_type: &str, enum_names: &[String]) -> TypeFamily {
    let lower = sql_type.trim().to_ascii_lowercase();
    let lower = lower.trim_end_matches("[]").trim();
    if lower.starts_with("enum") || enum_names.iter().any(|n| n.eq_ignore_ascii_case(lower.trim_matches('"'))) {
        return TypeFamily::Enum;
    }
    if lower.replace(' ', "") == "bit(1)" {
        return TypeFamily::Boolean;
    }
    let base = lower.split('(').next().unwrap_or("").trim();
    let word = base.split_whitespace().next().unwrap_or("");
    match word {
        "interval" => TypeFamily::Text,
        "numeric" | "decimal" | "money" => TypeFamily::Decimal,
        "real" => TypeFamily::Float,
        "date" => TypeFamily::Date,
        "uuid" | "uniqueidentifier" => TypeFamily::Uuid,
        "json" | "jsonb" => TypeFamily::Json,
        "bytea" | "blob" | "tinyblob" | "mediumblob" | "longblob" | "binary" | "varbinary" => TypeFamily::Bytes,
        "text" | "citext" | "string" | "nvarchar" | "clob" | "varchar" => TypeFamily::Text,
        w if w.starts_with("int")
            || w.starts_with("serial")
            || matches!(w, "bigint" | "smallint" | "tinyint" | "mediumint" | "bigserial" | "smallserial") =>
        {
            TypeFamily::Integer
        }
        w if w.starts_with("double") || w.starts_with("float") => TypeFamily::Float,
        w if w.starts_with("char") => TypeFamily::Text,
        w if w.starts_with("bool") => TypeFamily::Boolean,
        w if w.starts_with("timestamp") || w.starts_with("datetime") || w.starts_with("time") => {
            TypeFamily::Timestamp
        }
        _ => TypeFamily::Text,
    }
}

/// Classifies a column default expression.
pub fn default_kind(expr: &str) -> DefaultKind {
    let lower = expr.trim().to_ascii_lowercase();
    if lower.contains("nextval(") || lower.contains("autoincrement") || lower.contains("identity") {
        return DefaultKind::Sequence;
    }
    if lower.contains("now()") || lower.contains("current_timestamp") {
        return DefaultKind::Now;
    }
    let bare = lower.trim_start_matches('(').trim();
    if bare.starts_with('\'') || bare.starts_with('"') {
        return DefaultKind::Literal;
    }
    let value = bare.split("::").next().unwrap_or("").trim_end_matches(')').trim();
    if value == "true" || value == "false" || (!value.is_empty() && value.parse::<f64>().is_ok()) {
        return DefaultKind::Literal;
    }
    DefaultKind::Expression
}
