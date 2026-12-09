//! Schema comparison between a golden `SchemaModel` and an actual one.

use serde::Serialize;
use serde_json::{json, Value};

use super::model::{Entity, SchemaModel};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffLevel {
    Full,
    Structure,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SchemaDifference {
    pub entity: String,
    pub field: Option<String>,
    pub kind: String,
    pub expected: Value,
    pub actual: Value,
}

fn diff(entity: &str, field: Option<&str>, kind: &str, expected: Value, actual: Value) -> SchemaDifference {
    SchemaDifference {
        entity: entity.to_string(),
        field: field.map(str::to_string),
        kind: kind.to_string(),
        expected,
        actual,
    }
}

/// Compares `actual` against `golden`. `engine_detail` and index names are never compared.
///
/// Unique constraints and unique indexes are one set, and `index` compares non-unique indexes only,
/// so the same schema read from DDL, SQLite, or a live catalog does not differ by how uniqueness is stored.
pub fn diff_schema(golden: &SchemaModel, actual: &SchemaModel, level: DiffLevel) -> Vec<SchemaDifference> {
    let mut out = Vec::new();
    for g in &golden.entities {
        match actual.entities.iter().find(|a| a.name == g.name) {
            None => out.push(diff(&g.name, None, "missing_entity", json!(g.name), Value::Null)),
            Some(a) => diff_entity(g, a, level, &mut out),
        }
    }
    for a in &actual.entities {
        if !golden.entities.iter().any(|g| g.name == a.name) {
            out.push(diff(&a.name, None, "extra_entity", Value::Null, json!(a.name)));
        }
    }
    out
}

fn diff_entity(g: &Entity, a: &Entity, level: DiffLevel, out: &mut Vec<SchemaDifference>) {
    let name = g.name.as_str();
    for gf in &g.fields {
        let Some(af) = a.fields.iter().find(|f| f.name == gf.name) else {
            out.push(diff(name, Some(&gf.name), "missing_field", json!(gf.name), Value::Null));
            continue;
        };
        if level == DiffLevel::Full {
            let field = Some(gf.name.as_str());
            if gf.type_family != af.type_family {
                out.push(diff(name, field, "type_family", json!(gf.type_family), json!(af.type_family)));
            }
            if gf.nullable != af.nullable {
                out.push(diff(name, field, "nullable", json!(gf.nullable), json!(af.nullable)));
            }
            if gf.default != af.default {
                out.push(diff(name, field, "default", json!(gf.default), json!(af.default)));
            }
        }
    }
    for af in &a.fields {
        if !g.fields.iter().any(|f| f.name == af.name) {
            out.push(diff(name, Some(&af.name), "extra_field", Value::Null, json!(af.name)));
        }
    }
    set_diff(name, "reference", g.references.iter().map(|r| json!(r)), a.references.iter().map(|r| json!(r)), out);
    if level == DiffLevel::Structure {
        return;
    }
    if g.primary_key != a.primary_key {
        out.push(diff(name, None, "primary_key", json!(g.primary_key), json!(a.primary_key)));
    }
    set_diff(name, "unique", unique_sets(g).into_iter(), unique_sets(a).into_iter(), out);
    set_diff(name, "index", plain_indexes(g).into_iter(), plain_indexes(a).into_iter(), out);
}

fn unique_sets(e: &Entity) -> Vec<Value> {
    let constraints = e.unique.iter().cloned();
    let indexes = e.indexes.iter().filter(|i| i.unique).map(|i| i.fields.clone());
    constraints
        .chain(indexes)
        .map(|mut fields| {
            fields.sort();
            json!(fields)
        })
        .fold(Vec::new(), dedup_push)
}

fn dedup_push(mut all: Vec<Value>, v: Value) -> Vec<Value> {
    if !all.contains(&v) {
        all.push(v);
    }
    all
}

fn plain_indexes(e: &Entity) -> Vec<Value> {
    e.indexes.iter().filter(|i| !i.unique).map(|i| json!(i.fields)).fold(Vec::new(), dedup_push)
}

/// Emits one difference per member present on only one side.
fn set_diff(
    entity: &str,
    kind: &str,
    golden: impl Iterator<Item = Value>,
    actual: impl Iterator<Item = Value>,
    out: &mut Vec<SchemaDifference>,
) {
    let golden: Vec<Value> = golden.collect();
    let actual: Vec<Value> = actual.collect();
    for g in golden.iter().filter(|g| !actual.contains(g)) {
        out.push(diff(entity, None, kind, g.clone(), Value::Null));
    }
    for a in actual.iter().filter(|a| !golden.contains(a)) {
        out.push(diff(entity, None, kind, Value::Null, a.clone()));
    }
}
