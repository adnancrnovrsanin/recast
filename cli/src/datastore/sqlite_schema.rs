//! Static SQLite schema reader over `PRAGMA` queries; opens the file read-only and never runs target code.

use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use super::model::{default_kind, type_family, Entity, Field, Index, Reference, SchemaModel};
use crate::error::{RecastError, Result};

fn tool_error(e: rusqlite::Error) -> RecastError {
    RecastError::ToolError { tool: "sqlite".to_string(), message: e.to_string() }
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn sqlite_schema(path: &Path) -> Result<SchemaModel> {
    if !path.is_file() {
        return Err(RecastError::NotFound { message: format!("SQLite file '{}' does not exist", path.display()) });
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(tool_error)?;
    let mut stmt = conn
        .prepare("SELECT name, type FROM sqlite_master WHERE type IN ('table', 'view') AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(|e| not_a_database(path, e))?;
    let tables: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| not_a_database(path, e))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| not_a_database(path, e))?;
    let entities = tables
        .iter()
        .map(|(name, kind)| read_entity(&conn, name, kind).map_err(tool_error))
        .collect::<Result<Vec<_>>>()?;
    Ok(SchemaModel::new("file", entities))
}

fn not_a_database(path: &Path, e: rusqlite::Error) -> RecastError {
    RecastError::SchemaInvalid { message: format!("'{}' is not a readable SQLite database: {e}", path.display()) }
}

fn read_entity(conn: &Connection, name: &str, kind: &str) -> rusqlite::Result<Entity> {
    let mut entity = Entity::new(name, kind);
    let mut pk: Vec<(i64, String)> = Vec::new();
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", quote(name)))?;
    let columns = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            r.get::<_, i64>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    for column in columns {
        let (col, sql_type, notnull, default, pk_pos) = column?;
        if pk_pos > 0 {
            pk.push((pk_pos, col.clone()));
        }
        entity.fields.push(Field {
            name: col,
            type_family: type_family(&sql_type),
            nullable: notnull == 0 && pk_pos == 0,
            default: default.as_deref().map(default_kind),
            enum_values: vec![],
        });
    }
    pk.sort();
    entity.primary_key = pk.into_iter().map(|(_, c)| c).collect();

    let mut stmt = conn.prepare(&format!("PRAGMA foreign_key_list({})", quote(name)))?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<String>>(4)?))
    })?;
    let mut by_id: Vec<(i64, Reference)> = Vec::new();
    for row in rows {
        let (id, table, from, to) = row?;
        let index = match by_id.iter().position(|(i, _)| *i == id) {
            Some(i) => i,
            None => {
                by_id.push((id, Reference { fields: vec![], to_entity: table, to_fields: vec![] }));
                by_id.len() - 1
            }
        };
        by_id[index].1.fields.push(from);
        by_id[index].1.to_fields.extend(to);
    }
    entity.references = by_id.into_iter().map(|(_, r)| r).collect();

    let mut stmt = conn.prepare(&format!("PRAGMA index_list({})", quote(name)))?;
    let listed: Vec<(String, bool, String)> = stmt
        .query_map([], |r| Ok((r.get(1)?, r.get::<_, i64>(2)? != 0, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (index_name, unique, origin) in listed {
        if origin == "pk" {
            continue;
        }
        let mut stmt = conn.prepare(&format!("PRAGMA index_info({})", quote(&index_name)))?;
        let fields: Vec<String> = stmt
            .query_map([], |r| r.get::<_, Option<String>>(2))?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .map(|c| c.unwrap_or_default())
            .collect();
        if origin == "u" {
            entity.unique.push(fields);
        } else {
            entity.indexes.push(Index { name: index_name, fields, unique });
        }
    }
    Ok(entity)
}
