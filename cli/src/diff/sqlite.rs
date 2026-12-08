use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Number, Value};

use crate::error::{RecastError, Result};
use crate::schema::SCHEMA_VERSION;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowDiff {
    pub table: String,
    pub schema_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_schema: Option<String>,
    pub added_rows: Vec<String>,
    pub removed_rows: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteDiff {
    pub schema_version: u32,
    pub identical: bool,
    pub tables: Vec<TableRowDiff>,
}

fn sqlite_err(path: &Path, err: rusqlite::Error) -> RecastError {
    RecastError::ToolError {
        tool: "sqlite".to_string(),
        message: format!("sqlite error for '{}': {err}", path.display()),
    }
}

fn ensure_file_exists(path: &Path, label: &str) -> Result<()> {
    if !path.is_file() {
        return Err(RecastError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!("{label} sqlite file does not exist: {}", path.display()),
        )));
    }
    Ok(())
}

fn value_ref_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(f.to_string())),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => json!({ "blob_hex": hex::encode(bytes) }),
    }
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn load_tables(conn: &Connection, db_path: &Path) -> Result<BTreeMap<String, String>> {
    let mut stmt = conn
        .prepare(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
        )
        .map_err(|e| sqlite_err(db_path, e))?;
    let rows = stmt
        .query_map([], |row| {
            let name: String = row.get(0)?;
            let sql: String = row.get(1)?;
            Ok((name, sql.trim().to_string()))
        })
        .map_err(|e| sqlite_err(db_path, e))?;

    let mut tables = BTreeMap::new();
    for r in rows {
        let (name, sql) = r.map_err(|e| sqlite_err(db_path, e))?;
        tables.insert(name, sql);
    }
    Ok(tables)
}

fn load_table_rows(
    conn: &Connection,
    db_path: &Path,
    table: &str,
) -> Result<BTreeMap<String, usize>> {
    let query = format!("SELECT * FROM {}", quote_ident(table));
    let mut stmt = conn.prepare(&query).map_err(|e| sqlite_err(db_path, e))?;
    let col_names: Vec<String> = stmt
        .column_names()
        .into_iter()
        .map(ToString::to_string)
        .collect();

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows = stmt.query([]).map_err(|e| sqlite_err(db_path, e))?;
    while let Some(row) = rows.next().map_err(|e| sqlite_err(db_path, e))? {
        let mut record = BTreeMap::new();
        for (idx, col_name) in col_names.iter().enumerate() {
            let v = row.get_ref(idx).map_err(|e| sqlite_err(db_path, e))?;
            record.insert(col_name.clone(), value_ref_to_json(v));
        }
        let encoded = serde_json::to_string(&record)?;
        *counts.entry(encoded).or_insert(0) += 1;
    }
    Ok(counts)
}

fn diff_row_multisets(
    base: &BTreeMap<String, usize>,
    cand: &BTreeMap<String, usize>,
) -> (Vec<String>, Vec<String>) {
    let all_rows: BTreeSet<&String> = base.keys().chain(cand.keys()).collect();
    let mut removed = Vec::new();
    let mut added = Vec::new();

    for row_str in all_rows {
        let b_count = base.get(row_str).copied().unwrap_or(0);
        let c_count = cand.get(row_str).copied().unwrap_or(0);
        if b_count > c_count {
            for _ in 0..(b_count - c_count) {
                removed.push(row_str.clone());
            }
        } else if c_count > b_count {
            for _ in 0..(c_count - b_count) {
                added.push(row_str.clone());
            }
        }
    }

    (removed, added)
}

/// Deterministically diff two SQLite databases by sorted table schema and canonical JSON rows.
pub fn diff_sqlite(baseline_db: &Path, candidate_db: &Path) -> Result<SqliteDiff> {
    ensure_file_exists(baseline_db, "baseline")?;
    ensure_file_exists(candidate_db, "candidate")?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let base_conn =
        Connection::open_with_flags(baseline_db, flags).map_err(|e| sqlite_err(baseline_db, e))?;
    let cand_conn = Connection::open_with_flags(candidate_db, flags)
        .map_err(|e| sqlite_err(candidate_db, e))?;

    let base_tables = load_tables(&base_conn, baseline_db)?;
    let cand_tables = load_tables(&cand_conn, candidate_db)?;
    let all_table_names: BTreeSet<String> = base_tables
        .keys()
        .chain(cand_tables.keys())
        .cloned()
        .collect();

    let mut tables = Vec::new();
    for table in all_table_names {
        let baseline_schema = base_tables.get(&table).cloned();
        let candidate_schema = cand_tables.get(&table).cloned();
        let schema_changed = baseline_schema != candidate_schema;

        let base_rows = if baseline_schema.is_some() {
            load_table_rows(&base_conn, baseline_db, &table)?
        } else {
            BTreeMap::new()
        };
        let cand_rows = if candidate_schema.is_some() {
            load_table_rows(&cand_conn, candidate_db, &table)?
        } else {
            BTreeMap::new()
        };

        let (removed_rows, added_rows) = diff_row_multisets(&base_rows, &cand_rows);
        if schema_changed || !added_rows.is_empty() || !removed_rows.is_empty() {
            tables.push(TableRowDiff {
                table,
                schema_changed,
                baseline_schema,
                candidate_schema,
                added_rows,
                removed_rows,
            });
        }
    }

    let identical = tables.is_empty();
    Ok(SqliteDiff {
        schema_version: SCHEMA_VERSION,
        identical,
        tables,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn diff_sqlite_handles_identical_duplicate_rows_schema_change_and_missing() {
        let dir = TempDir::new().unwrap();
        let db1 = dir.path().join("one.sqlite");
        let db2 = dir.path().join("two.sqlite");
        for p in [&db1, &db2] {
            let conn = Connection::open(p).unwrap();
            conn.execute("CREATE TABLE log (msg TEXT)", []).unwrap();
            conn.execute("INSERT INTO log VALUES ('dup')", []).unwrap();
            conn.execute("INSERT INTO log VALUES ('dup')", []).unwrap();
        }
        assert!(diff_sqlite(&db1, &db2).unwrap().identical);

        let conn2 = Connection::open(&db2).unwrap();
        conn2.execute("DELETE FROM log WHERE rowid = 1", []).unwrap();
        conn2.execute("CREATE TABLE extra (id INTEGER)", []).unwrap();
        let d = diff_sqlite(&db1, &db2).unwrap();
        assert!(!d.identical);
        assert_eq!(d.tables.len(), 2);
        assert_eq!(d.tables[0].table, "extra");
        assert!(d.tables[0].schema_changed);
        assert_eq!(d.tables[1].table, "log");
        assert_eq!(d.tables[1].removed_rows.len(), 1);

        let err = diff_sqlite(&dir.path().join("missing.sqlite"), &db2).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
