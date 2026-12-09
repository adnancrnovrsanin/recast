//! Endpoint coverage across API contracts, the frontend's static calls, and observed Exchanges,
//! plus the sensitive-file filter for `source_inventory` Evidence.

use std::collections::{BTreeMap, BTreeSet};

use crate::schema::recon::CoverageRow;

fn is_uuid(segment: &str) -> bool {
    let parts: Vec<&str> = segment.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn is_variable_segment(segment: &str) -> bool {
    if segment.starts_with('{') && segment.ends_with('}') {
        return true;
    }
    if !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    is_uuid(segment) || (segment.len() >= 16 && segment.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Drops the query, maps `{...}`, all-digit, UUID, and 16+ character hex segments to `{}`, and
/// drops a trailing `/` except at the root.
pub fn normalize_path_template(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| if is_variable_segment(s) { "{}".to_string() } else { s.to_string() })
        .collect();
    format!("/{}", segments.join("/"))
}

/// Rows keyed by `(method-or-None, normalized path)`, sorted by path then method. A `None`-method
/// frontend row merges into every method row on the same path, and stands alone only when none exists.
pub fn build_coverage(
    contract: &[(Option<String>, String)],
    frontend: &[(Option<String>, String)],
    observed: &[(String, String)],
) -> Vec<CoverageRow> {
    let key = |method: &Option<String>, path: &str| (method.as_ref().map(|m| m.to_ascii_uppercase()), normalize_path_template(path));
    let mut rows: BTreeMap<(Option<String>, String), BTreeSet<&'static str>> = BTreeMap::new();
    for (method, path) in contract {
        rows.entry(key(method, path)).or_default().insert("contract");
    }
    for (method, path) in observed {
        rows.entry(key(&Some(method.clone()), path)).or_default().insert("observed");
    }
    for (method, path) in frontend.iter().filter(|(m, _)| m.is_some()) {
        rows.entry(key(method, path)).or_default().insert("frontend");
    }
    for (_, path) in frontend.iter().filter(|(m, _)| m.is_none()) {
        let path = normalize_path_template(path);
        let mut merged = false;
        for ((method, row_path), sources) in rows.iter_mut() {
            if method.is_some() && *row_path == path {
                sources.insert("frontend");
                merged = true;
            }
        }
        if !merged {
            rows.entry((None, path)).or_default().insert("frontend");
        }
    }
    let mut out: Vec<CoverageRow> = rows
        .into_iter()
        .map(|((method, path), sources)| CoverageRow {
            method,
            path,
            sources: sources.into_iter().map(String::from).collect(),
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.method.cmp(&b.method)));
    out
}

fn is_sensitive_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".env")
        || name.ends_with(".pem")
        || name.ends_with(".key")
        || name.ends_with(".p12")
        || name.starts_with("id_")
        || name.contains("credentials")
        || name.contains("secret")
}

/// The paths whose file name matches `*.env`, `.env`, `*.pem`, `*.key`, `id_*`, `*.p12`,
/// `*credentials*`, or `*secret*` (case-insensitive), in input order.
pub fn sensitive_files(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| is_sensitive_name(p.rsplit(['/', '\\']).next().unwrap_or(p)))
        .cloned()
        .collect()
}
