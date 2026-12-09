//! Component-aware parts of `recast recon` for web Targets: Component resolution, per-Component
//! probes, endpoint sources for coverage, and the sensitive-file scan of `source_inventory` Evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::components::coverage::sensitive_files;
use crate::components::inventory::find_api_contracts;
use crate::components::scope::artifact_root;
use crate::error::{RecastError, Result};
use crate::http_parity::model::load_exchange_file;
use crate::profile_registry::rea::{
    api_contract_inspect, rea_endpoints_compare, rea_har_inspect, rea_js_analyze, require_rea_7,
};
use crate::profile_registry::web_components::component_recon_probe;
use crate::profile_registry::ActionContext;
use crate::schema::component::{ComponentOrigin, ComponentRecord, ComponentRole, ComponentsDoc};
use crate::schema::project::ProjectConfig;
use crate::schema::recon::{ReconComponentSummary, SubsystemSummary, TopologyEdge};
use crate::schema::SCHEMA_VERSION;
use crate::state_store::StateStore;

use super::components::discover_for_sources;

type Endpoint = (Option<String>, String);
type ComponentProbes = (BTreeMap<String, Vec<SubsystemSummary>>, Vec<String>);

/// The Components Recon works with, and whether they were discovered just now (so `components.json`
/// still has to be committed).
pub(crate) struct ResolvedComponents {
    pub list: Vec<ComponentRecord>,
    pub discovered: bool,
}

/// Components of a web Target with sources: `components.json` when present, else fresh discovery.
/// Any other Target has none.
pub(crate) fn resolve_components(store: &StateStore, project: &ProjectConfig) -> Result<ResolvedComponents> {
    let none = ResolvedComponents { list: Vec::new(), discovered: false };
    let Some(sources) = project.target.sources.as_ref().filter(|_| project.target.kind == "web") else {
        return Ok(none);
    };
    if let Some(doc) = store.load_components()? {
        return Ok(ResolvedComponents { list: doc.components, discovered: false });
    }
    let list = discover_for_sources(sources, store)?;
    let discovered = !list.is_empty();
    Ok(ResolvedComponents { list, discovered })
}

pub(crate) fn commit_components(store: &StateStore, list: &[ComponentRecord]) -> Result<()> {
    store.save_components(&ComponentsDoc { schema_version: SCHEMA_VERSION, components: list.to_vec() })
}

/// Fails with `SchemaInvalid` naming every Component ID a draft slice uses that does not exist.
pub(crate) fn validate_draft_components<'a>(
    slice_components: impl Iterator<Item = &'a String>,
    known: &[ComponentRecord],
) -> Result<()> {
    let known: BTreeSet<&str> = known.iter().map(|c| c.id.as_str()).collect();
    let unknown: BTreeSet<&str> = slice_components.map(String::as_str).filter(|id| !known.contains(id)).collect();
    if unknown.is_empty() {
        return Ok(());
    }
    Err(RecastError::SchemaInvalid {
        message: format!(
            "recon draft names unknown Component ID(s): {}",
            unknown.into_iter().collect::<Vec<_>>().join(", ")
        ),
    })
}

fn origin_label(origin: &ComponentOrigin) -> String {
    let kind = serde_json::to_value(origin.kind)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default();
    let detail = origin
        .source_dir
        .as_deref()
        .or(origin.compose_service.as_deref())
        .or(origin.image_ref.as_deref());
    match detail {
        Some(d) => format!("{kind} ({d})"),
        None => kind,
    }
}

pub(crate) fn summaries(components: &[ComponentRecord]) -> Vec<ReconComponentSummary> {
    components
        .iter()
        .map(|c| ReconComponentSummary {
            id: c.id.clone(),
            role: c.role,
            subprofile: c.subprofile.clone(),
            origin: Some(origin_label(&c.origin)),
        })
        .collect()
}

pub(crate) fn topology(components: &[ComponentRecord]) -> Vec<TopologyEdge> {
    components
        .iter()
        .flat_map(|c| {
            c.depends_on.iter().map(|to| TopologyEdge {
                from: c.id.clone(),
                to: to.clone(),
                kind: "depends_on".to_string(),
            })
        })
        .collect()
}

/// Static per-Component probes (`component_recon_probe`), keyed by Component ID, plus the
/// dependency names they found.
pub(crate) fn probe_components(
    ctx: &ActionContext<'_>,
    components: &[ComponentRecord],
) -> Result<ComponentProbes> {
    let mut subsystems = BTreeMap::new();
    let mut dependencies = BTreeSet::new();
    for component in components {
        let out = component_recon_probe(ctx, component)?;
        dependencies.extend(out.dependencies);
        subsystems.insert(component.id.clone(), out.subsystems);
    }
    Ok((subsystems, dependencies.into_iter().collect()))
}

/// Endpoints from the `rea` bridge. Any `rea` failure is missing data, not a Recon failure.
#[derive(Default)]
pub(crate) struct StaticEndpoints {
    pub contract: Vec<Endpoint>,
    pub frontend: Vec<Endpoint>,
    pub rea_missing: bool,
}

fn method_path(item: &Value, path_key: &str) -> Option<Endpoint> {
    let path = item.get(path_key)?.as_str()?.to_string();
    let method = item.get("method").and_then(Value::as_str).map(str::to_string);
    Some((method, path))
}

fn contract_endpoints(ctx: &ActionContext<'_>, components: &[ComponentRecord]) -> Vec<Endpoint> {
    let mut out = Vec::new();
    for component in components {
        let Ok(root) = artifact_root(component) else { continue };
        for rel in find_api_contracts(&root) {
            let Ok(result) = api_contract_inspect(ctx, &root.join(rel)) else { continue };
            out.extend(result["operations"].as_array().into_iter().flatten().filter_map(|op| method_path(op, "path")));
        }
    }
    out
}

/// Static calls of every `web:node` frontend Component, compared against the newest HAR capture.
fn frontend_endpoints(
    ctx: &ActionContext<'_>,
    store: &StateStore,
    components: &[ComponentRecord],
) -> Vec<Endpoint> {
    let Some(har_path) = newest_har(store) else { return Vec::new() };
    let Ok(har) = rea_har_inspect(ctx, &har_path) else { return Vec::new() };
    let Some(har_bundle) = har["evidence_vault_path"].as_str().map(PathBuf::from) else { return Vec::new() };
    let mut out = Vec::new();
    for component in components.iter().filter(|c| c.subprofile == "web:node" && c.role == ComponentRole::Frontend) {
        let Ok(root) = artifact_root(component) else { continue };
        let Ok(js) = rea_js_analyze(ctx, &root, false) else { continue };
        let Some(js_bundle) = js["evidence_vault_path"].as_str().map(PathBuf::from) else { continue };
        let Ok(compared) = rea_endpoints_compare(ctx, &js_bundle, &har_bundle, "app") else { continue };
        out.extend(compared["static_endpoints"].as_array().into_iter().flatten().filter_map(|e| method_path(e, "path")));
    }
    out
}

fn newest_har(store: &StateStore) -> Option<PathBuf> {
    let ledger = store.load_ledger().ok()?;
    let evidence = ledger
        .evidence
        .iter()
        .filter(|e| e.kind == "har_capture")
        .max_by(|a, b| a.created_at.cmp(&b.created_at))?;
    store.validate_vault_path(&evidence.vault_path).ok()
}

pub(crate) fn static_endpoints(
    ctx: &ActionContext<'_>,
    store: &StateStore,
    components: &[ComponentRecord],
) -> StaticEndpoints {
    if require_rea_7(ctx).is_err() {
        return StaticEndpoints { rea_missing: true, ..Default::default() };
    }
    StaticEndpoints {
        contract: contract_endpoints(ctx, components),
        frontend: frontend_endpoints(ctx, store, components),
        rea_missing: false,
    }
}

/// Method and path of every Exchange in `.recast/exchanges/*.json`. The `.report.json` and
/// `.probe.json` siblings are not Exchange files.
pub(crate) fn observed_endpoints(workspace_root: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(workspace_root.join(".recast").join("exchanges")) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.ends_with(".json") && !name.ends_with(".report.json") && !name.ends_with(".probe.json")
        })
        .collect();
    files.sort();
    files
        .iter()
        .filter_map(|p| load_exchange_file(p).ok())
        .flat_map(|f| f.exchanges)
        .map(|ex| (ex.request.method.to_ascii_uppercase(), ex.request.path))
        .collect()
}

/// Sensitive file paths (prefixed with their Component ID) across every `source_inventory` Evidence.
pub(crate) fn sensitive_from_inventories(store: &StateStore) -> Vec<String> {
    let Ok(ledger) = store.load_ledger() else { return Vec::new() };
    let mut found = BTreeSet::new();
    for evidence in ledger.evidence.iter().filter(|e| e.kind == "source_inventory") {
        let Ok(path) = store.validate_vault_path(&evidence.vault_path) else { continue };
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else { continue };
        let prefix = doc["component"].as_str().map(|c| format!("{c}/")).unwrap_or_default();
        let paths: Vec<String> =
            doc["files"].as_array().into_iter().flatten().filter_map(|f| f["path"].as_str()).map(String::from).collect();
        found.extend(sensitive_files(&paths).into_iter().map(|p| format!("{prefix}{p}")));
    }
    found.into_iter().collect()
}
