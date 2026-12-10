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

/// Endpoints from the `rea` bridge. A failed `rea` call is missing data, named in `notes`.
#[derive(Default)]
pub(crate) struct StaticEndpoints {
    pub contract: Vec<Endpoint>,
    pub frontend: Vec<Endpoint>,
    pub notes: Vec<String>,
}

fn method_path(item: &Value, path_key: &str) -> Option<Endpoint> {
    let path = item.get(path_key)?.as_str()?.to_string();
    let method = item.get("method").and_then(Value::as_str).map(str::to_string);
    Some((method, path))
}

fn contract_endpoints(ctx: &ActionContext<'_>, components: &[ComponentRecord], notes: &mut Vec<String>) -> Vec<Endpoint> {
    let mut out = Vec::new();
    for component in components {
        let Ok(root) = artifact_root(component) else { continue };
        for rel in find_api_contracts(&root) {
            match api_contract_inspect(ctx, &root.join(&rel)) {
                Ok(result) => out.extend(
                    result["operations"].as_array().into_iter().flatten().filter_map(|op| method_path(op, "path")),
                ),
                Err(e) => notes.push(format!("coverage limited: contract {}/{rel} failed: {e}", component.id)),
            }
        }
    }
    out
}

/// Static calls of every `web:node` frontend Component, compared against the newest HAR capture
/// at the `app` origin URL.
fn frontend_endpoints(
    ctx: &ActionContext<'_>,
    store: &StateStore,
    components: &[ComponentRecord],
    notes: &mut Vec<String>,
) -> Vec<Endpoint> {
    let frontends: Vec<&ComponentRecord> =
        components.iter().filter(|c| c.subprofile == "web:node" && c.role == ComponentRole::Frontend).collect();
    if frontends.is_empty() {
        return Vec::new();
    }
    let Some(har_path) = newest_har(store) else {
        notes.push("coverage limited: frontend skipped, no har_capture Evidence".to_string());
        return Vec::new();
    };
    let Some(origin) = app_origin(ctx, store, components) else {
        notes.push(
            "coverage limited: frontend skipped, no `app` origin URL in the recorded Exchanges or the Target Stack"
                .to_string(),
        );
        return Vec::new();
    };
    let har_bundle = match rea_har_inspect(ctx, &har_path) {
        Ok(har) => har["evidence_vault_path"].as_str().map(PathBuf::from),
        Err(e) => {
            notes.push(format!("coverage limited: HAR inspection failed: {e}"));
            return Vec::new();
        }
    };
    let Some(har_bundle) = har_bundle else { return Vec::new() };
    let mut out = Vec::new();
    for component in frontends {
        let Ok(root) = artifact_root(component) else { continue };
        let compared = rea_js_analyze(ctx, &root, false).and_then(|js| {
            let bundle = js["evidence_vault_path"].as_str().map(PathBuf::from).ok_or_else(|| RecastError::ToolError {
                tool: "rea".to_string(),
                message: "no evidence bundle path".to_string(),
            })?;
            rea_endpoints_compare(ctx, &bundle, &har_bundle, &origin)
        });
        match compared {
            Ok(c) => out.extend(c["static_endpoints"].as_array().into_iter().flatten().filter_map(|e| method_path(e, "path"))),
            Err(e) => notes.push(format!("coverage limited: frontend {} failed: {e}", component.id)),
        }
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

/// Origin URL for frontend endpoint comparison:
/// 1. `recorded_origins["app"]` of the newest imported Exchange file that has one, else Target Stack `origins["app"]`.
/// 2. If no `"app"` key exists, the sole `recorded_origins` URL of the newest imported Exchange file (when unambiguous).
/// 3. Otherwise, the sole non-datastore/non-broker Target Stack origin URL (e.g. `api-8080` on a Compose Stack alongside `db-5432`).
fn app_origin(ctx: &ActionContext<'_>, store: &StateStore, components: &[ComponentRecord]) -> Option<String> {
    let pools: Vec<_> = pool_files(store.root())
        .iter()
        .rev()
        .filter_map(|p| load_exchange_file(p).ok())
        .collect();
    if let Some(url) = pools
        .iter()
        .find_map(|f| f.recorded_origins.get("app").cloned())
        .or_else(|| ctx.project.stacks.target.as_ref()?.origins.get("app").cloned())
    {
        return Some(url);
    }
    if let Some(url) = pools.iter().find_map(|f| {
        (f.recorded_origins.len() == 1)
            .then(|| f.recorded_origins.values().next().cloned())
            .flatten()
    }) {
        return Some(url);
    }
    let stack = ctx.project.stacks.target.as_ref()?;
    let non_http: BTreeSet<&str> = components
        .iter()
        .filter(|c| matches!(c.role, ComponentRole::Datastore | ComponentRole::Broker))
        .flat_map(|c| std::iter::once(c.id.as_str()).chain(c.origin.compose_service.as_deref()))
        .collect();
    let http_origins: Vec<&String> = stack
        .origins
        .iter()
        .filter(|(k, _)| {
            let service = k.rsplit_once('-').map(|(svc, _)| svc).unwrap_or(k.as_str());
            !non_http.contains(k.as_str()) && !non_http.contains(service)
        })
        .map(|(_, url)| url)
        .collect();
    if http_origins.len() == 1 {
        return Some(http_origins[0].clone());
    }
    None
}

pub(crate) fn static_endpoints(
    ctx: &ActionContext<'_>,
    store: &StateStore,
    components: &[ComponentRecord],
) -> StaticEndpoints {
    if require_rea_7(ctx).is_err() {
        return StaticEndpoints { notes: vec!["coverage limited: rea not available".to_string()], ..Default::default() };
    }
    let mut notes = Vec::new();
    let contract = contract_endpoints(ctx, components, &mut notes);
    let frontend = frontend_endpoints(ctx, store, components, &mut notes);
    StaticEndpoints { contract, frontend, notes }
}

/// Exchange pool files in `.recast/exchanges/`, sorted by name. The `.report.json` and
/// `.probe.json` siblings are not Exchange files.
fn pool_files(workspace_root: &Path) -> Vec<PathBuf> {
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
}

/// Method and path of every Exchange in the pool; unreadable files are named in the notes.
pub(crate) fn observed_endpoints(workspace_root: &Path) -> (Vec<(String, String)>, Vec<String>) {
    let mut observed = Vec::new();
    let mut notes = Vec::new();
    for path in pool_files(workspace_root) {
        match load_exchange_file(&path) {
            Ok(file) => observed
                .extend(file.exchanges.into_iter().map(|ex| (ex.request.method.to_ascii_uppercase(), ex.request.path))),
            Err(e) => notes.push(format!(
                "coverage limited: Exchange file {} not read: {e}",
                path.file_name().and_then(|n| n.to_str()).unwrap_or("?")
            )),
        }
    }
    (observed, notes)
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

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;
    use tempfile::TempDir;

    use super::*;
    use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use crate::components::coverage::build_coverage;
    use crate::schema::ledger::Evidence;
    use crate::schema::project::{IsolationMode, ProjectMode, TrustLevel};
    use crate::schema::recon::{ReconReport, TriageResult};
    use crate::setup_doctor::ToolProbe;
    use crate::state_store::render::render_recon_md;
    use crate::trust_guard::Confirmation;

    struct FakeProbe;

    impl ToolProbe for FakeProbe {
        fn which(&self, bin: &str) -> Option<PathBuf> {
            (bin == "rea").then(|| PathBuf::from("rea"))
        }
        fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
            None
        }
        fn platform(&self) -> &str {
            "windows"
        }
    }

    /// Answers `rea --version`, then pops one scripted `(stdout, evidence fixture)` per call.
    struct ScriptedRea {
        queue: Mutex<Vec<(String, Option<&'static str>)>>,
        calls: Mutex<Vec<Vec<String>>>,
    }

    impl ScriptedRea {
        fn new(queue: Vec<(&str, Option<&'static str>)>) -> Self {
            Self {
                queue: Mutex::new(queue.into_iter().map(|(s, f)| (s.to_string(), f)).collect()),
                calls: Mutex::new(Vec::new()),
            }
        }
        fn operations(&self) -> Vec<String> {
            self.calls.lock().unwrap().iter().map(|a| a[0].clone()).collect()
        }
        fn args_of(&self, operation: &str) -> Vec<String> {
            self.calls.lock().unwrap().iter().find(|a| a[0] == operation).cloned().unwrap()
        }
    }

    impl CommandRunner for ScriptedRea {
        fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
            if req.args == ["--version"] {
                return Ok(CommandOutput { exit_code: 0, stdout: "7.0.0\n".to_string(), stderr: String::new() });
            }
            self.calls.lock().unwrap().push(req.args.clone());
            let (stdout, fixture) = self.queue.lock().unwrap().remove(0);
            if let (Some(pos), Some(name)) = (req.args.iter().position(|a| a == "--evidence_output"), fixture) {
                let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/rea").join(name);
                std::fs::copy(src, &req.args[pos + 1]).unwrap();
            }
            Ok(CommandOutput { exit_code: 0, stdout, stderr: String::new() })
        }
    }

    fn component(id: &str, role: &str, subprofile: &str, root: &Path) -> ComponentRecord {
        serde_json::from_value(json!({
            "id": id, "role": role, "subprofile": subprofile,
            "runtime": {"language": "js"}, "origin": {"kind": "source_dir"},
            "artifact_root": root.to_string_lossy().replace('\\', "/"),
        }))
        .unwrap()
    }

    fn project(stack_app_origin: Option<&str>) -> ProjectConfig {
        let mut project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::CleanRoom,
            TrustLevel::SandboxOnly,
            "web",
            "web",
            "web",
            "http://127.0.0.1:3000",
        );
        if let Some(url) = stack_app_origin {
            project.stacks.target =
                Some(serde_json::from_value(json!({"kind": "command", "origins": {"app": url}})).unwrap());
        }
        project
    }

    /// A workspace with an `api` Component (OpenAPI file), a `web:node` frontend, a `web:static`
    /// frontend, and two `har_capture` Evidence entries of which `new.har` is the newer.
    struct Fixture {
        tmp: TempDir,
        store: StateStore,
        components: Vec<ComponentRecord>,
    }

    fn fixture(project: &ProjectConfig) -> Fixture {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::new(tmp.path());
        store.init_workspace(project.clone()).unwrap();
        for dir in ["api", "web", "static"] {
            std::fs::create_dir_all(tmp.path().join("src").join(dir)).unwrap();
        }
        std::fs::write(tmp.path().join("src/api/openapi.json"), "{}").unwrap();
        let har_dir = store.vault_dir().join("web_har");
        std::fs::create_dir_all(&har_dir).unwrap();
        std::fs::write(har_dir.join("old.har"), "{}").unwrap();
        std::fs::write(har_dir.join("new.har"), "{}").unwrap();
        store
            .mutate_atomically(|snap| {
                for (id, name, at) in [("ev-new", "new.har", "2026-12-09T10:00:00Z"), ("ev-old", "old.har", "2026-12-08T10:00:00Z")] {
                    snap.ledger.evidence.push(Evidence {
                        id: id.to_string(),
                        kind: "har_capture".to_string(),
                        vault_path: format!(".recast/vault/web_har/{name}"),
                        sha256: String::new(),
                        summary: "HAR".to_string(),
                        created_at: at.to_string(),
                    });
                }
                Ok(())
            })
            .unwrap();
        let src = tmp.path().join("src");
        let components = vec![
            component("api", "api", "web:node", &src.join("api")),
            component("static", "frontend", "web:static", &src.join("static")),
            component("web", "frontend", "web:node", &src.join("web")),
        ];
        Fixture { tmp, store, components }
    }

    fn write_pool(tmp: &TempDir, name: &str, recorded: &str) {
        let pool = tmp.path().join(".recast/exchanges");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join(name), format!(r#"{{"schema_version":1,"recorded_origins":{recorded},"exchanges":[]}}"#))
            .unwrap();
    }

    fn run_static(fx: &Fixture, project: &ProjectConfig, runner: &ScriptedRea) -> StaticEndpoints {
        let vault = fx.store.vault_dir();
        let ctx = ActionContext {
            project,
            workspace_root: fx.tmp.path(),
            vault_dir: &vault,
            bridge_host: None,
            runner,
            confirmation: Confirmation::None,
            probe: &FakeProbe,
            home_dir: None,
        };
        static_endpoints(&ctx, &fx.store, &fx.components)
    }

    fn full_script() -> Vec<(&'static str, Option<&'static str>)> {
        vec![
            (include_str!("../../../fixtures/stage3_samples/rea/api-contract.json"), None),
            ("{}", Some("har-bundle.json")),
            ("{\"summary\":{}}", Some("js-bundle.json")),
            ("{}", Some("compare-bundle.json")),
        ]
    }

    fn compare_input_origin(tmp: &TempDir) -> String {
        let dir = tmp.path().join(".recast/vault/rea");
        let file = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .find(|e| e.file_name().to_string_lossy().starts_with("compare-input"))
            .unwrap();
        let input: Value = serde_json::from_str(&std::fs::read_to_string(file.path()).unwrap()).unwrap();
        input["origin"].as_str().unwrap().to_string()
    }

    #[test]
    fn contract_rows_come_from_operations_and_only_node_frontends_are_compared() {
        let project = project(None);
        let fx = fixture(&project);
        write_pool(&fx.tmp, "session-20261209-100000.json", r#"{"app":"http://127.0.0.1:4100"}"#);
        let runner = ScriptedRea::new(full_script());
        let found = run_static(&fx, &project, &runner);

        assert_eq!(
            found.contract,
            [
                (Some("GET".to_string()), "/orders".to_string()),
                (Some("POST".to_string()), "/orders".to_string()),
                (Some("GET".to_string()), "/orders/{id}".to_string()),
            ]
        );
        assert_eq!(
            found.frontend,
            [(None, "/api/orders".to_string()), (None, "/api/products".to_string())]
        );
        assert!(found.notes.is_empty(), "{:?}", found.notes);
        // One contract file, one HAR inspection, and one JS analysis: the `web:static` frontend and
        // the `api` Component are not analyzed.
        assert_eq!(
            runner.operations(),
            [
                "inspect-api-contract",
                "inspect-web-network-capture",
                "analyze-javascript-application",
                "compare-static-and-observed-endpoints"
            ]
        );
        let js_args = runner.args_of("analyze-javascript-application");
        assert!(js_args[1].replace('\\', "/").ends_with("src/web"), "{js_args:?}");
    }

    #[test]
    fn the_newest_har_capture_is_inspected() {
        let project = project(None);
        let fx = fixture(&project);
        write_pool(&fx.tmp, "s.json", r#"{"app":"http://127.0.0.1:4100"}"#);
        let runner = ScriptedRea::new(full_script());
        run_static(&fx, &project, &runner);
        let har_arg = runner.args_of("inspect-web-network-capture")[1].replace('\\', "/");
        assert!(har_arg.ends_with(".recast/vault/web_har/new.har"), "{har_arg}");
    }

    #[test]
    fn compare_receives_the_app_origin_url_from_the_recorded_exchanges() {
        let project = project(Some("http://127.0.0.1:9999"));
        let fx = fixture(&project);
        write_pool(&fx.tmp, "s.json", r#"{"app":"http://127.0.0.1:4100"}"#);
        run_static(&fx, &project, &ScriptedRea::new(full_script()));
        // The recorded origin wins over the Target Stack's.
        assert_eq!(compare_input_origin(&fx.tmp), "http://127.0.0.1:4100");
    }

    #[test]
    fn compare_falls_back_to_the_target_stack_app_origin() {
        let project = project(Some("http://127.0.0.1:9999"));
        let fx = fixture(&project);
        run_static(&fx, &project, &ScriptedRea::new(full_script()));
        assert_eq!(compare_input_origin(&fx.tmp), "http://127.0.0.1:9999");
    }

    #[test]
    fn compare_falls_back_to_single_recorded_origin_or_single_non_datastore_stack_origin() {
        let project = project(None);
        let fx = fixture(&project);
        write_pool(&fx.tmp, "live.json", r#"{"api-8080":"http://127.0.0.1:63994"}"#);
        let found = run_static(&fx, &project, &ScriptedRea::new(full_script()));
        assert!(!found.frontend.is_empty());
        assert_eq!(compare_input_origin(&fx.tmp), "http://127.0.0.1:63994");

        // No Exchange pool, Compose Target Stack with `api-8080` + datastore `db-5432`.
        let mut p2 = project;
        p2.stacks.target = Some(
            serde_json::from_value(json!({
                "kind": "compose",
                "origins": {
                    "api-8080": "http://127.0.0.1:64001",
                    "db-5432": "http://127.0.0.1:64002"
                }
            }))
            .unwrap(),
        );
        let mut fx2 = fixture(&p2);
        let db_dir = fx2.tmp.path().join("src/db");
        std::fs::create_dir_all(&db_dir).unwrap();
        fx2.components.push(component("db", "datastore", "web:datastore", &db_dir));
        let found2 = run_static(&fx2, &p2, &ScriptedRea::new(full_script()));
        assert!(!found2.frontend.is_empty());
        assert_eq!(compare_input_origin(&fx2.tmp), "http://127.0.0.1:64001");
    }

    #[test]
    fn frontend_coverage_is_skipped_and_noted_without_an_app_origin() {
        let project = project(None);
        let fx = fixture(&project);
        let runner = ScriptedRea::new(full_script());
        let found = run_static(&fx, &project, &runner);
        assert!(found.frontend.is_empty());
        assert!(found.notes.iter().any(|n| n.contains("no `app` origin URL")), "{:?}", found.notes);
        assert_eq!(runner.operations(), ["inspect-api-contract"]);
    }

    #[test]
    fn a_failed_rea_call_is_named_in_the_notes() {
        let project = project(None);
        let fx = fixture(&project);
        write_pool(&fx.tmp, "s.json", r#"{"app":"http://127.0.0.1:4100"}"#);
        let mut script = full_script();
        script[0] = ("not json", None);
        script[1] = ("not json", None);
        let found = run_static(&fx, &project, &ScriptedRea::new(script));
        assert!(found.notes.iter().any(|n| n.contains("contract api/openapi.json failed")), "{:?}", found.notes);
        assert!(found.notes.iter().any(|n| n.contains("HAR inspection failed")), "{:?}", found.notes);
        assert!(found.contract.is_empty() && found.frontend.is_empty());
    }

    #[test]
    fn an_unreadable_exchange_file_is_named_in_the_notes() {
        let tmp = TempDir::new().unwrap();
        let pool = tmp.path().join(".recast/exchanges");
        std::fs::create_dir_all(&pool).unwrap();
        std::fs::write(pool.join("bad.json"), "{ nope").unwrap();
        std::fs::write(pool.join("bad.report.json"), "{ nope").unwrap();
        let (observed, notes) = observed_endpoints(tmp.path());
        assert!(observed.is_empty());
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("bad.json"), "{notes:?}");
    }

    #[test]
    fn contract_and_frontend_rows_render_as_not_recorded() {
        let project = project(None);
        let fx = fixture(&project);
        write_pool(&fx.tmp, "s.json", r#"{"app":"http://127.0.0.1:4100"}"#);
        let found = run_static(&fx, &project, &ScriptedRea::new(full_script()));
        let observed = vec![("GET".to_string(), "/api/orders".to_string())];
        let report = ReconReport {
            schema_version: 1,
            triage: TriageResult {
                tool: "t".into(),
                format: "web".into(),
                arch: "web".into(),
                subprofile: "web".into(),
                compiler_or_runtime: None,
                bundle_id: None,
                details: json!({}),
            },
            subsystems: vec![],
            dependencies: vec![],
            crown_jewels: vec![],
            slice_queue: vec![],
            completed_at: "now".into(),
            components: vec![],
            component_subsystems: Default::default(),
            topology: vec![],
            coverage: build_coverage(&found.contract, &found.frontend, &observed),
            sensitive_files: vec![],
            coverage_note: None,
        };
        let md = render_recon_md(&report);
        let row = |needle: &str| md.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("{needle} in {md}")).to_string();
        assert!(row("| GET | /orders/{} ").ends_with("| not recorded |"), "{md}");
        assert!(row("| POST | /orders ").ends_with("| not recorded |"), "{md}");
        assert!(row("| - | /api/products ").ends_with("| not recorded |"), "{md}");
        assert!(row("| GET | /api/orders ").ends_with("| yes |"), "{md}");
    }
}
