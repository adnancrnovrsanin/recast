//! `web:*` Component Subprofile adapters: static source actions over a `Component`'s artifact root.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::components::discover::is_skipped_dir;
use crate::components::inventory::{
    build_inventory, default_max_lines, find_api_contracts, package_inventory, python_inventory,
    read_excerpt, resolve_within, source_inventory,
};
use crate::components::scope::{artifact_root, resolve_component};
use crate::datastore::declarative::{parse_prisma, parse_rails_schema, parse_sql_ddl, parse_sql_migrations};
use crate::datastore::live::schema_dump;
use crate::datastore::seed::seed_export;
use crate::datastore::sqlite_schema::sqlite_schema;
use crate::error::{RecastError, Result};
use crate::schema::component::ComponentRecord;
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::schema::stack::StackSide;
use crate::stacks::health::UreqHealthProbe;
use crate::stacks::process::OsProcessLauncher;
use crate::stacks::StackEnv;
use crate::state_store::StateStore;
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::rea::{api_contract_inspect, rea_endpoints_compare, rea_js_analyze};
use super::vault_io::write_vault_artifact;
use super::{
    ensure_object_params, optional_pos_usize, optional_safe_string, require_safe_string,
    ActionContext, ProfileAdapter, ReconProbeOutput,
};

/// The nine `web:*` Component Subprofile keys registered in `default_registry`.
pub const WEB_COMPONENT_KEYS: [&str; 9] = [
    "web:static",
    "web:node",
    "web:python",
    "web:jvm",
    "web:dotnet",
    "web:native",
    "web:source",
    "web:datastore",
    "web:proxy",
];

const COMMON: &[&str] = &["source_inventory", "source_read", "api_contract_inspect"];
const NODE: &[&str] = &[
    "source_inventory",
    "source_read",
    "api_contract_inspect",
    "package_inventory",
    "rea_js_analyze",
    "rea_endpoints_compare",
];
const PYTHON: &[&str] = &[
    "source_inventory",
    "source_read",
    "api_contract_inspect",
    "python_inventory",
];
const DATASTORE: &[&str] = &[
    "source_inventory",
    "source_read",
    "api_contract_inspect",
    "schema_from_declarative",
    "sqlite_schema",
    "schema_dump",
    "seed_export",
];
const BUILD: &[&str] = &[
    "source_inventory",
    "source_read",
    "api_contract_inspect",
    "build_inventory",
];

#[derive(Debug, Clone, Copy)]
pub struct WebComponentAdapter {
    pub key: &'static str,
}

impl ProfileAdapter for WebComponentAdapter {
    fn subprofile(&self) -> &'static str {
        self.key
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        let mut tools = run_doctor("web", probe, home_dir)?.tools;
        if self.key == "web:node" {
            tools.extend(
                run_doctor("desktop:native", probe, home_dir)?
                    .tools
                    .into_iter()
                    .filter(|t| t.name == "rea"),
            );
        }
        Ok(tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        match self.key {
            "web:node" => NODE,
            "web:python" => PYTHON,
            "web:jvm" | "web:dotnet" | "web:native" => BUILD,
            "web:datastore" => DATASTORE,
            _ => COMMON,
        }
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        if !self.supported_actions().contains(&action) {
            return Err(RecastError::ToolError {
                tool: self.key.to_string(),
                message: format!(
                    "unsupported action '{action}' for '{}' (supported: {})",
                    self.key,
                    self.supported_actions().join(", ")
                ),
            });
        }
        let map = ensure_object_params(params, action)?;
        let params = Value::Object(map);
        if action == "rea_endpoints_compare" {
            return compare_endpoints(&params, ctx);
        }
        let component = resolve_component(ctx, &params, self.key)?;
        // Live dumps read the running datastore, so they need no source root.
        match action {
            "schema_dump" => return dump_action(&component, &params, ctx),
            "seed_export" => return seed_action(&component, &params, ctx),
            _ => {}
        }
        let root = artifact_root(&component)?;
        match action {
            "source_inventory" => source_inventory(&root),
            "source_read" => source_read(&component, &root, &params, ctx),
            "api_contract_inspect" => contract_inspect(&root, &params, ctx),
            "package_inventory" => package_inventory(&root),
            "python_inventory" => python_inventory(&root),
            "build_inventory" => build_inventory(&root),
            "schema_from_declarative" => schema_action(&component, &root, &params, ctx, SchemaSource::Declarative),
            "sqlite_schema" => schema_action(&component, &root, &params, ctx, SchemaSource::Sqlite),
            "rea_js_analyze" => {
                let complete = params.get("complete").and_then(Value::as_bool).unwrap_or(false);
                rea_js_analyze(ctx, &root, complete)
            }
            _ => unreachable!("action list and match arms are kept in sync"),
        }
    }
}

fn source_read(
    component: &ComponentRecord,
    root: &Path,
    params: &Value,
    ctx: &ActionContext<'_>,
) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let path = require_safe_string(&map, "path")?;
    let start = optional_pos_usize(&map, "start_line")?.unwrap_or(1);
    let max = optional_pos_usize(&map, "max_lines")?.unwrap_or_else(default_max_lines);
    let excerpt = read_excerpt(root, &path, start, max)?;
    let filename = format!(
        "{}-{}-L{}-{}.txt",
        component.id,
        flatten_for_filename(&excerpt.path),
        excerpt.start_line,
        excerpt.end_line
    );
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "source",
        &filename,
        excerpt.text.as_bytes(),
        "source_excerpt",
    )?;
    Ok(json!({
        "path": excerpt.path,
        "start_line": excerpt.start_line,
        "end_line": excerpt.end_line,
        "sha256": excerpt.sha256,
        "text": excerpt.text,
        "vault_artifacts": [artifact],
    }))
}

#[derive(Clone, Copy)]
enum SchemaSource {
    Declarative,
    Sqlite,
}

/// Reads a schema from a file or directory under the `Component` root and stores it in the `Vault`.
fn schema_action(
    component: &ComponentRecord,
    root: &Path,
    params: &Value,
    ctx: &ActionContext<'_>,
    source: SchemaSource,
) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let rel = require_safe_string(&map, "path")?;
    let path = resolve_within(root, &rel)?;
    let model = match source {
        SchemaSource::Sqlite => sqlite_schema(&path)?,
        SchemaSource::Declarative if path.is_dir() => parse_sql_migrations(&path)?,
        SchemaSource::Declarative => {
            let text = std::fs::read_to_string(&path)?;
            let lower = rel.to_ascii_lowercase();
            if lower.ends_with(".prisma") {
                parse_prisma(&text)?
            } else if lower.ends_with(".rb") {
                parse_rails_schema(&text)?
            } else if lower.ends_with(".sql") {
                parse_sql_ddl(&text)?
            } else {
                return Err(RecastError::SchemaInvalid {
                    message: format!("'{rel}' is not a .prisma, .rb, or .sql schema source or a migrations directory"),
                });
            }
        }
    };
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "schema",
        &format!("{}-{}.json", component.id, model.confidence),
        serde_json::to_string_pretty(&model)?.as_bytes(),
        "datastore_schema",
    )?;
    Ok(json!({
        "path": rel,
        "confidence": model.confidence,
        "entity_count": model.entities.len(),
        "schema": model,
        "vault_artifacts": [artifact],
    }))
}

fn side_param(map: &serde_json::Map<String, Value>) -> Result<StackSide> {
    match map.get("side").and_then(Value::as_str).unwrap_or("target") {
        "target" => Ok(StackSide::Target),
        "candidate" => Ok(StackSide::Candidate),
        other => Err(RecastError::SchemaInvalid {
            message: format!("parameter 'side' must be target or candidate, got '{other}'"),
        }),
    }
}

fn string_list(map: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<String>> {
    let invalid = || RecastError::SchemaInvalid { message: format!("parameter '{key}' must be a list of strings") };
    match map.get(key) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => {
            items.iter().map(|v| v.as_str().map(str::to_string).ok_or_else(invalid)).collect()
        }
        Some(_) => Err(invalid()),
    }
}

/// Runs `f` with a `StackEnv` over the workspace; the Trust gate runs inside the datastore code.
fn with_stack_env<T>(ctx: &ActionContext<'_>, f: impl FnOnce(&StackEnv) -> Result<T>) -> Result<T> {
    let store = StateStore::new(ctx.workspace_root);
    let env = StackEnv {
        store: &store,
        project: ctx.project,
        runner: ctx.runner,
        launcher: &OsProcessLauncher,
        health: &UreqHealthProbe,
        confirmation: ctx.confirmation,
    };
    f(&env)
}

fn dump_action(component: &ComponentRecord, params: &Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let side = side_param(&map)?;
    let model = with_stack_env(ctx, |env| schema_dump(env, side, component))?;
    Ok(json!({
        "side": side.as_str(),
        "confidence": model.confidence,
        "entity_count": model.entities.len(),
        "schema": model,
    }))
}

fn seed_action(component: &ComponentRecord, params: &Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let side = side_param(&map)?;
    let entities = string_list(&map, "entities")?;
    let allow = string_list(&map, "allow_fields")?;
    let limit = optional_pos_usize(&map, "limit")?.unwrap_or(100);
    let invalid_where = || RecastError::SchemaInvalid {
        message: "parameter 'where' must map entity names to filter strings".to_string(),
    };
    let filters: BTreeMap<String, String> = match map.get("where") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| v.as_str().map(|f| (k.clone(), f.to_string())).ok_or_else(invalid_where))
            .collect::<Result<_>>()?,
        Some(_) => return Err(invalid_where()),
    };
    with_stack_env(ctx, |env| seed_export(env, side, component, &entities, limit, &filters, &allow))
}

/// Turns a nested relative path into a single vault filename segment.
fn flatten_for_filename(rel: &str) -> String {
    let mut flat: String = rel.chars().map(|c| if matches!(c, '/' | '\\' | ':') { '_' } else { c }).collect();
    while flat.contains("..") {
        flat = flat.replace("..", ".");
    }
    flat
}

fn contract_inspect(root: &Path, params: &Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let (rel, file) = match optional_safe_string(&map, "path")? {
        Some(rel) => {
            let file = resolve_within(root, &rel)?;
            (rel, file)
        }
        None => {
            let rel = find_api_contracts(root).into_iter().next().ok_or_else(|| RecastError::NotFound {
                message: "no API contract (openapi.json, swagger.json, *.openapi.json, *.graphql) found under the component root".to_string(),
            })?;
            let file = resolve_within(root, &rel)?;
            (rel, file)
        }
    };
    let mut result = api_contract_inspect(ctx, &file)?;
    result["path"] = json!(rel);
    Ok(result)
}

fn compare_endpoints(params: &Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let map = params.as_object().cloned().unwrap_or_default();
    let js = require_safe_string(&map, "js_bundle")?;
    let har = require_safe_string(&map, "har_bundle")?;
    let origin = require_safe_string(&map, "origin")?;
    let resolve = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            ctx.workspace_root.join(p)
        }
    };
    rea_endpoints_compare(ctx, &resolve(&js), &resolve(&har), &origin)
}

/// Static Recon probe for one `Component`: top-level directories, `package.json` scripts, and the
/// dependency names of its runtime's manifests. Starts no process and reads only the artifact root.
pub fn component_recon_probe(
    _ctx: &ActionContext<'_>,
    component: &ComponentRecord,
) -> Result<ReconProbeOutput> {
    let Ok(root) = artifact_root(component) else {
        return Ok(ReconProbeOutput::default());
    };
    let mut subsystems = Vec::new();
    let mut dirs: Vec<String> = std::fs::read_dir(&root)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| !is_skipped_dir(&root, name) && !name.starts_with('.'))
                .collect()
        })
        .unwrap_or_default();
    dirs.sort();
    for dir in dirs {
        subsystems.push(SubsystemSummary {
            name: dir.clone(),
            summary: format!("Top-level directory '{dir}' of component '{}'", component.id),
            entry_points: vec![format!("{dir}/")],
        });
    }

    let mut dependencies: Vec<String> = Vec::new();
    match component.subprofile.as_str() {
        "web:node" => {
            if let Ok(pkg) = package_inventory(&root) {
                if let Some(scripts) = pkg["scripts"].as_object().filter(|s| !s.is_empty()) {
                    let names: Vec<String> = scripts.keys().cloned().collect();
                    subsystems.push(SubsystemSummary {
                        name: "scripts".to_string(),
                        summary: format!("package.json scripts: {}", names.join(", ")),
                        entry_points: names.iter().map(|n| format!("npm run {n}")).collect(),
                    });
                }
                for field in ["dependencies", "devDependencies"] {
                    if let Some(map) = pkg[field].as_object() {
                        dependencies.extend(map.keys().cloned());
                    }
                }
            }
        }
        "web:python" => {
            if let Ok(py) = python_inventory(&root) {
                dependencies.extend(
                    py["requirements"].as_array().into_iter().flatten().filter_map(Value::as_str).map(String::from),
                );
            }
        }
        "web:jvm" | "web:dotnet" | "web:native" => {
            if let Ok(build) = build_inventory(&root) {
                dependencies.extend(
                    build["dependencies"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|d| d["name"].as_str())
                        .map(String::from),
                );
            }
        }
        _ => {}
    }
    dependencies.sort();
    dependencies.dedup();
    Ok(ReconProbeOutput { subsystems, dependencies })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use crate::schema::component::{ComponentOrigin, ComponentRole, OriginKind, RuntimeInfo};
    use crate::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
    use crate::setup_doctor::OsToolProbe;
    use crate::trust_guard::Confirmation;
    use tempfile::TempDir;

    struct NoRunner;
    impl CommandRunner for NoRunner {
        fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
            panic!("component_recon_probe must not start a process");
        }
    }

    fn component(id: &str, subprofile: &str, root: Option<&Path>) -> ComponentRecord {
        ComponentRecord {
            id: id.to_string(),
            role: ComponentRole::Api,
            subprofile: subprofile.to_string(),
            runtime: RuntimeInfo { language: "x".into(), framework: None, version: None, evidence: vec![] },
            origin: ComponentOrigin {
                kind: OriginKind::SourceDir,
                compose_service: None,
                source_dir: None,
                image_ref: None,
                image_digest: None,
                platform: None,
            },
            artifact_root: root.map(|r| r.to_string_lossy().into_owned()),
            entrypoint: vec![],
            ports: vec![],
            depends_on: vec![],
            env_names: vec![],
            volumes: vec![],
            profiles: vec![],
            healthcheck: false,
            datastore: None,
            notes: vec![],
        }
    }

    fn probe_with<T>(root: &Path, c: &ComponentRecord, f: impl FnOnce(ReconProbeOutput) -> T) -> T {
        let project = ProjectConfig::new(
            ProjectMode::Migration,
            IsolationMode::LegacyPort,
            TrustLevel::Prompt,
            "web",
            "web",
            "web",
            "http://127.0.0.1:1",
        );
        let probe = OsToolProbe;
        let vault = root.join(".recast/vault");
        let ctx = ActionContext {
            project: &project,
            workspace_root: root,
            vault_dir: &vault,
            bridge_host: None,
            runner: &NoRunner,
            confirmation: Confirmation::None,
            probe: &probe,
            home_dir: None,
        };
        f(component_recon_probe(&ctx, c).unwrap())
    }

    #[test]
    fn component_recon_probe_reads_directories_scripts_and_dependencies_statically() {
        let t = TempDir::new().unwrap();
        let app = t.path().join("app");
        std::fs::create_dir_all(app.join("src")).unwrap();
        std::fs::create_dir_all(app.join("node_modules/x")).unwrap();
        std::fs::create_dir_all(app.join("routes")).unwrap();
        std::fs::write(
            app.join("package.json"),
            r#"{"scripts":{"start":"node server.js"},"dependencies":{"express":"4"},"devDependencies":{"jest":"29"}}"#,
        )
        .unwrap();
        let c = component("api", "web:node", Some(&app));
        probe_with(t.path(), &c, |out| {
            let names: Vec<&str> = out.subsystems.iter().map(|s| s.name.as_str()).collect();
            assert_eq!(names, ["routes", "src", "scripts"]);
            assert_eq!(out.subsystems[2].entry_points, ["npm run start"]);
            assert_eq!(out.dependencies, ["express", "jest"]);
        });
        let bare = component("img", "web:node", None);
        probe_with(t.path(), &bare, |out| assert_eq!(out, ReconProbeOutput::default()));
    }

    #[test]
    fn source_read_filename_flattens_nested_paths() {
        assert_eq!(flatten_for_filename("src/orders/service.ts"), "src_orders_service.ts");
        assert_eq!(flatten_for_filename("a\\b..c"), "a_b.c");
    }
}
