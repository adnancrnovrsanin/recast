//! `recast component` subcommands: discover, list, show, set, acquire.

use clap::{Args, Subcommand};
use serde_json::json;

use crate::check_runner::{CommandRequest, CommandRunner, OsCommandRunner};
use crate::components::discover::discover_components;
use crate::components::inventory::source_inventory;
use crate::components::scope::artifact_root;
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::component::{ComponentRecord, ComponentRole, ComponentsDoc, DatastoreInfo, OriginKind};
use crate::schema::project::TargetSources;
use crate::schema::SCHEMA_VERSION;
use crate::state_store::StateStore;

use super::workspace::register_evidence_bytes;
use super::CommandOutput;

#[derive(Debug, Subcommand)]
pub enum ComponentCommands {
    /// Discover Components from Compose services and source app roots and write components.json
    Discover,

    /// List discovered Components
    List,

    /// Show one Component
    Show(ComponentShowArgs),

    /// Override a Component's role, subprofile, or datastore engine/SQLite path
    Set(ComponentSetArgs),

    /// Record a source inventory (commit, dirty flag, file hashes) for a source Component as Evidence
    Acquire(ComponentAcquireArgs),
}

#[derive(Debug, Args)]
pub struct ComponentAcquireArgs {
    /// Component ID
    pub id: String,
}

#[derive(Debug, Args)]
pub struct ComponentShowArgs {
    /// Component ID
    pub id: String,
}

#[derive(Debug, Args)]
pub struct ComponentSetArgs {
    /// Component ID
    pub id: String,

    /// Component role (frontend, api, worker, datastore, broker, proxy, job, unknown)
    #[arg(long)]
    pub role: Option<String>,

    /// Web subprofile (must start with `web:`)
    #[arg(long)]
    pub subprofile: Option<String>,

    /// SQLite database file path; marks the Component as a `web:datastore` datastore
    #[arg(long)]
    pub sqlite_path: Option<String>,

    /// Datastore engine (`postgres`, `mysql`, `sqlite`, ...); marks the Component as `web:datastore`
    #[arg(long)]
    pub datastore_engine: Option<String>,
}

/// Runs discovery for a web Target's sources, using Docker only when Compose files are set.
pub(crate) fn discover_for_sources(sources: &TargetSources, store: &StateStore) -> Result<Vec<ComponentRecord>> {
    let runner = OsCommandRunner;
    let docker = (!sources.compose_files.is_empty()).then(|| {
        DockerCli::new(&runner, sources.docker_context.clone(), store.root().to_path_buf())
    });
    discover_components(sources, docker.as_ref())
}

fn load_doc(store: &StateStore) -> Result<ComponentsDoc> {
    store.load_components()?.ok_or_else(|| RecastError::NotFound {
        message: "components.json does not exist; run `recast component discover`".to_string(),
    })
}

fn parse_role(text: &str) -> Result<ComponentRole> {
    serde_json::from_value(json!(text)).map_err(|_| RecastError::SchemaInvalid {
        message: format!("unknown component role '{text}'"),
    })
}

fn describe(c: &ComponentRecord) -> String {
    let role = serde_json::to_value(c.role).unwrap_or_default();
    format!("{}  role={}  subprofile={}", c.id, role.as_str().unwrap_or("unknown"), c.subprofile)
}

/// Runs a `git -C <root>` query, returning trimmed stdout only when it exits `0`.
fn git_output(runner: &dyn CommandRunner, cwd: &std::path::Path, root: &str, args: &[&str]) -> Option<String> {
    // Never let a Target's `.git/config` run a command (fsmonitor) or `git status` rewrite its index.
    let mut argv: Vec<String> = ["-c", "core.fsmonitor=false", "--no-optional-locks", "-C"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    argv.push(root.to_string());
    argv.extend(args.iter().map(|a| a.to_string()));
    let req = CommandRequest {
        program: "git".to_string(),
        args: argv,
        cwd: cwd.to_path_buf(),
        timeout_secs: 30,
        stdin: None,
        env: Vec::new(),
    };
    runner.run(&req).ok().filter(|o| o.exit_code == 0).map(|o| o.stdout.trim().to_string())
}

fn cmd_acquire(store: &StateStore, id: &str) -> Result<CommandOutput> {
    let json = cmd_acquire_with_runner(store, id, &OsCommandRunner)?;
    let human = format!(
        "Recorded source inventory for '{}' as evidence {}",
        json["component"].as_str().unwrap_or(id),
        json["evidence_id"].as_str().unwrap_or("?")
    );
    Ok(CommandOutput::ok(json, human))
}

/// `component acquire` with an injectable runner for the `git` queries.
pub fn cmd_acquire_with_runner(store: &StateStore, id: &str, runner: &dyn CommandRunner) -> Result<serde_json::Value> {
    let component = load_doc(store)?.components.into_iter().find(|c| c.id == id).ok_or_else(|| {
        RecastError::NotFound { message: format!("component '{id}' not found") }
    })?;
    if !matches!(component.origin.kind, OriginKind::SourceDir | OriginKind::ComposeBuild) {
        return Err(RecastError::GateBlocked {
            message: format!("component '{id}': image acquisition arrives in Phase B"),
        });
    }
    let root = artifact_root(&component)?;
    let root_text = root.to_string_lossy().into_owned();
    let commit = git_output(runner, store.root(), &root_text, &["rev-parse", "HEAD"]).filter(|c| !c.is_empty());
    let dirty = git_output(runner, store.root(), &root_text, &["status", "--porcelain"]).map(|s| !s.is_empty());
    let inventory = source_inventory(&root)?;
    let doc = json!({
        "component": component.id,
        "root": root_text.replace('\\', "/"),
        "git_commit": commit,
        "dirty": dirty,
        "files": inventory["files"],
    });
    let file_count = inventory["count"].clone();
    let evidence = register_evidence_bytes(
        store,
        "components",
        &format!("{}-inventory.json", component.id),
        &serde_json::to_vec_pretty(&doc)?,
        "source_inventory",
        &format!("Source inventory of component '{}' ({file_count} files)", component.id),
    )?;
    Ok(json!({
        "ok": true,
        "evidence_id": evidence.id,
        "component": component.id,
        "git_commit": doc["git_commit"],
        "dirty": doc["dirty"],
        "file_count": file_count,
        "truncated": inventory["truncated"],
        "vault_path": evidence.vault_path,
    }))
}

pub(crate) fn cmd_component(store: &StateStore, command: ComponentCommands) -> Result<CommandOutput> {
    match command {
        ComponentCommands::Discover => {
            if store.load_state()?.recon_completed {
                return Err(RecastError::InvalidTransition {
                    message: "recon has already been completed; components can no longer be re-discovered".to_string(),
                });
            }
            let project = store.load_project()?;
            let sources = project.target.sources.as_ref().ok_or_else(|| RecastError::SchemaInvalid {
                message: "component discover needs a web Target with sources (init --source-dir or --compose-file)"
                    .to_string(),
            })?;
            let mut components = discover_for_sources(sources, store)?;
            if let Some(existing) = store.load_components()? {
                for component in &mut components {
                    if let Some(old) = existing.components.iter().find(|c| c.id == component.id) {
                        component.role = old.role;
                        component.subprofile = old.subprofile.clone();
                        component.datastore = old.datastore.clone();
                    }
                }
            }
            store.save_components(&ComponentsDoc { schema_version: SCHEMA_VERSION, components: components.clone() })?;
            let human = format!("Discovered {} component(s).", components.len());
            Ok(CommandOutput::ok(json!({"ok": true, "count": components.len(), "components": components}), human))
        }
        ComponentCommands::Acquire(args) => cmd_acquire(store, &args.id),
        ComponentCommands::List => {
            let components = store.load_components()?.map(|d| d.components).unwrap_or_default();
            let human = if components.is_empty() {
                "No components.".to_string()
            } else {
                components.iter().map(describe).collect::<Vec<_>>().join("\n")
            };
            Ok(CommandOutput::ok(json!({"ok": true, "components": components}), human))
        }
        ComponentCommands::Show(args) => {
            let doc = load_doc(store)?;
            let component = doc.components.into_iter().find(|c| c.id == args.id).ok_or_else(|| {
                RecastError::NotFound { message: format!("component '{}' not found", args.id) }
            })?;
            let human = serde_json::to_string_pretty(&component)?;
            Ok(CommandOutput::ok(json!({"ok": true, "component": component}), human))
        }
        ComponentCommands::Set(args) => {
            if args.role.is_none()
                && args.subprofile.is_none()
                && args.sqlite_path.is_none()
                && args.datastore_engine.is_none()
            {
                return Err(RecastError::SchemaInvalid {
                    message: "component set needs --role, --subprofile, --datastore-engine, or --sqlite-path"
                        .to_string(),
                });
            }
            let role = args.role.as_deref().map(parse_role).transpose()?;
            if let Some(sub) = &args.subprofile {
                if !sub.starts_with("web:") {
                    return Err(RecastError::SchemaInvalid {
                        message: format!("component subprofile must start with 'web:', got '{sub}'"),
                    });
                }
            }
            let engine = match &args.datastore_engine {
                Some(raw) => {
                    let trimmed = raw.trim().to_ascii_lowercase();
                    if trimmed.is_empty() {
                        return Err(RecastError::SchemaInvalid {
                            message: "--datastore-engine must be a non-empty engine name (e.g. postgres, mysql, sqlite)"
                                .to_string(),
                        });
                    }
                    if args.sqlite_path.is_some() && trimmed != "sqlite" {
                        return Err(RecastError::SchemaInvalid {
                            message: format!(
                                "--sqlite-path conflicts with --datastore-engine '{trimmed}' (expected 'sqlite')"
                            ),
                        });
                    }
                    Some(trimmed)
                }
                None => None,
            };
            let mut doc = load_doc(store)?;
            let component = doc.components.iter_mut().find(|c| c.id == args.id).ok_or_else(|| {
                RecastError::NotFound { message: format!("component '{}' not found", args.id) }
            })?;
            if let Some(role) = role {
                component.role = role;
            }
            if let Some(sub) = args.subprofile {
                component.subprofile = sub;
            }
            if let Some(engine) = engine {
                component.role = ComponentRole::Datastore;
                component.subprofile = "web:datastore".to_string();
                let prev = component.datastore.take();
                component.datastore = Some(DatastoreInfo {
                    engine,
                    version: prev.as_ref().and_then(|d| d.version.clone()),
                    path: prev.and_then(|d| d.path),
                });
            }
            if let Some(path) = args.sqlite_path {
                component.role = ComponentRole::Datastore;
                component.subprofile = "web:datastore".to_string();
                component.datastore =
                    Some(DatastoreInfo { engine: "sqlite".to_string(), version: None, path: Some(path) });
            }
            let updated = component.clone();
            store.save_components(&doc)?;
            let human = format!("Updated {}", describe(&updated));
            Ok(CommandOutput::ok(json!({"ok": true, "component": updated}), human))
        }
    }
}
