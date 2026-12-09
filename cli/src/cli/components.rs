//! `recast component` subcommands: discover, list, show, set.

use clap::{Args, Subcommand};
use serde_json::json;

use crate::check_runner::OsCommandRunner;
use crate::components::discover::discover_components;
use crate::docker_io::DockerCli;
use crate::error::{RecastError, Result};
use crate::schema::component::{ComponentRecord, ComponentRole, ComponentsDoc, DatastoreInfo};
use crate::schema::project::TargetSources;
use crate::schema::SCHEMA_VERSION;
use crate::state_store::StateStore;

use super::CommandOutput;

#[derive(Debug, Subcommand)]
pub enum ComponentCommands {
    /// Discover Components from Compose services and source app roots and write components.json
    Discover,

    /// List discovered Components
    List,

    /// Show one Component
    Show(ComponentShowArgs),

    /// Override a Component's role or subprofile, or mark it as a SQLite datastore
    Set(ComponentSetArgs),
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
            if args.role.is_none() && args.subprofile.is_none() && args.sqlite_path.is_none() {
                return Err(RecastError::SchemaInvalid {
                    message: "component set needs --role, --subprofile, or --sqlite-path".to_string(),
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
