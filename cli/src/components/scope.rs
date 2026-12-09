//! Resolving the `Component` a `web:*` action operates on, and its artifact root.

use std::path::PathBuf;

use serde_json::Value;

use crate::error::{RecastError, Result};
use crate::profile_registry::ActionContext;
use crate::schema::component::ComponentRecord;
use crate::state_store::StateStore;

/// Reads `params["component"]`, or the only `Component` whose `subprofile == adapter_key`.
pub fn resolve_component(
    ctx: &ActionContext<'_>,
    params: &Value,
    adapter_key: &str,
) -> Result<ComponentRecord> {
    let store = StateStore::new(ctx.workspace_root);
    let doc = store.load_components()?.ok_or_else(|| RecastError::NotFound {
        message: "components.json does not exist; run `recast component discover`".to_string(),
    })?;
    let requested = match params.get("component") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => Some(id.as_str()),
        Some(_) => {
            return Err(RecastError::SchemaInvalid {
                message: "parameter 'component' must be a string".to_string(),
            })
        }
    };
    match requested {
        Some(id) => {
            let component = doc
                .components
                .into_iter()
                .find(|c| c.id == id)
                .ok_or_else(|| RecastError::NotFound {
                    message: format!("component '{id}' not found"),
                })?;
            if component.subprofile != adapter_key {
                return Err(RecastError::SchemaInvalid {
                    message: format!("component '{id}' is {}, not {adapter_key}", component.subprofile),
                });
            }
            Ok(component)
        }
        None => {
            let mut candidates: Vec<ComponentRecord> =
                doc.components.into_iter().filter(|c| c.subprofile == adapter_key).collect();
            if candidates.len() == 1 {
                return Ok(candidates.remove(0));
            }
            let ids: Vec<&str> = candidates.iter().map(|c| c.id.as_str()).collect();
            Err(RecastError::SchemaInvalid {
                message: if ids.is_empty() {
                    format!("no component has subprofile {adapter_key}; pass 'component'")
                } else {
                    format!("several components are {adapter_key} ({}); pass 'component'", ids.join(", "))
                },
            })
        }
    }
}

/// The `Component`'s acquired source or artifact directory.
pub fn artifact_root(component: &ComponentRecord) -> Result<PathBuf> {
    component
        .artifact_root
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| RecastError::ToolError {
            tool: component.subprofile.clone(),
            message: format!("component '{}' has no artifact root; acquire it first", component.id),
        })
}
