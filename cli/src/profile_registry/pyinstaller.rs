use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::error::{RecastError, Result};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::tshark::{execute_tshark, is_tshark_action};
use super::ui_tree::{execute_ui_tree, is_ui_tree_action};
use super::{
    ensure_object_params, extract_timeout_secs, require_bridge_host, resolve_target_path,
    ActionContext, ProfileAdapter, ReconProbeOutput,
};

const BRIDGE_MODULE: &str = "recast_bridges.pyinstaller_inspector";
const RECON_ENTRY_LIMIT: usize = 50;
const RECON_PYZ_FETCH_LIMIT: usize = 500;

const SUPPORTED_ACTIONS: &[&str] = &[
    "pyinstaller_list",
    "pyinstaller_extract",
    "pyinstaller_inspect_pyc",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
];

/// Profile adapter for `desktop:pyinstaller` targets backed by `recast_bridges.pyinstaller_inspector`,
/// `ui_tree`, and `tshark`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopPyinstallerAdapter;

fn resolve_path_param(
    map: &mut Map<String, Value>,
    field: &str,
    ctx: &ActionContext<'_>,
    default_to_target: bool,
) -> Result<()> {
    match map.get(field) {
        None | Some(Value::Null) => {
            if default_to_target {
                let resolved = resolve_target_path(ctx, None);
                map.insert(
                    field.to_string(),
                    Value::String(resolved.to_string_lossy().into_owned()),
                );
            }
            Ok(())
        }
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || raw.contains('\0') {
                return Err(RecastError::SchemaInvalid {
                    message: format!("parameter '{field}' must be a non-empty path string"),
                });
            }
            let resolved = resolve_target_path(ctx, Some(trimmed));
            map.insert(
                field.to_string(),
                Value::String(resolved.to_string_lossy().into_owned()),
            );
            Ok(())
        }
        Some(_) => Err(RecastError::SchemaInvalid {
            message: format!("parameter '{field}' must be a string"),
        }),
    }
}

fn extract_optional_pos_secs(map: &Map<String, Value>, field: &str) -> Result<Option<u64>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let parsed = val
        .as_f64()
        .filter(|v| v.is_finite() && *v > 0.0)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("parameter '{field}' must be a positive finite number"),
        })?;
    Ok(Some(parsed.ceil() as u64))
}

fn extract_string_list(val: Option<&Value>, limit: usize) -> Vec<String> {
    val.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(limit)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn top_level_package(mod_name: &str) -> String {
    mod_name
        .split('.')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global")
        .to_string()
}

fn is_pyinstaller_internal(pkg: &str) -> bool {
    pkg.starts_with("pyimod") || pkg.starts_with("pyiboot") || pkg.starts_with("_pyi_")
}

impl ProfileAdapter for DesktopPyinstallerAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:pyinstaller"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop:pyinstaller", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "pyinstaller_list" | "pyinstaller_extract" | "pyinstaller_inspect_pyc" => {
                let mut map = ensure_object_params(params, action)?;
                let mut min_timeout = 0u64;
                let default_timeout = match action {
                    "pyinstaller_list" => {
                        resolve_path_param(&mut map, "target", ctx, true)?;
                        60
                    }
                    "pyinstaller_extract" => {
                        resolve_path_param(&mut map, "target", ctx, true)?;
                        resolve_path_param(&mut map, "dest_dir", ctx, false)?;
                        60
                    }
                    _ => {
                        resolve_path_param(&mut map, "pyc_path", ctx, false)?;
                        let pycdc_secs =
                            extract_optional_pos_secs(&map, "pycdc_timeout_secs")?.unwrap_or(15);
                        min_timeout = pycdc_secs.saturating_add(15);
                        30
                    }
                };
                let params_obj = Value::Object(map);
                let timeout = extract_timeout_secs(&params_obj, default_timeout, 10).max(min_timeout);
                invoke_pyinstaller_bridge(action, params_obj, ctx, timeout)
            }
            a if is_ui_tree_action(a) => execute_ui_tree(a, params, ctx),
            a if is_tshark_action(a) => execute_tshark(a, params, ctx),
            _ => Err(RecastError::ToolError {
                tool: self.subprofile().to_string(),
                message: format!(
                    "unsupported action '{action}' for '{}' (supported: {})",
                    self.subprofile(),
                    SUPPORTED_ACTIONS.join(", ")
                ),
            }),
        }
    }

    fn recon_probe(
        &self,
        ctx: &ActionContext<'_>,
        _triage: &TriageResult,
    ) -> Result<ReconProbeOutput> {
        if ctx.bridge_host.is_none() {
            return Ok(ReconProbeOutput::default());
        }
        let Ok(res) = self.execute("pyinstaller_list", json!({}), ctx) else {
            return Ok(ReconProbeOutput::default());
        };
        let Some(summary) = res.get("summary") else {
            return Ok(ReconProbeOutput::default());
        };

        let script_entries = extract_string_list(summary.get("script_entries"), RECON_ENTRY_LIMIT);
        let module_entries = extract_string_list(summary.get("module_entries"), RECON_ENTRY_LIMIT);
        let pyz_modules = extract_string_list(summary.get("pyz_modules"), RECON_PYZ_FETCH_LIMIT);

        let mut subsystems = Vec::new();
        if !script_entries.is_empty() {
            subsystems.push(SubsystemSummary {
                name: "pyinstaller_scripts".to_string(),
                summary: format!(
                    "Discovered {} frozen PyInstaller entry script(s)",
                    script_entries.len()
                ),
                entry_points: script_entries.clone(),
            });
        }

        let script_set: BTreeSet<&str> = script_entries.iter().map(String::as_str).collect();
        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut deps: BTreeSet<String> = BTreeSet::new();
        let mut module_count = 0usize;

        for mod_name in pyz_modules.iter().chain(module_entries.iter()) {
            let pkg = top_level_package(mod_name);
            if !is_pyinstaller_internal(&pkg) && !script_set.contains(pkg.as_str()) {
                deps.insert(pkg.clone());
            }
            if module_count < RECON_ENTRY_LIMIT {
                let bucket = if mod_name.contains('.') {
                    pkg
                } else {
                    "pyinstaller_modules".to_string()
                };
                let bucket_list = grouped.entry(bucket).or_default();
                if !bucket_list.iter().any(|existing| existing == mod_name) {
                    bucket_list.push(mod_name.clone());
                    module_count += 1;
                }
            }
        }

        for (pkg, entry_points) in grouped {
            subsystems.push(SubsystemSummary {
                summary: format!(
                    "Discovered {} frozen Python module(s) in '{pkg}'",
                    entry_points.len()
                ),
                name: pkg,
                entry_points,
            });
        }

        if subsystems.is_empty() {
            let fallback_entries = summary
                .get("entries")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item.get("name").and_then(Value::as_str))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .take(RECON_ENTRY_LIMIT)
                        .map(String::from)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if !fallback_entries.is_empty() {
                subsystems.push(SubsystemSummary {
                    name: "pyinstaller_bundle".to_string(),
                    summary: format!(
                        "Discovered {} bundled PyInstaller file(s)",
                        fallback_entries.len()
                    ),
                    entry_points: fallback_entries,
                });
            }
        }

        Ok(ReconProbeOutput {
            subsystems,
            dependencies: deps.into_iter().collect(),
        })
    }
}

fn invoke_pyinstaller_bridge(
    action: &str,
    params: Value,
    ctx: &ActionContext<'_>,
    timeout_secs: u64,
) -> Result<Value> {
    let bridge_host = require_bridge_host(ctx, action)?;
    let resp = bridge_host.invoke_one_shot(
        ctx.runner,
        BRIDGE_MODULE,
        action,
        params,
        ctx.vault_dir,
        timeout_secs,
    )?;
    Ok(serde_json::to_value(resp)?)
}
