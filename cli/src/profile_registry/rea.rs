use serde_json::{json, Map, Value};

use crate::bridge_host::VaultArtifactRef;
use crate::check_runner::CommandRequest;
use crate::error::{RecastError, Result};
use crate::schema::recon::SubsystemSummary;

use super::vault_io::{ok_response, write_vault_artifact};
use super::{
    ensure_object_params, extract_timeout_secs, resolve_target_path, ActionContext,
    ReconProbeOutput,
};

pub const REA_ACTIONS: &[&str] = &["rea", "rea_analyze", "rea_providers"];

pub fn is_rea_action(action: &str) -> bool {
    REA_ACTIONS.contains(&action)
}

fn resolve_rea_bin(ctx: &ActionContext<'_>) -> Result<String> {
    let bin = ctx.probe.which("rea").ok_or_else(|| RecastError::ToolError {
        tool: "rea".to_string(),
        message: "rea not found on PATH; install via 'npm install -g rea-agents' (auto-download via npx is disabled)".to_string(),
    })?;
    Ok(bin.to_string_lossy().into_owned())
}

fn run_rea_json(
    ctx: &ActionContext<'_>,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<(String, Value)> {
    let program = resolve_rea_bin(ctx)?;
    let req = CommandRequest {
        program,
        args,
        cwd: ctx.workspace_root.to_path_buf(),
        timeout_secs,
        stdin: None,
    };
    let out = ctx.runner.run(&req)?;
    if out.exit_code != 0 {
        return Err(RecastError::ToolError {
            tool: "rea".to_string(),
            message: format!("rea exited with {}: {}", out.exit_code, out.stderr.trim()),
        });
    }
    let parsed: Value =
        serde_json::from_str(out.stdout.trim()).map_err(|err| RecastError::ToolError {
            tool: "rea".to_string(),
            message: format!("failed parsing rea JSON output: {err}"),
        })?;
    Ok((out.stdout, parsed))
}

fn extract_entry_names(val: Option<&Value>, cap: usize) -> Vec<String> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr.iter().take(cap) {
        let name = match item {
            Value::String(s) => Some(s.as_str()),
            Value::Object(map) => map
                .get("name")
                .or_else(|| map.get("symbol"))
                .and_then(Value::as_str),
            _ => None,
        };
        if let Some(n) = name.map(str::trim).filter(|s| !s.is_empty()) {
            if !out.iter().any(|existing| existing == n) {
                out.push(n.to_string());
            }
        }
    }
    out
}

fn push_unique(target: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim();
    if !trimmed.is_empty() && !target.iter().any(|s| s == trimmed) {
        target.push(trimmed.to_string());
    }
}

fn parse_rea_recon_output(val: &Value) -> ReconProbeOutput {
    let mut subsystems = Vec::new();
    if let Some(items) = val.get("subsystems").and_then(Value::as_array) {
        for item in items {
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                let summary = item
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("Discovered via rea")
                    .to_string();
                let entry_points = extract_entry_names(item.get("entry_points"), 50);
                subsystems.push(SubsystemSummary {
                    name: name.to_string(),
                    summary,
                    entry_points,
                });
            }
        }
    }

    if subsystems.is_empty() {
        let entries = extract_entry_names(
            val.get("functions")
                .or_else(|| val.get("exports"))
                .or_else(|| val.get("symbols"))
                .or_else(|| val.pointer("/summary/functions")),
            50,
        );
        if !entries.is_empty() {
            subsystems.push(SubsystemSummary {
                name: "binary_core".to_string(),
                summary: format!("Discovered {} function(s) via rea", entries.len()),
                entry_points: entries,
            });
        }
    }

    let mut dependencies = Vec::new();
    for key in ["dependencies", "libraries"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for item in arr {
                let lib = match item {
                    Value::String(s) => Some(s.as_str()),
                    Value::Object(m) => m
                        .get("library")
                        .or_else(|| m.get("name"))
                        .and_then(Value::as_str),
                    _ => None,
                };
                if let Some(l) = lib {
                    push_unique(&mut dependencies, l);
                }
            }
        }
    }
    if let Some(arr) = val.get("imports").and_then(Value::as_array) {
        for item in arr {
            let lib = match item {
                Value::String(s) => s.split('!').next(),
                Value::Object(m) => m
                    .get("library")
                    .or_else(|| m.get("lib"))
                    .or_else(|| m.get("module"))
                    .and_then(Value::as_str),
                _ => None,
            };
            if let Some(l) = lib {
                push_unique(&mut dependencies, l);
            }
        }
    }

    ReconProbeOutput {
        subsystems,
        dependencies,
    }
}

fn optional_safe_arg(map: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' must be a string"),
    })?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid '{field}' parameter for rea_analyze"),
        });
    }
    Ok(Some(trimmed.to_string()))
}

fn execute_analyze(
    map: Map<String, Value>,
    ctx: &ActionContext<'_>,
) -> Result<(Value, Value, VaultArtifactRef)> {
    // Check rea binary before inspecting target path so missing tool fails cleanly without I/O.
    let _ = resolve_rea_bin(ctx)?;
    let override_target = optional_safe_arg(&map, "target")?;
    let provider = optional_safe_arg(&map, "provider")?;

    let timeout_secs = extract_timeout_secs(&Value::Object(map), 60, 10);
    let target_path = resolve_target_path(ctx, override_target.as_deref());
    if !target_path.exists() {
        return Err(RecastError::ToolError {
            tool: "rea".to_string(),
            message: format!("target path not found: {}", target_path.display()),
        });
    }

    let mut args = vec![
        "analyze".to_string(),
        target_path.to_string_lossy().into_owned(),
        "--json".to_string(),
    ];
    if let Some(ref prov) = provider {
        args.push("--provider".to_string());
        args.push(prov.clone());
    }

    let (raw_stdout, parsed) = run_rea_json(ctx, args, timeout_secs)?;
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "rea",
        "rea-analyze.json",
        raw_stdout.as_bytes(),
        "rea_analyze",
    )?;
    let recon = parse_rea_recon_output(&parsed);
    let summary = json!({
        "action": "analyze",
        "target": target_path.to_string_lossy(),
        "subsystem_count": recon.subsystems.len(),
        "dependency_count": recon.dependencies.len(),
        "dependencies": recon.dependencies,
    });
    Ok((parsed, summary, artifact))
}

fn execute_providers(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let timeout_secs = extract_timeout_secs(&Value::Object(map), 15, 5);
    let args = vec!["providers".to_string(), "--json".to_string()];
    let (raw_stdout, parsed) = run_rea_json(ctx, args, timeout_secs)?;
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "rea",
        "rea-providers.json",
        raw_stdout.as_bytes(),
        "rea_providers",
    )?;
    let summary = json!({
        "action": "providers",
        "providers": parsed.get("providers").cloned().unwrap_or(parsed),
    });
    ok_response(summary, vec![artifact])
}

/// Execute `rea` actions (`rea_analyze`, `rea_providers`) strictly via `PATH` discovery (no `npx`).
pub fn execute_rea(action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
    let mut map = ensure_object_params(params, action)?;
    let sub_action = match action {
        "rea_analyze" => "analyze".to_string(),
        "rea_providers" => "providers".to_string(),
        _ => match map.remove("action") {
            None | Some(Value::Null) => "analyze".to_string(),
            Some(Value::String(s)) => match s.as_str() {
                "analyze" | "rea_analyze" => "analyze".to_string(),
                "providers" | "rea_providers" => "providers".to_string(),
                other => {
                    return Err(RecastError::SchemaInvalid {
                        message: format!(
                            "unsupported rea sub-action '{other}'; expected analyze or providers"
                        ),
                    })
                }
            },
            Some(_) => {
                return Err(RecastError::SchemaInvalid {
                    message: "parameter 'action' for rea must be a string".to_string(),
                })
            }
        },
    };

    match sub_action.as_str() {
        "analyze" => {
            let (_parsed, summary, artifact) = execute_analyze(map, ctx)?;
            ok_response(summary, vec![artifact])
        }
        "providers" => execute_providers(map, ctx),
        other => Err(RecastError::SchemaInvalid {
            message: format!("unsupported rea sub-action '{other}'"),
        }),
    }
}

/// Run `rea analyze` opportunistically during Recon when Ghidra is unavailable, degrading cleanly
/// to an empty `ReconProbeOutput` on missing `rea` or subprocess errors.
pub fn probe_rea_recon(ctx: &ActionContext<'_>) -> ReconProbeOutput {
    let Ok((parsed, _summary, _artifact)) = execute_analyze(Map::new(), ctx) else {
        return ReconProbeOutput::default();
    };
    parse_rea_recon_output(&parsed)
}
