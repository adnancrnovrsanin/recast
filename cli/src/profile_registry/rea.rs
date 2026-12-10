use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use crate::bridge_host::VaultArtifactRef;
use crate::check_runner::{CommandOutput, CommandRequest};
use crate::error::{RecastError, Result};
use crate::schema::recon::SubsystemSummary;

use super::vault_io::{ok_response, write_vault_artifact};
use super::{
    ensure_object_params, extract_timeout_secs, optional_safe_string, resolve_target_path,
    ActionContext, ReconProbeOutput,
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

fn run_rea_raw(
    ctx: &ActionContext<'_>,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
    let program = resolve_rea_bin(ctx)?;
    let req = CommandRequest {
        program,
        args,
        cwd: ctx.workspace_root.to_path_buf(),
        timeout_secs,
        stdin: None,
        env: Vec::new(),
    };
    let out = ctx.runner.run(&req)?;
    if out.exit_code != 0 {
        let raw_detail = if !out.stderr.trim().is_empty() {
            out.stderr.trim()
        } else {
            out.stdout.trim()
        };
        let detail: String = raw_detail.chars().take(500).collect();
        return Err(RecastError::ToolError {
            tool: "rea".to_string(),
            message: format!("rea exited with {}: {}", out.exit_code, detail),
        });
    }
    Ok(out)
}

fn run_rea_json(
    ctx: &ActionContext<'_>,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<(String, Value)> {
    let out = run_rea_raw(ctx, args, timeout_secs)?;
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

fn execute_analyze(
    map: Map<String, Value>,
    ctx: &ActionContext<'_>,
) -> Result<(Value, Value, VaultArtifactRef)> {
    // Check rea binary before inspecting target path so missing tool fails cleanly without I/O.
    let _ = resolve_rea_bin(ctx)?;
    let override_target = optional_safe_string(&map, "target")?;
    let provider = optional_safe_string(&map, "provider")?;

    let timeout_secs = extract_timeout_secs(&Value::Object(map), 600, 10);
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

const REA_MIN_VERSION: (u32, u32, u32) = (7, 0, 0);

fn tool_error(message: String) -> RecastError {
    RecastError::ToolError {
        tool: "rea".to_string(),
        message,
    }
}

/// Parse `rea --version` output (`7.0.0`) into `(major, minor, patch)`.
pub fn rea_version(ctx: &ActionContext<'_>) -> Result<(u32, u32, u32)> {
    let out = run_rea_raw(ctx, vec!["--version".to_string()], 15)?;
    let unrecognized = || {
        tool_error(format!(
            "unrecognized rea --version output: {}",
            out.stdout.trim()
        ))
    };
    let token = out
        .stdout
        .split_whitespace()
        .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .ok_or_else(unrecognized)?;
    let core = token.split(['-', '+']).next().unwrap_or(token);
    let mut parts = core.split('.').map(|p| p.parse::<u32>());
    match (parts.next(), parts.next(), parts.next()) {
        (Some(Ok(a)), Some(Ok(b)), Some(Ok(c))) => Ok((a, b, c)),
        _ => Err(unrecognized()),
    }
}

/// Fail with a `ToolError` unless `rea` is at least 7.0.0.
pub fn require_rea_7(ctx: &ActionContext<'_>) -> Result<()> {
    let found = rea_version(ctx)?;
    if found < REA_MIN_VERSION {
        return Err(tool_error(format!(
            "rea 7.0.0 or later required (found {}.{}.{})",
            found.0, found.1, found.2
        )));
    }
    Ok(())
}

/// `<vault>/rea/<label>-<unix_nanos>.json`: parent created, file guaranteed absent (`rea` never overwrites).
pub fn rea_evidence_path(ctx: &ActionContext<'_>, label: &str) -> Result<PathBuf> {
    let dir = ctx.vault_dir.join("rea");
    std::fs::create_dir_all(&dir)?;
    let mut nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    loop {
        let candidate = dir.join(format!("{label}-{nanos}.json"));
        if !candidate.exists() {
            return Ok(candidate);
        }
        nanos += 1;
    }
}

/// From `bundle["records"]`, the record whose `operation` equals `operation`, else the only record.
pub fn select_record(bundle: &Value, operation: &str) -> Option<Value> {
    let records = bundle.get("records")?.as_array()?;
    records
        .iter()
        .find(|r| r.get("operation").and_then(Value::as_str) == Some(operation))
        .or_else(|| if records.len() == 1 { records.first() } else { None })
        .cloned()
}

fn require_record(bundle: &Value, operation: &str, path: &Path) -> Result<Value> {
    select_record(bundle, operation).ok_or_else(|| {
        tool_error(format!(
            "no '{operation}' record found in rea bundle {}",
            path.display()
        ))
    })
}

fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn read_text_file(path: &Path) -> Result<String> {
    std::fs::read_to_string(path)
        .map_err(|err| tool_error(format!("cannot read {}: {err}", path.display())))
}

fn read_json_file(path: &Path) -> Result<Value> {
    let text = read_text_file(path)?;
    serde_json::from_str(&text)
        .map_err(|err| tool_error(format!("failed parsing {}: {err}", path.display())))
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn skip_json_string(bytes: &[u8], mut i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], i: usize) -> Option<usize> {
    let i = skip_ws(bytes, i);
    match *bytes.get(i)? {
        b'"' => skip_json_string(bytes, i),
        b'{' | b'[' => {
            let mut pos = i + 1;
            let mut depth = 1usize;
            while pos < bytes.len() && depth > 0 {
                match bytes[pos] {
                    b'"' => pos = skip_json_string(bytes, pos)?,
                    b'{' | b'[' => {
                        depth += 1;
                        pos += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        pos += 1;
                    }
                    _ => pos += 1,
                }
            }
            (depth == 0).then_some(pos)
        }
        _ => {
            let mut pos = i;
            while pos < bytes.len()
                && !matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                pos += 1;
            }
            (pos > i).then_some(pos)
        }
    }
}

/// Slices the raw JSON text of each element in the top-level `"records"` array without
/// re-parsing numbers, so cryptographic `evidence_id` hashes inside `rea` stay intact.
fn extract_raw_records(text: &str) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i = skip_ws(bytes, i + 1);
    while i < bytes.len() && bytes[i] != b'}' {
        let key_start = i;
        let key_end = skip_json_string(bytes, i)?;
        let key: String = serde_json::from_str(&text[key_start..key_end]).ok()?;
        i = skip_ws(bytes, key_end);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i = skip_ws(bytes, i + 1);
        if key == "records" {
            if bytes.get(i) != Some(&b'[') {
                return None;
            }
            i = skip_ws(bytes, i + 1);
            let mut records = Vec::new();
            while i < bytes.len() && bytes[i] != b']' {
                let start = skip_ws(bytes, i);
                let end = skip_json_value(bytes, start)?;
                records.push(&text[start..end]);
                i = skip_ws(bytes, end);
                if bytes.get(i) == Some(&b',') {
                    i = skip_ws(bytes, i + 1);
                } else {
                    break;
                }
            }
            return (bytes.get(i) == Some(&b']')).then_some(records);
        }
        i = skip_ws(bytes, skip_json_value(bytes, i)?);
        if bytes.get(i) == Some(&b',') {
            i = skip_ws(bytes, i + 1);
        }
    }
    None
}

#[derive(serde::Deserialize)]
struct RecordOperation {
    operation: Option<String>,
}

fn require_raw_record<'a>(text: &'a str, operation: &str, path: &Path) -> Result<&'a str> {
    serde_json::from_str::<serde::de::IgnoredAny>(text)
        .map_err(|err| tool_error(format!("failed parsing {}: {err}", path.display())))?;
    let missing = || {
        tool_error(format!(
            "no '{operation}' record found in rea bundle {}",
            path.display()
        ))
    };
    let records = extract_raw_records(text).ok_or_else(missing)?;
    records
        .iter()
        .copied()
        .find(|raw| {
            serde_json::from_str::<RecordOperation>(raw)
                .ok()
                .and_then(|r| r.operation)
                .as_deref()
                == Some(operation)
        })
        .or_else(|| if records.len() == 1 { records.first().copied() } else { None })
        .ok_or_else(missing)
}

fn project_fields(items: Option<&Value>, keys: &[&str]) -> Vec<Value> {
    items
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    let mut obj = Map::new();
                    for key in keys {
                        obj.insert(
                            (*key).to_string(),
                            item.get(*key).cloned().unwrap_or(Value::Null),
                        );
                    }
                    Value::Object(obj)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `rea inspect-api-contract <path> --json` reduced to `{operations, source}`.
pub fn api_contract_inspect(ctx: &ActionContext<'_>, path: &Path) -> Result<Value> {
    require_rea_7(ctx)?;
    let args = vec![
        "inspect-api-contract".to_string(),
        path_arg(path),
        "--json".to_string(),
    ];
    let (_raw, parsed) = run_rea_json(ctx, args, 120)?;
    let operations = project_fields(
        parsed.pointer("/normalized_result/operations"),
        &["method", "path"],
    );
    Ok(json!({"operations": operations, "source": path_arg(path)}))
}

/// `rea analyze-javascript-application`, with the evidence bundle written into the Vault.
pub fn rea_js_analyze(ctx: &ActionContext<'_>, dir: &Path, complete: bool) -> Result<Value> {
    require_rea_7(ctx)?;
    let evidence = rea_evidence_path(ctx, "js")?;
    let mode = if complete { "complete" } else { "structure-only" };
    let args = vec![
        "analyze-javascript-application".to_string(),
        path_arg(dir),
        "--semantic-analysis".to_string(),
        mode.to_string(),
        "--detail".to_string(),
        "summary".to_string(),
        "--evidence_output".to_string(),
        path_arg(&evidence),
        "--json".to_string(),
    ];
    let (_raw, parsed) = run_rea_json(ctx, args, 600)?;
    Ok(json!({
        "evidence_vault_path": path_arg(&evidence),
        "summary": parsed.get("summary").cloned().unwrap_or(Value::Null),
    }))
}

/// `rea inspect-web-network-capture <har> har`, with the evidence bundle written into the Vault.
pub fn rea_har_inspect(ctx: &ActionContext<'_>, har: &Path) -> Result<Value> {
    require_rea_7(ctx)?;
    let evidence = rea_evidence_path(ctx, "har")?;
    let args = vec![
        "inspect-web-network-capture".to_string(),
        path_arg(har),
        "har".to_string(),
        "--detail".to_string(),
        "summary".to_string(),
        "--evidence_output".to_string(),
        path_arg(&evidence),
        "--json".to_string(),
    ];
    run_rea_json(ctx, args, 300)?;
    Ok(json!({"evidence_vault_path": path_arg(&evidence)}))
}

/// `rea compare-static-and-observed-endpoints` over a JS bundle and a HAR bundle.
pub fn rea_endpoints_compare(
    ctx: &ActionContext<'_>,
    js_bundle: &Path,
    har_bundle: &Path,
    origin: &str,
) -> Result<Value> {
    require_rea_7(ctx)?;
    let js_text = read_text_file(js_bundle)?;
    let har_text = read_text_file(har_bundle)?;
    let application = require_raw_record(&js_text, "analyze_javascript_application", js_bundle)?;
    let capture = require_raw_record(&har_text, "inspect_web_network_capture", har_bundle)?;
    let origin_json = serde_json::to_string(origin)?;
    let payload = format!(
        "{{\"application\":{application},\"capture\":{capture},\"origin\":{origin_json}}}"
    );
    let input_path = rea_evidence_path(ctx, "compare-input")?;
    std::fs::write(&input_path, payload.as_bytes())?;
    let evidence = rea_evidence_path(ctx, "compare")?;
    let args = vec![
        "compare-static-and-observed-endpoints".to_string(),
        path_arg(&input_path),
        "--detail".to_string(),
        "summary".to_string(),
        "--evidence_output".to_string(),
        path_arg(&evidence),
        "--json".to_string(),
    ];
    run_rea_json(ctx, args, 300)?;
    let bundle = read_json_file(&evidence)?;
    let normalized = require_record(&bundle, "compare_static_and_observed_endpoints", &evidence)?
        .get("normalized_result")
        .cloned()
        .ok_or_else(|| {
            tool_error(format!(
                "record compare_static_and_observed_endpoints in {} has no normalized_result",
                evidence.display()
            ))
        })?;
    Ok(json!({
        "static_endpoints": project_fields(normalized.get("static_endpoints"), &["method", "path", "status"]),
        "observed": project_fields(normalized.get("observed_groups"), &["method", "path_template", "status"]),
    }))
}
