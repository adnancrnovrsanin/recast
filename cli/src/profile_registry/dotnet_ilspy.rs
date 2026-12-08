use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::bridge_host::VaultArtifactRef;
use crate::check_runner::{CommandOutput, CommandRequest};
use crate::error::{RecastError, Result};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::schema::validate_safe_id;
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::tshark::{execute_tshark, is_tshark_action};
use super::ui_tree::{execute_ui_tree, is_ui_tree_action};
use super::vault_io::{ok_response, write_vault_artifact};
use super::{
    ensure_object_params, extract_timeout_secs, resolve_target_path, ActionContext,
    ProfileAdapter, ReconProbeOutput,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "ilspy_list_types",
    "ilspy_decompile",
    "ilspy_il",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
];

const RECON_TYPE_LIMIT: usize = 50;

/// Profile adapter for `desktop:dotnet` targets backed by `ilspycmd`, `ui_tree`, and `tshark`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopDotnetAdapter;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedType {
    kind: Option<String>,
    name: String,
}

struct ListTypesData {
    assembly: String,
    total_count: usize,
    matched_count: usize,
    types: Vec<ParsedType>,
    artifact: VaultArtifactRef,
}

fn validate_safe_arg(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid '{field}' value"),
        });
    }
    Ok(trimmed.to_string())
}

fn optional_safe_string(map: &Map<String, Value>, field: &str) -> Result<Option<String>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' must be a string"),
    })?;
    Ok(Some(validate_safe_arg(raw, field)?))
}

fn optional_filter(map: &Map<String, Value>) -> Result<Option<String>> {
    let Some(val) = map.get("filter") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
        message: "parameter 'filter' must be a string".to_string(),
    })?;
    if raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: "invalid 'filter' value".to_string(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn optional_pos_usize(map: &Map<String, Value>, field: &str) -> Result<Option<usize>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let parsed = val.as_u64().filter(|&n| n > 0).ok_or_else(|| {
        RecastError::SchemaInvalid {
            message: format!("parameter '{field}' must be a positive integer"),
        }
    })?;
    let as_usize = usize::try_from(parsed).map_err(|_| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' exceeds platform range"),
    })?;
    Ok(Some(as_usize))
}

fn optional_bool(map: &Map<String, Value>, field: &str) -> Result<bool> {
    let Some(val) = map.get(field) else {
        return Ok(false);
    };
    if val.is_null() {
        return Ok(false);
    }
    val.as_bool().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' must be a boolean"),
    })
}

fn resolve_ilspycmd_bin(ctx: &ActionContext<'_>) -> Result<String> {
    let bin = ctx
        .probe
        .which("ilspycmd")
        .ok_or_else(|| RecastError::ToolError {
            tool: "ilspycmd".to_string(),
            message: "ilspycmd not found on PATH; install via 'dotnet tool install -g ilspycmd'"
                .to_string(),
        })?;
    Ok(bin.to_string_lossy().into_owned())
}

fn resolve_assembly_path(ctx: &ActionContext<'_>, override_path: Option<&str>) -> Result<PathBuf> {
    let path = resolve_target_path(ctx, override_path);
    let raw = path.to_string_lossy();
    if raw.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: "invalid target assembly path".to_string(),
        });
    }
    if !path.is_file() {
        return Err(RecastError::ToolError {
            tool: "ilspycmd".to_string(),
            message: format!("target assembly file not found: {}", path.display()),
        });
    }
    Ok(path)
}

fn run_ilspycmd(
    ctx: &ActionContext<'_>,
    program: String,
    args: Vec<String>,
    timeout_secs: u64,
) -> Result<CommandOutput> {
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
            tool: "ilspycmd".to_string(),
            message: format!(
                "ilspycmd exited with {}: {}",
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    Ok(out)
}

fn parse_type_line(line: &str) -> Option<ParsedType> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((first, rest)) = trimmed.split_once(char::is_whitespace) {
        let rest_trimmed = rest.trim();
        if !rest_trimmed.is_empty()
            && matches!(
                first.to_ascii_lowercase().as_str(),
                "class" | "interface" | "struct" | "delegate" | "enum"
            )
        {
            return Some(ParsedType {
                kind: Some(first.to_string()),
                name: rest_trimmed.to_string(),
            });
        }
    }
    Some(ParsedType {
        kind: None,
        name: trimmed.to_string(),
    })
}

fn top_level_namespace(type_name: &str) -> String {
    match type_name.split_once('.') {
        Some((ns, _)) if !ns.trim().is_empty() => ns.trim().to_string(),
        _ => "global".to_string(),
    }
}

fn run_list_types(
    ctx: &ActionContext<'_>,
    assembly_override: Option<&str>,
    filter: Option<&str>,
    limit: Option<usize>,
    timeout_secs: u64,
) -> Result<ListTypesData> {
    let program = resolve_ilspycmd_bin(ctx)?;
    let assembly_path = resolve_assembly_path(ctx, assembly_override)?;
    let assembly_str = assembly_path.to_string_lossy().into_owned();

    let args = vec![
        "-l".to_string(),
        "c,i,s,d,e".to_string(),
        assembly_str.clone(),
    ];
    let out = run_ilspycmd(ctx, program, args, timeout_secs)?;

    let all_types: Vec<ParsedType> = out.stdout.lines().filter_map(parse_type_line).collect();
    let total_count = all_types.len();

    let mut filtered: Vec<ParsedType> = match filter {
        Some(needle) => {
            let needle_lower = needle.to_ascii_lowercase();
            all_types
                .into_iter()
                .filter(|t| t.name.to_ascii_lowercase().contains(&needle_lower))
                .collect()
        }
        None => all_types,
    };
    let matched_count = filtered.len();
    if let Some(max) = limit {
        filtered.truncate(max);
    }

    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "dotnet",
        "ilspy-types.txt",
        out.stdout.as_bytes(),
        "dotnet_type_list",
    )?;

    Ok(ListTypesData {
        assembly: assembly_str,
        total_count,
        matched_count,
        types: filtered,
        artifact,
    })
}

fn execute_list_types(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let assembly_override = optional_safe_string(&map, "assembly")?;
    let filter = optional_filter(&map)?;
    let limit = optional_pos_usize(&map, "limit")?;
    let timeout_secs = extract_timeout_secs(&Value::Object(map), 60, 10);

    let data = run_list_types(
        ctx,
        assembly_override.as_deref(),
        filter.as_deref(),
        limit,
        timeout_secs,
    )?;

    let type_items: Vec<Value> = data
        .types
        .iter()
        .map(|t| match &t.kind {
            Some(kind) => json!({"kind": kind, "name": t.name}),
            None => json!({"name": t.name}),
        })
        .collect();

    ok_response(
        json!({
            "action": "list_types",
            "assembly": data.assembly,
            "total_count": data.total_count,
            "matched_count": data.matched_count,
            "returned_count": data.types.len(),
            "truncated": data.matched_count > data.types.len(),
            "types": type_items,
        }),
        vec![data.artifact],
    )
}

fn collect_files_sorted(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            return Err(RecastError::PathTraversal {
                message: format!(
                    "refusing symlink in ilspycmd project output: {}",
                    path.display()
                ),
            });
        }
        if ft.is_dir() {
            collect_files_sorted(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| RecastError::PathTraversal {
                message: format!("failed to strip output root '{}': {err}", root.display()),
            })?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.insert(rel_posix, path);
        }
    }
    Ok(())
}

fn execute_decompile_project(
    ctx: &ActionContext<'_>,
    program: String,
    assembly_str: String,
    timeout_secs: u64,
) -> Result<Value> {
    let temp_dir = tempfile::tempdir()?;
    let args = vec![
        "-p".to_string(),
        "-o".to_string(),
        temp_dir.path().to_string_lossy().into_owned(),
        assembly_str.clone(),
    ];
    run_ilspycmd(ctx, program, args, timeout_secs)?;

    let mut generated = BTreeMap::new();
    collect_files_sorted(temp_dir.path(), temp_dir.path(), &mut generated)?;

    let mut rel_paths = Vec::with_capacity(generated.len());
    let mut artifacts = Vec::with_capacity(generated.len());
    for (rel_posix, file_path) in generated {
        let bytes = fs::read(&file_path)?;
        let flat_name = rel_posix.replace(['/', '\\', ':'], "_");
        let artifact = write_vault_artifact(
            ctx.vault_dir,
            "dotnet",
            &flat_name,
            &bytes,
            "dotnet_decompile",
        )?;
        rel_paths.push(rel_posix);
        artifacts.push(artifact);
    }

    ok_response(
        json!({
            "action": "decompile",
            "mode": "project",
            "assembly": assembly_str,
            "files_count": artifacts.len(),
            "files": rel_paths,
        }),
        artifacts,
    )
}

fn execute_decompile(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let assembly_override = optional_safe_string(&map, "assembly")?;
    let type_name = optional_safe_string(&map, "type_name")?;
    let project_mode = optional_bool(&map, "project")?;
    if project_mode && type_name.is_some() {
        return Err(RecastError::SchemaInvalid {
            message: "cannot specify both 'project: true' and 'type_name' for ilspy_decompile"
                .to_string(),
        });
    }

    let timeout_secs =
        extract_timeout_secs(&Value::Object(map), if project_mode { 120 } else { 60 }, 10);
    let program = resolve_ilspycmd_bin(ctx)?;
    let assembly_path = resolve_assembly_path(ctx, assembly_override.as_deref())?;
    let assembly_str = assembly_path.to_string_lossy().into_owned();

    if project_mode {
        return execute_decompile_project(ctx, program, assembly_str, timeout_secs);
    }

    let (mode, args, filename) = match type_name {
        Some(ref tname) => (
            "type",
            vec!["-t".to_string(), tname.clone(), assembly_str.clone()],
            format!("{tname}.cs"),
        ),
        None => {
            let safe_stem = assembly_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| validate_safe_id(s).is_ok())
                .unwrap_or("assembly");
            (
                "assembly",
                vec![assembly_str.clone()],
                format!("{safe_stem}.cs"),
            )
        }
    };

    let out = run_ilspycmd(ctx, program, args, timeout_secs)?;
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "dotnet",
        &filename,
        out.stdout.as_bytes(),
        "dotnet_decompile",
    )?;
    let mut summary = json!({
        "action": "decompile",
        "mode": mode,
        "assembly": assembly_str,
        "bytes": out.stdout.len(),
        "lines": out.stdout.lines().count(),
    });
    if let Some(tname) = type_name {
        summary["type_name"] = json!(tname);
    }
    ok_response(summary, vec![artifact])
}

fn execute_il(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let assembly_override = optional_safe_string(&map, "assembly")?;
    let type_name = optional_safe_string(&map, "type_name")?;
    let timeout_secs = extract_timeout_secs(&Value::Object(map), 60, 10);

    let program = resolve_ilspycmd_bin(ctx)?;
    let assembly_path = resolve_assembly_path(ctx, assembly_override.as_deref())?;
    let assembly_str = assembly_path.to_string_lossy().into_owned();

    let mut args = vec!["-il".to_string()];
    if let Some(ref tname) = type_name {
        args.push("-t".to_string());
        args.push(tname.clone());
    }
    args.push(assembly_str.clone());

    let out = run_ilspycmd(ctx, program, args, timeout_secs)?;
    let filename = match &type_name {
        Some(t) => format!("{t}.il"),
        None => "assembly.il".to_string(),
    };
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "dotnet",
        &filename,
        out.stdout.as_bytes(),
        "dotnet_il",
    )?;

    ok_response(
        json!({
            "action": "il",
            "type_name": type_name,
            "assembly": assembly_str,
            "bytes": out.stdout.len(),
            "lines": out.stdout.lines().count(),
        }),
        vec![artifact],
    )
}

impl ProfileAdapter for DesktopDotnetAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:dotnet"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop:dotnet", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "ilspy_list_types" => {
                let map = ensure_object_params(params, action)?;
                execute_list_types(map, ctx)
            }
            "ilspy_decompile" => {
                let map = ensure_object_params(params, action)?;
                execute_decompile(map, ctx)
            }
            "ilspy_il" => {
                let map = ensure_object_params(params, action)?;
                execute_il(map, ctx)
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
        let Ok(data) = run_list_types(ctx, None, None, Some(RECON_TYPE_LIMIT), 60) else {
            return Ok(ReconProbeOutput::default());
        };

        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for parsed in data.types {
            let ns = top_level_namespace(&parsed.name);
            grouped.entry(ns).or_default().push(parsed.name);
        }

        let subsystems = grouped
            .into_iter()
            .map(|(ns, entry_points)| SubsystemSummary {
                summary: format!(
                    "Discovered {} .NET type(s) in namespace '{}'",
                    entry_points.len(),
                    ns
                ),
                name: ns,
                entry_points,
            })
            .collect();

        Ok(ReconProbeOutput {
            subsystems,
            dependencies: Vec::new(),
        })
    }
}
