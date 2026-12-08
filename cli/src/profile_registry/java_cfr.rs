use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, Read as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zip::result::ZipError;
use zip::ZipArchive;

use crate::check_runner::{CommandOutput, CommandRequest};
use crate::error::{RecastError, Result};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::schema::validate_safe_id;
use crate::setup_doctor::config::{load_user_config, UserConfig};
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::tshark::{execute_tshark, is_tshark_action};
use super::ui_tree::{execute_ui_tree, is_ui_tree_action};
use super::vault_io::{
    ok_response, resolve_safe_extract_path, validate_archive_entry_path, validate_symlink_target,
    write_vault_artifact,
};
use super::{
    ensure_object_params, extract_timeout_secs, resolve_target_path, ActionContext,
    ProfileAdapter, ReconProbeOutput,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "jar_list",
    "jar_manifest",
    "jar_extract",
    "cfr_decompile",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
];

const RECON_CLASS_LIMIT: usize = 50;
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;
const S_IFMT_SHIFT: u32 = 12;
const S_IFLNK_TYPE: u32 = 0o12;

/// Profile adapter for `desktop:java` targets backed by pure-Rust ZIP/JAR inspection, `cfr`, `ui_tree`, and `tshark`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopJavaAdapter;

/// Metadata for a single entry inside a ZIP/JAR/WAR/EAR archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarEntry {
    pub name: String,
    pub size: u64,
    pub compressed_size: u64,
    pub is_dir: bool,
    pub is_symlink: bool,
}

/// Pure-Rust index of a JAR/WAR/EAR archive returned by `inspect_jar_archive`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JarIndex {
    pub entry_count: usize,
    pub entries: Vec<JarEntry>,
    pub has_manifest: bool,
    pub class_count: usize,
    pub packages: Vec<String>,
    pub nested_jars: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ParsedManifest {
    has_manifest: bool,
    main_class: Option<String>,
    class_path: Vec<String>,
    implementation_version: Option<String>,
    headers: BTreeMap<String, String>,
}

enum ExtractPlan {
    Dir {
        dest_path: PathBuf,
    },
    Symlink {
        rel: String,
        target: String,
    },
    File {
        index: usize,
        rel: String,
        dest_path: PathBuf,
    },
}

fn map_zip_err(path: &Path, err: ZipError) -> RecastError {
    match err {
        ZipError::Io(io_err) => RecastError::Io(io_err),
        other => RecastError::ToolError {
            tool: "jar".to_string(),
            message: format!("invalid ZIP/JAR archive '{}': {other}", path.display()),
        },
    }
}

fn is_unix_symlink(unix_mode: Option<u32>) -> bool {
    unix_mode.is_some_and(|mode| (mode >> S_IFMT_SHIFT) == S_IFLNK_TYPE)
}

fn normalize_zip_slashes(name: &str) -> String {
    name.replace('\\', "/")
}

fn is_manifest_path(normalized: &str) -> bool {
    normalized.eq_ignore_ascii_case("META-INF/MANIFEST.MF")
}

fn is_nested_dependency_jar(normalized: &str) -> bool {
    normalized.ends_with(".jar")
        && (normalized.starts_with("BOOT-INF/lib/") || normalized.starts_with("WEB-INF/lib/"))
}

fn strip_class_container_prefix(normalized: &str) -> &str {
    for prefix in ["BOOT-INF/classes/", "WEB-INF/classes/"] {
        if let Some(rest) = normalized.strip_prefix(prefix) {
            return rest;
        }
    }
    if let Some(after_versions) = normalized.strip_prefix("META-INF/versions/") {
        if let Some((ver, rest)) = after_versions.split_once('/') {
            if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
                return rest;
            }
        }
    }
    normalized
}

struct ClassEntryParts {
    package: String,
    fqn: Option<String>,
    is_inner: bool,
}

fn parse_class_entry(normalized: &str) -> Option<ClassEntryParts> {
    let rel = strip_class_container_prefix(normalized);
    let stem = rel.strip_suffix(".class")?;
    if stem == "module-info" || stem.ends_with("/module-info") {
        return None;
    }
    match stem.rsplit_once('/') {
        Some((pkg_slashes, simple)) => {
            let package = pkg_slashes.replace('/', ".");
            if simple == "package-info" {
                return Some(ClassEntryParts {
                    package,
                    fqn: None,
                    is_inner: false,
                });
            }
            Some(ClassEntryParts {
                fqn: Some(format!("{package}.{simple}")),
                package,
                is_inner: simple.contains('$'),
            })
        }
        None => {
            if stem == "package-info" {
                return Some(ClassEntryParts {
                    package: "default".to_string(),
                    fqn: None,
                    is_inner: false,
                });
            }
            Some(ClassEntryParts {
                package: "default".to_string(),
                fqn: Some(stem.to_string()),
                is_inner: stem.contains('$'),
            })
        }
    }
}

fn open_zip_archive(path: &Path) -> Result<ZipArchive<BufReader<File>>> {
    if !path.is_file() {
        return Err(RecastError::ToolError {
            tool: "jar".to_string(),
            message: format!("target JAR archive not found: {}", path.display()),
        });
    }
    let file = File::open(path)?;
    ZipArchive::new(BufReader::new(file)).map_err(|err| map_zip_err(path, err))
}

/// Inspect a JAR, WAR, or EAR archive in pure Rust without external tools.
pub fn inspect_jar_archive(path: &Path) -> Result<JarIndex> {
    let mut archive = open_zip_archive(path)?;
    let len = archive.len();
    let mut entries = Vec::with_capacity(len);
    let mut packages = BTreeSet::new();
    let mut nested_jars = BTreeSet::new();
    let mut has_manifest = false;
    let mut class_count = 0usize;

    for idx in 0..len {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_err(path, err))?;
        let name = entry.name().to_string();
        let is_dir = entry.is_dir();
        let is_symlink = is_unix_symlink(entry.unix_mode());
        let normalized = normalize_zip_slashes(&name);

        if !is_dir && !is_symlink {
            if is_manifest_path(&normalized) {
                has_manifest = true;
            }
            if normalized.ends_with(".class") {
                class_count += 1;
                if let Some(parts) = parse_class_entry(&normalized) {
                    packages.insert(parts.package);
                }
            }
            if is_nested_dependency_jar(&normalized) {
                nested_jars.insert(normalized);
            }
        }

        entries.push(JarEntry {
            name,
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            is_dir,
            is_symlink,
        });
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(JarIndex {
        entry_count: entries.len(),
        entries,
        has_manifest,
        class_count,
        packages: packages.into_iter().collect(),
        nested_jars: nested_jars.into_iter().collect(),
    })
}

fn parse_manifest_text(raw: &str) -> ParsedManifest {
    let text = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut unfolded: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some(cont) = line.strip_prefix(' ') {
            if let Some(prev) = unfolded.last_mut() {
                if !prev.is_empty() {
                    prev.push_str(cont);
                    continue;
                }
            }
        }
        unfolded.push(line.to_string());
    }

    let mut headers = BTreeMap::new();
    let mut saw_header = false;
    for line in unfolded {
        if line.trim().is_empty() {
            if saw_header {
                break;
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if !key.is_empty() {
                headers.insert(key.to_string(), val.to_string());
                saw_header = true;
            }
        }
    }

    let find_ci = |target: &str| -> Option<String> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.clone())
    };

    let main_class = find_ci("Main-Class").filter(|s| !s.is_empty());
    let implementation_version = find_ci("Implementation-Version").filter(|s| !s.is_empty());
    let class_path = find_ci("Class-Path")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    ParsedManifest {
        has_manifest: true,
        main_class,
        class_path,
        implementation_version,
        headers,
    }
}

fn read_jar_manifest(path: &Path) -> Result<ParsedManifest> {
    let mut archive = open_zip_archive(path)?;
    let mut exact_idx = None;
    let mut ci_idx = None;

    for idx in 0..archive.len() {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|err| map_zip_err(path, err))?;
        if entry.is_dir() || is_unix_symlink(entry.unix_mode()) {
            continue;
        }
        let name = entry.name();
        if name == "META-INF/MANIFEST.MF" {
            exact_idx = Some(idx);
            break;
        }
        if ci_idx.is_none() && is_manifest_path(&normalize_zip_slashes(name)) {
            ci_idx = Some(idx);
        }
    }

    let Some(target_idx) = exact_idx.or(ci_idx) else {
        return Ok(ParsedManifest::default());
    };

    let entry = archive
        .by_index(target_idx)
        .map_err(|err| map_zip_err(path, err))?;
    let mut buf = Vec::new();
    entry
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(RecastError::SchemaInvalid {
            message: format!(
                "META-INF/MANIFEST.MF in '{}' exceeds {} bytes",
                path.display(),
                MAX_MANIFEST_BYTES
            ),
        });
    }
    let text = String::from_utf8_lossy(&buf);
    Ok(parse_manifest_text(&text))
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

fn require_safe_string(map: &Map<String, Value>, field: &str) -> Result<String> {
    optional_safe_string(map, field)?.ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("missing required string parameter '{field}'"),
    })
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

fn resolve_jar_path(ctx: &ActionContext<'_>, override_path: Option<&str>) -> Result<PathBuf> {
    let path = resolve_target_path(ctx, override_path);
    let raw = path.to_string_lossy();
    if raw.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: "invalid target JAR path".to_string(),
        });
    }
    if !path.is_file() {
        return Err(RecastError::ToolError {
            tool: "jar".to_string(),
            message: format!("target JAR file not found: {}", path.display()),
        });
    }
    Ok(path)
}

fn execute_jar_list(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let jar_override = optional_safe_string(&map, "jar_path")?;
    let filter = optional_filter(&map)?;
    let limit = optional_pos_usize(&map, "limit")?;
    let jar_path = resolve_jar_path(ctx, jar_override.as_deref())?;
    let index = inspect_jar_archive(&jar_path)?;

    let mut filtered: Vec<JarEntry> = match filter.as_deref() {
        Some(needle) => {
            let needle_lower = needle.to_ascii_lowercase();
            index
                .entries
                .iter()
                .filter(|e| e.name.to_ascii_lowercase().contains(&needle_lower))
                .cloned()
                .collect()
        }
        None => index.entries.clone(),
    };
    let matched_count = filtered.len();
    if let Some(max) = limit {
        filtered.truncate(max);
    }

    let mut artifact_bytes = serde_json::to_vec_pretty(&index)?;
    artifact_bytes.push(b'\n');
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "java",
        "jar-index.json",
        &artifact_bytes,
        "jar_index",
    )?;

    ok_response(
        json!({
            "action": "jar_list",
            "jar_path": jar_path.to_string_lossy(),
            "entry_count": index.entry_count,
            "matched_count": matched_count,
            "returned_count": filtered.len(),
            "truncated": matched_count > filtered.len(),
            "has_manifest": index.has_manifest,
            "class_count": index.class_count,
            "packages": index.packages,
            "nested_jars": index.nested_jars,
            "entries": filtered,
        }),
        vec![artifact],
    )
}

fn execute_jar_manifest(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let jar_override = optional_safe_string(&map, "jar_path")?;
    let jar_path = resolve_jar_path(ctx, jar_override.as_deref())?;
    let manifest = read_jar_manifest(&jar_path)?;

    let summary = json!({
        "action": "jar_manifest",
        "jar_path": jar_path.to_string_lossy(),
        "has_manifest": manifest.has_manifest,
        "main_class": manifest.main_class,
        "implementation_version": manifest.implementation_version,
        "class_path": manifest.class_path,
        "headers": manifest.headers,
    });
    let mut artifact_bytes = serde_json::to_vec_pretty(&summary)?;
    artifact_bytes.push(b'\n');
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "java",
        "jar-manifest.json",
        &artifact_bytes,
        "jar_manifest",
    )?;

    ok_response(summary, vec![artifact])
}

fn read_symlink_target_bounded<R: std::io::Read>(
    entry: R,
    raw_name: &str,
) -> Result<String> {
    let mut buf = Vec::new();
    entry
        .take(MAX_SYMLINK_TARGET_BYTES + 1)
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SYMLINK_TARGET_BYTES {
        return Err(RecastError::PathTraversal {
            message: format!("symlink target for '{raw_name}' exceeds maximum length"),
        });
    }
    let target = std::str::from_utf8(&buf).map_err(|_| RecastError::PathTraversal {
        message: format!("non-UTF-8 symlink target for '{raw_name}'"),
    })?;
    Ok(target.to_string())
}

fn execute_jar_extract(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let jar_override = optional_safe_string(&map, "jar_path")?;
    let dest_raw = require_safe_string(&map, "dest_dir")?;
    let jar_path = resolve_jar_path(ctx, jar_override.as_deref())?;
    let dest_dir = resolve_target_path(ctx, Some(&dest_raw));

    let mut archive = open_zip_archive(&jar_path)?;
    let len = archive.len();
    let mut plans = Vec::with_capacity(len);
    let mut symlink_paths: BTreeSet<Vec<String>> = BTreeSet::new();

    // Pass 1: validate every archive entry path and symlink target before creating any file or directory.
    for idx in 0..len {
        let entry = archive
            .by_index(idx)
            .map_err(|err| map_zip_err(&jar_path, err))?;
        let raw_name = entry.name().to_string();
        let segments = validate_archive_entry_path(&raw_name)?;
        for depth in 1..=segments.len() {
            if symlink_paths.contains(&segments[..depth]) {
                return Err(RecastError::PathTraversal {
                    message: format!("archive entry '{raw_name}' traverses in-archive symlink"),
                });
            }
        }
        let dest_path = resolve_safe_extract_path(&dest_dir, &raw_name)?;

        if is_unix_symlink(entry.unix_mode()) {
            let target = read_symlink_target_bounded(entry, &raw_name)?;
            validate_symlink_target(&dest_dir, &raw_name, &target)?;
            symlink_paths.insert(segments);
            plans.push(ExtractPlan::Symlink {
                rel: raw_name,
                target,
            });
        } else if entry.is_dir() || raw_name.ends_with(['/', '\\']) {
            plans.push(ExtractPlan::Dir { dest_path });
        } else {
            plans.push(ExtractPlan::File {
                index: idx,
                rel: raw_name,
                dest_path,
            });
        }
    }

    // Pass 2: materialize directories and regular files under `dest_dir`.
    fs::create_dir_all(&dest_dir)?;
    let mut extracted_files = Vec::new();
    let mut skipped_symlinks = Vec::new();

    for plan in plans {
        match plan {
            ExtractPlan::Dir { dest_path } => {
                fs::create_dir_all(&dest_path)?;
            }
            ExtractPlan::Symlink { rel, target } => {
                skipped_symlinks.push(json!({"path": rel, "target": target}));
            }
            ExtractPlan::File {
                index,
                rel,
                dest_path,
            } => {
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut entry = archive
                    .by_index(index)
                    .map_err(|err| map_zip_err(&jar_path, err))?;
                let mut out_file = File::create(&dest_path)?;
                std::io::copy(&mut entry, &mut out_file)?;
                extracted_files.push(rel);
            }
        }
    }

    extracted_files.sort();
    let summary = json!({
        "action": "jar_extract",
        "jar_path": jar_path.to_string_lossy(),
        "dest_dir": dest_dir.to_string_lossy(),
        "extracted_count": extracted_files.len(),
        "files": extracted_files,
        "skipped_symlinks": skipped_symlinks,
    });
    let mut artifact_bytes = serde_json::to_vec_pretty(&summary)?;
    artifact_bytes.push(b'\n');
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "java",
        "jar-extract-manifest.json",
        &artifact_bytes,
        "jar_extract_manifest",
    )?;

    ok_response(summary, vec![artifact])
}

fn resolve_java_bin(ctx: &ActionContext<'_>, cfg: &UserConfig) -> Result<String> {
    if let Some(ref jdk_home) = cfg.jdk_home {
        let bin_dir = jdk_home.join("bin");
        let candidates: &[&str] = if ctx.probe.platform() == "windows" {
            &["java.exe", "java"]
        } else {
            &["java"]
        };
        for name in candidates {
            let candidate = bin_dir.join(name);
            if candidate.is_file() {
                return Ok(candidate.to_string_lossy().into_owned());
            }
        }
    }
    let bin = ctx.probe.which("java").ok_or_else(|| RecastError::ToolError {
        tool: "java".to_string(),
        message:
            "java executable not found; install JDK 17+ or configure via 'recast setup --jdk-home <path>'"
                .to_string(),
    })?;
    Ok(bin.to_string_lossy().into_owned())
}

fn resolve_cfr_invocation(
    ctx: &ActionContext<'_>,
    cfg: &UserConfig,
) -> Result<(String, Vec<String>, &'static str)> {
    if let Some(cfr_bin) = ctx.probe.which("cfr") {
        return Ok((cfr_bin.to_string_lossy().into_owned(), Vec::new(), "path"));
    }

    if let Some(cfr_jar) = cfg.cfr_jar.as_ref().filter(|p| p.is_file()) {
        let java_bin = resolve_java_bin(ctx, cfg)?;
        return Ok((
            java_bin,
            vec!["-jar".to_string(), cfr_jar.to_string_lossy().into_owned()],
            "user_config",
        ));
    }

    if let Some(cfr_jar) = ctx
        .probe
        .env_var("RECAST_CFR_JAR")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    {
        let java_bin = resolve_java_bin(ctx, cfg)?;
        return Ok((
            java_bin,
            vec!["-jar".to_string(), cfr_jar.to_string_lossy().into_owned()],
            "env",
        ));
    }

    Err(RecastError::ToolError {
        tool: "cfr".to_string(),
        message: "cfr not found on PATH, UserConfig.cfr_jar, or RECAST_CFR_JAR; configure via 'recast setup --profile desktop:java --cfr-jar <path>'".to_string(),
    })
}

fn run_cfr(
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
            tool: "cfr".to_string(),
            message: format!("cfr exited with {}: {}", out.exit_code, out.stderr.trim()),
        });
    }
    Ok(out)
}

fn execute_cfr_decompile(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let jar_override = optional_safe_string(&map, "jar_path")?;
    let class_name = optional_safe_string(&map, "class_name")?;
    let method_name = optional_safe_string(&map, "method_name")?;
    let default_timeout = if class_name.is_some() { 60 } else { 120 };
    let timeout_secs = extract_timeout_secs(&Value::Object(map), default_timeout, 10);

    let user_cfg = match ctx.home_dir {
        Some(home) => load_user_config(home)?,
        None => UserConfig::default(),
    };
    let (program, mut args, resolver) = resolve_cfr_invocation(ctx, &user_cfg)?;
    let target_path = resolve_jar_path(ctx, jar_override.as_deref())?;
    let target_str = target_path.to_string_lossy().into_owned();
    let is_class_file = target_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("class"));

    match (&class_name, is_class_file) {
        (Some(cls), false) => {
            args.push(cls.clone());
            args.push("--extraclasspath".to_string());
            args.push(target_str.clone());
        }
        _ => {
            args.push(target_str.clone());
        }
    }
    if let Some(ref method) = method_name {
        args.push("--methodname".to_string());
        args.push(method.clone());
    }

    let out = run_cfr(ctx, program, args, timeout_secs)?;
    let filename = match &class_name {
        Some(cls) => format!("{cls}.java"),
        None => {
            let safe_stem = target_path
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| validate_safe_id(s).is_ok())
                .unwrap_or("decompiled");
            format!("{safe_stem}.java")
        }
    };
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "java",
        &filename,
        out.stdout.as_bytes(),
        "java_decompile",
    )?;

    let mut summary = json!({
        "action": "cfr_decompile",
        "jar_path": target_str,
        "resolver": resolver,
        "bytes": out.stdout.len(),
        "lines": out.stdout.lines().count(),
    });
    if let Some(cls) = class_name {
        summary["class_name"] = json!(cls);
    }
    if let Some(method) = method_name {
        summary["method_name"] = json!(method);
    }
    ok_response(summary, vec![artifact])
}

fn package_of_fqn(fqn: &str) -> String {
    match fqn.rsplit_once('.') {
        Some((pkg, _)) if !pkg.trim().is_empty() => pkg.trim().to_string(),
        _ => "default".to_string(),
    }
}

fn push_recon_entry(
    grouped: &mut BTreeMap<String, Vec<String>>,
    total: &mut usize,
    pkg: String,
    fqn: String,
) {
    if *total >= RECON_CLASS_LIMIT {
        return;
    }
    let list = grouped.entry(pkg).or_default();
    if !list.iter().any(|existing| existing == &fqn) {
        list.push(fqn);
        *total += 1;
    }
}

impl ProfileAdapter for DesktopJavaAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:java"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop:java", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "jar_list" => {
                let map = ensure_object_params(params, action)?;
                execute_jar_list(map, ctx)
            }
            "jar_manifest" => {
                let map = ensure_object_params(params, action)?;
                execute_jar_manifest(map, ctx)
            }
            "jar_extract" => {
                let map = ensure_object_params(params, action)?;
                execute_jar_extract(map, ctx)
            }
            "cfr_decompile" => {
                let map = ensure_object_params(params, action)?;
                execute_cfr_decompile(map, ctx)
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
        triage: &TriageResult,
    ) -> Result<ReconProbeOutput> {
        let target_path = resolve_target_path(ctx, None);
        if !target_path.is_file() {
            return Ok(ReconProbeOutput::default());
        }

        let Ok(index) = inspect_jar_archive(&target_path) else {
            let is_raw_class = triage.format == "java-class"
                || target_path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("class"));
            if is_raw_class {
                if let Some(stem) = target_path.file_stem().and_then(|s| s.to_str()) {
                    if !stem.is_empty() {
                        return Ok(ReconProbeOutput {
                            subsystems: vec![SubsystemSummary {
                                name: "default".to_string(),
                                summary: format!("Raw Java class file '{stem}'"),
                                entry_points: vec![stem.to_string()],
                            }],
                            dependencies: Vec::new(),
                        });
                    }
                }
            }
            return Ok(ReconProbeOutput::default());
        };

        let manifest = read_jar_manifest(&target_path).unwrap_or_default();
        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut total_entries = 0usize;

        if let Some(ref main_cls) = manifest.main_class {
            push_recon_entry(
                &mut grouped,
                &mut total_entries,
                package_of_fqn(main_cls),
                main_cls.clone(),
            );
        }

        for entry in &index.entries {
            if total_entries >= RECON_CLASS_LIMIT {
                break;
            }
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let normalized = normalize_zip_slashes(&entry.name);
            if !normalized.ends_with(".class") {
                continue;
            }
            if let Some(parts) = parse_class_entry(&normalized) {
                if let Some(fqn) = parts.fqn {
                    if !parts.is_inner {
                        push_recon_entry(&mut grouped, &mut total_entries, parts.package, fqn);
                    }
                }
            }
        }

        let subsystems = grouped
            .into_iter()
            .map(|(pkg, entry_points)| {
                let has_main = manifest
                    .main_class
                    .as_ref()
                    .is_some_and(|mc| entry_points.iter().any(|e| e == mc));
                let summary = if has_main {
                    format!(
                        "Discovered {} Java class(es) in package '{}' (Main-Class: {})",
                        entry_points.len(),
                        pkg,
                        manifest.main_class.as_deref().unwrap_or("")
                    )
                } else {
                    format!(
                        "Discovered {} Java class(es) in package '{}'",
                        entry_points.len(),
                        pkg
                    )
                };
                SubsystemSummary {
                    name: pkg,
                    summary,
                    entry_points,
                }
            })
            .collect();

        let mut deps = BTreeSet::new();
        for cp in manifest.class_path {
            deps.insert(cp);
        }
        for nested in index.nested_jars {
            deps.insert(nested);
        }

        Ok(ReconProbeOutput {
            subsystems,
            dependencies: deps.into_iter().collect(),
        })
    }
}
