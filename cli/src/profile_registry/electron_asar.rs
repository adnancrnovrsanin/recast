use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::error::{RecastError, Result};
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::setup_doctor::{run_doctor, ToolProbe, ToolStatus};
use crate::triage::triage_target;

use super::tshark::{execute_tshark, is_tshark_action};
use super::ui_tree::{execute_ui_tree, is_ui_tree_action};
use super::vault_io::{
    ok_response, resolve_safe_extract_path, validate_archive_entry_path, validate_symlink_target,
    write_vault_artifact,
};
use super::{
    authorize_dynamic_action, ensure_object_params, extract_timeout_secs, require_bridge_host,
    resolve_target_path, ActionContext, ProfileAdapter, ReconProbeOutput,
};

const SUPPORTED_ACTIONS: &[&str] = &[
    "asar_list",
    "asar_read",
    "asar_extract",
    "electron_cdp",
    "ui_tree",
    "ui_tree_snapshot",
    "ui_tree_screenshot",
    "ui_tree_interact",
    "tshark",
    "tshark_inspect",
    "tshark_follow_stream",
    "tshark_capture",
];

const RECON_ENTRY_LIMIT: usize = 50;
const PREVIEW_CHAR_LIMIT: usize = 4000;

/// Profile adapter for `desktop:electron` targets backed by pure-Rust ASAR inspection,
/// `web_cdp` Electron CDP capture, `ui_tree`, and `tshark`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DesktopElectronAdapter;

/// Parsed Chromium Pickle ASAR header metadata and payload offset.
#[derive(Debug, Clone, PartialEq)]
pub struct AsarHeaderInfo {
    pub data_offset: usize,
    pub header: Value,
}

/// Flattened entry descriptor inside an ASAR archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsarEntry {
    pub path: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub unpacked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

enum ExtractPlan {
    Dir {
        dest_path: PathBuf,
    },
    Symlink {
        rel: String,
        target: String,
    },
    PackedFile {
        rel: String,
        dest_path: PathBuf,
        start: usize,
        end: usize,
    },
    UnpackedFile {
        rel: String,
        dest_path: PathBuf,
    },
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<usize> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "truncated ASAR Chromium Pickle header".to_string(),
        })?;
    usize::try_from(u32::from_le_bytes(slice)).map_err(|_| RecastError::SchemaInvalid {
        message: "ASAR header field exceeds platform address space".to_string(),
    })
}

/// Parse and bounds-check a Chromium Pickle ASAR header without allocating untrusted lengths.
pub fn parse_asar_header(bytes: &[u8]) -> Result<AsarHeaderInfo> {
    if bytes.len() < 16 {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR archive shorter than 16-byte Chromium Pickle header".to_string(),
        });
    }

    let size_pickle_payload = read_u32_le(bytes, 0)?;
    if size_pickle_payload != 4 {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid ASAR size pickle payload length {size_pickle_payload}"),
        });
    }

    let header_size = read_u32_le(bytes, 4)?;
    if header_size < 8 {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid ASAR header pickle size {header_size}"),
        });
    }

    let data_offset = 8usize
        .checked_add(header_size)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "ASAR header size overflow".to_string(),
        })?;
    if data_offset > bytes.len() {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR header exceeds archive byte length".to_string(),
        });
    }

    let header_pickle_payload = read_u32_le(bytes, 8)?;
    let max_pickle_payload = header_size - 4;
    if header_pickle_payload < 4 || header_pickle_payload > max_pickle_payload {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR header pickle payload length out of bounds".to_string(),
        });
    }

    let json_len = read_u32_le(bytes, 12)?;
    let needed_pickle = 4usize
        .checked_add(json_len)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "ASAR JSON length overflow".to_string(),
        })?;
    if needed_pickle > header_pickle_payload {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR JSON length exceeds pickle payload".to_string(),
        });
    }

    let json_end = 16usize
        .checked_add(json_len)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "ASAR JSON offset overflow".to_string(),
        })?;
    if json_end > data_offset {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR JSON exceeds header bounds".to_string(),
        });
    }

    let header: Value = serde_json::from_slice(&bytes[16..json_end]).map_err(|err| {
        RecastError::SchemaInvalid {
            message: format!("invalid ASAR JSON header: {err}"),
        }
    })?;
    if !header.is_object() || !header.get("files").is_some_and(Value::is_object) {
        return Err(RecastError::SchemaInvalid {
            message: "ASAR header must be a JSON object containing a 'files' object".to_string(),
        });
    }

    Ok(AsarHeaderInfo {
        data_offset,
        header,
    })
}

/// Locate an Electron `app.asar` from a direct `.asar`, app directory, macOS `.app`, or sibling executable.
pub fn locate_asar(target: &Path) -> Option<PathBuf> {
    if target.is_file() {
        if target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("asar"))
        {
            return Some(target.to_path_buf());
        }
        if let Some(parent) = target.parent() {
            let sibling = parent.join("resources").join("app.asar");
            if sibling.is_file() {
                return Some(sibling);
            }
            if parent.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
                if let Some(contents) = parent.parent() {
                    let mac_asar = contents.join("Resources").join("app.asar");
                    if mac_asar.is_file() {
                        return Some(mac_asar);
                    }
                }
            }
        }
        return None;
    }

    if target.is_dir() {
        let win_linux = target.join("resources").join("app.asar");
        if win_linux.is_file() {
            return Some(win_linux);
        }
        let mac_bundle = target.join("Contents").join("Resources").join("app.asar");
        if mac_bundle.is_file() {
            return Some(mac_bundle);
        }
    }

    None
}

fn parse_u64_field(val: &Value, field: &str) -> Result<u64> {
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u64>().map_err(|_| RecastError::SchemaInvalid {
            message: format!("invalid integer ASAR '{field}' value '{s}'"),
        });
    }
    Err(RecastError::SchemaInvalid {
        message: format!("ASAR entry field '{field}' must be an integer or decimal string"),
    })
}

fn flatten_asar_files(
    files: &Map<String, Value>,
    prefix: &str,
    data_offset: usize,
    archive_len: usize,
    out: &mut Vec<AsarEntry>,
) -> Result<()> {
    for (name, node_val) in files {
        if name.contains('/') || name.contains('\\') {
            return Err(RecastError::PathTraversal {
                message: format!("unsafe ASAR entry segment '{name}'"),
            });
        }
        validate_archive_entry_path(name)?;
        let rel_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        validate_archive_entry_path(&rel_path)?;

        let node = node_val.as_object().ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("ASAR entry '{rel_path}' must be a JSON object"),
        })?;

        if let Some(link_val) = node.get("link") {
            let target = link_val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("ASAR symlink '{rel_path}' target must be a string"),
            })?;
            out.push(AsarEntry {
                path: rel_path,
                size: 0,
                offset: None,
                is_dir: false,
                is_symlink: true,
                unpacked: false,
                link_target: Some(target.to_string()),
            });
            continue;
        }

        if let Some(children_val) = node.get("files") {
            let children = children_val.as_object().ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("ASAR directory '{rel_path}' 'files' must be an object"),
            })?;
            out.push(AsarEntry {
                path: rel_path.clone(),
                size: 0,
                offset: None,
                is_dir: true,
                is_symlink: false,
                unpacked: false,
                link_target: None,
            });
            flatten_asar_files(children, &rel_path, data_offset, archive_len, out)?;
            continue;
        }

        let unpacked = match node.get("unpacked") {
            None => false,
            Some(v) => v.as_bool().ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("ASAR entry '{rel_path}' 'unpacked' must be a boolean"),
            })?,
        };
        let size_val = node.get("size").ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("ASAR file entry '{rel_path}' missing 'size'"),
        })?;
        let size = parse_u64_field(size_val, "size")?;

        if unpacked {
            out.push(AsarEntry {
                path: rel_path,
                size,
                offset: None,
                is_dir: false,
                is_symlink: false,
                unpacked: true,
                link_target: None,
            });
        } else {
            let offset_val = node.get("offset").ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("ASAR packed file entry '{rel_path}' missing 'offset'"),
            })?;
            let offset = parse_u64_field(offset_val, "offset")?;
            let end_u64 = (data_offset as u64)
                .checked_add(offset)
                .and_then(|v| v.checked_add(size))
                .ok_or_else(|| RecastError::SchemaInvalid {
                    message: format!("ASAR file '{rel_path}' offset+size overflows"),
                })?;
            let end = usize::try_from(end_u64).map_err(|_| RecastError::SchemaInvalid {
                message: format!("ASAR file '{rel_path}' exceeds platform addressable size"),
            })?;
            if end > archive_len {
                return Err(RecastError::SchemaInvalid {
                    message: format!(
                        "ASAR file '{rel_path}' byte range ({end}) exceeds archive size ({archive_len})"
                    ),
                });
            }
            out.push(AsarEntry {
                path: rel_path,
                size,
                offset: Some(offset),
                is_dir: false,
                is_symlink: false,
                unpacked: false,
                link_target: None,
            });
        }
    }
    Ok(())
}

fn load_asar_archive(path: &Path) -> Result<(Vec<u8>, AsarHeaderInfo, Vec<AsarEntry>)> {
    if !path.is_file() {
        return Err(RecastError::ToolError {
            tool: "asar".to_string(),
            message: format!("ASAR archive not found: {}", path.display()),
        });
    }
    let bytes = fs::read(path)?;
    let info = parse_asar_header(&bytes)?;
    let files = info
        .header
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "ASAR header missing 'files' object".to_string(),
        })?;

    let mut entries = Vec::new();
    flatten_asar_files(files, "", info.data_offset, bytes.len(), &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((bytes, info, entries))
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

fn resolve_asar_path(ctx: &ActionContext<'_>, override_path: Option<&str>) -> Result<PathBuf> {
    let candidate = resolve_target_path(ctx, override_path);
    let raw = candidate.to_string_lossy();
    if raw.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: "invalid target ASAR path".to_string(),
        });
    }
    if let Some(found) = locate_asar(&candidate) {
        return Ok(found);
    }
    if override_path.is_some() && candidate.is_file() {
        return Ok(candidate);
    }
    Err(RecastError::ToolError {
        tool: "asar".to_string(),
        message: format!("ASAR archive not found at or beneath '{}'", candidate.display()),
    })
}

fn packed_bounds(data_offset: usize, entry: &AsarEntry) -> Result<(usize, usize)> {
    let offset = entry.offset.ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("ASAR entry '{}' missing packed offset", entry.path),
    })?;
    let start_u64 = (data_offset as u64)
        .checked_add(offset)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("ASAR entry '{}' start overflow", entry.path),
        })?;
    let end_u64 = start_u64
        .checked_add(entry.size)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("ASAR entry '{}' end overflow", entry.path),
        })?;
    let start = usize::try_from(start_u64).map_err(|_| RecastError::SchemaInvalid {
        message: format!("ASAR entry '{}' start out of range", entry.path),
    })?;
    let end = usize::try_from(end_u64).map_err(|_| RecastError::SchemaInvalid {
        message: format!("ASAR entry '{}' end out of range", entry.path),
    })?;
    Ok((start, end))
}

fn packed_slice<'a>(bytes: &'a [u8], data_offset: usize, entry: &AsarEntry) -> Result<&'a [u8]> {
    let (start, end) = packed_bounds(data_offset, entry)?;
    bytes
        .get(start..end)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: format!("ASAR entry '{}' slice out of archive bounds", entry.path),
        })
}

fn unpacked_sidecar_file(asar_path: &Path, entry_path: &str) -> Result<Option<PathBuf>> {
    let Some(file_name) = asar_path.file_name().and_then(|n| n.to_str()) else {
        return Ok(None);
    };
    let Some(parent) = asar_path.parent() else {
        return Ok(None);
    };
    let unpacked_root = parent.join(format!("{file_name}.unpacked"));
    if !unpacked_root.is_dir() {
        return Ok(None);
    }
    let resolved = resolve_safe_extract_path(&unpacked_root, entry_path)?;
    match fs::symlink_metadata(&resolved) {
        Ok(meta) if meta.file_type().is_symlink() => Err(RecastError::PathTraversal {
            message: format!(
                "refusing symlink in unpacked ASAR sidecar: {}",
                resolved.display()
            ),
        }),
        Ok(meta) if meta.is_file() => Ok(Some(resolved)),
        _ => Ok(None),
    }
}

fn execute_asar_list(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let asar_override = optional_safe_string(&map, "asar_path")?;
    let filter = optional_filter(&map)?;
    let limit = optional_pos_usize(&map, "limit")?;

    let asar_path = resolve_asar_path(ctx, asar_override.as_deref())?;
    let (_bytes, _info, entries) = load_asar_archive(&asar_path)?;

    let file_count = entries
        .iter()
        .filter(|e| !e.is_dir && !e.is_symlink)
        .count();
    let dir_count = entries.iter().filter(|e| e.is_dir).count();
    let symlink_count = entries.iter().filter(|e| e.is_symlink).count();

    let mut filtered: Vec<AsarEntry> = match filter.as_deref() {
        Some(needle) => {
            let needle_lower = needle.to_ascii_lowercase();
            entries
                .iter()
                .filter(|e| e.path.to_ascii_lowercase().contains(&needle_lower))
                .cloned()
                .collect()
        }
        None => entries.clone(),
    };
    let matched_count = filtered.len();
    if let Some(max) = limit {
        filtered.truncate(max);
    }

    let index_doc = json!({
        "asar_path": asar_path.to_string_lossy(),
        "entry_count": entries.len(),
        "file_count": file_count,
        "dir_count": dir_count,
        "symlink_count": symlink_count,
        "entries": entries,
    });
    let mut artifact_bytes = serde_json::to_vec_pretty(&index_doc)?;
    artifact_bytes.push(b'\n');
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "electron",
        "asar-index.json",
        &artifact_bytes,
        "asar_index",
    )?;

    ok_response(
        json!({
            "action": "asar_list",
            "asar_path": asar_path.to_string_lossy(),
            "entry_count": entries.len(),
            "file_count": file_count,
            "dir_count": dir_count,
            "symlink_count": symlink_count,
            "matched_count": matched_count,
            "returned_count": filtered.len(),
            "truncated": matched_count > filtered.len(),
            "entries": filtered,
        }),
        vec![artifact],
    )
}

fn execute_asar_read(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let asar_override = optional_safe_string(&map, "asar_path")?;
    let raw_entry = map
        .get("entry_path")
        .and_then(Value::as_str)
        .ok_or_else(|| RecastError::SchemaInvalid {
            message: "missing required string parameter 'entry_path'".to_string(),
        })?;
    let segments = validate_archive_entry_path(raw_entry)?;
    let normalized_entry = segments.join("/");

    let asar_path = resolve_asar_path(ctx, asar_override.as_deref())?;
    let (bytes, info, entries) = load_asar_archive(&asar_path)?;

    let entry = entries
        .iter()
        .find(|e| e.path == normalized_entry)
        .ok_or_else(|| RecastError::ToolError {
            tool: "asar".to_string(),
            message: format!(
                "ASAR entry '{normalized_entry}' not found in '{}'",
                asar_path.display()
            ),
        })?;
    if entry.is_dir || entry.is_symlink {
        return Err(RecastError::ToolError {
            tool: "asar".to_string(),
            message: format!("ASAR entry '{normalized_entry}' is not a readable regular file"),
        });
    }

    let owned_unpacked: Vec<u8>;
    let content: &[u8] = if entry.unpacked {
        let sidecar = unpacked_sidecar_file(&asar_path, &entry.path)?.ok_or_else(|| {
            RecastError::ToolError {
                tool: "asar".to_string(),
                message: format!(
                    "unpacked ASAR entry '{normalized_entry}' missing from '{}.unpacked'",
                    asar_path.display()
                ),
            }
        })?;
        owned_unpacked = fs::read(sidecar)?;
        &owned_unpacked
    } else {
        packed_slice(&bytes, info.data_offset, entry)?
    };

    let vault_name = normalized_entry.replace(['/', '\\', ':'], "_");
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "electron",
        &vault_name,
        content,
        "asar_file",
    )?;
    let preview: String = String::from_utf8_lossy(content)
        .chars()
        .take(PREVIEW_CHAR_LIMIT)
        .collect();

    ok_response(
        json!({
            "action": "asar_read",
            "asar_path": asar_path.to_string_lossy(),
            "entry_path": normalized_entry,
            "bytes": content.len(),
            "is_utf8": std::str::from_utf8(content).is_ok(),
            "preview": preview,
        }),
        vec![artifact],
    )
}

fn execute_asar_extract(map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let asar_override = optional_safe_string(&map, "asar_path")?;
    let dest_raw = require_safe_string(&map, "dest_dir")?;
    let asar_path = resolve_asar_path(ctx, asar_override.as_deref())?;
    let dest_dir = resolve_target_path(ctx, Some(&dest_raw));

    let (bytes, info, entries) = load_asar_archive(&asar_path)?;

    let mut symlink_paths: BTreeSet<Vec<String>> = BTreeSet::new();
    for entry in &entries {
        if entry.is_symlink {
            symlink_paths.insert(validate_archive_entry_path(&entry.path)?);
        }
    }

    // Pass 1: validate every archive entry path, symlink traversal, and target bounds before creating files.
    let mut plans = Vec::with_capacity(entries.len());
    for entry in &entries {
        let segments = validate_archive_entry_path(&entry.path)?;
        let max_prefix = if entry.is_symlink {
            segments.len().saturating_sub(1)
        } else {
            segments.len()
        };
        for depth in 1..=max_prefix {
            if symlink_paths.contains(&segments[..depth]) {
                return Err(RecastError::PathTraversal {
                    message: format!(
                        "ASAR entry '{}' traverses in-archive symlink",
                        entry.path
                    ),
                });
            }
        }

        let dest_path = resolve_safe_extract_path(&dest_dir, &entry.path)?;
        if entry.is_symlink {
            let target = entry.link_target.as_deref().unwrap_or("");
            validate_symlink_target(&dest_dir, &entry.path, target)?;
            plans.push(ExtractPlan::Symlink {
                rel: entry.path.clone(),
                target: target.to_string(),
            });
        } else if entry.is_dir {
            plans.push(ExtractPlan::Dir { dest_path });
        } else if entry.unpacked {
            plans.push(ExtractPlan::UnpackedFile {
                rel: entry.path.clone(),
                dest_path,
            });
        } else {
            let (start, end) = packed_bounds(info.data_offset, entry)?;
            if end > bytes.len() {
                return Err(RecastError::SchemaInvalid {
                    message: format!("ASAR entry '{}' slice out of archive bounds", entry.path),
                });
            }
            plans.push(ExtractPlan::PackedFile {
                rel: entry.path.clone(),
                dest_path,
                start,
                end,
            });
        }
    }

    // Pass 2: create destination directories and materialize regular files.
    fs::create_dir_all(&dest_dir)?;
    let mut extracted_files = Vec::new();
    let mut skipped_symlinks = Vec::new();
    let mut skipped_unpacked = Vec::new();

    for plan in plans {
        match plan {
            ExtractPlan::Dir { dest_path } => {
                fs::create_dir_all(&dest_path)?;
            }
            ExtractPlan::Symlink { rel, target } => {
                skipped_symlinks.push(json!({"path": rel, "target": target}));
            }
            ExtractPlan::PackedFile {
                rel,
                dest_path,
                start,
                end,
            } => {
                if let Some(parent) = dest_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest_path, &bytes[start..end])?;
                extracted_files.push(rel);
            }
            ExtractPlan::UnpackedFile { rel, dest_path } => {
                if let Some(sidecar) = unpacked_sidecar_file(&asar_path, &rel)? {
                    if let Some(parent) = dest_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&sidecar, &dest_path)?;
                    extracted_files.push(rel);
                } else {
                    skipped_unpacked.push(rel);
                }
            }
        }
    }

    extracted_files.sort();
    let summary = json!({
        "action": "asar_extract",
        "asar_path": asar_path.to_string_lossy(),
        "dest_dir": dest_dir.to_string_lossy(),
        "extracted_count": extracted_files.len(),
        "files": extracted_files,
        "skipped_symlinks": skipped_symlinks,
        "skipped_unpacked": skipped_unpacked,
    });
    let mut artifact_bytes = serde_json::to_vec_pretty(&summary)?;
    artifact_bytes.push(b'\n');
    let artifact = write_vault_artifact(
        ctx.vault_dir,
        "electron",
        "asar-extract-manifest.json",
        &artifact_bytes,
        "asar_extract_manifest",
    )?;

    ok_response(summary, vec![artifact])
}

fn extract_plist_string(plist: &str, key: &str) -> Option<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<string>\s*([^<]*?)\s*</string>",
        regex::escape(key)
    );
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(plist)?;
    let val = caps.get(1)?.as_str().trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn default_electron_executable(ctx: &ActionContext<'_>) -> String {
    let target_path = resolve_target_path(ctx, None);
    if target_path.is_dir() {
        let plist_path = target_path.join("Contents").join("Info.plist");
        if plist_path.is_file() {
            if let Ok(plist) = fs::read_to_string(&plist_path) {
                if let Some(exec_name) = extract_plist_string(&plist, "CFBundleExecutable") {
                    let exec_path = target_path.join("Contents").join("MacOS").join(&exec_name);
                    if exec_path.is_file() {
                        return exec_path.to_string_lossy().into_owned();
                    }
                }
            }
        }
        for name in ["electron.exe", "electron"] {
            let direct = target_path.join(name);
            if direct.is_file() {
                return direct.to_string_lossy().into_owned();
            }
        }
    }
    target_path.to_string_lossy().into_owned()
}

fn execute_electron_cdp(mut map: Map<String, Value>, ctx: &ActionContext<'_>) -> Result<Value> {
    let launch = match map.get("launch") {
        None | Some(Value::Null) => false,
        Some(v) => v.as_bool().ok_or_else(|| RecastError::SchemaInvalid {
            message: "parameter 'launch' must be a boolean".to_string(),
        })?,
    };
    if launch {
        let needs_exec = match map.get("executable") {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.trim().is_empty(),
            Some(_) => {
                return Err(RecastError::SchemaInvalid {
                    message: "parameter 'executable' must be a string".to_string(),
                })
            }
        };
        if needs_exec {
            map.insert(
                "executable".to_string(),
                Value::String(default_electron_executable(ctx)),
            );
        }
    }

    let params = Value::Object(map);
    let target_override = params
        .get("executable")
        .and_then(Value::as_str)
        .or_else(|| params.get("cdp_url").and_then(Value::as_str));

    authorize_dynamic_action(
        ctx,
        "electron_cdp",
        "inspect or launch Electron Target via electron_cdp",
        target_override,
    )?;

    let bridge_host = require_bridge_host(ctx, "electron_cdp")?;
    let startup_extra = params
        .get("startup_timeout_secs")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.ceil() as u64)
        .unwrap_or(0);
    let timeout = extract_timeout_secs(&params, 30, 10).saturating_add(startup_extra);

    let resp = bridge_host.invoke_one_shot(
        ctx.runner,
        "recast_bridges.web_cdp",
        "electron_cdp",
        params,
        ctx.vault_dir,
        timeout,
    )?;
    Ok(serde_json::to_value(resp)?)
}

fn find_unpacked_app_dir(target_path: &Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if target_path.is_dir() {
        candidates.push(target_path.join("resources").join("app"));
        candidates.push(
            target_path
                .join("Contents")
                .join("Resources")
                .join("app"),
        );
        candidates.push(target_path.to_path_buf());
    } else if target_path.is_file() {
        if let Some(parent) = target_path.parent() {
            candidates.push(parent.join("resources").join("app"));
            if parent.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
                if let Some(contents) = parent.parent() {
                    candidates.push(contents.join("Resources").join("app"));
                }
            }
        }
    }
    candidates
        .into_iter()
        .find(|dir| dir.join("package.json").is_file())
}

fn collect_unpacked_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    if out.len() >= RECON_ENTRY_LIMIT {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = rd.filter_map(std::result::Result::ok).collect();
    items.sort_by_key(|e| e.file_name());

    for entry in items {
        if out.len() >= RECON_ENTRY_LIMIT {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name == "node_modules" || name == ".git" {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_unpacked_files(root, &path, out);
        } else if ft.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(rel_posix);
            }
        }
    }
}

fn is_renderer_or_preload_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.contains("preload")
        || lower.starts_with("renderer/")
        || lower.contains("/renderer/")
        || lower.ends_with(".html")
        || lower.ends_with(".htm")
}

fn build_recon_from_package_json(pkg_bytes: &[u8], file_paths: &[String]) -> ReconProbeOutput {
    let pkg_val = serde_json::from_slice::<Value>(pkg_bytes).ok();
    let pkg_obj = pkg_val.as_ref().and_then(Value::as_object);

    let main_entry = pkg_obj
        .and_then(|o| o.get("main"))
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_start_matches("./").to_string())
        .filter(|s| !s.is_empty());

    let mut deps = BTreeSet::new();
    if let Some(obj) = pkg_obj {
        for field in ["dependencies", "optionalDependencies"] {
            if let Some(dep_map) = obj.get(field).and_then(Value::as_object) {
                for dep in dep_map.keys() {
                    if !dep.trim().is_empty() {
                        deps.insert(dep.clone());
                    }
                }
            }
        }
    }

    let mut main_points = Vec::new();
    if let Some(ref main) = main_entry {
        main_points.push(main.clone());
    }
    let mut renderer_points = Vec::new();
    for path in file_paths {
        if path == "package.json" || main_entry.as_deref() == Some(path.as_str()) {
            continue;
        }
        if is_renderer_or_preload_path(path) && renderer_points.len() < RECON_ENTRY_LIMIT {
            renderer_points.push(path.clone());
        }
    }

    let mut subsystems = Vec::new();
    if !main_points.is_empty() {
        subsystems.push(SubsystemSummary {
            name: "electron_main".to_string(),
            summary: format!("Electron main process entry '{}'", main_points[0]),
            entry_points: main_points,
        });
    }
    if !renderer_points.is_empty() {
        subsystems.push(SubsystemSummary {
            name: "electron_renderer".to_string(),
            summary: format!(
                "Discovered {} Electron renderer/preload entry file(s)",
                renderer_points.len()
            ),
            entry_points: renderer_points,
        });
    }
    if subsystems.is_empty() && !file_paths.is_empty() {
        let fallback_entries: Vec<String> = file_paths
            .iter()
            .take(RECON_ENTRY_LIMIT)
            .cloned()
            .collect();
        subsystems.push(SubsystemSummary {
            name: "electron_bundle".to_string(),
            summary: format!("Discovered {} Electron bundle file(s)", fallback_entries.len()),
            entry_points: fallback_entries,
        });
    }

    ReconProbeOutput {
        subsystems,
        dependencies: deps.into_iter().collect(),
    }
}

impl ProfileAdapter for DesktopElectronAdapter {
    fn subprofile(&self) -> &'static str {
        "desktop:electron"
    }

    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>> {
        Ok(run_doctor("desktop:electron", probe, home_dir)?.tools)
    }

    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult> {
        triage_target(&ctx.project.target, ctx.runner, ctx.workspace_root)
    }

    fn supported_actions(&self) -> &'static [&'static str] {
        SUPPORTED_ACTIONS
    }

    fn execute(&self, action: &str, params: Value, ctx: &ActionContext<'_>) -> Result<Value> {
        match action {
            "asar_list" => {
                let map = ensure_object_params(params, action)?;
                execute_asar_list(map, ctx)
            }
            "asar_read" => {
                let map = ensure_object_params(params, action)?;
                execute_asar_read(map, ctx)
            }
            "asar_extract" => {
                let map = ensure_object_params(params, action)?;
                execute_asar_extract(map, ctx)
            }
            "electron_cdp" => {
                let map = ensure_object_params(params, action)?;
                execute_electron_cdp(map, ctx)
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
        let target_path = resolve_target_path(ctx, None);

        if let Some(asar_path) = locate_asar(&target_path) {
            if let Ok((bytes, info, entries)) = load_asar_archive(&asar_path) {
                let file_paths: Vec<String> = entries
                    .iter()
                    .filter(|e| !e.is_dir && !e.is_symlink)
                    .map(|e| e.path.clone())
                    .collect();
                let pkg_bytes = entries
                    .iter()
                    .find(|e| e.path == "package.json" && !e.is_dir && !e.is_symlink)
                    .and_then(|pkg_entry| {
                        if pkg_entry.unpacked {
                            unpacked_sidecar_file(&asar_path, "package.json")
                                .ok()
                                .flatten()
                                .and_then(|p| fs::read(p).ok())
                        } else {
                            packed_slice(&bytes, info.data_offset, pkg_entry)
                                .ok()
                                .map(<[u8]>::to_vec)
                        }
                    })
                    .unwrap_or_default();
                return Ok(build_recon_from_package_json(&pkg_bytes, &file_paths));
            }
        }

        if let Some(app_dir) = find_unpacked_app_dir(&target_path) {
            if let Ok(pkg_bytes) = fs::read(app_dir.join("package.json")) {
                let mut file_paths = Vec::new();
                collect_unpacked_files(&app_dir, &app_dir, &mut file_paths);
                return Ok(build_recon_from_package_json(&pkg_bytes, &file_paths));
            }
        }

        Ok(ReconProbeOutput::default())
    }
}
