use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tempfile::NamedTempFile;

use crate::bridge_host::{BridgeResponse, VaultArtifactRef};
use crate::error::{RecastError, Result};
use crate::schema::{sha256_hex, validate_safe_id};

fn sanitize_vault_filename(filename: &str) -> Result<String> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains(':')
        || filename.contains('\0')
    {
        return Err(RecastError::PathTraversal {
            message: format!("unsafe vault filename '{filename}'"),
        });
    }

    let sanitized: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = sanitized.trim_start_matches('.');
    if trimmed.is_empty() {
        return Err(RecastError::PathTraversal {
            message: format!("unsafe vault filename '{filename}'"),
        });
    }
    Ok(trimmed.to_string())
}

#[cfg(windows)]
fn is_windows_reparse_redirect(path: &Path, meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return false;
    }
    let Some(name) = path.file_name() else {
        return true;
    };
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let (Ok(canon_parent), Ok(canon_path)) = (fs::canonicalize(parent), fs::canonicalize(path))
    else {
        return true;
    };
    let expected = canon_parent.join(name);
    !canon_path
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.as_os_str().to_string_lossy())
}

#[cfg(not(windows))]
fn is_windows_reparse_redirect(_path: &Path, _meta: &fs::Metadata) -> bool {
    false
}

fn is_symlink_or_junction(path: &Path, meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || is_windows_reparse_redirect(path, meta)
}

fn check_existing_ancestors_within(
    root: &Path,
    segments: &[String],
    raw_label: &str,
) -> Result<()> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(RecastError::Io(err)),
    };
    if is_symlink_or_junction(root, &root_meta) {
        return Err(RecastError::PathTraversal {
            message: format!("destination root must not be a symlink: {}", root.display()),
        });
    }
    let canon_root = fs::canonicalize(root).map_err(|_| RecastError::PathTraversal {
        message: format!("destination root is unreadable or dangling symlink: {}", root.display()),
    })?;

    let mut cur = root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_junction(&cur, &meta) {
                    return Err(RecastError::PathTraversal {
                        message: format!(
                            "path '{raw_label}' traverses existing symlink '{}'",
                            cur.display()
                        ),
                    });
                }
                let canon_cur = fs::canonicalize(&cur).map_err(|_| RecastError::PathTraversal {
                    message: format!(
                        "dangling or unreadable symlink while resolving '{raw_label}'"
                    ),
                })?;
                if !canon_cur.starts_with(&canon_root)
                    || canon_cur
                        .strip_prefix(&canon_root)
                        .ok()
                        .is_none_or(|rel| rel.components().count() != idx + 1)
                {
                    return Err(RecastError::PathTraversal {
                        message: format!("path '{raw_label}' escapes destination root"),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(RecastError::Io(err)),
        }
    }
    Ok(())
}

/// Atomically write immutable artifact bytes to `<vault_dir>/<subdir>/<sha12>-<sanitized>`
/// and return a `VaultArtifactRef` carrying the canonical `.recast/vault/...` relative path.
pub fn write_vault_artifact(
    vault_dir: &Path,
    subdir: &str,
    filename: &str,
    bytes: &[u8],
    kind: &str,
) -> Result<VaultArtifactRef> {
    validate_safe_id(subdir)?;
    let sanitized = sanitize_vault_filename(filename)?;
    if kind.trim().is_empty() {
        return Err(RecastError::SchemaInvalid {
            message: "vault artifact kind must not be empty".to_string(),
        });
    }

    let sha256 = sha256_hex(bytes);
    let stored_name = format!("{}-{}", &sha256[..12], sanitized);

    if let Err(err) = fs::symlink_metadata(vault_dir) {
        if err.kind() == std::io::ErrorKind::NotFound {
            fs::create_dir_all(vault_dir)?;
        } else {
            return Err(RecastError::Io(err));
        }
    }
    let canon_vault = fs::canonicalize(vault_dir).map_err(|_| RecastError::PathTraversal {
        message: format!("vault root escapes or is unreadable: {}", vault_dir.display()),
    })?;

    let subdir_path = vault_dir.join(subdir);
    if let Ok(meta) = fs::symlink_metadata(&subdir_path) {
        if meta.file_type().is_symlink() {
            let canon_sub =
                fs::canonicalize(&subdir_path).map_err(|_| RecastError::PathTraversal {
                    message: format!("vault subdir symlink is dangling: '{subdir}'"),
                })?;
            if !canon_sub.starts_with(&canon_vault) {
                return Err(RecastError::PathTraversal {
                    message: format!("vault subdir escapes vault root: '{subdir}'"),
                });
            }
        }
    }
    fs::create_dir_all(&subdir_path)?;
    let canon_subdir = fs::canonicalize(&subdir_path)?;
    if !canon_subdir.starts_with(&canon_vault) {
        return Err(RecastError::PathTraversal {
            message: format!("vault subdir escapes vault root: '{subdir}'"),
        });
    }

    let dest = subdir_path.join(&stored_name);
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.file_type().is_symlink() {
            return Err(RecastError::PathTraversal {
                message: format!("refusing to overwrite symlink in vault: {}", dest.display()),
            });
        }
    }

    let mut tmp = NamedTempFile::new_in(&subdir_path)?;
    tmp.write_all(bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&dest).map_err(|e| RecastError::Io(e.error))?;

    Ok(VaultArtifactRef {
        kind: kind.to_string(),
        vault_path: format!(".recast/vault/{subdir}/{stored_name}"),
        sha256,
        bytes: bytes.len() as u64,
    })
}

/// Validate a relative archive entry path and split it into clean path segments.
/// Rejects empty paths, NUL bytes, `..`, `.`, leading `/` or `\`, and Windows drive prefixes (`:`).
pub fn validate_archive_entry_path(raw_entry: &str) -> Result<Vec<String>> {
    if raw_entry.is_empty()
        || raw_entry.contains('\0')
        || raw_entry.starts_with('/')
        || raw_entry.starts_with('\\')
        || raw_entry.contains(':')
    {
        return Err(RecastError::PathTraversal {
            message: format!("unsafe archive entry path '{raw_entry}'"),
        });
    }

    let trimmed = raw_entry.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return Err(RecastError::PathTraversal {
            message: format!("unsafe archive entry path '{raw_entry}'"),
        });
    }

    let mut segments = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(RecastError::PathTraversal {
                message: format!("unsafe archive entry segment in '{raw_entry}'"),
            });
        }
        segments.push(seg.to_string());
    }
    Ok(segments)
}

/// Resolve an archive entry path beneath `dest_root`, rejecting traversal and existing symlink escapes.
pub fn resolve_safe_extract_path(dest_root: &Path, raw_entry: &str) -> Result<PathBuf> {
    let segments = validate_archive_entry_path(raw_entry)?;
    check_existing_ancestors_within(dest_root, &segments, raw_entry)?;
    let mut out = dest_root.to_path_buf();
    for seg in &segments {
        out.push(seg);
    }
    Ok(out)
}

/// Validate that a symlink at `link_rel` pointing to `target` stays strictly inside `dest_root`.
pub fn validate_symlink_target(dest_root: &Path, link_rel: &str, target: &str) -> Result<()> {
    let link_segments = validate_archive_entry_path(link_rel)?;
    check_existing_ancestors_within(dest_root, &link_segments, link_rel)?;
    if target.is_empty()
        || target.contains('\0')
        || target.starts_with('/')
        || target.starts_with('\\')
        || target.contains(':')
        || Path::new(target).is_absolute()
    {
        return Err(RecastError::PathTraversal {
            message: format!("unsafe symlink target '{target}' for '{link_rel}'"),
        });
    }

    let mut resolved = link_segments[..link_segments.len() - 1].to_vec();
    for seg in target.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            check_existing_ancestors_within(dest_root, &resolved, target)?;
            if resolved.pop().is_none() {
                return Err(RecastError::PathTraversal {
                    message: format!(
                        "symlink '{link_rel}' -> '{target}' escapes extraction root"
                    ),
                });
            }
        } else {
            resolved.push(seg.to_string());
        }
    }

    check_existing_ancestors_within(dest_root, &resolved, target)?;
    Ok(())
}

/// Build the canonical adapter JSON response matching `BridgeResponse`.
pub fn ok_response(summary: Value, vault_artifacts: Vec<VaultArtifactRef>) -> Result<Value> {
    Ok(serde_json::to_value(BridgeResponse {
        ok: true,
        summary,
        vault_artifacts,
        error_code: None,
        message: None,
    })?)
}
