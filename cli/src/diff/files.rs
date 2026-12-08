use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{RecastError, Result};
use crate::schema::{sha256_hex, SCHEMA_VERSION};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub rel_path: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryDiff {
    pub schema_version: u32,
    pub identical: bool,
    pub entries: Vec<FileDiffEntry>,
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, (String, u64)>,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            collect_files(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path.strip_prefix(root).map_err(|err| RecastError::PathTraversal {
                message: format!("failed to strip prefix '{}': {err}", root.display()),
            })?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = fs::read(&path)?;
            let hash = sha256_hex(&bytes);
            out.insert(rel_posix, (hash, bytes.len() as u64));
        }
    }
    Ok(())
}

fn ensure_dir_exists(path: &Path, label: &str) -> Result<()> {
    if !path.exists() {
        return Err(RecastError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            format!("{label} directory does not exist: {}", path.display()),
        )));
    }
    if !path.is_dir() {
        return Err(RecastError::Io(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("{label} path is not a directory: {}", path.display()),
        )));
    }
    Ok(())
}

/// Deterministically diff two directory trees by normalized relative path, SHA-256, and byte size.
pub fn diff_directories(baseline: &Path, candidate: &Path) -> Result<DirectoryDiff> {
    ensure_dir_exists(baseline, "baseline")?;
    ensure_dir_exists(candidate, "candidate")?;

    let mut base_files = BTreeMap::new();
    let mut cand_files = BTreeMap::new();
    collect_files(baseline, baseline, &mut base_files)?;
    collect_files(candidate, candidate, &mut cand_files)?;

    let all_paths: BTreeSet<String> = base_files
        .keys()
        .chain(cand_files.keys())
        .cloned()
        .collect();

    let mut entries = Vec::new();
    for rel_path in all_paths {
        match (base_files.get(&rel_path), cand_files.get(&rel_path)) {
            (Some((b_hash, b_size)), Some((c_hash, c_size))) => {
                if b_hash != c_hash || b_size != c_size {
                    entries.push(FileDiffEntry {
                        rel_path,
                        status: "modified".to_string(),
                        baseline_sha256: Some(b_hash.clone()),
                        candidate_sha256: Some(c_hash.clone()),
                        baseline_size: Some(*b_size),
                        candidate_size: Some(*c_size),
                    });
                }
            }
            (None, Some((c_hash, c_size))) => {
                entries.push(FileDiffEntry {
                    rel_path,
                    status: "added".to_string(),
                    baseline_sha256: None,
                    candidate_sha256: Some(c_hash.clone()),
                    baseline_size: None,
                    candidate_size: Some(*c_size),
                });
            }
            (Some((b_hash, b_size)), None) => {
                entries.push(FileDiffEntry {
                    rel_path,
                    status: "removed".to_string(),
                    baseline_sha256: Some(b_hash.clone()),
                    candidate_sha256: None,
                    baseline_size: Some(*b_size),
                    candidate_size: None,
                });
            }
            (None, None) => unreachable!(),
        }
    }

    let identical = entries.is_empty();
    Ok(DirectoryDiff {
        schema_version: SCHEMA_VERSION,
        identical,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn diff_directories_handles_identical_nested_removed_and_missing_dirs() {
        let dir = TempDir::new().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        fs::create_dir_all(a.join("sub")).unwrap();
        fs::create_dir_all(b.join("sub")).unwrap();
        fs::write(a.join("sub/x.txt"), "hello").unwrap();
        fs::write(b.join("sub/x.txt"), "hello").unwrap();
        assert!(diff_directories(&a, &b).unwrap().identical);

        fs::write(a.join("sub/old.txt"), "gone").unwrap();
        let d = diff_directories(&a, &b).unwrap();
        assert!(!d.identical);
        assert_eq!(d.entries.len(), 1);
        assert_eq!(d.entries[0].rel_path, "sub/old.txt");
        assert_eq!(d.entries[0].status, "removed");

        let err = diff_directories(&dir.path().join("missing"), &b).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
