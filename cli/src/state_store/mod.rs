pub mod render;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;
use tempfile::NamedTempFile;

use crate::error::{RecastError, Result};
use crate::schema::component::ComponentsDoc;
use crate::schema::ledger::Ledger;
use crate::schema::project::ProjectConfig;
use crate::schema::recon::ReconReport;
use crate::schema::slice::SliceRecord;
use crate::schema::state::RuntimeState;
use crate::schema::study::StudyRecord;
use crate::schema::{sha256_hex, validate_safe_id, validate_schema_version};

use render::{render_ledger_md, render_recon_md};

#[derive(Debug, Clone)]
pub struct WorkspaceSnapshot {
    pub project: ProjectConfig,
    pub ledger: Ledger,
    pub state: RuntimeState,
    pub slices: BTreeMap<String, SliceRecord>,
    pub recon: Option<ReconReport>,
}

#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
}

impl StateStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn recast_dir(&self) -> PathBuf {
        self.root.join(".recast")
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.recast_dir().join("vault")
    }

    pub fn slice_dir(&self, slice_id: &str) -> Result<PathBuf> {
        validate_safe_id(slice_id)?;
        Ok(self.recast_dir().join("slices").join(slice_id))
    }

    pub fn exists(&self) -> bool {
        self.project_path().is_file()
    }

    pub fn init_workspace(&self, project: ProjectConfig) -> Result<()> {
        validate_schema_version(project.schema_version, "project.json")?;
        if self.exists() {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "recast workspace already initialized at {}",
                    self.recast_dir().display()
                ),
            });
        }

        fs::create_dir_all(self.recast_dir())?;
        fs::create_dir_all(self.vault_dir())?;
        fs::create_dir_all(self.slices_dir())?;
        fs::create_dir_all(self.studies_dir())?;
        fs::create_dir_all(self.recast_dir().join("runtime"))?;

        let _lock = self.acquire_lock()?;
        if self.exists() {
            return Err(RecastError::GateBlocked {
                message: format!(
                    "recast workspace already initialized at {}",
                    self.recast_dir().display()
                ),
            });
        }

        let ledger = Ledger::empty();
        let state = RuntimeState::initial();
        let slices = BTreeMap::new();

        self.write_json_atomic(&self.project_path(), &project)?;
        self.write_json_atomic(&self.ledger_path(), &ledger)?;
        self.write_json_atomic(&self.state_path(), &state)?;
        self.write_text_atomic(&self.ledger_md_path(), &render_ledger_md(&ledger, &slices))?;
        self.write_text_atomic(
            &self.recast_dir().join(".gitignore"),
            "vault/\ncache/\nsecrets.local.env\n",
        )?;
        Ok(())
    }

    pub fn components_path(&self) -> PathBuf {
        self.recast_dir().join("components.json")
    }

    pub fn load_components(&self) -> Result<Option<ComponentsDoc>> {
        self.require_workspace()?;
        let path = self.components_path();
        if !path.is_file() {
            return Ok(None);
        }
        let doc: ComponentsDoc = self.read_json_checked(&path, "components.json")?;
        validate_components_doc(&doc)?;
        Ok(Some(doc))
    }

    pub fn save_components(&self, doc: &ComponentsDoc) -> Result<()> {
        self.require_workspace()?;
        validate_components_doc(doc)?;
        let _lock = self.acquire_lock()?;
        self.write_json_atomic(&self.components_path(), doc)
    }

    pub fn load_project(&self) -> Result<ProjectConfig> {
        let path = self.project_path();
        let project: ProjectConfig = self.read_json_checked(&path, "project.json")?;
        validate_schema_version(project.schema_version, "project.json")?;
        Ok(project)
    }

    pub fn load_ledger(&self) -> Result<Ledger> {
        let path = self.ledger_path();
        let ledger: Ledger = self.read_json_checked(&path, "ledger.json")?;
        validate_schema_version(ledger.schema_version, "ledger.json")?;
        Ok(ledger)
    }

    pub fn load_state(&self) -> Result<RuntimeState> {
        let path = self.state_path();
        let state: RuntimeState = self.read_json_checked(&path, "state.json")?;
        validate_schema_version(state.schema_version, "state.json")?;
        Ok(state)
    }

    pub fn load_slice(&self, slice_id: &str) -> Result<SliceRecord> {
        let path = self.slice_dir(slice_id)?.join("slice.json");
        let label = format!("slices/{slice_id}/slice.json");
        let slice: SliceRecord = self.read_json_checked(&path, &label)?;
        validate_schema_version(slice.schema_version, &label)?;
        validate_safe_id(&slice.id)?;
        Ok(slice)
    }

    pub fn load_all_slices(&self) -> Result<BTreeMap<String, SliceRecord>> {
        self.require_workspace()?;
        let dir = self.slices_dir();
        let mut slices = BTreeMap::new();
        if !dir.exists() {
            return Ok(slices);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let dir_name = entry.file_name();
            let id = dir_name.to_string_lossy();
            validate_safe_id(&id)?;
            let slice_file = entry.path().join("slice.json");
            if slice_file.is_file() {
                let slice = self.load_slice(&id)?;
                if slice.id != id.as_ref() {
                    return Err(RecastError::SchemaInvalid {
                        message: format!(
                            "slice id '{}' does not match directory '{id}'",
                            slice.id
                        ),
                    });
                }
                slices.insert(slice.id.clone(), slice);
            }
        }
        Ok(slices)
    }

    pub fn load_recon(&self) -> Result<Option<ReconReport>> {
        self.require_workspace()?;
        let path = self.recon_path();
        if !path.is_file() {
            return Ok(None);
        }
        let report: ReconReport = self.read_json_checked(&path, "recon.json")?;
        validate_schema_version(report.schema_version, "recon.json")?;
        Ok(Some(report))
    }

    pub fn load_study(&self, study_id: &str) -> Result<StudyRecord> {
        validate_safe_id(study_id)?;
        self.require_workspace()?;
        let path = self.study_path(study_id);
        let label = format!("studies/{study_id}.json");
        let study: StudyRecord = self.read_json_checked(&path, &label)?;
        validate_schema_version(study.schema_version, &label)?;
        validate_safe_id(&study.id)?;
        Ok(study)
    }

    pub fn load_all_studies(&self) -> Result<BTreeMap<String, StudyRecord>> {
        self.require_workspace()?;
        let dir = self.studies_dir();
        let mut studies = BTreeMap::new();
        if !dir.exists() {
            return Ok(studies);
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| RecastError::PathTraversal {
                    message: format!("invalid study filename: {}", path.display()),
                })?;
            validate_safe_id(stem)?;
            let study = self.load_study(stem)?;
            if study.id != stem {
                return Err(RecastError::SchemaInvalid {
                    message: format!("study id '{}' does not match filename '{stem}'", study.id),
                });
            }
            studies.insert(study.id.clone(), study);
        }
        Ok(studies)
    }

    pub fn save_study(&self, study: &StudyRecord) -> Result<()> {
        self.require_workspace()?;
        validate_schema_version(study.schema_version, "study.json")?;
        validate_safe_id(&study.id)?;
        let _lock = self.acquire_lock()?;
        fs::create_dir_all(self.studies_dir())?;
        self.write_json_atomic(&self.study_path(&study.id), study)
    }

    pub fn ingest_vault_bytes(
        &self,
        subdir: &str,
        filename: &str,
        bytes: &[u8],
    ) -> Result<(String, String)> {
        self.require_workspace()?;
        validate_safe_id(subdir)?;
        let sanitized = sanitize_vault_filename(filename)?;
        let digest = sha256_hex(bytes);
        let stored_name = format!("{}-{}", &digest[..12], sanitized);
        let rel_path = format!(".recast/vault/{subdir}/{stored_name}");
        let dest = self.validate_vault_path(&rel_path)?;
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        self.write_bytes_atomic(&dest, bytes)?;
        Ok((rel_path, digest))
    }

    pub fn validate_vault_path(&self, rel_path: &str) -> Result<PathBuf> {
        if rel_path.is_empty()
            || rel_path.contains('\\')
            || rel_path.contains(':')
            || rel_path.contains('\0')
            || rel_path.starts_with('/')
        {
            return Err(RecastError::PathTraversal {
                message: format!("unsafe vault path '{rel_path}'"),
            });
        }

        let parts: Vec<&str> = rel_path.split('/').collect();
        if parts.len() < 3 || parts[0] != ".recast" || parts[1] != "vault" {
            return Err(RecastError::PathTraversal {
                message: format!("vault path must reside under .recast/vault/: '{rel_path}'"),
            });
        }

        let mut resolved = self.vault_dir();
        for seg in &parts[2..] {
            validate_safe_id(seg)?;
            resolved.push(seg);
        }

        let vault_root = self.vault_dir();
        if vault_root.exists() {
            let canonical_vault = fs::canonicalize(&vault_root)?;
            if resolved.exists() {
                let canonical_target = fs::canonicalize(&resolved)?;
                if !canonical_target.starts_with(&canonical_vault) {
                    return Err(RecastError::PathTraversal {
                        message: format!("vault path escapes vault root: '{rel_path}'"),
                    });
                }
            } else if let Some(parent) = resolved.parent() {
                if parent.exists() {
                    let canonical_parent = fs::canonicalize(parent)?;
                    if !canonical_parent.starts_with(&canonical_vault) {
                        return Err(RecastError::PathTraversal {
                            message: format!("vault parent escapes vault root: '{rel_path}'"),
                        });
                    }
                }
            }
        }

        Ok(resolved)
    }

    pub fn mutate_atomically<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut WorkspaceSnapshot) -> Result<T>,
    {
        self.require_workspace()?;
        let _lock = self.acquire_lock()?;

        let mut snapshot = WorkspaceSnapshot {
            project: self.load_project()?,
            ledger: self.load_ledger()?,
            state: self.load_state()?,
            slices: self.load_all_slices()?,
            recon: self.load_recon()?,
        };
        let previous_slice_ids: BTreeSet<String> = snapshot.slices.keys().cloned().collect();

        let result = f(&mut snapshot)?;

        validate_schema_version(snapshot.project.schema_version, "project.json")?;
        validate_schema_version(snapshot.ledger.schema_version, "ledger.json")?;
        validate_schema_version(snapshot.state.schema_version, "state.json")?;
        if let Some(ref recon) = snapshot.recon {
            validate_schema_version(recon.schema_version, "recon.json")?;
        }
        for (key, slice) in &snapshot.slices {
            validate_safe_id(key)?;
            validate_safe_id(&slice.id)?;
            if key != &slice.id {
                return Err(RecastError::SchemaInvalid {
                    message: format!("slice map key '{key}' does not match id '{}'", slice.id),
                });
            }
            validate_schema_version(slice.schema_version, &format!("slices/{key}/slice.json"))?;
        }

        self.write_json_atomic(&self.project_path(), &snapshot.project)?;
        self.write_json_atomic(&self.ledger_path(), &snapshot.ledger)?;
        self.write_json_atomic(&self.state_path(), &snapshot.state)?;

        for (id, slice) in &snapshot.slices {
            let dir = self.slice_dir(id)?;
            fs::create_dir_all(&dir)?;
            self.write_json_atomic(&dir.join("slice.json"), slice)?;
        }

        for old_id in previous_slice_ids {
            if !snapshot.slices.contains_key(&old_id) {
                let stale = self.slice_dir(&old_id)?.join("slice.json");
                if stale.is_file() {
                    fs::remove_file(stale)?;
                }
            }
        }

        if let Some(ref recon) = snapshot.recon {
            self.write_json_atomic(&self.recon_path(), recon)?;
            self.write_text_atomic(&self.recon_md_path(), &render_recon_md(recon))?;
        }
        self.write_text_atomic(
            &self.ledger_md_path(),
            &render_ledger_md(&snapshot.ledger, &snapshot.slices),
        )?;

        Ok(result)
    }

    fn require_workspace(&self) -> Result<()> {
        if !self.exists() {
            return Err(RecastError::NotFound {
                message: format!(
                    "recast workspace not found at {}",
                    self.recast_dir().display()
                ),
            });
        }
        Ok(())
    }

    fn acquire_lock(&self) -> Result<File> {
        fs::create_dir_all(self.recast_dir())?;
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.recast_dir().join(".lock"))?;
        lock_file.lock()?;
        Ok(lock_file)
    }

    fn read_json_checked<T: DeserializeOwned>(&self, path: &Path, label: &str) -> Result<T> {
        if !path.is_file() {
            return Err(RecastError::NotFound {
                message: format!("missing workspace file {label}"),
            });
        }
        let raw = fs::read_to_string(path)?;
        serde_json::from_str::<T>(&raw).map_err(|err| RecastError::SchemaInvalid {
            message: format!("malformed JSON in {label}: {err}"),
        })
    }

    fn write_json_atomic<T: Serialize>(&self, dest: &Path, value: &T) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        self.write_bytes_atomic(dest, &bytes)
    }

    pub fn write_text_atomic(&self, dest: &Path, text: &str) -> Result<()> {
        self.write_bytes_atomic(dest, text.as_bytes())
    }

    fn write_bytes_atomic(&self, dest: &Path, bytes: &[u8]) -> Result<()> {
        let parent = dest.parent().ok_or_else(|| RecastError::ToolError {
            tool: "state_store".to_string(),
            message: format!("destination has no parent directory: {}", dest.display()),
        })?;
        fs::create_dir_all(parent)?;
        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(bytes)?;
        tmp.flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist(dest).map_err(|e| RecastError::Io(e.error))?;
        Ok(())
    }

    fn project_path(&self) -> PathBuf {
        self.recast_dir().join("project.json")
    }

    fn ledger_path(&self) -> PathBuf {
        self.recast_dir().join("ledger.json")
    }

    fn ledger_md_path(&self) -> PathBuf {
        self.recast_dir().join("ledger.md")
    }

    fn state_path(&self) -> PathBuf {
        self.recast_dir().join("state.json")
    }

    fn recon_path(&self) -> PathBuf {
        self.recast_dir().join("recon.json")
    }

    fn recon_md_path(&self) -> PathBuf {
        self.recast_dir().join("recon.md")
    }

    fn slices_dir(&self) -> PathBuf {
        self.recast_dir().join("slices")
    }

    fn studies_dir(&self) -> PathBuf {
        self.recast_dir().join("studies")
    }

    fn study_path(&self, study_id: &str) -> PathBuf {
        self.studies_dir().join(format!("{study_id}.json"))
    }
}

fn validate_components_doc(doc: &ComponentsDoc) -> Result<()> {
    validate_schema_version(doc.schema_version, "components.json")?;
    let mut seen = BTreeSet::new();
    for component in &doc.components {
        validate_safe_id(&component.id)?;
        if !seen.insert(component.id.as_str()) {
            return Err(RecastError::SchemaInvalid {
                message: format!("duplicate component id '{}' in components.json", component.id),
            });
        }
    }
    Ok(())
}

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
