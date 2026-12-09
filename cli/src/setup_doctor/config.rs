use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::error::{RecastError, Result};
use crate::schema::{validate_schema_version, SCHEMA_VERSION};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserConfig {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub venv_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghidra_install_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jdk_home: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cfr_jar: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lucy_dir: Option<PathBuf>,
}

impl Default for UserConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            venv_dir: None,
            ghidra_install_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
        }
    }
}

pub fn user_config_path(home_dir: &Path) -> PathBuf {
    home_dir.join(".recast").join("config.json")
}

/// Load `~/.recast/config.json` from `home_dir`, returning defaults if absent and rejecting
/// unsupported `schema_version` values with `SchemaInvalid`.
pub fn load_user_config(home_dir: &Path) -> Result<UserConfig> {
    let path = user_config_path(home_dir);
    if !path.is_file() {
        return Ok(UserConfig::default());
    }
    let raw = fs::read_to_string(&path)?;
    let cfg: UserConfig = serde_json::from_str(&raw).map_err(|err| RecastError::SchemaInvalid {
        message: format!("malformed JSON in {}: {err}", path.display()),
    })?;
    validate_schema_version(cfg.schema_version, &path.display().to_string())?;
    Ok(cfg)
}

/// Atomically persist `UserConfig` to `~/.recast/config.json` under `home_dir`.
pub fn save_user_config(home_dir: &Path, cfg: &UserConfig) -> Result<()> {
    let path = user_config_path(home_dir);
    validate_schema_version(cfg.schema_version, &path.display().to_string())?;
    let parent = path.parent().ok_or_else(|| RecastError::ToolError {
        tool: "setup_doctor".to_string(),
        message: format!("user config path has no parent: {}", path.display()),
    })?;
    fs::create_dir_all(parent)?;

    let mut bytes = serde_json::to_vec_pretty(cfg)?;
    bytes.push(b'\n');

    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&bytes)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| RecastError::Io(e.error))?;
    Ok(())
}
