pub mod component;
pub mod ledger;
pub mod project;
pub mod recon;
pub mod slice;
pub mod stack;
pub mod state;
pub mod study;
pub mod ui_check;

use chrono::{SecondsFormat, Utc};
use sha2::{Digest, Sha256};

use crate::error::{RecastError, Result};

pub const SCHEMA_VERSION: u32 = 1;

pub fn validate_schema_version(found: u32, path: &str) -> Result<()> {
    if found != SCHEMA_VERSION {
        return Err(RecastError::SchemaInvalid {
            message: format!(
                "unsupported schema_version {found} in {path}; expected {SCHEMA_VERSION}"
            ),
        });
    }
    Ok(())
}

pub fn validate_safe_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.starts_with('.')
        || id.contains("..")
        || id.contains('/')
        || id.contains('\\')
        || id.contains(':')
        || id.contains('\0')
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(RecastError::PathTraversal {
            message: format!("invalid identifier '{id}'"),
        });
    }
    Ok(())
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}
