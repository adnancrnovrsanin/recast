//! Replay secrets: `RECAST_SECRET_<NAME>` first, then `.recast/secrets.local.env`.
//!
//! Secret values are only handed to the request being built. They are never logged or stored.

use std::path::{Path, PathBuf};

pub trait SecretSource {
    fn get(&self, name: &str) -> Option<String>;
}

#[derive(Debug, Clone)]
pub struct WorkspaceSecrets {
    workspace_root: PathBuf,
}

impl WorkspaceSecrets {
    pub fn new(root: &Path) -> Self {
        Self { workspace_root: root.to_path_buf() }
    }
}

fn strip_quotes(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && (bytes[0] == b'"' || bytes[0] == b'\'') && bytes[bytes.len() - 1] == bytes[0] {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

/// The value of `name` in `NAME=value` text; `#` lines are comments and surrounding quotes are removed.
pub fn lookup_env_text(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (key, value) = line.split_once('=')?;
        (key.trim() == name).then(|| strip_quotes(value.trim()).to_string())
    })
}

impl SecretSource for WorkspaceSecrets {
    fn get(&self, name: &str) -> Option<String> {
        if let Ok(value) = std::env::var(format!("RECAST_SECRET_{name}")) {
            return Some(value);
        }
        let text = std::fs::read_to_string(self.workspace_root.join(".recast").join("secrets.local.env")).ok()?;
        lookup_env_text(&text, name)
    }
}
