//! Helpers shared by the Stage 3 integration tests.

use std::fs;
use std::path::Path;

/// True when any file under `<workspace>/.recast/vault/<subdir>` contains `needle`.
pub fn vault_contains(workspace: &Path, subdir: &str, needle: &str) -> bool {
    let dir = workspace.join(".recast").join("vault").join(subdir);
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries
        .flatten()
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .any(|text| text.contains(needle))
}
