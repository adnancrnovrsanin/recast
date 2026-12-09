use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackKind {
    Compose,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResetStrategy {
    Recreate,
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StackSide {
    Target,
    Candidate,
}

impl StackSide {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Candidate => "candidate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(default)]
    pub argv: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_reset() -> ResetStrategy {
    ResetStrategy::Recreate
}

fn default_wait_timeout() -> u64 {
    180
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_recreate(v: &ResetStrategy) -> bool {
    *v == ResetStrategy::Recreate
}

fn is_default_timeout(v: &u64) -> bool {
    *v == 180
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackConfig {
    pub kind: StackKind,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub origins: BTreeMap<String, String>,
    #[serde(default = "default_reset", skip_serializing_if = "is_recreate")]
    pub reset: ResetStrategy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<SeedSpec>,
    #[serde(default = "default_wait_timeout", skip_serializing_if = "is_default_timeout")]
    pub wait_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compose_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_env_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_context: Option<String>,
    /// Env names that point outside the Stack, as found by `stack set`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acknowledged_external: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub borrowed: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub port_map: BTreeMap<String, u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub start: Vec<String>,
    /// `null` and absent both mean no explicit stop command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset_command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datastore_dsn_env: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StacksConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<StackConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<StackConfig>,
}

impl StacksConfig {
    pub fn is_empty(&self) -> bool {
        self.target.is_none() && self.candidate.is_none()
    }

    pub fn get(&self, side: StackSide) -> Option<&StackConfig> {
        match side {
            StackSide::Target => self.target.as_ref(),
            StackSide::Candidate => self.candidate.as_ref(),
        }
    }
}
