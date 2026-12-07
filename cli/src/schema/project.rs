use serde::{Deserialize, Serialize};

use super::SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectMode {
    Migration,
    Study,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsolationMode {
    LegacyPort,
    CleanRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustLevel {
    Prompt,
    Trusted,
    SandboxOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetConfig {
    pub kind: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub trust: TrustLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiCheckCmdConfig {
    pub command: Vec<String>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MilestonesConfig {
    pub after_recon: bool,
    pub after_first_slice: bool,
    pub group_boundaries: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    pub schema_version: u32,
    pub project_mode: ProjectMode,
    pub isolation_mode: IsolationMode,
    pub target: TargetConfig,
    pub profile: String,
    pub subprofile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_check_cmd: Option<UiCheckCmdConfig>,
    pub milestones: MilestonesConfig,
}

impl ProjectConfig {
    pub fn new(
        mode: ProjectMode,
        isolation: IsolationMode,
        trust: TrustLevel,
        profile: impl Into<String>,
        subprofile: impl Into<String>,
        target_kind: impl Into<String>,
        target_location: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            project_mode: mode,
            isolation_mode: isolation,
            target: TargetConfig {
                kind: target_kind.into(),
                location: target_location.into(),
                sha256: None,
                trust,
            },
            profile: profile.into(),
            subprofile: subprofile.into(),
            ui_check_cmd: None,
            milestones: MilestonesConfig {
                after_recon: true,
                after_first_slice: true,
                group_boundaries: true,
            },
        }
    }
}
