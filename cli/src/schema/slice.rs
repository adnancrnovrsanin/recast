use serde::{Deserialize, Serialize};

use super::SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SliceStatus {
    Planned,
    Study,
    Decide,
    Build,
    Check,
    Verified,
    Reopened,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DecisionKind {
    Parity,
    Improve,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckKind {
    Parity,
    Regression,
    Ui,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RouteTarget {
    Builder,
    Analyst,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub id: String,
    pub behavior: String,
    pub kind: DecisionKind,
    pub claim_ids: Vec<String>,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Viewport {
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiCheckBlock {
    pub baseline_image: String,
    pub candidate_image: String,
    pub rubric_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<Viewport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSpec {
    pub id: String,
    pub kind: CheckKind,
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_command: Option<Vec<String>>,
    pub fixtures_dir: String,
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui: Option<UiCheckBlock>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRecord {
    pub target: RouteTarget,
    pub reason: String,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SliceRecord {
    pub schema_version: u32,
    pub id: String,
    pub title: String,
    pub group: String,
    pub order: u32,
    pub status: SliceStatus,
    pub depends_on: Vec<String>,
    pub decisions: Vec<Decision>,
    pub checks: Vec<CheckSpec>,
    #[serde(default)]
    pub checks_locked: bool,
    #[serde(default)]
    pub no_target_claim: bool,
    pub consecutive_check_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_route: Option<RouteRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<String>,
}

impl SliceRecord {
    pub fn planned(
        id: impl Into<String>,
        group: impl Into<String>,
        order: u32,
        depends_on: Vec<&str>,
    ) -> Self {
        let id = id.into();
        Self {
            schema_version: SCHEMA_VERSION,
            title: id.clone(),
            id,
            group: group.into(),
            order,
            status: SliceStatus::Planned,
            depends_on: depends_on.into_iter().map(String::from).collect(),
            decisions: Vec::new(),
            checks: Vec::new(),
            checks_locked: false,
            no_target_claim: false,
            consecutive_check_failures: 0,
            last_route: None,
            components: Vec::new(),
        }
    }
}
