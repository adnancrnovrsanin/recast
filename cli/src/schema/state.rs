use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PauseKind {
    Milestone,
    Escalation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResumeStrategy {
    ReopenedFirst,
    FinishActive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRun {
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_slice_id: Option<String>,
    pub phase: String,
    pub started_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseState {
    pub kind: PauseKind,
    pub reason_code: String,
    pub message: String,
    pub affected_slices: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopSessionEntry {
    pub state_hash: String,
    pub block_count: u32,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StopGuardState {
    pub sessions: BTreeMap<String, StopSessionEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeState {
    pub schema_version: u32,
    #[serde(default)]
    pub recon_completed: bool,
    #[serde(default)]
    pub first_slice_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_run: Option<ActiveRun>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<PauseState>,
    pub stop_guard: StopGuardState,
}

impl RuntimeState {
    pub fn initial() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            recon_completed: false,
            first_slice_verified: false,
            active_run: None,
            pause: None,
            stop_guard: StopGuardState::default(),
        }
    }
}
