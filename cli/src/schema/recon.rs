use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TriageResult {
    pub tool: String,
    pub format: String,
    pub arch: String,
    pub subprofile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_or_runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemSummary {
    pub name: String,
    pub summary: String,
    pub entry_points: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrownJewel {
    pub id: String,
    pub name: String,
    pub location: String,
    pub risk: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconReport {
    pub schema_version: u32,
    pub triage: TriageResult,
    pub subsystems: Vec<SubsystemSummary>,
    pub dependencies: Vec<String>,
    pub crown_jewels: Vec<CrownJewel>,
    pub slice_queue: Vec<String>,
    pub completed_at: String,
}
