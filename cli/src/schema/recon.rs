use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::component::ComponentRole;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconComponentSummary {
    pub id: String,
    pub role: ComponentRole,
    pub subprofile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub path: String,
    #[serde(default)]
    pub sources: Vec<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ReconComponentSummary>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub component_subsystems: BTreeMap<String, Vec<SubsystemSummary>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology: Vec<TopologyEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<CoverageRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensitive_files: Vec<String>,
    /// Why `coverage` is limited (for example `rea` missing), shown in `recon.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_note: Option<String>,
}
