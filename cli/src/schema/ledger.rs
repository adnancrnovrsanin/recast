use serde::{Deserialize, Serialize};

use super::SCHEMA_VERSION;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimStatus {
    Proven,
    Inferred,
    Unknown,
    Waived,
    Refuted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: String,
    pub vault_path: String,
    pub sha256: String,
    pub summary: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Waiver {
    pub reason: String,
    pub approved_by: String,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refutation {
    pub by_slice_id: String,
    pub evidence_id: String,
    pub reason: String,
    pub at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: String,
    pub statement: String,
    pub status: ClaimStatus,
    pub slice_ids: Vec<String>,
    pub evidence_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiver: Option<Waiver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refutation: Option<Refutation>,
}

impl Claim {
    pub fn new(
        id: impl Into<String>,
        slice_id: impl Into<String>,
        statement: impl Into<String>,
        status: ClaimStatus,
    ) -> Self {
        Self {
            id: id.into(),
            statement: statement.into(),
            status,
            slice_ids: vec![slice_id.into()],
            evidence_ids: Vec::new(),
            waiver: None,
            refutation: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub schema_version: u32,
    pub evidence: Vec<Evidence>,
    pub claims: Vec<Claim>,
}

impl Ledger {
    pub fn empty() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            evidence: Vec::new(),
            claims: Vec::new(),
        }
    }
}
