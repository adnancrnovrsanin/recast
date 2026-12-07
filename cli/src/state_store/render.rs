use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::schema::ledger::{Claim, ClaimStatus, Evidence, Ledger};
use crate::schema::recon::ReconReport;
use crate::schema::slice::{SliceRecord, SliceStatus};

fn slice_status_label(status: SliceStatus) -> &'static str {
    match status {
        SliceStatus::Planned => "planned",
        SliceStatus::Study => "study",
        SliceStatus::Decide => "decide",
        SliceStatus::Build => "build",
        SliceStatus::Check => "check",
        SliceStatus::Verified => "verified",
        SliceStatus::Reopened => "reopened",
    }
}

fn claim_status_label(status: ClaimStatus) -> &'static str {
    match status {
        ClaimStatus::Proven => "proven",
        ClaimStatus::Inferred => "inferred",
        ClaimStatus::Unknown => "unknown",
        ClaimStatus::Waived => "waived",
        ClaimStatus::Refuted => "refuted",
    }
}

pub fn render_recon_md(report: &ReconReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Recon Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Completed at: {}", report.completed_at);
    let _ = writeln!(out);
    let _ = writeln!(out, "## Triage");
    let _ = writeln!(out, "- Tool: {}", report.triage.tool);
    let _ = writeln!(out, "- Format: {}", report.triage.format);
    let _ = writeln!(out, "- Arch: {}", report.triage.arch);
    let _ = writeln!(out, "- Subprofile: {}", report.triage.subprofile);
    if let Some(ref runtime) = report.triage.compiler_or_runtime {
        let _ = writeln!(out, "- Compiler/Runtime: {runtime}");
    }
    if let Some(ref bundle_id) = report.triage.bundle_id {
        let _ = writeln!(out, "- Bundle ID: {bundle_id}");
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Crown Jewels");
    if report.crown_jewels.is_empty() {
        let _ = writeln!(out, "_None recorded._");
    } else {
        for jewel in &report.crown_jewels {
            let _ = writeln!(
                out,
                "- **{}** (`{}`): {} (risk: {})",
                jewel.name, jewel.id, jewel.location, jewel.risk
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Subsystems");
    if report.subsystems.is_empty() {
        let _ = writeln!(out, "_None recorded._");
    } else {
        for sub in &report.subsystems {
            let entry_points = if sub.entry_points.is_empty() {
                "none".to_string()
            } else {
                sub.entry_points.join(", ")
            };
            let _ = writeln!(
                out,
                "- **{}**: {} (entry points: {})",
                sub.name, sub.summary, entry_points
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Dependencies");
    if report.dependencies.is_empty() {
        let _ = writeln!(out, "_None recorded._");
    } else {
        for dep in &report.dependencies {
            let _ = writeln!(out, "- {dep}");
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Slice Queue");
    if report.slice_queue.is_empty() {
        let _ = writeln!(out, "_Empty._");
    } else {
        for (idx, slice_id) in report.slice_queue.iter().enumerate() {
            let _ = writeln!(out, "{}. `{}`", idx + 1, slice_id);
        }
    }

    out
}

pub fn render_ledger_md(ledger: &Ledger, slices: &BTreeMap<String, SliceRecord>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Recast Ledger");
    let _ = writeln!(out);

    let _ = writeln!(out, "## Slices");
    if slices.is_empty() {
        let _ = writeln!(out, "_No slices recorded._");
    } else {
        for slice in slices.values() {
            let deps = if slice.depends_on.is_empty() {
                "none".to_string()
            } else {
                slice.depends_on.join(", ")
            };
            let _ = writeln!(
                out,
                "- `{}` ({}, group `{}`, order {}, status `{}`, checks_locked: {}, depends_on: {})",
                slice.id,
                slice.title,
                slice.group,
                slice.order,
                slice_status_label(slice.status),
                slice.checks_locked,
                deps
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Claims");
    if ledger.claims.is_empty() {
        let _ = writeln!(out, "_No claims recorded._");
    } else {
        let mut sorted_claims: Vec<&Claim> = ledger.claims.iter().collect();
        sorted_claims.sort_by(|a, b| a.id.cmp(&b.id));
        for claim in sorted_claims {
            let slice_list = if claim.slice_ids.is_empty() {
                "none".to_string()
            } else {
                claim.slice_ids.join(", ")
            };
            let ev_list = if claim.evidence_ids.is_empty() {
                "none".to_string()
            } else {
                claim.evidence_ids.join(", ")
            };
            let _ = writeln!(
                out,
                "- `{}` [{}]: {} (slices: {}; evidence: {})",
                claim.id,
                claim_status_label(claim.status),
                claim.statement,
                slice_list,
                ev_list
            );
            if let Some(ref waiver) = claim.waiver {
                let _ = writeln!(
                    out,
                    "  - Waived by `{}` at {}: {}",
                    waiver.approved_by, waiver.at, waiver.reason
                );
            }
            if let Some(ref refutation) = claim.refutation {
                let _ = writeln!(
                    out,
                    "  - Refuted by slice `{}` (evidence `{}`) at {}: {}",
                    refutation.by_slice_id,
                    refutation.evidence_id,
                    refutation.at,
                    refutation.reason
                );
            }
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Evidence");
    if ledger.evidence.is_empty() {
        let _ = writeln!(out, "_No evidence recorded._");
    } else {
        let mut sorted_evidence: Vec<&Evidence> = ledger.evidence.iter().collect();
        sorted_evidence.sort_by(|a, b| a.id.cmp(&b.id));
        for ev in sorted_evidence {
            let _ = writeln!(
                out,
                "- `{}` ({}, `{}` sha256:`{}` at {}): {}",
                ev.id, ev.kind, ev.vault_path, ev.sha256, ev.created_at, ev.summary
            );
        }
    }

    out
}
