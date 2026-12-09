use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;
use recast::error::RecastError;
use recast::schema::ledger::{Claim, ClaimStatus, Evidence};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::recon::{CrownJewel, ReconReport, SubsystemSummary, TriageResult};
use recast::schema::slice::SliceRecord;
use recast::schema::study::{StudyRecord, StudyStatus};
use recast::schema::SCHEMA_VERSION;
use recast::state_store::StateStore;

fn sample_project() -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::Prompt,
        "desktop", "desktop:native", "binary", "/tmp/app.exe",
    )
}

#[test]
fn init_atomic_mutation_vault_ingest_and_deterministic_markdown() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::new(dir.path());
    assert!(!store.exists());
    store.init_workspace(sample_project()).unwrap();
    assert!(store.exists());
    assert_eq!(store.init_workspace(sample_project()).unwrap_err().exit_code(), 1);

    let (vault_rel, digest) = store.ingest_vault_bytes("ghidra", "fn.c", b"int f(){return 7;}").unwrap();
    assert!(vault_rel.starts_with(".recast/vault/ghidra/"));
    assert_eq!(digest.len(), 64);

    store.mutate_atomically(|snap| {
        snap.ledger.evidence.push(Evidence {
            id: "ev-1".into(), kind: "decompile".into(), vault_path: vault_rel.clone(),
            sha256: digest.clone(), summary: "returns 7".into(), created_at: "2026-12-08T00:00:00Z".into(),
        });
        snap.ledger.claims.push(Claim::new("cl-2", "s1", "second", ClaimStatus::Unknown));
        snap.ledger.claims.push(Claim::new("cl-1", "s1", "first", ClaimStatus::Proven));
        snap.recon = Some(ReconReport {
            schema_version: SCHEMA_VERSION,
            triage: TriageResult { tool: "headers".into(), format: "pe64".into(), arch: "x86_64".into(), subprofile: "desktop:native".into(), compiler_or_runtime: None, bundle_id: None, details: serde_json::json!({}) },
            subsystems: vec![SubsystemSummary { name: "crypto".into(), summary: "PPK".into(), entry_points: vec!["0x401000".into()] }],
            dependencies: vec!["bcrypt.dll".into()],
            crown_jewels: vec![CrownJewel { id: "cj-1".into(), name: "PPK v3".into(), location: "0x401000".into(), risk: "high".into() }],
            slice_queue: vec!["s1".into()], completed_at: "2026-12-08T00:00:00Z".into(),
            components: vec![], component_subsystems: Default::default(), topology: vec![], coverage: vec![], sensitive_files: vec![], coverage_note: None,
        });
        Ok(())
    }).unwrap();

    let md1 = fs::read_to_string(store.recast_dir().join("ledger.md")).unwrap();
    let recon_md = fs::read_to_string(store.recast_dir().join("recon.md")).unwrap();
    assert!(md1.find("cl-1").unwrap() < md1.find("cl-2").unwrap());
    assert!(recon_md.contains("PPK v3"));
    store.mutate_atomically(|_| Ok(())).unwrap();
    assert_eq!(md1, fs::read_to_string(store.recast_dir().join("ledger.md")).unwrap());
}

#[test]
fn rejects_unsupported_schema_version_and_path_traversal() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::new(dir.path());
    store.init_workspace(sample_project()).unwrap();

    for bad in ["../escape", "a/b", r"a\b", "C:\\abs", ""] {
        let err = store.slice_dir(bad).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(err, RecastError::PathTraversal { .. }));
    }
    assert_eq!(store.validate_vault_path(".recast/vault/../../secret.txt").unwrap_err().exit_code(), 2);

    let p = store.recast_dir().join("project.json");
    fs::write(&p, fs::read_to_string(&p).unwrap().replace("\"schema_version\": 1", "\"schema_version\": 99")).unwrap();
    assert!(matches!(store.load_project().unwrap_err(), RecastError::SchemaInvalid { .. }));
}

#[test]
fn study_record_persists_without_touching_active_run() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::new(dir.path());
    store.init_workspace(sample_project()).unwrap();
    let study = StudyRecord {
        schema_version: SCHEMA_VERSION, id: "st-1".into(), target: "foo.dll".into(),
        status: StudyStatus::Active, evidence_ids: vec![], summary: "check".into(),
        started_at: "2026-12-08T00:00:00Z".into(), finished_at: None,
    };
    store.save_study(&study).unwrap();
    assert_eq!(store.load_study("st-1").unwrap().status, StudyStatus::Active);
    assert!(store.load_state().unwrap().active_run.is_none());
}

#[test]
fn load_all_slices_and_studies_roundtrip_and_reject_corrupt_json() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::new(dir.path());
    store.init_workspace(sample_project()).unwrap();

    store
        .mutate_atomically(|snap| {
            snap.slices.insert("s2".into(), SliceRecord::planned("s2", "g1", 2, vec!["s1"]));
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "g1", 1, vec![]));
            Ok(())
        })
        .unwrap();

    let loaded_slices = store.load_all_slices().unwrap();
    let keys: Vec<&str> = loaded_slices.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["s1", "s2"]);
    assert_eq!(store.load_slice("s1").unwrap().title, "s1");

    let study_b = StudyRecord {
        schema_version: SCHEMA_VERSION,
        id: "st-2".into(),
        target: "b.dll".into(),
        status: StudyStatus::Finished,
        evidence_ids: vec![],
        summary: "done".into(),
        started_at: "2026-12-08T00:00:00Z".into(),
        finished_at: Some("2026-12-08T00:05:00Z".into()),
    };
    let study_a = StudyRecord {
        schema_version: SCHEMA_VERSION,
        id: "st-1".into(),
        target: "a.dll".into(),
        status: StudyStatus::Active,
        evidence_ids: vec![],
        summary: "active".into(),
        started_at: "2026-12-08T00:00:00Z".into(),
        finished_at: None,
    };
    store.save_study(&study_b).unwrap();
    store.save_study(&study_a).unwrap();

    let studies = store.load_all_studies().unwrap();
    let study_keys: Vec<&str> = studies.keys().map(String::as_str).collect();
    assert_eq!(study_keys, vec!["st-1", "st-2"]);

    fs::write(store.recast_dir().join("state.json"), "{not valid json").unwrap();
    let err = store.load_state().unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(matches!(err, RecastError::SchemaInvalid { .. }));
}

#[test]
fn validate_vault_path_accepts_ingested_and_rejects_traversal_variants() {
    let dir = TempDir::new().unwrap();
    let store = StateStore::new(dir.path());
    store.init_workspace(sample_project()).unwrap();

    let (vault_rel, _) = store.ingest_vault_bytes("frida", "trace log.json", b"{}").unwrap();
    let resolved = store.validate_vault_path(&vault_rel).unwrap();
    assert!(resolved.starts_with(store.vault_dir()));
    assert!(resolved.is_file());

    for bad in [
        "",
        "/etc/passwd",
        r"C:\secret.txt",
        r".recast\vault\frida\x.json",
        ".recast/other/x.json",
        ".recast/vault/..",
        ".recast/vault/frida/../secret.json",
    ] {
        let err = store.validate_vault_path(bad).unwrap_err();
        assert_eq!(err.exit_code(), 2, "expected exit 2 for {bad}");
        assert!(matches!(err, RecastError::PathTraversal { .. }));
    }
}

#[test]
fn license_and_notice_are_present_apache_2() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let license = fs::read_to_string(repo_root.join("LICENSE")).unwrap();
    let notice = fs::read_to_string(repo_root.join("NOTICE")).unwrap();
    assert!(license.contains("Apache License"));
    assert!(license.contains("Version 2.0, January 2004"));
    assert!(notice.contains("Apache License, Version 2.0"));
}
