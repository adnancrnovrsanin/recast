use std::fs;
use std::process::Command;

use recast::schema::component::*;
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::slice::SliceRecord;
use recast::state_store::StateStore;
use serde_json::Value;
use tempfile::TempDir;

fn recast(cwd: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast")).current_dir(cwd).args(args).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}
fn project_json(ws: &std::path::Path) -> Value {
    serde_json::from_str(&fs::read_to_string(ws.join(".recast/project.json")).unwrap()).unwrap()
}

#[test]
fn init_with_source_dir_implies_web_and_persists_sources() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("my shop");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("package.json"), "{}").unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let (c, _, e) = recast(&ws, &["init", "--source-dir", src.to_str().unwrap(), "--target", "http://127.0.0.1:3000", "--json"]);
    assert_eq!(c, 0, "{e}");
    let p = project_json(&ws);
    assert_eq!(p["target"]["kind"], "web");
    assert_eq!(p["target"]["location"], "http://127.0.0.1:3000");
    assert_eq!(p["target"]["sources"]["url"], "http://127.0.0.1:3000");
    let dir = p["target"]["sources"]["source_dirs"][0].as_str().unwrap();
    assert!(dir.ends_with("my shop") && !dir.contains('\\') && !dir.starts_with("//?/"));
    assert_eq!(fs::read_to_string(ws.join(".recast/.gitignore")).unwrap(), "vault/\ncache/\nsecrets.local.env\n");
}

#[test]
fn init_without_target_uses_first_source_as_location() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("api");
    fs::create_dir_all(&src).unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    assert_eq!(recast(&ws, &["init", "--source-dir", src.to_str().unwrap()]).0, 0);
    let p = project_json(&ws);
    assert!(p["target"]["location"].as_str().unwrap().ends_with("/api"));
    assert!(p["target"]["sources"].get("url").is_none());
}

#[test]
fn init_rejects_kind_conflict_missing_dir_and_no_target() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("api");
    fs::create_dir_all(&src).unwrap();
    for (i, args) in [
        vec!["init", "--source-dir", src.to_str().unwrap(), "--kind", "binary"],
        vec!["init", "--source-dir", "Z:/definitely/missing"],
    ].into_iter().enumerate() {
        let ws = tmp.path().join(format!("ws{i}"));
        fs::create_dir_all(&ws).unwrap();
        assert_eq!(recast(&ws, &args).0, 2, "{args:?}");
    }
    let ws = tmp.path().join("ws-none");
    fs::create_dir_all(&ws).unwrap();
    assert_eq!(recast(&ws, &["init"]).0, 1);
}

#[test]
fn init_with_missing_compose_file_fails_with_exit_2() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let missing = tmp.path().join("nope").join("compose.yaml");
    assert_eq!(recast(&ws, &["init", "--compose-file", missing.to_str().unwrap()]).0, 2);
}

#[test]
fn init_with_compose_file_uses_it_as_location_and_stores_sources() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let compose = tmp.path().join("compose.yaml");
    fs::write(&compose, "services: {}\n").unwrap();
    let (c, _, e) = recast(&ws, &["init", "--compose-file", compose.to_str().unwrap()]);
    assert_eq!(c, 0, "{e}");
    let p = project_json(&ws);
    assert_eq!(p["target"]["kind"], "web");
    assert!(p["target"]["location"].as_str().unwrap().ends_with("/compose.yaml"));
    assert!(p["target"]["sources"]["compose_files"][0].as_str().unwrap().ends_with("/compose.yaml"));
}

#[test]
fn stage2_project_json_loads_and_new_fields_stay_absent() {
    let tmp = TempDir::new().unwrap();
    assert_eq!(recast(tmp.path(), &["init", "--target", "app.exe"]).0, 0);
    let p = project_json(tmp.path());
    assert!(p.get("stacks").is_none());
    assert!(p["target"].get("sources").is_none());
    assert_eq!(p["target"]["kind"], "binary");
    assert_eq!(recast(tmp.path(), &["status", "--json"]).0, 0);
}

#[test]
fn stage2_recon_json_loads_unchanged() {
    let tmp = TempDir::new().unwrap();
    let store = StateStore::new(tmp.path());
    store.init_workspace(ProjectConfig::new(ProjectMode::Migration, IsolationMode::LegacyPort, TrustLevel::Prompt, "generic", "generic", "binary", "app.exe")).unwrap();
    let stage2 = r#"{"schema_version":1,"triage":{"tool":"headers","format":"pe64","arch":"x86_64","subprofile":"desktop:native","details":{}},"subsystems":[{"name":"a","summary":"b","entry_points":[]}],"dependencies":[],"crown_jewels":[],"slice_queue":[],"completed_at":"2026-12-08T00:00:00Z"}"#;
    fs::write(tmp.path().join(".recast/recon.json"), stage2).unwrap();
    let r = store.load_recon().unwrap().unwrap();
    assert!(r.components.is_empty() && r.topology.is_empty() && r.coverage.is_empty());
    assert!(r.component_subsystems.is_empty() && r.sensitive_files.is_empty());
    let back = serde_json::to_value(&r).unwrap();
    for k in ["components", "component_subsystems", "topology", "coverage", "sensitive_files"] {
        assert!(back.get(k).is_none(), "{k}");
    }
}

fn sample_record() -> ComponentRecord {
    ComponentRecord {
        id: "api".into(), role: ComponentRole::Api, subprofile: "web:node".into(),
        runtime: RuntimeInfo { language: "javascript".into(), framework: Some("express".into()), version: None, evidence: vec!["package.json".into()] },
        origin: ComponentOrigin { kind: OriginKind::SourceDir, compose_service: None, source_dir: Some("D:/code/api".into()), image_ref: None, image_digest: None, platform: None },
        artifact_root: Some("D:/code/api".into()), entrypoint: vec![], ports: vec![], depends_on: vec![], env_names: vec!["JWT_SECRET".into()],
        volumes: vec![], profiles: vec![], healthcheck: false, datastore: None, notes: vec![],
    }
}

fn web_store(tmp: &TempDir) -> StateStore {
    let store = StateStore::new(tmp.path());
    store.init_workspace(ProjectConfig::new(ProjectMode::Migration, IsolationMode::LegacyPort, TrustLevel::Prompt, "web", "web", "web", "http://x")).unwrap();
    store
}

#[test]
fn components_doc_round_trips_and_rejects_duplicates() {
    let tmp = TempDir::new().unwrap();
    let store = web_store(&tmp);
    assert!(store.load_components().unwrap().is_none());
    let rec = sample_record();
    let doc = ComponentsDoc { schema_version: 1, components: vec![rec.clone()] };
    store.save_components(&doc).unwrap();
    assert_eq!(store.load_components().unwrap().unwrap(), doc);
    let dup = ComponentsDoc { schema_version: 1, components: vec![rec.clone(), rec] };
    assert_eq!(store.save_components(&dup).unwrap_err().exit_code(), 2);
}

#[test]
fn components_doc_rejects_bad_version_and_unsafe_id() {
    let tmp = TempDir::new().unwrap();
    let store = web_store(&tmp);
    let bad_ver = ComponentsDoc { schema_version: 2, components: vec![sample_record()] };
    assert_eq!(store.save_components(&bad_ver).unwrap_err().exit_code(), 2);
    let mut rec = sample_record();
    rec.id = "../evil".into();
    let err = store.save_components(&ComponentsDoc { schema_version: 1, components: vec![rec] }).unwrap_err();
    assert!(matches!(err, recast::error::RecastError::PathTraversal { .. }), "{err:?}");
}

#[test]
fn slice_components_default_empty_and_omitted() {
    let s = SliceRecord::planned("s1", "core", 1, vec![]);
    assert!(s.components.is_empty());
    assert!(serde_json::to_value(&s).unwrap().get("components").is_none());
}

#[test]
fn stack_config_accepts_null_stop_and_defaults() {
    use recast::schema::stack::*;
    let c: StackConfig = serde_json::from_str(r#"{"kind":"command","stop":null,"start":["npm","start"]}"#).unwrap();
    assert!(c.managed && c.reset == ResetStrategy::Recreate && c.wait_timeout_secs == 180);
    assert!(c.stop.is_none());
    assert_eq!(StackSide::Candidate.as_str(), "candidate");
}
