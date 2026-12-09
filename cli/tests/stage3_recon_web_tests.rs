use recast::components::coverage::{build_coverage, normalize_path_template, sensitive_files};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn ws(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/workspaces").join(name)
}

fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn run_in(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

/// A workspace initialized over the split frontend and backend sources, with one recorded Exchange.
fn split_workspace() -> tempfile::TempDir {
    let tmp = tempfile::TempDir::new().unwrap();
    let front = norm(&ws("split/frontend"));
    let back = norm(&ws("split/backend"));
    let (code, _, err) = run_in(tmp.path(), &["init", "--source-dir", &front, "--source-dir", &back]);
    assert_eq!(code, 0, "{err}");
    let pool = tmp.path().join(".recast/exchanges");
    std::fs::create_dir_all(&pool).unwrap();
    std::fs::write(
        pool.join("s.json"),
        r#"{"schema_version":1,"exchanges":[{"id":"orders","request":{"method":"GET","path":"/api/orders"},"expect":{"status":200}}]}"#,
    )
    .unwrap();
    // Sibling reports in the same directory are not Exchange files.
    std::fs::write(pool.join("s.probe.json"), r#"{"runs":2,"volatile":[]}"#).unwrap();
    tmp
}

#[test]
fn path_templates_normalize() {
    assert_eq!(normalize_path_template("/orders/123?x=1"), "/orders/{}");
    assert_eq!(normalize_path_template("/orders/{id}/"), "/orders/{}");
    assert_eq!(normalize_path_template("/u/9f1c2a3b-0000-4000-8000-000000000001"), "/u/{}");
    assert_eq!(normalize_path_template("/blob/0123456789abcdef"), "/blob/{}");
    assert_eq!(normalize_path_template("/blob/0123456789abcde"), "/blob/0123456789abcde");
    assert_eq!(normalize_path_template("/"), "/");
}

#[test]
fn coverage_merges_sources_and_flags_unrecorded() {
    let rows = build_coverage(
        &[(Some("GET".into()), "/orders".into()), (Some("GET".into()), "/orders/{id}".into())],
        &[(None, "/orders".into()), (None, "/products".into())],
        &[("GET".into(), "/orders".into())],
    );
    let get_orders = rows.iter().find(|r| r.path == "/orders" && r.method.as_deref() == Some("GET")).unwrap();
    assert_eq!(get_orders.sources, ["contract", "frontend", "observed"]);
    assert!(rows.iter().any(|r| r.path == "/orders/{}" && !r.sources.contains(&"observed".to_string())));
    assert!(rows.iter().any(|r| r.path == "/products" && r.sources == ["frontend"]));
    // A method-less frontend row folds into the method rows; it leaves no row of its own.
    assert_eq!(rows.iter().filter(|r| r.path == "/orders").count(), 1);
    let order: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(order, ["/orders", "/orders/{}", "/products"]);
}

#[test]
fn web_recon_commits_components_and_renders_sections() {
    let tmp = split_workspace();
    std::fs::write(
        tmp.path().join("draft.json"),
        r#"{"schema_version":1,"slices":[{"id":"orders","components":["frontend","backend"]}]}"#,
    )
    .unwrap();
    let (code, out, err) = run_in(tmp.path(), &["recon", "--input", "draft.json", "--skip-bridges", "--json"]);
    assert_eq!(code, 0, "{out}{err}");

    let comps: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/components.json")).unwrap()).unwrap();
    assert_eq!(comps["components"].as_array().unwrap().len(), 2);

    let slice: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/slices/orders/slice.json")).unwrap())
            .unwrap();
    assert_eq!(slice["components"], serde_json::json!(["frontend", "backend"]));

    let md = std::fs::read_to_string(tmp.path().join(".recast/recon.md")).unwrap();
    assert!(md.contains("## Components"), "{md}");
    assert!(md.contains("## Coverage"), "{md}");
    assert!(md.contains("/api/orders"), "{md}");

    let recon: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/recon.json")).unwrap()).unwrap();
    let rows = recon["coverage"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|r| r["method"] == "GET" && r["path"] == "/api/orders" && r["sources"] == serde_json::json!(["observed"])));
    assert_eq!(recon["components"].as_array().unwrap().len(), 2);
    // `--skip-bridges` skips the per-Component probes.
    assert!(recon.get("component_subsystems").is_none());
}

#[test]
fn draft_with_unknown_component_is_rejected() {
    let tmp = split_workspace();
    std::fs::write(
        tmp.path().join("draft.json"),
        r#"{"schema_version":1,"slices":[{"id":"orders","components":["frontend","ghost"]}]}"#,
    )
    .unwrap();
    let (code, out, err) = run_in(tmp.path(), &["recon", "--input", "draft.json", "--skip-bridges", "--json"]);
    assert_eq!(code, 2, "{out}{err}");
    let text = format!("{out}{err}");
    assert!(text.contains("ghost"), "{text}");
    assert!(text.contains("schema_invalid"), "{text}");
    let state: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/state.json")).unwrap()).unwrap();
    assert_eq!(state["recon_completed"], false);
}

#[test]
fn recon_without_rea_notes_the_coverage_limit() {
    let tmp = split_workspace();
    let empty_path = tempfile::TempDir::new().unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(tmp.path())
        .env("PATH", empty_path.path())
        .args(["recon", "--json"])
        .output()
        .unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(0), "{text}");
    let md = std::fs::read_to_string(tmp.path().join(".recast/recon.md")).unwrap();
    assert!(md.contains("coverage limited: rea not available"), "{md}");
    let recon: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/recon.json")).unwrap()).unwrap();
    assert!(recon["coverage"].as_array().unwrap().iter().any(|r| r["path"] == "/api/orders"));
    assert!(recon["component_subsystems"].get("frontend").is_some(), "{recon}");
    assert!(recon["component_subsystems"].get("backend").is_some(), "{recon}");
}

#[test]
fn sensitive_file_patterns() {
    let found = sensitive_files(&[
        "app/.env".into(),
        "certs/server.KEY".into(),
        "src/main.rs".into(),
        "deploy/id_rsa".into(),
        "config/db-credentials.json".into(),
    ]);
    assert_eq!(found, ["app/.env", "certs/server.KEY", "deploy/id_rsa", "config/db-credentials.json"]);
    let more = sensitive_files(&[
        "a/prod.env".into(),
        "k/ca.pem".into(),
        "k/store.P12".into(),
        "x/MySecret.txt".into(),
        "docs/secrets/readme.md".into(),
    ]);
    assert_eq!(more, ["a/prod.env", "k/ca.pem", "k/store.P12", "x/MySecret.txt"]);
}

fn recon_dependencies(draft: &str) -> Vec<String> {
    let tmp = split_workspace();
    std::fs::write(tmp.path().join("draft.json"), draft).unwrap();
    let empty_path = tempfile::TempDir::new().unwrap();
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(tmp.path())
        .env("PATH", empty_path.path())
        .args(["recon", "--input", "draft.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let recon: Value =
        serde_json::from_str(&std::fs::read_to_string(tmp.path().join(".recast/recon.json")).unwrap()).unwrap();
    recon["dependencies"].as_array().unwrap().iter().map(|d| d.as_str().unwrap().to_string()).collect()
}

#[test]
fn probed_component_dependencies_fill_in_when_the_draft_has_none() {
    let deps = recon_dependencies(r#"{"schema_version":1}"#);
    assert!(deps.contains(&"next".to_string()), "{deps:?}");
}

#[test]
fn draft_dependencies_win_over_probed_component_dependencies() {
    let deps = recon_dependencies(r#"{"schema_version":1,"dependencies":["only-this"]}"#);
    assert_eq!(deps, ["only-this"]);
}
