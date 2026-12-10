use recast::components::discover::{app_roots, discover_components};
use recast::schema::component::OriginKind;
use recast::schema::project::TargetSources;
use std::path::{Path, PathBuf};

fn ws(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/workspaces").join(name)
}
fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn run_in(dir: &Path, args: &[&str]) -> (i32, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string())
}

#[test]
fn workspace_manifests_enumerate_app_roots() {
    let roots: Vec<String> = app_roots(&ws("npm-mono")).unwrap().iter().map(|p| norm(p)).collect();
    assert!(roots.iter().any(|r| r.ends_with("apps/api")) && roots.iter().any(|r| r.ends_with("apps/web")));
    assert!(!roots.iter().any(|r| r.ends_with("npm-mono")));
    let maven: Vec<String> = app_roots(&ws("maven-multi")).unwrap().iter().map(|p| norm(p)).collect();
    assert!(maven.iter().any(|r| r.ends_with("maven-multi/orders")));
}

#[test]
fn missing_source_dir_yields_no_app_roots() {
    assert!(app_roots(&ws("does-not-exist")).unwrap().is_empty());
}

#[test]
fn several_source_dirs_merge_into_sorted_components() {
    let sources = TargetSources {
        source_dirs: vec![norm(&ws("split/frontend")), norm(&ws("split/backend"))],
        ..Default::default()
    };
    let comps = discover_components(&sources, None).unwrap();
    let ids: Vec<&str> = comps.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["backend", "frontend"]);
    assert_eq!(comps[1].subprofile, "web:node");
    assert_eq!(comps[0].subprofile, "web:native");
    assert!(comps.iter().all(|c| c.origin.kind == OriginKind::SourceDir));
}

#[test]
fn compose_discovery_keeps_names_only_and_maps_build_contexts() {
    use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use recast::docker_io::DockerCli;
    struct One(String);
    impl CommandRunner for One {
        fn run(&self, _r: &CommandRequest) -> recast::error::Result<CommandOutput> {
            Ok(CommandOutput { exit_code: 0, stdout: self.0.clone(), stderr: String::new() })
        }
    }
    let fixture = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/compose/config-shop.json"),
    )
    .unwrap();
    let runner = One(fixture);
    let docker = DockerCli::new(&runner, None, std::env::temp_dir());
    let sources = TargetSources {
        compose_files: vec!["D:/code/my shop/compose.yaml".into()],
        source_dirs: vec!["D:/code/my shop".into()],
        ..Default::default()
    };
    let comps = discover_components(&sources, Some(&docker)).unwrap();
    let text = serde_json::to_string(&comps).unwrap();
    assert!(!text.contains("SENTINEL_9F3A"));
    let api = comps.iter().find(|c| c.id == "api").unwrap();
    assert_eq!(api.origin.kind, OriginKind::ComposeBuild);
    assert_eq!(api.artifact_root.as_deref(), Some("D:/code/my shop/api"));
    let db = comps.iter().find(|c| c.id == "db").unwrap();
    assert_eq!(db.subprofile, "web:datastore");
    let web = comps.iter().find(|c| c.id == "web").unwrap();
    assert_eq!(web.origin.kind, OriginKind::Image);
    assert!(web.artifact_root.is_none());
    assert_eq!(web.depends_on, ["api"]);
    assert_eq!(web.ports[0].published, Some(8080));
}

#[test]
fn component_cli_discover_list_set_and_triage_preview() {
    let tmp = tempfile::TempDir::new().unwrap();
    let run = |args: &[&str]| run_in(tmp.path(), args);
    let front = norm(&ws("split/frontend"));
    assert_eq!(run(&["init", "--source-dir", &front]).0, 0);
    let (c, out) = run(&["recon", "--triage-only", "--json"]);
    assert_eq!(c, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["components_preview"][0]["id"], "frontend");
    assert!(!tmp.path().join(".recast/components.json").exists());
    assert_eq!(run(&["component", "discover"]).0, 0);
    let (c, listed) = run(&["component", "list", "--json"]);
    assert_eq!(c, 0);
    assert!(listed.contains("frontend"));
    assert_eq!(run(&["component", "set", "frontend", "--role", "frontend", "--subprofile", "web:static"]).0, 0);
    assert_eq!(run(&["component", "set", "frontend", "--subprofile", "desktop:java"]).0, 2);
    let (_, shown) = run(&["component", "show", "frontend", "--json"]);
    assert!(shown.contains("web:static"));
}

#[test]
fn component_set_sqlite_path_marks_a_datastore() {
    let tmp = tempfile::TempDir::new().unwrap();
    let run = |args: &[&str]| run_in(tmp.path(), args);
    let back = norm(&ws("split/backend"));
    assert_eq!(run(&["init", "--source-dir", &back]).0, 0);
    assert_eq!(run(&["component", "discover"]).0, 0);
    assert_eq!(run(&["component", "set", "backend", "--sqlite-path", "data/app.db"]).0, 0);
    let (_, shown) = run(&["component", "show", "backend", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(v["component"]["role"], "datastore");
    assert_eq!(v["component"]["subprofile"], "web:datastore");
    assert_eq!(v["component"]["datastore"]["engine"], "sqlite");
    assert_eq!(v["component"]["datastore"]["path"], "data/app.db");
}

#[test]
fn component_set_datastore_engine_marks_a_datastore() {
    let tmp = tempfile::TempDir::new().unwrap();
    let run = |args: &[&str]| run_in(tmp.path(), args);
    let back = norm(&ws("split/backend"));
    assert_eq!(run(&["init", "--source-dir", &back]).0, 0);
    assert_eq!(run(&["component", "discover"]).0, 0);
    assert_eq!(run(&["component", "set", "backend", "--datastore-engine", "Postgres"]).0, 0);
    let (_, shown) = run(&["component", "show", "backend", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(v["component"]["role"], "datastore");
    assert_eq!(v["component"]["subprofile"], "web:datastore");
    assert_eq!(v["component"]["datastore"]["engine"], "postgres");
    assert_eq!(
        run(&["component", "set", "backend", "--datastore-engine", "postgres", "--sqlite-path", "a.db"]).0,
        2
    );
}

#[test]
fn rediscovery_keeps_component_set_edits() {
    let tmp = tempfile::TempDir::new().unwrap();
    let run = |args: &[&str]| run_in(tmp.path(), args);
    let front = norm(&ws("split/frontend"));
    assert_eq!(run(&["init", "--source-dir", &front]).0, 0);
    assert_eq!(run(&["component", "discover"]).0, 0);
    assert_eq!(run(&["component", "set", "frontend", "--role", "worker"]).0, 0);
    assert_eq!(run(&["component", "discover"]).0, 0);
    let (_, shown) = run(&["component", "show", "frontend", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(v["component"]["role"], "worker");
}

#[test]
fn triage_preview_failure_keeps_triage_and_reports_error() {
    let tmp = tempfile::TempDir::new().unwrap();
    let compose = tmp.path().join("compose.yaml");
    std::fs::write(&compose, "services: [not: valid
").unwrap();
    let run = |args: &[&str]| run_in(tmp.path(), args);
    let compose_arg = norm(&compose);
    assert_eq!(run(&["init", "--compose-file", &compose_arg]).0, 0);
    let (c, out) = run(&["recon", "--triage-only", "--json"]);
    assert_eq!(c, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v.get("triage").is_some() && v.get("binding").is_some());
    assert!(v.get("components_preview").is_none());
    let code = v["components_preview_error"]["code"].as_str().unwrap();
    assert!(code == "compose_invalid" || code == "docker_unavailable", "{code}");
    assert!(v["components_preview_error"]["message"].is_string());
}
