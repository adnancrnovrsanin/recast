use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use recast::schema::component::{
    ComponentOrigin, ComponentRecord, ComponentRole, ComponentsDoc, OriginKind, RuntimeInfo,
};
use recast::setup_doctor::{run_doctor, run_doctor_components, DoctorReport, ToolProbe, ToolStatus};
use recast::state_store::StateStore;
use serde_json::Value;
use tempfile::TempDir;

struct FakeProbe {
    bins: HashMap<String, String>,
    compose_short: Option<String>,
    daemon: Option<String>,
}

impl FakeProbe {
    fn with(bins: &[(&str, &str)]) -> Self {
        Self {
            bins: bins.iter().map(|(b, v)| (b.to_string(), v.to_string())).collect(),
            compose_short: None,
            daemon: None,
        }
    }
    fn compose_short(mut self, v: &str) -> Self {
        self.compose_short = Some(v.to_string());
        self
    }
    fn daemon(mut self, v: &str) -> Self {
        self.daemon = Some(v.to_string());
        self
    }
}

impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        self.bins.contains_key(bin).then(|| PathBuf::from(bin))
    }
    fn version_output(&self, bin: &str, args: &[&str]) -> Option<String> {
        if bin == "docker" && args.first() == Some(&"compose") {
            assert_eq!(args, ["compose", "version", "--short"]);
            return self.compose_short.clone();
        }
        if bin == "docker" && args.first() == Some(&"info") {
            return self.daemon.clone();
        }
        self.bins.get(bin).cloned()
    }
    fn platform(&self) -> &str {
        "linux"
    }
}

fn tool<'a>(report: &'a DoctorReport, name: &str) -> &'a ToolStatus {
    report.tools.iter().find(|t| t.name == name).unwrap_or_else(|| panic!("no tool {name}"))
}

#[test]
fn web_scopes_parse_and_web_stack_requires_docker_and_compose() {
    let probe = FakeProbe::with(&[("docker", "Docker version 29.0.0"), ("python", "Python 3.13.0")]).compose_short("2.20.0");
    let home = TempDir::new().unwrap();
    let report = run_doctor("web:stack", &probe, home.path()).unwrap();
    let compose = tool(&report, "compose");
    assert!(compose.required && !compose.installed);
    assert!(compose.fix.as_deref().unwrap().contains("2.24.4"));
    assert!(!report.ok);
    for scope in ["web:static", "web:node", "web:python", "web:jvm", "web:dotnet", "web:native", "web:source", "web:datastore", "web:proxy"] {
        assert!(run_doctor(scope, &probe, home.path()).is_ok(), "{scope}");
    }
    let err = run_doctor("web:php", &probe, home.path()).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("web:stack"));
}

#[test]
fn compose_floor_accepts_2_24_4_and_v5() {
    let home = TempDir::new().unwrap();
    for v in ["2.24.4", "v5.8.1"] {
        let probe = FakeProbe::with(&[("docker", "Docker version 29.0.0")]).compose_short(v);
        let r = run_doctor("web:stack", &probe, home.path()).unwrap();
        assert!(tool(&r, "compose").installed, "{v}");
    }
    let probe = FakeProbe::with(&[("docker", "Docker version 29.0.0")]).compose_short("2.24.3");
    assert!(!tool(&run_doctor("web:stack", &probe, home.path()).unwrap(), "compose").installed);
}

#[test]
fn docker_daemon_is_a_separate_never_required_status() {
    let home = TempDir::new().unwrap();
    let down = FakeProbe::with(&[("docker", "Docker version 29.0.0")]).compose_short("2.30.0");
    let r = run_doctor("web:stack", &down, home.path()).unwrap();
    let daemon = tool(&r, "docker_daemon");
    assert!(!daemon.required && !daemon.installed);
    assert!(tool(&r, "docker").installed && tool(&r, "compose").installed);
    let up = FakeProbe::with(&[("docker", "Docker version 29.0.0")]).compose_short("2.30.0").daemon("29.0.0");
    assert!(tool(&run_doctor("web:stack", &up, home.path()).unwrap(), "docker_daemon").installed);
    // an error line from a stopped daemon is not a version
    let err = FakeProbe::with(&[("docker", "Docker version 29.0.0")]).daemon("error during connect: no daemon");
    assert!(!tool(&run_doctor("web:stack", &err, home.path()).unwrap(), "docker_daemon").installed);
}

#[test]
fn all_requires_docker_and_compose_and_web_node_requires_rea_7() {
    let home = TempDir::new().unwrap();
    let probe = FakeProbe::with(&[("python", "Python 3.13.0")]);
    let r = run_doctor("all", &probe, home.path()).unwrap();
    assert!(tool(&r, "docker").required && tool(&r, "compose").required);
    assert!(!tool(&r, "docker_daemon").required);

    let node = |rea: &str| {
        let probe = FakeProbe::with(&[("node", "v22.0.0"), ("rea", rea)]);
        run_doctor("web:node", &probe, home.path()).unwrap()
    };
    let old = node("6.9.0");
    assert!(tool(&old, "rea").required && !tool(&old, "rea").installed);
    assert!(tool(&old, "rea").fix.as_deref().unwrap().contains("7.0.0"));
    assert!(tool(&node("7.0.0"), "rea").installed);
    assert!(tool(&node("rea 7.1.2"), "rea").installed);
    assert!(tool(&node("7.0.0"), "node").required);
}

#[test]
fn catalogs_match_the_brief() {
    let home = TempDir::new().unwrap();
    let probe = FakeProbe::with(&[]);
    let names = |scope: &str, required: bool| -> Vec<String> {
        run_doctor(scope, &probe, home.path())
            .unwrap()
            .tools
            .into_iter()
            .filter(|t| t.required == required)
            .map(|t| t.name)
            .collect()
    };
    assert_eq!(names("web:static", false), ["rea"]);
    assert_eq!(names("web:jvm", false), ["jdk", "cfr"]);
    assert_eq!(names("web:dotnet", false), ["dotnet", "ilspycmd"]);
    assert_eq!(names("web:native", false), ["rea"]);
    assert_eq!(names("web:datastore", false), ["docker", "psql", "mysql"]);
    assert_eq!(names("web:stack", true), ["python", "lucy", "docker", "compose"]);
    assert_eq!(names("web:node", true), ["python", "lucy", "node", "rea"]);
    for scope in ["web:python", "web:source", "web:proxy"] {
        assert_eq!(names(scope, true), ["python", "lucy"], "{scope}");
        assert!(names(scope, false).is_empty(), "{scope}");
    }
}

fn component(id: &str, subprofile: &str, kind: OriginKind) -> ComponentRecord {
    ComponentRecord {
        id: id.to_string(),
        role: ComponentRole::Api,
        subprofile: subprofile.to_string(),
        runtime: RuntimeInfo { language: "java".into(), framework: None, version: None, evidence: vec![] },
        origin: ComponentOrigin { kind, compose_service: None, source_dir: None, image_ref: None, image_digest: None, platform: None },
        artifact_root: None,
        entrypoint: vec![],
        ports: vec![],
        depends_on: vec![],
        env_names: vec![],
        volumes: vec![],
        profiles: vec![],
        healthcheck: false,
        datastore: None,
        notes: vec![],
    }
}

fn recast(ws: &Path, home: &Path, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(ws)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .args(args)
        .output()
        .unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string())
}

#[test]
fn doctor_components_unions_catalogs_by_origin() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let src = tmp.path().join("src");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&src).unwrap();
    let (c, _) = recast(&ws, tmp.path(), &["init", "--source-dir", src.to_str().unwrap()]);
    assert_eq!(c, 0);
    let doc = ComponentsDoc {
        schema_version: 1,
        components: vec![component("api", "web:jvm", OriginKind::Image), component("web", "web:node", OriginKind::SourceDir)],
    };
    StateStore::new(&ws).save_components(&doc).unwrap();
    let (_, out) = recast(&ws, tmp.path(), &["doctor", "--components", "--json"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["profile"], "components");
    let req = |name: &str| -> bool {
        v["tools"].as_array().unwrap().iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("no {name}"))["required"].as_bool().unwrap()
    };
    for name in ["cfr", "jdk", "rea", "node", "docker", "compose"] {
        assert!(req(name), "{name}");
    }
    let names: Vec<&str> = v["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    let mut dedup = names.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(names.len(), dedup.len(), "tools are de-duplicated: {names:?}");
}

#[test]
fn doctor_components_source_only_does_not_require_docker_and_needs_a_workspace() {
    let home = TempDir::new().unwrap();
    let probe = FakeProbe::with(&[]);
    let comps = vec![component("api", "web:jvm", OriginKind::SourceDir)];
    let r = run_doctor_components(&comps, false, &probe, home.path()).unwrap();
    assert!(!tool(&r, "jdk").required && !tool(&r, "cfr").required);
    assert!(r.tools.iter().all(|t| t.name != "docker"));
    let r = run_doctor_components(&comps, true, &probe, home.path()).unwrap();
    assert!(tool(&r, "docker").required && tool(&r, "compose").required);
    let r = run_doctor_components(&[component("c", "web:dotnet", OriginKind::Container)], false, &probe, home.path()).unwrap();
    assert!(tool(&r, "ilspycmd").required);
    let r = run_doctor_components(&[component("c", "web:static", OriginKind::ImageArchive)], false, &probe, home.path()).unwrap();
    assert!(tool(&r, "rea").required);

    let empty = TempDir::new().unwrap();
    let (code, _) = recast(empty.path(), home.path(), &["doctor", "--components", "--json"]);
    assert_eq!(code, 1, "missing workspace is the usual not_found exit");
}
