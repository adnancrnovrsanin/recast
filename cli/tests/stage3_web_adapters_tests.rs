use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use recast::schema::component::{
    ComponentOrigin, ComponentRecord, ComponentRole, ComponentsDoc, OriginKind, RuntimeInfo,
};
use recast::state_store::StateStore;
use serde_json::Value;
use tempfile::TempDir;

struct Ws {
    _tmp: TempDir,
    ws: PathBuf,
    root: PathBuf,
}

fn recast_env(ws: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_recast"));
    cmd.current_dir(ws).args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let o = cmd.output().unwrap();
    (
        o.status.code().unwrap(),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

fn recast(ws: &Path, args: &[&str]) -> (i32, String, String) {
    recast_env(ws, args, &[])
}

fn component(id: &str, subprofile: &str, kind: OriginKind, root: Option<&Path>) -> ComponentRecord {
    ComponentRecord {
        id: id.to_string(),
        role: ComponentRole::Api,
        subprofile: subprofile.to_string(),
        runtime: RuntimeInfo { language: "javascript".into(), framework: None, version: None, evidence: vec![] },
        origin: ComponentOrigin {
            kind,
            compose_service: None,
            source_dir: None,
            image_ref: None,
            image_digest: None,
            platform: None,
        },
        artifact_root: root.map(|r| r.to_string_lossy().replace('\\', "/")),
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

fn web_workspace_with_component(id: &str, subprofile: &str) -> Ws {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let root = tmp.path().join("src");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&root).unwrap();
    let (c, _, e) = recast(&ws, &["init", "--source-dir", root.to_str().unwrap()]);
    assert_eq!(c, 0, "{e}");
    let doc = ComponentsDoc {
        schema_version: 1,
        components: vec![component(id, subprofile, OriginKind::SourceDir, Some(&root))],
    };
    StateStore::new(&ws).save_components(&doc).unwrap();
    Ws { _tmp: tmp, ws, root }
}

fn tool(ws: &Path, adapter: &str, action: &str, params: &str) -> (i32, Value) {
    let (c, out, _) = recast(ws, &["tool", adapter, action, "--params", params, "--json"]);
    (c, serde_json::from_str(&out).unwrap_or(Value::Null))
}

#[test]
fn nine_web_keys_are_registered_with_shared_actions() {
    let reg = recast::profile_registry::ProfileRegistry::default_registry();
    for key in ["web:static", "web:node", "web:python", "web:jvm", "web:dotnet", "web:native", "web:source", "web:datastore", "web:proxy"] {
        let actions = reg.require(key).unwrap().supported_actions();
        for a in ["source_inventory", "source_read", "api_contract_inspect"] {
            assert!(actions.contains(&a), "{key} {a}");
        }
    }
    assert!(reg.require("web:node").unwrap().supported_actions().contains(&"rea_js_analyze"));
    assert!(reg.require("web:node").unwrap().supported_actions().contains(&"rea_endpoints_compare"));
    assert!(reg.require("web:python").unwrap().supported_actions().contains(&"python_inventory"));
    assert!(reg.require("web:jvm").unwrap().supported_actions().contains(&"build_inventory"));
}

#[test]
fn source_read_stays_inside_component_root_and_stores_excerpt() {
    let t = web_workspace_with_component("api", "web:node");
    fs::write(t.root.join("server.js"), "line1\nline2\nline3\n").unwrap();
    let (c, out, _) = recast(
        &t.ws,
        &["tool", "web:node", "source_read", "--params", r#"{"component":"api","path":"server.js","start_line":2,"max_lines":1}"#, "--json"],
    );
    assert_eq!(c, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["result"]["text"], "line2\n");
    assert_eq!(v["result"]["end_line"], 2);
    assert!(v["result"]["vault_artifacts"][0]["vault_path"].as_str().unwrap().starts_with(".recast/vault/source/"));
    let (c, _, _) = recast(
        &t.ws,
        &["tool", "web:node", "source_read", "--params", r#"{"component":"api","path":"../outside.txt"}"#],
    );
    assert_eq!(c, 2);
}

#[test]
fn source_read_of_a_nested_path_stores_a_flattened_vault_file() {
    let t = web_workspace_with_component("api", "web:node");
    fs::create_dir_all(t.root.join("src/orders")).unwrap();
    fs::write(t.root.join("src/orders/service.ts"), "export const a = 1;\n").unwrap();
    let (c, v) = tool(&t.ws, "web:node", "source_read", r#"{"component":"api","path":"src/orders/service.ts"}"#);
    assert_eq!(c, 0);
    assert_eq!(v["result"]["path"], "src/orders/service.ts");
    let vault_path = v["result"]["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(vault_path.ends_with("api-src_orders_service.ts-L1-1.txt"), "{vault_path}");
    assert_eq!(fs::read_to_string(t.ws.join(vault_path)).unwrap(), "export const a = 1;\n");
}

#[test]
fn component_param_mismatch_and_missing_root_are_errors() {
    let t = web_workspace_with_component("api", "web:node");
    assert_eq!(recast(&t.ws, &["tool", "web:jvm", "source_inventory", "--params", r#"{"component":"api"}"#]).0, 2);
    assert_eq!(recast(&t.ws, &["tool", "web:node", "source_inventory", "--params", r#"{"component":"nope"}"#]).0, 1);
    StateStore::new(&t.ws)
        .save_components(&ComponentsDoc {
            schema_version: 1,
            components: vec![component("api", "web:node", OriginKind::Image, None)],
        })
        .unwrap();
    let (c, _, e) = recast(&t.ws, &["tool", "web:node", "source_inventory", "--params", r#"{"component":"api"}"#]);
    assert_eq!(c, 2);
    assert!(e.contains("no artifact root"), "{e}");
}

#[test]
fn omitted_component_resolves_the_only_match_and_unknown_actions_list_supported() {
    let t = web_workspace_with_component("api", "web:node");
    fs::write(t.root.join("a.txt"), "x").unwrap();
    let (c, v) = tool(&t.ws, "web:node", "source_inventory", "{}");
    assert_eq!(c, 0);
    assert_eq!(v["result"]["count"], 1);
    let (c, _, e) = recast(&t.ws, &["tool", "web:node", "bogus", "--params", "{}"]);
    assert_eq!(c, 2);
    assert!(e.contains("source_inventory") && e.contains("package_inventory"), "{e}");
    let (c, _, _) = recast(&t.ws, &["tool", "web:node", "api_contract_inspect", "--params", "{}"]);
    assert_eq!(c, 1, "no contract file under the root");
}

#[test]
fn source_origin_runtime_inventories_return_manifest_entries() {
    let t = web_workspace_with_component("api", "web:node");
    fs::write(
        t.root.join("package.json"),
        r#"{"name":"shop","version":"1.2.3","dependencies":{"express":"4.18.0"},"scripts":{"start":"node server.js"}}"#,
    )
    .unwrap();
    let (c, v) = tool(&t.ws, "web:node", "package_inventory", r#"{"component":"api"}"#);
    assert_eq!(c, 0);
    assert_eq!(v["result"]["name"], "shop");
    assert_eq!(v["result"]["dependencies"]["express"], "4.18.0");
    assert_eq!(v["result"]["scripts"]["start"], "node server.js");

    let j = web_workspace_with_component("orders", "web:jvm");
    fs::write(
        j.root.join("pom.xml"),
        "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency></dependencies></project>",
    )
    .unwrap();
    let (c, v) = tool(&j.ws, "web:jvm", "build_inventory", r#"{"component":"orders"}"#);
    assert_eq!(c, 0);
    assert_eq!(v["result"]["dependencies"][0]["name"], "org.springframework.boot:spring-boot-starter-web");
    assert_eq!(v["result"]["dependencies"][0]["version"], "3.2.0");
}

#[test]
fn acquire_records_source_inventory_evidence() {
    let t = web_workspace_with_component("api", "web:node");
    fs::write(t.root.join("package.json"), "{}").unwrap();
    let (c, out, e) = recast(&t.ws, &["component", "acquire", "api", "--json"]);
    assert_eq!(c, 0, "{e}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    let ledger: Value = serde_json::from_str(&fs::read_to_string(t.ws.join(".recast/ledger.json")).unwrap()).unwrap();
    let ev = ledger["evidence"].as_array().unwrap().iter().find(|e| e["id"] == v["evidence_id"]).unwrap().clone();
    assert_eq!(ev["kind"], "source_inventory");
    let stored: Value = serde_json::from_str(&fs::read_to_string(t.ws.join(ev["vault_path"].as_str().unwrap())).unwrap()).unwrap();
    assert_eq!(stored["component"], "api");
    assert_eq!(stored["files"][0]["path"], "package.json");
    assert!(stored.get("git_commit").is_some() && stored.get("dirty").is_some());
}

#[test]
fn acquire_refuses_image_origins_until_phase_b() {
    let t = web_workspace_with_component("api", "web:node");
    StateStore::new(&t.ws)
        .save_components(&ComponentsDoc {
            schema_version: 1,
            components: vec![component("api", "web:node", OriginKind::Image, None)],
        })
        .unwrap();
    let (c, _, e) = recast(&t.ws, &["component", "acquire", "api"]);
    assert_eq!(c, 1);
    assert!(e.contains("Phase B"), "{e}");
}

#[test]
fn web_recon_probe_skips_cdp_without_url() {
    let a = TempDir::new().unwrap();
    let src_a = a.path().join("src");
    fs::create_dir_all(&src_a).unwrap();
    assert_eq!(recast(a.path(), &["init", "--source-dir", src_a.to_str().unwrap()]).0, 0);
    let (c, _, e) = recast(a.path(), &["recon", "--skip-bridges", "--json"]);
    assert_eq!(c, 0, "{e}");

    // `cmd_recon` refuses a second run, so the bridges-on assertion uses its own workspace.
    let b = TempDir::new().unwrap();
    let src_b = b.path().join("src");
    fs::create_dir_all(&src_b).unwrap();
    assert_eq!(recast(b.path(), &["init", "--source-dir", src_b.to_str().unwrap()]).0, 0);
    let missing = b.path().join("no-such-python");
    let (c, _, e) = recast_env(b.path(), &["recon", "--json"], &[("RECAST_PYTHON", missing.to_str().unwrap())]);
    assert_eq!(c, 0, "{e}");
}

#[test]
fn workspace_nested_in_the_source_root_is_not_exposed() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    assert_eq!(recast(dir, &["init", "--source-dir", dir.to_str().unwrap()]).0, 0);
    StateStore::new(dir)
        .save_components(&ComponentsDoc {
            schema_version: 1,
            components: vec![component("api", "web:node", OriginKind::SourceDir, Some(dir))],
        })
        .unwrap();
    fs::write(dir.join("app.js"), "x").unwrap();
    fs::write(dir.join(".recast/secrets.local.env"), "TOKEN=SENTINEL_9F3A\n").unwrap();
    let (c, _, _) = recast(
        dir,
        &["tool", "web:node", "source_read", "--params", r#"{"component":"api","path":".recast/secrets.local.env"}"#],
    );
    assert_eq!(c, 2);
    let (c, v) = tool(dir, "web:node", "source_inventory", r#"{"component":"api"}"#);
    assert_eq!(c, 0);
    let paths: Vec<&str> = v["result"]["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
    assert!(!paths.iter().any(|p| p.starts_with(".recast")), "{paths:?}");
    assert!(paths.contains(&"app.js"));
}

#[test]
fn acquire_runs_git_without_fsmonitor_or_index_locks() {
    use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
    use std::sync::Mutex;
    struct Rec(Mutex<Vec<Vec<String>>>);
    impl CommandRunner for Rec {
        fn run(&self, req: &CommandRequest) -> recast::error::Result<CommandOutput> {
            assert_eq!(req.program, "git");
            self.0.lock().unwrap().push(req.args.clone());
            Ok(CommandOutput { exit_code: 0, stdout: "abc123\n".into(), stderr: String::new() })
        }
    }
    let t = web_workspace_with_component("api", "web:node");
    let rec = Rec(Mutex::new(Vec::new()));
    recast::cli::components::cmd_acquire_with_runner(&StateStore::new(&t.ws), "api", &rec).unwrap();
    let calls = rec.0.lock().unwrap();
    assert_eq!(calls.len(), 2);
    for call in calls.iter() {
        assert_eq!(&call[..4], ["-c", "core.fsmonitor=false", "--no-optional-locks", "-C"]);
    }
    assert_eq!(calls[0][5..], ["rev-parse", "HEAD"]);
    assert_eq!(calls[1][5..], ["status", "--porcelain"]);
}

#[test]
fn evidence_add_validates_arguments_before_reading_the_file() {
    let tmp = TempDir::new().unwrap();
    assert_eq!(recast(tmp.path(), &["init", "--target", "x"]).0, 0);
    let (c, _, e) = recast(
        tmp.path(),
        &["evidence", "add", "--kind", "", "--summary", "s", "--file", "missing.txt"],
    );
    assert_eq!(c, 1, "{e}");
}

#[test]
fn web_component_probe_tools_uses_subprofile_catalog_and_rea_floor() {
    use recast::profile_registry::ProfileRegistry;
    use recast::setup_doctor::ToolProbe;

    struct FakeProbe {
        rea_version: &'static str,
    }
    impl ToolProbe for FakeProbe {
        fn which(&self, bin: &str) -> Option<PathBuf> {
            match bin {
                "python" | "python3" | "node" | "rea" => Some(PathBuf::from(format!("/bin/{bin}"))),
                _ => None,
            }
        }
        fn version_output(&self, bin: &str, _: &[&str]) -> Option<String> {
            match bin {
                "rea" => Some(self.rea_version.to_string()),
                "node" => Some("v22.0.0".to_string()),
                "python" | "python3" => Some("Python 3.12.0".to_string()),
                _ => None,
            }
        }
        fn platform(&self) -> &str {
            "linux"
        }
    }

    let tmp = TempDir::new().unwrap();
    let reg = ProfileRegistry::default_registry();

    let old_node_tools = reg.require("web:node").unwrap().probe_tools(&FakeProbe { rea_version: "6.9.0" }, tmp.path()).unwrap();
    let old_rea = old_node_tools.iter().find(|t| t.name == "rea").expect("web:node must include rea");
    assert!(old_rea.required, "rea must be required for web:node");
    assert!(!old_rea.installed, "rea < 7.0.0 must fail the version floor");
    assert!(!old_node_tools.iter().any(|t| matches!(t.name.as_str(), "playwright" | "mitmdump")));

    let ok_node_tools = reg.require("web:node").unwrap().probe_tools(&FakeProbe { rea_version: "7.0.0" }, tmp.path()).unwrap();
    let ok_rea = ok_node_tools.iter().find(|t| t.name == "rea").unwrap();
    assert!(ok_rea.required && ok_rea.installed, "rea >= 7.0.0 must pass for web:node");

    let py_tools = reg.require("web:python").unwrap().probe_tools(&FakeProbe { rea_version: "7.0.0" }, tmp.path()).unwrap();
    let py_names: Vec<&str> = py_tools.iter().map(|t| t.name.as_str()).collect();
    assert!(!py_names.contains(&"playwright") && !py_names.contains(&"mitmdump"), "{py_names:?}");
    assert!(!py_names.contains(&"node") && !py_names.contains(&"npm"), "{py_names:?}");
}
