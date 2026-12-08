use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::json;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::profile_registry::java_cfr::DesktopJavaAdapter;
use recast::profile_registry::{ActionContext, ProfileAdapter};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::recon::TriageResult;
use recast::setup_doctor::config::{save_user_config, UserConfig};
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;

struct FakeProbe {
    bins: HashMap<String, PathBuf>,
    env: HashMap<String, String>,
    platform: &'static str,
}

impl FakeProbe {
    fn empty() -> Self {
        Self {
            bins: HashMap::new(),
            env: HashMap::new(),
            platform: if cfg!(windows) { "windows" } else { "macos" },
        }
    }

    fn with_bins_and_env(bins: &[(&str, &str)], env: &[(&str, &str)]) -> Self {
        Self {
            bins: bins
                .iter()
                .map(|(k, v)| ((*k).to_string(), PathBuf::from(v)))
                .collect(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            platform: if cfg!(windows) { "windows" } else { "macos" },
        }
    }
}

impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        self.bins.get(bin).cloned()
    }

    fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
        None
    }

    fn platform(&self) -> &str {
        self.platform
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }
}

struct RecordingCfrRunner {
    calls: Mutex<Vec<CommandRequest>>,
    fail_with_exit: Option<i32>,
}

impl RecordingCfrRunner {
    fn ok() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_with_exit: None,
        }
    }

    fn with_exit_error(code: i32) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_with_exit: Some(code),
        }
    }

    fn calls(&self) -> Vec<CommandRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for RecordingCfrRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.clone());
        if let Some(code) = self.fail_with_exit {
            return Ok(CommandOutput {
                exit_code: code,
                stdout: String::new(),
                stderr: "cfr failed".to_string(),
            });
        }
        Ok(CommandOutput {
            exit_code: 0,
            stdout: "package com.acme;\npublic class Foo {\n    public int calc() { return 42; }\n}\n"
                .to_string(),
            stderr: String::new(),
        })
    }
}

fn make_java_project(location: &str, trust: TrustLevel) -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        trust,
        "desktop",
        "desktop:java",
        "binary",
        location,
    )
}

fn make_triage() -> TriageResult {
    TriageResult {
        tool: "rust-headers".to_string(),
        format: "jar".to_string(),
        arch: "jvm".to_string(),
        subprofile: "desktop:java".to_string(),
        compiler_or_runtime: Some("JVM".to_string()),
        bundle_id: None,
        details: json!({}),
    }
}

fn write_jar_entries(path: &Path, entries: &[(&str, &[u8])], symlink: Option<(&str, &str)>) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, bytes) in entries {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(bytes).unwrap();
    }
    if let Some((link_name, target)) = symlink {
        writer.add_symlink(link_name, target, opts).unwrap();
    }
    writer.finish().unwrap();
}

#[test]
fn java_adapter_lists_jar_parses_wrapped_manifest_and_seeds_recon_without_cfr() {
    let dir = TempDir::new().unwrap();
    let jar_path = dir.path().join("acme-app.jar");
    let manifest = concat!(
        "Manifest-Version: 1.0\r\n",
        "Main-Class: com.acme.app.Main\r\n",
        "Class-Path: lib/gson.jar \r\n",
        " lib/sqlite.jar\r\n",
        "Implementation-Version: 2.4.\r\n",
        " 1\r\n",
        "\r\n",
    );
    let dummy_class = b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D";
    write_jar_entries(
        &jar_path,
        &[
            ("META-INF/MANIFEST.MF", manifest.as_bytes()),
            ("com/acme/app/Main.class", dummy_class),
            ("com/acme/billing/Calc.class", dummy_class),
            ("BOOT-INF/lib/guava-33.jar", b"PK\x03\x04"),
        ],
        None,
    );

    let vault_dir = dir.path().join(".recast/vault");
    let project = make_java_project("acme-app.jar", TrustLevel::SandboxOnly);
    let triage = make_triage();
    let probe_no_tools = FakeProbe::empty();
    let runner = RecordingCfrRunner::ok();
    let ctx_no_tools = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe_no_tools,
        home_dir: None,
    };

    let listed = DesktopJavaAdapter
        .execute("jar_list", json!({}), &ctx_no_tools)
        .unwrap();
    assert_eq!(listed["summary"]["entry_count"], 4);
    let list_vault_path = listed["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(list_vault_path.starts_with(".recast/vault/java/"));
    assert!(dir.path().join(list_vault_path).is_file());

    let man = DesktopJavaAdapter
        .execute("jar_manifest", json!({}), &ctx_no_tools)
        .unwrap();
    assert_eq!(man["summary"]["main_class"], "com.acme.app.Main");
    assert_eq!(man["summary"]["implementation_version"], "2.4.1");
    assert_eq!(
        man["summary"]["class_path"],
        json!(["lib/gson.jar", "lib/sqlite.jar"])
    );
    assert_eq!(man["summary"]["headers"]["Manifest-Version"], "1.0");
    let man_vault_path = man["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(man_vault_path.starts_with(".recast/vault/java/"));
    assert!(dir.path().join(man_vault_path).is_file());

    let recon = DesktopJavaAdapter
        .recon_probe(&ctx_no_tools, &triage)
        .unwrap();
    assert!(recon
        .subsystems
        .iter()
        .any(|s| s.entry_points.contains(&"com.acme.app.Main".to_string())));
    assert!(recon.dependencies.contains(&"lib/gson.jar".to_string()));
    assert!(recon
        .dependencies
        .contains(&"BOOT-INF/lib/guava-33.jar".to_string()));
    assert!(runner.calls().is_empty());
}

#[test]
fn java_adapter_resolves_cfr_precedence_and_blocks_zip_slip_and_symlink_escape_before_write() {
    let dir = TempDir::new().unwrap();
    let jar_path = dir.path().join("app.jar");
    write_jar_entries(
        &jar_path,
        &[("com/acme/Foo.class", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D")],
        None,
    );
    let cfr_cfg_jar = dir.path().join("cfr-cfg.jar");
    let cfr_env_jar = dir.path().join("cfr-env.jar");
    fs::write(&cfr_cfg_jar, b"PK\x03\x04cfg").unwrap();
    fs::write(&cfr_env_jar, b"PK\x03\x04env").unwrap();

    let home_cfg = dir.path().join("home_cfg");
    save_user_config(
        &home_cfg,
        &UserConfig {
            cfr_jar: Some(cfr_cfg_jar.clone()),
            ..UserConfig::default()
        },
    )
    .unwrap();
    let home_empty = dir.path().join("home_empty");

    let vault_dir = dir.path().join(".recast/vault");
    let project = make_java_project("app.jar", TrustLevel::SandboxOnly);

    // 1. Prefers `cfr` on PATH over UserConfig.cfr_jar and RECAST_CFR_JAR.
    let probe_path = FakeProbe::with_bins_and_env(
        &[("cfr", "cfr"), ("java", "java")],
        &[("RECAST_CFR_JAR", cfr_env_jar.to_str().unwrap())],
    );
    let runner1 = RecordingCfrRunner::ok();
    let ctx_cfr_on_path = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner1,
        confirmation: Confirmation::None,
        probe: &probe_path,
        home_dir: Some(&home_cfg),
    };
    let dec1 = DesktopJavaAdapter
        .execute(
            "cfr_decompile",
            json!({"class_name": "com.acme.Foo", "method_name": "calc"}),
            &ctx_cfr_on_path,
        )
        .unwrap();
    assert!(dec1["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/java/"));
    let calls1 = runner1.calls();
    let req1 = &calls1[0];
    assert_eq!(req1.program, "cfr");
    assert_eq!(
        req1.args,
        vec![
            "com.acme.Foo".to_string(),
            "--extraclasspath".to_string(),
            jar_path.to_string_lossy().into_owned(),
            "--methodname".to_string(),
            "calc".to_string(),
        ]
    );

    // 2. Falls back to `java -jar <UserConfig.cfr_jar>` when `cfr` is absent from PATH.
    let probe_cfg = FakeProbe::with_bins_and_env(
        &[("java", "java")],
        &[("RECAST_CFR_JAR", cfr_env_jar.to_str().unwrap())],
    );
    let runner2 = RecordingCfrRunner::ok();
    let ctx_cfr_cfg = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner2,
        confirmation: Confirmation::None,
        probe: &probe_cfg,
        home_dir: Some(&home_cfg),
    };
    DesktopJavaAdapter
        .execute(
            "cfr_decompile",
            json!({"class_name": "com.acme.Foo"}),
            &ctx_cfr_cfg,
        )
        .unwrap();
    let calls2 = runner2.calls();
    let req2 = &calls2[0];
    assert_eq!(
        (
            req2.program.as_str(),
            req2.args[0].as_str(),
            req2.args[1].as_str()
        ),
        ("java", "-jar", cfr_cfg_jar.to_str().unwrap())
    );
    assert_eq!(
        &req2.args[2..],
        &[
            "com.acme.Foo".to_string(),
            "--extraclasspath".to_string(),
            jar_path.to_string_lossy().into_owned(),
        ]
    );

    // 3. Falls back to `java -jar <RECAST_CFR_JAR>` when UserConfig.cfr_jar is unset.
    let runner3 = RecordingCfrRunner::ok();
    let ctx_cfr_env = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner3,
        confirmation: Confirmation::None,
        probe: &probe_cfg,
        home_dir: Some(&home_empty),
    };
    DesktopJavaAdapter
        .execute(
            "cfr_decompile",
            json!({"class_name": "com.acme.Foo"}),
            &ctx_cfr_env,
        )
        .unwrap();
    let calls3 = runner3.calls();
    let req3 = &calls3[0];
    assert_eq!(
        (req3.program.as_str(), req3.args[1].as_str()),
        ("java", cfr_env_jar.to_str().unwrap())
    );
    assert_eq!(
        &req3.args[2..],
        &[
            "com.acme.Foo".to_string(),
            "--extraclasspath".to_string(),
            jar_path.to_string_lossy().into_owned(),
        ]
    );

    // 4. Missing cfr and cfr_jar returns ToolError exit 2.
    let probe_none = FakeProbe::empty();
    let runner_none = RecordingCfrRunner::ok();
    let ctx_none = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner_none,
        confirmation: Confirmation::None,
        probe: &probe_none,
        home_dir: Some(&home_empty),
    };
    let missing_err = DesktopJavaAdapter
        .execute("cfr_decompile", json!({}), &ctx_none)
        .unwrap_err();
    assert!(matches!(missing_err, RecastError::ToolError { .. }));
    assert_eq!(missing_err.exit_code(), 2);

    // 5. Zip-slip (`ok.txt` then `../escape.txt`) and escaping symlink (`ok.txt` then mode 0o120777 `../../etc/passwd`)
    // fail with PathTraversal BEFORE writing `ok.txt`.
    let evil_jar = dir.path().join("evil-slip.jar");
    write_jar_entries(
        &evil_jar,
        &[("ok.txt", b"safe"), ("../escape.txt", b"pwn")],
        None,
    );
    let out_slip = dir.path().join("out_slip");
    assert!(matches!(
        DesktopJavaAdapter
            .execute(
                "jar_extract",
                json!({"jar_path": evil_jar, "dest_dir": out_slip}),
                &ctx_none,
            )
            .unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(!out_slip.join("ok.txt").exists());

    let sym_jar = dir.path().join("evil-sym.jar");
    write_jar_entries(
        &sym_jar,
        &[("ok.txt", b"safe")],
        Some(("sym_link", "../../etc/passwd")),
    );
    let out_sym = dir.path().join("out_sym");
    assert!(matches!(
        DesktopJavaAdapter
            .execute(
                "jar_extract",
                json!({"jar_path": sym_jar, "dest_dir": out_sym}),
                &ctx_none,
            )
            .unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(!out_sym.join("ok.txt").exists());
}

#[test]
fn java_adapter_extracts_clean_jar_uses_jdk_home_validates_inputs_and_gates_shared_tools() {
    let dir = TempDir::new().unwrap();
    let jar_path = dir.path().join("clean.jar");
    write_jar_entries(
        &jar_path,
        &[
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
            ("com/acme/Main.class", b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D"),
            ("resources/app.properties", b"port=8080\n"),
        ],
        None,
    );

    let cfr_jar = dir.path().join("cfr.jar");
    fs::write(&cfr_jar, b"PK\x03\x04cfr").unwrap();
    let jdk_home = dir.path().join("jdk17");
    fs::create_dir_all(jdk_home.join("bin")).unwrap();
    let jdk_java = if cfg!(windows) {
        jdk_home.join("bin").join("java.exe")
    } else {
        jdk_home.join("bin").join("java")
    };
    fs::write(&jdk_java, b"").unwrap();

    let home_dir = dir.path().join("home");
    save_user_config(
        &home_dir,
        &UserConfig {
            jdk_home: Some(jdk_home.clone()),
            cfr_jar: Some(cfr_jar.clone()),
            ..UserConfig::default()
        },
    )
    .unwrap();

    let vault_dir = dir.path().join(".recast/vault");
    let project = make_java_project("clean.jar", TrustLevel::SandboxOnly);
    let probe_empty = FakeProbe::empty();
    let runner_ok = RecordingCfrRunner::ok();
    let ctx = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner_ok,
        confirmation: Confirmation::None,
        probe: &probe_empty,
        home_dir: Some(&home_dir),
    };

    assert_eq!(DesktopJavaAdapter.subprofile(), "desktop:java");

    // probe_tools delegates to run_doctor("desktop:java", ...) and sees UserConfig jdk_home + cfr_jar.
    let tools = DesktopJavaAdapter
        .probe_tools(&probe_empty, &home_dir)
        .unwrap();
    assert!(tools
        .iter()
        .any(|t| t.name == "jdk" && t.required && t.installed));
    assert!(tools
        .iter()
        .any(|t| t.name == "cfr" && t.required && t.installed));

    // Clean jar_extract extracts all files and records a vault manifest.
    let out_clean = dir.path().join("out_clean");
    let extracted = DesktopJavaAdapter
        .execute("jar_extract", json!({"dest_dir": out_clean}), &ctx)
        .unwrap();
    assert_eq!(extracted["summary"]["extracted_count"], 3);
    assert_eq!(
        fs::read(out_clean.join("resources/app.properties")).unwrap(),
        b"port=8080\n"
    );
    assert!(extracted["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/java/"));

    // cfr_decompile resolves java via UserConfig.jdk_home when `java` is absent from PATH.
    DesktopJavaAdapter
        .execute("cfr_decompile", json!({}), &ctx)
        .unwrap();
    let calls = runner_ok.calls();
    assert_eq!(calls[0].program, jdk_java.to_string_lossy().as_ref());
    assert_eq!(calls[0].args[0], "-jar");
    assert_eq!(calls[0].args[1], cfr_jar.to_string_lossy().as_ref());
    assert_eq!(calls[0].args[2..], [jar_path.to_string_lossy().into_owned()]);

    // Targeting a `.class` file omits duplicate positional `class_name` and `--extraclasspath`.
    let raw_class = dir.path().join("Foo.class");
    fs::write(&raw_class, b"\xCA\xFE\xBA\xBE\x00\x00\x00\x3D").unwrap();
    DesktopJavaAdapter
        .execute(
            "cfr_decompile",
            json!({"jar_path": raw_class, "class_name": "com.acme.Foo", "method_name": "calc"}),
            &ctx,
        )
        .unwrap();
    let calls = runner_ok.calls();
    assert_eq!(
        calls[1].args,
        vec![
            "-jar".to_string(),
            cfr_jar.to_string_lossy().into_owned(),
            raw_class.to_string_lossy().into_owned(),
            "--methodname".to_string(),
            "calc".to_string(),
        ]
    );

    // Flag injection and invalid parameters fail SchemaInvalid exit 2.
    for (action, params) in [
        ("cfr_decompile", json!({"class_name": "--bad"})),
        ("cfr_decompile", json!({"method_name": "-Xbad"})),
        ("cfr_decompile", json!({"class_name": "Bad\0Class"})),
        ("jar_list", json!({"limit": 0})),
        ("jar_extract", json!({})),
    ] {
        let err = DesktopJavaAdapter.execute(action, params, &ctx).unwrap_err();
        assert!(matches!(err, RecastError::SchemaInvalid { .. }));
        assert_eq!(err.exit_code(), 2);
    }

    // Non-zero cfr exit fails ToolError exit 2.
    let err_runner = RecordingCfrRunner::with_exit_error(1);
    let ctx_err = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &err_runner,
        confirmation: Confirmation::None,
        probe: &probe_empty,
        home_dir: Some(&home_dir),
    };
    let cfr_fail = DesktopJavaAdapter
        .execute("cfr_decompile", json!({}), &ctx_err)
        .unwrap_err();
    assert!(matches!(cfr_fail, RecastError::ToolError { .. }));
    assert_eq!(cfr_fail.exit_code(), 2);

    // Unsupported action fails ToolError exit 2.
    let unsupported = DesktopJavaAdapter
        .execute("nonexistent_action", json!({}), &ctx)
        .unwrap_err();
    assert!(matches!(unsupported, RecastError::ToolError { .. }));
    assert_eq!(unsupported.exit_code(), 2);

    // Shared ui_tree and tshark actions are present and trust-gated under sandbox-only.
    assert!(DesktopJavaAdapter
        .supported_actions()
        .contains(&"ui_tree_snapshot"));
    assert!(DesktopJavaAdapter
        .supported_actions()
        .contains(&"tshark_capture"));
    assert!(matches!(
        DesktopJavaAdapter
            .execute("tshark_capture", json!({"interface": "eth0"}), &ctx)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert!(matches!(
        DesktopJavaAdapter
            .execute("ui_tree_screenshot", json!({"raw_tree": {}}), &ctx)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
}
