use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use rusqlite::Connection;
use tempfile::TempDir;
use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::diff::files::diff_directories;
use recast::diff::sqlite::diff_sqlite;
use recast::error::{RecastError, Result};
use recast::schema::project::{TargetConfig, TrustLevel};
use recast::setup_doctor::config::load_user_config;
use recast::setup_doctor::{run_doctor, run_setup, SetupOptions, ToolProbe};
use recast::triage::triage_target;

struct FailDiec;
impl CommandRunner for FailDiec {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> { Err(RecastError::ToolError { tool: "diec".into(), message: "missing".into() }) }
}
struct OkRunner;
impl CommandRunner for OkRunner {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> { Ok(CommandOutput { exit_code: 0, stdout: String::new(), stderr: String::new() }) }
}
struct FakeProbe(HashMap<String, (PathBuf, String)>);
impl ToolProbe for FakeProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> { self.0.get(bin).map(|(p, _)| p.clone()) }
    fn version_output(&self, bin: &str, _: &[&str]) -> Option<String> { self.0.get(bin).map(|(_, v)| v.clone()) }
    fn platform(&self) -> &str { "windows" }
}

struct EnvPlatformProbe {
    bins: HashMap<String, (PathBuf, String)>,
    env: HashMap<String, String>,
    platform: &'static str,
}
impl ToolProbe for EnvPlatformProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> { self.bins.get(bin).map(|(p, _)| p.clone()) }
    fn version_output(&self, bin: &str, _: &[&str]) -> Option<String> { self.bins.get(bin).map(|(_, v)| v.clone()) }
    fn platform(&self) -> &str { self.platform }
    fn env_var(&self, name: &str) -> Option<String> { self.env.get(name).cloned() }
}

#[test]
fn binary_triage_fallback_handles_elf_pe_macho_and_macos_app_bundle() {
    let dir = TempDir::new().unwrap();
    let target = |p: &std::path::Path| TargetConfig { kind: "binary".into(), location: p.to_string_lossy().into(), sha256: None, trust: TrustLevel::Prompt, sources: None };

    let mut elf = vec![0u8; 64]; elf[0..4].copy_from_slice(b"\x7fELF"); elf[4] = 2; elf[5] = 1; elf[18] = 0x3e;
    let p_elf = dir.path().join("a.elf"); fs::write(&p_elf, &elf).unwrap();
    let r_elf = triage_target(&target(&p_elf), &FailDiec, dir.path()).unwrap();
    assert_eq!((r_elf.tool.as_str(), r_elf.format.as_str(), r_elf.arch.as_str()), ("rust-headers", "elf64", "x86_64"));

    let mut pe = vec![0u8; 128]; pe[0..2].copy_from_slice(b"MZ"); pe[60] = 0x40; pe[0x40..0x44].copy_from_slice(b"PE\0\0"); pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes()); pe[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
    let p_pe = dir.path().join("a.exe"); fs::write(&p_pe, &pe).unwrap();
    assert_eq!(triage_target(&target(&p_pe), &FailDiec, dir.path()).unwrap().format, "pe64");

    let mut macho = vec![0u8; 32]; macho[0..4].copy_from_slice(&0xfeedfacfu32.to_le_bytes()); macho[4..8].copy_from_slice(&0x0100000cu32.to_le_bytes());
    let p_macho = dir.path().join("a.macho"); fs::write(&p_macho, &macho).unwrap();
    assert_eq!(triage_target(&target(&p_macho), &FailDiec, dir.path()).unwrap().format, "macho64");

    let app = dir.path().join("Demo.app"); fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Contents/Info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>com.example.demo</string><key>CFBundleExecutable</key><string>Demo</string></dict></plist>").unwrap();
    assert_eq!(triage_target(&target(&app), &FailDiec, dir.path()).unwrap().bundle_id.as_deref(), Some("com.example.demo"));
}

#[test]
fn directory_and_sqlite_diffs_are_deterministic() {
    let dir = TempDir::new().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    fs::create_dir_all(&a).unwrap(); fs::create_dir_all(&b).unwrap();
    fs::write(a.join("same.txt"), "ok").unwrap(); fs::write(b.join("same.txt"), "ok").unwrap();
    fs::write(a.join("chg.txt"), "v1").unwrap(); fs::write(b.join("chg.txt"), "v2").unwrap();
    fs::write(b.join("new.txt"), "added").unwrap();
    let ddiff = diff_directories(&a, &b).unwrap();
    assert_eq!(ddiff.entries.iter().map(|e| (e.rel_path.as_str(), e.status.as_str())).collect::<Vec<_>>(), vec![("chg.txt", "modified"), ("new.txt", "added")]);

    let (db1, db2) = (dir.path().join("b.sqlite"), dir.path().join("c.sqlite"));
    for (p, rows) in [(&db1, vec![(1, "apple"), (2, "pear")]), (&db2, vec![(1, "apple"), (3, "plum")])] {
        let conn = Connection::open(p).unwrap();
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)", []).unwrap();
        for r in rows { conn.execute("INSERT INTO items VALUES (?1, ?2)", r).unwrap(); }
    }
    let sdiff = diff_sqlite(&db1, &db2).unwrap();
    assert!(!sdiff.identical && sdiff.tables[0].removed_rows.len() == 1 && sdiff.tables[0].added_rows.len() == 1);
}

fn create_fake_lucy(dir: &std::path::Path) {
    fs::create_dir_all(dir.join("skills/using-lucy")).unwrap();
    fs::write(dir.join("skills/using-lucy/SKILL.md"), "# using-lucy\n").unwrap();
    fs::create_dir_all(dir.join("skills/look/scripts")).unwrap();
    fs::write(dir.join("skills/look/scripts/look-compare.mjs"), "// stub\n").unwrap();
    fs::create_dir_all(dir.join(".claude-plugin")).unwrap();
    fs::write(
        dir.join(".claude-plugin/plugin.json"),
        r#"{"name":"lucy","version":"0.6.0"}"#,
    )
    .unwrap();
}

#[test]
fn doctor_reports_fixes_and_setup_gates_pkg_mgr_and_saves_ghidra_jdk_paths() {
    let home = TempDir::new().unwrap();
    let probe = FakeProbe(HashMap::from([("python".into(), (PathBuf::from("python"), "Python 3.13.3".into()))]));
    let doc = run_doctor("desktop", &probe, home.path()).unwrap();
    assert!(!doc.ok && doc.tools.iter().any(|t| t.name == "diec" && !t.installed && t.fix.is_some()));
    assert!(doc.tools.iter().any(|t| t.name == "lucy" && t.required && !t.installed && t.fix.is_some()));

    let (ghidra, jdk) = (home.path().join("ghidra"), home.path().join("jdk"));
    fs::create_dir_all(&ghidra).unwrap(); fs::create_dir_all(&jdk).unwrap();
    let report = run_setup(&SetupOptions { profile: "desktop".into(), approve_pkg_manager: false, install_lucy: false, ghidra_dir: Some(ghidra.clone()), jdk_home: Some(jdk.clone()), cfr_jar: None, lucy_dir: None, dry_run: true }, &probe, &OkRunner, home.path(), None).unwrap();
    assert!(report.config_saved && report.actions.iter().any(|a| a.requires_confirmation && !a.executed));
    let saved = load_user_config(home.path()).unwrap();
    assert_eq!((saved.ghidra_install_dir.as_deref(), saved.jdk_home.as_deref()), (Some(ghidra.as_path()), Some(jdk.as_path())));
}

#[test]
fn cli_doctor_setup_and_diff_commands_emit_json_and_expected_exit_codes() {
    let dir = TempDir::new().unwrap();
    let run_cli = |args: &[&str]| -> (i32, String) {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path())
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into(),
        )
    };

    let (a, b) = (dir.path().join("dir_a"), dir.path().join("dir_b"));
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    fs::write(a.join("f.txt"), "same").unwrap();
    fs::write(b.join("f.txt"), "same").unwrap();

    let (c, out) = run_cli(&["diff", "files", a.to_str().unwrap(), b.to_str().unwrap(), "--json"]);
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap()["identical"], true);

    fs::write(b.join("f.txt"), "changed").unwrap();
    let (c, out) = run_cli(&["diff", "files", a.to_str().unwrap(), b.to_str().unwrap(), "--json"]);
    assert_eq!(c, 1);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&out).unwrap()["identical"], false);

    let (c, _) = run_cli(&["diff", "files", dir.path().join("nope").to_str().unwrap(), b.to_str().unwrap(), "--json"]);
    assert_eq!(c, 2);

    let (db1, db2) = (dir.path().join("1.sqlite"), dir.path().join("2.sqlite"));
    for (p, val) in [(&db1, 1i64), (&db2, 2i64)] {
        let conn = Connection::open(p).unwrap();
        conn.execute("CREATE TABLE t (x INTEGER)", []).unwrap();
        conn.execute("INSERT INTO t VALUES (?1)", [val]).unwrap();
    }
    let (c, _) = run_cli(&["diff", "sqlite", db1.to_str().unwrap(), db1.to_str().unwrap(), "--json"]);
    assert_eq!(c, 0);
    let (c, _) = run_cli(&["diff", "sqlite", db1.to_str().unwrap(), db2.to_str().unwrap(), "--json"]);
    assert_eq!(c, 1);
    let (c, _) = run_cli(&["diff", "sqlite", dir.path().join("missing.db").to_str().unwrap(), db2.to_str().unwrap(), "--json"]);
    assert_eq!(c, 2);

    let (c, err_out) = run_cli(&["doctor", "--profile", "invalid", "--json"]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&err_out).unwrap()["error_code"], "schema_invalid");

    let ghidra = dir.path().join("ghidra_dir");
    fs::create_dir_all(&ghidra).unwrap();
    let (c, setup_out) = run_cli(&[
        "setup",
        "--profile",
        "desktop",
        "--ghidra-dir",
        ghidra.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&setup_out).unwrap()["config_saved"], true);

    // Missing --ghidra-dir and --jdk-home must exit 2 (environment/input error), not 1.
    let (c, err_ghidra) = run_cli(&[
        "setup",
        "--profile",
        "desktop",
        "--ghidra-dir",
        dir.path().join("no_such_ghidra").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&err_ghidra).unwrap()["exit_code"], 2);

    let (c, err_jdk) = run_cli(&[
        "setup",
        "--profile",
        "desktop",
        "--jdk-home",
        dir.path().join("no_such_jdk").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&err_jdk).unwrap()["exit_code"], 2);

    // Stage 1 config.json lacking `cfr_jar` loads cleanly and omits `cfr_jar` when saved as None.
    let stage1_cfg = dir.path().join(".recast").join("config.json");
    let raw_stage1 = fs::read_to_string(&stage1_cfg).unwrap();
    assert!(!raw_stage1.contains("cfr_jar"), "None cfr_jar must be omitted: {raw_stage1}");
    fs::write(
        &stage1_cfg,
        format!("{{\"schema_version\":1,\"ghidra_install_dir\":{}}}\n", serde_json::to_string(&ghidra).unwrap()),
    )
    .unwrap();
    assert_eq!(load_user_config(dir.path()).unwrap().cfr_jar, None);

    let cfr_jar = dir.path().join("cfr.jar");
    fs::write(&cfr_jar, b"PK\x03\x04dummy").unwrap();
    let (c, cfr_out) = run_cli(&[
        "setup",
        "--profile",
        "desktop:java",
        "--cfr-jar",
        cfr_jar.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(c, 0, "stdout: {cfr_out}");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&cfr_out).unwrap()["config_saved"], true);
    assert_eq!(load_user_config(dir.path()).unwrap().cfr_jar.as_deref(), Some(cfr_jar.as_path()));

    let (c, err_cfr) = run_cli(&[
        "setup",
        "--profile",
        "desktop:java",
        "--cfr-jar",
        dir.path().join("no_such_cfr.jar").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&err_cfr).unwrap()["exit_code"], 2);

    let cfr_dir = dir.path().join("cfr_cli_dir");
    fs::create_dir_all(&cfr_dir).unwrap();
    let (c, err_cfr_dir) = run_cli(&[
        "setup",
        "--profile",
        "desktop:java",
        "--cfr-jar",
        cfr_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&err_cfr_dir).unwrap()["exit_code"], 2);

    // Real OsToolProbe::env_var picks up RECAST_CFR_JAR when set and ignores empty values.
    let env_home = TempDir::new().unwrap();
    let empty_bin = env_home.path().join("empty_bin");
    fs::create_dir_all(&empty_bin).unwrap();
    let doc_with_env = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(env_home.path())
        .env("HOME", env_home.path())
        .env("USERPROFILE", env_home.path())
        .env("PATH", &empty_bin)
        .env("RECAST_CFR_JAR", &cfr_jar)
        .args(["doctor", "--profile", "desktop:java", "--json"])
        .output()
        .unwrap();
    assert_eq!(doc_with_env.status.code(), Some(1)); // python/jdk absent on empty PATH, cfr present
    let doc_with_env_json: serde_json::Value = serde_json::from_slice(&doc_with_env.stdout).unwrap();
    let cfr_tool = doc_with_env_json["tools"].as_array().unwrap().iter().find(|t| t["name"] == "cfr").unwrap();
    assert_eq!(cfr_tool["installed"], true);
    assert_eq!(cfr_tool["path"].as_str(), Some(cfr_jar.to_str().unwrap()));

    let doc_empty_env = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(env_home.path())
        .env("HOME", env_home.path())
        .env("USERPROFILE", env_home.path())
        .env("PATH", &empty_bin)
        .env("RECAST_CFR_JAR", "")
        .args(["doctor", "--profile", "desktop:java", "--json"])
        .output()
        .unwrap();
    let doc_empty_json: serde_json::Value = serde_json::from_slice(&doc_empty_env.stdout).unwrap();
    let cfr_empty = doc_empty_json["tools"].as_array().unwrap().iter().find(|t| t["name"] == "cfr").unwrap();
    assert_eq!(cfr_empty["installed"], false);
}

struct CaptureRunner(Mutex<Vec<(String, Vec<String>)>>);
impl CommandRunner for CaptureRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.0
            .lock()
            .unwrap()
            .push((req.program.clone(), req.args.clone()));
        Ok(CommandOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[test]
fn setup_web_installs_mitmproxy_and_playwright_chromium_in_venv_without_global_npm_playwright() {
    let home = TempDir::new().unwrap();
    let npm_cmd = home.path().join("nodejs").join("npm.cmd");
    let probe = FakeProbe(HashMap::from([
        ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
        ("node".into(), (PathBuf::from("node.exe"), "v22.0.0".into())),
        ("npm".into(), (npm_cmd.clone(), "10.0.0".into())),
    ]));
    let runner = CaptureRunner(Mutex::new(Vec::new()));

    // Dry-run plans autonomous mitmproxy, Python playwright, and chromium install in ~/.recast/venv.
    let dry_report = run_setup(
        &SetupOptions {
            profile: "web".into(),
            approve_pkg_manager: false,
            install_lucy: false,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: true,
        },
        &probe,
        &runner,
        home.path(),
        None,
    )
    .unwrap();
    let mitm_action = dry_report
        .actions
        .iter()
        .find(|a| a.id == "install_mitmproxy")
        .expect("web setup should plan install_mitmproxy");
    assert!(!mitm_action.requires_confirmation && !mitm_action.executed);
    assert_eq!(
        mitm_action.command.iter().map(String::as_str).collect::<Vec<_>>()[1..],
        ["-m", "pip", "install", "mitmproxy"]
    );
    let chromium_dry = dry_report
        .actions
        .iter()
        .find(|a| a.id == "install_playwright_chromium")
        .expect("web setup should plan install_playwright_chromium");
    assert!(!chromium_dry.requires_confirmation && !chromium_dry.executed);
    assert_eq!(
        chromium_dry.command.iter().map(String::as_str).collect::<Vec<_>>()[1..],
        ["-m", "playwright", "install", "chromium"]
    );
    assert!(
        !dry_report.actions.iter().any(|a| a.id == "install_playwright"),
        "web setup must not schedule global npm install -g playwright"
    );

    // Real execution installs mitmproxy, Python playwright, and Chromium autonomously in ~/.recast/venv.
    let report = run_setup(
        &SetupOptions {
            profile: "web".into(),
            approve_pkg_manager: true,
            install_lucy: false,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: false,
        },
        &probe,
        &runner,
        home.path(),
        None,
    )
    .unwrap();
    assert!(report.actions.iter().any(|a| a.id == "install_mitmproxy" && a.executed));
    assert!(report.actions.iter().any(|a| a.id == "install_python_playwright" && a.executed));
    assert!(report
        .actions
        .iter()
        .any(|a| a.id == "install_playwright_chromium" && a.executed));

    let calls = runner.0.lock().unwrap();
    assert!(calls.iter().any(|(prog, args)| {
        prog.ends_with("python.exe") && args == &["-m", "pip", "install", "mitmproxy"]
    }));
    assert!(calls.iter().any(|(prog, args)| {
        prog.ends_with("python.exe") && args == &["-m", "playwright", "install", "chromium"]
    }));
    assert!(
        !calls
            .iter()
            .any(|(_, args)| args.iter().any(|a| a == "-g") && args.iter().any(|a| a == "playwright")),
        "global npm install -g playwright must not be invoked"
    );
}

#[cfg(windows)]
#[test]
fn doctor_and_setup_prefer_windows_cmd_shim_over_extensionless_posix_shim() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Extensionless POSIX shims alongside .cmd shims in the same directory.
    fs::write(bin_dir.join("npm"), "#!/bin/sh\necho 0.0.0\n").unwrap();
    fs::write(bin_dir.join("npm.cmd"), "@echo off\r\necho 11.20.0\r\n").unwrap();
    fs::write(bin_dir.join("node.cmd"), "@echo off\r\necho v26.13.1\r\n").unwrap();
    fs::write(bin_dir.join("python.cmd"), "@echo off\r\necho Python 3.13.3\r\n").unwrap();
    fs::write(bin_dir.join("winget"), "#!/bin/sh\necho 0.0.0\n").unwrap();
    fs::write(bin_dir.join("winget.cmd"), "@echo off\r\necho winget-ok\r\n").unwrap();
    create_fake_lucy(&dir.path().join(".recast/lucy"));

    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let test_path = format!(
        "{};{};{}",
        bin_dir.display(),
        PathBuf::from(&system_root).join("System32").display(),
        system_root
    );

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("PATH", &test_path)
        .args(["doctor", "--profile", "web", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let npm = doc["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "npm")
        .unwrap();
    assert_eq!(npm["installed"], true);
    assert!(
        npm["path"].as_str().unwrap().to_ascii_lowercase().ends_with("npm.cmd"),
        "expected npm.cmd path, got {}",
        npm["path"]
    );
    assert_eq!(npm["version"].as_str(), Some("11.20.0"));

    // Setup for desktop wraps Windows winget.cmd shim via cmd /C rather than choosing extensionless winget.
    let setup_out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("PATH", &test_path)
        .args(["setup", "--profile", "desktop", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(setup_out.status.code(), Some(0));
    let setup: serde_json::Value = serde_json::from_slice(&setup_out.stdout).unwrap();
    let diec = setup["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "install_diec")
        .unwrap();
    let cmd = diec["command"].as_array().unwrap();
    assert_eq!(cmd[0], "cmd");
    assert_eq!(cmd[1], "/C");
    assert!(cmd[2].as_str().unwrap().to_ascii_lowercase().ends_with("winget.cmd"));
}

struct PlaywrightProbe {
    bins: HashMap<String, (PathBuf, String)>,
    playwright_importable: bool,
}
impl ToolProbe for PlaywrightProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        self.bins.get(bin).map(|(p, _)| p.clone())
    }
    fn version_output(&self, bin: &str, _: &[&str]) -> Option<String> {
        self.bins.get(bin).map(|(_, v)| v.clone())
    }
    fn platform(&self) -> &str {
        if cfg!(windows) {
            "windows"
        } else {
            "linux"
        }
    }
    fn check_python_import(&self, python_exe: &std::path::Path, module: &str) -> bool {
        python_exe.is_file() && module == "playwright" && self.playwright_importable
    }
}

#[test]
fn setup_installs_profile_bridges_extras_and_python_playwright_and_doctor_probes_venv() {
    let home = TempDir::new().unwrap();
    let bridges = home.path().join("bridges");
    fs::create_dir_all(&bridges).unwrap();
    fs::write(bridges.join("pyproject.toml"), "[project]\nname='recast-bridges'\n").unwrap();

    let mut probe = PlaywrightProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            // Node's playwright CLI on PATH must NOT fool doctor into reporting Python playwright installed.
            ("playwright".into(), (PathBuf::from("playwright"), "Version 1.50.0".into())),
        ]),
        playwright_importable: false,
    };

    // 1. Bridges extras match profile scope.
    for (profile, expected_suffix) in [
        ("desktop", "[desktop]"),
        ("desktop:native", "[desktop]"),
        ("web", "[web]"),
        ("all", "[desktop,web]"),
    ] {
        let rep = run_setup(
            &SetupOptions {
                profile: profile.into(),
                approve_pkg_manager: false,
                install_lucy: false,
                ghidra_dir: None,
                jdk_home: None,
                cfr_jar: None,
                lucy_dir: None,
                dry_run: true,
            },
            &probe,
            &OkRunner,
            home.path(),
            Some(&bridges),
        )
        .unwrap();
        let install_bridges = rep
            .actions
            .iter()
            .find(|a| a.id == "install_bridges")
            .expect("install_bridges action");
        assert!(
            install_bridges.command.last().unwrap().ends_with(expected_suffix),
            "profile {profile} expected suffix {expected_suffix}, got {:?}",
            install_bridges.command
        );
    }

    // 2. When repo_bridges_dir is None on web profile, Python playwright installs autonomously in venv.
    let runner = CaptureRunner(Mutex::new(Vec::new()));
    let rep_web = run_setup(
        &SetupOptions {
            profile: "web".into(),
            approve_pkg_manager: false,
            install_lucy: false,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: false,
        },
        &probe,
        &runner,
        home.path(),
        None,
    )
    .unwrap();
    let py_pw_action = rep_web
        .actions
        .iter()
        .find(|a| !a.requires_confirmation && a.command.ends_with(&["-m".into(), "pip".into(), "install".into(), "playwright".into()]))
        .expect("autonomous pip install playwright action missing");
    assert!(py_pw_action.executed);

    // 3. Doctor probes venv python for playwright importability rather than Node CLI on PATH.
    let venv_py = if cfg!(windows) {
        home.path().join(".recast/venv/Scripts/python.exe")
    } else {
        home.path().join(".recast/venv/bin/python")
    };
    fs::create_dir_all(venv_py.parent().unwrap()).unwrap();
    fs::write(&venv_py, b"").unwrap();

    let doc_missing = run_doctor("web", &probe, home.path()).unwrap();
    let pw_missing = doc_missing.tools.iter().find(|t| t.name == "playwright").unwrap();
    assert!(!pw_missing.installed, "Node playwright CLI must not mark Python playwright installed");

    probe.playwright_importable = true;
    let doc_present = run_doctor("web", &probe, home.path()).unwrap();
    let pw_present = doc_present.tools.iter().find(|t| t.name == "playwright").unwrap();
    assert!(pw_present.installed);
    assert_eq!(pw_present.path.as_deref(), Some(venv_py.as_path()));
}

#[test]
fn cli_setup_discovers_bridges_from_external_workspace_and_honors_explicit_bridges_dir() {
    let dir = TempDir::new().unwrap();
    let run_cli = |args: &[&str]| -> (i32, String) {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("USERPROFILE", dir.path())
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into(),
        )
    };

    // Missing explicit --bridges-dir exits 2.
    let (code_missing, out_missing) = run_cli(&[
        "setup",
        "--profile",
        "desktop",
        "--bridges-dir",
        dir.path().join("nope_bridges").to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(code_missing, 2, "stdout: {out_missing}");

    // Valid explicit --bridges-dir installs from that directory with matching extras.
    let custom_bridges = dir.path().join("custom_bridges");
    fs::create_dir_all(&custom_bridges).unwrap();
    fs::write(custom_bridges.join("pyproject.toml"), "[project]\nname='custom'\n").unwrap();
    let (code_custom, out_custom) = run_cli(&[
        "setup",
        "--profile",
        "desktop",
        "--bridges-dir",
        custom_bridges.to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(code_custom, 0, "stdout: {out_custom}");
    let custom_json: serde_json::Value = serde_json::from_str(&out_custom).unwrap();
    let custom_action = custom_json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "install_bridges")
        .expect("explicit --bridges-dir should schedule install_bridges");
    let expected_custom = format!("{}[desktop]", custom_bridges.display());
    assert_eq!(
        custom_action["command"].as_array().unwrap().last().unwrap().as_str(),
        Some(expected_custom.as_str())
    );

    // Omitting --bridges-dir in an external workspace without local bridges/ still discovers repo bridges/.
    let (code_ext, out_ext) = run_cli(&["setup", "--profile", "all", "--dry-run", "--json"]);
    assert_eq!(code_ext, 0, "stdout: {out_ext}");
    let ext_json: serde_json::Value = serde_json::from_str(&out_ext).unwrap();
    let ext_action = ext_json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "install_bridges")
        .expect("external workspace setup should discover repo bridges/");
    let arg_spec = ext_action["command"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        arg_spec.ends_with("bridges[desktop,web]"),
        "expected discovered bridges[desktop,web], got {arg_spec}"
    );
}

#[test]
fn doctor_scopes_required_tools_per_subprofile_and_preserves_aggregates() {
    let home = TempDir::new().unwrap();
    let probe = EnvPlatformProbe {
        bins: HashMap::from([("python".into(), (PathBuf::from("python"), "Python 3.13.3".into()))]),
        env: HashMap::new(),
        platform: "windows",
    };

    let req = |scope| {
        run_doctor(scope, &probe, home.path())
            .unwrap()
            .tools
            .into_iter()
            .filter(|t| t.required)
            .map(|t| t.name)
            .collect::<Vec<_>>()
    };
    let all_names = |scope| {
        run_doctor(scope, &probe, home.path())
            .unwrap()
            .tools
            .into_iter()
            .map(|t| t.name)
            .collect::<Vec<_>>()
    };

    assert_eq!(req("desktop:native"), vec!["python", "lucy", "diec"]);
    assert_eq!(req("desktop:dotnet"), vec!["python", "lucy", "ilspycmd"]);
    assert_eq!(req("desktop:java"), vec!["python", "lucy", "jdk", "cfr"]);
    assert_eq!(req("desktop:electron"), vec!["python", "lucy"]);
    assert_eq!(req("desktop:pyinstaller"), vec!["python", "lucy"]);
    assert_eq!(req("web"), vec!["python", "lucy", "node", "npm"]);
    assert_eq!(req("desktop"), vec!["python", "lucy", "diec"]);
    assert_eq!(req("all"), vec!["python", "lucy", "diec", "node", "npm", "docker", "compose"]);

    assert_eq!(all_names("desktop:native"), vec!["python", "lucy", "diec", "ghidra", "jdk", "rea", "tshark"]);
    assert_eq!(all_names("desktop:dotnet"), vec!["python", "lucy", "ilspycmd", "dotnet", "tshark"]);
    assert_eq!(all_names("desktop:java"), vec!["python", "lucy", "jdk", "cfr", "tshark"]);
    assert_eq!(all_names("desktop:electron"), vec!["python", "lucy", "node", "playwright", "tshark"]);
    assert_eq!(all_names("desktop:pyinstaller"), vec!["python", "lucy", "pycdc", "tshark"]);
    assert_eq!(all_names("web"), vec!["python", "lucy", "node", "npm", "playwright", "mitmdump", "tshark"]);
    assert_eq!(
        all_names("desktop"),
        vec!["python", "lucy", "diec", "ghidra", "jdk", "rea", "dotnet", "ilspycmd", "cfr", "node", "playwright", "pycdc", "tshark"]
    );
    assert_eq!(
        all_names("all"),
        vec!["python", "lucy", "diec", "node", "npm", "ghidra", "jdk", "rea", "dotnet", "ilspycmd", "cfr", "playwright", "mitmdump", "pycdc", "tshark", "docker", "docker_daemon", "compose"]
    );

    // Without Lucy installed, even desktop:electron / desktop:pyinstaller fail doctor.
    assert!(!run_doctor("desktop:electron", &probe, home.path()).unwrap().ok);
    assert!(!run_doctor("desktop:pyinstaller", &probe, home.path()).unwrap().ok);

    // Once Lucy is installed (e.g. under ~/.recast/lucy), desktop:electron and desktop:pyinstaller pass.
    create_fake_lucy(&home.path().join(".recast/lucy"));
    assert!(run_doctor("desktop:electron", &probe, home.path()).unwrap().ok);
    assert!(run_doctor("desktop:pyinstaller", &probe, home.path()).unwrap().ok);
    assert!(!run_doctor("desktop:dotnet", &probe, home.path()).unwrap().ok);
    assert!(!run_doctor("desktop:java", &probe, home.path()).unwrap().ok);

    let jar = home.path().join("cfr-0.152.jar");
    fs::write(&jar, b"PK\x03\x04dummy").unwrap();
    let env_probe = EnvPlatformProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            ("java".into(), (PathBuf::from("java"), "openjdk 21".into())),
        ]),
        env: HashMap::from([("RECAST_CFR_JAR".into(), jar.to_string_lossy().into_owned())]),
        platform: "windows",
    };
    let java_doc = run_doctor("desktop:java", &env_probe, home.path()).unwrap();
    assert!(java_doc.ok);
    assert!(java_doc
        .tools
        .iter()
        .any(|t| t.name == "cfr" && t.installed && t.path.as_deref() == Some(jar.as_path())));

    // A directory or missing path in RECAST_CFR_JAR must not count as installed.
    let bad_dir = home.path().join("cfr_dir");
    fs::create_dir_all(&bad_dir).unwrap();
    let bad_env_probe = EnvPlatformProbe {
        bins: env_probe.bins.clone(),
        env: HashMap::from([("RECAST_CFR_JAR".into(), bad_dir.to_string_lossy().into_owned())]),
        platform: "windows",
    };
    let bad_java_doc = run_doctor("desktop:java", &bad_env_probe, home.path()).unwrap();
    assert!(!bad_java_doc.ok);
    assert!(bad_java_doc.tools.iter().any(|t| t.name == "cfr" && !t.installed));

    // `cfr` on PATH also satisfies desktop:java even without RECAST_CFR_JAR or cfg.cfr_jar.
    let bin_probe = EnvPlatformProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            ("java".into(), (PathBuf::from("java"), "openjdk 21".into())),
            ("cfr".into(), (PathBuf::from("cfr"), "CFR 0.152".into())),
        ]),
        env: HashMap::new(),
        platform: "macos",
    };
    let bin_java_doc = run_doctor("desktop:java", &bin_probe, home.path()).unwrap();
    assert!(bin_java_doc.ok);
    assert!(bin_java_doc
        .tools
        .iter()
        .any(|t| t.name == "cfr" && t.installed && t.version.as_deref() == Some("CFR 0.152")));
}

#[test]
fn setup_handles_cfr_jar_electron_extras_and_gated_stage2_installers() {
    let home = TempDir::new().unwrap();
    let probe_mac = EnvPlatformProbe {
        bins: HashMap::from([("python".into(), (PathBuf::from("python"), "Python 3.13.3".into()))]),
        env: HashMap::new(),
        platform: "macos",
    };
    let missing_cfr = home.path().join("missing-cfr.jar");
    let dir_cfr = home.path().join("cfr_is_dir");
    fs::create_dir_all(&dir_cfr).unwrap();

    let opts_missing_cfr = SetupOptions {
        profile: "desktop:java".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: Some(missing_cfr),
        lucy_dir: None,
        dry_run: true,
    };
    let opts_dir_cfr = SetupOptions {
        profile: "desktop:java".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: Some(dir_cfr),
        lucy_dir: None,
        dry_run: true,
    };
    assert_eq!(
        run_setup(&opts_missing_cfr, &probe_mac, &OkRunner, home.path(), None)
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        run_setup(&opts_dir_cfr, &probe_mac, &OkRunner, home.path(), None)
            .unwrap_err()
            .exit_code(),
        2
    );

    let cfr = home.path().join("cfr.jar");
    fs::write(&cfr, b"PK\x03\x04dummy").unwrap();
    let opts_valid_cfr_dry = SetupOptions {
        profile: "desktop:java".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: Some(cfr.clone()),
        lucy_dir: None,
        dry_run: true,
    };
    let java_rep = run_setup(&opts_valid_cfr_dry, &probe_mac, &OkRunner, home.path(), None).unwrap();
    assert!(java_rep.config_saved);
    assert_eq!(
        load_user_config(home.path()).unwrap().cfr_jar.as_deref(),
        Some(cfr.as_path())
    );
    // Persisted cfg.cfr_jar must satisfy run_doctor("desktop:java", ...) even without RECAST_CFR_JAR.
    let java_doc = run_doctor("desktop:java", &probe_mac, home.path()).unwrap();
    assert!(java_doc
        .tools
        .iter()
        .any(|t| t.name == "cfr" && t.installed && t.path.as_deref() == Some(cfr.as_path())));

    // desktop:electron installs [desktop,web] + Playwright Chromium without mitmproxy.
    let bridges = home.path().join("bridges");
    fs::create_dir_all(&bridges).unwrap();
    let runner = CaptureRunner(Mutex::new(Vec::new()));
    let opts_electron = SetupOptions {
        profile: "desktop:electron".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: None,
        lucy_dir: None,
        dry_run: false,
    };
    let el_rep = run_setup(&opts_electron, &probe_mac, &runner, home.path(), Some(&bridges)).unwrap();
    assert!(el_rep
        .actions
        .iter()
        .find(|a| a.id == "install_bridges")
        .unwrap()
        .command
        .last()
        .unwrap()
        .ends_with("[desktop,web]"));
    assert!(el_rep
        .actions
        .iter()
        .any(|a| a.id == "install_playwright_chromium" && a.executed));
    assert!(!el_rep.actions.iter().any(|a| a.id == "install_mitmproxy"));

    // desktop:dotnet gates `dotnet tool install -g ilspycmd` behind approve_pkg_manager.
    let runner_dn = CaptureRunner(Mutex::new(Vec::new()));
    let opts_dotnet_unapproved = SetupOptions {
        profile: "desktop:dotnet".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: None,
        lucy_dir: None,
        dry_run: false,
    };
    let opts_dotnet_approved = SetupOptions {
        approve_pkg_manager: true,
        ..opts_dotnet_unapproved.clone()
    };
    let dn_no = run_setup(&opts_dotnet_unapproved, &probe_mac, &runner_dn, home.path(), None).unwrap();
    assert!(dn_no
        .actions
        .iter()
        .any(|a| a.id == "install_ilspycmd" && a.requires_confirmation && !a.executed));
    let dn_yes = run_setup(&opts_dotnet_approved, &probe_mac, &runner_dn, home.path(), None).unwrap();
    assert!(dn_yes.actions.iter().any(|a| {
        a.id == "install_ilspycmd"
            && a.executed
            && a.command
                .ends_with(&["tool".into(), "install".into(), "-g".into(), "ilspycmd".into()])
    }));

    // desktop:native plans gated install_rea and install_tshark.
    let runner_nat = CaptureRunner(Mutex::new(Vec::new()));
    let opts_native_dry = SetupOptions {
        profile: "desktop:native".into(),
        approve_pkg_manager: false,
        install_lucy: false,
        ghidra_dir: None,
        jdk_home: None,
        cfr_jar: None,
        lucy_dir: None,
        dry_run: true,
    };
    let nat = run_setup(&opts_native_dry, &probe_mac, &runner_nat, home.path(), None).unwrap();
    assert!(nat
        .actions
        .iter()
        .any(|a| a.id == "install_rea" && a.requires_confirmation && !a.executed));
    assert!(nat
        .actions
        .iter()
        .any(|a| a.id == "install_tshark" && a.requires_confirmation && !a.executed));

    // Fresh home without cfr_jar: macOS desktop:java plans gated brew install cfr-decompiler,
    // and Windows desktop:native plans winget install for tshark and npm install for rea.
    let fresh_home = TempDir::new().unwrap();
    let java_mac_dry = run_setup(
        &SetupOptions {
            profile: "desktop:java".into(),
            approve_pkg_manager: false,
            install_lucy: false,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: true,
        },
        &probe_mac,
        &OkRunner,
        fresh_home.path(),
        None,
    )
    .unwrap();
    assert!(java_mac_dry.actions.iter().any(|a| {
        a.id == "install_cfr"
            && a.requires_confirmation
            && !a.executed
            && a.command == vec!["brew", "install", "cfr-decompiler"]
    }));

    let probe_win = EnvPlatformProbe {
        bins: HashMap::from([("python".into(), (PathBuf::from("python"), "Python 3.13.3".into()))]),
        env: HashMap::new(),
        platform: "windows",
    };
    let nat_win_dry = run_setup(&opts_native_dry, &probe_win, &OkRunner, fresh_home.path(), None).unwrap();
    assert!(nat_win_dry.actions.iter().any(|a| {
        a.id == "install_diec"
            && a.requires_confirmation
            && !a.executed
            && a.command
                == vec![
                    "winget",
                    "install",
                    "--id",
                    "horsicq.DIE-engine",
                    "-e",
                    "--accept-package-agreements",
                    "--accept-source-agreements"
                ]
    }));
    assert!(nat_win_dry.actions.iter().any(|a| {
        a.id == "install_tshark"
            && a.requires_confirmation
            && !a.executed
            && a.command
                == vec![
                    "winget",
                    "install",
                    "--id",
                    "WiresharkFoundation.Wireshark",
                    "-e",
                    "--accept-package-agreements",
                    "--accept-source-agreements"
                ]
    }));
    assert!(nat_win_dry.actions.iter().any(|a| {
        a.id == "install_rea"
            && a.requires_confirmation
            && !a.executed
            && a.command == vec!["cmd", "/C", "npm", "install", "-g", "rea-agents"]
    }));

    // Standard Wireshark install path fallback when `tshark` is not on PATH.
    let win_wireshark = r"C:\Program Files\Wireshark\tshark.exe";
    let probe_win_tshark_fallback = EnvPlatformProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            (
                win_wireshark.into(),
                (PathBuf::from(win_wireshark), "TShark 4.6.10".into()),
            ),
        ]),
        env: HashMap::new(),
        platform: "windows",
    };
    let doc_win = run_doctor("desktop:native", &probe_win_tshark_fallback, fresh_home.path()).unwrap();
    assert!(doc_win.tools.iter().any(|t| {
        t.name == "tshark"
            && t.installed
            && t.path.as_deref() == Some(std::path::Path::new(win_wireshark))
    }));

    let mac_wireshark = "/Applications/Wireshark.app/Contents/MacOS/tshark";
    let probe_mac_tshark_fallback = EnvPlatformProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            (
                mac_wireshark.into(),
                (PathBuf::from(mac_wireshark), "TShark 4.6.10".into()),
            ),
        ]),
        env: HashMap::new(),
        platform: "macos",
    };
    let doc_mac = run_doctor("desktop:native", &probe_mac_tshark_fallback, fresh_home.path()).unwrap();
    assert!(doc_mac.tools.iter().any(|t| {
        t.name == "tshark"
            && t.installed
            && t.path.as_deref() == Some(std::path::Path::new(mac_wireshark))
    }));
}

#[test]
fn doctor_and_setup_detect_validate_clone_and_wire_lucy_across_hosts() {
    let home = TempDir::new().unwrap();
    let probe = EnvPlatformProbe {
        bins: HashMap::from([
            ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
            ("git".into(), (PathBuf::from("git"), "git 2.47".into())),
            ("node".into(), (PathBuf::from("node"), "v22.0.0".into())),
            ("opencode".into(), (PathBuf::from("opencode"), "2.4.6".into())),
            ("codex".into(), (PathBuf::from("codex"), "0.172.0".into())),
            ("claude".into(), (PathBuf::from("claude"), "2.1.0".into())),
        ]),
        env: HashMap::new(),
        platform: "windows",
    };

    // 1. Missing Lucy fails doctor and reports actionable fix.
    let doc_missing = run_doctor("desktop:electron", &probe, home.path()).unwrap();
    assert!(!doc_missing.ok);
    let lucy_missing = doc_missing.tools.iter().find(|t| t.name == "lucy").unwrap();
    assert!(lucy_missing.required && !lucy_missing.installed);
    assert!(lucy_missing.fix.as_deref().unwrap().contains("--install-lucy"));

    // 2. Invalid --lucy-dir (missing or not a checkout) fails with exit 2.
    let not_lucy = home.path().join("empty_dir");
    fs::create_dir_all(&not_lucy).unwrap();
    for bad in [home.path().join("no_such_lucy"), not_lucy] {
        let err = run_setup(
            &SetupOptions {
                profile: "desktop:electron".into(),
                approve_pkg_manager: false,
                install_lucy: false,
                ghidra_dir: None,
                jdk_home: None,
                cfr_jar: None,
                lucy_dir: Some(bad),
                dry_run: true,
            },
            &probe,
            &OkRunner,
            home.path(),
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    // 3. With detected hosts (.gemini, opencode, codex, claude), --install-lucy clones Lucy,
    //    saves cfg.lucy_dir, runs Antigravity/OpenCode/Codex installers, and warns for Claude Code.
    fs::create_dir_all(home.path().join(".gemini")).unwrap();
    fs::create_dir_all(home.path().join(".claude")).unwrap();
    let runner = CaptureRunner(Mutex::new(Vec::new()));
    let rep_install = run_setup(
        &SetupOptions {
            profile: "desktop:electron".into(),
            approve_pkg_manager: false,
            install_lucy: true,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: false,
        },
        &probe,
        &runner,
        home.path(),
        None,
    )
    .unwrap();

    for expected_id in [
        "install_lucy",
        "install_lucy_antigravity",
        "install_lucy_opencode",
        "install_lucy_codex_marketplace",
        "install_lucy_codex_plugin",
    ] {
        assert!(
            rep_install
                .actions
                .iter()
                .any(|a| a.id == expected_id && a.executed),
            "expected executed action '{expected_id}' in {:?}",
            rep_install.actions
        );
    }
    assert!(
        rep_install
            .warnings
            .iter()
            .any(|w| w.contains("/plugin marketplace add adnancrnovrsanin/lucy")),
        "expected Claude Code install guidance in warnings: {:?}",
        rep_install.warnings
    );
    assert_eq!(
        load_user_config(home.path()).unwrap().lucy_dir,
        Some(home.path().join(".recast").join("lucy"))
    );

    // 4. Explicit --lucy-dir persists and satisfies doctor (with version from .claude-plugin/plugin.json).
    let custom_lucy = home.path().join("my-lucy");
    create_fake_lucy(&custom_lucy);
    let rep_custom = run_setup(
        &SetupOptions {
            profile: "desktop:electron".into(),
            approve_pkg_manager: false,
            install_lucy: false,
            ghidra_dir: None,
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: Some(custom_lucy.clone()),
            dry_run: true,
        },
        &probe,
        &OkRunner,
        home.path(),
        None,
    )
    .unwrap();
    assert!(rep_custom.config_saved);
    assert!(
        !rep_custom.actions.iter().any(|a| a.id.starts_with("install_lucy")),
        "existing Lucy without --install-lucy must not plan clone/host actions"
    );
    let doc_ok = run_doctor("desktop:electron", &probe, home.path()).unwrap();
    assert!(doc_ok.ok);
    let lucy_ok = doc_ok.tools.iter().find(|t| t.name == "lucy").unwrap();
    assert_eq!(lucy_ok.path.as_deref(), Some(custom_lucy.as_path()));
    assert_eq!(lucy_ok.version.as_deref(), Some("0.6.0"));
}

#[test]
fn cli_doctor_human_output_surfaces_missing_non_required_dependencies_with_fixes() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    create_fake_lucy(&dir.path().join(".recast/lucy"));

    #[cfg(windows)]
    {
        fs::write(bin_dir.join("python.cmd"), "@echo off\r\necho Python 3.13.3\r\n").unwrap();
        fs::write(bin_dir.join("diec.cmd"), "@echo off\r\necho die 4.0.0\r\n").unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        for (name, line) in [("python", "Python 3.13.3"), ("diec", "die 4.0.0")] {
            let p = bin_dir.join(name);
            fs::write(&p, format!("#!/bin/sh\necho {line}\n")).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[cfg(windows)]
    let test_path = {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        format!(
            "{};{};{}",
            bin_dir.display(),
            PathBuf::from(&system_root).join("System32").display(),
            system_root
        )
    };
    #[cfg(not(windows))]
    let test_path = bin_dir.display().to_string();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .env("PATH", &test_path)
        .args(["doctor", "--profile", "desktop:native"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stdout: {}", String::from_utf8_lossy(&out.stdout));
    let human = String::from_utf8_lossy(&out.stdout);
    assert!(
        human.contains("missing dependencies were found") && human.contains("ghidra") && human.contains("--ghidra-dir") && human.contains("rea"),
        "expected missing dependencies and fixes in human output, got:\n{human}"
    );
}

#[test]
fn setup_pins_ghidra_bundled_pyghidra_wheels_when_dist_exists() {
    let home = TempDir::new().unwrap();
    let ghidra = home.path().join("ghidra_12.2_PUBLIC");
    let dist = ghidra
        .join("Ghidra")
        .join("Features")
        .join("PyGhidra")
        .join("pypkg")
        .join("dist");
    fs::create_dir_all(&dist).unwrap();
    fs::write(dist.join("pyghidra-3.2.0-py3-none-any.whl"), b"dummy").unwrap();
    fs::write(dist.join("jpype1-1.5.2-cp313-cp313-win_amd64.whl"), b"dummy").unwrap();

    let probe = FakeProbe(HashMap::from([(
        "python".into(),
        (PathBuf::from("python"), "Python 3.13.3".into()),
    )]));
    let runner = CaptureRunner(Mutex::new(Vec::new()));
    let report = run_setup(
        &SetupOptions {
            profile: "desktop:native".into(),
            approve_pkg_manager: false,
            install_lucy: false,
            ghidra_dir: Some(ghidra.clone()),
            jdk_home: None,
            cfr_jar: None,
            lucy_dir: None,
            dry_run: false,
        },
        &probe,
        &runner,
        home.path(),
        None,
    )
    .unwrap();

    let action = report
        .actions
        .iter()
        .find(|a| a.id == "install_ghidra_bundled_pyghidra")
        .expect("setup should install Ghidra's bundled pyghidra wheels");
    assert!(!action.requires_confirmation && action.executed);
    assert!(action.command.contains(&"--no-index".to_string()));
    assert!(action.command.contains(&"--find-links".to_string()));
    assert!(action.command.contains(&"--force-reinstall".to_string()));
    assert!(action.command.contains(&dist.to_string_lossy().into_owned()));
    assert_eq!(action.command.last().map(String::as_str), Some("pyghidra"));
}

#[test]
fn doctor_checks_jdk_major_version_against_ghidra_application_java_min() {
    use recast::setup_doctor::config::{save_user_config, UserConfig};

    let home = TempDir::new().unwrap();
    let ghidra = home.path().join("ghidra_12.2_PUBLIC");
    fs::create_dir_all(ghidra.join("Ghidra")).unwrap();
    fs::write(
        ghidra.join("Ghidra").join("application.properties"),
        "application.version=12.2\napplication.java.min=25\n",
    )
    .unwrap();
    save_user_config(
        home.path(),
        &UserConfig {
            ghidra_install_dir: Some(ghidra),
            ..UserConfig::default()
        },
    )
    .unwrap();

    // JDK 21 fails against Ghidra 12.2's application.java.min=25.
    let probe_21 = FakeProbe(HashMap::from([
        ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
        ("java".into(), (PathBuf::from("java"), r#"java version "21.0.10" 2026-01-20 LTS"#.into())),
    ]));
    let doc_21 = run_doctor("desktop:native", &probe_21, home.path()).unwrap();
    let jdk_21 = doc_21.tools.iter().find(|t| t.name == "jdk").unwrap();
    assert!(!jdk_21.installed, "JDK 21 must not satisfy application.java.min=25");
    assert!(
        jdk_21.fix.as_deref().unwrap_or("").contains("JDK 25+"),
        "expected JDK 25+ fix, got {:?}",
        jdk_21.fix
    );

    // JDK 25 satisfies application.java.min=25.
    let probe_25 = FakeProbe(HashMap::from([
        ("python".into(), (PathBuf::from("python"), "Python 3.13.3".into())),
        ("java".into(), (PathBuf::from("java"), r#"openjdk version "25.0.5" 2026-10-20 LTS"#.into())),
    ]));
    let doc_25 = run_doctor("desktop:native", &probe_25, home.path()).unwrap();
    let jdk_25 = doc_25.tools.iter().find(|t| t.name == "jdk").unwrap();
    assert!(jdk_25.installed, "JDK 25 must satisfy application.java.min=25");
}
