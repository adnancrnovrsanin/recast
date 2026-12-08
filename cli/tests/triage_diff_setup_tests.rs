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

#[test]
fn binary_triage_fallback_handles_elf_pe_macho_and_macos_app_bundle() {
    let dir = TempDir::new().unwrap();
    let target = |p: &std::path::Path| TargetConfig { kind: "binary".into(), location: p.to_string_lossy().into(), sha256: None, trust: TrustLevel::Prompt };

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

#[test]
fn doctor_reports_fixes_and_setup_gates_pkg_mgr_and_saves_ghidra_jdk_paths() {
    let home = TempDir::new().unwrap();
    let probe = FakeProbe(HashMap::from([("python".into(), (PathBuf::from("python"), "Python 3.13.3".into()))]));
    let doc = run_doctor("desktop", &probe, home.path()).unwrap();
    assert!(!doc.ok && doc.tools.iter().any(|t| t.name == "diec" && !t.installed && t.fix.is_some()));

    let (ghidra, jdk) = (home.path().join("ghidra"), home.path().join("jdk"));
    fs::create_dir_all(&ghidra).unwrap(); fs::create_dir_all(&jdk).unwrap();
    let report = run_setup(&SetupOptions { profile: "desktop".into(), approve_pkg_manager: false, ghidra_dir: Some(ghidra.clone()), jdk_home: Some(jdk.clone()), dry_run: true }, &probe, &OkRunner, home.path(), None).unwrap();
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
            ghidra_dir: None,
            jdk_home: None,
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
            ghidra_dir: None,
            jdk_home: None,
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
                ghidra_dir: None,
                jdk_home: None,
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
            ghidra_dir: None,
            jdk_home: None,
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
