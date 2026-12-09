use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Map, Value};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::cli::workflow::resolve_recon_subprofile;
use recast::error::{RecastError, Result};
use recast::profile_registry::ProfileRegistry;
use recast::schema::project::{TargetConfig, TrustLevel};
use recast::triage::triage_target;

struct FailDiec;
impl CommandRunner for FailDiec {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
        Err(RecastError::ToolError {
            tool: "diec".into(),
            message: "missing".into(),
        })
    }
}

struct NativeDiec;
impl CommandRunner for NativeDiec {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
        Ok(CommandOutput {
            exit_code: 0,
            stdout: r#"{"detects":[{"filetype":"PE64","values":[{"type":"Compiler","name":"MSVC"}]}]}"#
                .into(),
            stderr: String::new(),
        })
    }
}

struct ZipDiec;
impl CommandRunner for ZipDiec {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
        Ok(CommandOutput {
            exit_code: 0,
            stdout: r#"{"detects":[{"filetype":"ZIP","values":[{"type":"Archive","name":"ZIP"}]}]}"#
                .into(),
            stderr: String::new(),
        })
    }
}

struct PanicDiec;
impl CommandRunner for PanicDiec {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        panic!("diec must not be invoked on directories: {:?}", req.args);
    }
}

fn target_for(path: &Path) -> TargetConfig {
    TargetConfig {
        kind: "binary".into(),
        location: path.to_string_lossy().into(),
        sha256: None,
        trust: TrustLevel::Prompt,
        sources: None,
    }
}

fn encode_asar_bytes(header: &Value, payload: &[u8]) -> Vec<u8> {
    let json_bytes = serde_json::to_vec(header).unwrap();
    let json_len = u32::try_from(json_bytes.len()).unwrap();
    let unpadded_payload_len = 4u32.checked_add(json_len).unwrap();
    let padded_payload_len = (unpadded_payload_len + 3) & !3;
    let header_pickle_size = 4u32 + padded_payload_len;
    let pad_len = (padded_payload_len - unpadded_payload_len) as usize;

    let mut out = Vec::with_capacity(8 + header_pickle_size as usize + payload.len());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&header_pickle_size.to_le_bytes());
    out.extend_from_slice(&padded_payload_len.to_le_bytes());
    out.extend_from_slice(&json_len.to_le_bytes());
    out.extend_from_slice(&json_bytes);
    out.resize(out.len() + pad_len, 0u8);
    out.extend_from_slice(payload);
    out
}

fn write_minimal_asar(path: &Path) {
    let pkg = br#"{"name":"notes","main":"main.js"}"#;
    let main_js = b"console.log('electron');";
    let mut payload = Vec::new();
    payload.extend_from_slice(pkg);
    let main_off = payload.len();
    payload.extend_from_slice(main_js);

    let header = Value::Object(Map::from_iter([(
        "files".to_string(),
        json!({
            "package.json": { "size": pkg.len(), "offset": "0" },
            "main.js": { "size": main_js.len(), "offset": main_off.to_string() },
        }),
    )]));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, encode_asar_bytes(&header, &payload)).unwrap();
}

fn make_pe64_bytes() -> Vec<u8> {
    let mut pe = vec![0u8; 256];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x58..0x5a].copy_from_slice(&0x020bu16.to_le_bytes());
    pe
}

fn make_macho64_bytes() -> Vec<u8> {
    let mut macho = vec![0u8; 64];
    macho[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    macho
}

fn write_jar_fixture(path: &Path) {
    let file = File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    writer.start_file("META-INF/MANIFEST.MF", opts).unwrap();
    writer
        .write_all(b"Manifest-Version: 1.0\nMain-Class: com.acme.Main\nClass-Path: lib/helper.jar\n")
        .unwrap();
    writer.start_file("com/acme/Main.class", opts).unwrap();
    writer
        .write_all(&[0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x01])
        .unwrap();
    writer.finish().unwrap();
}

fn run_recast(cwd: &Path, home: &Path, missing_py: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("RECAST_PYTHON", missing_py)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

#[test]
fn triage_classifies_all_stage2_formats_disambiguates_class_vs_macho_and_fuses_diec() {
    let dir = TempDir::new().unwrap();

    // 1. Direct .asar, macOS .app Electron bundle (preserving bundle_id), and unpacked resources/app/package.json + electron.exe -> desktop:electron.
    let asar_path = dir.path().join("app.asar");
    write_minimal_asar(&asar_path);
    let t_asar = target_for(&asar_path);
    assert_eq!(
        triage_target(&t_asar, &FailDiec, dir.path())
            .unwrap()
            .subprofile,
        "desktop:electron"
    );

    let el_app = dir.path().join("Notes.app");
    fs::create_dir_all(el_app.join("Contents/MacOS")).unwrap();
    fs::write(
        el_app.join("Contents/Info.plist"),
        "<plist><dict><key>CFBundleIdentifier</key><string>com.acme.notes</string><key>CFBundleExecutable</key><string>Notes</string></dict></plist>",
    )
    .unwrap();
    fs::write(el_app.join("Contents/MacOS/Notes"), make_macho64_bytes()).unwrap();
    write_minimal_asar(&el_app.join("Contents/Resources/app.asar"));
    let t_el_app = target_for(&el_app);
    let r_el_app = triage_target(&t_el_app, &PanicDiec, dir.path()).unwrap();
    assert_eq!(
        (r_el_app.subprofile.as_str(), r_el_app.bundle_id.as_deref()),
        ("desktop:electron", Some("com.acme.notes"))
    );

    let unpacked_dir = dir.path().join("unpacked_electron");
    fs::create_dir_all(unpacked_dir.join("resources/app")).unwrap();
    fs::write(
        unpacked_dir.join("resources/app/package.json"),
        r#"{"name":"unpacked","main":"main.js"}"#,
    )
    .unwrap();
    fs::write(unpacked_dir.join("electron.exe"), make_pe64_bytes()).unwrap();
    let t_unpacked_el = target_for(&unpacked_dir);
    assert_eq!(
        triage_target(&t_unpacked_el, &PanicDiec, dir.path())
            .unwrap()
            .subprofile,
        "desktop:electron"
    );
    let t_unpacked_exe = target_for(&unpacked_dir.join("electron.exe"));
    assert_eq!(
        triage_target(&t_unpacked_exe, &NativeDiec, dir.path())
            .unwrap()
            .subprofile,
        "desktop:electron"
    );

    // 2. .jar ZIP and raw .class (0xCAFEBABE major=61) -> desktop:java (while universal Mach-O nfat=2 stays desktop:native).
    let jar_path = dir.path().join("app.jar");
    write_jar_fixture(&jar_path);
    let t_jar = target_for(&jar_path);
    assert_eq!(
        triage_target(&t_jar, &FailDiec, dir.path())
            .unwrap()
            .subprofile,
        "desktop:java"
    );
    let r_jar_diec = triage_target(&t_jar, &ZipDiec, dir.path()).unwrap();
    assert_eq!(r_jar_diec.subprofile, "desktop:java");
    assert_eq!(r_jar_diec.tool, "diec");

    let class_path = dir.path().join("Main.class");
    fs::write(
        &class_path,
        [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D, 0x00, 0x01],
    )
    .unwrap();
    let t_class = target_for(&class_path);
    let r_cls = triage_target(&t_class, &FailDiec, dir.path()).unwrap();
    assert_eq!(
        (r_cls.subprofile.as_str(), r_cls.format.as_str()),
        ("desktop:java", "java-class")
    );

    let mut fat = vec![0u8; 8 + 40];
    fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat[4..8].copy_from_slice(&2u32.to_be_bytes());
    fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
    fat[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
    let fat_path = dir.path().join("universal_macho");
    fs::write(&fat_path, &fat).unwrap();
    let r_fat = triage_target(&target_for(&fat_path), &FailDiec, dir.path()).unwrap();
    assert_eq!(
        (r_fat.subprofile.as_str(), r_fat.format.as_str()),
        ("desktop:native", "macho-universal")
    );

    // 3. PE64 with MEI cookie + 8 KiB trailing signature fused with generic PE64 diec output -> desktop:pyinstaller.
    let mut pyi_pe = make_pe64_bytes();
    pyi_pe.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    pyi_pe.extend_from_slice(&[0u8; 80]);
    pyi_pe.extend_from_slice(&vec![0xAAu8; 8192]);
    let pyi_signed_path = dir.path().join("frozen_signed.exe");
    fs::write(&pyi_signed_path, &pyi_pe).unwrap();
    let t_pyi_signed = target_for(&pyi_signed_path);
    let r_pyi = triage_target(&t_pyi_signed, &NativeDiec, dir.path()).unwrap();
    assert_eq!(
        (r_pyi.subprofile.as_str(), r_pyi.format.as_str()),
        ("desktop:pyinstaller", "pe64")
    );
    assert_eq!(r_pyi.tool, "diec");

    // 4. Onedir PE64 with sibling _internal/base_library.zip -> desktop:pyinstaller.
    let onedir_dir = dir.path().join("onedir_dist");
    fs::create_dir_all(onedir_dir.join("_internal")).unwrap();
    fs::write(onedir_dir.join("_internal/base_library.zip"), b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();
    let onedir_exe = onedir_dir.join("app.exe");
    fs::write(&onedir_exe, make_pe64_bytes()).unwrap();
    let t_onedir = target_for(&onedir_exe);
    assert_eq!(
        triage_target(&t_onedir, &FailDiec, dir.path())
            .unwrap()
            .subprofile,
        "desktop:pyinstaller"
    );

    // 5. macOS .app without Electron markers unwraps Contents/MacOS/<CFBundleExecutable> (PyInstaller Mach-O inside .app).
    let mac_pyi_app = dir.path().join("PyTool.app");
    fs::create_dir_all(mac_pyi_app.join("Contents/MacOS")).unwrap();
    fs::write(
        mac_pyi_app.join("Contents/Info.plist"),
        "<plist><dict><key>CFBundleIdentifier</key><string>com.acme.pytool</string><key>CFBundleExecutable</key><string>pytool</string></dict></plist>",
    )
    .unwrap();
    let mut mac_pyi_bin = make_macho64_bytes();
    mac_pyi_bin.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    mac_pyi_bin.extend_from_slice(&[0u8; 32]);
    fs::write(mac_pyi_app.join("Contents/MacOS/pytool"), &mac_pyi_bin).unwrap();
    let t_mac_pyi_app = target_for(&mac_pyi_app);
    let r_mac = triage_target(&t_mac_pyi_app, &PanicDiec, dir.path()).unwrap();
    assert_eq!(
        (r_mac.subprofile.as_str(), r_mac.bundle_id.as_deref()),
        ("desktop:pyinstaller", Some("com.acme.pytool"))
    );

    // 6. Registry constructors preserve stage1_default (2) and expose default_registry (6 Stage 2 + 9 `web:*` Components).
    assert_eq!(
        ProfileRegistry::stage1_default().subprofiles(),
        vec!["desktop:native", "web"]
    );
    assert_eq!(
        ProfileRegistry::default_registry().subprofiles(),
        vec![
            "desktop:dotnet",
            "desktop:electron",
            "desktop:java",
            "desktop:native",
            "desktop:pyinstaller",
            "web",
            "web:datastore",
            "web:dotnet",
            "web:jvm",
            "web:native",
            "web:node",
            "web:proxy",
            "web:python",
            "web:source",
            "web:static"
        ]
    );
}

#[test]
fn cli_recon_auto_binds_generic_profile_and_preserves_explicit_subprofile_override() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let missing_py = dir.path().join("missing_python_bin");

    // 1. `recast init --profile generic` on a .jar + `recast recon --json` binds project.profile="desktop", project.subprofile="desktop:java".
    let ws1 = dir.path().join("ws_auto");
    fs::create_dir_all(&ws1).unwrap();
    let jar_path = ws1.join("sample.jar");
    write_jar_fixture(&jar_path);

    let (code, out, err) = run_recast(
        &ws1,
        &home,
        &missing_py,
        &[
            "init",
            "--target",
            jar_path.to_str().unwrap(),
            "--kind",
            "binary",
            "--mode",
            "migration",
            "--isolation",
            "clean-room",
            "--trust",
            "sandbox-only",
            "--profile",
            "generic",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");

    let (code, rec_out, rec_err) = run_recast(&ws1, &home, &missing_py, &["recon", "--json"]);
    assert_eq!(code, 0, "stdout: {rec_out}\nstderr: {rec_err}");
    let rec: Value = serde_json::from_str(&rec_out).unwrap();
    assert_eq!(rec["recon"]["triage"]["subprofile"], "desktop:java");
    assert_eq!(rec["recon"]["subsystems"][0]["name"], "com.acme");
    assert_eq!(rec["recon"]["dependencies"][0], "lib/helper.jar");

    let (code, status_out, status_err) =
        run_recast(&ws1, &home, &missing_py, &["status", "--json"]);
    assert_eq!(code, 0, "stdout: {status_out}\nstderr: {status_err}");
    let status: Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(
        (
            status["project"]["profile"].as_str(),
            status["project"]["subprofile"].as_str()
        ),
        (Some("desktop"), Some("desktop:java"))
    );

    // 2. Pure-Rust `recast tool desktop:java jar_manifest --json` succeeds even when RECAST_PYTHON points to a missing path.
    let tool_out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(&ws1)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("RECAST_PYTHON", &missing_py)
        .args(["tool", "desktop:java", "jar_manifest", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        tool_out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&tool_out.stdout),
        String::from_utf8_lossy(&tool_out.stderr)
    );
    let tool_json: Value = serde_json::from_slice(&tool_out.stdout).unwrap();
    assert_eq!(tool_json["result"]["summary"]["main_class"], "com.acme.Main");

    // 3. `recast init --profile desktop --subprofile desktop:native` on a .jar + `recast recon --skip-bridges` preserves "desktop:native".
    let ws2 = dir.path().join("ws_pinned");
    fs::create_dir_all(&ws2).unwrap();
    let pinned_jar = ws2.join("pinned.jar");
    write_jar_fixture(&pinned_jar);

    let (code, out, err) = run_recast(
        &ws2,
        &home,
        &missing_py,
        &[
            "init",
            "--target",
            pinned_jar.to_str().unwrap(),
            "--kind",
            "binary",
            "--mode",
            "migration",
            "--isolation",
            "clean-room",
            "--trust",
            "sandbox-only",
            "--profile",
            "desktop",
            "--subprofile",
            "desktop:native",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");

    let (code, rec2_out, rec2_err) =
        run_recast(&ws2, &home, &missing_py, &["recon", "--skip-bridges", "--json"]);
    assert_eq!(code, 0, "stdout: {rec2_out}\nstderr: {rec2_err}");

    let (code, pinned_out, pinned_err) =
        run_recast(&ws2, &home, &missing_py, &["status", "--json"]);
    assert_eq!(code, 0, "stdout: {pinned_out}\nstderr: {pinned_err}");
    let pinned_status: Value = serde_json::from_str(&pinned_out).unwrap();
    assert_eq!(pinned_status["project"]["subprofile"], "desktop:native");
}

#[test]
fn resolve_recon_subprofile_promotes_generic_and_respects_draft_and_explicit_overrides() {
    let reg = ProfileRegistry::default_registry();

    assert_eq!(
        resolve_recon_subprofile("generic", "generic", "desktop:electron", &reg),
        ("desktop".into(), "desktop:electron".into(), true)
    );
    assert_eq!(
        resolve_recon_subprofile("", "", "web", &reg),
        ("web".into(), "web".into(), true)
    );
    assert_eq!(
        resolve_recon_subprofile("desktop", "desktop", "desktop:pyinstaller", &reg),
        ("desktop".into(), "desktop:pyinstaller".into(), true)
    );
    assert_eq!(
        resolve_recon_subprofile("desktop", "desktop:native", "desktop:java", &reg),
        ("desktop".into(), "desktop:native".into(), false)
    );
    assert_eq!(
        resolve_recon_subprofile("generic", "generic", "generic", &reg),
        ("generic".into(), "generic".into(), false)
    );

    // Non-empty draft subsystems and dependencies are preserved over adapter recon_probe output.
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let missing_py = dir.path().join("missing_python_bin");
    let ws = dir.path().join("ws_draft");
    fs::create_dir_all(&ws).unwrap();
    let jar_path = ws.join("draft.jar");
    write_jar_fixture(&jar_path);

    let (code, out, err) = run_recast(
        &ws,
        &home,
        &missing_py,
        &[
            "init",
            "--target",
            jar_path.to_str().unwrap(),
            "--kind",
            "binary",
            "--mode",
            "migration",
            "--isolation",
            "clean-room",
            "--trust",
            "sandbox-only",
            "--profile",
            "generic",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");

    let draft_path = ws.join("draft.json");
    fs::write(
        &draft_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "subsystems": [{"name": "custom_sub", "summary": "authored", "entry_points": ["entry.Main"]}],
            "dependencies": ["custom.dep.jar"],
            "slices": [{"id": "s1", "group": "core", "order": 1, "depends_on": []}]
        }))
        .unwrap(),
    )
    .unwrap();

    let (code, rec_out, rec_err) = run_recast(
        &ws,
        &home,
        &missing_py,
        &["recon", "--input", draft_path.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stdout: {rec_out}\nstderr: {rec_err}");
    let rec: Value = serde_json::from_str(&rec_out).unwrap();
    assert_eq!(rec["recon"]["subsystems"].as_array().unwrap().len(), 1);
    assert_eq!(rec["recon"]["subsystems"][0]["name"], "custom_sub");
    assert_eq!(rec["recon"]["dependencies"], json!(["custom.dep.jar"]));
}

#[test]
fn triage_classifies_unpacked_electron_app_folders_by_root_package_json() {
    let dir = TempDir::new().unwrap();

    // 1. The repository fixture: package.json at the folder root, `main` requires electron,
    //    no electron dependency declared (the shape of an extracted app.asar).
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("fixtures")
        .join("stage2_samples")
        .join("electron_app");
    let res = triage_target(&target_for(&fixture), &FailDiec, dir.path()).unwrap();
    assert_eq!(res.subprofile, "desktop:electron");
    assert_eq!(res.format, "electron-unpacked");
    assert_eq!(res.compiler_or_runtime.as_deref(), Some("Electron"));

    // 2. Source checkout: electron declared in devDependencies, default `main` entry.
    let source = dir.path().join("source_checkout");
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join("package.json"),
        r#"{"name":"notes","devDependencies":{"electron":"^30.0.0"}}"#,
    )
    .unwrap();
    let res = triage_target(&target_for(&source), &FailDiec, dir.path()).unwrap();
    assert_eq!(res.subprofile, "desktop:electron");

    // 3. ES module entry importing electron.
    let esm = dir.path().join("esm_app");
    fs::create_dir_all(esm.join("dist")).unwrap();
    fs::write(esm.join("package.json"), r#"{"name":"notes","main":"dist/main.mjs"}"#).unwrap();
    fs::write(
        esm.join("dist").join("main.mjs"),
        "import { app, BrowserWindow } from 'electron';\napp.whenReady();\n",
    )
    .unwrap();
    let res = triage_target(&target_for(&esm), &FailDiec, dir.path()).unwrap();
    assert_eq!(res.subprofile, "desktop:electron");

    // 4. resources/app/ without runtime marker files, recognized through its main entry.
    let install = dir.path().join("install");
    fs::create_dir_all(install.join("resources").join("app")).unwrap();
    fs::write(
        install.join("resources").join("app").join("package.json"),
        r#"{"name":"notes","main":"main.js"}"#,
    )
    .unwrap();
    fs::write(
        install.join("resources").join("app").join("main.js"),
        "const { app } = require(\"electron\");\n",
    )
    .unwrap();
    let res = triage_target(&target_for(&install), &FailDiec, dir.path()).unwrap();
    assert_eq!(res.subprofile, "desktop:electron");

    // 5. A plain Node project stays unrecognized, and the error names the supported layouts.
    let node = dir.path().join("node_project");
    fs::create_dir_all(&node).unwrap();
    fs::write(
        node.join("package.json"),
        r#"{"name":"api","main":"server.js","dependencies":{"express":"^4"}}"#,
    )
    .unwrap();
    fs::write(node.join("server.js"), "const express = require('express');\n").unwrap();
    let err = triage_target(&target_for(&node), &FailDiec, dir.path()).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    let msg = err.to_string();
    assert!(msg.contains("Electron"), "{msg}");
    assert!(msg.contains(".app"), "{msg}");

    // 6. A `main` path escaping the folder is never read.
    let escape = dir.path().join("escape_app");
    fs::create_dir_all(&escape).unwrap();
    fs::write(dir.path().join("outside.js"), "require('electron')\n").unwrap();
    fs::write(escape.join("package.json"), r#"{"name":"x","main":"../outside.js"}"#).unwrap();
    assert!(triage_target(&target_for(&escape), &FailDiec, dir.path()).is_err());
}
