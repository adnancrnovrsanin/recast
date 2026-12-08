use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Map, Value};
use tempfile::TempDir;

use recast::bridge_host::BridgeHost;
use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::profile_registry::electron_asar::{
    locate_asar, parse_asar_header, DesktopElectronAdapter,
};
use recast::profile_registry::{ActionContext, ProfileAdapter};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::schema::recon::TriageResult;
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;

struct FakeProbe {
    bins: HashMap<String, PathBuf>,
}

impl FakeProbe {
    fn empty() -> Self {
        Self {
            bins: HashMap::new(),
        }
    }

    fn with_python() -> Self {
        Self {
            bins: HashMap::from([("python".to_string(), PathBuf::from("python"))]),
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
        if cfg!(windows) {
            "windows"
        } else {
            "macos"
        }
    }
}

struct RecordingRunner {
    calls: Mutex<Vec<CommandRequest>>,
}

impl RecordingRunner {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<CommandRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for RecordingRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.clone());
        Ok(CommandOutput {
            exit_code: 0,
            stdout: json!({
                "ok": true,
                "summary": {
                    "mode": "attach",
                    "backend": "http",
                    "title": "Electron Notes"
                },
                "vault_artifacts": []
            })
            .to_string(),
            stderr: String::new(),
        })
    }
}

fn make_electron_project(location: &str, trust: TrustLevel) -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        trust,
        "desktop",
        "desktop:electron",
        "binary",
        location,
    )
}

fn make_triage() -> TriageResult {
    TriageResult {
        tool: "rust-headers".to_string(),
        format: "asar".to_string(),
        arch: "js".to_string(),
        subprofile: "desktop:electron".to_string(),
        compiler_or_runtime: Some("Electron".to_string()),
        bundle_id: None,
        details: json!({}),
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

enum AsarTestEntry<'a> {
    File(&'a [&'a str], &'a [u8]),
    UnpackedFile(&'a [&'a str], usize),
    Symlink(&'a [&'a str], &'a str),
}

fn insert_asar_entry(root: &mut Map<String, Value>, path: &[&str], leaf: Value) {
    let (head, tail) = path.split_first().unwrap();
    if tail.is_empty() {
        root.insert((*head).to_string(), leaf);
        return;
    }
    let dir_entry = root
        .entry((*head).to_string())
        .or_insert_with(|| json!({"files": {}}));
    let files_map = dir_entry
        .as_object_mut()
        .unwrap()
        .get_mut("files")
        .unwrap()
        .as_object_mut()
        .unwrap();
    insert_asar_entry(files_map, tail, leaf);
}

fn write_asar_archive(path: &Path, entries: &[AsarTestEntry<'_>]) {
    let mut root_files = Map::new();
    let mut payload = Vec::new();
    for entry in entries {
        match entry {
            AsarTestEntry::File(segs, bytes) => {
                let offset = payload.len();
                payload.extend_from_slice(bytes);
                insert_asar_entry(
                    &mut root_files,
                    segs,
                    json!({
                        "size": bytes.len(),
                        "offset": offset.to_string(),
                    }),
                );
            }
            AsarTestEntry::UnpackedFile(segs, size) => {
                insert_asar_entry(
                    &mut root_files,
                    segs,
                    json!({
                        "size": size,
                        "unpacked": true,
                    }),
                );
            }
            AsarTestEntry::Symlink(segs, target) => {
                insert_asar_entry(&mut root_files, segs, json!({"link": target}));
            }
        }
    }
    let header = Value::Object(Map::from_iter([(
        "files".to_string(),
        Value::Object(root_files),
    )]));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, encode_asar_bytes(&header, &payload)).unwrap();
}

#[test]
fn electron_adapter_reads_asar_seeds_recon_rejects_malformed_and_traversal_and_gates_cdp() {
    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("app_dir");
    let asar_path = app_dir.join("resources").join("app.asar");
    let pkg_json = serde_json::to_vec(&json!({
        "name": "electron-notes",
        "version": "1.0.0",
        "main": "main.js",
        "dependencies": {
            "zod": "^3.0.0"
        }
    }))
    .unwrap();
    let main_js = b"const { app } = require('electron');\nconsole.log('main');\n";
    let preload_js = b"// exposes window.api\nwindow.api = { ping: () => 'pong' };\n";
    write_asar_archive(
        &asar_path,
        &[
            AsarTestEntry::File(&["package.json"], &pkg_json),
            AsarTestEntry::File(&["main.js"], main_js),
            AsarTestEntry::File(&["renderer", "preload.js"], preload_js),
        ],
    );

    let vault_dir = dir.path().join(".recast/vault");
    let project_sandbox = make_electron_project("app_dir", TrustLevel::SandboxOnly);
    let triage = make_triage();
    let probe = FakeProbe::empty();
    let runner_sandbox = RecordingRunner::new();
    let ctx_sandbox = ActionContext {
        project: &project_sandbox,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner_sandbox,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };

    let listed = DesktopElectronAdapter
        .execute("asar_list", json!({}), &ctx_sandbox)
        .unwrap();
    assert_eq!(listed["summary"]["file_count"], 3);
    assert!(listed["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/electron/"));
    assert!(dir
        .path()
        .join(listed["vault_artifacts"][0]["vault_path"].as_str().unwrap())
        .is_file());

    let read = DesktopElectronAdapter
        .execute(
            "asar_read",
            json!({"entry_path": "renderer/preload.js"}),
            &ctx_sandbox,
        )
        .unwrap();
    assert!(read["summary"]["preview"]
        .as_str()
        .unwrap()
        .contains("window.api"));
    assert!(read["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/electron/"));

    let extract_dir = dir.path().join("extracted");
    let extracted = DesktopElectronAdapter
        .execute(
            "asar_extract",
            json!({"dest_dir": extract_dir}),
            &ctx_sandbox,
        )
        .unwrap();
    assert_eq!(extracted["summary"]["extracted_count"], 3);
    assert_eq!(fs::read(extract_dir.join("main.js")).unwrap(), main_js);

    let recon = DesktopElectronAdapter
        .recon_probe(&ctx_sandbox, &triage)
        .unwrap();
    assert!(recon
        .subsystems
        .iter()
        .any(|s| s.entry_points.contains(&"main.js".to_string())));
    assert!(recon.dependencies.contains(&"zod".to_string()));

    // Out-of-bounds Pickle header fails exit 2 without panicking.
    assert_eq!(
        parse_asar_header(&[4, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap_err()
            .exit_code(),
        2
    );

    // Traversal (".." dir) and symlink escape ("../../outside") reject BEFORE writing earlier harmless "aaa_ok.txt".
    let evil_asar = dir.path().join("evil.asar");
    write_asar_archive(
        &evil_asar,
        &[
            AsarTestEntry::File(&["aaa_ok.txt"], b"safe"),
            AsarTestEntry::File(&["..", "escape.txt"], b"pwn"),
        ],
    );
    let bad_dest = dir.path().join("bad_dest");
    assert!(matches!(
        DesktopElectronAdapter
            .execute(
                "asar_extract",
                json!({"asar_path": evil_asar, "dest_dir": bad_dest}),
                &ctx_sandbox,
            )
            .unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(!bad_dest.join("aaa_ok.txt").exists());

    let sym_asar = dir.path().join("sym.asar");
    write_asar_archive(
        &sym_asar,
        &[
            AsarTestEntry::File(&["aaa_ok.txt"], b"safe"),
            AsarTestEntry::Symlink(&["sym_link"], "../../outside"),
        ],
    );
    let sym_dest = dir.path().join("sym_dest");
    assert!(matches!(
        DesktopElectronAdapter
            .execute(
                "asar_extract",
                json!({"asar_path": sym_asar, "dest_dir": sym_dest}),
                &ctx_sandbox,
            )
            .unwrap_err(),
        RecastError::PathTraversal { .. }
    ));
    assert!(!sym_dest.join("aaa_ok.txt").exists());

    // electron_cdp returns TrustDenied under sandbox-only before checking bridge_host or spawning anything.
    assert!(matches!(
        DesktopElectronAdapter
            .execute("electron_cdp", json!({"cdp_port": 9222}), &ctx_sandbox)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert!(runner_sandbox.calls().is_empty());

    // Trusted electron_cdp dispatches action="electron_cdp" to recast_bridges.web_cdp.
    let host = BridgeHost {
        python_exe: PathBuf::from("python"),
    };
    let project_trusted = make_electron_project("app_dir", TrustLevel::Trusted);
    let runner_trusted = RecordingRunner::new();
    let ctx_trusted = ActionContext {
        project: &project_trusted,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner_trusted,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };
    let ok = DesktopElectronAdapter
        .execute("electron_cdp", json!({"cdp_port": 9222}), &ctx_trusted)
        .unwrap();
    let calls = runner_trusted.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].args, vec!["-m", "recast_bridges.web_cdp"]);
    let sent_stdin: Value = serde_json::from_slice(calls[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(
        (ok["ok"].as_bool(), sent_stdin["action"].as_str()),
        (Some(true), Some("electron_cdp"))
    );
}

#[test]
fn electron_adapter_locates_variants_probes_unpacked_and_validates_params() {
    let dir = TempDir::new().unwrap();

    // 1. locate_asar supports direct .asar, resources/app.asar, Contents/Resources/app.asar, sibling resources/app.asar.
    let direct = dir.path().join("direct.asar");
    fs::write(&direct, b"dummy").unwrap();
    assert_eq!(locate_asar(&direct).as_deref(), Some(direct.as_path()));

    let win_dir = dir.path().join("win_app");
    let win_asar = win_dir.join("resources").join("app.asar");
    fs::create_dir_all(win_asar.parent().unwrap()).unwrap();
    fs::write(&win_asar, b"dummy").unwrap();
    let win_exe = win_dir.join("App.exe");
    fs::write(&win_exe, b"MZ").unwrap();
    assert_eq!(locate_asar(&win_dir).as_deref(), Some(win_asar.as_path()));
    assert_eq!(locate_asar(&win_exe).as_deref(), Some(win_asar.as_path()));

    let mac_app = dir.path().join("Notes.app");
    let mac_asar = mac_app.join("Contents").join("Resources").join("app.asar");
    fs::create_dir_all(mac_asar.parent().unwrap()).unwrap();
    fs::write(&mac_asar, b"dummy").unwrap();
    assert_eq!(locate_asar(&mac_app).as_deref(), Some(mac_asar.as_path()));

    let plain = dir.path().join("plain.bin");
    fs::write(&plain, b"ELF").unwrap();
    assert_eq!(locate_asar(&plain), None);

    // 2. Unpacked resources/app/package.json seeds recon_probe when no .asar exists.
    let unpacked_dir = dir.path().join("unpacked_app");
    let unpacked_pkg_dir = unpacked_dir.join("resources").join("app");
    fs::create_dir_all(&unpacked_pkg_dir).unwrap();
    fs::write(
        unpacked_pkg_dir.join("package.json"),
        serde_json::to_vec(&json!({
            "name": "unpacked-notes",
            "main": "dist/main.js",
            "dependencies": {
                "sqlite3": "^5.1.0"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(unpacked_pkg_dir.join("dist")).unwrap();
    fs::write(unpacked_pkg_dir.join("dist/main.js"), b"// main").unwrap();
    fs::write(unpacked_pkg_dir.join("preload.js"), b"// preload").unwrap();

    let vault_dir = dir.path().join(".recast/vault");
    let project_unpacked = make_electron_project("unpacked_app", TrustLevel::SandboxOnly);
    let runner = RecordingRunner::new();
    let probe = FakeProbe::with_python();
    let home = dir.path().join("home");
    let ctx_unpacked = ActionContext {
        project: &project_unpacked,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: Some(&home),
    };
    let recon_unpacked = DesktopElectronAdapter
        .recon_probe(&ctx_unpacked, &make_triage())
        .unwrap();
    assert!(recon_unpacked
        .subsystems
        .iter()
        .any(|s| s.entry_points.contains(&"dist/main.js".to_string())));
    assert!(recon_unpacked.dependencies.contains(&"sqlite3".to_string()));

    // 3. probe_tools delegates to run_doctor("desktop:electron", ...).
    assert_eq!(DesktopElectronAdapter.subprofile(), "desktop:electron");
    let tools = DesktopElectronAdapter.probe_tools(&probe, &home).unwrap();
    assert!(tools
        .iter()
        .any(|t| t.name == "python" && t.required && t.installed));

    // 4. electron_cdp launch:true defaults executable when omitted.
    let host = BridgeHost {
        python_exe: PathBuf::from("python"),
    };
    let project_launch = make_electron_project("win_app/App.exe", TrustLevel::Trusted);
    let ctx_launch = ActionContext {
        project: &project_launch,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: Some(&host),
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: Some(&home),
    };
    DesktopElectronAdapter
        .execute("electron_cdp", json!({"launch": true}), &ctx_launch)
        .unwrap();
    let calls = runner.calls();
    let sent: Value = serde_json::from_slice(calls[0].stdin.as_deref().unwrap()).unwrap();
    assert_eq!(
        Path::new(sent["params"]["executable"].as_str().unwrap()),
        win_exe.as_path()
    );

    // 5. Malformed ASAR bounds and parameter validation fail with exit 2.
    assert_eq!(parse_asar_header(&[4, 0, 0, 0]).unwrap_err().exit_code(), 2);
    assert_eq!(
        parse_asar_header(&encode_asar_bytes(&json!({"not_files": {}}), b""))
            .unwrap_err()
            .exit_code(),
        2
    );
    let truncated_payload_asar = dir.path().join("truncated_payload.asar");
    let trunc_header = json!({"files": {"a.js": {"size": 100, "offset": "0"}}});
    fs::write(&truncated_payload_asar, encode_asar_bytes(&trunc_header, b"abc")).unwrap();
    assert_eq!(
        DesktopElectronAdapter
            .execute(
                "asar_list",
                json!({"asar_path": truncated_payload_asar}),
                &ctx_unpacked
            )
            .unwrap_err()
            .exit_code(),
        2
    );

    // 6. Shared ui_tree and tshark actions are supported and trust-gated under sandbox-only.
    assert!(DesktopElectronAdapter
        .supported_actions()
        .contains(&"ui_tree_snapshot"));
    assert!(DesktopElectronAdapter
        .supported_actions()
        .contains(&"tshark_capture"));
    assert!(matches!(
        DesktopElectronAdapter
            .execute("tshark_capture", json!({"interface": "eth0"}), &ctx_unpacked)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert!(matches!(
        DesktopElectronAdapter
            .execute("ui_tree_screenshot", json!({"raw_tree": {}}), &ctx_unpacked)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert_eq!(
        DesktopElectronAdapter
            .execute("unknown_action", json!({}), &ctx_unpacked)
            .unwrap_err()
            .exit_code(),
        2
    );
}

fn create_test_dir_symlink(target: &Path, link: &Path) {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).unwrap();
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target, link).is_err() {
            let resolved = if target.is_relative() {
                link.parent().unwrap().join(target)
            } else {
                target.to_path_buf()
            };
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &resolved.to_string_lossy(),
                ])
                .status()
                .unwrap();
            assert!(
                status.success(),
                "failed creating symlink or junction at {}",
                link.display()
            );
        }
    }
}

#[test]
fn electron_asar_extract_rejects_unpacked_sidecar_symlink_before_creating_dest_files() {
    let dir = TempDir::new().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.bin"), b"leak").unwrap();

    let asar_path = dir.path().join("unpacked_sym.asar");
    write_asar_archive(
        &asar_path,
        &[
            AsarTestEntry::File(&["aaa_ok.txt"], b"safe"),
            AsarTestEntry::UnpackedFile(&["sub", "secret.bin"], 4),
        ],
    );
    let unpacked_dir = dir.path().join("unpacked_sym.asar.unpacked");
    fs::create_dir_all(&unpacked_dir).unwrap();
    create_test_dir_symlink(&outside, &unpacked_dir.join("sub"));

    let vault_dir = dir.path().join(".recast/vault");
    let project = make_electron_project("unpacked_sym.asar", TrustLevel::SandboxOnly);
    let probe = FakeProbe::empty();
    let runner = RecordingRunner::new();
    let ctx = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };

    let dest_dir = dir.path().join("dest_unpacked_sym");
    let err = DesktopElectronAdapter
        .execute(
            "asar_extract",
            json!({"asar_path": asar_path, "dest_dir": dest_dir}),
            &ctx,
        )
        .unwrap_err();
    assert!(matches!(err, RecastError::PathTraversal { .. }));
    assert!(!dest_dir.join("aaa_ok.txt").exists());
    assert!(!dest_dir.exists());
}
