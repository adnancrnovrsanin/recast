use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use recast::setup_doctor::{wrap_command_for_platform, OsToolProbe, ToolProbe};

const SYNTHETIC_PCAP_HEADER: [u8; 24] = [
    0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn add_dir_classes_to_zip(
    writer: &mut ZipWriter<File>,
    base_dir: &Path,
    dir: &Path,
    opts: SimpleFileOptions,
) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            add_dir_classes_to_zip(writer, base_dir, &path, opts);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base_dir)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            writer.start_file(rel, opts).unwrap();
            writer.write_all(&fs::read(&path).unwrap()).unwrap();
        }
    }
}

fn run_recast(cwd: &Path, home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn init_sandbox_workspace(
    ws: &Path,
    home: &Path,
    target: &str,
    profile: &str,
    subprofile: Option<&str>,
) {
    let mut args = vec![
        "init",
        "--target",
        target,
        "--kind",
        "binary",
        "--mode",
        "migration",
        "--isolation",
        "clean-room",
        "--trust",
        "sandbox-only",
        "--profile",
        profile,
    ];
    if let Some(sub) = subprofile {
        args.push("--subprofile");
        args.push(sub);
    }
    args.push("--json");
    let (code, out, err) = run_recast(ws, home, &args);
    assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
}

#[test]
fn local_smoke_java_fixture_compiles_and_runs_jar_recon_and_optional_cfr() {
    let probe = OsToolProbe;
    let Some(javac_bin) = probe.which("javac") else {
        eprintln!("SKIPPING local_smoke_java_fixture_compiles_and_runs_jar_recon_and_optional_cfr: javac not found on PATH");
        return;
    };
    let Some(java_bin) = probe.which("java") else {
        eprintln!("SKIPPING local_smoke_java_fixture_compiles_and_runs_jar_recon_and_optional_cfr: java not found on PATH");
        return;
    };

    let samples_dir = repo_root().join("fixtures").join("stage2_samples");
    let java_src = samples_dir.join("HelloApp.java");
    let manifest_src = samples_dir.join("MANIFEST.MF");
    assert!(
        java_src.is_file(),
        "missing Java fixture source: {}",
        java_src.display()
    );
    assert!(
        manifest_src.is_file(),
        "missing Java manifest fixture: {}",
        manifest_src.display()
    );

    let dir = TempDir::new().unwrap();
    let classes_dir = dir.path().join("classes");
    let ws = dir.path().join("ws");
    let home = dir.path().join("home");
    fs::create_dir_all(&classes_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&home).unwrap();

    let (javac_prog, javac_args) = wrap_command_for_platform(
        &javac_bin,
        &[
            "-d".to_string(),
            classes_dir.to_string_lossy().into_owned(),
            java_src.to_string_lossy().into_owned(),
        ],
        probe.platform(),
    );
    let javac_out = Command::new(&javac_prog).args(&javac_args).output().unwrap();
    assert!(
        javac_out.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&javac_out.stderr)
    );

    let jar_path = ws.join("hello.jar");
    {
        let jar_file = File::create(&jar_path).unwrap();
        let mut writer = ZipWriter::new(jar_file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer.start_file("META-INF/MANIFEST.MF", opts).unwrap();
        writer.write_all(&fs::read(&manifest_src).unwrap()).unwrap();
        add_dir_classes_to_zip(&mut writer, &classes_dir, &classes_dir, opts);
        writer.finish().unwrap();
    }

    let (java_prog, java_args) = wrap_command_for_platform(
        &java_bin,
        &[
            "-jar".to_string(),
            jar_path.to_string_lossy().into_owned(),
        ],
        probe.platform(),
    );
    let java_out = Command::new(&java_prog).args(&java_args).output().unwrap();
    assert!(
        java_out.status.success(),
        "java -jar hello.jar failed: {}",
        String::from_utf8_lossy(&java_out.stderr)
    );

    init_sandbox_workspace(&ws, &home, "hello.jar", "generic", None);

    let (recon_code, recon_out, recon_err) = run_recast(&ws, &home, &["recon", "--json"]);
    assert_eq!(recon_code, 0, "stdout: {recon_out}\nstderr: {recon_err}");
    let recon_json: Value = serde_json::from_str(&recon_out).unwrap();
    assert_eq!(recon_json["recon"]["triage"]["subprofile"], "desktop:java");

    let (status_code, status_out, status_err) = run_recast(&ws, &home, &["status", "--json"]);
    assert_eq!(status_code, 0, "stdout: {status_out}\nstderr: {status_err}");
    let status_json: Value = serde_json::from_str(&status_out).unwrap();
    assert_eq!(status_json["project"]["subprofile"], "desktop:java");

    let (man_code, man_out, man_err) = run_recast(
        &ws,
        &home,
        &["tool", "desktop:java", "jar_manifest", "--json"],
    );
    assert_eq!(man_code, 0, "stdout: {man_out}\nstderr: {man_err}");
    let man_json: Value = serde_json::from_str(&man_out).unwrap();
    assert_eq!(
        man_json["result"]["summary"]["main_class"],
        "com.recast.sample.HelloApp"
    );

    let has_cfr = probe.which("cfr").is_some()
        || probe
            .env_var("RECAST_CFR_JAR")
            .is_some_and(|p| Path::new(&p).is_file());
    if has_cfr {
        let (cfr_code, cfr_out, cfr_err) = run_recast(
            &ws,
            &home,
            &[
                "tool",
                "desktop:java",
                "cfr_decompile",
                "--params",
                r#"{"class_name":"com.recast.sample.HelloApp"}"#,
                "--json",
            ],
        );
        assert_eq!(cfr_code, 0, "stdout: {cfr_out}\nstderr: {cfr_err}");
        let cfr_json: Value = serde_json::from_str(&cfr_out).unwrap();
        assert_eq!(cfr_json["result"]["ok"], true);
    } else {
        eprintln!("SKIPPING optional cfr_decompile smoke check: cfr and RECAST_CFR_JAR absent");
    }
}

#[test]
fn local_smoke_optional_tshark_ilspycmd_and_rea_when_installed() {
    let probe = OsToolProbe;
    let tshark_bin = probe.which("tshark");
    let rea_bin = probe.which("rea");
    let ilspy_bin = probe.which("ilspycmd");

    let mut checks_run = 0usize;

    if tshark_bin.is_some() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws_tshark");
        let home = dir.path().join("home_tshark");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join("dummy.exe"), b"MZ\0\0").unwrap();
        fs::write(ws.join("empty.pcap"), SYNTHETIC_PCAP_HEADER).unwrap();

        init_sandbox_workspace(&ws, &home, "dummy.exe", "desktop", Some("desktop:native"));

        let (tcode, tout, terr) = run_recast(
            &ws,
            &home,
            &[
                "tool",
                "desktop:native",
                "tshark_inspect",
                "--params",
                r#"{"pcap_path":"empty.pcap"}"#,
                "--json",
            ],
        );
        assert_eq!(tcode, 0, "stdout: {tout}\nstderr: {terr}");
        let tjson: Value = serde_json::from_str(&tout).unwrap();
        assert_eq!(tjson["result"]["ok"], true);
        assert_eq!(tjson["result"]["summary"]["packet_count"], 0);
        checks_run += 1;
    } else {
        eprintln!("SKIPPING optional tshark smoke check: tshark not found on PATH");
    }

    if rea_bin.is_some() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws_rea");
        let home = dir.path().join("home_rea");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::write(ws.join("dummy.exe"), b"MZ\0\0").unwrap();

        init_sandbox_workspace(&ws, &home, "dummy.exe", "desktop", Some("desktop:native"));

        let (rcode, rout, rerr) = run_recast(
            &ws,
            &home,
            &["tool", "desktop:native", "rea_providers", "--json"],
        );
        assert_eq!(rcode, 0, "stdout: {rout}\nstderr: {rerr}");
        let rjson: Value = serde_json::from_str(&rout).unwrap();
        assert_eq!(rjson["result"]["ok"], true);
        checks_run += 1;
    } else {
        eprintln!("SKIPPING optional rea smoke check: rea not found on PATH");
    }

    if let Some(ilspy) = ilspy_bin {
        let (prog, args) =
            wrap_command_for_platform(&ilspy, &["--version".to_string()], probe.platform());
        let out = Command::new(&prog).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "ilspycmd --version failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        checks_run += 1;
    } else {
        eprintln!("SKIPPING optional ilspycmd smoke check: ilspycmd not found on PATH");
    }

    if checks_run == 0 {
        eprintln!("SKIPPING local_smoke_optional_tshark_ilspycmd_and_rea_when_installed: none of tshark, rea, or ilspycmd installed");
    }
}
