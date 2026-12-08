use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn py() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

fn recast(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .env("RECAST_PYTHON", py())
        .env("PYTHONPATH", root().join("bridges"))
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
fn desktop_native_fixture_triage_ghidra_stale_pid_and_trust_denial() {
    let dir = TempDir::new().unwrap();
    let c_src = root().join("fixtures/tiny_c_bin/main.c");
    let bin = dir
        .path()
        .join(if cfg!(windows) { "tiny.exe" } else { "tiny" });
    // Compile tiny_c_bin fixture when a C compiler is present; fall back to synthetic ELF carrying the fixture magic.
    let compiled = ["cc", "gcc", "clang"].iter().any(|cc| {
        Command::new(cc)
            .args([c_src.to_str().unwrap(), "-o", bin.to_str().unwrap()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    });
    if !compiled {
        fs::write(
            &bin,
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x3e\x00RECAST_FIXTURE_MAGIC_V1\x00",
        )
        .unwrap();
    }

    assert_eq!(
        recast(
            dir.path(),
            &[
                "init",
                "--target",
                bin.to_str().unwrap(),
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
                "--json"
            ]
        )
        .0,
        0
    );
    assert_eq!(
        recast(
            dir.path(),
            &[
                "tool",
                "desktop:native",
                "frida_runner",
                "--params",
                r#"{"hooks":[]}"#,
                "--confirm-target-exec",
                "--json"
            ]
        )
        .0,
        2
    );

    // Plant stale PID descriptor; recast ghidra start recovers and serves queries.
    fs::create_dir_all(dir.path().join(".recast/runtime")).unwrap();
    fs::write(
        dir.path().join(".recast/runtime/ghidra.json"),
        r#"{"pid":999999,"port":1,"token":"stale","binary_sha256":"0","started_at":"2026-01-01T00:00:00Z","idle_timeout_secs":60}"#,
    )
    .unwrap();
    let (c, out, err) = recast(
        dir.path(),
        &[
            "ghidra",
            "start",
            "--backend",
            "stub",
            "--idle-timeout",
            "30",
            "--json",
        ],
    );
    assert_eq!(c, 0, "stderr: {err}");
    assert!(serde_json::from_str::<Value>(&out).unwrap()["port"].as_u64().unwrap() > 0);
    let (c, q, _) = recast(
        dir.path(),
        &[
            "ghidra",
            "query",
            "list_strings",
            "--params",
            r#"{"filter":"RECAST_FIXTURE"}"#,
            "--json",
        ],
    );
    assert_eq!(c, 0);
    assert!(q.contains("RECAST_FIXTURE_MAGIC_V1"));
    assert_eq!(recast(dir.path(), &["ghidra", "stop", "--json"]).0, 0);
}

#[test]
fn web_fixture_cdp_har_sqlite_diff_and_recon_milestone() {
    let dir = TempDir::new().unwrap();
    let fdir = root().join("fixtures/local_http_sqlite");
    let db = dir.path().join("shop.sqlite");
    let mut srv = Command::new(py())
        .args([
            fdir.join("server.py").to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--seed",
            fdir.join("seed.sql").to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(srv.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let _guard = ServerGuard(srv);
    let url = ready.trim().strip_prefix("READY ").unwrap().to_string();

    assert_eq!(
        recast(
            dir.path(),
            &[
                "init",
                "--target",
                &url,
                "--kind",
                "web",
                "--mode",
                "migration",
                "--isolation",
                "legacy-port",
                "--trust",
                "trusted",
                "--profile",
                "web",
                "--subprofile",
                "web",
                "--json"
            ]
        )
        .0,
        0
    );
    let cdp_params = serde_json::json!({"url": url, "backend": "http"}).to_string();
    let (c, out, err) = recast(
        dir.path(),
        &["tool", "web", "web_cdp", "--params", &cdp_params, "--json"],
    );
    assert_eq!(c, 0, "stderr: {err}");
    assert!(out.contains("Fixture Shop"));

    let base_copy = dir.path().join("base.sqlite");
    fs::copy(&db, &base_copy).unwrap();
    let (c, _, err) = recast(dir.path(), &["recon", "--skip-bridges", "--json"]);
    assert_eq!(c, 0, "stderr: {err}");
    assert!(recast(dir.path(), &["pause", "status", "--json"])
        .1
        .contains("after_recon"));
    assert_eq!(
        recast(
            dir.path(),
            &[
                "diff",
                "sqlite",
                base_copy.to_str().unwrap(),
                db.to_str().unwrap(),
                "--json"
            ]
        )
        .0,
        0
    );
}

#[test]
fn recon_skip_bridges_succeeds_even_with_nonexistent_recast_python() {
    let dir = TempDir::new().unwrap();
    let bin = dir.path().join("sample.bin");
    fs::write(
        &bin,
        b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x3e\x00RECAST_FIXTURE_MAGIC_V1\x00",
    )
    .unwrap();

    assert_eq!(
        recast(
            dir.path(),
            &[
                "init",
                "--target",
                bin.to_str().unwrap(),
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
            ]
        )
        .0,
        0
    );

    let missing_py = dir.path().join("nonexistent_python_bin");
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(dir.path())
        .env("RECAST_PYTHON", &missing_py)
        .env("HOME", dir.path())
        .env("USERPROFILE", dir.path())
        .args(["recon", "--skip-bridges", "--json"])
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(code, 0, "stdout: {stdout}\nstderr: {stderr}");
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["state"]["recon_completed"], true);
    assert_eq!(parsed["slices"][0]["id"], "s1");
}

#[test]
fn web_recon_without_skip_bridges_falls_back_to_http_when_playwright_absent() {
    let dir = TempDir::new().unwrap();
    let fdir = root().join("fixtures/local_http_sqlite");
    let db = dir.path().join("shop.sqlite");
    let mut srv = Command::new(py())
        .args([
            fdir.join("server.py").to_str().unwrap(),
            "--db",
            db.to_str().unwrap(),
            "--seed",
            fdir.join("seed.sql").to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(srv.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let _guard = ServerGuard(srv);
    let url = ready.trim().strip_prefix("READY ").unwrap().to_string();

    assert_eq!(
        recast(
            dir.path(),
            &[
                "init",
                "--target",
                &url,
                "--kind",
                "web",
                "--mode",
                "migration",
                "--isolation",
                "legacy-port",
                "--trust",
                "trusted",
                "--profile",
                "web",
                "--subprofile",
                "web",
                "--json"
            ]
        )
        .0,
        0
    );

    let (c, out, err) = recast(dir.path(), &["recon", "--json"]);
    assert_eq!(c, 0, "stdout: {out}\nstderr: {err}");
    let parsed: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["recon"]["subsystems"][0]["name"], "web_surface");
}
