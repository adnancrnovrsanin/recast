use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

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

#[test]
fn pilot_checklists_fetchers_and_readme_satisfy_stage1_contract() {
    let putty: Value = serde_json::from_str(
        &fs::read_to_string(root().join("pilots/puttygen/acceptance_checklist.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(putty["schema_version"].as_u64(), Some(1));
    assert_eq!(
        (
            putty["isolation_mode"].as_str(),
            putty["trust_level"].as_str(),
            putty["subprofile"].as_str(),
            putty["pinned_version"].as_str(),
        ),
        (
            Some("clean-room"),
            Some("trusted"),
            Some("desktop:native"),
            Some("0.83"),
        )
    );
    assert_eq!(
        putty["artifact"]["sha256"].as_str(),
        Some("b7d3b317e623948a735e01a495be16df20badeab62d7bf3cf1ba61367a92da86")
    );
    for term in [
        "Recon",
        "PPK",
        "RSA",
        "Ed25519",
        "ECDSA",
        "fingerprint",
        "passphrase",
        "OpenSSH",
        "GUI",
    ] {
        assert!(
            putty["required_slices"].to_string().contains(term),
            "puttygen missing {term}"
        );
    }

    let juice: Value = serde_json::from_str(
        &fs::read_to_string(root().join("pilots/juice-shop/acceptance_checklist.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(juice["schema_version"].as_u64(), Some(1));
    assert_eq!(
        (
            juice["isolation_mode"].as_str(),
            juice["trust_level"].as_str(),
            juice["subprofile"].as_str(),
            juice["pinned_tag"].as_str(),
        ),
        (
            Some("legacy-port"),
            Some("trusted"),
            Some("web"),
            Some("v17.1.1"),
        )
    );
    for term in [
        "Recon",
        "catalog",
        "auth",
        "pricing",
        "reviews",
        "addresses",
        "checkout",
        "order",
        "admin",
        "improve",
        "drop",
    ] {
        assert!(juice.to_string().contains(term), "juice-shop missing {term}");
    }

    let inside = root().join("pilots/puttygen/bad-dest");
    let repo_root = root();
    for s in [
        "pilots/puttygen/fetch_target.py",
        "pilots/juice-shop/fetch_target.py",
    ] {
        let script = root().join(s);
        let code_inside = Command::new(py())
            .args([script.to_str().unwrap(), "--dest", inside.to_str().unwrap()])
            .status()
            .unwrap()
            .code();
        assert_eq!(code_inside, Some(2), "{s} must refuse in-repo destination");

        let code_root = Command::new(py())
            .args([
                script.to_str().unwrap(),
                "--dest",
                repo_root.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .code();
        assert_eq!(code_root, Some(2), "{s} must refuse repo root destination");
    }

    let putty_playbook =
        fs::read_to_string(root().join("pilots/puttygen/PLAYBOOK.md")).unwrap();
    for term in [
        "clean-room",
        "desktop:native",
        "recast recon --input",
        "\"schema_version\": 1",
        "\"window_title\"",
        ".recast/vault/screenshots/",
        "claim refute",
        "reopened-first",
    ] {
        assert!(
            putty_playbook.contains(term),
            "puttygen PLAYBOOK.md missing {term}"
        );
    }
    for line in putty_playbook
        .lines()
        .filter(|l| l.contains("ui_tree_snapshot") || l.contains("ui_tree_screenshot"))
    {
        assert!(
            line.contains("\"window_title\""),
            "ui_tree command must use \"window_title\": {line}"
        );
        assert!(
            !line.contains("\"title\"") && !line.contains("\"out\""),
            "ui_tree command must not use \"title\" or \"out\": {line}"
        );
    }

    let juice_playbook =
        fs::read_to_string(root().join("pilots/juice-shop/PLAYBOOK.md")).unwrap();
    for term in [
        "legacy-port",
        "web",
        "recast recon --input",
        "\"schema_version\": 1",
        "diff sqlite",
        "parity",
        "improve",
        "drop",
    ] {
        assert!(
            juice_playbook.contains(term),
            "juice-shop PLAYBOOK.md missing {term}"
        );
    }

    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    for host in ["Claude Code", "Codex", "OpenCode", "Antigravity"] {
        assert!(readme.contains(host), "README missing {host}");
    }
    for term in ["Apache-2.0", "recast doctor", "recast setup", ".opencode-plugin"] {
        assert!(readme.contains(term), "README missing {term}");
    }
}
