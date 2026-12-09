use recast::schema::project::TrustLevel;
use recast::spec_linter::{lint_source_paths, lint_spec};
use recast::trust_guard::{authorize, Confirmation, TrustAction};

#[test]
fn spec_linter_blocks_posix_and_windows_vault_paths_symbols_and_dumps() {
    assert!(lint_spec("# Clean\nUses HMAC-SHA256.\n", ".recast/vault").is_empty());
    let leaky = ".recast/vault/a.c\n.recast\\vault\\b.json\nFUN_00401234 sub_401000 DAT_140001000 LAB_004010a0\n// WARNING: Removing unreachable block\n00401000: 55 48 89 e5  push rbp\n";
    let v = lint_spec(leaky, ".recast/vault");
    let rules: Vec<&str> = v.iter().map(|x| x.rule.as_str()).collect();
    for expected in ["vault_path", "decompiler_symbol", "decompiler_marker", "disassembly_dump"] {
        assert!(rules.contains(&expected), "missing rule {expected}");
    }
    assert!(v.iter().filter(|x| x.rule == "vault_path").count() >= 2);
}

#[test]
fn trust_guard_enforces_sandbox_prompt_and_trusted_policies() {
    let act = TrustAction { tool: "frida_runner".into(), description: "hook".into(), target: "app.exe".into() };
    assert!(authorize(TrustLevel::Trusted, &act, Confirmation::None).is_ok());
    assert_eq!(authorize(TrustLevel::Prompt, &act, Confirmation::None).unwrap_err().exit_code(), 2);
    assert!(authorize(TrustLevel::Prompt, &act, Confirmation::ExplicitFlag).is_ok());
    assert!(authorize(TrustLevel::Prompt, &act, Confirmation::InteractiveApproved).is_ok());
    assert_eq!(authorize(TrustLevel::SandboxOnly, &act, Confirmation::ExplicitFlag).unwrap_err().exit_code(), 2);
    assert_eq!(authorize(TrustLevel::SandboxOnly, &act, Confirmation::InteractiveApproved).unwrap_err().exit_code(), 2);
}

#[test]
fn spec_linter_avoids_prose_false_positives_and_catches_windows_vault_arg() {
    let clean = "# Spec\n2026: summary of sub_task and Warning: check inputs.\n";
    assert!(lint_spec(clean, ".recast\\vault").is_empty());

    let leaky = "Read .recast/vault/trace.json\n0x401000: mov eax, ebx\n";
    let violations = lint_spec(leaky, ".recast\\vault");
    assert_eq!(violations.len(), 2);
    assert_eq!(violations[0].rule, "vault_path");
    assert_eq!(violations[0].line, 1);
    assert_eq!(violations[1].rule, "disassembly_dump");
    assert_eq!(violations[1].line, 2);
}

#[test]
fn source_paths_are_rejected_in_clean_room_specs() {
    let md = "Orders live in D:\\code\\shop\\api\\src\\orders.ts\nSee src/orders/service.ts for totals.\nOrders have totals.\n";
    let v = lint_source_paths(
        md,
        &["D:/code/shop".into()],
        &["src/orders/service.ts".into(), "README.md".into()],
    );
    let rules: Vec<(&str, usize)> = v.iter().map(|x| (x.rule.as_str(), x.line)).collect();
    assert_eq!(rules, [("source_dir_path", 1), ("source_file_path", 2)]);
}

#[test]
fn source_path_rules_respect_segment_boundaries_and_skip_empty_prefixes() {
    let md = "Sibling D:/code/shop2/api is another folder.\nThe file lives_in src/orders/service.tsx only.\nPlain README.md is one segment. Edit src/orders/service.ts, then stop.\nroot prefix is skipped\n";
    let v = lint_source_paths(
        md,
        &["D:/code/shop".into(), String::new(), "/".into()],
        &["src/orders/service.ts".into(), "README.md".into()],
    );
    let rules: Vec<(&str, usize)> = v.iter().map(|x| (x.rule.as_str(), x.line)).collect();
    assert_eq!(rules, [("source_file_path", 3)]);
}

#[test]
fn clean_room_build_fails_on_source_dir_path_in_spec() {
    let (dir, source) = clean_room_web_workspace_with_decided_slice();
    let spec = format!("# Orders\nThe handler sits in {source}/src/x.ts today.\n");
    std::fs::write(dir.path().join(".recast/slices/s1/spec.md"), spec).unwrap();
    let out = cli(dir.path(), &["slice", "build", "s1", "--json"]);
    assert_eq!(out.0, 1, "{}", out.1);
    assert!(out.1.contains("lint_failed") && out.1.contains("source_dir_path"), "{}", out.1);

    std::fs::write(dir.path().join(".recast/slices/s1/spec.md"), "# Orders\nOrders have totals.\n").unwrap();
    assert_eq!(cli(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
}

#[test]
fn clean_room_build_fails_on_source_file_path_from_inventory_evidence() {
    let (dir, _source) = clean_room_web_workspace_with_decided_slice();
    let components = cli(dir.path(), &["component", "list", "--json"]);
    let doc: serde_json::Value = serde_json::from_str(&components.1).unwrap();
    let id = doc["components"][0]["id"].as_str().unwrap().to_string();
    let acquire = cli(dir.path(), &["component", "acquire", &id, "--json"]);
    assert_eq!(acquire.0, 0, "{}", acquire.1);

    std::fs::write(
        dir.path().join(".recast/slices/s1/spec.md"),
        "# Orders\nSee src/orders/service.ts for totals.\n",
    )
    .unwrap();
    let out = cli(dir.path(), &["slice", "build", "s1", "--json"]);
    assert_eq!(out.0, 1, "{}", out.1);
    assert!(out.1.contains("lint_failed") && out.1.contains("source_file_path"), "{}", out.1);
    let shown = cli(dir.path(), &["slice", "show", "s1", "--json"]);
    assert!(shown.1.contains("\"decide\""), "slice must stay in decide: {}", shown.1);

    std::fs::write(dir.path().join(".recast/slices/s1/spec.md"), "# Orders\nOrders have totals.\n").unwrap();
    assert_eq!(cli(dir.path(), &["slice", "build", "s1", "--json"]).0, 0);
}

fn cli(cwd: &std::path::Path, args: &[&str]) -> (i32, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into())
}

/// A clean-room web workspace with one source directory and slice `s1` in Decide with one decision.
/// Returns the workspace and the canonical source directory as `init` stored it.
fn clean_room_web_workspace_with_decided_slice() -> (tempfile::TempDir, String) {
    use recast::schema::slice::SliceRecord;
    use recast::state_store::StateStore;

    let dir = tempfile::TempDir::new().unwrap();
    let src = dir.path().join("src-root");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("package.json"), "{\"name\":\"shop-api\",\"dependencies\":{\"express\":\"4.18.0\"}}\n").unwrap();
    std::fs::create_dir_all(src.join("src/orders")).unwrap();
    std::fs::write(src.join("src/orders/service.ts"), "export const total = 1;\n").unwrap();
    let init = cli(
        dir.path(),
        &[
            "init", "--source-dir", src.to_str().unwrap(), "--kind", "web", "--isolation", "clean-room",
            "--trust", "trusted", "--json",
        ],
    );
    assert_eq!(init.0, 0, "{}", init.1);
    let discover = cli(dir.path(), &["component", "discover", "--json"]);
    assert_eq!(discover.0, 0, "{}", discover.1);
    let discover = cli(dir.path(), &["component", "discover", "--json"]);
    assert_eq!(discover.0, 0, "{}", discover.1);
    let store = StateStore::new(dir.path());
    let source = store.load_project().unwrap().target.sources.unwrap().source_dirs[0].clone();
    store
        .mutate_atomically(|snap| {
            snap.state.recon_completed = true;
            snap.slices.insert("s1".into(), SliceRecord::planned("s1", "core", 1, vec![]));
            Ok(())
        })
        .unwrap();
    assert_eq!(cli(dir.path(), &["slice", "start", "s1", "--json"]).0, 0);
    let claim = [
        "claim", "add", "--id", "c1", "--slice", "s1", "--statement", "orders total", "--status", "inferred",
        "--json",
    ];
    assert_eq!(cli(dir.path(), &claim).0, 0);
    let decide = [
        "slice", "decide", "s1", "--behavior", "totals", "--kind", "parity", "--claim", "c1", "--json",
    ];
    assert_eq!(cli(dir.path(), &decide).0, 0);
    (dir, source)
}
