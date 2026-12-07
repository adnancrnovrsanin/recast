use recast::schema::project::TrustLevel;
use recast::spec_linter::lint_spec;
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
