use std::fs;
use std::path::PathBuf;
use serde_json::Value;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn json(rel: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(root().join(rel)).unwrap()).unwrap()
}

#[test]
fn validates_all_four_host_manifests_hooks_and_skills() {
    assert_eq!(
        (
            json(".claude-plugin/plugin.json")["name"].as_str(),
            json(".claude-plugin/plugin.json")["license"].as_str()
        ),
        (Some("recast"), Some("Apache-2.0"))
    );
    assert_eq!(
        json(".claude-plugin/marketplace.json")["plugins"][0]["source"],
        "./"
    );
    assert_eq!(
        (
            json(".codex-plugin/plugin.json")["skills"].as_str(),
            json(".codex-plugin/plugin.json")["hooks"].as_str()
        ),
        (Some("./skills/"), Some("./hooks/codex-hooks.json"))
    );
    assert_eq!(
        json(".agents/plugins/marketplace.json")["plugins"][0]["name"],
        "recast"
    );

    assert_eq!(
        json("hooks/hooks.json")["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "recast hook session-start --host claude"
    );
    assert_eq!(
        json("hooks/hooks.json")["hooks"]["Stop"][0]["hooks"][0]["command"],
        "recast hook stop --host claude"
    );
    assert_eq!(
        json("hooks/codex-hooks.json")["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        "recast hook session-start --host codex"
    );
    assert_eq!(
        json("hooks/codex-hooks.json")["hooks"]["Stop"][0]["hooks"][0]["command"],
        "recast hook stop --host codex"
    );
    assert_eq!(json("plugin.json")["name"], "recast");
    assert_eq!(json("plugin.json")["version"], "0.1.0");
    assert_eq!(json("plugin.json")["license"], "Apache-2.0");
    assert_eq!(
        json("hooks.json")["recast"]["SessionStart"][0]["command"],
        "recast hook session-start --host antigravity"
    );
    assert_eq!(
        json("hooks.json")["recast"]["Stop"][0]["command"],
        "recast hook stop --host antigravity"
    );
    assert_eq!(json(".opencode-plugin/package.json")["type"], "module");
    assert_eq!(
        json(".opencode-plugin/package.json")["exports"]["."],
        "./index.js"
    );

    for skill in ["recast", "recast-study"] {
        let md = fs::read_to_string(root().join("skills").join(skill).join("SKILL.md")).unwrap();
        let yaml =
            fs::read_to_string(root().join("skills").join(skill).join("agents/openai.yaml"))
                .unwrap();
        assert!(
            md.contains("disable-model-invocation: true")
                && yaml.contains("allow_implicit_invocation: false"),
            "skill {skill} must disable implicit/model invocation"
        );
        assert!(
            !md.contains("Call the Skill tool"),
            "skill {skill} must stay host-neutral"
        );
    }

    let recast_md = fs::read_to_string(root().join("skills/recast/SKILL.md")).unwrap();
    assert!(recast_md.contains("references/analyst-brief.md"));
    assert!(recast_md.contains("references/builder-brief.md"));
    assert!(recast_md.contains("recast status --json"));
    assert!(recast_md.contains("OpenCode"));

    let study_md = fs::read_to_string(root().join("skills/recast-study/SKILL.md")).unwrap();
    assert!(study_md.contains("recast study start"));
    assert!(study_md.contains("active_run"));

    let builder =
        fs::read_to_string(root().join("skills/recast/references/builder-brief.md")).unwrap();
    for term in ["tdd", "craft", "look", "diagnose", "inspect", "verify", "clean-room", "candidate_image", "--install-lucy"] {
        assert!(builder.contains(term), "builder brief missing {term}");
    }
    assert!(
        builder.contains(".recast/vault/"),
        "builder brief must state the Vault ban path"
    );

    let analyst = fs::read_to_string(root().join("skills/recast/references/analyst-brief.md")).unwrap();
    for term in ["desktop:dotnet", "desktop:java", "desktop:electron", "desktop:pyinstaller", "tshark", "ui_tree", "rea", "compare.md", "rubric.json"] {
        assert!(analyst.contains(term), "analyst brief missing {term}");
    }
    assert!(recast_md.contains("--cfr-jar"), "recast skill missing --cfr-jar setup guidance");
    assert!(recast_md.contains("--install-lucy"), "recast skill missing --install-lucy setup guidance");
    assert!(recast_md.contains("project ui-check --lucy"), "recast skill missing project ui-check --lucy guidance");
    assert!(recast_md.contains("look-compare.mjs"), "recast skill missing look-compare.mjs guidance");
    for term in ["desktop:dotnet", "desktop:java", "desktop:electron", "desktop:pyinstaller", "tshark"] {
        assert!(study_md.contains(term), "recast-study skill missing {term}");
    }
}

fn read(rel: &str) -> String {
    fs::read_to_string(root().join(rel)).unwrap()
}

#[test]
fn stage3_skill_and_docs_mention_web_flow() {
    let skill = read("skills/recast/SKILL.md");
    for term in [
        "--source-dir",
        "recast component discover",
        "recast stack set target",
        "recast http record",
        "recast http check-add",
        "recast db check-add",
        "legacy-port",
    ] {
        assert!(skill.contains(term), "SKILL.md missing {term}");
    }
    let builder = read("skills/recast/references/builder-brief.md");
    assert!(
        builder.contains("stack set candidate") && builder.contains("seed.json") && builder.contains("source_dirs"),
        "builder brief missing the Candidate Stack, seed, or source directory rule"
    );
    let context = read("CONTEXT.md");
    for term in ["**Component**", "**Stack**", "**Snapshot**", "**Candidate**", "**Exchange**", "**Mask**"] {
        assert!(context.contains(term), "CONTEXT.md missing {term}");
    }
    for adr in ["0005", "0006", "0007"] {
        assert!(
            fs::read_dir(root().join("docs/adr"))
                .unwrap()
                .any(|e| e.unwrap().file_name().to_string_lossy().starts_with(adr)),
            "missing ADR {adr}"
        );
    }
    assert!(read("docs/USAGE.md").contains("recast http record"));
}

#[test]
fn stage3_docs_describe_the_built_behavior() {
    let analyst = read("skills/recast/references/analyst-brief.md");
    for term in ["har_record", "\"<masked>\"", "text_contains", "seed-export", "web:node", "rea_har_inspect"] {
        assert!(analyst.contains(term), "analyst brief missing {term}");
    }
    let draft = read("skills/recast/references/recon-draft.md");
    assert!(draft.contains("\"components\""), "recon draft must show the Slice components field");
    let skill = read("skills/recast/SKILL.md");
    for term in ["doctor --components", "component acquire", "stack set candidate", "db seed-export"] {
        assert!(skill.contains(term), "SKILL.md missing {term}");
    }
    let usage = read("docs/USAGE.md");
    for term in ["--consent-data", "--seed-cmd", "Docker", "entitled"] {
        assert!(usage.contains(term), "USAGE.md missing {term}");
    }
    let readme = read("README.md");
    for term in ["web:node", "recast stack", "recast http", "recast db", "0007"] {
        assert!(readme.contains(term), "README.md missing {term}");
    }
    let adr5 = read("docs/adr/0005-exchange-http-parity-checks.md");
    for term in ["status: accepted", "Considered options", "Consequences", "<masked>", "baseline stability", "arbitrary-precision"] {
        assert!(adr5.contains(term), "ADR 0005 missing {term}");
    }
    let adr6 = read("docs/adr/0006-web-subprofiles-compose-stage2-modules.md");
    for term in ["status: accepted", "Considered options", "Consequences", "web:node"] {
        assert!(adr6.contains(term), "ADR 0006 missing {term}");
    }
    let adr7 = read("docs/adr/0007-managed-stacks-and-snapshots.md");
    for term in ["status: accepted", "Considered options", "Consequences", "--seed-cmd", "override.yaml", ".recast/cache/snapshots"] {
        assert!(adr7.contains(term), "ADR 0007 missing {term}");
    }
}

#[test]
fn stage3_skill_briefs_match_cli_contracts() {
    let analyst = read("skills/recast/references/analyst-brief.md");
    assert!(
        analyst.contains("recorded HAR") && !analyst.contains("against the contract"),
        "analyst-brief.md must describe rea_endpoints_compare against a recorded HAR"
    );
    let draft = read("skills/recast/references/recon-draft.md");
    assert!(
        draft.contains("recorded HAR") && !draft.contains("against the contract"),
        "recon-draft.md must describe rea_endpoints_compare against a recorded HAR"
    );
    assert!(
        !draft.contains("\"components\": [\"notes-db\"]"),
        "recon-draft.md desktop SQLite sample must not carry components"
    );
    let builder = read("skills/recast/references/builder-brief.md");
    assert!(
        !builder.contains("unless you also keep a Snapshot") && builder.contains("--reset recreate"),
        "builder-brief.md must specify --reset recreate for Candidate Stacks without suggesting Candidate Snapshots"
    );
}

#[test]
fn skills_insist_on_installing_every_missing_doctor_dependency() {
    for rel in [
        "skills/recast/SKILL.md",
        "skills/recast-study/SKILL.md",
    ] {
        let md = read(rel);
        assert!(
            md.contains("\"installed\": false") && md.contains("stop and insist"),
            "{rel} must treat every missing doctor tool (installed: false) as needed and stop and insist on installing it"
        );
    }
    let analyst = read("skills/recast/references/analyst-brief.md");
    assert!(
        analyst.contains("insist on installing it") && analyst.contains("waived that dependency"),
        "analyst-brief.md must refuse silent fallback on missing dependencies unless explicitly waived"
    );
}
