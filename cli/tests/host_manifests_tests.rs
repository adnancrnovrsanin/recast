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
