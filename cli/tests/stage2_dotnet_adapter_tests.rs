use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::json;
use tempfile::TempDir;

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::{RecastError, Result};
use recast::profile_registry::dotnet_ilspy::DesktopDotnetAdapter;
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

    fn with_bins(pairs: &[(&str, &str)]) -> Self {
        let bins = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), PathBuf::from(v)))
            .collect();
        Self { bins }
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

struct RecordingIlspyRunner {
    calls: Mutex<Vec<CommandRequest>>,
    list_stdout: String,
    fail_with_exit: Option<i32>,
    nested_project_files: bool,
}

impl RecordingIlspyRunner {
    fn new(list_stdout: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            list_stdout: list_stdout.into(),
            fail_with_exit: None,
            nested_project_files: false,
        }
    }

    fn with_exit_error(code: i32) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            list_stdout: String::new(),
            fail_with_exit: Some(code),
            nested_project_files: false,
        }
    }

    fn with_nested_project(list_stdout: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            list_stdout: list_stdout.into(),
            fail_with_exit: None,
            nested_project_files: true,
        }
    }

    fn calls(&self) -> Vec<CommandRequest> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for RecordingIlspyRunner {
    fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
        self.calls.lock().unwrap().push(req.clone());
        if let Some(code) = self.fail_with_exit {
            return Ok(CommandOutput {
                exit_code: code,
                stdout: String::new(),
                stderr: "ilspycmd error".to_string(),
            });
        }

        if let Some(pos) = req.args.iter().position(|a| a == "-o") {
            if let Some(out_dir) = req.args.get(pos + 1) {
                let dir = Path::new(out_dir);
                if self.nested_project_files {
                    fs::create_dir_all(dir.join("Storage"))?;
                    fs::create_dir_all(dir.join("Billing"))?;
                    fs::write(dir.join("Storage/Repo.cs"), "// repo\n")?;
                    fs::write(dir.join("App.csproj"), "<Project />\n")?;
                    fs::write(dir.join("Billing/InvoiceEngine.cs"), "// engine\n")?;
                } else {
                    fs::create_dir_all(dir)?;
                    fs::write(
                        dir.join("InvoiceEngine.cs"),
                        "namespace Acme.Billing { public class InvoiceEngine {} }\n",
                    )?;
                }
            }
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            });
        }

        if req.args.first().map(String::as_str) == Some("-l") {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: self.list_stdout.clone(),
                stderr: String::new(),
            });
        }

        if req.args.first().map(String::as_str) == Some("-il") {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: ".class public auto ansi Acme.Billing.InvoiceEngine {}\n".to_string(),
                stderr: String::new(),
            });
        }

        Ok(CommandOutput {
            exit_code: 0,
            stdout: "namespace Acme.Billing { public class InvoiceEngine {} }\n".to_string(),
            stderr: String::new(),
        })
    }
}

fn make_dotnet_project(location: &str, trust: TrustLevel) -> ProjectConfig {
    ProjectConfig::new(
        ProjectMode::Migration,
        IsolationMode::CleanRoom,
        trust,
        "desktop",
        "desktop:dotnet",
        "binary",
        location,
    )
}

fn make_triage() -> TriageResult {
    TriageResult {
        tool: "rust-headers".to_string(),
        format: "pe32".to_string(),
        arch: "x86".to_string(),
        subprofile: "desktop:dotnet".to_string(),
        compiler_or_runtime: Some(".NET".to_string()),
        bundle_id: None,
        details: json!({}),
    }
}

#[test]
fn dotnet_adapter_builds_ilspycmd_args_stores_vault_artifacts_and_groups_recon_namespaces() {
    let dir = TempDir::new().unwrap();
    let dll_path = dir.path().join("AcmeApp.dll");
    fs::write(&dll_path, b"MZ\0\0").unwrap();
    let vault_dir = dir.path().join(".recast/vault");
    let project = make_dotnet_project("AcmeApp.dll", TrustLevel::SandboxOnly);
    let triage = make_triage();

    let probe_missing = FakeProbe::empty();
    let runner_missing = RecordingIlspyRunner::new("");
    let ctx_missing = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &runner_missing,
        confirmation: Confirmation::None,
        probe: &probe_missing,
        home_dir: None,
    };

    // Missing ilspycmd fails direct call exit 2 and returns empty recon_probe.
    let missing_err = DesktopDotnetAdapter
        .execute("ilspy_list_types", json!({}), &ctx_missing)
        .unwrap_err();
    assert!(matches!(missing_err, RecastError::ToolError { .. }));
    assert_eq!(missing_err.exit_code(), 2);
    assert!(missing_err
        .to_string()
        .contains("dotnet tool install -g ilspycmd"));
    assert!(DesktopDotnetAdapter
        .recon_probe(&ctx_missing, &triage)
        .unwrap()
        .subsystems
        .is_empty());
    assert!(runner_missing.calls().is_empty());

    // With ilspycmd present and sample stdout:
    let probe = FakeProbe::with_bins(&[("ilspycmd", "/usr/local/bin/ilspycmd")]);
    let runner = RecordingIlspyRunner::new(
        "Class <Module>\nClass Acme.Billing.InvoiceEngine\nClass Acme.Billing.TaxRule\nInterface Contoso.Storage.IRepo\n",
    );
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

    let listed = DesktopDotnetAdapter
        .execute(
            "ilspy_list_types",
            json!({"filter": "Billing", "limit": 1}),
            &ctx,
        )
        .unwrap();
    assert_eq!(listed["summary"]["returned_count"], 1);
    let list_vault_path = listed["vault_artifacts"][0]["vault_path"].as_str().unwrap();
    assert!(list_vault_path.starts_with(".recast/vault/dotnet/"));
    assert!(dir.path().join(list_vault_path).is_file());
    let calls = runner.calls();
    assert_eq!(&calls[0].args[0..2], &["-l", "cisde"]);

    let decomp_type = DesktopDotnetAdapter
        .execute(
            "ilspy_decompile",
            json!({"type_name": "Acme.Billing.InvoiceEngine"}),
            &ctx,
        )
        .unwrap();
    assert_eq!(decomp_type["summary"]["mode"], "type");
    let calls = runner.calls();
    let last_args = &calls.last().unwrap().args;
    assert_eq!(&last_args[0..2], &["-t", "Acme.Billing.InvoiceEngine"]);

    let decomp_proj = DesktopDotnetAdapter
        .execute("ilspy_decompile", json!({"project": true}), &ctx)
        .unwrap();
    assert_eq!(
        (
            decomp_proj["summary"]["mode"].as_str(),
            decomp_proj["summary"]["files_count"].as_u64()
        ),
        (Some("project"), Some(1))
    );
    let calls = runner.calls();
    let last_args = &calls.last().unwrap().args;
    assert_eq!(&last_args[0..2], &["-p", "-o"]);
    assert!(decomp_proj["vault_artifacts"][0]["vault_path"]
        .as_str()
        .unwrap()
        .starts_with(".recast/vault/dotnet/"));

    let il = DesktopDotnetAdapter
        .execute(
            "ilspy_il",
            json!({"type_name": "Acme.Billing.InvoiceEngine"}),
            &ctx,
        )
        .unwrap();
    assert_eq!(il["ok"], true);
    let calls = runner.calls();
    let last_args = &calls.last().unwrap().args;
    assert_eq!(&last_args[0..3], &["-il", "-t", "Acme.Billing.InvoiceEngine"]);

    // Flag injection in type_name rejected exit 2.
    let err_flag = DesktopDotnetAdapter
        .execute("ilspy_il", json!({"type_name": "--bad"}), &ctx)
        .unwrap_err();
    assert!(matches!(err_flag, RecastError::SchemaInvalid { .. }));
    assert_eq!(err_flag.exit_code(), 2);

    // recon_probe groups top-level namespaces (Acme, Contoso).
    let recon = DesktopDotnetAdapter.recon_probe(&ctx, &triage).unwrap();
    assert_eq!(
        recon
            .subsystems
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["Acme", "Contoso"]
    );

    // Shared ui_tree and tshark actions are present and trust-gated under sandbox-only.
    assert!(DesktopDotnetAdapter
        .supported_actions()
        .contains(&"ui_tree_snapshot"));
    assert!(DesktopDotnetAdapter
        .supported_actions()
        .contains(&"tshark_capture"));
    assert!(matches!(
        DesktopDotnetAdapter
            .execute("tshark_capture", json!({"interface": "eth0"}), &ctx)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
    assert!(matches!(
        DesktopDotnetAdapter
            .execute("ui_tree_screenshot", json!({"raw_tree": {}}), &ctx)
            .unwrap_err(),
        RecastError::TrustDenied { .. }
    ));
}

#[test]
fn dotnet_adapter_handles_all_type_kinds_global_namespace_cap_project_sorting_and_errors() {
    let dir = TempDir::new().unwrap();
    let dll_path = dir.path().join("Main.dll");
    let alt_path = dir.path().join("Plugin.dll");
    fs::write(&dll_path, b"MZ\0\0").unwrap();
    fs::write(&alt_path, b"MZ\0\0").unwrap();
    let vault_dir = dir.path().join(".recast/vault");
    let project = make_dotnet_project("Main.dll", TrustLevel::SandboxOnly);
    let triage = make_triage();

    assert_eq!(DesktopDotnetAdapter.subprofile(), "desktop:dotnet");

    let probe = FakeProbe::with_bins(&[("ilspycmd", "/usr/local/bin/ilspycmd")]);
    let tools = DesktopDotnetAdapter
        .probe_tools(&probe, dir.path())
        .unwrap();
    assert!(tools
        .iter()
        .any(|t| t.name == "ilspycmd" && t.required && t.installed));

    // Build 55 types covering Struct, Delegate, Enum, Class, unprefixed, and global entries.
    let mut lines = vec![
        "Struct Acme.Money".to_string(),
        "Delegate Acme.Billing.PriceCalc".to_string(),
        "Enum Contoso.Status".to_string(),
        "Program".to_string(),
    ];
    for idx in 0..51 {
        lines.push(format!("Class Zorg.Sub.Type{idx:02}"));
    }
    let runner = RecordingIlspyRunner::with_nested_project(lines.join("\n"));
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

    // Strip all kind prefixes and support assembly override.
    let listed = DesktopDotnetAdapter
        .execute(
            "ilspy_list_types",
            json!({"assembly": "Plugin.dll", "limit": 5}),
            &ctx,
        )
        .unwrap();
    assert_eq!(listed["summary"]["total_count"], 55);
    assert_eq!(listed["summary"]["returned_count"], 5);
    assert_eq!(listed["summary"]["truncated"], true);
    assert_eq!(listed["summary"]["types"][0]["name"], "Acme.Money");
    assert_eq!(listed["summary"]["types"][3]["name"], "Program");
    assert_eq!(
        runner.calls()[0].args.last().unwrap(),
        &alt_path.to_string_lossy().into_owned()
    );

    // recon_probe caps at 50 entries and groups un-namespaced types into "global".
    let recon = DesktopDotnetAdapter.recon_probe(&ctx, &triage).unwrap();
    let total_entries: usize = recon.subsystems.iter().map(|s| s.entry_points.len()).sum();
    assert_eq!(total_entries, 50);
    assert_eq!(
        recon
            .subsystems
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["Acme", "Contoso", "Zorg", "global"]
    );
    assert_eq!(
        recon
            .subsystems
            .iter()
            .find(|s| s.name == "global")
            .unwrap()
            .entry_points,
        vec!["Program".to_string()]
    );

    // Project decompile walks nested generated files sorted by relative POSIX path.
    let decomp_proj = DesktopDotnetAdapter
        .execute("ilspy_decompile", json!({"project": true}), &ctx)
        .unwrap();
    assert_eq!(decomp_proj["summary"]["files_count"], 3);
    assert_eq!(
        decomp_proj["summary"]["files"],
        json!(["App.csproj", "Billing/InvoiceEngine.cs", "Storage/Repo.cs"])
    );
    assert_eq!(decomp_proj["vault_artifacts"].as_array().unwrap().len(), 3);

    // Whole-assembly decompile and IL without type_name.
    let decomp_asm = DesktopDotnetAdapter
        .execute("ilspy_decompile", json!({}), &ctx)
        .unwrap();
    assert_eq!(decomp_asm["summary"]["mode"], "assembly");
    assert_eq!(
        runner.calls().last().unwrap().args,
        vec![dll_path.to_string_lossy().into_owned()]
    );

    let il_asm = DesktopDotnetAdapter
        .execute("ilspy_il", json!({}), &ctx)
        .unwrap();
    assert_eq!(il_asm["ok"], true);
    assert_eq!(
        runner.calls().last().unwrap().args,
        vec!["-il".to_string(), dll_path.to_string_lossy().into_owned()]
    );

    // Input validation and error contracts (all exit 2).
    for (action, params) in [
        ("ilspy_decompile", json!({"type_name": ""})),
        ("ilspy_decompile", json!({"type_name": "Bad\0Type"})),
        (
            "ilspy_decompile",
            json!({"project": true, "type_name": "Acme.Foo"}),
        ),
        ("ilspy_list_types", json!({"limit": 0})),
        ("ilspy_list_types", json!({"assembly": "-flag.dll"})),
    ] {
        let err = DesktopDotnetAdapter
            .execute(action, params, &ctx)
            .unwrap_err();
        assert!(matches!(err, RecastError::SchemaInvalid { .. }));
        assert_eq!(err.exit_code(), 2);
    }

    let missing_asm = DesktopDotnetAdapter
        .execute(
            "ilspy_list_types",
            json!({"assembly": "DoesNotExist.dll"}),
            &ctx,
        )
        .unwrap_err();
    assert!(matches!(missing_asm, RecastError::ToolError { .. }));
    assert_eq!(missing_asm.exit_code(), 2);

    let unsupported = DesktopDotnetAdapter
        .execute("nonexistent_action", json!({}), &ctx)
        .unwrap_err();
    assert!(matches!(unsupported, RecastError::ToolError { .. }));
    assert_eq!(unsupported.exit_code(), 2);

    // recon_probe degrades cleanly to empty output when ilspycmd exits non-zero.
    let err_runner = RecordingIlspyRunner::with_exit_error(1);
    let ctx_err = ActionContext {
        project: &project,
        workspace_root: dir.path(),
        vault_dir: &vault_dir,
        bridge_host: None,
        runner: &err_runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };
    assert_eq!(
        DesktopDotnetAdapter
            .execute("ilspy_list_types", json!({}), &ctx_err)
            .unwrap_err()
            .exit_code(),
        2
    );
    assert!(DesktopDotnetAdapter
        .recon_probe(&ctx_err, &triage)
        .unwrap()
        .subsystems
        .is_empty());
}
