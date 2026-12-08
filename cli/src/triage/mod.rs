pub mod binary_headers;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::check_runner::{CommandRequest, CommandRunner};
use crate::error::Result;
use crate::schema::project::TargetConfig;
use crate::schema::recon::TriageResult;

fn normalize_diec_format(filetype: &str) -> String {
    match filetype.trim().to_ascii_lowercase().as_str() {
        "pe64" | "pe+" => "pe64".to_string(),
        "pe32" | "pe" => "pe32".to_string(),
        "elf64" => "elf64".to_string(),
        "elf32" | "elf" => "elf32".to_string(),
        "mach-o64" | "macho64" => "macho64".to_string(),
        "mach-o32" | "macho32" => "macho32".to_string(),
        other if !other.is_empty() => other.to_string(),
        _ => "unknown".to_string(),
    }
}

fn parse_diec_output(raw_stdout: &str, target_path: &Path) -> Option<TriageResult> {
    let val: Value = serde_json::from_str(raw_stdout.trim()).ok()?;
    let detect = val.get("detects")?.as_array()?.first()?;
    let filetype = detect
        .get("filetype")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let format = normalize_diec_format(filetype);

    let mut compiler_or_runtime: Option<String> = None;
    let mut is_dotnet = false;
    if let Some(values) = detect.get("values").and_then(|v| v.as_array()) {
        for entry in values {
            let entry_type = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let name = entry.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if name.to_ascii_lowercase().contains(".net")
                || name.to_ascii_lowercase().contains("dotnet")
            {
                is_dotnet = true;
            }
            if compiler_or_runtime.is_none()
                && (entry_type.eq_ignore_ascii_case("compiler")
                    || entry_type.eq_ignore_ascii_case("runtime"))
                && !name.is_empty()
            {
                compiler_or_runtime = Some(name.to_string());
            }
        }
    }

    let header_fallback = binary_headers::inspect_binary_headers(target_path).ok();
    let arch = header_fallback
        .as_ref()
        .map(|h| h.arch.clone())
        .unwrap_or_else(|| "unknown".to_string());
    let bundle_id = header_fallback.as_ref().and_then(|h| h.bundle_id.clone());
    let subprofile = if is_dotnet
        || header_fallback
            .as_ref()
            .is_some_and(|h| h.subprofile == "desktop:dotnet")
    {
        "desktop:dotnet".to_string()
    } else {
        "desktop:native".to_string()
    };

    Some(TriageResult {
        tool: "diec".to_string(),
        format,
        arch,
        subprofile,
        compiler_or_runtime,
        bundle_id,
        details: val,
    })
}

/// Triage a `TargetConfig`: returns `"web"` metadata for web targets, otherwise runs `diec -j`
/// and falls back to native Rust binary header / `.app` bundle inspection if `diec` is unavailable.
pub fn triage_target(
    target: &TargetConfig,
    runner: &dyn CommandRunner,
    workspace_root: &Path,
) -> Result<TriageResult> {
    if target.kind.eq_ignore_ascii_case("web")
        || target.location.starts_with("http://")
        || target.location.starts_with("https://")
    {
        return Ok(TriageResult {
            tool: "web-target".to_string(),
            format: "web".to_string(),
            arch: "web".to_string(),
            subprofile: "web".to_string(),
            compiler_or_runtime: None,
            bundle_id: None,
            details: json!({
                "kind": target.kind,
                "location": target.location,
            }),
        });
    }

    let loc_path = Path::new(&target.location);
    let target_path: PathBuf = if loc_path.is_absolute() {
        loc_path.to_path_buf()
    } else {
        workspace_root.join(loc_path)
    };

    let req = CommandRequest {
        program: "diec".to_string(),
        args: vec!["-j".to_string(), target_path.to_string_lossy().into_owned()],
        cwd: workspace_root.to_path_buf(),
        timeout_secs: 30,
        stdin: None,
    };

    if let Ok(out) = runner.run(&req) {
        if out.exit_code == 0 {
            if let Some(parsed) = parse_diec_output(&out.stdout, &target_path) {
                return Ok(parsed);
            }
        }
    }

    binary_headers::inspect_binary_headers(&target_path)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::check_runner::CommandOutput;
    use crate::schema::project::TrustLevel;

    struct DiecOkRunner(String);
    impl CommandRunner for DiecOkRunner {
        fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
            Ok(CommandOutput {
                exit_code: 0,
                stdout: self.0.clone(),
                stderr: String::new(),
            })
        }
    }

    #[test]
    fn triage_handles_web_diec_dotnet_and_universal_macho() {
        let dir = TempDir::new().unwrap();
        let web = TargetConfig {
            kind: "web".into(),
            location: "http://127.0.0.1:3000".into(),
            sha256: None,
            trust: TrustLevel::Prompt,
        };
        let r_web = triage_target(&web, &DiecOkRunner(String::new()), dir.path()).unwrap();
        assert_eq!((r_web.format.as_str(), r_web.subprofile.as_str()), ("web", "web"));

        // PE32 with CLR data directory entry 14 populated
        let mut pe32_clr = vec![0u8; 512];
        pe32_clr[0..2].copy_from_slice(b"MZ");
        pe32_clr[60] = 0x40;
        pe32_clr[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe32_clr[0x44..0x46].copy_from_slice(&0x014cu16.to_le_bytes());
        pe32_clr[0x58..0x5a].copy_from_slice(&0x010bu16.to_le_bytes());
        pe32_clr[0x58 + 92..0x58 + 96].copy_from_slice(&16u32.to_le_bytes());
        let clr_off = 0x58 + 96 + 14 * 8;
        pe32_clr[clr_off..clr_off + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        pe32_clr[clr_off + 4..clr_off + 8].copy_from_slice(&0x48u32.to_le_bytes());
        let p_clr = dir.path().join("app.exe");
        fs::write(&p_clr, &pe32_clr).unwrap();

        let diec_json = r#"{"detects":[{"filetype":"PE32","values":[{"type":"Compiler","name":".NET"}]}]}"#;
        let t_clr = TargetConfig {
            kind: "binary".into(),
            location: "app.exe".into(),
            sha256: None,
            trust: TrustLevel::Prompt,
        };
        let r_diec = triage_target(&t_clr, &DiecOkRunner(diec_json.into()), dir.path()).unwrap();
        assert_eq!(r_diec.tool, "diec");
        assert_eq!(r_diec.format, "pe32");
        assert_eq!(r_diec.subprofile, "desktop:dotnet");
        assert_eq!(r_diec.compiler_or_runtime.as_deref(), Some(".NET"));

        // Universal Mach-O (x86_64 + aarch64)
        let mut fat = vec![0u8; 8 + 40];
        fat[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
        fat[4..8].copy_from_slice(&2u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_0007u32.to_be_bytes());
        fat[28..32].copy_from_slice(&0x0100_000cu32.to_be_bytes());
        let p_fat = dir.path().join("universal");
        fs::write(&p_fat, &fat).unwrap();
        let r_fat = binary_headers::inspect_binary_headers(&p_fat).unwrap();
        assert_eq!(r_fat.format, "macho-universal");
        assert_eq!(r_fat.arch, "x86_64+aarch64");
    }
}
