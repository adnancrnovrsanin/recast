use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::json;

use crate::error::{RecastError, Result};
use crate::schema::recon::TriageResult;

fn read_u16(bytes: &[u8], off: usize, little_endian: bool) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(if little_endian {
        u16::from_le_bytes(slice)
    } else {
        u16::from_be_bytes(slice)
    })
}

fn read_u32(bytes: &[u8], off: usize, little_endian: bool) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

fn parse_elf(bytes: &[u8]) -> Option<TriageResult> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    let ei_class = bytes[4];
    let ei_data = bytes[5];
    let little_endian = ei_data != 2;
    let format = match ei_class {
        1 => "elf32",
        2 => "elf64",
        _ => "elf",
    };
    let e_machine = read_u16(bytes, 18, little_endian)?;
    let arch = match e_machine {
        0x03 => "x86".to_string(),
        0x3e => "x86_64".to_string(),
        0x28 => "arm".to_string(),
        0xb7 => "aarch64".to_string(),
        0xf3 => "riscv".to_string(),
        0x08 => "mips".to_string(),
        0x14 => "powerpc".to_string(),
        0x15 => "powerpc64".to_string(),
        other => format!("unknown(0x{other:x})"),
    };
    Some(TriageResult {
        tool: "rust-headers".to_string(),
        format: format.to_string(),
        arch,
        subprofile: "desktop:native".to_string(),
        compiler_or_runtime: None,
        bundle_id: None,
        details: json!({
            "ei_class": ei_class,
            "ei_data": ei_data,
            "e_machine": e_machine,
        }),
    })
}

fn parse_pe(bytes: &[u8]) -> Option<TriageResult> {
    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = read_u32(bytes, 60, true)? as usize;
    if bytes.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let machine = read_u16(bytes, e_lfanew + 4, true)?;
    let arch = match machine {
        0x014c => "x86".to_string(),
        0x8664 => "x86_64".to_string(),
        0xaa64 => "aarch64".to_string(),
        0x01c0 | 0x01c4 => "arm".to_string(),
        other => format!("unknown(0x{other:x})"),
    };
    let opt_off = e_lfanew + 24;
    let opt_magic = read_u16(bytes, opt_off, true);
    let (format, data_dir_base, num_rva_off) = match opt_magic {
        Some(0x10b) => ("pe32", Some(opt_off + 96), Some(opt_off + 92)),
        Some(0x20b) => ("pe64", Some(opt_off + 112), Some(opt_off + 108)),
        _ => ("pe", None, None),
    };

    let has_clr = match (data_dir_base, num_rva_off) {
        (Some(base), Some(count_off)) => {
            let num_rva = read_u32(bytes, count_off, true).unwrap_or(0);
            if num_rva > 14 {
                let clr_off = base + 14 * 8;
                let clr_rva = read_u32(bytes, clr_off, true).unwrap_or(0);
                let clr_size = read_u32(bytes, clr_off + 4, true).unwrap_or(0);
                clr_rva != 0 && clr_size != 0
            } else {
                false
            }
        }
        _ => false,
    };

    let (subprofile, compiler_or_runtime) = if has_clr {
        ("desktop:dotnet".to_string(), Some("dotnet".to_string()))
    } else {
        ("desktop:native".to_string(), None)
    };

    Some(TriageResult {
        tool: "rust-headers".to_string(),
        format: format.to_string(),
        arch,
        subprofile,
        compiler_or_runtime,
        bundle_id: None,
        details: json!({
            "machine": machine,
            "optional_magic": opt_magic,
            "clr_detected": has_clr,
        }),
    })
}

fn macho_arch_name(cputype: u32) -> String {
    match cputype {
        0x0000_0007 => "x86".to_string(),
        0x0100_0007 => "x86_64".to_string(),
        0x0000_000c => "arm".to_string(),
        0x0100_000c => "aarch64".to_string(),
        0x0000_0012 => "powerpc".to_string(),
        0x0100_0012 => "powerpc64".to_string(),
        other => format!("unknown(0x{other:x})"),
    }
}

fn parse_macho(bytes: &[u8]) -> Option<TriageResult> {
    if bytes.len() < 8 {
        return None;
    }
    let magic_be = read_u32(bytes, 0, false)?;
    let magic_le = read_u32(bytes, 0, true)?;

    // Single-architecture Mach-O (32-bit or 64-bit, little- or big-endian)
    let single = match (magic_le, magic_be) {
        (0xfeed_face, _) => Some(("macho32", true)),
        (_, 0xfeed_face) => Some(("macho32", false)),
        (0xfeed_facf, _) => Some(("macho64", true)),
        (_, 0xfeed_facf) => Some(("macho64", false)),
        _ => None,
    };

    if let Some((format, little_endian)) = single {
        let cputype = read_u32(bytes, 4, little_endian)?;
        let arch = macho_arch_name(cputype);
        return Some(TriageResult {
            tool: "rust-headers".to_string(),
            format: format.to_string(),
            arch,
            subprofile: "desktop:native".to_string(),
            compiler_or_runtime: None,
            bundle_id: None,
            details: json!({
                "magic": if little_endian { magic_le } else { magic_be },
                "cputype": cputype,
                "little_endian": little_endian,
            }),
        });
    }

    // Universal / Fat Mach-O (`0xcafebabe` / `0xcafebabf` big-endian)
    let fat_entry_size = match magic_be {
        0xcafe_babe => Some(20usize),
        0xcafe_babf => Some(32usize),
        _ => None,
    };
    if let Some(entry_size) = fat_entry_size {
        let nfat = read_u32(bytes, 4, false)? as usize;
        // Disambiguate from Java .class files (where bytes 4..8 encode minor/major version >= 45).
        if (1..=32).contains(&nfat) && bytes.len() >= 8 + nfat * entry_size {
            let mut archs = Vec::new();
            for i in 0..nfat {
                let cputype = read_u32(bytes, 8 + i * entry_size, false)?;
                let name = macho_arch_name(cputype);
                if !archs.contains(&name) {
                    archs.push(name);
                }
            }
            let arch = if archs.is_empty() {
                "universal".to_string()
            } else {
                archs.join("+")
            };
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format: "macho-universal".to_string(),
                arch,
                subprofile: "desktop:native".to_string(),
                compiler_or_runtime: None,
                bundle_id: None,
                details: json!({
                    "magic": magic_be,
                    "nfat_arch": nfat,
                    "architectures": archs,
                }),
            });
        }
    }

    None
}

fn extract_plist_string(plist: &str, key: &str) -> Option<String> {
    let pattern = format!(
        r"(?s)<key>\s*{}\s*</key>\s*<string>\s*([^<]*?)\s*</string>",
        regex::escape(key)
    );
    let re = Regex::new(&pattern).ok()?;
    let caps = re.captures(plist)?;
    let val = caps.get(1)?.as_str().trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn inspect_macos_app_bundle(app_dir: &Path) -> Result<TriageResult> {
    let plist_path = app_dir.join("Contents").join("Info.plist");
    if !plist_path.is_file() {
        return Err(RecastError::ToolError {
            tool: "rust-headers".to_string(),
            message: format!(
                "directory '{}' is not a macOS .app bundle (missing Contents/Info.plist)",
                app_dir.display()
            ),
        });
    }
    let plist = fs::read_to_string(&plist_path)?;
    let bundle_id = extract_plist_string(&plist, "CFBundleIdentifier");
    let executable = extract_plist_string(&plist, "CFBundleExecutable");

    if let Some(exec_name) = &executable {
        let exec_path = app_dir.join("Contents").join("MacOS").join(exec_name);
        if exec_path.is_file() {
            let mut res = inspect_binary_headers(&exec_path)?;
            res.bundle_id = bundle_id;
            if let Some(obj) = res.details.as_object_mut() {
                obj.insert("bundle_executable".into(), json!(exec_name));
            }
            return Ok(res);
        }
    }

    Ok(TriageResult {
        tool: "rust-headers".to_string(),
        format: "macos-app".to_string(),
        arch: "unknown".to_string(),
        subprofile: "desktop:native".to_string(),
        compiler_or_runtime: None,
        bundle_id,
        details: json!({
            "info_plist": plist_path.to_string_lossy(),
            "bundle_executable": executable,
        }),
    })
}

/// Inspect binary headers (ELF, PE/CLR, Mach-O) or a macOS `.app` bundle without external tools.
pub fn inspect_binary_headers(path: &Path) -> Result<TriageResult> {
    if path.is_dir() {
        return inspect_macos_app_bundle(path);
    }
    let bytes = fs::read(path)?;
    if let Some(res) = parse_elf(&bytes)
        .or_else(|| parse_pe(&bytes))
        .or_else(|| parse_macho(&bytes))
    {
        return Ok(res);
    }

    Ok(TriageResult {
        tool: "rust-headers".to_string(),
        format: "unknown".to_string(),
        arch: "unknown".to_string(),
        subprofile: "generic".to_string(),
        compiler_or_runtime: None,
        bundle_id: None,
        details: json!({
            "size": bytes.len(),
        }),
    })
}
