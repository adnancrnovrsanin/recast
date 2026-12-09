use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::{json, Value};

use crate::error::{RecastError, Result};
use crate::profile_registry::electron_asar::{locate_asar, parse_asar_header, AsarHeaderInfo};
use crate::profile_registry::java_cfr::inspect_jar_archive;
use crate::schema::recon::TriageResult;

const PYINSTALLER_MEI_MAGIC: &[u8; 8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const PYINSTALLER_TAIL_SCAN_BYTES: usize = 65_536;
const ELECTRON_MAIN_SCAN_BYTES: u64 = 262_144;
const ELECTRON_RUNTIME_FILES: &[&str] = &[
    "electron.exe",
    "electron",
    "ffmpeg.dll",
    "libffmpeg.so",
    "libffmpeg.dylib",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "icudtl.dat",
    "chrome_100_percent.pak",
    "resources.pak",
];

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

fn read_macos_bundle_plist(app_dir: &Path) -> Option<(Option<String>, Option<String>)> {
    let plist_path = app_dir.join("Contents").join("Info.plist");
    if !plist_path.is_file() {
        return None;
    }
    let plist = fs::read_to_string(&plist_path).ok()?;
    let bundle_id = extract_plist_string(&plist, "CFBundleIdentifier");
    let executable = extract_plist_string(&plist, "CFBundleExecutable");
    Some((bundle_id, executable))
}

fn is_safe_bundle_executable(exec_name: &str) -> bool {
    !exec_name.is_empty()
        && exec_name != "."
        && exec_name != ".."
        && !exec_name.contains('/')
        && !exec_name.contains('\\')
        && !exec_name.contains('\0')
        && !exec_name.contains(':')
}

fn resolve_bundle_executable_path(app_dir: &Path, exec_name: Option<&str>) -> Option<PathBuf> {
    let name = exec_name?;
    if !is_safe_bundle_executable(name) {
        return None;
    }
    let exec_path = app_dir.join("Contents").join("MacOS").join(name);
    if !exec_path.is_file() {
        return None;
    }
    if exec_path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        let canonical_root = fs::canonicalize(app_dir).ok()?;
        let canonical_exec = fs::canonicalize(&exec_path).ok()?;
        if !canonical_exec.starts_with(&canonical_root) {
            return None;
        }
    }
    Some(exec_path)
}

fn parse_native_headers(bytes: &[u8]) -> Option<TriageResult> {
    parse_elf(bytes)
        .or_else(|| parse_pe(bytes))
        .or_else(|| parse_macho(bytes))
}

fn is_electron_binary_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("electron") || n.eq_ignore_ascii_case("electron.exe"))
}

fn package_json_references_electron(pkg_json_path: &Path) -> bool {
    let Ok(bytes) = fs::read(pkg_json_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    let Some(obj) = val.as_object() else {
        return false;
    };
    ["dependencies", "devDependencies", "optionalDependencies"]
        .iter()
        .any(|section| {
            obj.get(*section)
                .and_then(Value::as_object)
                .is_some_and(|deps| deps.contains_key("electron"))
        })
}

fn dir_has_electron_runtime_markers(root_dir: &Path, pkg_json_path: &Path) -> bool {
    if ELECTRON_RUNTIME_FILES
        .iter()
        .any(|name| root_dir.join(name).is_file())
    {
        return true;
    }
    if root_dir
        .join("Contents")
        .join("Frameworks")
        .join("Electron Framework.framework")
        .exists()
    {
        return true;
    }
    let macos_dir = root_dir.join("Contents").join("MacOS");
    if macos_dir.join("Electron").is_file() || macos_dir.join("electron").is_file() {
        return true;
    }
    package_json_references_electron(pkg_json_path)
}

fn electron_import_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:require\s*\(\s*|import\s*\(\s*|from\s+)['"]electron['"]"#)
            .expect("static electron import regex")
    })
}

/// Resolves the `main` entry of an unpacked app the way Node does for the common cases
/// (`main`, `main.js`, `main/index.js`, default `index.js`), refusing any path that leaves `app_dir`.
fn resolve_package_main(app_dir: &Path, pkg_json_path: &Path) -> Option<PathBuf> {
    let main = fs::read(pkg_json_path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v.get("main").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "index.js".to_string());
    let rel = Path::new(&main);
    if rel.as_os_str().is_empty()
        || rel
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let base = app_dir.join(rel);
    let entry = [
        base.clone(),
        base.with_extension("js"),
        base.join("index.js"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let canonical_root = fs::canonicalize(app_dir).ok()?;
    let canonical_entry = fs::canonicalize(&entry).ok()?;
    canonical_entry.starts_with(&canonical_root).then_some(entry)
}

fn main_entry_imports_electron(app_dir: &Path, pkg_json_path: &Path) -> bool {
    let Some(entry) = resolve_package_main(app_dir, pkg_json_path) else {
        return false;
    };
    let Ok(file) = fs::File::open(entry) else {
        return false;
    };
    let mut buf = Vec::new();
    if file
        .take(ELECTRON_MAIN_SCAN_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    electron_import_regex().is_match(&String::from_utf8_lossy(&buf))
}

/// An unpacked app folder counts as Electron when its install root carries runtime files,
/// its `package.json` declares `electron`, or its `main` entry imports `electron`.
fn unpacked_app_is_electron(root_dir: &Path, pkg_json_path: &Path) -> bool {
    dir_has_electron_runtime_markers(root_dir, pkg_json_path)
        || pkg_json_path
            .parent()
            .is_some_and(|app_dir| main_entry_imports_electron(app_dir, pkg_json_path))
}

fn validate_asar_file(asar_path: &Path) -> Option<AsarHeaderInfo> {
    let asar_bytes = fs::read(asar_path).ok()?;
    parse_asar_header(&asar_bytes).ok()
}

fn inspect_electron_dir(dir: &Path) -> Option<TriageResult> {
    let plist_meta = read_macos_bundle_plist(dir);
    let bundle_id = plist_meta.as_ref().and_then(|(id, _)| id.clone());
    let exec_name = plist_meta.as_ref().and_then(|(_, exec)| exec.as_deref());

    if let Some(asar_path) = locate_asar(dir) {
        if let Some(info) = validate_asar_file(&asar_path) {
            let arch = resolve_bundle_executable_path(dir, exec_name)
                .and_then(|p| fs::read(p).ok())
                .and_then(|b| parse_native_headers(&b))
                .map(|r| r.arch)
                .unwrap_or_else(|| "js".to_string());
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format: "asar".to_string(),
                arch,
                subprofile: "desktop:electron".to_string(),
                compiler_or_runtime: Some("Electron".to_string()),
                bundle_id,
                details: json!({
                    "asar_path": asar_path.to_string_lossy(),
                    "data_offset": info.data_offset,
                }),
            });
        }
    }

    for pkg_path in [
        dir.join("resources").join("app").join("package.json"),
        dir.join("Contents")
            .join("Resources")
            .join("app")
            .join("package.json"),
        dir.join("package.json"),
    ] {
        if pkg_path.is_file() && unpacked_app_is_electron(dir, &pkg_path) {
            let arch = ["electron.exe", "electron"]
                .iter()
                .map(|name| dir.join(name))
                .find(|p| p.is_file())
                .or_else(|| resolve_bundle_executable_path(dir, exec_name))
                .and_then(|p| fs::read(p).ok())
                .and_then(|b| parse_native_headers(&b))
                .map(|r| r.arch)
                .unwrap_or_else(|| "js".to_string());
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format: "electron-unpacked".to_string(),
                arch,
                subprofile: "desktop:electron".to_string(),
                compiler_or_runtime: Some("Electron".to_string()),
                bundle_id,
                details: json!({
                    "unpacked_package_json": pkg_path.to_string_lossy(),
                }),
            });
        }
    }

    None
}

fn inspect_electron_file(path: &Path, bytes: &[u8]) -> Option<TriageResult> {
    if let Ok(info) = parse_asar_header(bytes) {
        return Some(TriageResult {
            tool: "rust-headers".to_string(),
            format: "asar".to_string(),
            arch: "js".to_string(),
            subprofile: "desktop:electron".to_string(),
            compiler_or_runtime: Some("Electron".to_string()),
            bundle_id: None,
            details: json!({
                "asar_header_valid": true,
                "data_offset": info.data_offset,
            }),
        });
    }

    let native = parse_native_headers(bytes);
    if native.is_none() && !is_electron_binary_name(path) {
        return None;
    }

    if let Some(asar_path) = locate_asar(path) {
        if let Some(info) = validate_asar_file(&asar_path) {
            let (format, arch, mut details) = match native {
                Some(n) => (n.format, n.arch, n.details),
                None => ("asar".to_string(), "js".to_string(), json!({})),
            };
            if let Some(obj) = details.as_object_mut() {
                obj.insert("asar_path".into(), json!(asar_path.to_string_lossy()));
                obj.insert("data_offset".into(), json!(info.data_offset));
            }
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format,
                arch,
                subprofile: "desktop:electron".to_string(),
                compiler_or_runtime: Some("Electron".to_string()),
                bundle_id: None,
                details,
            });
        }
    }

    let parent = path.parent()?;
    let mut unpacked_candidates = vec![(parent.to_path_buf(), parent.join("resources").join("app").join("package.json"))];
    if parent.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
        if let Some(contents) = parent.parent() {
            if let Some(app_root) = contents.parent() {
                unpacked_candidates.push((
                    app_root.to_path_buf(),
                    contents.join("Resources").join("app").join("package.json"),
                ));
            }
        }
    }

    for (root_dir, pkg_path) in unpacked_candidates {
        if pkg_path.is_file()
            && (is_electron_binary_name(path) || unpacked_app_is_electron(&root_dir, &pkg_path))
        {
            let (format, arch, mut details) = match native {
                Some(n) => (n.format, n.arch, n.details),
                None => ("electron-unpacked".to_string(), "js".to_string(), json!({})),
            };
            if let Some(obj) = details.as_object_mut() {
                obj.insert(
                    "unpacked_package_json".into(),
                    json!(pkg_path.to_string_lossy()),
                );
            }
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format,
                arch,
                subprofile: "desktop:electron".to_string(),
                compiler_or_runtime: Some("Electron".to_string()),
                bundle_id: None,
                details,
            });
        }
    }

    None
}

fn inspect_java_file(path: &Path, bytes: &[u8]) -> Option<TriageResult> {
    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let has_zip_sig = bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06");
    let has_java_ext = matches!(ext_lower.as_deref(), Some("jar" | "war" | "ear"));

    if has_zip_sig || has_java_ext {
        if let Ok(index) = inspect_jar_archive(path) {
            if index.has_manifest || index.class_count > 0 {
                let format = match ext_lower.as_deref() {
                    Some("war") => "war",
                    Some("ear") => "ear",
                    _ => "jar",
                };
                return Some(TriageResult {
                    tool: "rust-headers".to_string(),
                    format: format.to_string(),
                    arch: "jvm".to_string(),
                    subprofile: "desktop:java".to_string(),
                    compiler_or_runtime: Some("JVM".to_string()),
                    bundle_id: None,
                    details: json!({
                        "entry_count": index.entry_count,
                        "class_count": index.class_count,
                        "has_manifest": index.has_manifest,
                        "packages": index.packages,
                        "nested_jars": index.nested_jars,
                    }),
                });
            }
        }
    }

    // Disambiguate raw JVM .class (major version >= 45) from universal Mach-O (nfat_arch 1..=32).
    if bytes.len() >= 8 && read_u32(bytes, 0, false) == Some(0xcafe_babe) {
        let nfat = read_u32(bytes, 4, false)?;
        let minor = read_u16(bytes, 4, false)?;
        let major = read_u16(bytes, 6, false)?;
        if major >= 45 && !(1..=32).contains(&nfat) {
            return Some(TriageResult {
                tool: "rust-headers".to_string(),
                format: "java-class".to_string(),
                arch: "jvm".to_string(),
                subprofile: "desktop:java".to_string(),
                compiler_or_runtime: Some("JVM".to_string()),
                bundle_id: None,
                details: json!({
                    "major_version": major,
                    "minor_version": minor,
                }),
            });
        }
    }

    None
}

fn has_pyinstaller_mei_cookie(bytes: &[u8]) -> bool {
    let tail_start = bytes.len().saturating_sub(PYINSTALLER_TAIL_SCAN_BYTES);
    bytes[tail_start..]
        .windows(PYINSTALLER_MEI_MAGIC.len())
        .any(|w| w == PYINSTALLER_MEI_MAGIC)
}

fn dir_has_pyinstaller_markers(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join("base_library.zip").is_file() {
        return true;
    }
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.filter_map(std::result::Result::ok).any(|entry| {
            let p = entry.path();
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("pyz"))
        })
    })
}

fn has_pyinstaller_onedir_markers(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    if dir_has_pyinstaller_markers(&parent.join("_internal")) || dir_has_pyinstaller_markers(parent)
    {
        return true;
    }
    if parent.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
        if let Some(contents) = parent.parent() {
            if dir_has_pyinstaller_markers(&contents.join("Frameworks"))
                || dir_has_pyinstaller_markers(&contents.join("Resources"))
            {
                return true;
            }
        }
    }
    false
}

fn inspect_macos_app_bundle(app_dir: &Path) -> Result<TriageResult> {
    let plist_path = app_dir.join("Contents").join("Info.plist");
    if !plist_path.is_file() {
        if dir_has_pyinstaller_markers(&app_dir.join("_internal"))
            || dir_has_pyinstaller_markers(app_dir)
        {
            return Ok(TriageResult {
                tool: "rust-headers".to_string(),
                format: "pyinstaller-onedir".to_string(),
                arch: "unknown".to_string(),
                subprofile: "desktop:pyinstaller".to_string(),
                compiler_or_runtime: Some("PyInstaller".to_string()),
                bundle_id: None,
                details: json!({
                    "pyinstaller_detected": true,
                    "pyinstaller_layout": "onedir",
                }),
            });
        }
        return Err(RecastError::ToolError {
            tool: "rust-headers".to_string(),
            message: format!(
                "directory '{}' is not a recognized app layout: expected an Electron app (package.json importing or depending on electron, resources/app.asar, or resources/app/), a PyInstaller onedir build, or a macOS .app bundle (Contents/Info.plist)",
                app_dir.display()
            ),
        });
    }
    let plist = fs::read_to_string(&plist_path)?;
    let bundle_id = extract_plist_string(&plist, "CFBundleIdentifier");
    let executable = extract_plist_string(&plist, "CFBundleExecutable");

    if let Some(exec_path) = resolve_bundle_executable_path(app_dir, executable.as_deref()) {
        let mut res = inspect_binary_headers(&exec_path)?;
        res.bundle_id = bundle_id;
        if let Some(obj) = res.details.as_object_mut() {
            obj.insert("bundle_executable".into(), json!(executable));
        }
        return Ok(res);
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

/// Inspect binary headers, bundles, and archives in strict Stage 2 priority order without external tools.
pub fn inspect_binary_headers(path: &Path) -> Result<TriageResult> {
    if path.is_dir() {
        if let Some(res) = inspect_electron_dir(path) {
            return Ok(res);
        }
        return inspect_macos_app_bundle(path);
    }
    let bytes = fs::read(path)?;

    // 1. Electron (direct .asar, sibling resources/app.asar, or unpacked package.json + runtime markers)
    if let Some(res) = inspect_electron_file(path, &bytes) {
        return Ok(res);
    }

    // 2. Java (.jar/.war/.ear ZIP or raw .class disambiguated from universal Mach-O)
    if let Some(res) = inspect_java_file(path, &bytes) {
        return Ok(res);
    }

    // 3. PyInstaller (MEI cookie in last 64 KiB or sibling onedir markers) -> 4. .NET CLR -> 5. Native
    if let Some(mut res) = parse_native_headers(&bytes) {
        let has_mei = has_pyinstaller_mei_cookie(&bytes);
        let has_onedir = !has_mei && has_pyinstaller_onedir_markers(path);
        if has_mei || has_onedir {
            res.subprofile = "desktop:pyinstaller".to_string();
            res.compiler_or_runtime = Some("PyInstaller".to_string());
            if let Some(obj) = res.details.as_object_mut() {
                obj.insert("pyinstaller_detected".into(), json!(true));
                obj.insert(
                    "pyinstaller_layout".into(),
                    json!(if has_mei { "onefile" } else { "onedir" }),
                );
            }
        }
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
