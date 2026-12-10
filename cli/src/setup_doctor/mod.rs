pub mod config;

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::check_runner::{CommandRequest, CommandRunner};
use crate::docker_io::parse_compose_version;
use crate::error::{RecastError, Result};
use crate::schema::component::{ComponentRecord, OriginKind};
use crate::schema::SCHEMA_VERSION;
use config::{load_user_config, save_user_config};

/// Seam for discovering installed tools and versions without hitting the OS in unit tests.
pub trait ToolProbe: Send + Sync {
    fn which(&self, bin: &str) -> Option<PathBuf>;
    fn version_output(&self, bin: &str, args: &[&str]) -> Option<String>;
    fn platform(&self) -> &str;
    /// Read an environment variable for tool path fallbacks (e.g. `RECAST_CFR_JAR`).
    fn env_var(&self, _name: &str) -> Option<String> {
        None
    }
    fn check_python_import(&self, python_exe: &Path, module: &str) -> bool {
        if !python_exe.is_file() {
            return false;
        }
        let args = vec!["-c".to_string(), format!("import {module}")];
        let (prog, wrapped_args) =
            wrap_command_for_platform(python_exe, &args, self.platform());
        Command::new(prog)
            .args(&wrapped_args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

/// Production `ToolProbe` querying `PATH` and spawning `--version` checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsToolProbe;

fn resolve_windows_ext(path: &Path) -> Option<PathBuf> {
    if cfg!(windows) && path.extension().is_none() {
        let base = path.to_string_lossy();
        for ext in ["exe", "cmd", "bat"] {
            let with_ext = PathBuf::from(format!("{base}.{ext}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

/// Wraps Windows `.cmd`/`.bat` shims in `cmd /C` so `Command::new` executes them reliably.
pub fn wrap_command_for_platform(program: &Path, args: &[String], platform: &str) -> (String, Vec<String>) {
    let prog_str = program.to_string_lossy().into_owned();
    let is_batch = platform == "windows"
        && program
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));
    if is_batch {
        let mut wrapped = Vec::with_capacity(args.len() + 2);
        wrapped.push("/C".to_string());
        wrapped.push(prog_str);
        wrapped.extend(args.iter().cloned());
        ("cmd".to_string(), wrapped)
    } else {
        (prog_str, args.to_vec())
    }
}

impl ToolProbe for OsToolProbe {
    fn which(&self, bin: &str) -> Option<PathBuf> {
        let candidate = Path::new(bin);
        if candidate.is_absolute() || bin.contains('/') || bin.contains('\\') {
            return resolve_windows_ext(candidate)
                .or_else(|| candidate.is_file().then(|| candidate.to_path_buf()));
        }
        let path_var = env::var_os("PATH")?;
        for dir in env::split_paths(&path_var) {
            let direct = dir.join(bin);
            if let Some(with_ext) = resolve_windows_ext(&direct) {
                return Some(with_ext);
            }
            if direct.is_file() {
                return Some(direct);
            }
        }
        None
    }

    fn version_output(&self, bin: &str, args: &[&str]) -> Option<String> {
        let resolved = self.which(bin)?;
        let arg_strings: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let (prog, wrapped_args) = wrap_command_for_platform(&resolved, &arg_strings, self.platform());
        let out = Command::new(prog).args(&wrapped_args).output().ok()?;
        let text = if !out.stdout.is_empty() {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let first_line = text.lines().next()?.trim();
        if first_line.is_empty() {
            None
        } else {
            Some(first_line.to_string())
        }
    }

    fn platform(&self) -> &str {
        if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        }
    }

    fn env_var(&self, name: &str) -> Option<String> {
        env::var(name).ok().filter(|v| !v.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    pub name: String,
    pub category: String,
    pub required: bool,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub profile: String,
    pub platform: String,
    pub ok: bool,
    pub venv_dir: PathBuf,
    pub venv_exists: bool,
    pub tools: Vec<ToolStatus>,
}

pub const LUCY_REPO_URL: &str = "https://github.com/adnancrnovrsanin/lucy.git";

/// Returns `true` when `dir` is a Lucy checkout containing both its constitution and `look-compare`.
pub fn is_lucy_checkout(dir: &Path) -> bool {
    dir.join("skills")
        .join("using-lucy")
        .join("SKILL.md")
        .is_file()
        && dir
            .join("skills")
            .join("look")
            .join("scripts")
            .join("look-compare.mjs")
            .is_file()
}

fn read_lucy_version(dir: &Path) -> Option<String> {
    let manifest = dir.join(".claude-plugin").join("plugin.json");
    let raw = std::fs::read_to_string(manifest).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("version")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
}

fn resolve_lucy_from_opencode_config(home_dir: &Path) -> Option<PathBuf> {
    let oc_dir = home_dir.join(".config").join("opencode");
    for name in ["opencode.jsonc", "opencode.json"] {
        let path = oc_dir.join(name);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        for key in ["plugins", "skills"] {
            if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                for entry in arr.iter().filter_map(|v| v.as_str()) {
                    let p = PathBuf::from(entry);
                    if is_lucy_checkout(&p) {
                        return Some(p);
                    }
                    if let Some(parent) = p.parent() {
                        if is_lucy_checkout(parent) {
                            return Some(parent.to_path_buf());
                        }
                    }
                }
            }
        }
    }
    None
}

fn resolve_lucy_from_claude_cache(home_dir: &Path) -> Option<PathBuf> {
    let cache_root = home_dir
        .join(".claude")
        .join("plugins")
        .join("cache")
        .join("lucy")
        .join("lucy");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&cache_root)
        .ok()?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| is_lucy_checkout(p))
        .collect();
    dirs.sort();
    dirs.pop()
}

/// Resolve an installed Lucy checkout directory from config, env, `~/.recast/lucy`, or host plugins.
pub fn resolve_lucy_dir(
    cfg: &config::UserConfig,
    probe: &dyn ToolProbe,
    home_dir: &Path,
) -> Option<PathBuf> {
    if let Some(dir) = cfg.lucy_dir.as_ref().filter(|p| is_lucy_checkout(p)) {
        return Some(dir.clone());
    }
    if let Some(env_dir) = probe
        .env_var("RECAST_LUCY_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_lucy_checkout(p))
    {
        return Some(env_dir);
    }
    let candidates = [
        home_dir.join(".recast").join("lucy"),
        home_dir
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("lucy"),
        home_dir
            .join(".claude")
            .join("plugins")
            .join("marketplaces")
            .join("lucy"),
    ];
    for candidate in candidates {
        if is_lucy_checkout(&candidate) {
            return Some(candidate);
        }
    }
    resolve_lucy_from_opencode_config(home_dir)
        .or_else(|| resolve_lucy_from_claude_cache(home_dir))
}

/// Resolve the path to Lucy's `skills/look/scripts/look-compare.mjs` script, if Lucy is installed.
pub fn resolve_lucy_look_compare(
    home_dir: &Path,
    probe: &dyn ToolProbe,
) -> Result<Option<PathBuf>> {
    let cfg = load_user_config(home_dir)?;
    Ok(resolve_lucy_dir(&cfg, probe, home_dir).map(|dir| {
        dir.join("skills")
            .join("look")
            .join("scripts")
            .join("look-compare.mjs")
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupOptions {
    pub profile: String,
    pub approve_pkg_manager: bool,
    pub install_lucy: bool,
    pub ghidra_dir: Option<PathBuf>,
    pub jdk_home: Option<PathBuf>,
    pub cfr_jar: Option<PathBuf>,
    pub lucy_dir: Option<PathBuf>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupAction {
    pub id: String,
    pub description: String,
    pub command: Vec<String>,
    pub requires_confirmation: bool,
    pub executed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupReport {
    pub schema_version: u32,
    pub profile: String,
    pub dry_run: bool,
    pub venv_dir: PathBuf,
    pub config_saved: bool,
    pub actions: Vec<SetupAction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileScope {
    DesktopNative,
    DesktopDotnet,
    DesktopJava,
    DesktopElectron,
    DesktopPyinstaller,
    Web,
    WebStatic,
    WebNode,
    WebPython,
    WebJvm,
    WebDotnet,
    WebNative,
    WebSource,
    WebDatastore,
    WebProxy,
    WebStack,
    Desktop,
    All,
}

const COMPOSE_MIN_VERSION: (u32, u32, u32) = (2, 24, 4);
const REA_MIN_VERSION: (u32, u32, u32) = (7, 0, 0);

fn parse_profile(profile: &str) -> Result<ProfileScope> {
    match profile {
        "desktop:native" => Ok(ProfileScope::DesktopNative),
        "desktop:dotnet" => Ok(ProfileScope::DesktopDotnet),
        "desktop:java" => Ok(ProfileScope::DesktopJava),
        "desktop:electron" => Ok(ProfileScope::DesktopElectron),
        "desktop:pyinstaller" => Ok(ProfileScope::DesktopPyinstaller),
        "web" => Ok(ProfileScope::Web),
        "web:static" => Ok(ProfileScope::WebStatic),
        "web:node" => Ok(ProfileScope::WebNode),
        "web:python" => Ok(ProfileScope::WebPython),
        "web:jvm" => Ok(ProfileScope::WebJvm),
        "web:dotnet" => Ok(ProfileScope::WebDotnet),
        "web:native" => Ok(ProfileScope::WebNative),
        "web:source" => Ok(ProfileScope::WebSource),
        "web:datastore" => Ok(ProfileScope::WebDatastore),
        "web:proxy" => Ok(ProfileScope::WebProxy),
        "web:stack" => Ok(ProfileScope::WebStack),
        "desktop" => Ok(ProfileScope::Desktop),
        "all" => Ok(ProfileScope::All),
        _ => Err(RecastError::SchemaInvalid {
            message: format!(
                "unsupported profile '{profile}'; expected desktop, desktop:native, desktop:dotnet, desktop:java, desktop:electron, desktop:pyinstaller, web, web:static, web:node, web:python, web:jvm, web:dotnet, web:native, web:source, web:datastore, web:proxy, web:stack, or all"
            ),
        }),
    }
}

fn venv_bin_path(venv_dir: &Path, platform: &str, name: &str) -> PathBuf {
    if platform == "windows" {
        venv_dir.join("Scripts").join(format!("{name}.exe"))
    } else {
        venv_dir.join("bin").join(name)
    }
}

fn probe_binary(
    probe: &dyn ToolProbe,
    candidates: &[&str],
    version_args: &[&str],
) -> (Option<PathBuf>, Option<String>) {
    for bin in candidates {
        if let Some(path) = probe.which(bin) {
            let version = probe.version_output(bin, version_args);
            return (Some(path), version);
        }
    }
    (None, None)
}

struct ToolSpec<'a> {
    name: &'a str,
    category: &'a str,
    required: bool,
    bins: &'a [&'a str],
    version_args: &'a [&'a str],
    venv_candidate: Option<PathBuf>,
    fix: String,
}

fn check_tool(probe: &dyn ToolProbe, spec: ToolSpec<'_>) -> ToolStatus {
    let (mut path, version) = probe_binary(probe, spec.bins, spec.version_args);
    if path.is_none() {
        if let Some(vc) = spec.venv_candidate {
            if vc.is_file() {
                path = Some(vc);
            }
        }
    }
    let installed = path.is_some();
    ToolStatus {
        name: spec.name.to_string(),
        category: spec.category.to_string(),
        required: spec.required,
        installed,
        path,
        version,
        fix: if installed { None } else { Some(spec.fix) },
    }
}

fn platform_pkg_fix(platform: &str, win_cmd: &str, mac_cmd: &str, fallback: &str) -> String {
    match platform {
        "windows" => format!("Install via winget: {win_cmd}"),
        "macos" => format!("Install via Homebrew: {mac_cmd}"),
        _ => fallback.to_string(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolId {
    Python,
    Lucy,
    Diec,
    Ghidra,
    Jdk,
    Rea,
    Dotnet,
    Ilspycmd,
    Cfr,
    Node,
    Npm,
    Playwright,
    Mitmdump,
    Pycdc,
    Tshark,
    Docker,
    DockerDaemon,
    Compose,
    Psql,
    Mysql,
}

fn scope_catalog(scope: ProfileScope) -> &'static [(ToolId, bool)] {
    match scope {
        ProfileScope::DesktopNative => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Diec, true),
            (ToolId::Ghidra, false),
            (ToolId::Jdk, false),
            (ToolId::Rea, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::DesktopDotnet => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Ilspycmd, true),
            (ToolId::Dotnet, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::DesktopJava => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Jdk, true),
            (ToolId::Cfr, true),
            (ToolId::Tshark, false),
        ],
        ProfileScope::DesktopElectron => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Node, false),
            (ToolId::Playwright, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::DesktopPyinstaller => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Pycdc, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::Web => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Node, true),
            (ToolId::Npm, true),
            (ToolId::Playwright, false),
            (ToolId::Mitmdump, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::WebNode => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Node, true),
            (ToolId::Rea, true),
        ],
        ProfileScope::WebStatic | ProfileScope::WebNative => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Rea, false),
        ],
        ProfileScope::WebJvm => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Jdk, false),
            (ToolId::Cfr, false),
        ],
        ProfileScope::WebDotnet => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Dotnet, false),
            (ToolId::Ilspycmd, false),
        ],
        ProfileScope::WebDatastore => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Docker, false),
            (ToolId::Psql, false),
            (ToolId::Mysql, false),
        ],
        ProfileScope::WebStack => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Docker, true),
            (ToolId::DockerDaemon, false),
            (ToolId::Compose, true),
            (ToolId::Playwright, false),
            (ToolId::Mitmdump, false),
        ],
        ProfileScope::WebPython | ProfileScope::WebSource | ProfileScope::WebProxy => {
            &[(ToolId::Python, true), (ToolId::Lucy, true)]
        }
        ProfileScope::Desktop => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Diec, true),
            (ToolId::Ghidra, false),
            (ToolId::Jdk, false),
            (ToolId::Rea, false),
            (ToolId::Dotnet, false),
            (ToolId::Ilspycmd, false),
            (ToolId::Cfr, false),
            (ToolId::Node, false),
            (ToolId::Playwright, false),
            (ToolId::Pycdc, false),
            (ToolId::Tshark, false),
        ],
        ProfileScope::All => &[
            (ToolId::Python, true),
            (ToolId::Lucy, true),
            (ToolId::Diec, true),
            (ToolId::Node, true),
            (ToolId::Npm, true),
            (ToolId::Ghidra, false),
            (ToolId::Jdk, false),
            (ToolId::Rea, false),
            (ToolId::Dotnet, false),
            (ToolId::Ilspycmd, false),
            (ToolId::Cfr, false),
            (ToolId::Playwright, false),
            (ToolId::Mitmdump, false),
            (ToolId::Pycdc, false),
            (ToolId::Tshark, false),
            (ToolId::Docker, true),
            (ToolId::DockerDaemon, false),
            (ToolId::Compose, true),
        ],
    }
}

fn status_from_path(
    name: &str,
    category: &str,
    required: bool,
    path: Option<PathBuf>,
    version: Option<String>,
    fix: String,
) -> ToolStatus {
    let installed = path.is_some();
    ToolStatus {
        name: name.to_string(),
        category: category.to_string(),
        required,
        installed,
        path,
        version,
        fix: if installed { None } else { Some(fix) },
    }
}

struct DoctorContext<'a> {
    scope: ProfileScope,
    probe: &'a dyn ToolProbe,
    cfg: &'a config::UserConfig,
    home_dir: &'a Path,
    venv_dir: &'a Path,
    platform: &'a str,
    /// Require `rea >= 7.0.0` for the `rea` check (`web:node` and `--components`).
    enforce_rea_floor: bool,
}

/// First whitespace-separated token of `text` that parses as `major.minor.patch`.
fn parse_version_token(text: &str) -> Option<(u32, u32, u32)> {
    text.split_whitespace().find_map(parse_compose_version)
}

/// Read `application.java.min=<major>` from `<ghidra_dir>/Ghidra/application.properties`.
fn read_ghidra_java_min(ghidra_dir: &Path) -> Option<u32> {
    let props = ghidra_dir.join("Ghidra").join("application.properties");
    let raw = std::fs::read_to_string(props).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("application.java.min=") {
            if let Ok(major) = val.trim().parse::<u32>() {
                return Some(major);
            }
        }
    }
    None
}

/// Extract the JDK major version from `java -version` output (e.g. `"25.0.5"`, `"21.0.10"`, `"1.8.0_402"`).
fn parse_java_major(version_line: &str) -> Option<u32> {
    if let Some((_, rest)) = version_line.split_once('"') {
        if let Some((quoted, _)) = rest.split_once('"') {
            let mut parts = quoted.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty());
            let first = parts.next()?.parse::<u32>().ok()?;
            if first == 1 {
                return parts.next().and_then(|s| s.parse::<u32>().ok());
            }
            return Some(first);
        }
    }
    for token in version_line.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if cleaned.is_empty() || !cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            continue;
        }
        let mut parts = cleaned.split('.');
        if let Ok(first) = parts.next()?.parse::<u32>() {
            if first == 1 {
                if let Some(second) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
                    return Some(second);
                }
            }
            return Some(first);
        }
    }
    None
}

fn check_catalog_tool(tool: ToolId, required: bool, ctx: &DoctorContext<'_>) -> ToolStatus {
    let DoctorContext {
        scope,
        probe,
        cfg,
        home_dir,
        venv_dir,
        platform,
        enforce_rea_floor,
    } = *ctx;
    match tool {
        ToolId::Python => check_tool(
            probe,
            ToolSpec {
                name: "python",
                category: "core",
                required,
                bins: &["python", "python3"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: platform_pkg_fix(
                    platform,
                    "winget install Python.Python.3.13",
                    "brew install python",
                    "Install Python 3.11+ via your system package manager",
                ),
            },
        ),
        ToolId::Lucy => {
            let lucy_path = resolve_lucy_dir(cfg, probe, home_dir);
            let lucy_ver = lucy_path.as_deref().and_then(read_lucy_version);
            status_from_path(
                "lucy",
                "core",
                required,
                lucy_path,
                lucy_ver,
                "Install Lucy via: recast setup --install-lucy (or configure an existing checkout with: recast setup --lucy-dir <path>)".to_string(),
            )
        }
        ToolId::Diec => check_tool(
            probe,
            ToolSpec {
                name: "diec",
                category: "desktop",
                required,
                bins: &["diec"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: platform_pkg_fix(
                    platform,
                    "winget install horsicq.DIE-engine",
                    "brew install detect-it-easy",
                    "Install Detect It Easy CLI (diec) from https://github.com/horsicq/DIE-engine/releases",
                ),
            },
        ),
        ToolId::Ghidra => {
            let ghidra_path = cfg
                .ghidra_install_dir
                .clone()
                .filter(|p| p.is_dir())
                .or_else(|| probe.which("ghidraRun"));
            status_from_path(
                "ghidra",
                "desktop",
                required,
                ghidra_path,
                None,
                "Install Ghidra and configure via: recast setup --ghidra-dir <path>".to_string(),
            )
        }
        ToolId::Jdk => {
            let (jdk_path, jdk_ver) = match cfg.jdk_home.clone().filter(|p| p.is_dir()) {
                Some(dir) => {
                    let java_bin = if platform == "windows" {
                        dir.join("bin").join("java.exe")
                    } else {
                        dir.join("bin").join("java")
                    };
                    let ver = if java_bin.is_file() {
                        probe.version_output(&java_bin.to_string_lossy(), &["-version"])
                    } else {
                        None
                    };
                    (Some(dir), ver)
                }
                None => probe_binary(probe, &["java"], &["-version"]),
            };
            let min_java = cfg
                .ghidra_install_dir
                .as_deref()
                .filter(|p| p.is_dir())
                .and_then(read_ghidra_java_min);
            let mut status = status_from_path(
                "jdk",
                "desktop",
                required,
                jdk_path,
                jdk_ver,
                match min_java {
                    Some(min) => format!(
                        "Install JDK {min}+ (required by configured Ghidra) and configure via: recast setup --jdk-home <path>"
                    ),
                    None => "Install JDK 17+ and configure via: recast setup --jdk-home <path>".to_string(),
                },
            );
            if status.installed {
                if let (Some(min), Some(found)) = (
                    min_java,
                    status.version.as_deref().and_then(parse_java_major),
                ) {
                    if found < min {
                        status.installed = false;
                        status.fix = Some(format!(
                            "Configured Ghidra requires JDK {min}+ (found JDK {found}); install JDK {min}+ and configure via: recast setup --jdk-home <path>"
                        ));
                    }
                }
            }
            status
        }
        ToolId::Rea => {
            let mut status = check_tool(
                probe,
                ToolSpec {
                    name: "rea",
                    category: "desktop",
                    required,
                    bins: &["rea"],
                    version_args: &["--version"],
                    venv_candidate: None,
                    fix: "Install rea-agents via npm: npm install -g rea-agents".to_string(),
                },
            );
            if enforce_rea_floor && status.installed {
                let parsed = status.version.as_deref().and_then(parse_version_token);
                if !parsed.is_some_and(|v| v >= REA_MIN_VERSION) {
                    status.installed = false;
                    status.fix = Some(
                        "Update rea-agents to 7.0.0 or later: npm install -g rea-agents".to_string(),
                    );
                }
            }
            status
        }
        ToolId::Dotnet => check_tool(
            probe,
            ToolSpec {
                name: "dotnet",
                category: "desktop",
                required,
                bins: &["dotnet"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: platform_pkg_fix(
                    platform,
                    "winget install Microsoft.DotNet.SDK.8",
                    "brew install dotnet",
                    "Install .NET SDK from https://dotnet.microsoft.com/",
                ),
            },
        ),
        ToolId::Ilspycmd => check_tool(
            probe,
            ToolSpec {
                name: "ilspycmd",
                category: "desktop",
                required,
                bins: &["ilspycmd"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: "Install ILSpy CLI via .NET tool: dotnet tool install -g ilspycmd".to_string(),
            },
        ),
        ToolId::Cfr => {
            let (mut cfr_path, cfr_ver) = probe_binary(probe, &["cfr"], &["--version"]);
            if cfr_path.is_none() {
                cfr_path = cfg.cfr_jar.clone().filter(|p| p.is_file()).or_else(|| {
                    probe
                        .env_var("RECAST_CFR_JAR")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                        .filter(|p| p.is_file())
                });
            }
            let fix = if platform == "macos" {
                "Install via Homebrew (brew install cfr-decompiler) or configure cfr.jar via: recast setup --cfr-jar <path>".to_string()
            } else {
                "Download cfr.jar (https://www.benf.org/other/cfr/) and configure via: recast setup --cfr-jar <path>".to_string()
            };
            status_from_path("cfr", "desktop", required, cfr_path, cfr_ver, fix)
        }
        ToolId::Node => check_tool(
            probe,
            ToolSpec {
                name: "node",
                category: "web",
                required,
                bins: &["node"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: platform_pkg_fix(
                    platform,
                    "winget install OpenJS.NodeJS.LTS",
                    "brew install node",
                    "Install Node.js LTS from https://nodejs.org/",
                ),
            },
        ),
        ToolId::Npm => check_tool(
            probe,
            ToolSpec {
                name: "npm",
                category: "web",
                required,
                bins: &["npm"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: "Included with Node.js".to_string(),
            },
        ),
        ToolId::Playwright => {
            let venv_python = venv_bin_path(venv_dir, platform, "python");
            let py_pw_installed =
                venv_python.is_file() && probe.check_python_import(&venv_python, "playwright");
            let py_pw_version = if py_pw_installed {
                probe.version_output(
                    &venv_python.to_string_lossy(),
                    &[
                        "-c",
                        "import importlib.metadata\ntry:\n print(importlib.metadata.version('playwright'))\nexcept Exception:\n pass",
                    ],
                )
            } else {
                None
            };
            let setup_profile = if scope == ProfileScope::DesktopElectron {
                "desktop:electron"
            } else {
                "web"
            };
            status_from_path(
                "playwright",
                "web",
                required,
                py_pw_installed.then_some(venv_python),
                py_pw_version,
                format!(
                    "Install Python Playwright in ~/.recast/venv via: recast setup --profile {setup_profile}"
                ),
            )
        }
        ToolId::Mitmdump => check_tool(
            probe,
            ToolSpec {
                name: "mitmdump",
                category: "web",
                required,
                bins: &["mitmdump"],
                version_args: &["--version"],
                venv_candidate: Some(venv_bin_path(venv_dir, platform, "mitmdump")),
                fix: "Install mitmproxy in ~/.recast/venv via: recast setup --profile web".to_string(),
            },
        ),
        ToolId::Pycdc => check_tool(
            probe,
            ToolSpec {
                name: "pycdc",
                category: "desktop",
                required,
                bins: &["pycdc"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: "Install pycdc (https://github.com/zrax/pycdc) or rely on Python dis/xdis fallback".to_string(),
            },
        ),
        ToolId::Docker => check_tool(
            probe,
            ToolSpec {
                name: "docker",
                category: "stack",
                required,
                bins: &["docker"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: platform_pkg_fix(
                    platform,
                    "winget install Docker.DockerDesktop",
                    "brew install --cask docker",
                    "Install Docker Engine from https://docs.docker.com/engine/install/",
                ),
            },
        ),
        ToolId::DockerDaemon => {
            let docker_path = probe.which("docker");
            let daemon_version = docker_path.as_ref().and_then(|_| {
                probe
                    .version_output("docker", &["info", "--format", "{{.ServerVersion}}"])
                    .filter(|out| out.chars().next().is_some_and(|c| c.is_ascii_digit()))
            });
            status_from_path(
                "docker_daemon",
                "stack",
                false,
                daemon_version.as_ref().and(docker_path),
                daemon_version,
                "Start the Docker daemon (Docker Desktop or `systemctl start docker`); archive-only work does not need it".to_string(),
            )
        }
        ToolId::Compose => {
            let docker_path = probe.which("docker");
            let output = docker_path.as_ref().and_then(|_| {
                probe.version_output("docker", &["compose", "version", "--short"])
            });
            let ok = output
                .as_deref()
                .and_then(parse_compose_version)
                .is_some_and(|v| v >= COMPOSE_MIN_VERSION);
            status_from_path(
                "compose",
                "stack",
                required,
                if ok { docker_path } else { None },
                output,
                "Update Docker Compose to v2.24.4 or later".to_string(),
            )
        }
        ToolId::Psql => check_tool(
            probe,
            ToolSpec {
                name: "psql",
                category: "datastore",
                required,
                bins: &["psql"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: "Install the PostgreSQL client (psql) via your system package manager".to_string(),
            },
        ),
        ToolId::Mysql => check_tool(
            probe,
            ToolSpec {
                name: "mysql",
                category: "datastore",
                required,
                bins: &["mysql"],
                version_args: &["--version"],
                venv_candidate: None,
                fix: "Install the MySQL client (mysql) via your system package manager".to_string(),
            },
        ),
        ToolId::Tshark => {
            let tshark_path = resolve_tshark_bin(probe);
            let tshark_ver = tshark_path
                .as_ref()
                .and_then(|p| probe.version_output(&p.to_string_lossy(), &["--version"]));
            let fix = platform_pkg_fix(
                platform,
                "winget install WiresharkFoundation.Wireshark",
                "brew install wireshark",
                "Install tshark (Wireshark CLI) via your system package manager",
            );
            status_from_path("tshark", "network", required, tshark_path, tshark_ver, fix)
        }
    }
}

/// Inspect installed tools, `~/.recast/venv`, and `~/.recast/config.json` for `profile`.
pub fn run_doctor(profile: &str, probe: &dyn ToolProbe, home_dir: &Path) -> Result<DoctorReport> {
    let scope = parse_profile(profile)?;
    doctor_report(
        profile,
        scope,
        scope == ProfileScope::WebNode,
        scope_catalog(scope),
        probe,
        home_dir,
    )
}

fn doctor_report(
    profile: &str,
    scope: ProfileScope,
    enforce_rea_floor: bool,
    catalog: &[(ToolId, bool)],
    probe: &dyn ToolProbe,
    home_dir: &Path,
) -> Result<DoctorReport> {
    let cfg = load_user_config(home_dir)?;
    let platform = probe.platform().to_string();
    let venv_dir = cfg
        .venv_dir
        .clone()
        .unwrap_or_else(|| home_dir.join(".recast").join("venv"));
    let venv_exists = venv_dir.is_dir();

    let ctx = DoctorContext {
        scope,
        probe,
        cfg: &cfg,
        home_dir,
        venv_dir: &venv_dir,
        platform: &platform,
        enforce_rea_floor,
    };
    let tools: Vec<ToolStatus> = catalog
        .iter()
        .map(|&(tool, required)| check_catalog_tool(tool, required, &ctx))
        .collect();

    let ok = tools.iter().filter(|t| t.required).all(|t| t.installed);
    Ok(DoctorReport {
        schema_version: SCHEMA_VERSION,
        profile: profile.to_string(),
        platform,
        ok,
        venv_dir,
        venv_exists,
        tools,
    })
}

fn component_scope(subprofile: &str) -> Option<ProfileScope> {
    match parse_profile(subprofile).ok()? {
        scope @ (ProfileScope::WebStatic
        | ProfileScope::WebNode
        | ProfileScope::WebPython
        | ProfileScope::WebJvm
        | ProfileScope::WebDotnet
        | ProfileScope::WebNative
        | ProfileScope::WebSource
        | ProfileScope::WebDatastore
        | ProfileScope::WebProxy) => Some(scope),
        _ => None,
    }
}

/// Doctor for the union of the catalogs of every `Component`'s subprofile (`recast doctor --components`).
/// Image-like origins make their decompilers required, and `web:stack` is added when a Component
/// is built or run through Docker or `stacks_use_compose` is set.
pub fn run_doctor_components(
    components: &[ComponentRecord],
    stacks_use_compose: bool,
    probe: &dyn ToolProbe,
    home_dir: &Path,
) -> Result<DoctorReport> {
    let mut catalog: Vec<(ToolId, bool)> = vec![(ToolId::Python, true), (ToolId::Lucy, true)];
    let mut merge = |entries: &[(ToolId, bool)]| {
        for &(tool, required) in entries {
            match catalog.iter_mut().find(|(t, _)| *t == tool) {
                Some(existing) => existing.1 |= required,
                None => catalog.push((tool, required)),
            }
        }
    };
    let mut needs_stack = stacks_use_compose;
    for component in components {
        let Some(scope) = component_scope(&component.subprofile) else {
            continue;
        };
        merge(scope_catalog(scope));
        let binary_origin = matches!(
            component.origin.kind,
            OriginKind::Image | OriginKind::ImageArchive | OriginKind::Container
        );
        if binary_origin {
            match scope {
                ProfileScope::WebJvm => merge(&[(ToolId::Jdk, true), (ToolId::Cfr, true)]),
                ProfileScope::WebDotnet => merge(&[(ToolId::Ilspycmd, true)]),
                ProfileScope::WebNative | ProfileScope::WebStatic => merge(&[(ToolId::Rea, true)]),
                _ => {}
            }
        }
        needs_stack |= matches!(
            component.origin.kind,
            OriginKind::ComposeBuild | OriginKind::Image
        );
    }
    if needs_stack {
        merge(scope_catalog(ProfileScope::WebStack));
    }
    doctor_report("components", ProfileScope::Web, true, &catalog, probe, home_dir)
}

fn run_setup_command(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[String],
    cwd: &Path,
) -> Result<()> {
    let req = CommandRequest {
        program: program.to_string(),
        args: args.to_vec(),
        cwd: cwd.to_path_buf(),
        timeout_secs: 300,
        stdin: None,
        env: Vec::new(),
    };
    let out = runner.run(&req)?;
    if out.exit_code != 0 {
        return Err(RecastError::ToolError {
            tool: program.to_string(),
            message: format!(
                "command '{program} {}' failed with exit {}: {}",
                args.join(" "),
                out.exit_code,
                out.stderr.trim()
            ),
        });
    }
    Ok(())
}

/// Resolve `tshark` on `PATH` or standard Wireshark installation paths via `ToolProbe`.
pub fn resolve_tshark_bin(probe: &dyn ToolProbe) -> Option<PathBuf> {
    if let Some(found) = probe.which("tshark") {
        return Some(found);
    }
    let fallbacks: &[&str] = match probe.platform() {
        "windows" => &[
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ],
        "macos" => &["/Applications/Wireshark.app/Contents/MacOS/tshark"],
        _ => &[],
    };
    for candidate in fallbacks {
        if let Some(found) = probe.which(candidate) {
            return Some(found);
        }
    }
    None
}

fn pkg_manager_command_for_tool(tool_name: &str, platform: &str) -> Option<Vec<String>> {
    match (tool_name, platform) {
        ("diec", "windows") => Some(vec![
            "winget".into(),
            "install".into(),
            "--id".into(),
            "horsicq.DIE-engine".into(),
            "-e".into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
        ]),
        ("diec", "macos") => Some(vec!["brew".into(), "install".into(), "detect-it-easy".into()]),
        ("node", "windows") => Some(vec![
            "winget".into(),
            "install".into(),
            "--id".into(),
            "OpenJS.NodeJS.LTS".into(),
            "-e".into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
        ]),
        ("node", "macos") => Some(vec!["brew".into(), "install".into(), "node".into()]),
        ("ilspycmd", _) => Some(vec![
            "dotnet".into(),
            "tool".into(),
            "install".into(),
            "-g".into(),
            "ilspycmd".into(),
        ]),
        ("rea", _) => Some(vec![
            "npm".into(),
            "install".into(),
            "-g".into(),
            "rea-agents".into(),
        ]),
        ("tshark", "windows") => Some(vec![
            "winget".into(),
            "install".into(),
            "--id".into(),
            "WiresharkFoundation.Wireshark".into(),
            "-e".into(),
            "--accept-package-agreements".into(),
            "--accept-source-agreements".into(),
        ]),
        ("tshark", "macos") => Some(vec!["brew".into(), "install".into(), "wireshark".into()]),
        ("cfr", "macos") => Some(vec!["brew".into(), "install".into(), "cfr-decompiler".into()]),
        _ => None,
    }
}

fn resolve_pkg_manager_command(
    probe: &dyn ToolProbe,
    cmd: &[String],
    platform: &str,
) -> Vec<String> {
    let Some((prog, rest)) = cmd.split_first() else {
        return Vec::new();
    };
    let resolved_prog = probe
        .which(prog)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| prog.to_string());
    let resolved_path = PathBuf::from(&resolved_prog);
    let is_npm_shim = platform == "windows"
        && resolved_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("npm"));
    let (prog_out, args_out) = if is_npm_shim {
        let mut wrapped = Vec::with_capacity(rest.len() + 1);
        wrapped.push("/C".to_string());
        wrapped.push(resolved_prog);
        wrapped.extend(rest.iter().cloned());
        ("cmd".to_string(), wrapped)
    } else {
        wrap_command_for_platform(&resolved_path, rest, platform)
    };
    let mut out = Vec::with_capacity(args_out.len() + 1);
    out.push(prog_out);
    out.extend(args_out);
    out
}

/// Set up `~/.recast/venv`, optional `bridges` package, and `~/.recast/config.json`.
/// System package managers (`winget`, `brew`, `npm`) are never executed unless
/// `opts.approve_pkg_manager == true` and `!opts.dry_run`.
pub fn run_setup(
    opts: &SetupOptions,
    probe: &dyn ToolProbe,
    runner: &dyn CommandRunner,
    home_dir: &Path,
    repo_bridges_dir: Option<&Path>,
) -> Result<SetupReport> {
    let scope = parse_profile(&opts.profile)?;
    let mut cfg = load_user_config(home_dir)?;

    if let Some(ghidra_dir) = &opts.ghidra_dir {
        if !ghidra_dir.is_dir() {
            return Err(RecastError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("ghidra directory does not exist: {}", ghidra_dir.display()),
            )));
        }
        cfg.ghidra_install_dir = Some(ghidra_dir.clone());
    }
    if let Some(jdk_home) = &opts.jdk_home {
        if !jdk_home.is_dir() {
            return Err(RecastError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("jdk directory does not exist: {}", jdk_home.display()),
            )));
        }
        cfg.jdk_home = Some(jdk_home.clone());
    }
    if let Some(cfr_jar) = &opts.cfr_jar {
        if !cfr_jar.is_file() {
            return Err(RecastError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("cfr jar does not exist: {}", cfr_jar.display()),
            )));
        }
        cfg.cfr_jar = Some(cfr_jar.clone());
    }
    if let Some(lucy_dir) = &opts.lucy_dir {
        if !lucy_dir.is_dir() {
            return Err(RecastError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("lucy directory does not exist: {}", lucy_dir.display()),
            )));
        }
        if !is_lucy_checkout(lucy_dir) {
            return Err(RecastError::SchemaInvalid {
                message: format!(
                    "lucy directory '{}' is missing skills/using-lucy/SKILL.md or skills/look/scripts/look-compare.mjs",
                    lucy_dir.display()
                ),
            });
        }
        cfg.lucy_dir = Some(lucy_dir.clone());
    }

    let venv_dir = cfg
        .venv_dir
        .clone()
        .unwrap_or_else(|| home_dir.join(".recast").join("venv"));
    cfg.venv_dir = Some(venv_dir.clone());

    let mut config_saved = !opts.dry_run
        || opts.ghidra_dir.is_some()
        || opts.jdk_home.is_some()
        || opts.cfr_jar.is_some()
        || opts.lucy_dir.is_some();
    if config_saved {
        save_user_config(home_dir, &cfg)?;
    }

    let mut actions = Vec::new();
    let platform = probe.platform();

    if !venv_dir.exists() {
        let py_prog = probe
            .which("python")
            .or_else(|| probe.which("python3"))
            .map(|p| p.to_string_lossy().into_owned());

        let (program, args, executed, note) = match py_prog {
            Some(py) => {
                let args = vec![
                    "-m".to_string(),
                    "venv".to_string(),
                    venv_dir.to_string_lossy().into_owned(),
                ];
                if opts.dry_run {
                    (py, args, false, Some("dry-run: skipped execution".to_string()))
                } else {
                    run_setup_command(runner, &py, &args, home_dir)?;
                    (py, args, true, None)
                }
            }
            None => {
                if !opts.dry_run {
                    return Err(RecastError::ToolError {
                        tool: "python".to_string(),
                        message: "python executable not found on PATH".to_string(),
                    });
                }
                (
                    "python".to_string(),
                    vec![
                        "-m".to_string(),
                        "venv".to_string(),
                        venv_dir.to_string_lossy().into_owned(),
                    ],
                    false,
                    Some("python not found on PATH".to_string()),
                )
            }
        };

        let mut command = vec![program];
        command.extend(args);
        actions.push(SetupAction {
            id: "create_venv".to_string(),
            description: format!("Create isolated Python venv at {}", venv_dir.display()),
            command,
            requires_confirmation: false,
            executed,
            note,
        });
    }

    if let Some(bridges_dir) = repo_bridges_dir {
        let venv_python = venv_bin_path(&venv_dir, platform, "python");
        let program = venv_python.to_string_lossy().into_owned();
        let extra = match scope {
            ProfileScope::Desktop
            | ProfileScope::DesktopNative
            | ProfileScope::DesktopDotnet
            | ProfileScope::DesktopJava
            | ProfileScope::DesktopPyinstaller => "[desktop]",
            ProfileScope::Web
            | ProfileScope::WebStatic
            | ProfileScope::WebNode
            | ProfileScope::WebPython
            | ProfileScope::WebJvm
            | ProfileScope::WebDotnet
            | ProfileScope::WebNative
            | ProfileScope::WebSource
            | ProfileScope::WebDatastore
            | ProfileScope::WebProxy
            | ProfileScope::WebStack => "[web]",
            ProfileScope::DesktopElectron | ProfileScope::All => "[desktop,web]",
        };
        let editable_spec = format!("{}{}", bridges_dir.to_string_lossy(), extra);
        let args = vec![
            "-m".to_string(),
            "pip".to_string(),
            "install".to_string(),
            "-e".to_string(),
            editable_spec,
        ];
        let (executed, note) = if opts.dry_run {
            (false, Some("dry-run: skipped execution".to_string()))
        } else {
            run_setup_command(runner, &program, &args, home_dir)?;
            (true, None)
        };
        let mut command = vec![program];
        command.extend(args);
        actions.push(SetupAction {
            id: "install_bridges".to_string(),
            description: format!("Install Python bridges from {}", bridges_dir.display()),
            command,
            requires_confirmation: false,
            executed,
            note,
        });
    }

    // When Ghidra is configured and bundles PyGhidra/JPype wheels under
    // Ghidra/Features/PyGhidra/pypkg/dist, pin the venv to those exact wheels so
    // PyPI's latest pyghidra/JPype1 never clashes with the installed Ghidra version.
    if opts.ghidra_dir.is_some()
        || matches!(
            scope,
            ProfileScope::Desktop | ProfileScope::DesktopNative | ProfileScope::All
        )
    {
        if let Some(ghidra_dir) = cfg.ghidra_install_dir.as_ref() {
            let dist_dir = ghidra_dir
                .join("Ghidra")
                .join("Features")
                .join("PyGhidra")
                .join("pypkg")
                .join("dist");
            if dist_dir.is_dir() {
                let venv_python = venv_bin_path(&venv_dir, platform, "python");
                let program = venv_python.to_string_lossy().into_owned();
                let args = vec![
                    "-m".to_string(),
                    "pip".to_string(),
                    "install".to_string(),
                    "--no-index".to_string(),
                    "--find-links".to_string(),
                    dist_dir.to_string_lossy().into_owned(),
                    "--force-reinstall".to_string(),
                    "pyghidra".to_string(),
                ];
                let (executed, note) = if opts.dry_run {
                    (false, Some("dry-run: skipped execution".to_string()))
                } else {
                    run_setup_command(runner, &program, &args, home_dir)?;
                    (true, None)
                };
                let mut command = vec![program];
                command.extend(args);
                actions.push(SetupAction {
                    id: "install_ghidra_bundled_pyghidra".to_string(),
                    description: format!(
                        "Install Ghidra's bundled pyghidra and JPype wheels from {}",
                        dist_dir.display()
                    ),
                    command,
                    requires_confirmation: false,
                    executed,
                    note,
                });
            }
        }
    }

    let doctor = run_doctor(&opts.profile, probe, home_dir)?;
    if matches!(
        scope,
        ProfileScope::Web | ProfileScope::WebStack | ProfileScope::All
    ) {
        let mitm_missing = doctor
            .tools
            .iter()
            .any(|t| t.name == "mitmdump" && !t.installed);
        if mitm_missing {
            let venv_python = venv_bin_path(&venv_dir, platform, "python");
            let program = venv_python.to_string_lossy().into_owned();
            let args = vec![
                "-m".to_string(),
                "pip".to_string(),
                "install".to_string(),
                "mitmproxy".to_string(),
            ];
            let (executed, note) = if opts.dry_run {
                (false, Some("dry-run: skipped execution".to_string()))
            } else {
                run_setup_command(runner, &program, &args, home_dir)?;
                (true, None)
            };
            let mut command = vec![program];
            command.extend(args);
            actions.push(SetupAction {
                id: "install_mitmproxy".to_string(),
                description: format!("Install mitmproxy in {}", venv_dir.display()),
                command,
                requires_confirmation: false,
                executed,
                note,
            });
        }
    }

    for tool in doctor.tools.iter().filter(|t| !t.installed) {
        if let Some(raw_cmd) = pkg_manager_command_for_tool(&tool.name, platform) {
            let cmd = resolve_pkg_manager_command(probe, &raw_cmd, platform);
            let (executed, note) = if opts.dry_run {
                (
                    false,
                    Some("dry-run: requires --yes-pkg-mgr to execute".to_string()),
                )
            } else if opts.approve_pkg_manager {
                let (prog, rest) = cmd.split_first().expect("non-empty pkg manager command");
                run_setup_command(runner, prog, rest, home_dir)?;
                (true, None)
            } else {
                (
                    false,
                    Some("confirmation required: pass --yes-pkg-mgr to execute".to_string()),
                )
            };
            actions.push(SetupAction {
                id: format!("install_{}", tool.name),
                description: format!("Install missing tool '{}' via package manager", tool.name),
                command: cmd,
                requires_confirmation: true,
                executed,
                note,
            });
        }
    }

    if matches!(
        scope,
        ProfileScope::Web
            | ProfileScope::WebStack
            | ProfileScope::DesktopElectron
            | ProfileScope::All
    ) {
        let playwright_installed = doctor
            .tools
            .iter()
            .any(|t| t.name == "playwright" && t.installed);
        let venv_python = venv_bin_path(&venv_dir, platform, "python");
        let covered_by_bridges = repo_bridges_dir.is_some()
            && (opts.dry_run
                || !venv_python.is_file()
                || probe.check_python_import(&venv_python, "playwright"));
        if !playwright_installed && !covered_by_bridges {
            let program = venv_python.to_string_lossy().into_owned();
            let args = vec![
                "-m".to_string(),
                "pip".to_string(),
                "install".to_string(),
                "playwright".to_string(),
            ];
            let (executed, note) = if opts.dry_run {
                (false, Some("dry-run: skipped execution".to_string()))
            } else {
                run_setup_command(runner, &program, &args, home_dir)?;
                (true, None)
            };
            let mut command = vec![program];
            command.extend(args);
            actions.push(SetupAction {
                id: "install_python_playwright".to_string(),
                description: format!("Install Python playwright in {}", venv_dir.display()),
                command,
                requires_confirmation: false,
                executed,
                note,
            });
        }

        let program = venv_python.to_string_lossy().into_owned();
        let chromium_args = vec![
            "-m".to_string(),
            "playwright".to_string(),
            "install".to_string(),
            "chromium".to_string(),
        ];
        let (executed, note) = if opts.dry_run {
            (false, Some("dry-run: skipped execution".to_string()))
        } else {
            run_setup_command(runner, &program, &chromium_args, home_dir)?;
            (true, None)
        };
        let mut command = vec![program];
        command.extend(chromium_args);
        actions.push(SetupAction {
            id: "install_playwright_chromium".to_string(),
            description: format!(
                "Install Playwright Chromium browser in {}",
                venv_dir.display()
            ),
            command,
            requires_confirmation: false,
            executed,
            note,
        });
    }

    let mut warnings = Vec::new();
    let existing_lucy = resolve_lucy_dir(&cfg, probe, home_dir);
    let lucy_approved = opts.install_lucy || opts.approve_pkg_manager;
    if existing_lucy.is_none() || opts.install_lucy {
        let lucy_root = match existing_lucy {
            Some(dir) => dir,
            None => {
                let target_lucy = home_dir.join(".recast").join("lucy");
                let git_prog = probe
                    .which("git")
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "git".to_string());
                let clone_args = vec![
                    "clone".to_string(),
                    LUCY_REPO_URL.to_string(),
                    target_lucy.to_string_lossy().into_owned(),
                ];
                let (executed, note) = if opts.dry_run {
                    (
                        false,
                        Some("dry-run: requires --install-lucy or --yes-pkg-mgr to execute".to_string()),
                    )
                } else if lucy_approved {
                    if let Some(parent) = target_lucy.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    run_setup_command(runner, &git_prog, &clone_args, home_dir)?;
                    cfg.lucy_dir = Some(target_lucy.clone());
                    save_user_config(home_dir, &cfg)?;
                    config_saved = true;
                    (true, None)
                } else {
                    (
                        false,
                        Some(
                            "confirmation required: pass --install-lucy or --yes-pkg-mgr to clone Lucy"
                                .to_string(),
                        ),
                    )
                };
                let mut command = vec![git_prog];
                command.extend(clone_args);
                actions.push(SetupAction {
                    id: "install_lucy".to_string(),
                    description: format!("Clone Lucy plugin checkout into {}", target_lucy.display()),
                    command,
                    requires_confirmation: true,
                    executed,
                    note,
                });
                target_lucy
            }
        };

        let node_prog = probe
            .which("node")
            .map(|p| p.to_string_lossy().into_owned());

        let mut plan_host_action = |id: &str, description: String, cmd: Vec<String>| -> Result<()> {
            let (executed, note) = if opts.dry_run {
                (
                    false,
                    Some("dry-run: requires --install-lucy or --yes-pkg-mgr to execute".to_string()),
                )
            } else if lucy_approved {
                let (prog, rest) = cmd.split_first().expect("non-empty host installer command");
                run_setup_command(runner, prog, rest, home_dir)?;
                (true, None)
            } else {
                (
                    false,
                    Some(
                        "confirmation required: pass --install-lucy or --yes-pkg-mgr to execute"
                            .to_string(),
                    ),
                )
            };
            actions.push(SetupAction {
                id: id.to_string(),
                description,
                command: cmd,
                requires_confirmation: true,
                executed,
                note,
            });
            Ok(())
        };

        if home_dir.join(".gemini").is_dir() || home_dir.join(".t3").is_dir() {
            if let Some(node) = &node_prog {
                let script = lucy_root.join("scripts").join("install-antigravity.mjs");
                plan_host_action(
                    "install_lucy_antigravity",
                    "Link Lucy plugin into Antigravity config homes".to_string(),
                    vec![node.clone(), script.to_string_lossy().into_owned()],
                )?;
            } else {
                warnings.push(
                    "Node.js not found on PATH; after installing Node, link Lucy into Antigravity with: node <lucy_dir>/scripts/install-antigravity.mjs"
                        .to_string(),
                );
            }
        }

        if probe.which("opencode").is_some()
            || home_dir.join(".config").join("opencode").is_dir()
        {
            if let Some(node) = &node_prog {
                let script = lucy_root.join("scripts").join("install-opencode.mjs");
                plan_host_action(
                    "install_lucy_opencode",
                    "Configure Lucy plugin and skills in OpenCode".to_string(),
                    vec![node.clone(), script.to_string_lossy().into_owned()],
                )?;
            } else {
                warnings.push(
                    "Node.js not found on PATH; after installing Node, configure Lucy in OpenCode with: node <lucy_dir>/scripts/install-opencode.mjs"
                        .to_string(),
                );
            }
        }

        if let Some(codex_path) = probe.which("codex") {
            let codex = codex_path.to_string_lossy().into_owned();
            plan_host_action(
                "install_lucy_codex_marketplace",
                "Register Lucy local marketplace in Codex".to_string(),
                vec![
                    codex.clone(),
                    "plugin".to_string(),
                    "marketplace".to_string(),
                    "add".to_string(),
                    lucy_root.to_string_lossy().into_owned(),
                ],
            )?;
            plan_host_action(
                "install_lucy_codex_plugin",
                "Install Lucy plugin in Codex".to_string(),
                vec![
                    codex,
                    "plugin".to_string(),
                    "add".to_string(),
                    "lucy@lucy-codex".to_string(),
                ],
            )?;
            warnings.push(
                "In Codex, open /hooks and explicitly trust Lucy's SessionStart and Stop hook commands."
                    .to_string(),
            );
        }

        if home_dir.join(".claude").is_dir() || probe.which("claude").is_some() {
            warnings.push(
                "Claude Code plugins must be installed inside Claude Code: run '/plugin marketplace add adnancrnovrsanin/lucy' then '/plugin install lucy@lucy'."
                    .to_string(),
            );
        }
    }

    if repo_bridges_dir.is_none() {
        let venv_python = venv_bin_path(&venv_dir, platform, "python");
        let bridges_importable =
            venv_python.is_file() && probe.check_python_import(&venv_python, "recast_bridges");
        if !bridges_importable {
            warnings.push(
                "bridges/ directory not found and recast_bridges is not importable in venv; rerun with --bridges-dir <path>"
                    .to_string(),
            );
        }
    }

    Ok(SetupReport {
        schema_version: SCHEMA_VERSION,
        profile: opts.profile.clone(),
        dry_run: opts.dry_run,
        venv_dir,
        config_saved,
        actions,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::sync::Mutex;

    use tempfile::TempDir;

    use super::*;
    use crate::check_runner::CommandOutput;

    struct RecordingRunner {
        calls: Mutex<Vec<Vec<String>>>,
    }
    impl RecordingRunner {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
    }
    impl CommandRunner for RecordingRunner {
        fn run(&self, req: &CommandRequest) -> Result<CommandOutput> {
            let mut full = vec![req.program.clone()];
            full.extend(req.args.clone());
            self.calls.lock().unwrap().push(full);
            Ok(CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }

    struct MapProbe {
        bins: HashMap<String, PathBuf>,
        platform: &'static str,
    }
    impl ToolProbe for MapProbe {
        fn which(&self, bin: &str) -> Option<PathBuf> {
            self.bins.get(bin).cloned()
        }
        fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
            None
        }
        fn platform(&self) -> &str {
            self.platform
        }
    }

    #[test]
    fn setup_rejects_bad_schema_and_profile_and_gates_pkg_mgr_execution() {
        let home = TempDir::new().unwrap();
        let probe = MapProbe {
            bins: HashMap::from([("python".into(), PathBuf::from("python"))]),
            platform: "macos",
        };
        assert_eq!(run_doctor("bogus", &probe, home.path()).unwrap_err().exit_code(), 2);

        fs::create_dir_all(home.path().join(".recast")).unwrap();
        fs::write(home.path().join(".recast/config.json"), r#"{"schema_version":99}"#).unwrap();
        assert_eq!(load_user_config(home.path()).unwrap_err().exit_code(), 2);
        fs::remove_file(home.path().join(".recast/config.json")).unwrap();

        let bridges = home.path().join("bridges");
        fs::create_dir_all(&bridges).unwrap();
        let runner = RecordingRunner::new();
        let rep = run_setup(
            &SetupOptions {
                profile: "web".into(),
                approve_pkg_manager: false,
                install_lucy: false,
                ghidra_dir: None,
                jdk_home: None,
                cfr_jar: None,
                lucy_dir: None,
                dry_run: false,
            },
            &probe,
            &runner,
            home.path(),
            Some(&bridges),
        )
        .unwrap();

        let calls = runner.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 4); // venv create + pip install bridges[web] + pip install mitmproxy + playwright install chromium; brew/git were NOT executed
        assert!(calls[1].contains(&"pip".to_string()));
        assert!(calls[2].contains(&"mitmproxy".to_string()));
        assert!(calls[3].contains(&"chromium".to_string()));
        assert!(rep.actions.iter().any(|a| a.requires_confirmation && !a.executed));

        let runner2 = RecordingRunner::new();
        let rep2 = run_setup(
            &SetupOptions {
                profile: "web".into(),
                approve_pkg_manager: true,
                install_lucy: false,
                ghidra_dir: None,
                jdk_home: None,
                cfr_jar: None,
                lucy_dir: None,
                dry_run: false,
            },
            &probe,
            &runner2,
            home.path(),
            None,
        )
        .unwrap();
        let calls2 = runner2.calls.lock().unwrap().clone();
        assert!(calls2.iter().any(|c| c[0] == "brew"));
        assert!(calls2.iter().any(|c| c[0] == "git" && c.get(1).map(String::as_str) == Some("clone")));
        assert!(!calls2.iter().any(|c| c[0] == "npm"));
        assert!(calls2.iter().any(|c| c.contains(&"chromium".to_string())));
        assert!(rep2.actions.iter().filter(|a| a.requires_confirmation).all(|a| a.executed));
    }

    #[test]
    fn os_tool_probe_checks_python_module_importability() {
        let probe = OsToolProbe;
        let py = probe
            .which("python")
            .or_else(|| probe.which("python3"))
            .expect("python available for test");
        assert!(probe.check_python_import(&py, "json"));
        assert!(!probe.check_python_import(&py, "recast_nonexistent_module_xyz"));
    }
}
