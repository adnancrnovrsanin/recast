//! Component discovery for web Targets: app roots from workspace manifests or marker scans,
//! merged with Compose services into `ComponentRecord`s.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use super::detect::{detect_runtime, ArtifactView, ImageConfigView, RuntimeDetection};
use crate::docker_io::compose_model::ComposeService;
use crate::docker_io::DockerCli;
use crate::error::Result;
use crate::schema::component::{
    ComponentOrigin, ComponentRecord, ComponentRole, OriginKind, PortMapping, VolumeMount,
};
use crate::schema::project::TargetSources;

const SCAN_DEPTH: usize = 4;
const SKIP_DIRS: [&str; 7] = ["node_modules", ".git", "vendor", "target", "bin", "obj", ".venv"];
const ROOT_MARKERS: [&str; 12] = [
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "package.json",
    "pyproject.toml",
    "setup.py",
    "go.mod",
    "cargo.toml",
    "composer.json",
    "gemfile",
    "mix.exs",
    "index.html",
];
type Parser = fn(&str) -> Vec<String>;

const IMAGE_NOTE: &str = "acquire image components in Phase B";

fn norm(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn quoted_strings(text: &str) -> Vec<String> {
    let re = Regex::new(r#""([^"]+)"|'([^']+)'"#).expect("valid regex");
    re.captures_iter(text)
        .filter_map(|c| c.get(1).or_else(|| c.get(2)).map(|m| m.as_str().to_string()))
        .collect()
}

fn read(dir: &Path, name: &str) -> Option<String> {
    fs::read_to_string(dir.join(name)).ok()
}

fn package_json_patterns(text: &str) -> Vec<String> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else { return Vec::new() };
    let list = match json.get("workspaces") {
        Some(v) if v.is_array() => v.as_array(),
        Some(v) => v.get("packages").and_then(|p| p.as_array()),
        None => None,
    };
    list.map(|items| items.iter().filter_map(|i| i.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn pnpm_patterns(text: &str) -> Vec<String> {
    let mut in_packages = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t', '-']) {
            in_packages = trimmed.starts_with("packages:");
            continue;
        }
        if in_packages {
            if let Some(item) = trimmed.strip_prefix('-') {
                out.push(item.trim().trim_matches(['"', '\'']).to_string());
            }
        }
    }
    out
}

fn go_work_patterns(text: &str) -> Vec<String> {
    let mut in_block = false;
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if in_block {
            if line.starts_with(')') {
                in_block = false;
            } else if !line.is_empty() && !line.starts_with("//") {
                out.push(line.trim_matches('"').to_string());
            }
        } else if let Some(rest) = line.strip_prefix("use") {
            let rest = rest.trim();
            if rest == "(" {
                in_block = true;
            } else if !rest.is_empty() {
                out.push(rest.trim_matches('"').to_string());
            }
        }
    }
    out
}

fn cargo_patterns(text: &str) -> Vec<String> {
    let section = Regex::new(r"(?s)\[workspace\]\s*(.*?)(?:\n\[|$)").expect("valid regex");
    let members = Regex::new(r"(?s)members\s*=\s*\[(.*?)\]").expect("valid regex");
    section
        .captures(text)
        .and_then(|c| members.captures(&c[1]).map(|m| quoted_strings(&m[1])))
        .unwrap_or_default()
}

fn maven_patterns(text: &str) -> Vec<String> {
    let re = Regex::new(r"<module>\s*([^<]+?)\s*</module>").expect("valid regex");
    re.captures_iter(text).map(|c| c[1].to_string()).collect()
}

fn gradle_patterns(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut statement: Option<String> = None;
    for line in text.lines().map(str::trim) {
        let current = match statement.take() {
            Some(prev) => format!("{prev} {line}"),
            None if line.starts_with("include") => line.to_string(),
            None => continue,
        };
        if current.ends_with(',') {
            statement = Some(current);
            continue;
        }
        out.extend(quoted_strings(&current).into_iter().map(|n| n.trim_start_matches(':').replace(':', "/")));
    }
    out
}

fn sln_patterns(text: &str) -> Vec<String> {
    let re = Regex::new(r#"Project\("[^"]*"\)\s*=\s*"[^"]*",\s*"([^"]+)""#).expect("valid regex");
    re.captures_iter(text)
        .filter_map(|c| {
            let path = c[1].replace('\\', "/");
            let lower = path.to_lowercase();
            let is_project = [".csproj", ".fsproj", ".vbproj"].iter().any(|ext| lower.ends_with(ext));
            if !is_project {
                return None;
            }
            Some(path.rsplit_once('/').map_or(".", |(dir, _)| dir).to_string())
        })
        .collect()
}

/// Patterns from every workspace manifest in `dir`, in the order the brief lists them.
fn manifest_patterns(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let sources: [(&str, Parser); 7] = [
        ("package.json", package_json_patterns),
        ("pnpm-workspace.yaml", pnpm_patterns),
        ("go.work", go_work_patterns),
        ("Cargo.toml", cargo_patterns),
        ("pom.xml", maven_patterns),
        ("settings.gradle", gradle_patterns),
        ("settings.gradle.kts", gradle_patterns),
    ];
    for (name, parse) in sources {
        if let Some(text) = read(dir, name) {
            out.extend(parse(&text));
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().to_lowercase().ends_with(".sln") {
                if let Ok(text) = fs::read_to_string(entry.path()) {
                    out.extend(sln_patterns(&text));
                }
            }
        }
    }
    out
}

pub(crate) fn is_skipped_dir(parent: &Path, name: &str) -> bool {
    SKIP_DIRS.contains(&name)
        || (matches!(name, "dist" | "build") && parent.join("src").is_dir())
}

fn child_dirs(dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(read) = fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<(String, PathBuf)> = read
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    out.sort();
    out
}

fn expand_pattern(source_dir: &Path, pattern: &str, out: &mut Vec<PathBuf>) {
    let pattern = pattern.trim().replace('\\', "/");
    let pattern = pattern.trim_start_matches("./").trim_end_matches('/');
    if pattern.is_empty() || pattern.starts_with('!') || pattern.starts_with('/') || pattern.contains(':') {
        return;
    }
    if pattern.split('/').any(|part| part == "..") {
        return;
    }
    let (base, wildcard) = match pattern.strip_suffix("/**").or_else(|| pattern.strip_suffix("/*")) {
        Some(base) => (base, true),
        None => (pattern, false),
    };
    if base.contains('*') {
        return;
    }
    let dir = if base == "." { source_dir.to_path_buf() } else { source_dir.join(base) };
    if wildcard {
        let parent = dir.clone();
        out.extend(
            child_dirs(&dir)
                .into_iter()
                .filter(|(name, _)| !is_skipped_dir(&parent, name))
                .map(|(_, path)| path),
        );
    } else if dir.is_dir() {
        out.push(dir);
    }
}

fn is_app_root(dir: &Path) -> bool {
    let Ok(read) = fs::read_dir(dir) else { return false };
    read.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).any(|e| {
        let name = e.file_name().to_string_lossy().to_lowercase();
        ROOT_MARKERS.contains(&name.as_str())
            || name.ends_with(".csproj")
            || name.ends_with(".sln")
            || (name.starts_with("requirements") && name.ends_with(".txt"))
    })
}

fn scan_roots(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if is_app_root(dir) {
        out.push(dir.to_path_buf());
        return;
    }
    if depth >= SCAN_DEPTH {
        return;
    }
    for (name, path) in child_dirs(dir) {
        if !is_skipped_dir(dir, &name) {
            scan_roots(&path, depth + 1, out);
        }
    }
}

/// App roots under `source_dir`: workspace manifest members when a manifest applies, otherwise
/// marker directories (the source directory itself when it is one). A missing or unreadable
/// directory yields no roots.
pub fn app_roots(source_dir: &Path) -> Result<Vec<PathBuf>> {
    if !source_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut roots = Vec::new();
    for pattern in manifest_patterns(source_dir) {
        expand_pattern(source_dir, &pattern, &mut roots);
    }
    if roots.is_empty() {
        scan_roots(source_dir, 0, &mut roots);
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn fold(path: &str) -> String {
    let text = path.replace('\\', "/");
    let text = text.trim_end_matches('/');
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_string()
    }
}

/// True when `path` equals `base` or lies below it.
fn is_within(path: &str, base: &str) -> bool {
    let (path, base) = (fold(path), fold(base));
    path == base || path.strip_prefix(&base).is_some_and(|rest| rest.starts_with('/'))
}

fn reduce_id(name: &str) -> String {
    let id: String = name
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        .collect();
    if id.is_empty() {
        "app".to_string()
    } else {
        id
    }
}

fn unique_id(base: String, taken: &BTreeSet<String>) -> String {
    if !taken.contains(&base) {
        return base;
    }
    (2..).map(|n| format!("{base}-{n}")).find(|c| !taken.contains(c)).expect("unbounded range")
}

fn record(
    id: String,
    detection: RuntimeDetection,
    origin: ComponentOrigin,
    artifact_root: Option<String>,
) -> ComponentRecord {
    ComponentRecord {
        id,
        role: detection.role,
        subprofile: detection.subprofile,
        runtime: detection.runtime,
        origin,
        artifact_root,
        entrypoint: Vec::new(),
        ports: Vec::new(),
        depends_on: Vec::new(),
        env_names: Vec::new(),
        volumes: Vec::new(),
        profiles: Vec::new(),
        healthcheck: false,
        datastore: detection.datastore,
        notes: Vec::new(),
    }
}

fn service_component(name: &str, svc: &ComposeService, source_dirs: &[String]) -> ComponentRecord {
    let context = svc
        .build_context
        .as_ref()
        .filter(|ctx| source_dirs.iter().any(|dir| is_within(ctx, dir)));
    let image = ImageConfigView {
        image_ref: svc.image.clone(),
        entrypoint: svc.entrypoint.clone(),
        cmd: svc.command.clone(),
        env_names: svc.env_names.clone(),
        ..ImageConfigView::default()
    };
    let (detection, kind, artifact_root) = match context {
        Some(ctx) => {
            let root = PathBuf::from(ctx);
            let view = ArtifactView { root: Some(&root), image: Some(&image) };
            (detect_runtime(&view), OriginKind::ComposeBuild, Some(ctx.clone()))
        }
        None => {
            let view = ArtifactView { root: None, image: Some(&image) };
            (detect_runtime(&view), OriginKind::Image, None)
        }
    };
    let origin = ComponentOrigin {
        kind,
        compose_service: Some(name.to_string()),
        source_dir: artifact_root.clone(),
        image_ref: svc.image.clone(),
        image_digest: None,
        platform: None,
    };
    let unknown = detection.role == ComponentRole::Unknown;
    let mut component = record(name.to_string(), detection, origin, artifact_root);
    if kind == OriginKind::Image && unknown {
        component.notes.push(IMAGE_NOTE.to_string());
    }
    component.ports = svc
        .ports
        .iter()
        .map(|p| PortMapping { container: p.target, published: p.published, protocol: p.protocol.clone() })
        .collect();
    component.depends_on = svc.depends_on.clone();
    component.env_names = svc.env_names.clone();
    component.volumes =
        svc.volumes.iter().map(|v| VolumeMount { target: v.target.clone(), kind: v.kind.clone() }).collect();
    component.profiles = svc.profiles.clone();
    component.healthcheck = svc.healthcheck;
    component
}

/// Builds the `Component` list for a web Target: Compose services (with a `DockerCli`) plus
/// source app roots not covered by a build context, sorted by ID.
pub fn discover_components(sources: &TargetSources, docker: Option<&DockerCli>) -> Result<Vec<ComponentRecord>> {
    let mut components = Vec::new();
    if let Some(docker) = docker.filter(|_| !sources.compose_files.is_empty()) {
        let model = docker.compose_config(&sources.compose_files, sources.compose_env_file.as_deref())?;
        for (name, svc) in &model.services {
            components.push(service_component(name, svc, &sources.source_dirs));
        }
    }
    let contexts: Vec<String> = components
        .iter()
        .filter(|c| c.origin.kind == OriginKind::ComposeBuild)
        .filter_map(|c| c.artifact_root.clone())
        .collect();
    let mut taken: BTreeSet<String> = components.iter().map(|c| c.id.clone()).collect();

    let mut roots: Vec<String> = Vec::new();
    for dir in &sources.source_dirs {
        for root in app_roots(Path::new(dir))? {
            roots.push(norm(&root));
        }
    }
    roots.sort();
    roots.dedup();
    for root in roots {
        if contexts.iter().any(|ctx| is_within(&root, ctx)) {
            continue;
        }
        let base = reduce_id(root.rsplit('/').next().unwrap_or(&root));
        let id = unique_id(base, &taken);
        taken.insert(id.clone());
        let path = PathBuf::from(&root);
        let detection = detect_runtime(&ArtifactView { root: Some(&path), image: None });
        let origin = ComponentOrigin {
            kind: OriginKind::SourceDir,
            compose_service: None,
            source_dir: Some(root.clone()),
            image_ref: None,
            image_digest: None,
            platform: None,
        };
        components.push(record(id, detection, origin, Some(root)));
    }
    components.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(components)
}
