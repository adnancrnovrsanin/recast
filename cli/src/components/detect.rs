//! Runtime detection for web Components: classifies an image config and/or an
//! artifact root into a subprofile, role, and runtime. Never fails; unreadable
//! files count as absent.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::schema::component::{ComponentRole, DatastoreInfo, RuntimeInfo};

const MAX_DEPTH: usize = 3;
const SKIP_DIRS: [&str; 7] = ["node_modules", ".git", "vendor", "target", "bin", "obj", ".venv"];
const DATASTORE_IMAGES: [&str; 11] = [
    "postgres",
    "postgis",
    "mysql",
    "mariadb",
    "mongo",
    "redis",
    "valkey",
    "memcached",
    "elasticsearch",
    "opensearch",
    "minio",
];
const BROKER_IMAGES: [&str; 3] = ["rabbitmq", "kafka", "nats"];
const PROXY_IMAGES: [&str; 5] = ["nginx", "traefik", "caddy", "haproxy", "envoy"];
const NODE_FRAMEWORKS: [&str; 8] = [
    "next",
    "vite",
    "@angular/core",
    "react-scripts",
    "@nestjs/core",
    "express",
    "fastify",
    "koa",
];
const NODE_FRONTEND_FRAMEWORKS: [&str; 4] = ["next", "vite", "@angular/core", "react-scripts"];
const PYTHON_FRAMEWORKS: [&str; 4] = ["django", "fastapi", "flask", "celery"];
const RUST_FRAMEWORKS: [&str; 4] = ["axum", "actix-web", "rocket", "warp"];
const NODE_PROGRAMS: [&str; 6] = ["node", "npm", "pnpm", "yarn", "bun", "next"];
const PYTHON_PROGRAMS: [&str; 7] = [
    "python",
    "gunicorn",
    "uvicorn",
    "hypercorn",
    "celery",
    "flask",
    "django-admin",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageConfigView {
    pub image_ref: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: Option<String>,
    pub env_names: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub exposed_ports: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ArtifactView<'a> {
    pub root: Option<&'a Path>,
    pub image: Option<&'a ImageConfigView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeDetection {
    pub subprofile: String,
    pub role: ComponentRole,
    pub runtime: RuntimeInfo,
    pub datastore: Option<DatastoreInfo>,
}

struct Entry {
    rel: String,
    name: String,
    is_dir: bool,
}

/// Bounded view of the files under an artifact root.
struct Scan<'a> {
    root: Option<&'a Path>,
    entries: Vec<Entry>,
}

impl<'a> Scan<'a> {
    fn new(root: Option<&'a Path>) -> Self {
        let mut entries = Vec::new();
        if let Some(root) = root {
            walk(root, "", 1, &mut entries);
        }
        // Shallowest first, so the first match is the closest to the root.
        entries.sort_by(|a, b| {
            let depth = |e: &Entry| e.rel.matches('/').count();
            depth(a).cmp(&depth(b)).then_with(|| a.rel.cmp(&b.rel))
        });
        Scan { root, entries }
    }

    fn files(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| !e.is_dir)
    }

    fn has_file(&self, pred: impl Fn(&str) -> bool) -> bool {
        self.files().any(|e| pred(&e.name.to_lowercase()))
    }

    fn has_dir(&self, name: &str) -> bool {
        self.entries.iter().any(|e| e.is_dir && e.name == name)
    }

    /// Text of every file whose lowercased name satisfies `pred`, in scan order.
    fn read_all(&self, pred: impl Fn(&str) -> bool) -> Vec<(String, String)> {
        let Some(root) = self.root else { return Vec::new() };
        self.files()
            .filter(|e| pred(&e.name.to_lowercase()))
            .filter_map(|e| fs::read_to_string(root.join(&e.rel)).ok().map(|t| (e.name.clone(), t)))
            .collect()
    }

    fn read_first(&self, name: &str) -> Option<String> {
        self.read_all(|n| n == name).into_iter().next().map(|(_, t)| t)
    }
}

fn walk(dir: &Path, prefix: &str, depth: usize, out: &mut Vec<Entry>) {
    let Ok(read) = fs::read_dir(dir) else { return };
    for item in read.flatten() {
        let name = item.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let Ok(kind) = item.file_type() else { continue };
        if kind.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            out.push(Entry { rel: rel.clone(), name, is_dir: true });
            if depth < MAX_DEPTH {
                walk(&item.path(), &rel, depth + 1, out);
            }
        } else {
            out.push(Entry { rel, name, is_dir: false });
        }
    }
}

fn program_name(arg: &str) -> String {
    let base = arg.rsplit(['/', '\\']).next().unwrap_or(arg).to_lowercase();
    base.strip_suffix(".exe").map(str::to_string).unwrap_or(base)
}

fn is_wrapper_token(arg: &str) -> bool {
    arg == "--" || matches!(program_name(arg).as_str(), "tini" | "dumb-init")
}

/// Resolves wrapper entrypoints (`tini --`, `sh -c "..."`, shell scripts ending
/// in `exec ...`) to the program that actually runs.
pub fn resolve_wrapper(argv: &[String], root: Option<&Path>) -> Vec<String> {
    let start = argv.iter().take_while(|a| is_wrapper_token(a)).count();
    let args = &argv[start..];
    let Some(first) = args.first() else { return args.to_vec() };

    if matches!(program_name(first).as_str(), "sh" | "bash") && args.get(1).map(String::as_str) == Some("-c") {
        if let Some(script) = args.get(2) {
            return script.split_whitespace().map(str::to_string).collect();
        }
    }

    if first.starts_with('/') {
        if let Some(exec) = root.and_then(|r| exec_line(r, first)) {
            return exec;
        }
    }

    if start == 0 {
        argv.to_vec()
    } else {
        args.to_vec()
    }
}

fn exec_line(root: &Path, script_path: &str) -> Option<Vec<String>> {
    let rel = script_path.trim_start_matches('/');
    if rel.split('/').any(|part| part == "..") {
        return None;
    }
    let text = fs::read_to_string(root.join(rel)).ok()?;
    let line = text.lines().rev().map(str::trim).find(|l| l.starts_with("exec "))?;
    let words: Vec<String> = line
        .split_whitespace()
        .skip(1)
        .filter(|w| !matches!(*w, "\"$@\"" | "$@"))
        .map(str::to_string)
        .collect();
    (!words.is_empty()).then_some(words)
}

fn image_basename_and_tag(image_ref: &str) -> (String, Option<String>) {
    let without_digest = image_ref.split('@').next().unwrap_or(image_ref);
    let last = without_digest.rsplit('/').next().unwrap_or(without_digest);
    match last.split_once(':') {
        Some((name, tag)) => (name.to_lowercase(), Some(tag.to_string())),
        None => (last.to_lowercase(), None),
    }
}

struct Draft {
    subprofile: &'static str,
    role: ComponentRole,
    language: &'static str,
    framework: Option<String>,
    evidence: Vec<String>,
}

impl Draft {
    fn new(subprofile: &'static str, role: ComponentRole, language: &'static str, evidence: Vec<String>) -> Self {
        Draft { subprofile, role, language, framework: None, evidence }
    }

    fn finish(self) -> RuntimeDetection {
        RuntimeDetection {
            subprofile: self.subprofile.to_string(),
            role: self.role,
            runtime: RuntimeInfo {
                language: self.language.to_string(),
                framework: self.framework,
                version: None,
                evidence: self.evidence,
            },
            datastore: None,
        }
    }
}

fn first_present<'t>(candidates: &[&'t str], present: impl Fn(&str) -> bool) -> Option<&'t str> {
    candidates.iter().copied().find(|c| present(c))
}

fn file_evidence(names: impl IntoIterator<Item = String>) -> Vec<String> {
    names.into_iter().map(|n| format!("file:{n}")).collect()
}

fn classify_known_image(
    base: &str,
    tag: Option<&str>,
    evidence_prefix: &str,
    scan: &Scan<'_>,
) -> Option<RuntimeDetection> {
    let role = if DATASTORE_IMAGES.contains(&base) {
        Some(ComponentRole::Datastore)
    } else if BROKER_IMAGES.contains(&base) {
        Some(ComponentRole::Broker)
    } else {
        None
    };
    if let Some(role) = role {
        let version = tag
            .map(|t| t.split('-').next().unwrap_or(t).to_string())
            .filter(|v| !v.is_empty());
        let mut d = Draft::new("web:datastore", role, "unknown", vec![format!("{evidence_prefix}{base}")]).finish();
        d.datastore = Some(DatastoreInfo { engine: base.to_string(), version, path: None });
        return Some(d);
    }
    if PROXY_IMAGES.contains(&base) {
        let has_js = scan.has_file(|n| n.ends_with(".js"));
        let mut evidence = vec![format!("{evidence_prefix}{base}")];
        return Some(if has_js {
            evidence.push("file:*.js".to_string());
            Draft::new("web:static", ComponentRole::Frontend, "javascript", evidence).finish()
        } else {
            Draft::new("web:proxy", ComponentRole::Proxy, "unknown", evidence).finish()
        });
    }
    None
}

/// Parses the final `FROM <image>` stage of a root-level `Dockerfile` or `Containerfile`, if any.
fn dockerfile_base_image(scan: &Scan<'_>) -> Option<(String, Option<String>)> {
    let root = scan.root?;
    let entry = scan.files().find(|e| {
        !e.rel.contains('/')
            && matches!(e.name.to_ascii_lowercase().as_str(), "dockerfile" | "containerfile")
    })?;
    let text = fs::read_to_string(root.join(&entry.rel)).ok()?;
    let mut last_ref: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if !parts.next().is_some_and(|w| w.eq_ignore_ascii_case("from")) {
            continue;
        }
        for tok in parts {
            if tok.starts_with("--") {
                continue;
            }
            if !tok.eq_ignore_ascii_case("scratch") && !tok.contains('$') {
                last_ref = Some(tok.to_string());
            }
            break;
        }
    }
    last_ref.as_deref().map(image_basename_and_tag)
}

/// Detects the subprofile, role, and runtime of a Component artifact. Never fails.
pub fn detect_runtime(view: &ArtifactView) -> RuntimeDetection {
    let image_ref = view.image.and_then(|i| i.image_ref.as_deref());
    let image_parts = image_ref.map(image_basename_and_tag);
    let scan = Scan::new(view.root);

    // Rules 1-2: datastores, brokers, and proxies by image.
    if let Some((base, tag)) = &image_parts {
        if let Some(detected) = classify_known_image(base, tag.as_deref(), "image:", &scan) {
            return detected;
        }
    }

    let argv = view
        .image
        .map(|i| {
            let all: Vec<String> = i.entrypoint.iter().chain(i.cmd.iter()).cloned().collect();
            resolve_wrapper(&all, view.root)
        })
        .unwrap_or_default();
    let program = argv.first().map(|a| program_name(a));
    let program = program.as_deref().unwrap_or("");
    let entry_evidence = |p: &str| vec![format!("entrypoint:{p}")];

    // Rule 3: JVM.
    {
        let mut evidence = file_evidence(
            ["pom.xml", "build.gradle", "build.gradle.kts"]
                .into_iter()
                .filter(|n| scan.has_file(|f| f == *n))
                .map(str::to_string),
        );
        if scan.has_file(|n| n.ends_with(".jar")) {
            evidence.push("file:*.jar".to_string());
        }
        if scan.has_file(|n| n.ends_with(".war")) {
            evidence.push("file:*.war".to_string());
        }
        for dir in ["BOOT-INF", "WEB-INF"] {
            if scan.has_dir(dir) {
                evidence.push(format!("dir:{dir}/"));
            }
        }
        if program == "java" {
            evidence.extend(entry_evidence("java"));
        }
        if !evidence.is_empty() {
            let mut d = Draft::new("web:jvm", ComponentRole::Api, "java", evidence);
            let build_text: Vec<String> = scan
                .read_all(|n| matches!(n, "pom.xml" | "build.gradle" | "build.gradle.kts"))
                .into_iter()
                .map(|(_, t)| t)
                .collect();
            if build_text.iter().any(|t| t.contains("spring-boot") || t.contains("org.springframework.boot")) {
                d.framework = Some("spring-boot".to_string());
            }
            return d.finish();
        }
    }

    // Rule 4: .NET.
    {
        let mut evidence = Vec::new();
        for (label, pred) in [
            ("file:*.csproj", (|n: &str| n.ends_with(".csproj")) as fn(&str) -> bool),
            ("file:*.sln", |n: &str| n.ends_with(".sln")),
            ("file:*.runtimeconfig.json", |n: &str| n.ends_with(".runtimeconfig.json")),
        ] {
            if scan.has_file(pred) {
                evidence.push(label.to_string());
            }
        }
        if program == "dotnet" && argv.iter().skip(1).any(|a| a.to_lowercase().ends_with(".dll")) {
            evidence.extend(entry_evidence("dotnet"));
        }
        if !evidence.is_empty() {
            let mut d = Draft::new("web:dotnet", ComponentRole::Api, "csharp", evidence);
            let web = scan
                .read_all(|n| n.ends_with(".csproj"))
                .iter()
                .any(|(_, t)| t.contains("Microsoft.NET.Sdk.Web") || t.contains("Microsoft.AspNetCore"));
            if web {
                d.framework = Some("aspnetcore".to_string());
            }
            return d.finish();
        }
    }

    // Rule 5: Node.
    {
        let mut evidence = file_evidence(["package.json"].into_iter().filter(|n| scan.has_file(|f| f == *n)).map(str::to_string));
        if NODE_PROGRAMS.contains(&program) {
            evidence.extend(entry_evidence(program));
        }
        if !evidence.is_empty() {
            let mut d = Draft::new("web:node", ComponentRole::Api, "javascript", evidence);
            if let Some(text) = scan.read_first("package.json") {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                    let has_key = |key: &str| {
                        ["dependencies", "devDependencies"]
                            .iter()
                            .any(|section| json.get(section).and_then(|v| v.as_object()).is_some_and(|o| o.contains_key(key)))
                    };
                    if let Some(fw) = first_present(&NODE_FRAMEWORKS, has_key) {
                        d.framework = Some(fw.to_string());
                        d.evidence.push(format!("dep:{fw}"));
                        if NODE_FRONTEND_FRAMEWORKS.contains(&fw) {
                            d.role = ComponentRole::Frontend;
                        }
                    }
                }
            }
            return d.finish();
        }
    }

    // Rule 6: Python.
    {
        let mut evidence = Vec::new();
        for (label, pred) in [
            ("file:pyproject.toml", (|n: &str| n == "pyproject.toml") as fn(&str) -> bool),
            ("file:requirements*.txt", |n: &str| n.starts_with("requirements") && n.ends_with(".txt")),
            ("file:setup.py", |n: &str| n == "setup.py"),
            ("file:*.py", |n: &str| n.ends_with(".py")),
        ] {
            if scan.has_file(pred) {
                evidence.push(label.to_string());
            }
        }
        if PYTHON_PROGRAMS.contains(&program) || program.starts_with("python") {
            evidence.extend(entry_evidence(program));
        }
        if !evidence.is_empty() {
            let mut d = Draft::new("web:python", ComponentRole::Api, "python", evidence);
            let text = scan
                .read_all(|n| {
                    n == "pyproject.toml" || n == "setup.py" || (n.starts_with("requirements") && n.ends_with(".txt"))
                })
                .into_iter()
                .map(|(_, t)| t.to_lowercase())
                .collect::<Vec<_>>()
                .join("\n");
            if let Some(fw) = first_present(&PYTHON_FRAMEWORKS, |k| text.contains(k)) {
                d.framework = Some(fw.to_string());
                d.evidence.push(format!("dep:{fw}"));
                let only_celery = PYTHON_FRAMEWORKS.iter().filter(|k| text.contains(**k)).all(|k| *k == "celery");
                if only_celery {
                    d.role = ComponentRole::Worker;
                }
            }
            return d.finish();
        }
    }

    // Rule 7: Go and Rust.
    if scan.has_file(|n| n == "go.mod") {
        return Draft::new("web:native", ComponentRole::Api, "go", file_evidence(["go.mod".to_string()])).finish();
    }
    if scan.has_file(|n| n == "cargo.toml") {
        let text = scan.read_first("cargo.toml").unwrap_or_default();
        let mut d = Draft::new("web:native", ComponentRole::Api, "rust", file_evidence(["Cargo.toml".to_string()]));
        if let Some(fw) = first_present(&RUST_FRAMEWORKS, |k| text.contains(k)) {
            d.framework = Some(fw.to_string());
            d.evidence.push(format!("dep:{fw}"));
        }
        return d.finish();
    }

    // Rule 8: PHP, Ruby, Elixir.
    let has_composer = scan.has_file(|n| n == "composer.json");
    if has_composer || scan.has_file(|n| n.ends_with(".php")) {
        let mut evidence = Vec::new();
        if has_composer {
            evidence.push("file:composer.json".to_string());
        }
        if scan.has_file(|n| n.ends_with(".php")) {
            evidence.push("file:*.php".to_string());
        }
        let mut d = Draft::new("web:source", ComponentRole::Api, "php", evidence);
        let composer = scan.read_first("composer.json").unwrap_or_default();
        if composer.contains("laravel/framework") {
            d.framework = Some("laravel".to_string());
        } else if composer.contains("symfony/") {
            d.framework = Some("symfony".to_string());
        }
        return d.finish();
    }
    if scan.has_file(|n| n == "gemfile") {
        let mut d = Draft::new("web:source", ComponentRole::Api, "ruby", file_evidence(["Gemfile".to_string()]));
        if scan.read_first("gemfile").is_some_and(|t| t.contains("rails")) {
            d.framework = Some("rails".to_string());
        }
        return d.finish();
    }
    if scan.has_file(|n| n == "mix.exs") {
        return Draft::new("web:source", ComponentRole::Api, "elixir", file_evidence(["mix.exs".to_string()])).finish();
    }

    // Rule 9: static site.
    if scan.has_file(|n| n == "index.html") && scan.has_file(|n| n.ends_with(".js")) {
        let evidence = vec!["file:index.html".to_string(), "file:*.js".to_string()];
        return Draft::new("web:static", ComponentRole::Frontend, "javascript", evidence).finish();
    }

    // Fallback: custom-built datastore/broker/proxy image whose `Dockerfile` FROM names a known base.
    // Checked after source runtime rules so multi-stage app Dockerfiles (e.g. Node + nginx) keep their app subprofile.
    if let Some((base, tag)) = dockerfile_base_image(&scan) {
        if let Some(detected) = classify_known_image(&base, tag.as_deref(), "dockerfile:from:", &scan) {
            return detected;
        }
    }

    // Rule 10: nothing recognizable.
    Draft::new("web:source", ComponentRole::Unknown, "unknown", vec!["no runtime markers".to_string()]).finish()
}
