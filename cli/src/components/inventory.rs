//! Static, read-only inventories of a `Component`'s source tree and dependency manifests.

use std::fs;
use std::path::{Component as PathPart, Path, PathBuf};

use regex::Regex;
use serde_json::{json, Value};

use super::discover::is_skipped_dir;
use crate::error::{RecastError, Result};
use crate::schema::sha256_hex;

const MAX_FILES: usize = 20_000;
const DEFAULT_MAX_LINES: usize = 400;
const LINE_CAP: usize = 2000;
const TEXT_CAP: usize = 64 * 1024;
const CONTRACT_DEPTH: usize = 6;

/// A bounded excerpt of one source file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    pub path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub sha256: String,
    pub text: String,
}

fn norm(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn sorted_entries(dir: &Path) -> Vec<fs::DirEntry> {
    let Ok(read) = fs::read_dir(dir) else { return Vec::new() };
    let mut entries: Vec<fs::DirEntry> = read.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    entries
}

/// Depth-first, name-ordered walk over regular files below `root`, skipping the discovery skip list.
/// Stops after `limit` files and reports whether more were left.
fn walk_files(root: &Path, max_depth: usize, limit: usize) -> (Vec<PathBuf>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let mut subdirs = Vec::new();
        for entry in sorted_entries(&dir) {
            let Ok(kind) = entry.file_type() else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() {
                if depth < max_depth && !name.eq_ignore_ascii_case(".recast") && !is_skipped_dir(&dir, &name) {
                    subdirs.push((entry.path(), depth + 1));
                }
            } else if kind.is_file() {
                if out.len() >= limit {
                    truncated = true;
                    return (out, truncated);
                }
                out.push(entry.path());
            }
        }
        stack.extend(subdirs.into_iter().rev());
    }
    (out, truncated)
}

/// `{"files":[{"path","size","sha256"}], "count", "truncated"}` for the tree under `root`.
pub fn source_inventory(root: &Path) -> Result<Value> {
    let (files, truncated) = walk_files(root, usize::MAX, MAX_FILES);
    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        let Ok(bytes) = fs::read(&file) else { continue };
        let rel = file.strip_prefix(root).unwrap_or(&file);
        entries.push(json!({"path": norm(rel), "size": bytes.len(), "sha256": sha256_hex(&bytes)}));
    }
    entries.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    Ok(json!({"count": entries.len(), "truncated": truncated, "files": entries}))
}

/// Resolve `rel` below `root`, rejecting absolute paths, `..`, and anything whose canonical form leaves `root`.
pub fn resolve_within(root: &Path, rel: &str) -> Result<PathBuf> {
    let traversal = || RecastError::PathTraversal {
        message: format!("path '{rel}' is not a relative path inside the component root"),
    };
    if rel.is_empty() || rel.contains('\0') || Path::new(rel).is_absolute() || rel.starts_with(['/', '\\']) {
        return Err(traversal());
    }
    let mut clean = PathBuf::new();
    for part in Path::new(rel).components() {
        match part {
            PathPart::Normal(seg) if seg.to_string_lossy().eq_ignore_ascii_case(".recast") => return Err(traversal()),
            PathPart::Normal(seg) => clean.push(seg),
            PathPart::CurDir => {}
            _ => return Err(traversal()),
        }
    }
    let canon_root = fs::canonicalize(root).map_err(|_| RecastError::NotFound {
        message: format!("component root '{}' is not readable", root.display()),
    })?;
    let joined = canon_root.join(&clean);
    let canon = fs::canonicalize(&joined).map_err(|_| RecastError::NotFound {
        message: format!("'{rel}' does not exist in the component root"),
    })?;
    let Ok(inside) = canon.strip_prefix(&canon_root) else {
        return Err(traversal());
    };
    // Re-check the resolved path: case variants, short names, and links into `.recast` land here.
    if inside.components().any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".recast")) {
        return Err(traversal());
    }
    Ok(canon)
}

/// Read `max_lines` lines of `rel` starting at 1-based `start_line`. Defaults: line 1, 400 lines;
/// capped at 2000 lines and 64 KiB of text.
pub fn read_excerpt(root: &Path, rel: &str, start_line: usize, max_lines: usize) -> Result<Excerpt> {
    let file = resolve_within(root, rel)?;
    if !file.is_file() {
        return Err(RecastError::NotFound { message: format!("'{rel}' is not a file") });
    }
    let content = String::from_utf8_lossy(&fs::read(&file)?).into_owned();
    let start = start_line.max(1);
    let take = max_lines.clamp(1, LINE_CAP);
    let mut text = String::new();
    let mut taken = 0usize;
    for line in content.split_inclusive('\n').skip(start - 1).take(take) {
        if text.len() + line.len() > TEXT_CAP {
            if taken == 0 {
                let mut cut = TEXT_CAP.min(line.len());
                while !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                text.push_str(&line[..cut]);
                taken = 1;
            }
            break;
        }
        text.push_str(line);
        taken += 1;
    }
    Ok(Excerpt {
        path: rel.replace('\\', "/"),
        start_line: start,
        end_line: start + taken.max(1) - 1,
        sha256: sha256_hex(text.as_bytes()),
        text,
    })
}

/// Default line count for `read_excerpt`.
pub fn default_max_lines() -> usize {
    DEFAULT_MAX_LINES
}

/// API contract files under `root` (depth 6): `openapi.json`, `swagger.json`, `*.openapi.json`, `*.graphql`.
pub fn find_api_contracts(root: &Path) -> Vec<String> {
    let (files, _) = walk_files(root, CONTRACT_DEPTH, MAX_FILES);
    let mut found: Vec<String> = files
        .iter()
        .filter(|f| {
            let name = f.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            name == "openapi.json"
                || name == "swagger.json"
                || name.ends_with(".openapi.json")
                || name.ends_with(".graphql")
        })
        .map(|f| norm(f.strip_prefix(root).unwrap_or(f)))
        .collect();
    found.sort();
    found
}

fn read_text(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn top_level_files(root: &Path, accept: impl Fn(&str) -> bool) -> Vec<(String, PathBuf)> {
    sorted_entries(root)
        .into_iter()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .filter(|(name, _)| accept(name))
        .collect()
}

fn keys_of(value: &Value, field: &str) -> Value {
    value.get(field).cloned().unwrap_or(Value::Null)
}

/// `package.json` summary: name, version, dependencies, devDependencies, scripts, workspaces.
pub fn package_inventory(root: &Path) -> Result<Value> {
    let text = read_text(&root.join("package.json")).ok_or_else(|| RecastError::NotFound {
        message: format!("no package.json in '{}'", root.display()),
    })?;
    let doc: Value = serde_json::from_str(&text).map_err(|err| RecastError::SchemaInvalid {
        message: format!("package.json is not valid JSON: {err}"),
    })?;
    Ok(json!({
        "name": keys_of(&doc, "name"),
        "version": keys_of(&doc, "version"),
        "dependencies": keys_of(&doc, "dependencies"),
        "devDependencies": keys_of(&doc, "devDependencies"),
        "scripts": keys_of(&doc, "scripts"),
        "workspaces": keys_of(&doc, "workspaces"),
    }))
}

fn requirement_name(spec: &str) -> Option<String> {
    let re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*").ok()?;
    re.find(spec.trim()).map(|m| m.as_str().to_string())
}

/// Quoted strings of a TOML array body, up to the first `]` outside quotes.
fn quoted_until_close(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut quote: Option<char> = None;
    let mut cur = String::new();
    for c in body.chars() {
        match quote {
            Some(q) if c == q => {
                out.push(std::mem::take(&mut cur));
                quote = None;
            }
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == ']' => break,
            None => {}
        }
    }
    out
}

fn section_body<'a>(text: &'a str, header: &str) -> Option<&'a str> {
    let start = text.find(header)? + header.len();
    let rest = &text[start..];
    let end = Regex::new(r"(?m)^\s*\[").ok()?.find(rest).map_or(rest.len(), |m| m.start());
    Some(&rest[..end])
}

/// Requirement names from `requirements*.txt`, `[project] dependencies`, and `[tool.poetry.dependencies]`.
pub fn python_inventory(root: &Path) -> Result<Value> {
    let mut names: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    for (name, path) in top_level_files(root, |n| n.starts_with("requirements") && n.ends_with(".txt")) {
        let Some(text) = read_text(&path) else { continue };
        sources.push(name);
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() || line.starts_with('-') {
                continue;
            }
            names.extend(requirement_name(line));
        }
    }
    if let Some(text) = read_text(&root.join("pyproject.toml")) {
        sources.push("pyproject.toml".to_string());
        if let Some(project) = section_body(&text, "[project]") {
            let start = Regex::new(r"(?m)^\s*dependencies\s*=\s*\[").unwrap().find(project);
            if let Some(start) = start {
                for spec in quoted_until_close(&project[start.end()..]) {
                    names.extend(requirement_name(&spec));
                }
            }
        }
        if let Some(poetry) = section_body(&text, "[tool.poetry.dependencies]") {
            for line in poetry.lines() {
                let key = line.split('=').next().unwrap_or("").trim();
                if line.contains('=') && !key.is_empty() && key != "python" && !key.starts_with('#') {
                    names.push(key.trim_matches('"').to_string());
                }
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    names.retain(|n| seen.insert(n.to_lowercase()));
    Ok(json!({"requirements": names, "sources": sources}))
}

fn dep(ecosystem: &str, name: &str, version: Option<&str>, source: &str) -> Value {
    let mut v = json!({"ecosystem": ecosystem, "name": name, "source": source});
    if let Some(version) = version.filter(|s| !s.is_empty()) {
        v["version"] = json!(version);
    }
    v
}

fn maven_deps(text: &str, source: &str, out: &mut Vec<Value>) {
    let block = Regex::new(r"(?s)<dependency>(.*?)</dependency>").unwrap();
    let tag = |body: &str, name: &str| -> Option<String> {
        let re = Regex::new(&format!(r"(?s)<{name}>\s*(.*?)\s*</{name}>")).ok()?;
        re.captures(body).map(|c| c[1].to_string())
    };
    for cap in block.captures_iter(text) {
        let body = &cap[1];
        let (Some(group), Some(artifact)) = (tag(body, "groupId"), tag(body, "artifactId")) else { continue };
        out.push(dep("maven", &format!("{group}:{artifact}"), tag(body, "version").as_deref(), source));
    }
}

fn gradle_deps(text: &str, source: &str, out: &mut Vec<Value>) {
    let re = Regex::new(r#"(?:implementation|api|runtimeOnly)\s*\(?\s*["']([^:"'\s]+):([^:"'\s]+)(?::([^"'\s]+))?["']"#).unwrap();
    for cap in re.captures_iter(text) {
        out.push(dep("gradle", &format!("{}:{}", &cap[1], &cap[2]), cap.get(3).map(|m| m.as_str()), source));
    }
}

fn csproj_deps(text: &str, source: &str, out: &mut Vec<Value>) {
    let tag = Regex::new(r"(?s)<PackageReference\b([^>]*)>").unwrap();
    let include = Regex::new(r#"Include\s*=\s*"([^"]+)""#).unwrap();
    let version = Regex::new(r#"Version\s*=\s*"([^"]+)""#).unwrap();
    for cap in tag.captures_iter(text) {
        let attrs = &cap[1];
        if let Some(name) = include.captures(attrs) {
            out.push(dep("nuget", &name[1], version.captures(attrs).map(|v| v[1].to_string()).as_deref(), source));
        }
    }
}

fn go_mod_deps(text: &str, source: &str, out: &mut Vec<Value>) {
    let mut in_block = false;
    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        let entry = if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            line
        } else if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest == "(" {
                in_block = true;
                continue;
            }
            rest
        } else {
            continue;
        };
        let mut parts = entry.split_whitespace();
        if let (Some(module), Some(version)) = (parts.next(), parts.next()) {
            out.push(dep("go", module, Some(version), source));
        }
    }
}

fn cargo_deps(text: &str, source: &str, out: &mut Vec<Value>) {
    let Some(body) = section_body(text, "[dependencies]") else { return };
    let embedded = Regex::new(r#"version\s*=\s*"([^"]+)""#).unwrap();
    for line in body.lines() {
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim();
        if key.is_empty() || key.starts_with('#') {
            continue;
        }
        let value = value.trim();
        let version = if let Some(quoted) = value.strip_prefix('"') {
            quoted.split('"').next().map(str::to_string)
        } else {
            embedded.captures(value).map(|c| c[1].to_string())
        };
        out.push(dep("cargo", key, version.as_deref(), source));
    }
}

/// Dependencies declared by the build manifests at `root`: Maven, Gradle, csproj, `go.mod`, `Cargo.toml`.
pub fn build_inventory(root: &Path) -> Result<Value> {
    let mut deps = Vec::new();
    let mut manifests = Vec::new();
    for (name, path) in top_level_files(root, |_| true) {
        let parser: Option<fn(&str, &str, &mut Vec<Value>)> = match name.as_str() {
            "pom.xml" => Some(maven_deps),
            "build.gradle" | "build.gradle.kts" => Some(gradle_deps),
            "go.mod" => Some(go_mod_deps),
            "Cargo.toml" => Some(cargo_deps),
            n if n.ends_with(".csproj") => Some(csproj_deps),
            _ => None,
        };
        if let (Some(parse), Some(text)) = (parser, read_text(&path)) {
            manifests.push(name.clone());
            parse(&text, &name, &mut deps);
        }
    }
    Ok(json!({"manifests": manifests, "dependencies": deps}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn inventory_skips_vendored_directories_and_lists_hashes() {
        let t = TempDir::new().unwrap();
        write(t.path(), "src/a.js", "x");
        write(t.path(), "node_modules/dep/index.js", "y");
        write(t.path(), "dist/out.js", "z");
        write(t.path(), ".git/HEAD", "ref");
        let inv = source_inventory(t.path()).unwrap();
        let paths: Vec<&str> = inv["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
        assert_eq!(paths, ["src/a.js"]);
        assert_eq!(inv["count"], 1);
        assert_eq!(inv["truncated"], false);
        assert_eq!(inv["files"][0]["sha256"], sha256_hex(b"x"));
    }

    #[test]
    fn excerpt_rejects_traversal_and_caps_lines() {
        let t = TempDir::new().unwrap();
        write(t.path(), "a.txt", "1\n2\n3\n4\n");
        let ex = read_excerpt(t.path(), "a.txt", 2, 2).unwrap();
        assert_eq!((ex.text.as_str(), ex.start_line, ex.end_line), ("2\n3\n", 2, 3));
        for bad in ["../a.txt", "/etc/passwd", "sub/../../a.txt", "C:\\Windows\\win.ini"] {
            assert_eq!(read_excerpt(t.path(), bad, 1, 10).unwrap_err().exit_code(), 2, "{bad}");
        }
        assert_eq!(read_excerpt(t.path(), "missing.txt", 1, 10).unwrap_err().exit_code(), 1);
    }

    #[test]
    fn recast_state_inside_the_source_root_is_never_listed_or_read() {
        let t = TempDir::new().unwrap();
        write(t.path(), "app.js", "x");
        write(t.path(), ".recast/secrets.local.env", "TOKEN=secret");
        write(t.path(), ".recast/vault/a/b.txt", "v");
        let inv = source_inventory(t.path()).unwrap();
        let paths: Vec<&str> = inv["files"].as_array().unwrap().iter().map(|f| f["path"].as_str().unwrap()).collect();
        assert_eq!(paths, ["app.js"]);
        for bad in [".recast/secrets.local.env", "./.recast/vault/a/b.txt", "sub/../.recast/x"] {
            assert_eq!(read_excerpt(t.path(), bad, 1, 10).unwrap_err().exit_code(), 2, "{bad}");
        }
    }

    #[test]
    fn recast_state_is_hidden_case_insensitively_and_through_links() {
        let t = TempDir::new().unwrap();
        write(t.path(), ".recast/secrets.local.env", "TOKEN=secret");
        // On case-insensitive filesystems `.RECAST` resolves to the real directory; elsewhere it does not exist.
        let err = read_excerpt(t.path(), ".RECAST/secrets.local.env", 1, 10).unwrap_err();
        assert!(matches!(err, RecastError::PathTraversal { .. } | RecastError::NotFound { .. }), "{err}");
        write(t.path(), ".RECAST/other.txt", "x");
        assert_eq!(read_excerpt(t.path(), ".RECAST/other.txt", 1, 10).unwrap_err().exit_code(), 2);
        let inv = source_inventory(t.path()).unwrap();
        assert_eq!(inv["count"], 0, "{inv}");

        let link = t.path().join("link");
        let target = t.path().join(".recast");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", link.to_str().unwrap(), target.to_str().unwrap()])
            .output()
            .is_ok_and(|o| o.status.success());
        if !linked {
            eprintln!("skip: cannot create a link to .recast");
            return;
        }
        assert_eq!(read_excerpt(t.path(), "link/secrets.local.env", 1, 10).unwrap_err().exit_code(), 2);
    }

    #[test]
    fn manifests_yield_expected_entries() {
        let t = TempDir::new().unwrap();
        write(
            t.path(),
            "pom.xml",
            "<project><dependencies><dependency><groupId>org.x</groupId><artifactId>core</artifactId><version>1.2</version></dependency></dependencies></project>",
        );
        write(t.path(), "build.gradle", "dependencies {\n implementation(\"com.g:lib:3.0\")\n api 'a:b:1'\n}\n");
        write(t.path(), "app.csproj", "<Project><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" /></ItemGroup></Project>");
        write(t.path(), "go.mod", "module m\nrequire github.com/a/b v1.0.0\nrequire (\n\tgithub.com/c/d v2.1.0 // indirect\n)\n");
        write(t.path(), "Cargo.toml", "[package]\nname=\"x\"\n[dependencies]\nserde = \"1\"\ntokio = { version = \"1.2\", features = [] }\n[dev-dependencies]\nnope = \"1\"\n");
        let inv = build_inventory(t.path()).unwrap();
        let names: Vec<String> = inv["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| format!("{}|{}|{}", d["ecosystem"].as_str().unwrap(), d["name"].as_str().unwrap(), d["version"].as_str().unwrap_or("")))
            .collect();
        for expected in [
            "maven|org.x:core|1.2",
            "gradle|com.g:lib|3.0",
            "gradle|a:b|1",
            "nuget|Newtonsoft.Json|13.0.1",
            "go|github.com/a/b|v1.0.0",
            "go|github.com/c/d|v2.1.0",
            "cargo|serde|1",
            "cargo|tokio|1.2",
        ] {
            assert!(names.contains(&expected.to_string()), "{expected} in {names:?}");
        }
        assert!(!names.iter().any(|n| n.contains("nope")));
    }

    #[test]
    fn python_and_package_inventories_read_manifests() {
        let t = TempDir::new().unwrap();
        write(t.path(), "requirements.txt", "# c\nflask==2.0\nrequests[socks]>=2 # x\n-r other.txt\n");
        write(
            t.path(),
            "pyproject.toml",
            "[project]\nname=\"p\"\ndependencies = [\n  \"pydantic>=2\",\n]\n[tool.poetry.dependencies]\npython = \"^3.11\"\nfastapi = \"^0.1\"\n",
        );
        let py = python_inventory(t.path()).unwrap();
        assert_eq!(py["requirements"], json!(["flask", "requests", "pydantic", "fastapi"]));
        let single = TempDir::new().unwrap();
        write(single.path(), "pyproject.toml", "[project]\ndependencies = [\"uvicorn[standard]>=0.2\", \"pydantic\"]\n");
        assert_eq!(python_inventory(single.path()).unwrap()["requirements"], json!(["uvicorn", "pydantic"]));
        let multi = TempDir::new().unwrap();
        write(multi.path(), "pyproject.toml", "[project]\ndependencies = [\n  \"uvicorn[standard]>=0.2\",\n  \"httpx[http2]\",\n]\nversion = \"1\"\n");
        assert_eq!(python_inventory(multi.path()).unwrap()["requirements"], json!(["uvicorn", "httpx"]));
        write(t.path(), "package.json", r#"{"name":"n","version":"1.0.0","dependencies":{"express":"4"},"scripts":{"start":"node a.js"}}"#);
        let pkg = package_inventory(t.path()).unwrap();
        assert_eq!(pkg["name"], "n");
        assert_eq!(pkg["dependencies"]["express"], "4");
        assert!(pkg["workspaces"].is_null());
    }
}
