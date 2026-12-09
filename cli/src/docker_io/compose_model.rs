//! Allowlisted projection of `docker compose config --format json` and argument redaction.
//!
//! Environment values, build args, and non-allowlisted label values never leave this module.

use crate::error::{RecastError, Result};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const REDACTED: &str = "<redacted>";
const LABEL_VALUE_PREFIXES: [&str; 3] = [
    "com.docker.compose.",
    "traefik.",
    "org.opencontainers.image.",
];
const LABEL_SENSITIVE_FRAGMENTS: [&str; 6] = ["pass", "token", "secret", "key", "auth", "users"];
const SENSITIVE_FRAGMENTS: [&str; 4] = ["pass", "token", "secret", "key"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposePort {
    pub target: u16,
    pub published: Option<u16>,
    pub host_ip: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposeVolume {
    pub kind: String,
    pub source: Option<String>,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposeService {
    pub image: Option<String>,
    pub build_context: Option<String>,
    pub container_name: Option<String>,
    pub ports: Vec<ComposePort>,
    pub volumes: Vec<ComposeVolume>,
    pub depends_on: Vec<String>,
    pub networks: Vec<String>,
    pub env_names: Vec<String>,
    pub env_hosts: BTreeMap<String, String>,
    pub profiles: Vec<String>,
    pub healthcheck: bool,
    pub network_mode: Option<String>,
    pub volumes_from: Vec<String>,
    pub pid: Option<String>,
    pub ipc: Option<String>,
    pub command: Vec<String>,
    pub entrypoint: Vec<String>,
    pub labels: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposeModel {
    pub name: Option<String>,
    pub services: BTreeMap<String, ComposeService>,
    /// Top-level volumes owned by the project (not `external`).
    pub named_volumes: Vec<String>,
    pub external_volumes: Vec<String>,
    /// Top-level networks owned by the project (not `external`).
    pub owned_networks: Vec<String>,
    pub external_networks: Vec<String>,
}

fn inline_option_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(^|\s)(-{1,2}[a-z0-9_.\-]*(?:pass|token|secret|key)[a-z0-9_.\-]*)(=|\s+)("[^"]*"|'[^']*'|\S+)"#,
        )
        .expect("valid regex")
    })
}

fn scheme_prefix_len(value: &str) -> Option<usize> {
    let idx = value.find("://")?;
    let mut chars = value[..idx].chars();
    let valid = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    valid.then_some(idx + 3)
}

fn token_end(rest: &str) -> usize {
    rest.find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
        .unwrap_or(rest.len())
}

/// Replaces URL userinfo (everything up to the LAST `@` of the whitespace-delimited token)
/// with `<redacted>`. Over-redacts rather than leaking password fragments.
fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    while let Some(found) = text[pos..].find("://") {
        let start = pos + found + 3;
        out.push_str(&text[pos..start]);
        let end = start + token_end(&text[start..]);
        match text[start..end].rfind('@') {
            Some(at) => {
                out.push_str(REDACTED);
                out.push('@');
                pos = start + at + 1;
            }
            None => pos = start,
        }
    }
    out.push_str(&text[pos..]);
    out
}

/// Hostname of a `scheme://[userinfo@]host[:port]/...` value, ignoring `@` in paths, queries, and fragments.
/// The host an env entry points at: the URL host of any value, else a non-empty `*_HOST` value.
/// Shared by the Compose and `command` Stack external-dependency checks.
pub fn env_value_host(name: &str, value: &str) -> Option<String> {
    url_host(value).or_else(|| (name.ends_with("_HOST") && !value.is_empty()).then(|| value.to_string()))
}

pub fn url_host(value: &str) -> Option<String> {
    let rest = &value[scheme_prefix_len(value)?..];
    let token = &rest[..token_end(rest)];
    let before_query = &token[..token.find(['?', '#']).unwrap_or(token.len())];
    let authority = match before_query.find('/') {
        None => before_query.rfind('@').map_or(before_query, |at| &before_query[at + 1..]),
        Some(slash) => {
            let head = &before_query[..slash];
            if let Some(at) = head.rfind('@') {
                &head[at + 1..]
            } else if !head.starts_with('[')
                && head
                    .split_once(':')
                    .is_some_and(|(_, after)| !after.bytes().all(|b| b.is_ascii_digit()))
            {
                // Unencoded `/` inside `user:pass` (e.g. `postgres://app:ab/cd@db/app`):
                // `head` cannot be `host:port`, so advance past the first `@` into `host[/path]`.
                before_query.find('@').map_or(head, |at| &before_query[at + 1..])
            } else {
                head
            }
        }
    };
    let host = if authority.starts_with('[') {
        &authority[..authority.find(']').map_or(authority.len(), |i| i + 1)]
    } else {
        &authority[..authority.find(['/', ':', '?', '#']).unwrap_or(authority.len())]
    };
    (!host.is_empty()).then(|| host.to_string())
}

fn is_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FRAGMENTS.iter().any(|f| lower.contains(f))
}

/// Redacts URL credentials and the values of `--*pass*`, `--*token*`, `--*secret*`, `--*key*`
/// options in both `--NAME=V` and `--NAME V` forms.
pub fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            redact_next = false;
            if !arg.starts_with('-') {
                out.push(REDACTED.to_string());
                continue;
            }
        }
        let arg = redact_urls(arg);
        let arg = inline_option_re()
            .replace_all(&arg, format!("${{1}}${{2}}${{3}}{REDACTED}").as_str())
            .into_owned();
        if let Some(rest) = arg.strip_prefix("--") {
            match rest.split_once('=') {
                Some((name, _)) if is_sensitive_name(name) => {
                    out.push(format!("--{name}={REDACTED}"));
                    continue;
                }
                None if is_sensitive_name(rest) => redact_next = true,
                _ => {}
            }
        }
        out.push(arg);
    }
    out
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

fn key_list(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(Value::Array(_)) => string_list(value),
        _ => Vec::new(),
    }
}

fn port_number(value: Option<&Value>) -> Option<u16> {
    match value? {
        Value::Number(n) => n.as_u64().and_then(|n| u16::try_from(n).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn project_ports(service: &Value) -> Vec<ComposePort> {
    let Some(Value::Array(items)) = service.get("ports") else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|p| {
            Some(ComposePort {
                target: port_number(p.get("target"))?,
                published: port_number(p.get("published")),
                host_ip: p.get("host_ip").and_then(Value::as_str).map(str::to_string),
                protocol: p
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("tcp")
                    .to_string(),
            })
        })
        .collect()
}

fn project_volumes(service: &Value) -> Vec<ComposeVolume> {
    let Some(Value::Array(items)) = service.get("volumes") else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|v| {
            Some(ComposeVolume {
                kind: v.get("type")?.as_str()?.to_string(),
                source: v.get("source").and_then(Value::as_str).map(str::to_string),
                target: v.get("target")?.as_str()?.to_string(),
                read_only: v.get("read_only").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect()
}

/// Names and hostnames of environment entries; values are dropped.
fn project_environment(service: &Value) -> (Vec<String>, BTreeMap<String, String>) {
    let mut entries: BTreeMap<String, Option<String>> = BTreeMap::new();
    match service.get("environment") {
        Some(Value::Object(map)) => {
            for (name, value) in map {
                let value = match value {
                    Value::String(s) => Some(s.clone()),
                    Value::Null => None,
                    other => Some(other.to_string()),
                };
                entries.insert(name.clone(), value);
            }
        }
        Some(Value::Array(items)) => {
            for item in items.iter().filter_map(Value::as_str) {
                match item.split_once('=') {
                    Some((name, value)) => {
                        entries.insert(name.to_string(), Some(value.to_string()))
                    }
                    None => entries.insert(item.to_string(), None),
                };
            }
        }
        _ => {}
    }
    let mut hosts = BTreeMap::new();
    for (name, value) in &entries {
        let Some(value) = value else { continue };
        if let Some(host) = env_value_host(name, value) {
            hosts.insert(name.clone(), host);
        }
    }
    (entries.into_keys().collect(), hosts)
}

fn project_labels(service: &Value) -> BTreeMap<String, Option<String>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    match service.get("labels") {
        Some(Value::Object(map)) => {
            for (k, v) in map {
                let v = match v {
                    Value::String(s) => s.clone(),
                    Value::Null => String::new(),
                    other => other.to_string(),
                };
                pairs.push((k.clone(), v));
            }
        }
        Some(Value::Array(items)) => {
            for item in items.iter().filter_map(Value::as_str) {
                let (k, v) = item.split_once('=').unwrap_or((item, ""));
                pairs.push((k.to_string(), v.to_string()));
            }
        }
        _ => {}
    }
    pairs
        .into_iter()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            let keep = LABEL_VALUE_PREFIXES.iter().any(|p| k.starts_with(p))
                && !LABEL_SENSITIVE_FRAGMENTS.iter().any(|f| lower.contains(f));
            (k, keep.then_some(v))
        })
        .collect()
}

fn opt_str(service: &Value, key: &str) -> Option<String> {
    service.get(key).and_then(Value::as_str).map(str::to_string)
}

fn project_service(service: &Value) -> ComposeService {
    let build_context = match service.get("build") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(build) => build
            .get("context")
            .and_then(Value::as_str)
            .map(str::to_string),
        None => None,
    };
    let (env_names, env_hosts) = project_environment(service);
    let healthcheck = service
        .get("healthcheck")
        .is_some_and(|h| h.is_object() && h.get("disable").and_then(Value::as_bool) != Some(true));
    ComposeService {
        image: service
            .get("image")
            .and_then(Value::as_str)
            .map(str::to_string),
        build_context,
        container_name: service
            .get("container_name")
            .and_then(Value::as_str)
            .map(str::to_string),
        ports: project_ports(service),
        volumes: project_volumes(service),
        depends_on: key_list(service.get("depends_on")),
        networks: key_list(service.get("networks")),
        env_names,
        env_hosts,
        profiles: string_list(service.get("profiles")),
        healthcheck,
        network_mode: opt_str(service, "network_mode"),
        volumes_from: string_list(service.get("volumes_from")),
        pid: opt_str(service, "pid"),
        ipc: opt_str(service, "ipc"),
        command: redact_args(&string_list(service.get("command"))),
        entrypoint: redact_args(&string_list(service.get("entrypoint"))),
        labels: project_labels(service),
    }
}

fn is_external(decl: &Value) -> bool {
    match decl.get("external") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Object(_)) => true,
        _ => false,
    }
}

/// Projects a `docker compose config --format json` document onto the allowlisted model.
pub fn project_compose(json: &Value) -> Result<ComposeModel> {
    let Some(root) = json.as_object() else {
        return Err(RecastError::ComposeInvalid {
            message: "compose config output is not a JSON object".into(),
        });
    };
    let services = match root.get("services") {
        Some(Value::Object(map)) => map
            .iter()
            .map(|(name, svc)| (name.clone(), project_service(svc)))
            .collect(),
        None | Some(Value::Null) => BTreeMap::new(),
        Some(_) => {
            return Err(RecastError::ComposeInvalid {
                message: "compose config `services` is not an object".into(),
            })
        }
    };
    let partition = |key: &str| -> (Vec<String>, Vec<String>) {
        let mut owned = BTreeSet::new();
        let mut external = BTreeSet::new();
        if let Some(Value::Object(map)) = root.get(key) {
            for (name, decl) in map {
                if is_external(decl) {
                    external.insert(name.clone());
                } else {
                    owned.insert(name.clone());
                }
            }
        }
        (owned.into_iter().collect(), external.into_iter().collect())
    };
    let (named_volumes, external_volumes) = partition("volumes");
    let (owned_networks, external_networks) = partition("networks");
    Ok(ComposeModel {
        name: root.get("name").and_then(Value::as_str).map(str::to_string),
        services,
        named_volumes,
        owned_networks,
        external_volumes,
        external_networks,
    })
}
