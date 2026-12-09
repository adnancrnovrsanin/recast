//! HAR import: recorded traffic becomes redacted, correlated `Exchange`s plus an import report.
//!
//! The raw HAR holds unredacted tokens and stays in the `Vault`; nothing written here carries a
//! credential value.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::{DateTime, NaiveDateTime, Utc};
use regex::Regex;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::model::{Body, Capture, CaptureFrom, ExRequest, Exchange, ExchangeFile, Expect, ExpectBody, Mask};
use super::replay::decode_base64;
use crate::error::{RecastError, Result};

const STATIC_EXTENSIONS: &[&str] = &[".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map"];
const CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie", "proxy-authorization", "x-api-key", "x-csrf-token"];
const VOLATILE_NAMES: &[&str] = &["id", "uuid", "createdAt", "updatedAt", "created_at", "updated_at", "timestamp", "etag", "nonce"];
/// Request headers that describe the recording client or the connection, not the Exchange.
const NOISE_HEADERS: &[&str] = &[
    "host", "content-length", "connection", "keep-alive", "accept-encoding", "user-agent", "upgrade-insecure-requests", "transfer-encoding", "te",
    "trailer", "upgrade", "priority", "pragma", "cache-control", "if-none-match", "if-modified-since", "dnt",
];
const MIN_CORRELATED_CHARS: usize = 16;
const MAX_MULTIPART_PART_BYTES: usize = 1024 * 1024;
const NEAR_RECORDING: i64 = 7 * 24 * 3600;

pub struct ImportOptions {
    pub origins: BTreeMap<String, String>,
    pub include_static: bool,
    pub include_path: Option<Regex>,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProposedMask {
    pub exchange: String,
    pub pointer: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ImportReport {
    pub kept: usize,
    pub dropped_static: usize,
    pub dropped_preflight: usize,
    pub placeholders: Vec<String>,
    pub unresolved_credentials: Vec<String>,
    pub proposed_masks: Vec<ProposedMask>,
    pub weak: Vec<String>,
    pub dropped_multipart: Vec<String>,
}

fn credential_key() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(.*[_-])?(token|secret|password|passwd|api[_-]?key|session[_-]?id|sid)$").expect("static regex"))
}

fn invalid(message: impl Into<String>) -> RecastError {
    RecastError::SchemaInvalid { message: message.into() }
}

// ---- small encoders ------------------------------------------------------------------------

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() && hex_val(b[i + 1]).is_some() && hex_val(b[i + 2]).is_some() => {
                out.push(hex_val(b[i + 1]).unwrap_or(0) * 16 + hex_val(b[i + 2]).unwrap_or(0));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| match p.split_once('=') {
            Some((k, v)) => (pct_decode(k), pct_decode(v)),
            None => (pct_decode(p), String::new()),
        })
        .collect()
}

/// `(origin, path, query)` of an absolute URL.
fn split_url(url: &str) -> Option<(String, String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let tail = tail.split('#').next().unwrap_or("");
    let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
    let path = if path.is_empty() { "/" } else { path };
    Some((format!("{}://{}", scheme.to_ascii_lowercase(), authority.to_ascii_lowercase()), path.to_string(), query.to_string()))
}

fn normalize_origin(s: &str) -> String {
    s.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn slug(path: &str) -> String {
    let last = path.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");
    let s: String = last.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let s = s.trim_matches('-').to_string();
    if s.is_empty() {
        "root".to_string()
    } else {
        s
    }
}

fn media_type(content_type: &str) -> String {
    content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn pointer_of(segments: &[String]) -> String {
    segments.iter().map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1"))).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---- JSON helpers --------------------------------------------------------------------------

fn scalar_leaves(v: &Value, path: &mut Vec<String>, out: &mut Vec<(Vec<String>, Value)>) {
    match v {
        Value::Object(o) => {
            for (k, c) in o {
                path.push(k.clone());
                scalar_leaves(c, path, out);
                path.pop();
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                path.push(i.to_string());
                scalar_leaves(c, path, out);
                path.pop();
            }
        }
        Value::Null | Value::Bool(_) => {}
        scalar => out.push((path.clone(), scalar.clone())),
    }
}

fn leaves_of(v: &Value) -> Vec<(Vec<String>, Value)> {
    let mut out = Vec::new();
    scalar_leaves(v, &mut Vec::new(), &mut out);
    out
}

fn map_json_strings(v: &mut Value, f: &mut dyn FnMut(&mut String)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(a) => a.iter_mut().for_each(|c| map_json_strings(c, f)),
        Value::Object(o) => o.values_mut().for_each(|c| map_json_strings(c, f)),
        _ => {}
    }
}

// ---- request substitution ------------------------------------------------------------------

/// Replace `needle` in header values, query values, JSON body leaves and (when `include_form`)
/// form values. Returns whether anything changed.
fn substitute(req: &mut ExRequest, needle: &str, repl: &str, include_form: bool) -> bool {
    let mut hit = false;
    let mut apply = |s: &mut String| {
        if s.contains(needle) {
            *s = s.replace(needle, repl);
            hit = true;
        }
    };
    req.headers.values_mut().for_each(&mut apply);
    req.query.iter_mut().for_each(|(_, v)| apply(v));
    match &mut req.body {
        Some(Body::Json(j)) => map_json_strings(j, &mut apply),
        Some(Body::Form(f)) if include_form => f.iter_mut().for_each(|(_, v)| apply(v)),
        _ => {}
    }
    hit
}

fn request_uses(req: &ExRequest, needle: &str, include_form: bool) -> bool {
    substitute(&mut req.clone(), needle, "", include_form)
}

// ---- working set ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Json,
    Html,
    Text,
    Other,
}

struct Work {
    ex: Exchange,
    kind: Kind,
    json: Option<Value>,
    html: Option<String>,
    body: Vec<u8>,
    content_type: Option<String>,
    set_cookie_names: Vec<String>,
}

fn har_headers(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| Some((h.get("name")?.as_str()?.to_string(), h.get("value")?.as_str()?.to_string())))
        .collect()
}

fn boundary_of(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    let at = lower.find("boundary=")? + "boundary=".len();
    let raw = content_type[at..].split(';').next()?.trim().trim_matches('"');
    (!raw.is_empty()).then(|| raw.to_string())
}

/// True when some multipart part is larger than the 1 MiB cap.
fn multipart_has_large_part(content_type: &str, text: &str) -> bool {
    let part_size = |part: &str| part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")).map_or(part.len(), |(_, body)| body.len());
    match boundary_of(content_type) {
        Some(b) => text.split(&format!("--{b}")).any(|part| part_size(part) > MAX_MULTIPART_PART_BYTES),
        None => text.len() > MAX_MULTIPART_PART_BYTES,
    }
}

enum BodyOutcome {
    Body(Option<Body>),
    TooLarge,
}

fn build_body(post: Option<&Value>) -> BodyOutcome {
    let Some(post) = post else { return BodyOutcome::Body(None) };
    let mime_full = post.get("mimeType").and_then(Value::as_str).unwrap_or("");
    let mime = media_type(mime_full);
    let text = post.get("text").and_then(Value::as_str).unwrap_or("");
    let params: Vec<(String, String)> = post
        .get("params")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p.get("name")?.as_str()?.to_string(), p.get("value").and_then(Value::as_str).unwrap_or("").to_string())))
        .collect();
    if mime.starts_with("multipart/") {
        if text.is_empty() {
            return BodyOutcome::Body(None);
        }
        if multipart_has_large_part(mime_full, text) {
            return BodyOutcome::TooLarge;
        }
        return BodyOutcome::Body(Some(Body::Base64 { base64: encode_base64(text.as_bytes()), sha256: sha256_hex(text.as_bytes()) }));
    }
    if mime == "application/x-www-form-urlencoded" {
        let form = if params.is_empty() { parse_pairs(text) } else { params };
        return BodyOutcome::Body((!form.is_empty()).then_some(Body::Form(form)));
    }
    if text.is_empty() {
        return BodyOutcome::Body(None);
    }
    if mime.contains("json") {
        if let Ok(j) = serde_json::from_str::<Value>(text) {
            return BodyOutcome::Body(Some(Body::Json(j)));
        }
    }
    BodyOutcome::Body(Some(Body::Text(text.to_string())))
}

fn is_static(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    STATIC_EXTENSIONS.iter().any(|e| lower.ends_with(e))
}

fn set_cookie_names(resp: &Value, headers: &[(String, String)]) -> Vec<String> {
    let mut names: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next()?.split_once('=').map(|(n, _)| n.trim().to_string()))
        .collect();
    names.extend(resp.get("cookies").and_then(Value::as_array).into_iter().flatten().filter_map(|c| c.get("name")?.as_str().map(str::to_string)));
    names
}

fn build_work(entry: &Value, key: &str, request_url: (String, String, String), id: String, report: &mut ImportReport) -> Result<Option<Work>> {
    let (_, path, url_query) = request_url;
    let req = entry.get("request").ok_or_else(|| invalid("HAR entry has no request"))?;
    let resp = entry.get("response").ok_or_else(|| invalid("HAR entry has no response"))?;
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();

    let body = match build_body(req.get("postData")) {
        BodyOutcome::Body(b) => b,
        BodyOutcome::TooLarge => {
            report.dropped_multipart.push(format!("{method} {path}"));
            return Ok(None);
        }
    };
    let mut headers = BTreeMap::new();
    for (name, value) in har_headers(req.get("headers")) {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(':') || lower.starts_with("sec-") || NOISE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        headers.entry(lower).and_modify(|v: &mut String| *v = format!("{v}, {value}")).or_insert(value);
    }
    let query: Vec<(String, String)> = match req.get("queryString").and_then(Value::as_array).filter(|a| !a.is_empty()) {
        Some(items) => items
            .iter()
            .filter_map(|q| Some((q.get("name")?.as_str()?.to_string(), q.get("value").and_then(Value::as_str).unwrap_or("").to_string())))
            .collect(),
        None => parse_pairs(&url_query),
    };

    let resp_headers = har_headers(resp.get("headers"));
    let content = resp.get("content").cloned().unwrap_or(Value::Null);
    let bytes = match content.get("text").and_then(Value::as_str) {
        Some(t) if content.get("encoding").and_then(Value::as_str) == Some("base64") => decode_base64(t).unwrap_or_default(),
        Some(t) => t.as_bytes().to_vec(),
        None => Vec::new(),
    };
    let content_type = resp_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
        .or_else(|| content.get("mimeType").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string));
    let media = content_type.as_deref().map(media_type).unwrap_or_default();
    let kind = if media.contains("json") {
        Kind::Json
    } else if media == "text/html" || media == "application/xhtml+xml" {
        Kind::Html
    } else if media.starts_with("text/") || media.contains("xml") {
        Kind::Text
    } else {
        Kind::Other
    };
    let json = (kind == Kind::Json).then(|| serde_json::from_slice::<Value>(&bytes).ok()).flatten();
    let html = (kind == Kind::Html).then(|| String::from_utf8_lossy(&bytes).into_owned());
    let status = resp.get("status").and_then(Value::as_u64).and_then(|s| u16::try_from(s).ok()).unwrap_or(0);

    Ok(Some(Work {
        ex: Exchange {
            id,
            origin: key.to_string(),
            request: ExRequest { method, path, query, headers, body },
            captures: Vec::new(),
            expect: Expect { status, headers: BTreeMap::new(), body: None },
            masks: Vec::new(),
            weak: false,
        },
        kind,
        json,
        html,
        body: bytes,
        content_type,
        set_cookie_names: set_cookie_names(resp, &resp_headers),
    }))
}

// ---- steps ---------------------------------------------------------------------------------

fn capture_name(raw: &str, used: &mut BTreeSet<String>) -> String {
    let mut base: String = raw.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if base.is_empty() || base.starts_with(|c: char| c.is_ascii_digit()) {
        base = format!("capture_{base}");
    }
    let mut name = base.clone();
    let mut n = 2;
    while !used.insert(name.clone()) {
        name = format!("{base}_{n}");
        n += 1;
    }
    name
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let re = Regex::new(&format!(r#"(?i)(?:^|\s){name}\s*=\s*"([^"]*)""#)).ok()?;
    re.captures(tag).map(|c| c[1].to_string())
}

/// Hidden `csrf...` / `_token` inputs in an HTML page: `(input name, value)`.
fn csrf_inputs(html: &str) -> Vec<(String, String)> {
    static INPUT: OnceLock<Regex> = OnceLock::new();
    let input = INPUT.get_or_init(|| Regex::new(r"(?is)<input\b[^>]*>").expect("static regex"));
    input
        .find_iter(html)
        .filter_map(|m| {
            let tag = m.as_str();
            let name = attr(tag, "name")?;
            let value = attr(tag, "value").filter(|v| !v.is_empty())?;
            let lower = name.to_ascii_lowercase();
            (lower.starts_with("csrf") || lower == "_token").then_some((name, value))
        })
        .collect()
}

fn correlate(work: &mut [Work], used: &mut BTreeSet<String>) {
    for i in 0..work.len() {
        let (head, tail) = work.split_at_mut(i + 1);
        let cur = &mut head[i];
        if let Some(json) = cur.json.clone() {
            for (segments, value) in leaves_of(&json) {
                let Value::String(value) = value else { continue };
                if value.chars().count() < MIN_CORRELATED_CHARS || !tail.iter().any(|w| request_uses(&w.ex.request, &value, false)) {
                    continue;
                }
                let name = capture_name(segments.last().map_or("value", String::as_str), used);
                let mut users = Vec::new();
                for later in tail.iter_mut() {
                    if substitute(&mut later.ex.request, &value, &format!("${{{name}}}"), false) {
                        users.push(later.ex.id.clone());
                    }
                }
                let pointer = pointer_of(&segments);
                cur.ex.captures.push(Capture { name, from: CaptureFrom::Body, pointer: Some(pointer.clone()), header: None, cookie: None, regex: None });
                cur.ex.masks.push(Mask { pointer, matcher: "type".into(), reason: format!("Correlated value reused by {}", users.join(", ")) });
            }
        }
        if let Some(html) = cur.html.clone() {
            for (input_name, value) in csrf_inputs(&html) {
                let pattern = format!(r#"name="{}" value="([^"]+)""#, regex::escape(&input_name));
                let extracts_value = Regex::new(&pattern).ok().and_then(|re| re.captures(&html).map(|c| c[1] == value)).unwrap_or(false);
                if !extracts_value || !tail.iter().any(|w| request_uses(&w.ex.request, &value, true)) {
                    continue;
                }
                let name = capture_name(&input_name, used);
                for later in tail.iter_mut() {
                    substitute(&mut later.ex.request, &value, &format!("${{{name}}}"), true);
                }
                cur.ex.captures.push(Capture { name, from: CaptureFrom::Text, pointer: None, header: None, cookie: None, regex: Some(pattern) });
            }
        }
    }
}

struct Placeholders(Vec<String>);

impl Placeholders {
    fn secret(&mut self, name: &str) -> String {
        let name: String = name.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
        if !self.0.contains(&name) {
            self.0.push(name.clone());
        }
        format!("${{secret:{name}}}")
    }
}

fn redact_json(v: &mut Value, ph: &mut Placeholders) {
    match v {
        Value::Object(o) => {
            for (k, c) in o.iter_mut() {
                let redactable = match c {
                    Value::String(s) => !s.is_empty() && !s.contains("${"),
                    Value::Number(_) => true,
                    _ => false,
                };
                if credential_key().is_match(k) && redactable {
                    *c = Value::String(ph.secret(k));
                } else {
                    redact_json(c, ph);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|c| redact_json(c, ph)),
        _ => {}
    }
}

/// Step 4: drop cookies an earlier response set. Returns nothing; removes the header when empty.
fn drop_jar_cookies(headers: &mut BTreeMap<String, String>, jar: &BTreeSet<String>) {
    let Some(cookie) = headers.get("cookie").cloned() else { return };
    let kept: Vec<&str> = cookie
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty() && !jar.contains(p.split('=').next().unwrap_or("").trim()))
        .collect();
    if kept.is_empty() {
        headers.remove("cookie");
    } else {
        headers.insert("cookie".to_string(), kept.join("; "));
    }
}

/// Step 5: remaining credentials become `${secret:NAME}` placeholders.
fn redact_credentials(ex: &mut Exchange, ph: &mut Placeholders, unresolved: &mut Vec<String>) {
    for name in CREDENTIAL_HEADERS {
        let Some(value) = ex.request.headers.get_mut(*name) else { continue };
        if value.contains("${") {
            continue;
        }
        if *name == "authorization" {
            unresolved.push(ex.id.clone());
        }
        *value = ph.secret(&name.replace('-', "_"));
    }
    for (k, v) in ex.request.query.iter_mut() {
        if credential_key().is_match(k) && !v.is_empty() && !v.contains("${") {
            *v = ph.secret(k);
        }
    }
    match &mut ex.request.body {
        Some(Body::Json(j)) => redact_json(j, ph),
        Some(Body::Form(f)) => {
            for (k, v) in f.iter_mut() {
                if credential_key().is_match(k) && !v.is_empty() && !v.contains("${") {
                    *v = ph.secret(k);
                }
            }
        }
        _ => {}
    }
}

fn near_recording(s: &str, recorded_at: DateTime<Utc>) -> bool {
    let parsed = DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&Utc)).ok().or_else(|| {
        ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"].iter().find_map(|f| NaiveDateTime::parse_from_str(s, f).ok()).map(|n| n.and_utc())
    });
    parsed.is_some_and(|d| (d - recorded_at).num_seconds().abs() <= NEAR_RECORDING)
}

/// Response expectation (steps 6 and 7 live here too): JSON bodies get their masks applied,
/// proposals are only reported.
fn finish_expect(w: &mut Work, recorded_at: DateTime<Utc>, report: &mut ImportReport) {
    if let Some(ct) = &w.content_type {
        w.ex.expect.headers.insert("content-type".to_string(), ct.clone());
    }
    let body = match (w.kind, w.json.take()) {
        (Kind::Html, _) => {
            w.ex.weak = true;
            report.weak.push(w.ex.id.clone());
            None
        }
        (Kind::Json, Some(mut json)) => {
            for (segments, value) in leaves_of(&json) {
                let pointer = pointer_of(&segments);
                if w.ex.masks.iter().any(|m| m.pointer == pointer) {
                    continue;
                }
                let key = segments.last().map_or("", String::as_str);
                if matches!(&value, Value::String(s) if !s.is_empty()) && credential_key().is_match(key) {
                    w.ex.masks.push(Mask { pointer, matcher: "type".into(), reason: "Credential-named response field".into() });
                    continue;
                }
                let date = matches!(&value, Value::String(s) if near_recording(s, recorded_at));
                let reason = if date {
                    "date-shaped value near recording time"
                } else if VOLATILE_NAMES.iter().any(|n| n.eq_ignore_ascii_case(key)) {
                    "volatile field name"
                } else {
                    continue;
                };
                report.proposed_masks.push(ProposedMask { exchange: w.ex.id.clone(), pointer, reason: reason.to_string() });
            }
            for m in &w.ex.masks {
                if let Some(Value::String(s)) = json.pointer_mut(&m.pointer) {
                    *s = "<masked>".to_string();
                }
            }
            Some(ExpectBody { json: Some(json), ..ExpectBody::default() })
        }
        _ if w.body.is_empty() => None,
        (Kind::Text, _) => Some(ExpectBody { text: Some(String::from_utf8_lossy(&w.body).into_owned()), ..ExpectBody::default() }),
        _ => Some(ExpectBody { sha256: Some(sha256_hex(&w.body)), ..ExpectBody::default() }),
    };
    w.ex.expect.body = body;
}

pub fn import_har(har: &Value, opts: &ImportOptions) -> Result<(ExchangeFile, ImportReport)> {
    let entries = har.pointer("/log/entries").and_then(Value::as_array).ok_or_else(|| invalid("HAR has no log.entries array"))?;
    let origins: Vec<(&String, String)> = opts.origins.iter().map(|(k, v)| (k, normalize_origin(v))).collect();
    let mut report = ImportReport::default();
    let mut work: Vec<Work> = Vec::new();

    for entry in entries {
        let Some(url) = entry.pointer("/request/url").and_then(Value::as_str).and_then(split_url) else { continue };
        let Some((key, _)) = origins.iter().find(|(_, o)| *o == url.0) else { continue };
        let method = entry.pointer("/request/method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
        let preflight = method == "OPTIONS"
            && har_headers(entry.pointer("/request/headers")).iter().any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-method"));
        if !opts.include_static && is_static(&url.1) {
            report.dropped_static += 1;
            continue;
        }
        if opts.include_path.as_ref().is_some_and(|re| !re.is_match(&url.1)) {
            continue;
        }
        if preflight {
            report.dropped_preflight += 1;
            continue;
        }
        let id = format!("x{:03}-{}-{}", work.len() + 1, method.to_ascii_lowercase(), slug(&url.1));
        if let Some(w) = build_work(entry, key, url, id, &mut report)? {
            work.push(w);
        }
    }

    let mut used_names = BTreeSet::new();
    correlate(&mut work, &mut used_names);

    let mut ph = Placeholders(Vec::new());
    let mut jar = BTreeSet::new();
    for w in &mut work {
        drop_jar_cookies(&mut w.ex.request.headers, &jar);
        redact_credentials(&mut w.ex, &mut ph, &mut report.unresolved_credentials);
        jar.extend(w.set_cookie_names.iter().cloned());
        finish_expect(w, opts.recorded_at, &mut report);
    }

    report.kept = work.len();
    report.placeholders = ph.0;
    let file = ExchangeFile { schema_version: 1, recorded_origins: opts.origins.clone(), exchanges: work.into_iter().map(|w| w.ex).collect() };
    Ok((file, report))
}

// ---- file-level entry point shared by the CLI and the `web` action --------------------------

/// The earliest `startedDateTime` in the HAR: the recording time used for date-shaped proposals.
pub fn recorded_at_from_har(har: &Value) -> Option<DateTime<Utc>> {
    har.pointer("/log/entries")?
        .as_array()?
        .iter()
        .filter_map(|e| DateTime::parse_from_rfc3339(e.get("startedDateTime")?.as_str()?).ok())
        .map(|d| d.with_timezone(&Utc))
        .min()
}

/// `exchanges.json` -> `exchanges.report.json`.
pub fn report_path_for(out: &Path) -> PathBuf {
    out.with_extension("report.json")
}

/// Import `har_path` and write the Exchange fixture to `out` and the report beside it.
pub fn import_har_file(
    har_path: &Path,
    origins: BTreeMap<String, String>,
    include_static: bool,
    include_path: Option<&str>,
    out: &Path,
) -> Result<ImportReport> {
    let text = std::fs::read_to_string(har_path)?;
    let har: Value = serde_json::from_str(&text).map_err(|e| invalid(format!("{}: not valid JSON: {e}", har_path.display())))?;
    let include_path = include_path
        .map(|p| Regex::new(p).map_err(|e| invalid(format!("--include-path is not a valid regex: {e}"))))
        .transpose()?;
    let opts = ImportOptions { origins, include_static, include_path, recorded_at: recorded_at_from_har(&har).unwrap_or_else(Utc::now) };
    let (file, report) = import_har(&har, &opts)?;
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(out, serde_json::to_string_pretty(&file)?)?;
    std::fs::write(report_path_for(out), serde_json::to_string_pretty(&report)?)?;
    Ok(report)
}

/// JSON summary of an import: the report plus where the files went.
pub fn import_summary(report: &ImportReport, out: &Path) -> Value {
    let mut v = serde_json::to_value(report).unwrap_or(Value::Null);
    v["out"] = json!(out.to_string_lossy());
    v["report"] = json!(report_path_for(out).to_string_lossy());
    v
}
