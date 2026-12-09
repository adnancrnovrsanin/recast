//! HAR import: recorded traffic becomes redacted, correlated `Exchange`s plus an import report.
//!
//! The raw HAR holds unredacted tokens and stays in the `Vault`. Every value the importer replaces
//! (a correlated value or a credential) is collected into a scrub list and removed from every
//! fixture and report sink: request strings, response JSON leaves, text expectations, Exchange IDs
//! and Mask reasons.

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
const MIN_TEXT_CONTAINS_CHARS: usize = 8;
const NEAR_RECORDING: i64 = 7 * 24 * 3600;
/// Credential-named response leaves of this length or more are correlation candidates.
const MIN_CREDENTIAL_CANDIDATE_CHARS: usize = 4;
/// Multipart parts match values of this length or more as substrings, shorter ones only as a
/// bounded occurrence.
const MIN_MULTIPART_SUBSTRING_CHARS: usize = 4;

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

/// An `Authorization` value no earlier Exchange produced, with what to do about it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnresolvedHint {
    pub exchange: String,
    pub placeholder: String,
    pub hint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ImportReport {
    pub kept: usize,
    pub dropped_static: usize,
    pub dropped_preflight: usize,
    pub placeholders: Vec<String>,
    /// IDs of Exchanges with an `Authorization` value no earlier Exchange produced.
    pub unresolved_credentials: Vec<String>,
    pub unresolved_credential_hints: Vec<UnresolvedHint>,
    pub proposed_masks: Vec<ProposedMask>,
    pub weak: Vec<String>,
    /// `METHOD path: reason` for each multipart Exchange that could not be imported.
    pub dropped_multipart: Vec<String>,
}

fn credential_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(.*[_-])?(token|secret|password|passwd|api[_-]?key|session[_-]?id|sid)$").expect("static regex"))
}

fn camel_credential_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[a-z0-9](?:Token|Secret|Password|Passwd|ApiKey|SessionId|Sid)$").expect("static regex"))
}

/// The spec's `[_-]` boundary, plus a lowercase-to-uppercase boundary (`accessToken`).
fn is_credential_key(key: &str) -> bool {
    credential_key_re().is_match(key) || camel_credential_key_re().is_match(key)
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\{[^}]*\}").expect("static regex"))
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

/// Decode `%XX` escapes only (`+` stays): the decoded view of a sink that is not form-encoded.
fn pct_decode_escapes(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            out.push(hex_val(b[i + 1]).unwrap_or(0) * 16 + hex_val(b[i + 2]).unwrap_or(0));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a decoded path for replay, keeping `/`, the RFC 3986 path characters and every
/// `${...}` placeholder verbatim.
fn encode_path(path: &str) -> String {
    const KEEP: &str = "-._~!$&'()*+,;=:@/";
    let encode = |seg: &str, out: &mut String| {
        for c in seg.chars() {
            if c.is_ascii_alphanumeric() || KEEP.contains(c) {
                out.push(c);
            } else {
                let mut buf = [0u8; 4];
                c.encode_utf8(&mut buf).bytes().for_each(|b| out.push_str(&format!("%{b:02X}")));
            }
        }
    };
    let mut out = String::with_capacity(path.len());
    let mut last = 0;
    for m in placeholder_re().find_iter(path) {
        encode(&path[last..m.start()], &mut out);
        out.push_str(m.as_str());
        last = m.end();
    }
    encode(&path[last..], &mut out);
    out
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

/// Lowercase ASCII alphanumerics, every run of other characters one `-`, trimmed of `-`.
fn slugify(s: &str) -> String {
    let s: String = s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-")
}

/// The ID slug of the last segment of the scrubbed path. Final guard: every `-`-separated slug
/// part that equals or contains a scrub value (raw or percent-decoded, compared in slug form, so
/// case-insensitively) becomes `redacted`, so no ID carries a secret.
fn slug(path: &str, scrub: &[ScrubEntry]) -> String {
    let mut s = slugify(path.rsplit('/').find(|s| !s.is_empty()).unwrap_or(""));
    for e in scrub {
        for value in [slugify(&e.raw), slugify(&pct_decode_escapes(&e.raw))] {
            if !value.is_empty() {
                s = redact_slug_parts(&s, &value);
            }
        }
    }
    if s.is_empty() {
        "root".to_string()
    } else {
        s
    }
}

/// Replace each run of slug parts overlapping an occurrence of `value` with one `redacted`.
fn redact_slug_parts(slug: &str, value: &str) -> String {
    let hits: Vec<(usize, usize)> = slug.match_indices(value).map(|(at, v)| (at, at + v.len())).collect();
    if hits.is_empty() {
        return slug.to_string();
    }
    let mut out: Vec<&str> = Vec::new();
    let mut start = 0;
    for part in slug.split('-') {
        let end = start + part.len();
        if hits.iter().any(|(a, b)| *a < end && start < *b) {
            if out.last() != Some(&"redacted") {
                out.push("redacted");
            }
        } else {
            out.push(part);
        }
        start = end + 1;
    }
    out.join("-")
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

// ---- request string sinks ------------------------------------------------------------------

/// Visit every string of a request that can carry a value: path, header values, query values,
/// JSON body leaves, form values and a text body.
fn map_request_strings(req: &mut ExRequest, f: &mut dyn FnMut(&mut String)) {
    f(&mut req.path);
    map_request_values(req, f);
}

/// `map_request_strings` without the path, which needs its own encoding.
fn map_request_values(req: &mut ExRequest, f: &mut dyn FnMut(&mut String)) {
    req.headers.values_mut().for_each(&mut *f);
    req.query.iter_mut().for_each(|(_, v)| f(v));
    match &mut req.body {
        Some(Body::Json(j)) => map_json_strings(j, f),
        Some(Body::Form(form)) => form.iter_mut().for_each(|(_, v)| f(v)),
        Some(Body::Text(t)) => f(t),
        _ => {}
    }
}

/// Values shorter than this match only as a bounded occurrence, never inside a longer
/// alphanumeric run.
fn is_short(raw: &str) -> bool {
    raw.chars().count() < MIN_CORRELATED_CHARS
}

/// Start offsets of the occurrences of `raw` in `s` bounded on each side by the start or end of
/// `s`, a non-alphanumeric character or a `%XX` escape (`Bearer <t>`, `key=<t>`, `<t>.txt`,
/// `pw%3D<t>`, never `tests`).
fn word_positions(s: &str, raw: &str) -> Vec<usize> {
    let b = s.as_bytes();
    s.match_indices(raw)
        .filter(|(at, _)| {
            let escape_before = *at >= 3 && b[at - 3] == b'%' && b[at - 2].is_ascii_hexdigit() && b[at - 1].is_ascii_hexdigit();
            let before = s[..*at].chars().next_back();
            let after = s[*at + raw.len()..].chars().next();
            (escape_before || !before.is_some_and(char::is_alphanumeric)) && !after.is_some_and(char::is_alphanumeric)
        })
        .map(|(at, _)| at)
        .collect()
}

/// True when `raw` occurs in `s`: anywhere for long values, bounded for short ones.
fn contains_value(s: &str, raw: &str) -> bool {
    if is_short(raw) {
        !word_positions(s, raw).is_empty()
    } else {
        s.contains(raw)
    }
}

/// `contains_value` on `s` or on its percent-decoded text.
fn holds_value(s: &str, raw: &str) -> bool {
    contains_value(s, raw) || {
        let decoded = pct_decode_escapes(s);
        decoded != s && contains_value(&decoded, raw)
    }
}

fn replace_words(s: &str, raw: &str, repl: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for at in word_positions(s, raw) {
        out.push_str(&s[last..at]);
        out.push_str(repl);
        last = at + raw.len();
    }
    out.push_str(&s[last..]);
    out
}

/// Replace the occurrences of `raw` in `s` that `contains_value` counts, never inside an existing
/// `${...}`; then, when the percent-decoded text still holds `raw`, replace it there and keep the
/// decoded text. Returns whether it changed.
fn replace_value(s: &mut String, raw: &str, repl: &str) -> bool {
    replace_with_decoding(s, raw, repl, &|d| d.to_string())
}

/// `replace_value` for a request path: a decoded path is re-encoded so replay can send it.
fn replace_in_path(path: &mut String, raw: &str, repl: &str) -> bool {
    replace_with_decoding(path, raw, repl, &encode_path)
}

fn replace_with_decoding(s: &mut String, raw: &str, repl: &str, store_decoded: &dyn Fn(&str) -> String) -> bool {
    let mut hit = replace_plain(s, raw, repl);
    let mut decoded = pct_decode_escapes(s);
    if decoded != *s && replace_plain(&mut decoded, raw, repl) {
        *s = store_decoded(&decoded);
        hit = true;
    }
    hit
}

fn replace_plain(s: &mut String, raw: &str, repl: &str) -> bool {
    if raw.is_empty() || !contains_value(s, raw) {
        return false;
    }
    let replace = |seg: &str| if is_short(raw) { replace_words(seg, raw, repl) } else { seg.replace(raw, repl) };
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for m in placeholder_re().find_iter(s) {
        out.push_str(&replace(&s[last..m.start()]));
        out.push_str(m.as_str());
        last = m.end();
    }
    out.push_str(&replace(&s[last..]));
    if out == *s {
        return false;
    }
    *s = out;
    true
}

/// Replace `needle` everywhere in the request. Returns whether anything changed.
fn substitute(req: &mut ExRequest, needle: &str, repl: &str) -> bool {
    let mut hit = replace_in_path(&mut req.path, needle, repl);
    map_request_values(req, &mut |s| hit |= replace_value(s, needle, repl));
    hit
}

fn request_uses(req: &ExRequest, needle: &str) -> bool {
    substitute(&mut req.clone(), needle, "")
}

// ---- scrub list ----------------------------------------------------------------------------

#[derive(Clone)]
enum ScrubKind {
    /// A value a later request reuses; `src` is the Exchange (work index) that produced it.
    Correlated { src: usize, users: Vec<usize> },
    Credential,
}

#[derive(Clone)]
struct ScrubEntry {
    raw: String,
    placeholder: String,
    kind: ScrubKind,
    /// Seen only in a response: never substituted into requests.
    response_only: bool,
}

impl ScrubEntry {
    fn credential(raw: &str, placeholder: &str) -> Self {
        Self { raw: raw.to_string(), placeholder: placeholder.to_string(), kind: ScrubKind::Credential, response_only: false }
    }

    fn response_credential(raw: &str) -> Self {
        Self { raw: raw.to_string(), placeholder: "<masked>".to_string(), kind: ScrubKind::Credential, response_only: true }
    }

    /// A response JSON string leaf holds the value (bounded for short values, raw or
    /// percent-decoded): mask it whole.
    fn matches(&self, s: &str) -> bool {
        holds_value(s, &self.raw)
    }

    fn applies_to_request(&self, idx: usize) -> bool {
        !self.response_only
            && match &self.kind {
                ScrubKind::Correlated { src, .. } => idx > *src,
                ScrubKind::Credential => true,
            }
    }
}

fn push_scrub(scrub: &mut Vec<ScrubEntry>, entry: ScrubEntry) {
    if !entry.raw.is_empty() {
        scrub.push(entry);
    }
}

/// Longest values first, so a value is never half-replaced by a shorter one inside it.
fn sorted_entries<'a>(scrub: &'a [ScrubEntry], keep: &dyn Fn(&ScrubEntry) -> bool) -> Vec<&'a ScrubEntry> {
    let mut v: Vec<&ScrubEntry> = scrub.iter().filter(|e| keep(e)).collect();
    v.sort_by_key(|e| std::cmp::Reverse(e.raw.chars().count()));
    v
}

fn scrub_string(s: &mut String, entries: &[&ScrubEntry]) {
    for e in entries {
        replace_value(s, &e.raw, &e.placeholder);
    }
}

// ---- URLs carrying credentials -------------------------------------------------------------

/// `(key, raw value)` of every credential-named query parameter of an absolute URL inside `s`.
fn url_credentials(s: &str) -> Vec<(String, String)> {
    static URL: OnceLock<Regex> = OnceLock::new();
    let url = URL.get_or_init(|| Regex::new(r#"https?://[^\s"'<>]+"#).expect("static regex"));
    let mut out = Vec::new();
    for m in url.find_iter(s) {
        let Some((_, query)) = m.as_str().split_once('?') else { continue };
        for pair in query.split('#').next().unwrap_or("").split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if !v.is_empty() && !v.contains("${") && is_credential_key(&pct_decode(k)) {
                    out.push((pct_decode(k), v.to_string()));
                }
            }
        }
    }
    out
}

fn redact_urls(s: &mut String, scrub: &mut Vec<ScrubEntry>) {
    for (key, raw) in url_credentials(s) {
        let placeholder = secret_text(&key);
        *s = s.replace(&format!("={raw}"), &format!("={placeholder}"));
        let decoded = pct_decode(&raw);
        if decoded != raw {
            push_scrub(scrub, ScrubEntry::credential(&decoded, &placeholder));
        }
        push_scrub(scrub, ScrubEntry::credential(&raw, &placeholder));
    }
}

// ---- working set ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Json,
    Html,
    Text,
    Other,
}

enum Reason {
    Reuse(Vec<usize>),
    Credential,
}

struct Work {
    idx: usize,
    ex: Exchange,
    kind: Kind,
    json: Option<Value>,
    html: Option<String>,
    body: Vec<u8>,
    content_type: Option<String>,
    set_cookie_names: Vec<String>,
    /// `(content-type, raw body)` of a multipart request, decided once every secret is known.
    multipart: Option<(String, String)>,
    multipart_reuse: bool,
    pending: Vec<(String, Reason)>,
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

/// `(headers, body)` of each multipart part.
fn multipart_parts<'a>(content_type: &str, text: &'a str) -> Vec<(&'a str, &'a str)> {
    let parts: Vec<&str> = match boundary_of(content_type) {
        Some(b) => text.split(&format!("--{b}")).collect(),
        None => vec![text],
    };
    parts.into_iter().map(|part| part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")).unwrap_or(("", part))).collect()
}

/// Multipart parts cannot be substituted, so any embedding of a value of 4+ characters counts,
/// in the raw or the percent-decoded text.
fn multipart_contains(s: &str, raw: &str) -> bool {
    let found = |t: &str| {
        if raw.chars().count() >= MIN_MULTIPART_SUBSTRING_CHARS {
            t.contains(raw)
        } else {
            !word_positions(t, raw).is_empty()
        }
    };
    !raw.is_empty() && (found(s) || found(&pct_decode_escapes(s)))
}

/// True when a non-file part value holds `value`.
fn multipart_values_contain(content_type: &str, text: &str, value: &str) -> bool {
    multipart_parts(content_type, text).into_iter().any(|(head, body)| !head.to_ascii_lowercase().contains("filename=") && multipart_contains(body, value))
}

const MULTIPART_REUSE: &str = "multipart part reuses a recorded value; correlation inside multipart is not supported";

/// Why a multipart body cannot be imported (replay cannot substitute inside `Body::Base64`).
fn multipart_problem(content_type: &str, text: &str, scrub: &[ScrubEntry], reuses_recorded_value: bool) -> Option<String> {
    if reuses_recorded_value {
        return Some(MULTIPART_REUSE.to_string());
    }
    let name_re = Regex::new(r#"(?i)\bname="([^"]*)""#).ok()?;
    for (head, body) in multipart_parts(content_type, text) {
        if body.len() > MAX_MULTIPART_PART_BYTES {
            return Some("a part is larger than 1 MiB".to_string());
        }
        let is_file = head.to_ascii_lowercase().contains("filename=");
        if !is_file {
            if let Some(name) = name_re.captures(head).map(|c| c[1].to_string()) {
                if is_credential_key(&name) {
                    return Some(format!("field `{name}` is a credential"));
                }
            }
        }
        // Every scrub value, response-side or request-side, in the part body or headers.
        if scrub.iter().any(|e| multipart_contains(body, &e.raw) || multipart_contains(head, &e.raw)) {
            return Some("a part holds a value replaced elsewhere in the import".to_string());
        }
    }
    None
}

enum BodyOutcome {
    Body(Option<Body>),
    Multipart(String, String),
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
        return if text.is_empty() { BodyOutcome::Body(None) } else { BodyOutcome::Multipart(mime_full.to_string(), text.to_string()) };
    }
    if mime == "application/x-www-form-urlencoded" {
        let form = if params.is_empty() { parse_pairs(text) } else { params };
        return BodyOutcome::Body((!form.is_empty()).then_some(Body::Form(form)));
    }
    if text.is_empty() {
        return BodyOutcome::Body(None);
    }
    // JSON under any content type is correlated and redacted like JSON.
    if let Ok(j) = serde_json::from_str::<Value>(text) {
        if mime.contains("json") || j.is_object() || j.is_array() {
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

struct Kept<'a> {
    idx: usize,
    key: String,
    path: String,
    url_query: String,
    entry: &'a Value,
}

fn build_work(k: &Kept<'_>) -> Result<Work> {
    let req = k.entry.get("request").ok_or_else(|| invalid("HAR entry has no request"))?;
    let resp = k.entry.get("response").ok_or_else(|| invalid("HAR entry has no response"))?;
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();

    let (body, multipart) = match build_body(req.get("postData")) {
        BodyOutcome::Body(b) => (b, None),
        BodyOutcome::Multipart(ct, text) => (None, Some((ct, text))),
    };
    let mut headers = BTreeMap::new();
    for (name, value) in har_headers(req.get("headers")) {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with(':') || lower.starts_with("sec-") || NOISE_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        let sep = if lower == "cookie" { "; " } else { ", " };
        headers
            .entry(lower)
            .and_modify(|v: &mut String| {
                v.push_str(sep);
                v.push_str(&value);
            })
            .or_insert(value);
    }
    // The URL is the one source whose encoding is known. `queryString` is only a fallback: Chrome
    // keeps it percent-encoded, Firefox already decoded it, so decoding it again corrupts `c++`.
    let query: Vec<(String, String)> = if !k.url_query.is_empty() {
        parse_pairs(&k.url_query)
    } else {
        match req.get("queryString").and_then(Value::as_array).filter(|a| !a.is_empty()) {
            Some(items) => items
                .iter()
                .filter_map(|q| Some((pct_decode(q.get("name")?.as_str()?), pct_decode(q.get("value").and_then(Value::as_str).unwrap_or("")))))
                .collect(),
            None => Vec::new(),
        }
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
    // JSON under a non-JSON content type is still correlated and redacted as JSON.
    let json = if matches!(kind, Kind::Json | Kind::Text) { serde_json::from_slice::<Value>(&bytes).ok() } else { None };
    let html = (kind == Kind::Html).then(|| String::from_utf8_lossy(&bytes).into_owned());
    let status = resp.get("status").and_then(Value::as_u64).and_then(|s| u16::try_from(s).ok()).unwrap_or(0);

    Ok(Work {
        idx: k.idx,
        ex: Exchange {
            id: String::new(),
            origin: k.key.clone(),
            request: ExRequest { method, path: k.path.clone(), query, headers, body },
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
        multipart,
        pending: Vec::new(),
        multipart_reuse: false,
    })
}

// ---- step 3: correlation -------------------------------------------------------------------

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

/// Replace `value` in every later request; returns the work indexes of the requests that used it.
fn substitute_later(tail: &mut [Work], base: usize, value: &str, placeholder: &str) -> Vec<usize> {
    tail.iter_mut().enumerate().filter_map(|(k, w)| substitute(&mut w.ex.request, value, placeholder).then_some(base + k)).collect()
}

/// A later multipart body that holds a correlation candidate cannot be substituted: mark it.
fn flag_multipart_reuse(tail: &mut [Work], value: &str) {
    for w in tail.iter_mut() {
        if let Some((ct, text)) = &w.multipart {
            if multipart_values_contain(ct, text, value) {
                w.multipart_reuse = true;
            }
        }
    }
}

fn correlate(work: &mut [Work], used: &mut BTreeSet<String>, scrub: &mut Vec<ScrubEntry>) {
    for i in 0..work.len() {
        let (head, tail) = work.split_at_mut(i + 1);
        let cur = &mut head[i];
        if let Some(json) = cur.json.clone() {
            for (segments, value) in leaves_of(&json) {
                let Value::String(value) = value else { continue };
                let key = segments.last().map_or("value", String::as_str);
                // Credential-named leaves are candidates from 4 characters, others from 16.
                let len = value.chars().count();
                let credential = is_credential_key(key);
                if len < MIN_CORRELATED_CHARS && !(credential && len >= MIN_CREDENTIAL_CANDIDATE_CHARS) {
                    continue;
                }
                flag_multipart_reuse(tail, &value);
                if !tail.iter().any(|w| request_uses(&w.ex.request, &value)) {
                    continue;
                }
                let name = capture_name(key, used);
                let placeholder = format!("${{{name}}}");
                let users = substitute_later(tail, i + 1, &value, &placeholder);
                let pointer = pointer_of(&segments);
                cur.ex.captures.push(Capture { name, from: CaptureFrom::Body, pointer: Some(pointer.clone()), header: None, cookie: None, regex: None });
                cur.pending.push((pointer, Reason::Reuse(users.clone())));
                push_scrub(scrub, ScrubEntry { raw: value.clone(), placeholder, kind: ScrubKind::Correlated { src: i, users }, response_only: false });
                if credential {
                    // Requests before the producing response cannot use `${name}` yet. Pushed after
                    // the correlated entry so response leaves keep the correlation reason.
                    push_scrub(scrub, ScrubEntry::credential(&value, &secret_text(key)));
                }
            }
        }
        if let Some(html) = cur.html.clone() {
            for (input_name, value) in csrf_inputs(&html) {
                let pattern = format!(r#"name="{}" value="([^"]+)""#, regex::escape(&input_name));
                let extracts_value = Regex::new(&pattern).ok().and_then(|re| re.captures(&html).map(|c| c[1] == value)).unwrap_or(false);
                flag_multipart_reuse(tail, &value);
                if !extracts_value || !tail.iter().any(|w| request_uses(&w.ex.request, &value)) {
                    continue;
                }
                let name = capture_name(&input_name, used);
                let placeholder = format!("${{{name}}}");
                let users = substitute_later(tail, i + 1, &value, &placeholder);
                cur.ex.captures.push(Capture { name, from: CaptureFrom::Text, pointer: None, header: None, cookie: None, regex: Some(pattern) });
                push_scrub(scrub, ScrubEntry { raw: value, placeholder, kind: ScrubKind::Correlated { src: i, users }, response_only: false });
            }
        }
    }
}

// ---- steps 4 and 5: cookies and credentials ------------------------------------------------

/// `${secret:NAME}` with NAME uppercased and non-alphanumerics turned into `_`. The report's
/// placeholder list is read back from the finished fixture, so unused names never appear.
fn secret_text(name: &str) -> String {
    let name: String = name.to_ascii_uppercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    format!("${{secret:{name}}}")
}

fn secret_placeholders(work: &[Work]) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\$\{secret:([^}]+)\}").expect("static regex"));
    let mut names: Vec<String> = Vec::new();
    for w in work {
        let mut req = w.ex.request.clone();
        map_request_strings(&mut req, &mut |s| {
            for c in re.captures_iter(s) {
                if !names.contains(&c[1].to_string()) {
                    names.push(c[1].to_string());
                }
            }
        });
    }
    names
}

fn redact_json(v: &mut Value, scrub: &mut Vec<ScrubEntry>) {
    match v {
        Value::Object(o) => {
            for (k, c) in o.iter_mut() {
                let raw = match c {
                    Value::String(s) if !s.is_empty() && !s.contains("${") => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                };
                match raw {
                    Some(raw) if is_credential_key(k) => {
                        let placeholder = secret_text(k);
                        push_scrub(scrub, ScrubEntry::credential(&raw, &placeholder));
                        *c = Value::String(placeholder);
                    }
                    _ => redact_json(c, scrub),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|c| redact_json(c, scrub)),
        Value::String(s) => redact_urls(s, scrub),
        _ => {}
    }
}

/// Step 4: drop cookies an earlier response set; the header goes when nothing is left.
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

/// Hints for the placeholders that stand for one value rather than a whole header, so following
/// the hint for the header alone would still fail at replay.
fn value_placeholder_hints(work: &[Work]) -> Vec<UnresolvedHint> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\$\{secret:(AUTHORIZATION_TOKEN|COOKIE_[A-Z0-9_]+|[A-Z0-9_]+_PART(?:_[0-9]+)?)\}").expect("static regex"));
    let mut hints: Vec<UnresolvedHint> = Vec::new();
    for w in work {
        let mut req = w.ex.request.clone();
        map_request_strings(&mut req, &mut |s| {
            for c in re.captures_iter(s) {
                let name = c[1].to_string();
                if hints.iter().any(|h| h.exchange == w.ex.id && h.placeholder == name) {
                    continue;
                }
                let what = if name == "AUTHORIZATION_TOKEN" {
                    "the bearer token without the scheme (the part after `Bearer `)".to_string()
                } else if !name.starts_with("COOKIE_") {
                    "the recorded header text this placeholder stands for (the part no earlier Exchange produced)".to_string()
                } else {
                    format!("the value of the `{}` cookie (the part after `=`)", name.trim_start_matches("COOKIE_").to_ascii_lowercase())
                };
                hints.push(UnresolvedHint {
                    exchange: w.ex.id.clone(),
                    placeholder: name.clone(),
                    hint: format!("set RECAST_SECRET_{name} to {what}, or add {name} to .recast/secrets.local.env"),
                });
            }
        });
    }
    hints
}

fn unresolved_hint(id: &str, placeholder: &str) -> UnresolvedHint {
    UnresolvedHint {
        exchange: id.to_string(),
        placeholder: placeholder.to_string(),
        hint: format!(
            "set RECAST_SECRET_{placeholder} or add {placeholder} to .recast/secrets.local.env, or record the login that produces it"
        ),
    }
}

/// `Authorization` schemes kept in front of a placeholder (`Bearer ${accesstoken}`).
const AUTH_SCHEMES: &[&str] = &["basic", "bearer", "digest", "dpop", "hoba", "mutual", "negotiate", "ntlm", "oauth", "token"];

/// Replace the text of `value` outside its `${...}` placeholders, trimmed of non-alphanumerics at
/// each end, with `${secret:BASE}` (`BASE_2`, ... for later pieces), and scrub each replaced piece
/// elsewhere. With `keep_scheme`, a leading `Scheme ` from `AUTH_SCHEMES` stays.
fn redact_outside_placeholders(value: &str, base: &str, keep_scheme: bool, scrub: &mut Vec<ScrubEntry>) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pieces = 0;
    let mut redact = |seg: &str, at_start: bool, out: &mut String| {
        let word = seg.trim_end();
        if keep_scheme && at_start && word.len() < seg.len() && AUTH_SCHEMES.contains(&word.to_ascii_lowercase().as_str()) {
            out.push_str(seg);
            return;
        }
        let (Some(first), Some(last)) = (seg.find(char::is_alphanumeric), seg.rfind(char::is_alphanumeric)) else {
            out.push_str(seg);
            return;
        };
        let end = last + seg[last..].chars().next().map_or(1, char::len_utf8);
        pieces += 1;
        let placeholder = if pieces == 1 { secret_text(base) } else { secret_text(&format!("{base}_{pieces}")) };
        push_scrub(scrub, ScrubEntry::credential(&seg[first..end], &placeholder));
        out.push_str(&seg[..first]);
        out.push_str(&placeholder);
        out.push_str(&seg[end..]);
    };
    let mut last = 0;
    for m in placeholder_re().find_iter(value) {
        redact(&value[last..m.start()], last == 0, &mut out);
        out.push_str(m.as_str());
        last = m.end();
    }
    redact(&value[last..], last == 0, &mut out);
    out
}

/// A credential header that already holds a `${...}` substitution: every other cookie value
/// (Cookie) or every other piece of text (other headers) gets its own secret placeholder.
fn redact_partial_credential_header(name: &str, value: &mut String, scrub: &mut Vec<ScrubEntry>) {
    if name == "cookie" {
        let items: Vec<String> = value
            .split(';')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|item| match item.split_once('=') {
                Some((cookie, v)) => {
                    let cookie = cookie.trim();
                    // Like the full-header branch: only credential-named cookies and long values
                    // are scrubbed from other requests and responses (`lang=en` is not a secret).
                    let mut own = Vec::new();
                    let redacted = redact_outside_placeholders(v.trim(), &format!("COOKIE_{cookie}"), false, &mut own);
                    if is_credential_key(cookie) || v.trim().chars().count() >= MIN_CORRELATED_CHARS {
                        scrub.append(&mut own);
                    }
                    format!("{cookie}={redacted}")
                }
                None => redact_outside_placeholders(item, "COOKIE", false, scrub),
            })
            .collect();
        *value = items.join("; ");
    } else {
        let keep_scheme = name == "authorization" || name == "proxy-authorization";
        *value = redact_outside_placeholders(value, &format!("{name}_PART"), keep_scheme, scrub);
    }
}

/// Step 5: remaining credentials become `${secret:NAME}` placeholders; every replaced value goes
/// to the scrub list. Returns the unresolved `Authorization` placeholder, if any.
fn redact_credentials(ex: &mut Exchange, scrub: &mut Vec<ScrubEntry>) -> Option<String> {
    let mut unresolved = None;
    for (name, value) in ex.request.headers.iter_mut() {
        let credential_header = CREDENTIAL_HEADERS.contains(&name.as_str()) || is_credential_key(name);
        if credential_header && value.contains("${") {
            redact_partial_credential_header(name, value, scrub);
        } else if credential_header {
            let placeholder = secret_text(&name.replace('-', "_"));
            push_scrub(scrub, ScrubEntry::credential(value, &placeholder));
            if name == "authorization" {
                unresolved = Some(name.replace('-', "_").to_ascii_uppercase());
                // Replay expands just the token, not the whole header, wherever it was echoed.
                if let Some((_, token)) = value.split_once(' ') {
                    push_scrub(scrub, ScrubEntry::credential(token.trim(), &secret_text("AUTHORIZATION_TOKEN")));
                }
            }
            if name == "cookie" {
                for pair in value.split(';') {
                    if let Some((cookie, v)) = pair.trim().split_once('=') {
                        let cookie = cookie.trim();
                        // A cookie like `locale=en-US` is not a secret; only credential-named
                        // cookies and long values are scrubbed from other strings.
                        if is_credential_key(cookie) || v.chars().count() >= MIN_CORRELATED_CHARS {
                            push_scrub(scrub, ScrubEntry::credential(v, &secret_text(&format!("COOKIE_{cookie}"))));
                        }
                    }
                }
            }
            *value = placeholder;
        } else {
            redact_urls(value, scrub);
        }
    }
    for (k, v) in ex.request.query.iter_mut() {
        if is_credential_key(k) && !v.is_empty() && !v.contains("${") {
            let placeholder = secret_text(k);
            push_scrub(scrub, ScrubEntry::credential(v, &placeholder));
            *v = placeholder;
        } else {
            redact_urls(v, scrub);
        }
    }
    match &mut ex.request.body {
        Some(Body::Json(j)) => redact_json(j, scrub),
        Some(Body::Form(f)) => {
            for (k, v) in f.iter_mut() {
                if is_credential_key(k) && !v.is_empty() && !v.contains("${") {
                    let placeholder = secret_text(k);
                    push_scrub(scrub, ScrubEntry::credential(v, &placeholder));
                    *v = placeholder;
                } else {
                    redact_urls(v, scrub);
                }
            }
        }
        _ => {}
    }
    unresolved
}

/// Credential-named string leaves and credential URLs in a response: masked, and their values
/// scrubbed from every other sink.
fn collect_response_credentials(w: &mut Work, scrub: &mut Vec<ScrubEntry>) {
    let Some(json) = &w.json else { return };
    for (segments, value) in leaves_of(json) {
        let pointer = pointer_of(&segments);
        let Value::String(s) = value else { continue };
        if s.is_empty() || w.pending.iter().any(|(p, _)| *p == pointer) {
            continue;
        }
        let key = segments.last().map_or("", String::as_str);
        if is_credential_key(key) {
            push_scrub(scrub, ScrubEntry::response_credential(&s));
            // An earlier request that already held the value gets a secret placeholder.
            push_scrub(scrub, ScrubEntry::credential(&s, &secret_text(key)));
            w.pending.push((pointer, Reason::Credential));
        } else {
            let urls = url_credentials(&s);
            if !urls.is_empty() {
                for (_, raw) in urls {
                    push_scrub(scrub, ScrubEntry::response_credential(&raw));
                }
                w.pending.push((pointer, Reason::Credential));
            }
        }
    }
}

/// Mask every response string leaf that still holds a scrubbed value.
fn scrub_response_leaves(w: &mut Work, entries: &[&ScrubEntry]) {
    let Some(json) = &w.json else { return };
    for (segments, value) in leaves_of(json) {
        let Value::String(s) = value else { continue };
        let pointer = pointer_of(&segments);
        if w.pending.iter().any(|(p, _)| *p == pointer) {
            continue;
        }
        if let Some(e) = entries.iter().find(|e| e.matches(&s)) {
            let reason = match &e.kind {
                ScrubKind::Correlated { users, .. } => Reason::Reuse(users.clone()),
                ScrubKind::Credential => Reason::Credential,
            };
            w.pending.push((pointer, reason));
        }
    }
}

// ---- steps 6 and 7: expectations -----------------------------------------------------------

fn near_recording(s: &str, recorded_at: DateTime<Utc>) -> bool {
    let parsed = DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&Utc)).ok().or_else(|| {
        ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"].iter().find_map(|f| NaiveDateTime::parse_from_str(s, f).ok()).map(|n| n.and_utc())
    });
    parsed.is_some_and(|d| (d - recorded_at).num_seconds().abs() <= NEAR_RECORDING)
}

fn finish_expect(w: &mut Work, ids: &[String], text_entries: &[&ScrubEntry], recorded_at: DateTime<Utc>, report: &mut ImportReport) {
    let mut seen = BTreeSet::new();
    for (pointer, reason) in std::mem::take(&mut w.pending) {
        if !seen.insert(pointer.clone()) {
            continue;
        }
        let reason = match reason {
            Reason::Reuse(users) => {
                let ids: Vec<&str> = users.iter().filter_map(|u| ids.get(*u)).map(String::as_str).collect();
                if ids.is_empty() {
                    "Correlated value reused by a later Exchange".to_string()
                } else {
                    format!("Correlated value reused by {}", ids.join(", "))
                }
            }
            Reason::Credential => "Credential value".to_string(),
        };
        w.ex.masks.push(Mask { pointer, matcher: "type".into(), reason });
    }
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
        (Kind::Text, _) => {
            let original = String::from_utf8_lossy(&w.body).into_owned();
            let mut text = original.clone();
            scrub_string(&mut text, text_entries);
            if text == original {
                Some(ExpectBody { text: Some(text), ..ExpectBody::default() })
            } else {
                // A scrubbed text would mismatch on every replay: keep only what is stable. Text
                // scrubbed in its percent-decoded form keeps only segments the recorded body holds.
                static SPLIT: OnceLock<Regex> = OnceLock::new();
                let split = SPLIT.get_or_init(|| Regex::new(r"\$\{[^}]*\}|<masked>").expect("static regex"));
                let contains: Vec<String> = split
                    .split(&text)
                    .map(str::trim)
                    .filter(|s| s.chars().count() >= MIN_TEXT_CONTAINS_CHARS && original.contains(s))
                    .map(str::to_string)
                    .collect();
                if contains.is_empty() {
                    w.ex.weak = true;
                    report.weak.push(w.ex.id.clone());
                    None
                } else {
                    Some(ExpectBody { text_contains: contains, ..ExpectBody::default() })
                }
            }
        }
        _ => Some(ExpectBody { sha256: Some(sha256_hex(&w.body)), ..ExpectBody::default() }),
    };
    w.ex.expect.body = body;
}

// ---- the import ----------------------------------------------------------------------------

enum Pass {
    Done(Box<(ExchangeFile, ImportReport)>),
    /// Some Exchange could not be imported; run again without it.
    Restart,
}

fn run_pass(kept: &[Kept<'_>], excluded: &mut BTreeSet<usize>, dropped: &mut BTreeMap<usize, String>, opts: &ImportOptions) -> Result<Pass> {
    let mut work = Vec::new();
    for k in kept.iter().filter(|k| !excluded.contains(&k.idx)) {
        work.push(build_work(k)?);
    }

    let mut scrub: Vec<ScrubEntry> = Vec::new();
    let mut used_names = BTreeSet::new();
    correlate(&mut work, &mut used_names, &mut scrub);

    let mut jar = BTreeSet::new();
    let mut unresolved: Vec<(usize, String)> = Vec::new();
    for (i, w) in work.iter_mut().enumerate() {
        drop_jar_cookies(&mut w.ex.request.headers, &jar);
        if let Some(name) = redact_credentials(&mut w.ex, &mut scrub) {
            unresolved.push((i, name));
        }
        jar.extend(w.set_cookie_names.iter().cloned());
        collect_response_credentials(w, &mut scrub);
    }

    // Scrub every sink with every collected value.
    let response_entries = sorted_entries(&scrub, &|_| true);
    for w in work.iter_mut() {
        scrub_response_leaves(w, &response_entries);
    }
    for (i, w) in work.iter_mut().enumerate() {
        let entries = sorted_entries(&scrub, &|e| e.applies_to_request(i));
        for e in entries {
            substitute(&mut w.ex.request, &e.raw, &e.placeholder);
        }
    }

    let mut restart = false;
    for w in &work {
        if let Some((ct, text)) = &w.multipart {
            if let Some(problem) = multipart_problem(ct, text, &scrub, w.multipart_reuse) {
                dropped.insert(w.idx, format!("{} {}: {problem}", w.ex.request.method, w.ex.request.path));
                excluded.insert(w.idx);
                restart = true;
            }
        }
    }
    if restart {
        return Ok(Pass::Restart);
    }
    for w in work.iter_mut() {
        if let Some((_, text)) = w.multipart.take() {
            w.ex.request.body = Some(Body::Base64 { base64: encode_base64(text.as_bytes()), sha256: sha256_hex(text.as_bytes()) });
        }
    }

    // IDs come from the substituted path, and the slug is checked against every scrub value.
    let ids: Vec<String> = work
        .iter()
        .enumerate()
        .map(|(n, w)| format!("x{:03}-{}-{}", n + 1, w.ex.request.method.to_ascii_lowercase(), slug(&w.ex.request.path, &scrub)))
        .collect();
    for (w, id) in work.iter_mut().zip(&ids) {
        w.ex.id = id.clone();
    }

    let mut report = ImportReport::default();
    let text_entries = sorted_entries(&scrub, &|_| true);
    for w in work.iter_mut() {
        finish_expect(w, &ids, &text_entries, opts.recorded_at, &mut report);
    }
    for (i, name) in unresolved {
        report.unresolved_credentials.push(ids[i].clone());
        report.unresolved_credential_hints.push(unresolved_hint(&ids[i], &name));
    }
    report.unresolved_credential_hints.extend(value_placeholder_hints(&work));
    report.kept = work.len();
    report.placeholders = secret_placeholders(&work);
    let file = ExchangeFile { schema_version: 1, recorded_origins: opts.origins.clone(), exchanges: work.into_iter().map(|w| w.ex).collect() };
    Ok(Pass::Done(Box::new((file, report))))
}

pub fn import_har(har: &Value, opts: &ImportOptions) -> Result<(ExchangeFile, ImportReport)> {
    let entries = har.pointer("/log/entries").and_then(Value::as_array).ok_or_else(|| invalid("HAR has no log.entries array"))?;
    let origins: Vec<(&String, String)> = opts.origins.iter().map(|(k, v)| (k, normalize_origin(v))).collect();
    let (mut dropped_static, mut dropped_preflight) = (0, 0);
    let mut kept: Vec<Kept<'_>> = Vec::new();

    // Steps 1 and 2.
    for (idx, entry) in entries.iter().enumerate() {
        let Some((origin, path, url_query)) = entry.pointer("/request/url").and_then(Value::as_str).and_then(split_url) else { continue };
        let Some((key, _)) = origins.iter().find(|(_, o)| *o == origin) else { continue };
        let method = entry.pointer("/request/method").and_then(Value::as_str).unwrap_or("GET").to_ascii_uppercase();
        let preflight = method == "OPTIONS"
            && har_headers(entry.pointer("/request/headers")).iter().any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-method"));
        if !opts.include_static && is_static(&path) {
            dropped_static += 1;
            continue;
        }
        if opts.include_path.as_ref().is_some_and(|re| !re.is_match(&path)) {
            continue;
        }
        if preflight {
            dropped_preflight += 1;
            continue;
        }
        kept.push(Kept { idx, key: (*key).clone(), path, url_query, entry });
    }

    let mut excluded = BTreeSet::new();
    let mut dropped = BTreeMap::new();
    loop {
        match run_pass(&kept, &mut excluded, &mut dropped, opts)? {
            Pass::Restart => {}
            Pass::Done(done) => {
                let (file, mut report) = *done;
                report.dropped_static = dropped_static;
                report.dropped_preflight = dropped_preflight;
                report.dropped_multipart = dropped.into_values().collect();
                return Ok((file, report));
            }
        }
    }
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

/// Human output: the counts, then a warning for everything that needs the Analyst.
pub fn import_human(report: &ImportReport, out: &Path) -> String {
    let mut lines = vec![format!(
        "kept {} Exchange(s), dropped {} static and {} preflight, {} secret placeholder(s), {} unresolved credential(s)",
        report.kept,
        report.dropped_static,
        report.dropped_preflight,
        report.placeholders.len(),
        report.unresolved_credentials.len(),
    )];
    lines.push(format!("wrote {} and {}", out.display(), report_path_for(out).display()));
    lines.extend(report.dropped_multipart.iter().map(|d| format!("warning: dropped Exchange {d}")));
    lines.extend(report.weak.iter().map(|id| format!("warning: weak Exchange {id}: add `text_contains` assertions")));
    lines.extend(report.proposed_masks.iter().map(|p| format!("proposed Mask (not applied) {} {}: {}", p.exchange, p.pointer, p.reason)));
    lines.extend(report.unresolved_credential_hints.iter().map(|h| format!("warning: unresolved credential in {}: {}", h.exchange, h.hint)));
    lines.join("\n")
}
