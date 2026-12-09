//! Sequential Exchange replay: one cookie jar, captures, substitutions, and origin rewriting.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;

use super::compare::{compare_exchange, transcript_line, ActualResponse, Mismatch};
use super::model::{Body, Capture, CaptureFrom, Exchange, ExchangeFile};
use super::secrets::SecretSource;
use crate::error::{RecastError, Result};

const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ReplayOptions {
    pub origins: BTreeMap<String, String>,
    pub read_only: bool,
    pub request_timeout_secs: u64,
}

impl Default for ReplayOptions {
    fn default() -> Self {
        Self { origins: BTreeMap::new(), read_only: false, request_timeout_secs: 30 }
    }
}

#[derive(Debug, Clone)]
pub struct ExchangeResult {
    pub id: String,
    pub mismatches: Vec<Mismatch>,
    pub transport_error: Option<String>,
    /// The response with live origins mapped back to the recorded ones.
    pub actual: Option<ActualResponse>,
}

/// Transcript lines joined by `\n` plus one trailing `\n` (nothing for no lines).
/// Shared by `--emit-transcript` and the golden writers.
pub fn format_transcript(lines: &[Value]) -> String {
    if lines.is_empty() {
        return String::new();
    }
    let text: Vec<String> = lines.iter().map(Value::to_string).collect();
    format!("{}\n", text.join("\n"))
}

/// The transcript lines of the results that have a response.
pub fn transcript_lines(file: &ExchangeFile, results: &[ExchangeResult]) -> Vec<Value> {
    file.exchanges
        .iter()
        .zip(results)
        .filter_map(|(ex, r)| r.actual.as_ref().map(|a| transcript_line(ex, a)))
        .collect()
}

enum Unresolved {
    Secret(String),
    Capture(String),
}

impl Unresolved {
    fn into_error(self, exchange: &str) -> RecastError {
        let (kind, name) = match self {
            Unresolved::Secret(n) => ("secret", n),
            Unresolved::Capture(n) => ("capture", n),
        };
        RecastError::ExchangeUnresolved { message: format!("Exchange `{exchange}` uses unresolved {kind} `{name}`") }
    }
}

struct Ctx<'a> {
    captures: BTreeMap<String, String>,
    recorded: &'a BTreeMap<String, String>,
    live: &'a BTreeMap<String, String>,
    /// Every secret the fixture uses (name to value), resolved before the first request.
    secret_values: &'a BTreeMap<String, String>,
}

fn placeholder() -> &'static Regex {
    use std::sync::OnceLock;
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\{([^}]+)\}").expect("static regex"))
}

/// Replace a leading `from` origin with the `to` origin of the same key.
fn swap_origin(s: &str, from: &BTreeMap<String, String>, to: &BTreeMap<String, String>) -> String {
    for (key, old) in from {
        let Some(new) = to.get(key) else { continue };
        if let Some(rest) = s.strip_prefix(old.trim_end_matches('/')) {
            if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
                return format!("{}{}", new.trim_end_matches('/'), rest);
            }
        }
    }
    s.to_string()
}

type Resolved<T> = std::result::Result<T, Unresolved>;

impl Ctx<'_> {
    fn substitute(&self, s: &str) -> Resolved<String> {
        let mut out = String::new();
        let mut last = 0;
        for m in placeholder().captures_iter(s) {
            let whole = m.get(0).expect("whole match");
            out.push_str(&s[last..whole.start()]);
            let name = &m[1];
            let value = match name.strip_prefix("secret:") {
                Some(secret) => self.secret_values.get(secret).cloned().ok_or_else(|| Unresolved::Secret(secret.to_string()))?,
                None => self.captures.get(name).cloned().ok_or_else(|| Unresolved::Capture(name.to_string()))?,
            };
            out.push_str(&value);
            last = whole.end();
        }
        out.push_str(&s[last..]);
        Ok(out)
    }

    /// Substitute, then rewrite a leading recorded origin to the live one.
    fn resolve(&self, s: &str) -> Resolved<String> {
        Ok(swap_origin(&self.substitute(s)?, self.recorded, self.live))
    }

    fn resolve_value(&self, v: &Value) -> Resolved<Value> {
        Ok(match v {
            Value::String(s) => Value::String(self.resolve(s)?),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.resolve_value(x)).collect::<Resolved<_>>()?),
            Value::Object(o) => {
                Value::Object(o.iter().map(|(k, x)| Ok((k.clone(), self.resolve_value(x)?))).collect::<Resolved<_>>()?)
            }
            other => other.clone(),
        })
    }
}

/// Replaces secret values with `${secret:NAME}` in everything that reaches an output sink
/// (mismatches, transcripts, reports). Each secret is matched in its raw form, its Latin-1 lossy
/// form, and the encodings an echo can take: percent-encoding, JSON escapes, HTML entities, and
/// JSON-Pointer escapes. Text is scrubbed in one left-to-right pass that takes the longest needle
/// at each position and copies existing markers verbatim, so markers are never rewritten.
pub struct Scrubber {
    /// Longest needle first.
    forms: Vec<(String, String)>,
    /// Secret value to marker, for JSON number and boolean leaves.
    exact: Vec<(String, String)>,
    markers: Vec<String>,
}

fn percent_variants(v: &str) -> Vec<String> {
    fn keep_strict(b: u8) -> bool {
        b.is_ascii_alphanumeric()
    }
    fn keep_form(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_')
    }
    fn keep_unreserved(b: u8) -> bool {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
    }
    let mut out = Vec::new();
    for keep in [keep_strict as fn(u8) -> bool, keep_form, keep_unreserved] {
        for upper in [true, false] {
            for plus in [true, false] {
                out.push(
                    v.bytes()
                        .map(|b| match b {
                            b' ' if plus => "+".to_string(),
                            _ if keep(b) => (b as char).to_string(),
                            _ if upper => format!("%{b:02X}"),
                            _ => format!("%{b:02x}"),
                        })
                        .collect::<String>(),
                );
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
enum JsonEscape {
    Serde,
    NonAscii { upper: bool },
    NonAlnum { upper: bool },
}

fn json_variant(v: &str, escape_slash: bool, mode: JsonEscape) -> String {
    let unicode = |c: char, upper: bool| -> String {
        let mut units = [0u16; 2];
        c.encode_utf16(&mut units)
            .iter()
            .map(|u| if upper { format!("\\u{u:04X}") } else { format!("\\u{u:04x}") })
            .collect()
    };
    v.chars()
        .map(|c| match mode {
            _ if c == '/' && escape_slash => "\\/".to_string(),
            JsonEscape::NonAlnum { upper } if !c.is_ascii_alphanumeric() => unicode(c, upper),
            JsonEscape::NonAscii { upper } if !c.is_ascii() => unicode(c, upper),
            _ => {
                let quoted = Value::String(c.to_string()).to_string();
                quoted[1..quoted.len() - 1].to_string()
            }
        })
        .collect()
}

fn html_variants(v: &str) -> Vec<String> {
    ["&#39;", "&#x27;", "&apos;"]
        .iter()
        .map(|apos| v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', apos))
        .collect()
}

impl Scrubber {
    pub fn new(secrets: &BTreeMap<String, String>) -> Self {
        let mut forms: Vec<(String, String)> = Vec::new();
        let mut exact = Vec::new();
        let mut markers = Vec::new();
        for (name, value) in secrets.iter().filter(|(_, v)| !v.is_empty()) {
            let marker = format!("${{secret:{name}}}");
            markers.push(marker.clone());
            exact.push((value.clone(), marker.clone()));
            let mut needles = vec![value.clone(), value.replace('~', "~0").replace('/', "~1")];
            // A Latin-1 body decoded lossily shows the secret's bytes as U+FFFD.
            if value.chars().all(|c| (c as u32) < 256) {
                let latin1: Vec<u8> = value.chars().map(|c| c as u8).collect();
                needles.push(String::from_utf8_lossy(&latin1).into_owned());
            }
            needles.extend(percent_variants(value));
            needles.extend(html_variants(value));
            for slash in [false, true] {
                for mode in [
                    JsonEscape::Serde,
                    JsonEscape::NonAscii { upper: false },
                    JsonEscape::NonAscii { upper: true },
                    JsonEscape::NonAlnum { upper: false },
                    JsonEscape::NonAlnum { upper: true },
                ] {
                    needles.push(json_variant(value, slash, mode));
                }
            }
            for needle in needles.into_iter().filter(|n| !n.is_empty()) {
                if !forms.iter().any(|(existing, _)| *existing == needle) {
                    forms.push((needle, marker.clone()));
                }
            }
        }
        forms.sort_by_key(|(needle, _)| std::cmp::Reverse(needle.len()));
        Self { forms, exact, markers }
    }

    pub fn scrub_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < text.len() {
            let rest = &text[i..];
            // `forms` is longest first, so the first hit is the longest needle at this position.
            let hit = self.markers.iter().find(|m| rest.starts_with(m.as_str())).map(|m| (m.len(), m.as_str())).or_else(|| {
                self.forms.iter().find(|(needle, _)| rest.starts_with(needle.as_str())).map(|(needle, marker)| (needle.len(), marker.as_str()))
            });
            match hit {
                Some((len, replacement)) => {
                    out.push_str(replacement);
                    i += len;
                }
                None => {
                    let c = rest.chars().next().expect("non-empty rest");
                    out.push(c);
                    i += c.len_utf8();
                }
            }
        }
        out
    }

    pub fn scrub_value(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.scrub_text(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.scrub_value(x)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (self.scrub_text(k), self.scrub_value(x))).collect()),
            Value::Number(_) | Value::Bool(_) => {
                let text = v.to_string();
                match self.exact.iter().find(|(value, _)| *value == text) {
                    Some((_, marker)) => Value::String(marker.clone()),
                    None => v.clone(),
                }
            }
            Value::Null => Value::Null,
        }
    }

    fn scrub_mismatch(&self, mut m: Mismatch) -> Mismatch {
        m.location = self.scrub_text(&m.location);
        m.expected = self.scrub_value(&m.expected);
        m.actual = self.scrub_value(&m.actual);
        m
    }

    /// A response safe to transcribe and report. Hashes of non-text bodies are untouched.
    fn scrub_response(&self, actual: &ActualResponse) -> ActualResponse {
        let mut out = actual.clone();
        for v in out.headers.values_mut() {
            *v = self.scrub_text(v);
        }
        if let Ok(text) = std::str::from_utf8(&actual.body) {
            let is_json = actual.headers.get("content-type").is_some_and(|t| t.to_ascii_lowercase().contains("json"));
            let parsed = if is_json { serde_json::from_str::<Value>(text).ok() } else { None };
            let scrubbed = match parsed {
                Some(v) => {
                    let clean = self.scrub_value(&v);
                    if clean == v { None } else { Some(clean.to_string()) }
                }
                None => Some(self.scrub_text(text)).filter(|t| t != text),
            };
            if let Some(t) = scrubbed {
                out.body = t.into_bytes();
            }
        }
        out
    }
}

fn strings_of_value<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| strings_of_value(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings_of_value(x, out)),
        _ => {}
    }
}

fn request_strings(ex: &Exchange) -> Vec<&str> {
    let rq = &ex.request;
    let mut out: Vec<&str> = vec![&rq.path];
    out.extend(rq.query.iter().map(|(_, v)| v.as_str()));
    out.extend(rq.headers.values().map(String::as_str));
    match &rq.body {
        Some(Body::Json(v)) => strings_of_value(v, &mut out),
        Some(Body::Text(t)) => out.push(t),
        Some(Body::Form(pairs)) => out.extend(pairs.iter().map(|(_, v)| v.as_str())),
        _ => {}
    }
    out
}

/// Before any request: every `${name}` must be a capture declared by an earlier Exchange and every
/// `${secret:NAME}` must resolve.
fn resolve_references(file: &ExchangeFile, secrets: &dyn SecretSource) -> Result<BTreeMap<String, String>> {
    let mut declared = BTreeSet::new();
    let mut values = BTreeMap::new();
    for ex in &file.exchanges {
        for text in request_strings(ex) {
            for m in placeholder().captures_iter(text) {
                let unresolved = match m[1].strip_prefix("secret:") {
                    Some(secret) => match secrets.get(secret) {
                        Some(value) => {
                            values.insert(secret.to_string(), value);
                            None
                        }
                        None => Some(Unresolved::Secret(secret.to_string())),
                    },
                    None => (!declared.contains(&m[1])).then(|| Unresolved::Capture(m[1].to_string())),
                };
                if let Some(u) = unresolved {
                    return Err(u.into_error(&ex.id));
                }
            }
        }
        declared.extend(ex.captures.iter().map(|c| c.name.to_string()));
    }
    Ok(values)
}

/// Static fixture check, run before anything has side effects: every `${name}` is a capture
/// declared by an earlier Exchange and every `${secret:NAME}` resolves.
pub fn check_references(file: &ExchangeFile, secrets: &dyn SecretSource) -> Result<()> {
    resolve_references(file, secrets).map(|_| ())
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

pub fn is_safe_method(method: &str) -> bool {
    matches!(method.to_ascii_uppercase().as_str(), "GET" | "HEAD" | "OPTIONS")
}

fn is_url_header(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "location" | "origin" | "referer")
}

enum Sent {
    Response(ActualResponse, Vec<String>),
    Transport(String),
}

fn send(agent: &ureq::Agent, ex: &Exchange, ctx: &Ctx, base: &str) -> Resolved<Sent> {
    let rq = &ex.request;
    let path = ctx.substitute(&rq.path)?;
    let base = base.trim_end_matches('/');
    let url = if path.starts_with('/') { format!("{base}{path}") } else { format!("{base}/{path}") };
    let mut req = agent.request(&rq.method.to_ascii_uppercase(), &url);
    for (k, v) in &rq.query {
        req = req.query(k, &ctx.substitute(v)?);
    }
    let mut has_content_type = false;
    for (k, v) in &rq.headers {
        let value = if is_url_header(k) { ctx.resolve(v)? } else { ctx.substitute(v)? };
        has_content_type |= k.eq_ignore_ascii_case("content-type");
        req = req.set(k, &value);
    }
    let result = match &rq.body {
        None if is_safe_method(&rq.method) => req.call(),
        None => req.send_bytes(&[]),
        Some(Body::Json(v)) => {
            if !has_content_type {
                req = req.set("content-type", "application/json");
            }
            req.send_string(&ctx.resolve_value(v)?.to_string())
        }
        Some(Body::Text(t)) => {
            if !has_content_type {
                req = req.set("content-type", "text/plain; charset=utf-8");
            }
            req.send_string(&ctx.resolve(t)?)
        }
        Some(Body::Form(pairs)) => {
            let resolved: Vec<(String, String)> =
                pairs.iter().map(|(k, v)| Ok((k.clone(), ctx.resolve(v)?))).collect::<Resolved<_>>()?;
            let refs: Vec<(&str, &str)> = resolved.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            req.send_form(&refs)
        }
        Some(Body::Base64 { base64, .. }) => {
            let Some(bytes) = decode_base64(base64) else {
                return Ok(Sent::Transport(format!("{} {}: request body is not valid base64", rq.method, rq.path)));
            };
            if !has_content_type {
                req = req.set("content-type", "application/octet-stream");
            }
            req.send_bytes(&bytes)
        }
    };
    let resp = match result {
        Ok(r) | Err(ureq::Error::Status(_, r)) => r,
        // The message names the method, template path, and error kind only: URLs can carry secrets.
        Err(ureq::Error::Transport(t)) => {
            return Ok(Sent::Transport(format!("{} {} failed: {}", rq.method, rq.path, t.kind())));
        }
    };
    let status = resp.status();
    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    for name in resp.headers_names() {
        let values: Vec<String> = resp.all(&name).iter().map(|s| s.to_string()).collect();
        let lname = name.to_ascii_lowercase();
        if lname == "set-cookie" {
            set_cookies = values.clone();
        }
        headers.insert(lname, values.join(", "));
    }
    let mut body = Vec::new();
    if resp.into_reader().take(MAX_BODY_BYTES).read_to_end(&mut body).is_err() {
        return Ok(Sent::Transport(format!("{} {} failed: response body unreadable", rq.method, rq.path)));
    }
    Ok(Sent::Response(ActualResponse { status, headers, body }, set_cookies))
}

fn capture_location(c: &Capture) -> String {
    let detail = match c.from {
        CaptureFrom::Body => c.pointer.clone(),
        CaptureFrom::Header => c.header.clone(),
        CaptureFrom::Cookie => c.cookie.clone(),
        CaptureFrom::Text => c.regex.clone(),
    };
    detail.unwrap_or_default()
}

fn capture_value(c: &Capture, actual: &ActualResponse, set_cookies: &[String]) -> Option<String> {
    match c.from {
        CaptureFrom::Body => {
            let parsed: Value = serde_json::from_slice(&actual.body).ok()?;
            match parsed.pointer(c.pointer.as_deref()?)? {
                Value::String(s) => Some(s.clone()),
                other => Some(other.to_string()),
            }
        }
        CaptureFrom::Header => actual.headers.get(&c.header.as_deref()?.to_ascii_lowercase()).cloned(),
        CaptureFrom::Cookie => {
            let name = c.cookie.as_deref()?;
            set_cookies.iter().find_map(|line| {
                let pair = line.split(';').next()?;
                let (k, v) = pair.split_once('=')?;
                (k.trim() == name).then(|| v.trim().to_string())
            })
        }
        CaptureFrom::Text => {
            let re = Regex::new(c.regex.as_deref()?).ok()?;
            let text = String::from_utf8_lossy(&actual.body);
            re.captures(&text)?.get(1).map(|m| m.as_str().to_string())
        }
    }
}

pub fn replay(file: &ExchangeFile, opts: &ReplayOptions, secrets: &dyn SecretSource) -> Result<Vec<ExchangeResult>> {
    for ex in &file.exchanges {
        if !opts.origins.contains_key(&ex.origin) {
            return Err(RecastError::SchemaInvalid {
                message: format!("Exchange `{}` uses origin `{}` that has no base URL", ex.id, ex.origin),
            });
        }
    }
    let secret_values = resolve_references(file, secrets)?;
    let scrubber = Scrubber::new(&secret_values);
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(opts.request_timeout_secs))
        .build();
    let mut ctx = Ctx { captures: BTreeMap::new(), recorded: &file.recorded_origins, live: &opts.origins, secret_values: &secret_values };
    let mut results = Vec::new();
    for ex in &file.exchanges {
        let result = |mismatches, transport_error, actual| ExchangeResult { id: ex.id.clone(), mismatches, transport_error, actual };
        if opts.read_only && !is_safe_method(&ex.request.method) {
            let guard = Mismatch {
                exchange: ex.id.clone(),
                kind: "guard".into(),
                location: "request.method".into(),
                expected: Value::String("GET, HEAD, or OPTIONS".into()),
                actual: Value::String("mutating method blocked on unmanaged Stack".into()),
            };
            results.push(result(vec![guard], None, None));
            continue;
        }
        let sent = match send(&agent, ex, &ctx, &opts.origins[&ex.origin]) {
            Ok(s) => s,
            // Declared (checked up front) but never supplied by an earlier response: a parity failure.
            Err(Unresolved::Capture(name)) => {
                let dependency = Mismatch {
                    exchange: ex.id.clone(),
                    kind: "dependency".into(),
                    location: format!("capture:{name}"),
                    expected: Value::String(format!("capture `{name}` set by an earlier Exchange")),
                    actual: Value::String("capture missing; Exchange not sent".into()),
                };
                results.push(result(vec![dependency], None, None));
                continue;
            }
            Err(e) => return Err(e.into_error(&ex.id)),
        };
        match sent {
            Sent::Transport(message) => {
                results.push(result(Vec::new(), Some(message), None));
            }
            Sent::Response(mut actual, set_cookies) => {
                if let Some(location) = actual.headers.get_mut("location") {
                    *location = swap_origin(location, &opts.origins, &file.recorded_origins);
                }
                let mut missing = Vec::new();
                for c in &ex.captures {
                    match capture_value(c, &actual, &set_cookies) {
                        Some(v) => {
                            ctx.captures.insert(c.name.clone(), v);
                        }
                        None => {
                            ctx.captures.remove(&c.name);
                            missing.push(Mismatch {
                                exchange: ex.id.clone(),
                                kind: "capture".into(),
                                location: capture_location(c),
                                expected: Value::String(format!("value for capture `{}`", c.name)),
                                actual: Value::String("capture missing".into()),
                            });
                        }
                    }
                }
                // Compare the raw response; scrub only what leaves this function.
                let mut mismatches = compare_exchange(ex, &actual);
                mismatches.extend(missing);
                let mismatches = mismatches.into_iter().map(|m| scrubber.scrub_mismatch(m)).collect();
                results.push(result(mismatches, None, Some(scrubber.scrub_response(&actual))));
            }
        }
    }
    Ok(results)
}
