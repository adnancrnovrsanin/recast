//! Sequential Exchange replay: one cookie jar, captures, substitutions, and origin rewriting.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Duration;

use regex::{Regex, RegexBuilder};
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
/// (mismatches, transcripts, reports). One compiled regex (linear time in the text) matches every
/// secret with each of its characters in any form an echo can give it, mixed freely: raw,
/// percent-encoded (also twice), `+` for a space, JSON escapes (`\uXXXX`, `\/`, short escapes),
/// numeric and named HTML entities, and JSON-Pointer escapes. A secret made of Latin-1 characters
/// also matches its lossy UTF-8 decoding, unless that is only U+FFFD. Existing markers are the
/// first alternative and are copied verbatim, so markers are never rewritten and scrubbing is
/// idempotent.
pub struct Scrubber {
    /// Group 1 matches an existing marker; group `i + 2` matches the secret of `markers[i]`.
    pattern: Option<Regex>,
    /// Longest secret first, matching the group order.
    markers: Vec<String>,
    /// Secret value to marker, for JSON number and boolean leaves.
    exact: Vec<(String, String)>,
    /// Leading digits of each numeric secret with at least `NUMERIC_PREFIX_DIGITS` digits, to marker.
    numeric_prefixes: Vec<(String, String)>,
}

/// A JSON number leaf sharing this many leading digits with a numeric secret is replaced: an
/// integer too large for `u64` parses as `f64` and keeps only its leading digits.
const NUMERIC_PREFIX_DIGITS: usize = 10;

/// Hex digits with each letter as a two-case class.
fn hex_any_case(hex: &str) -> String {
    hex.chars()
        .map(|h| if h.is_ascii_alphabetic() { format!("[{}{}]", h.to_ascii_uppercase(), h.to_ascii_lowercase()) } else { h.to_string() })
        .collect()
}

/// The alternatives one secret character can take in an echo.
fn char_pattern(c: char) -> String {
    let mut utf8 = [0u8; 4];
    let bytes = c.encode_utf8(&mut utf8).as_bytes();
    let percent = |prefix: &str| -> String { bytes.iter().map(|b| format!("{prefix}{}", hex_any_case(&format!("{b:02X}")))).collect() };
    let mut units = [0u16; 2];
    let json_unicode: String =
        c.encode_utf16(&mut units).iter().map(|u| format!(r"\\u{}", hex_any_case(&format!("{u:04X}")))).collect();
    let code = c as u32;
    let mut alts = vec![
        regex::escape(&c.to_string()),
        percent("%"),
        percent("%25"),
        json_unicode,
        format!("&#0*{code};"),
        format!("&#[xX]0*{};", hex_any_case(&format!("{code:X}"))),
    ];
    let special: &[&str] = match c {
        ' ' => &[r"\+"],
        '/' => &[r"\\/", "~1"],
        '~' => &["~0"],
        '"' => &[r#"\\""#, "(?i:&quot;)"],
        '\\' => &[r"\\\\"],
        '&' => &["(?i:&amp;)"],
        '<' => &["(?i:&lt;)"],
        '>' => &["(?i:&gt;)"],
        '\'' => &["(?i:&apos;)"],
        '\n' => &[r"\\n"],
        '\r' => &[r"\\r"],
        '\t' => &[r"\\t"],
        '\u{8}' => &[r"\\b"],
        '\u{c}' => &[r"\\f"],
        _ => &[],
    };
    alts.extend(special.iter().map(|s| s.to_string()));
    format!("(?:{})", alts.join("|"))
}

/// Every form of one secret: per-character encodings, plus its Latin-1 lossy form when that keeps
/// at least one character other than U+FFFD (a U+FFFD-only form would label unrelated text).
fn secret_pattern(value: &str) -> String {
    let mut forms = vec![value.chars().map(char_pattern).collect::<String>()];
    if value.chars().all(|c| (c as u32) < 256) {
        let latin1: Vec<u8> = value.chars().map(|c| c as u8).collect();
        let lossy = String::from_utf8_lossy(&latin1);
        if lossy != value && lossy.chars().any(|c| c != '\u{FFFD}') {
            forms.push(regex::escape(&lossy));
        }
    }
    forms.join("|")
}

/// The digits of a numeric secret (optional `-`) without leading zeros.
fn numeric_digits(value: &str) -> Option<&str> {
    let digits = value.strip_prefix('-').unwrap_or(value);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then(|| digits.trim_start_matches('0'))
}

impl Scrubber {
    pub fn new(secrets: &BTreeMap<String, String>) -> Self {
        let mut entries: Vec<(&String, &String)> = secrets.iter().filter(|(_, v)| !v.is_empty()).collect();
        // At one position the first alternative that matches wins, so longer secrets go first.
        entries.sort_by_key(|(_, v)| std::cmp::Reverse(v.chars().count()));
        let markers: Vec<String> = entries.iter().map(|(name, _)| format!("${{secret:{name}}}")).collect();
        let exact = entries.iter().zip(&markers).map(|((_, v), m)| ((*v).clone(), m.clone())).collect();
        let numeric_prefixes = entries
            .iter()
            .zip(&markers)
            .filter_map(|((_, v), m)| numeric_digits(v).filter(|d| d.len() >= NUMERIC_PREFIX_DIGITS).map(|d| (d[..NUMERIC_PREFIX_DIGITS].to_string(), m.clone())))
            .collect();
        let pattern = (!entries.is_empty()).then(|| {
            let marker_alts: Vec<String> = markers.iter().map(|m| regex::escape(m)).collect();
            let mut groups = vec![format!("({})", marker_alts.join("|"))];
            groups.extend(entries.iter().map(|(_, v)| format!("({})", secret_pattern(v))));
            RegexBuilder::new(&groups.join("|"))
                .size_limit(1 << 30)
                .dfa_size_limit(1 << 26)
                .build()
                .expect("secret scrubber pattern is built from escaped parts")
        });
        Self { pattern, markers, exact, numeric_prefixes }
    }

    pub fn scrub_text(&self, text: &str) -> String {
        let Some(re) = &self.pattern else { return text.to_string() };
        re.replace_all(text, |caps: &regex::Captures| match (2..caps.len()).find(|&i| caps.get(i).is_some()) {
            Some(i) => self.markers[i - 2].clone(),
            // An existing marker is copied through unchanged.
            None => caps[0].to_string(),
        })
        .into_owned()
    }

    pub fn scrub_value(&self, v: &Value) -> Value {
        match v {
            Value::String(s) => Value::String(self.scrub_text(s)),
            Value::Array(a) => Value::Array(a.iter().map(|x| self.scrub_value(x)).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (self.scrub_text(k), self.scrub_value(x))).collect()),
            Value::Number(n) => {
                let text = v.to_string();
                // Rust prints an `f64` without an exponent, so its leading digits are comparable.
                let plain = match n.as_f64() {
                    Some(f) if n.is_f64() => format!("{f}"),
                    _ => text.clone(),
                };
                let digits: String = plain.chars().filter(char::is_ascii_digit).collect();
                let digits = digits.trim_start_matches('0');
                let marker = self.exact.iter().find(|(value, _)| *value == text).map(|(_, m)| m).or_else(|| {
                    self.numeric_prefixes.iter().find(|(prefix, _)| digits.starts_with(prefix.as_str())).map(|(_, m)| m)
                });
                marker.map_or_else(|| v.clone(), |m| Value::String(m.clone()))
            }
            Value::Bool(_) => {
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

/// Every `${secret:NAME}` that `secrets` cannot resolve, as (Exchange ID, NAME) in fixture order.
pub fn unresolved_secrets(file: &ExchangeFile, secrets: &dyn SecretSource) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for ex in &file.exchanges {
        for text in request_strings(ex) {
            for m in placeholder().captures_iter(text) {
                let Some(name) = m[1].strip_prefix("secret:") else { continue };
                let pair = (ex.id.clone(), name.to_string());
                if secrets.get(name).is_none() && !out.contains(&pair) {
                    out.push(pair);
                }
            }
        }
    }
    out
}

pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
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
