use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{RecastError, Result};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExchangeFile {
    pub schema_version: u32,
    #[serde(default)]
    pub recorded_origins: BTreeMap<String, String>,
    #[serde(default)]
    pub exchanges: Vec<Exchange>,
}

fn default_origin() -> String {
    "app".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exchange {
    pub id: String,
    #[serde(default = "default_origin")]
    pub origin: String,
    pub request: ExRequest,
    #[serde(default)]
    pub captures: Vec<Capture>,
    pub expect: Expect,
    #[serde(default)]
    pub masks: Vec<Mask>,
    #[serde(default)]
    pub weak: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExRequest {
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Body>,
}

/// Request body. Serialized flat as `{"json": ..}`, `{"text": ..}`, `{"form": [[k, v]]}`,
/// or `{"base64": "..", "sha256": ".."}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "BodyRepr", into = "BodyRepr")]
pub enum Body {
    Json(Value),
    Text(String),
    Form(Vec<(String, String)>),
    Base64 { base64: String, sha256: String },
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum BodyRepr {
    Json { json: Value },
    Text { text: String },
    Form { form: Vec<(String, String)> },
    Base64 { base64: String, sha256: String },
}

impl From<BodyRepr> for Body {
    fn from(r: BodyRepr) -> Self {
        match r {
            BodyRepr::Json { json } => Body::Json(json),
            BodyRepr::Text { text } => Body::Text(text),
            BodyRepr::Form { form } => Body::Form(form),
            BodyRepr::Base64 { base64, sha256 } => Body::Base64 { base64, sha256 },
        }
    }
}

impl From<Body> for BodyRepr {
    fn from(b: Body) -> Self {
        match b {
            Body::Json(json) => BodyRepr::Json { json },
            Body::Text(text) => BodyRepr::Text { text },
            Body::Form(form) => BodyRepr::Form { form },
            Body::Base64 { base64, sha256 } => BodyRepr::Base64 { base64, sha256 },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CaptureFrom {
    Body,
    Header,
    Cookie,
    Text,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Capture {
    pub name: String,
    pub from: CaptureFrom,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pointer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Expect {
    pub status: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<ExpectBody>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExpectBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mask {
    pub pointer: String,
    #[serde(rename = "match")]
    pub matcher: String,
    pub reason: String,
}

/// A parsed Mask matcher.
///
/// `Type` compares the JSON type of the actual value with the type of the recorded value.
/// An expected `"<masked>"` placeholder is a JSON string, so the actual value must be a string;
/// for non-string values the recorded value stays in the fixture and its JSON type is used.
#[derive(Debug, Clone, PartialEq)]
pub enum Matcher {
    Type,
    Present,
    Unordered,
    DateShaped,
    Any,
    Regex(String),
    Approx(f64),
}

impl Matcher {
    pub fn parse(s: &str) -> std::result::Result<Matcher, String> {
        match s {
            "type" => Ok(Matcher::Type),
            "present" => Ok(Matcher::Present),
            "unordered" => Ok(Matcher::Unordered),
            "date-shaped" => Ok(Matcher::DateShaped),
            "any" => Ok(Matcher::Any),
            _ => {
                if let Some(p) = s.strip_prefix("regex:") {
                    Regex::new(p).map_err(|e| format!("invalid regex matcher `{s}`: {e}"))?;
                    Ok(Matcher::Regex(p.to_string()))
                } else if let Some(e) = s.strip_prefix("approx:") {
                    match e.parse::<f64>() {
                        Ok(v) if v.is_finite() && v >= 0.0 => Ok(Matcher::Approx(v)),
                        _ => Err(format!("invalid approx epsilon in `{s}`")),
                    }
                } else {
                    Err(format!("unknown Mask matcher `{s}`"))
                }
            }
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Matcher::Type => "type".into(),
            Matcher::Present => "present".into(),
            Matcher::Unordered => "unordered".into(),
            Matcher::DateShaped => "date-shaped".into(),
            Matcher::Any => "any".into(),
            Matcher::Regex(p) => format!("regex:{p}"),
            Matcher::Approx(e) => format!("approx:{e}"),
        }
    }
}

/// True when `path` matches the Mask `pattern`; `*` matches one segment.
pub fn path_matches(pattern: &[String], path: &[String]) -> bool {
    pattern.len() == path.len() && pattern.iter().zip(path).all(|(p, s)| p == "*" || p == s)
}

fn find_uncovered_placeholder(v: &Value, path: &mut Vec<String>, masks: &[Vec<String>]) -> Option<String> {
    match v {
        Value::String(s) if s == "<masked>" => {
            if masks.iter().any(|m| path_matches(m, path)) {
                None
            } else {
                Some(if path.is_empty() { "$".to_string() } else { path.iter().map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1"))).collect() })
            }
        }
        Value::Object(o) => o.iter().find_map(|(k, c)| {
            path.push(k.clone());
            let r = find_uncovered_placeholder(c, path, masks);
            path.pop();
            r
        }),
        Value::Array(a) => a.iter().enumerate().find_map(|(i, c)| {
            path.push(i.to_string());
            let r = find_uncovered_placeholder(c, path, masks);
            path.pop();
            r
        }),
        _ => None,
    }
}

/// Split a JSON pointer into unescaped segments. `""` is the root.
pub fn pointer_segments(pointer: &str) -> Vec<String> {
    if pointer.is_empty() {
        return Vec::new();
    }
    pointer
        .split('/')
        .skip(1)
        .map(|s| s.replace("~1", "/").replace("~0", "~"))
        .collect()
}

fn invalid(path: &Path, message: impl std::fmt::Display) -> RecastError {
    RecastError::SchemaInvalid {
        message: format!("{}: {message}", path.display()),
    }
}

fn media_type(value: &str) -> String {
    value.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn validate_exchange(path: &Path, ex: &Exchange) -> Result<()> {
    for m in &ex.masks {
        if m.reason.trim().is_empty() {
            return Err(invalid(path, format!("Exchange `{}`: Mask at `{}` needs a non-empty reason", ex.id, m.pointer)));
        }
        if !m.pointer.is_empty() && !m.pointer.starts_with('/') {
            return Err(invalid(path, format!("Exchange `{}`: Mask pointer `{}` must start with `/`", ex.id, m.pointer)));
        }
        Matcher::parse(&m.matcher).map_err(|e| invalid(path, format!("Exchange `{}`: {e}", ex.id)))?;
    }
    for c in &ex.captures {
        let missing = |what: &str| invalid(path, format!("Exchange `{}`: capture `{}` needs `{what}`", ex.id, c.name));
        match c.from {
            CaptureFrom::Body if c.pointer.is_none() => return Err(missing("pointer")),
            CaptureFrom::Header if c.header.is_none() => return Err(missing("header")),
            CaptureFrom::Cookie if c.cookie.is_none() => return Err(missing("cookie")),
            CaptureFrom::Text => {
                let pattern = c.regex.as_deref().ok_or_else(|| missing("regex"))?;
                let re = Regex::new(pattern)
                    .map_err(|e| invalid(path, format!("Exchange `{}`: capture `{}` regex: {e}", ex.id, c.name)))?;
                if re.captures_len() != 2 {
                    return Err(invalid(path, format!("Exchange `{}`: text capture `{}` regex needs exactly one group", ex.id, c.name)));
                }
            }
            _ => {}
        }
    }
    let value_masks: Vec<Vec<String>> = ex
        .masks
        .iter()
        .filter(|m| !matches!(Matcher::parse(&m.matcher), Ok(Matcher::Unordered | Matcher::Approx(_))))
        .map(|m| pointer_segments(&m.pointer))
        .collect();
    if let Some(j) = ex.expect.body.as_ref().and_then(|b| b.json.as_ref()) {
        if let Some(loc) = find_uncovered_placeholder(j, &mut Vec::new(), &value_masks) {
            return Err(invalid(path, format!("Exchange `{}`: `<masked>` at `{loc}` has no value Mask (type, present, regex, date-shaped, any)", ex.id)));
        }
    }
    let html = ex.expect.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && media_type(v) == "text/html");
    let has_contains = ex.expect.body.as_ref().is_some_and(|b| !b.text_contains.is_empty());
    if html && !ex.weak && !has_contains {
        return Err(invalid(path, format!("Exchange `{}`: a non-weak text/html expectation needs `text_contains`", ex.id)));
    }
    Ok(())
}

pub fn load_exchange_file(path: &Path) -> Result<ExchangeFile> {
    parse_exchange_file(path, &std::fs::read_to_string(path)?)
}

/// `load_exchange_file` for text already read from `path` (named in errors only).
pub fn parse_exchange_file(path: &Path, text: &str) -> Result<ExchangeFile> {
    let file: ExchangeFile = serde_json::from_str(text).map_err(|e| invalid(path, e))?;
    if file.schema_version != 1 {
        return Err(invalid(path, format!("unsupported schema_version {}", file.schema_version)));
    }
    let mut seen = BTreeSet::new();
    for ex in &file.exchanges {
        if !seen.insert(ex.id.as_str()) {
            return Err(invalid(path, format!("duplicate Exchange id `{}`", ex.id)));
        }
        validate_exchange(path, ex)?;
    }
    Ok(file)
}
