use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use super::model::{path_matches, pointer_segments, Exchange, Matcher};

const MASKED: &str = "<masked>";

#[derive(Debug, Clone, PartialEq)]
pub struct ActualResponse {
    pub status: u16,
    /// Header names lowercased.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mismatch {
    pub exchange: String,
    pub kind: String,
    pub location: String,
    pub expected: Value,
    pub actual: Value,
}

fn media_type(value: &str) -> String {
    value.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn pointer_string(path: &[String]) -> String {
    if path.is_empty() {
        return "$".to_string();
    }
    path.iter()
        .map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1")))
        .collect()
}

fn is_value_matcher(m: &Matcher) -> bool {
    !matches!(m, Matcher::Unordered | Matcher::Approx(_))
}

fn numbers_equal(e: &serde_json::Number, a: &serde_json::Number, epsilon: Option<f64>) -> bool {
    if epsilon.is_none() && (e.is_i64() || e.is_u64()) && (a.is_i64() || a.is_u64()) {
        return e.as_i64() == a.as_i64() && e.as_u64() == a.as_u64();
    }
    let (x, y) = (e.as_f64().unwrap_or(f64::NAN), a.as_f64().unwrap_or(f64::NAN));
    match epsilon {
        Some(eps) => (x - y).abs() <= eps,
        None => x == y,
    }
}

fn is_date_shaped(s: &str) -> bool {
    use std::sync::OnceLock;
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}").expect("static regex"));
    chrono::DateTime::parse_from_rfc3339(s).is_ok() || re.is_match(s)
}

struct JsonCompare<'a> {
    exchange: &'a str,
    masks: Vec<(String, Vec<String>, Matcher)>,
    out: Vec<Mismatch>,
}

impl<'a> JsonCompare<'a> {
    fn new(ex: &'a Exchange) -> Self {
        let mut out = Vec::new();
        let mut masks = Vec::new();
        for m in &ex.masks {
            match Matcher::parse(&m.matcher) {
                Ok(matcher) => masks.push((m.pointer.clone(), pointer_segments(&m.pointer), matcher)),
                Err(e) => out.push(Mismatch {
                    exchange: ex.id.clone(),
                    kind: "mask".into(),
                    location: m.pointer.clone(),
                    expected: json!(m.matcher),
                    actual: json!(e),
                }),
            }
        }
        JsonCompare { exchange: &ex.id, masks, out }
    }

    fn masks_at(&self, path: &[String]) -> Vec<&Matcher> {
        self.masks.iter().filter(|(_, p, _)| path_matches(p, path)).map(|(_, _, m)| m).collect()
    }

    fn push(&mut self, kind: &str, path: &[String], expected: Value, actual: Value) {
        self.out.push(Mismatch {
            exchange: self.exchange.to_string(),
            kind: kind.to_string(),
            location: pointer_string(path),
            expected,
            actual,
        });
    }

    fn check_mask(&mut self, matcher: &Matcher, path: &[String], exp: Option<&Value>, act: &Value) {
        if let (Matcher::Type, Some(e)) = (matcher, exp) {
            if type_name(e) != type_name(act) {
                let actual = json!({ "type": type_name(act), "value": act });
                self.push("mask", path, json!(format!("type:{}", type_name(e))), actual);
            }
            return;
        }
        let ok = match matcher {
            Matcher::Type => true,
            Matcher::Present | Matcher::Any => true,
            Matcher::Regex(p) => act.as_str().is_some_and(|s| Regex::new(p).is_ok_and(|re| re.is_match(s))),
            Matcher::DateShaped => act.as_str().is_some_and(is_date_shaped),
            Matcher::Unordered | Matcher::Approx(_) => true,
        };
        if !ok {
            self.push("mask", path, json!(matcher.describe()), act.clone());
        }
    }

    fn compare(&mut self, path: &mut Vec<String>, exp: Option<&Value>, act: Option<&Value>) {
        let masks = self.masks_at(path);
        let value_mask = masks.iter().find(|m| is_value_matcher(m)).map(|m| (*m).clone());
        let unordered = masks.iter().any(|m| matches!(m, Matcher::Unordered));
        let epsilon = masks.iter().find_map(|m| if let Matcher::Approx(e) = m { Some(*e) } else { None });

        if act.is_none() {
            if let Some(m) = masks.first() {
                self.push("mask", path, json!(m.describe()), json!("mask target missing"));
                return;
            }
        }
        if let Some(m) = value_mask {
            match act {
                None => self.push("mask", path, json!(m.describe()), json!("mask target missing")),
                Some(a) => self.check_mask(&m, path, exp, a),
            }
            return;
        }
        match (exp, act) {
            (None, None) => {}
            (Some(e), None) => self.push("body", path, e.clone(), Value::Null),
            (None, Some(a)) => self.push("body", path, Value::Null, a.clone()),
            (Some(e), Some(a)) => self.compare_present(path, e, a, unordered, epsilon),
        }
    }

    fn compare_present(&mut self, path: &mut Vec<String>, e: &Value, a: &Value, unordered: bool, epsilon: Option<f64>) {
        match (e, a) {
            (Value::String(s), _) if s == MASKED => {
                self.push("mask", path, json!(MASKED), json!("unmasked placeholder"));
            }
            (Value::Object(eo), Value::Object(ao)) => {
                let keys: BTreeSet<&String> = eo.keys().chain(ao.keys()).collect();
                for k in keys {
                    path.push(k.clone());
                    self.compare(path, eo.get(k), ao.get(k));
                    path.pop();
                }
            }
            (Value::Array(ea), Value::Array(aa)) if unordered => {
                if ea.len() != aa.len() {
                    self.push("body", path, e.clone(), a.clone());
                    return;
                }
                let mut used = vec![false; aa.len()];
                for (i, ev) in ea.iter().enumerate() {
                    let mut found = false;
                    for (j, av) in aa.iter().enumerate() {
                        if used[j] {
                            continue;
                        }
                        let before = self.out.len();
                        path.push(i.to_string());
                        self.compare(path, Some(ev), Some(av));
                        path.pop();
                        let matched = self.out.len() == before;
                        self.out.truncate(before);
                        if matched {
                            used[j] = true;
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        path.push(i.to_string());
                        self.push("body", path, ev.clone(), json!("no matching element"));
                        path.pop();
                    }
                }
            }
            (Value::Array(ea), Value::Array(aa)) => {
                for i in 0..ea.len().max(aa.len()) {
                    path.push(i.to_string());
                    self.compare(path, ea.get(i), aa.get(i));
                    path.pop();
                }
            }
            (Value::Number(en), Value::Number(an)) => {
                if !numbers_equal(en, an, epsilon) {
                    self.push("body", path, e.clone(), a.clone());
                }
            }
            _ => {
                if e != a {
                    self.push("body", path, e.clone(), a.clone());
                }
            }
        }
    }

    /// Report non-wildcard Masks whose target does not exist in the actual body.
    fn check_missing_targets(&mut self, actual: &Value) {
        let targets: Vec<(String, Vec<String>, String)> = self
            .masks
            .iter()
            .filter(|(_, segs, _)| !segs.iter().any(|s| s == "*"))
            .map(|(_, segs, m)| (pointer_string(segs), segs.clone(), m.describe()))
            .collect();
        for (location, segs, describe) in targets {
            if resolve(actual, &segs).is_none() && !self.out.iter().any(|m| m.location == location) {
                self.out.push(Mismatch {
                    exchange: self.exchange.to_string(),
                    kind: "mask".into(),
                    location,
                    expected: json!(describe),
                    actual: json!("mask target missing"),
                });
            }
        }
    }
}

fn resolve<'v>(v: &'v Value, segs: &[String]) -> Option<&'v Value> {
    let mut cur = v;
    for s in segs {
        cur = match cur {
            Value::Object(o) => o.get(s)?,
            Value::Array(a) => a.get(s.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn mismatch(ex: &Exchange, kind: &str, location: &str, expected: Value, actual: Value) -> Mismatch {
    Mismatch { exchange: ex.id.clone(), kind: kind.into(), location: location.into(), expected, actual }
}

pub fn compare_exchange(ex: &Exchange, actual: &ActualResponse) -> Vec<Mismatch> {
    let mut out = Vec::new();
    if ex.expect.status != actual.status {
        out.push(mismatch(ex, "status", "status", json!(ex.expect.status), json!(actual.status)));
    }
    for (name, want) in &ex.expect.headers {
        let lname = name.to_ascii_lowercase();
        let got = actual.headers.get(&lname);
        let equal = match got {
            None => false,
            Some(g) if lname == "content-type" => media_type(g) == media_type(want),
            Some(g) => g.trim() == want.trim(),
        };
        if !equal {
            let (expected, got) = if lname == "content-type" {
                (json!(media_type(want)), got.map_or(Value::Null, |g| json!(media_type(g))))
            } else {
                (json!(want), got.map_or(Value::Null, |g| json!(g)))
            };
            out.push(mismatch(ex, "header", &format!("header:{lname}"), expected, got));
        }
    }
    if let Some(body) = &ex.expect.body {
        out.extend(compare_body(ex, body, actual));
    }
    out
}

fn actual_media_type(actual: &ActualResponse) -> String {
    actual.headers.get("content-type").map(|v| media_type(v)).unwrap_or_default()
}

fn compare_body(ex: &Exchange, body: &super::model::ExpectBody, actual: &ActualResponse) -> Vec<Mismatch> {
    let mut out = Vec::new();
    let actual_type = actual_media_type(actual);
    let expected_html = ex.expect.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && media_type(v) == "text/html");
    let text = || normalize_newlines(&String::from_utf8_lossy(&actual.body));

    let only_html = body.json.is_none() && body.text.is_none() && body.sha256.is_none();
    if expected_html && only_html && body.text_contains.is_empty() {
        return out;
    }
    if let Some(expected_json) = &body.json {
        if !actual_type.contains("json") {
            out.push(mismatch(ex, "body", "$", expected_json.clone(), json!("response is not JSON")));
        } else {
            match serde_json::from_slice::<Value>(&actual.body) {
                Err(_) => out.push(mismatch(ex, "body", "$", expected_json.clone(), json!("body not valid JSON"))),
                Ok(parsed) => {
                    let mut cmp = JsonCompare::new(ex);
                    cmp.compare(&mut Vec::new(), Some(expected_json), Some(&parsed));
                    cmp.check_missing_targets(&parsed);
                    out.extend(cmp.out);
                }
            }
        }
    }
    if !body.text_contains.is_empty() {
        let actual_text = text();
        for needle in &body.text_contains {
            if !actual_text.contains(&normalize_newlines(needle)) {
                out.push(mismatch(ex, "body", "$", json!(needle), json!("substring missing")));
            }
        }
    } else if let Some(expected_text) = &body.text {
        let actual_text = text();
        let expected_text = normalize_newlines(expected_text);
        if expected_text != actual_text {
            out.push(mismatch(ex, "body", "$", json!(expected_text), json!(actual_text)));
        }
    }
    if let Some(expected_sha) = &body.sha256 {
        let got = sha256_hex(&actual.body);
        if !expected_sha.eq_ignore_ascii_case(&got) {
            out.push(mismatch(ex, "body", "$", json!(expected_sha), json!(got)));
        }
    }
    out
}

fn sort_keys(v: Value) -> Value {
    match v {
        Value::Object(o) => {
            let sorted: BTreeMap<String, Value> = o.into_iter().map(|(k, v)| (k, sort_keys(v))).collect();
            Value::Object(sorted.into_iter().collect::<Map<_, _>>())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sort_keys).collect()),
        other => other,
    }
}

/// Replace masked values with `<masked>` and put `unordered` arrays in a canonical order.
fn apply_masks(v: Value, path: &mut Vec<String>, masks: &[(Vec<String>, Matcher)]) -> Value {
    let at: Vec<&Matcher> = masks.iter().filter(|(p, _)| path_matches(p, path)).map(|(_, m)| m).collect();
    if at.iter().any(|m| !matches!(m, Matcher::Unordered)) {
        return json!(MASKED);
    }
    let unordered = at.iter().any(|m| matches!(m, Matcher::Unordered));
    match v {
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, child)| {
                    path.push(k.clone());
                    let r = apply_masks(child, path, masks);
                    path.pop();
                    (k, r)
                })
                .collect(),
        ),
        Value::Array(a) => {
            let mut items: Vec<Value> = a
                .into_iter()
                .enumerate()
                .map(|(i, child)| {
                    path.push(i.to_string());
                    let r = sort_keys(apply_masks(child, path, masks));
                    path.pop();
                    r
                })
                .collect();
            if unordered {
                items.sort_by_key(|x| x.to_string());
            }
            Value::Array(items)
        }
        other => other,
    }
}

pub fn transcript_line(ex: &Exchange, actual: &ActualResponse) -> Value {
    let mut headers = Map::new();
    for name in ex.expect.headers.keys() {
        let lname = name.to_ascii_lowercase();
        let value = match actual.headers.get(&lname) {
            None => Value::Null,
            Some(v) if lname == "content-type" => json!(media_type(v)),
            Some(v) => json!(v),
        };
        headers.insert(name.clone(), value);
    }

    let masks: Vec<(Vec<String>, Matcher)> = ex
        .masks
        .iter()
        .filter_map(|m| Matcher::parse(&m.matcher).ok().map(|p| (pointer_segments(&m.pointer), p)))
        .collect();
    let sha_expected = ex.expect.body.as_ref().is_some_and(|b| b.sha256.is_some() && b.json.is_none() && b.text.is_none());
    let json_body = if actual_media_type(actual).contains("json") && !sha_expected {
        serde_json::from_slice::<Value>(&actual.body).ok()
    } else {
        None
    };
    let body = match json_body {
        Some(parsed) => sort_keys(apply_masks(parsed, &mut Vec::new(), &masks)),
        None => match std::str::from_utf8(&actual.body) {
            Ok(s) if !sha_expected => json!(normalize_newlines(s)),
            _ => json!({ "sha256": sha256_hex(&actual.body) }),
        },
    };

    json!({ "id": ex.id, "status": actual.status, "headers": Value::Object(headers), "body": body })
}
