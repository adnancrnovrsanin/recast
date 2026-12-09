//! Volatility probe: which parts of an Exchange's response differ between two runs of the same
//! fixture against a reset `Stack`. The Analyst turns them into Masks with reasons.

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use super::compare::ActualResponse;
use super::replay::ExchangeResult;

/// One response location whose value differed between runs: a JSON pointer, `body` (a non-JSON
/// body or a differing top-level type), or `header:<lowercased name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolatileField {
    pub exchange: String,
    pub location: String,
}

fn escape_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Pointers of the leaves that differ, in key order (arrays by index). An array of another
/// length, a key present on one side only, or a changed type is reported at its own pointer.
fn diff_json(a: &Value, b: &Value, pointer: &str, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for key in keys {
                let child = format!("{pointer}/{}", escape_pointer_token(key));
                match (x.get(key), y.get(key)) {
                    (Some(l), Some(r)) => diff_json(l, r, &child, out),
                    _ => out.push(child),
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (l, r)) in x.iter().zip(y).enumerate() {
                diff_json(l, r, &format!("{pointer}/{i}"), out);
            }
        }
        _ => {
            if a != b {
                out.push(if pointer.is_empty() { "body".to_string() } else { pointer.to_string() });
            }
        }
    }
}

fn parse_json(body: &[u8]) -> Option<Value> {
    serde_json::from_slice(body).ok()
}

/// `(pointers in key order, header names sorted)` that differ between two responses.
fn diff_response(a: &ActualResponse, b: &ActualResponse) -> (Vec<String>, Vec<String>) {
    let mut pointers = Vec::new();
    match (parse_json(&a.body), parse_json(&b.body)) {
        (Some(x), Some(y)) => diff_json(&x, &y, "", &mut pointers),
        _ if a.body != b.body => pointers.push("body".to_string()),
        _ => {}
    }
    let names: BTreeSet<&String> = a.headers.keys().chain(b.headers.keys()).collect();
    let headers = names
        .into_iter()
        .filter(|name| a.headers.get(*name) != b.headers.get(*name))
        .map(|name| format!("header:{name}"))
        .collect();
    (pointers, headers)
}

/// Locations whose values differ between any later run and the first one. Per Exchange the order
/// is the JSON pointers in key order, then the headers sorted by name. An Exchange that got no
/// response in either run of a pair is skipped.
pub fn volatile_across(runs: &[&[ExchangeResult]]) -> Vec<VolatileField> {
    let Some((first, rest)) = runs.split_first() else { return Vec::new() };
    let mut fields = Vec::new();
    for base in *first {
        let Some(base_actual) = &base.actual else { continue };
        let mut pointers: Vec<String> = Vec::new();
        let mut headers: BTreeSet<String> = BTreeSet::new();
        for run in rest {
            let Some(other) = run.iter().find(|r| r.id == base.id).and_then(|r| r.actual.as_ref()) else { continue };
            let (p, h) = diff_response(base_actual, other);
            for pointer in p {
                if !pointers.contains(&pointer) {
                    pointers.push(pointer);
                }
            }
            headers.extend(h);
        }
        for location in pointers.into_iter().chain(headers) {
            fields.push(VolatileField { exchange: base.id.clone(), location });
        }
    }
    fields
}

/// Locations whose values differ between two runs of the same Exchanges.
pub fn volatile_locations(a: &[ExchangeResult], b: &[ExchangeResult]) -> Vec<VolatileField> {
    volatile_across(&[a, b])
}
