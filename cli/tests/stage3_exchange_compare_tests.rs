use std::collections::BTreeMap;

use recast::http_parity::compare::{compare_exchange, transcript_line, ActualResponse};
use recast::http_parity::model::{load_exchange_file, Body, Exchange};
use serde_json::{json, Value};

fn ex(expect_json: Value, masks: Value) -> Exchange {
    serde_json::from_value(json!({
        "id": "x1", "request": {"method": "GET", "path": "/orders"},
        "expect": {"status": 200, "headers": {"content-type": "application/json"}, "body": {"json": expect_json}},
        "masks": masks
    })).unwrap()
}
fn resp(status: u16, body: &str) -> ActualResponse {
    ActualResponse { status, headers: BTreeMap::from([("content-type".into(), "application/json; charset=utf-8".into())]), body: body.as_bytes().to_vec() }
}

#[test]
fn json_matches_with_type_mask_and_key_order_ignored() {
    let e = ex(json!({"id": "<masked>", "total": 3.98, "qty": 2}), json!([{"pointer": "/id", "match": "type", "reason": "generated"}]));
    assert!(compare_exchange(&e, &resp(200, r#"{"qty":2,"total":3.98,"id":"9f1c"}"#)).is_empty());
}

#[test]
fn mask_on_missing_key_is_a_mismatch() {
    let e = ex(json!({"id": "<masked>"}), json!([{"pointer": "/id", "match": "type", "reason": "generated"}]));
    let m = compare_exchange(&e, &resp(200, r#"{}"#));
    assert_eq!(m[0].kind, "mask");
    assert_eq!(m[0].actual, json!("mask target missing"));
}

#[test]
fn every_matcher_reports_a_missing_target() {
    for matcher in ["type", "present", "any", "date-shaped", "regex:^a", "unordered", "approx:0.1"] {
        let e = ex(json!({"k": "<masked>"}), json!([{"pointer": "/k", "match": matcher, "reason": "r"}]));
        let m = compare_exchange(&e, &resp(200, r#"{}"#));
        assert_eq!(m[0].kind, "mask", "{matcher}");
        assert_eq!(m[0].actual, json!("mask target missing"), "{matcher}");
    }
}

#[test]
fn mask_missing_from_both_sides_is_still_a_mismatch() {
    let e = ex(json!({}), json!([{"pointer": "/id", "match": "present", "reason": "r"}]));
    let m = compare_exchange(&e, &resp(200, r#"{}"#));
    assert_eq!((m[0].kind.as_str(), m[0].location.as_str()), ("mask", "/id"));
}

#[test]
fn integers_exact_floats_approx_and_unordered_arrays() {
    let e = ex(json!({"big": 9007199254740993u64, "items": [1, 2, 3], "rate": 0.1}), json!([
        {"pointer": "/items", "match": "unordered", "reason": "query without ORDER BY"},
        {"pointer": "/rate", "match": "approx:0.001", "reason": "float rounding"}
    ]));
    assert!(compare_exchange(&e, &resp(200, r#"{"big":9007199254740993,"items":[3,1,2],"rate":0.1004}"#)).is_empty());
    assert_eq!(compare_exchange(&e, &resp(200, r#"{"big":9007199254740992,"items":[1,2,3],"rate":0.1}"#))[0].location, "/big");
}

#[test]
fn arrays_are_ordered_without_an_unordered_mask() {
    let e = ex(json!({"items": [1, 2]}), json!([]));
    assert_eq!(compare_exchange(&e, &resp(200, r#"{"items":[2,1]}"#))[0].location, "/items/0");
}

#[test]
fn regex_present_date_shaped_and_any_matchers() {
    let masks = json!([
        {"pointer": "/code", "match": "regex:^[A-Z]{3}-\\d+$", "reason": "order code"},
        {"pointer": "/opt", "match": "present", "reason": "may be null"},
        {"pointer": "/at", "match": "date-shaped", "reason": "timestamp"},
        {"pointer": "/rows/*/ts", "match": "date-shaped", "reason": "timestamp"},
        {"pointer": "/anything", "match": "any", "reason": "noisy"}
    ]);
    let e = ex(json!({"code": "<masked>", "opt": "<masked>", "at": "<masked>", "rows": [{"ts": "<masked>"}], "anything": "<masked>"}), masks);
    let ok = r#"{"code":"ABC-12","opt":null,"at":"2026-12-09T10:00:00Z","rows":[{"ts":"2026-12-09 10:00:00"}],"anything":[1,2]}"#;
    assert!(compare_exchange(&e, &resp(200, ok)).is_empty());
    let bad = r#"{"code":"abc","opt":null,"at":"yesterday","rows":[{"ts":"nope"}],"anything":1}"#;
    let locs: Vec<String> = compare_exchange(&e, &resp(200, bad)).into_iter().map(|m| m.location).collect();
    assert_eq!(locs, vec!["/at", "/code", "/rows/0/ts"]);
}

#[test]
fn invalid_json_body_is_a_mismatch_not_a_panic() {
    let e = ex(json!({"a": 1}), json!([]));
    let mut r = resp(200, "");
    r.body = vec![0xff, 0xfe, b'{'];
    let m = compare_exchange(&e, &r);
    assert_eq!((m[0].kind.as_str(), m[0].location.as_str()), ("body", "$"));
    assert_eq!(m[0].actual, json!("body not valid JSON"));
}

#[test]
fn status_header_and_html_rules() {
    let e = ex(json!({"a": 1}), json!([]));
    assert_eq!(compare_exchange(&e, &resp(500, r#"{"a":1}"#))[0].kind, "status");
    let html: Exchange = serde_json::from_value(json!({"id": "h", "request": {"method": "GET", "path": "/"},
        "expect": {"status": 200, "headers": {"content-type": "text/html"}, "body": {"text_contains": ["Checkout"]}}})).unwrap();
    let ok = ActualResponse { status: 200, headers: BTreeMap::from([("content-type".into(), "text/html".into())]), body: b"<h1>Checkout</h1>".to_vec() };
    assert!(compare_exchange(&html, &ok).is_empty());
    let bad = ActualResponse { body: b"<h1>Cart</h1>".to_vec(), ..ok };
    assert_eq!(compare_exchange(&html, &bad)[0].kind, "body");
    let wrong_type = ActualResponse { status: 200, headers: BTreeMap::from([("content-type".into(), "text/plain".into())]), body: b"x".to_vec() };
    assert_eq!(compare_exchange(&e, &wrong_type)[0].location, "header:content-type");
}

#[test]
fn text_and_binary_bodies() {
    let text: Exchange = serde_json::from_value(json!({"id": "t", "request": {"method": "GET", "path": "/"},
        "expect": {"status": 200, "body": {"text": "a\nb"}}})).unwrap();
    let r = ActualResponse { status: 200, headers: BTreeMap::new(), body: b"a\r\nb".to_vec() };
    assert!(compare_exchange(&text, &r).is_empty());
    let bin: Exchange = serde_json::from_value(json!({"id": "b", "request": {"method": "GET", "path": "/"},
        "expect": {"status": 200, "body": {"sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"}}})).unwrap();
    let r = ActualResponse { status: 200, headers: BTreeMap::new(), body: b"foo".to_vec() };
    assert!(compare_exchange(&bin, &r).is_empty());
    let r = ActualResponse { body: b"fox".to_vec(), ..r };
    assert_eq!(compare_exchange(&bin, &r)[0].kind, "body");
}

fn write_fixture(dir: &std::path::Path, name: &str, doc: Value) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, doc.to_string()).unwrap();
    p
}

#[test]
fn loader_rejects_reasonless_masks_and_bad_matchers() {
    let tmp = tempfile::TempDir::new().unwrap();
    for (i, mask) in [json!({"pointer": "/a", "match": "type", "reason": ""}), json!({"pointer": "/a", "match": "fuzzy", "reason": "r"}), json!({"pointer": "/a", "match": "regex:(", "reason": "r"}), json!({"pointer": "/a", "match": "approx:-1", "reason": "r"})].into_iter().enumerate() {
        let p = tmp.path().join(format!("e{i}.json"));
        std::fs::write(&p, json!({"schema_version": 1, "recorded_origins": {}, "exchanges": [{"id": "x", "request": {"method": "GET", "path": "/"}, "expect": {"status": 200}, "masks": [mask]}]}).to_string()).unwrap();
        assert_eq!(load_exchange_file(&p).unwrap_err().exit_code(), 2);
    }
}

#[test]
fn loader_rejects_structural_errors_and_accepts_a_valid_file() {
    let tmp = tempfile::TempDir::new().unwrap();
    let get = |id: &str, extra: Value| {
        let mut e = json!({"id": id, "request": {"method": "GET", "path": "/"}, "expect": {"status": 200}});
        for (k, v) in extra.as_object().unwrap() { e[k] = v.clone(); }
        e
    };
    let file = |v: u32, exs: Vec<Value>| json!({"schema_version": v, "recorded_origins": {"app": "http://127.0.0.1:1"}, "exchanges": exs});
    let bad = [
        file(2, vec![get("a", json!({}))]),
        file(1, vec![get("a", json!({})), get("a", json!({}))]),
        file(1, vec![get("a", json!({"captures": [{"name": "t", "from": "body"}]}))]),
        file(1, vec![get("a", json!({"captures": [{"name": "t", "from": "text", "regex": "(a)(b)"}]}))]),
        file(1, vec![get("a", json!({"captures": [{"name": "t", "from": "text", "regex": "ab"}]}))]),
        file(1, vec![get("a", json!({"expect": {"status": 200, "headers": {"content-type": "text/html; charset=utf-8"}}}))]),
    ];
    for (i, doc) in bad.into_iter().enumerate() {
        let p = write_fixture(tmp.path(), &format!("bad{i}.json"), doc);
        assert_eq!(load_exchange_file(&p).unwrap_err().exit_code(), 2, "case {i}");
    }
    let good = file(1, vec![
        get("a", json!({"captures": [{"name": "t", "from": "text", "regex": "name=\"c\" value=\"([^\"]+)\""}, {"name": "u", "from": "cookie", "cookie": "sid"}]})),
        get("h", json!({"weak": true, "expect": {"status": 200, "headers": {"content-type": "text/html"}}})),
    ]);
    let loaded = load_exchange_file(&write_fixture(tmp.path(), "good.json", good)).unwrap();
    assert_eq!(loaded.exchanges[0].origin, "app");
    assert!(loaded.exchanges[1].weak);
}

#[test]
fn base64_body_serializes_flat_like_the_spec() {
    let spec = json!({"base64": "AAEC", "sha256": "ab"});
    let body: Body = serde_json::from_value(spec.clone()).unwrap();
    assert_eq!(body, Body::Base64 { base64: "AAEC".into(), sha256: "ab".into() });
    assert_eq!(serde_json::to_value(&body).unwrap(), spec);
    for v in [json!({"json": {"a": 1}}), json!({"text": "hi"}), json!({"form": [["k", "v"]]})] {
        let b: Body = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&b).unwrap(), v);
    }
}

#[test]
fn transcript_masks_and_sorts() {
    let e = ex(json!({"id": "<masked>", "b": 1, "a": 2}), json!([{"pointer": "/id", "match": "type", "reason": "generated"}]));
    let line = transcript_line(&e, &resp(200, r#"{"b":1,"id":"zz","a":2}"#));
    assert_eq!(line["body"].to_string(), r#"{"a":2,"b":1,"id":"<masked>"}"#);
    assert_eq!(line["headers"]["content-type"], "application/json");
    assert_eq!(line["id"], "x1");
    assert_eq!(line["status"], 200);
}

#[test]
fn transcript_handles_text_and_binary_bodies() {
    let text: Exchange = serde_json::from_value(json!({"id": "t", "request": {"method": "GET", "path": "/"}, "expect": {"status": 200}})).unwrap();
    let r = ActualResponse { status: 200, headers: BTreeMap::new(), body: b"a\r\nb".to_vec() };
    assert_eq!(transcript_line(&text, &r)["body"], json!("a\nb"));
    let r = ActualResponse { status: 200, headers: BTreeMap::new(), body: vec![0xff, 0x00] };
    assert_eq!(transcript_line(&text, &r)["body"]["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn loader_rejects_a_masked_placeholder_without_a_value_mask() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mk = |masks: Value| json!({"schema_version": 1, "recorded_origins": {}, "exchanges": [{"id": "x", "request": {"method": "GET", "path": "/"},
        "expect": {"status": 200, "body": {"json": {"id": "<masked>", "rows": [{"ts": "<masked>"}]}}}, "masks": masks}]});
    for (i, masks) in [json!([]), json!([{"pointer": "/id", "match": "unordered", "reason": "r"}, {"pointer": "/rows/*/ts", "match": "type", "reason": "r"}])].into_iter().enumerate() {
        let p = write_fixture(tmp.path(), &format!("m{i}.json"), mk(masks));
        assert_eq!(load_exchange_file(&p).unwrap_err().exit_code(), 2, "case {i}");
    }
    let ok = mk(json!([{"pointer": "/id", "match": "type", "reason": "r"}, {"pointer": "/rows/*/ts", "match": "date-shaped", "reason": "r"}]));
    assert!(load_exchange_file(&write_fixture(tmp.path(), "ok.json", ok)).is_ok());
}

#[test]
fn unmasked_placeholder_is_a_mismatch_at_compare_time() {
    let e = ex(json!({"id": "<masked>"}), json!([]));
    let m = compare_exchange(&e, &resp(200, r#"{"id":null}"#));
    assert_eq!((m[0].kind.as_str(), m[0].location.as_str()), ("mask", "/id"));
    assert_eq!(m[0].actual, json!("unmasked placeholder"));
}

#[test]
fn json_expectation_answered_with_html_is_a_body_mismatch() {
    let e: Exchange = serde_json::from_value(json!({"id": "j", "request": {"method": "GET", "path": "/"},
        "expect": {"status": 200, "body": {"json": {"a": 1}}}})).unwrap();
    let r = ActualResponse { status: 200, headers: BTreeMap::from([("content-type".into(), "text/html".into())]), body: b"<h1>Oops</h1>".to_vec() };
    let m = compare_exchange(&e, &r);
    assert_eq!((m[0].kind.as_str(), m[0].location.as_str()), ("body", "$"));
    assert_eq!(m[0].actual, json!("response is not JSON"));
}

#[test]
fn type_mask_names_the_expected_and_actual_types() {
    let e = ex(json!({"id": "<masked>"}), json!([{"pointer": "/id", "match": "type", "reason": "generated"}]));
    let m = compare_exchange(&e, &resp(200, r#"{"id":7}"#));
    assert_eq!(m[0].kind, "mask");
    assert_eq!(m[0].expected, json!("type:string"));
    assert_eq!(m[0].actual, json!({"type": "number", "value": 7}));
    let n = ex(json!({"id": 5}), json!([{"pointer": "/id", "match": "type", "reason": "generated"}]));
    assert!(compare_exchange(&n, &resp(200, r#"{"id":9}"#)).is_empty());
    assert_eq!(compare_exchange(&n, &resp(200, r#"{"id":"9"}"#))[0].expected, json!("type:number"));
}

#[test]
fn approx_mask_renders_as_masked_in_transcript_while_enforcing_epsilon() {
    let e = ex(
        json!({"rate": 0.1, "label": "ok"}),
        json!([{"pointer": "/rate", "match": "approx:0.001", "reason": "float jitter"}]),
    );
    let line_a = transcript_line(&e, &resp(200, r#"{"rate":0.1,"label":"ok"}"#));
    let line_b = transcript_line(&e, &resp(200, r#"{"rate":0.1004,"label":"ok"}"#));
    assert_eq!(line_a["body"]["rate"], json!("<masked>"));
    assert_eq!(line_a, line_b);
    assert!(compare_exchange(&e, &resp(200, r#"{"rate":0.1004,"label":"ok"}"#)).is_empty());
    assert_eq!(compare_exchange(&e, &resp(200, r#"{"rate":0.2,"label":"ok"}"#))[0].location, "/rate");
}
