use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use recast::check_runner::{CommandOutput, CommandRequest, CommandRunner};
use recast::error::Result;
use recast::http_parity::import::{import_har, ImportOptions, ImportReport};
use recast::http_parity::model::{load_exchange_file, Body, ExchangeFile};
use recast::profile_registry::web::WebAdapter;
use recast::profile_registry::{ActionContext, ProfileAdapter};
use recast::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use recast::setup_doctor::ToolProbe;
use recast::trust_guard::Confirmation;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn fixture(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples").join(rel)
}

fn har_value() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture("har/session.har")).unwrap()).unwrap()
}

fn origins() -> BTreeMap<String, String> {
    BTreeMap::from([("app".into(), "http://127.0.0.1:41000".into()), ("api".into(), "http://127.0.0.1:41001".into())])
}

fn opts(origins: BTreeMap<String, String>) -> ImportOptions {
    ImportOptions { origins, include_static: false, include_path: None, recorded_at: "2026-12-09T10:05:00Z".parse().unwrap() }
}

fn import() -> (ExchangeFile, ImportReport) {
    import_har(&har_value(), &opts(origins())).unwrap()
}

#[test]
fn origins_static_and_preflight_filtering() {
    let (file, rep) = import();
    assert_eq!(rep.kept, 5);
    assert_eq!((rep.dropped_static, rep.dropped_preflight), (1, 1));
    assert_eq!(file.exchanges[0].origin, "api");
    assert_eq!(file.exchanges[0].id, "x001-post-login");
}

#[test]
fn correlation_cookie_jar_and_secret_placeholders() {
    let (file, rep) = import();
    let login = &file.exchanges[0];
    assert_eq!(login.captures[0].pointer.as_deref(), Some("/accessToken"));
    assert!(login.masks.iter().any(|m| m.pointer == "/accessToken" && m.reason.starts_with("Correlated value reused by x002")));
    let order = &file.exchanges[1];
    assert_eq!(order.request.headers.get("authorization").map(String::as_str), Some("Bearer ${accesstoken}"));
    assert!(!order.request.headers.contains_key("cookie"));
    assert_eq!(login.request.body, Some(Body::Json(json!({"email": "demo@shop.test", "password": "${secret:PASSWORD}"}))));
    assert!(rep.placeholders.contains(&"PASSWORD".to_string()));
    assert_eq!(rep.unresolved_credentials, vec!["x005-get-profile".to_string()]);
    let text = serde_json::to_string(&file).unwrap();
    assert!(!text.contains("external-token-xyz") && !text.contains("\"pw\""));
}

#[test]
fn csrf_text_capture_weak_html_and_proposed_masks() {
    let (file, rep) = import();
    let page = &file.exchanges[2];
    assert!(page.weak && rep.weak.contains(&page.id));
    assert_eq!(page.captures[0].regex.as_deref(), Some(r#"name="csrfmiddlewaretoken" value="([^"]+)""#));
    assert!(matches!(&file.exchanges[3].request.body, Some(Body::Form(f)) if f.contains(&("csrfmiddlewaretoken".into(), "${csrfmiddlewaretoken}".into()))));
    assert!(rep.proposed_masks.iter().any(|p| p.pointer == "/user/createdAt" && p.reason == "date-shaped value near recording time"));
    assert!(rep.proposed_masks.iter().any(|p| p.pointer == "/user/id" && p.reason == "volatile field name"));
}

#[test]
fn imported_file_round_trips_through_the_loader() {
    let (file, _) = import();
    let tmp = TempDir::new().unwrap();
    let p = tmp.path().join("exchanges.json");
    std::fs::write(&p, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert_eq!(load_exchange_file(&p).unwrap().exchanges.len(), 5);
}

#[test]
fn response_expectations_keep_only_content_type_and_mask_correlated_strings() {
    let (file, _) = import();
    let login = &file.exchanges[0];
    assert_eq!(login.expect.status, 200);
    assert_eq!(login.expect.headers.keys().collect::<Vec<_>>(), vec!["content-type"]);
    let body = login.expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!(body["accessToken"], "<masked>");
    assert_eq!(body["user"]["id"], "u-1");
    let page = &file.exchanges[2];
    assert!(page.expect.body.is_none());
    assert_eq!(page.expect.headers.get("content-type").map(String::as_str), Some("text/html; charset=utf-8"));
}

#[test]
fn placeholder_is_written_only_for_string_values_and_proposals_are_not_applied() {
    let har = json!({"log": {"entries": [{
        "startedDateTime": "2026-12-09T10:00:00Z",
        "request": {"method": "GET", "url": "http://127.0.0.1:41001/items", "headers": [], "queryString": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"mimeType": "application/json", "text": "{\"id\":7,\"nonce\":\"n-1\"}"}}
    }]}});
    let (file, rep) = import_har(&har, &opts(BTreeMap::from([("api".into(), "http://127.0.0.1:41001".into())]))).unwrap();
    let ex = &file.exchanges[0];
    assert!(ex.masks.is_empty());
    assert_eq!(ex.expect.body.as_ref().unwrap().json, Some(json!({"id": 7, "nonce": "n-1"})));
    assert!(rep.proposed_masks.iter().any(|p| p.pointer == "/id" && p.reason == "volatile field name"));
    assert!(rep.proposed_masks.iter().any(|p| p.pointer == "/nonce"));
}

#[test]
fn credential_named_query_keys_and_response_fields_are_redacted() {
    let har = json!({"log": {"entries": [{
        "startedDateTime": "2026-12-09T10:00:00Z",
        "request": {"method": "GET", "url": "http://127.0.0.1:41001/lookup?api-key=SECRETKEY&q=1", "headers": [
            {"name": "X-Api-Key", "value": "HEADERSECRET"}],
            "queryString": [{"name": "api-key", "value": "SECRETKEY"}, {"name": "q", "value": "1"}]},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {"mimeType": "application/json", "text": "{\"session_id\":\"RESPSECRET\",\"n\":1}"}}
    }]}});
    let (file, rep) = import_har(&har, &opts(BTreeMap::from([("api".into(), "http://127.0.0.1:41001".into())]))).unwrap();
    let ex = &file.exchanges[0];
    assert_eq!(ex.request.query, vec![("api-key".to_string(), "${secret:API_KEY}".to_string()), ("q".to_string(), "1".to_string())]);
    assert_eq!(ex.request.headers.get("x-api-key").map(String::as_str), Some("${secret:X_API_KEY}"));
    assert!(rep.placeholders.contains(&"API_KEY".to_string()) && rep.placeholders.contains(&"X_API_KEY".to_string()));
    let text = serde_json::to_string(&file).unwrap();
    assert!(!text.contains("SECRETKEY") && !text.contains("HEADERSECRET") && !text.contains("RESPSECRET"));
}

#[test]
fn include_static_and_include_path_filter_entries() {
    let mut o = opts(origins());
    o.include_static = true;
    let (file, rep) = import_har(&har_value(), &o).unwrap();
    assert_eq!((rep.kept, rep.dropped_static), (6, 0));
    assert_eq!(file.exchanges[0].id, "x001-get-main-js");

    let mut o = opts(origins());
    o.include_path = Some(regex::Regex::new("^/auth/").unwrap());
    let (file, rep) = import_har(&har_value(), &o).unwrap();
    assert_eq!(rep.kept, 1);
    assert_eq!(file.exchanges[0].id, "x001-post-login");
}

fn files_origins() -> BTreeMap<String, String> {
    let mut o = origins();
    o.insert("files".into(), "http://127.0.0.1:41002".into());
    o
}

#[test]
fn small_multipart_is_kept_as_base64_with_sha256() {
    let (file, rep) = import_har(&har_value(), &opts(files_origins())).unwrap();
    assert_eq!(rep.kept, 6);
    assert!(rep.dropped_multipart.is_empty());
    let up = file.exchanges.iter().find(|e| e.origin == "files").unwrap();
    let raw = "--XBOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XBOUNDARY--\r\n";
    match up.request.body.as_ref().unwrap() {
        Body::Base64 { base64, sha256 } => {
            assert!(base64.starts_with("LS1YQk9VTkRB"));
            assert_eq!(base64.len(), 4 * raw.len().div_ceil(3));
            assert_eq!(sha256, &hex::encode(Sha256::digest(raw.as_bytes())));
        }
        other => panic!("expected base64 body, got {other:?}"),
    }
    assert_eq!(up.request.headers.get("content-type").map(String::as_str), Some("multipart/form-data; boundary=XBOUNDARY"));
}

#[test]
fn multipart_part_over_one_mib_is_dropped_and_listed() {
    let mut har = har_value();
    let entries = har["log"]["entries"].as_array_mut().unwrap();
    let mut big = entries.last().unwrap().clone();
    let payload = "x".repeat(1_048_577);
    big["request"]["postData"]["text"] = Value::String(format!(
        "--XBOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n\r\n{payload}\r\n--XBOUNDARY--\r\n"
    ));
    entries.push(big);
    let (file, rep) = import_har(&har, &opts(files_origins())).unwrap();
    assert_eq!(rep.kept, 6);
    assert_eq!(rep.dropped_multipart, vec!["POST /upload: a part is larger than 1 MiB".to_string()]);
    assert_eq!(file.exchanges.iter().filter(|e| e.origin == "files").count(), 1);
}

fn run_recast(ws: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast")).current_dir(ws).args(args).output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn import_har_command_writes_exchanges_and_a_report_next_to_them() {
    let tmp = TempDir::new().unwrap();
    let har = fixture("har/session.har");
    let out = tmp.path().join("fx/exchanges.json");
    let (code, stdout, stderr) = run_recast(
        tmp.path(),
        &[
            "http", "import-har", "--har", har.to_str().unwrap(), "--origin", "app=http://127.0.0.1:41000",
            "--origin", "api=http://127.0.0.1:41001", "--out", out.to_str().unwrap(), "--json",
        ],
    );
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(load_exchange_file(&out).unwrap().exchanges.len(), 5);
    let report: Value = serde_json::from_str(&std::fs::read_to_string(tmp.path().join("fx/exchanges.report.json")).unwrap()).unwrap();
    assert_eq!(report["kept"], 5);
    assert_eq!(report["unresolved_credentials"], json!(["x005-get-profile"]));
    assert!(!stdout.contains("external-token-xyz"));
}

#[test]
fn import_har_command_rejects_a_malformed_origin() {
    let tmp = TempDir::new().unwrap();
    let har = fixture("har/session.har");
    let out = tmp.path().join("exchanges.json");
    let (code, _, _) = run_recast(tmp.path(), &["http", "import-har", "--har", har.to_str().unwrap(), "--origin", "nourl", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(!out.exists());
}

struct NoRea;
impl ToolProbe for NoRea {
    fn which(&self, _: &str) -> Option<PathBuf> {
        None
    }
    fn version_output(&self, _: &str, _: &[&str]) -> Option<String> {
        None
    }
    fn platform(&self) -> &str {
        "windows"
    }
}
struct NeverRuns;
impl CommandRunner for NeverRuns {
    fn run(&self, _: &CommandRequest) -> Result<CommandOutput> {
        panic!("no command should run")
    }
}

#[test]
fn web_adapter_registers_har_actions() {
    let adapter = WebAdapter;
    assert!(adapter.supported_actions().contains(&"har_to_exchanges"));
    assert!(adapter.supported_actions().contains(&"rea_har_inspect"));

    let tmp = TempDir::new().unwrap();
    let project = ProjectConfig::new(ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::SandboxOnly, "web", "web", "web", "http://127.0.0.1:3000");
    let vault = tmp.path().join(".recast/vault");
    let (probe, runner) = (NoRea, NeverRuns);
    let ctx = ActionContext {
        project: &project,
        workspace_root: tmp.path(),
        vault_dir: &vault,
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };
    let params = json!({
        "har": fixture("har/session.har").to_string_lossy(),
        "origins": {"app": "http://127.0.0.1:41000", "api": "http://127.0.0.1:41001"},
        "out": "fx/exchanges.json",
    });
    let out = adapter.execute("har_to_exchanges", params, &ctx).unwrap();
    assert_eq!(out["kept"], 5);
    assert_eq!(load_exchange_file(&tmp.path().join("fx/exchanges.json")).unwrap().exchanges.len(), 5);
    assert!(tmp.path().join("fx/exchanges.report.json").is_file());

    // `rea_har_inspect` reaches the rea runner: with no `rea` on PATH it fails as a tool error.
    let err = adapter.execute("rea_har_inspect", json!({"har": "capture.har"}), &ctx).unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("rea"), "{err}");
}

// ---- fix round 1: scrub every replaced value, wider credential detection, correlation scope ----

fn api_only() -> BTreeMap<String, String> {
    BTreeMap::from([("api".into(), "http://127.0.0.1:41001".into())])
}

fn har_entry(method: &str, path_and_query: &str, headers: Value, post: Option<(&str, &str)>, status: u16, resp_ct: &str, resp_text: &str) -> Value {
    let mut request = json!({
        "method": method,
        "url": format!("http://127.0.0.1:41001{path_and_query}"),
        "headers": headers,
        "queryString": [],
    });
    if let Some((mime, text)) = post {
        request["postData"] = json!({"mimeType": mime, "text": text});
    }
    json!({
        "startedDateTime": "2026-12-09T10:00:00Z",
        "request": request,
        "response": {"status": status, "headers": [{"name": "Content-Type", "value": resp_ct}], "content": {"mimeType": resp_ct, "text": resp_text}},
    })
}

fn import_entries(entries: Vec<Value>) -> (ExchangeFile, ImportReport) {
    import_har(&json!({"log": {"entries": entries}}), &opts(api_only())).unwrap()
}

fn assert_absent(file: &ExchangeFile, rep: &ImportReport, needles: &[&str]) {
    let text = format!("{}{}", serde_json::to_string(file).unwrap(), serde_json::to_string(rep).unwrap());
    for n in needles {
        assert!(!text.contains(n), "`{n}` leaked into the output: {text}");
    }
}

#[test]
fn replaced_values_are_scrubbed_from_every_sink() {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let form = json!([{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}]);
    let (file, rep) = import_entries(vec![
        har_entry(
            "POST", "/signup", ct, Some(("application/json", r#"{"password":"hunter2-secret"}"#)), 200, "application/json",
            r#"{"echo":"hunter2-secret","accessToken":"tok-AAAAAAAAAAAAAAAA","again":"tok-AAAAAAAAAAAAAAAA"}"#,
        ),
        har_entry(
            "GET", "/me", json!([{"name": "Authorization", "value": "Bearer tok-AAAAAAAAAAAAAAAA"}]), None, 200, "application/json",
            r#"{"auth":"Bearer tok-AAAAAAAAAAAAAAAA","note":"pw is hunter2-secret"}"#,
        ),
        har_entry("GET", "/whoami", json!([{"name": "Authorization", "value": "Bearer external-bearer-zzz"}]), None, 200, "text/plain", "you are external-bearer-zzz"),
        har_entry(
            "POST", "/confirm", form, Some(("application/x-www-form-urlencoded", "password_confirmation=hunter2-secret&qty=2")), 200, "text/xml",
            "<r>hunter2-secret</r>",
        ),
    ]);
    assert_absent(&file, &rep, &["hunter2-secret", "tok-AAAAAAAAAAAAAAAA", "external-bearer-zzz"]);
    let signup = &file.exchanges[0];
    let body = signup.expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!((body["echo"].as_str(), body["again"].as_str(), body["accessToken"].as_str()), (Some("<masked>"), Some("<masked>"), Some("<masked>")));
    assert!(signup.masks.iter().any(|m| m.pointer == "/echo" && m.reason == "Credential value"));
    // A short secret inside a longer response leaf masks the whole leaf.
    let me = &file.exchanges[1];
    assert_eq!(me.expect.body.as_ref().unwrap().json.as_ref().unwrap()["note"], "<masked>");
    assert!(me.masks.iter().any(|m| m.pointer == "/note" && m.reason == "Credential value"));
    assert!(signup.masks.iter().any(|m| m.pointer == "/again" && m.reason.starts_with("Correlated value reused by x002")));
    assert!(matches!(&file.exchanges[3].request.body, Some(Body::Form(f)) if f.contains(&("password_confirmation".into(), "${secret:PASSWORD}".into()))));
    // Scrubbed text with no stable segment of 8+ characters is weak, never a literal `text`.
    for i in [2, 3] {
        assert!(file.exchanges[i].weak && file.exchanges[i].expect.body.is_none() && rep.weak.contains(&file.exchanges[i].id));
    }
}

#[test]
fn camel_case_credential_keys_and_x_token_headers_are_redacted() {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let (file, rep) = import_entries(vec![
        har_entry(
            "POST", "/auth", ct, None, 200, "application/json",
            r#"{"accessToken":"tok-REUSED-0123456789","refreshToken":"refresh-NEVERREUSED-77","idToken":"idt-NEVER-88","user":"u"}"#,
        ),
        har_entry(
            "POST", "/use", json!([{"name": "Content-Type", "value": "application/json"}, {"name": "X-Auth-Token", "value": "xauth-9999"}, {"name": "X-Access-Token", "value": "xacc-8888"}]),
            Some(("application/json", r#"{"t":"tok-REUSED-0123456789","clientSecret":"cs-123456","currentPassword":"cp-654321"}"#)), 200, "application/json", "{}",
        ),
    ]);
    assert_absent(&file, &rep, &["refresh-NEVERREUSED-77", "idt-NEVER-88", "xauth-9999", "xacc-8888", "cs-123456", "cp-654321"]);
    let headers = &file.exchanges[1].request.headers;
    assert_eq!(headers.get("x-auth-token").map(String::as_str), Some("${secret:X_AUTH_TOKEN}"));
    assert_eq!(headers.get("x-access-token").map(String::as_str), Some("${secret:X_ACCESS_TOKEN}"));
    assert!(rep.placeholders.contains(&"CLIENTSECRET".to_string()) && rep.placeholders.contains(&"CURRENTPASSWORD".to_string()));
    assert!(file.exchanges[0].masks.iter().any(|m| m.pointer == "/refreshToken" && m.reason == "Credential value"));
}

#[test]
fn json_under_a_non_json_content_type_is_redacted_and_correlated() {
    let plain = json!([{"name": "Content-Type", "value": "text/plain;charset=UTF-8"}]);
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", plain.clone(), Some(("text/plain;charset=UTF-8", r#"{"password":"plain-pass-123"}"#)), 200, "text/plain", r#"{"sessionKey":"key-0123456789ABCDEF"}"#),
        har_entry("POST", "/next", plain, Some(("text/plain;charset=UTF-8", r#"{"k":"key-0123456789ABCDEF"}"#)), 200, "text/plain", "ok"),
    ]);
    assert_absent(&file, &rep, &["plain-pass-123", "key-0123456789ABCDEF"]);
    assert_eq!(file.exchanges[0].request.body, Some(Body::Json(json!({"password": "${secret:PASSWORD}"}))));
    assert_eq!(file.exchanges[0].captures[0].pointer.as_deref(), Some("/sessionKey"));
    assert_eq!(file.exchanges[1].request.body, Some(Body::Json(json!({"k": "${sessionkey}"}))));
}

fn multipart_text(field: &str, value: &str) -> String {
    format!("--B\r\nContent-Disposition: form-data; name=\"{field}\"\r\n\r\n{value}\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n--B--\r\n")
}

#[test]
fn multipart_with_a_credential_field_is_dropped_with_a_reason() {
    let mp = json!([{"name": "Content-Type", "value": "multipart/form-data; boundary=B"}]);
    let mime = "multipart/form-data; boundary=B";
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", mp.clone(), Some((mime, &multipart_text("password", "mp-secret-123"))), 200, "application/json", "{}"),
        har_entry("POST", "/upload", mp.clone(), Some((mime, &multipart_text("_token", "csrf-abcdef"))), 200, "application/json", "{}"),
        har_entry("POST", "/plain", mp, Some((mime, &multipart_text("title", "hello"))), 200, "application/json", "{}"),
    ]);
    assert_eq!(rep.kept, 1);
    assert_eq!(file.exchanges.len(), 1);
    assert_eq!(file.exchanges[0].id, "x001-post-plain");
    assert_eq!(
        rep.dropped_multipart,
        vec!["POST /login: field `password` is a credential".to_string(), "POST /upload: field `_token` is a credential".to_string()]
    );
    assert_absent(&file, &rep, &["mp-secret-123", "csrf-abcdef"]);
}

#[test]
fn multipart_holding_a_known_secret_is_dropped() {
    let mp = json!([{"name": "Content-Type", "value": "multipart/form-data; boundary=B"}]);
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), Some(("application/json", r#"{"password":"known-secret-1"}"#)), 200, "application/json", "{}"),
        har_entry("POST", "/upload", mp, Some(("multipart/form-data; boundary=B", &multipart_text("note", "known-secret-1"))), 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges.len(), 1);
    assert_eq!(rep.dropped_multipart, vec!["POST /upload: a part holds a value replaced elsewhere in the import".to_string()]);
    assert_absent(&file, &rep, &["known-secret-1"]);
}

#[test]
fn correlation_reaches_paths_and_ids_never_carry_a_token() {
    let uuid = "123e4567-e89b-12d3-a456-426614174000";
    let reset = "RESETTOKEN0123456789";
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/orders", json!([]), None, 201, "application/json", &format!(r#"{{"orderId":"{uuid}"}}"#)),
        har_entry("GET", &format!("/orders/{uuid}"), json!([]), None, 200, "application/json", "{}"),
        har_entry("POST", "/forgot", json!([]), None, 200, "application/json", &format!(r#"{{"resetCode":"{reset}"}}"#)),
        har_entry("GET", &format!("/reset/{reset}"), json!([]), None, 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges[1].request.path, "/orders/${orderid}");
    assert_eq!(file.exchanges[3].request.path, "/reset/${resetcode}");
    assert_eq!(file.exchanges[3].id, "x004-get-resetcode");
    assert!(file.exchanges[0].masks.iter().any(|m| m.pointer == "/orderId" && m.reason == "Correlated value reused by x002-get-orderid"));
    assert_absent(&file, &rep, &[uuid, reset]);
}

#[test]
fn credential_urls_in_headers_and_json_leaves_are_redacted() {
    let (file, rep) = import_entries(vec![har_entry(
        "POST", "/cb",
        json!([{"name": "Content-Type", "value": "application/json"}, {"name": "Referer", "value": "http://127.0.0.1:41000/reset-password?token=XYZXYZ99&lang=en"}]),
        Some(("application/json", r#"{"redirect":"https://app.test/cb?access_token=ABCDEF123456&state=1"}"#)), 200, "application/json",
        r#"{"next":"https://app.test/cb?access_token=ABCDEF123456"}"#,
    )]);
    let ex = &file.exchanges[0];
    assert_eq!(ex.request.headers.get("referer").map(String::as_str), Some("http://127.0.0.1:41000/reset-password?token=${secret:TOKEN}&lang=en"));
    assert_eq!(ex.request.body, Some(Body::Json(json!({"redirect": "https://app.test/cb?access_token=${secret:ACCESS_TOKEN}&state=1"}))));
    assert!(ex.masks.iter().any(|m| m.pointer == "/next" && m.reason == "Credential value"));
    assert_absent(&file, &rep, &["XYZXYZ99", "ABCDEF123456"]);
}

#[test]
fn unresolved_credentials_carry_a_hint() {
    let (_, rep) = import();
    assert_eq!(rep.unresolved_credential_hints.len(), 1);
    let h = &rep.unresolved_credential_hints[0];
    assert_eq!(h.exchange, "x005-get-profile");
    assert!(h.hint.contains("RECAST_SECRET_AUTHORIZATION") && h.hint.contains(".recast/secrets.local.env") && h.hint.contains("record the login"));
}

#[test]
fn human_output_lists_warnings() {
    let tmp = TempDir::new().unwrap();
    let har = fixture("har/session.har");
    let out = tmp.path().join("exchanges.json");
    let (code, stdout, stderr) = run_recast(
        tmp.path(),
        &[
            "http", "import-har", "--har", har.to_str().unwrap(), "--origin", "app=http://127.0.0.1:41000", "--origin", "api=http://127.0.0.1:41001",
            "--out", out.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.contains("kept 5 Exchange(s)"), "{stdout}");
    assert!(stdout.contains("warning: weak Exchange x003-get-checkout"), "{stdout}");
    assert!(stdout.contains("proposed Mask (not applied) x001-post-login /user/id"), "{stdout}");
    assert!(stdout.contains("warning: unresolved credential in x005-get-profile") && stdout.contains("RECAST_SECRET_AUTHORIZATION"), "{stdout}");
    assert!(!stdout.contains("external-token-xyz"));

    let mp = tmp.path().join("mp.har");
    let mime = "multipart/form-data; boundary=B";
    let har = json!({"log": {"entries": [har_entry("POST", "/login", json!([]), Some((mime, &multipart_text("password", "mp-secret-123"))), 200, "application/json", "{}")]}});
    std::fs::write(&mp, har.to_string()).unwrap();
    let (code, stdout, _) = run_recast(tmp.path(), &["http", "import-har", "--har", mp.to_str().unwrap(), "--origin", "api=http://127.0.0.1:41001", "--out", out.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("warning: dropped Exchange POST /login: field `password` is a credential"), "{stdout}");
}

// ---- fix round 2 ----

const MP: &str = "multipart/form-data; boundary=B";

fn mp_headers() -> Value {
    json!([{"name": "Content-Type", "value": MP}])
}

#[test]
fn multipart_part_holding_a_response_side_secret_is_dropped() {
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), None, 200, "application/json", r#"{"accessToken":"tok-LONGLONGLONG-0123456789"}"#),
        har_entry("POST", "/upload", mp_headers(), Some((MP, &multipart_text("auth", "tok-LONGLONGLONG-0123456789"))), 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges.len(), 1);
    assert_eq!(rep.dropped_multipart.len(), 1);
    assert_absent(&file, &rep, &["tok-LONGLONGLONG-0123456789"]);
}

#[test]
fn multipart_reusing_a_csrf_or_response_value_is_dropped_and_short_values_match_as_substrings() {
    let html = r#"<form><input type="hidden" name="csrfmiddlewaretoken" value="csrfVALUE1234567890"></form>"#;
    let page = json!({
        "startedDateTime": "2026-12-09T10:00:00Z",
        "request": {"method": "GET", "url": "http://127.0.0.1:41001/form", "headers": [], "queryString": []},
        "response": {"status": 200, "headers": [{"name": "Content-Type", "value": "text/html"}], "content": {"mimeType": "text/html", "text": html}},
    });
    let (file, rep) = import_entries(vec![
        page,
        har_entry("POST", "/up", mp_headers(), Some((MP, &multipart_text("note", "csrfVALUE1234567890"))), 200, "application/json", "{}"),
        har_entry("POST", "/set", json!([]), Some(("application/json", r#"{"password":"ab"}"#)), 200, "application/json", "{}"),
        har_entry("POST", "/up2", mp_headers(), Some((MP, &multipart_text("note", "xx ab yy"))), 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges.len(), 2);
    assert_eq!(
        rep.dropped_multipart,
        vec![
            "POST /up: multipart part reuses a recorded value; correlation inside multipart is not supported".to_string(),
            "POST /up2: a part holds a value replaced elsewhere in the import".to_string(),
        ]
    );
    assert_absent(&file, &rep, &["csrfVALUE1234567890"]);
}

#[test]
fn short_credential_leaves_become_captures_and_earlier_requests_get_secret_placeholders() {
    let (file, rep) = import_entries(vec![
        har_entry("GET", "/early", json!([{"name": "X-Seen", "value": "st-12345678"}]), None, 200, "application/json", "{}"),
        har_entry("POST", "/login", json!([]), None, 200, "application/json", r#"{"sessionToken":"st-12345678"}"#),
        har_entry("GET", "/me", json!([{"name": "X-Session", "value": "st-12345678"}]), None, 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges[1].captures[0].name, "sessiontoken");
    assert_eq!(file.exchanges[2].request.headers.get("x-session").map(String::as_str), Some("${sessiontoken}"));
    assert_eq!(file.exchanges[0].request.headers.get("x-seen").map(String::as_str), Some("${secret:SESSIONTOKEN}"));
    assert!(rep.placeholders.contains(&"SESSIONTOKEN".to_string()));
    assert_absent(&file, &rep, &["st-12345678"]);
}

#[test]
fn cookie_values_and_bearer_tokens_get_their_own_placeholders() {
    let (file, rep) = import_entries(vec![
        har_entry(
            "GET", "/search", json!([{"name": "Cookie", "value": "locale=en-US; sid=sessionvalue99"}, {"name": "Accept-Language", "value": "en-US,en;q=0.9"}, {"name": "X-Echo", "value": "sessionvalue99"}]),
            None, 200, "application/json", "{}",
        ),
        har_entry("GET", "/tokens/ext-token-abcdef", json!([{"name": "Authorization", "value": "Bearer ext-token-abcdef"}]), None, 200, "application/json", "{}"),
    ]);
    let h = &file.exchanges[0].request.headers;
    assert_eq!(h.get("cookie").map(String::as_str), Some("${secret:COOKIE}"));
    assert_eq!(h.get("accept-language").map(String::as_str), Some("en-US,en;q=0.9"));
    assert_eq!(h.get("x-echo").map(String::as_str), Some("${secret:COOKIE_SID}"));
    assert_eq!(file.exchanges[1].request.path, "/tokens/${secret:AUTHORIZATION_TOKEN}");
    assert_eq!(file.exchanges[1].request.headers.get("authorization").map(String::as_str), Some("${secret:AUTHORIZATION}"));
    for name in ["COOKIE", "COOKIE_SID", "AUTHORIZATION", "AUTHORIZATION_TOKEN"] {
        assert!(rep.placeholders.contains(&name.to_string()), "{name} missing from {:?}", rep.placeholders);
    }
    assert!(!rep.placeholders.contains(&"COOKIE_LOCALE".to_string()));
}

#[test]
fn scrubbed_text_expectations_become_text_contains_or_weak() {
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), Some(("application/json", r#"{"password":"hunter2-secret"}"#)), 200, "text/plain", "welcome back, hunter2-secret, enjoy your stay"),
        har_entry("POST", "/login2", json!([]), Some(("application/json", r#"{"password":"hunter2-secret"}"#)), 200, "text/plain", "hi hunter2-secret"),
        har_entry("GET", "/plain", json!([]), None, 200, "text/plain", "nothing replaced here"),
    ]);
    let first = &file.exchanges[0];
    let body = first.expect.body.as_ref().unwrap();
    assert!(body.text.is_none());
    assert_eq!(body.text_contains, vec!["welcome back,".to_string(), ", enjoy your stay".to_string()]);
    assert!(!first.weak);
    let second = &file.exchanges[1];
    assert!(second.weak && second.expect.body.is_none() && rep.weak.contains(&second.id));
    assert_eq!(file.exchanges[2].expect.body.as_ref().unwrap().text.as_deref(), Some("nothing replaced here"));
}

// ---- fix round 3 ----

#[test]
fn short_values_match_as_bounded_occurrences_never_inside_longer_words() {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let form = json!([{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}]);
    let (file, _) = import_entries(vec![
        har_entry(
            "GET", "/config", json!([]), None, 200, "application/json",
            r#"{"api_key":"test","user":{"password":"none"},"label":"the test run","other":"latest contest"}"#,
        ),
        har_entry("GET", "/tests/latest?q=test&tag=contest&p=tests", json!([]), None, 200, "application/json", "{}"),
        har_entry(
            "POST", "/nonexistent", ct, Some(("application/json", r#"{"note":"latest, none of these","name":"contest","word":"test"}"#)), 200,
            "text/plain", "a contest, test and none of it",
        ),
        har_entry("GET", "/items", json!([{"name": "X-Flag", "value": "test"}, {"name": "X-List", "value": "a; test, b"}]), None, 200, "application/json", "{}"),
        har_entry(
            "POST", "/form", form, Some(("application/x-www-form-urlencoded", "word=test&other=contest&phrase=none+of+these&f=tests")), 200,
            "application/json", "{}",
        ),
    ]);
    // Inside a longer alphanumeric run a short value never matches.
    assert_eq!(file.exchanges[1].request.path, "/tests/latest");
    assert_eq!(file.exchanges[2].request.path, "/nonexistent");
    // The ID guard is stricter than the request rule: a slug part containing a scrubbed value
    // (`latest` holds `test`) becomes `redacted`.
    assert_eq!(file.exchanges[1].id, "x002-get-redacted");
    let pairs = |v: &[(&str, &str)]| v.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
    assert_eq!(file.exchanges[1].request.query, pairs(&[("q", "${api_key}"), ("tag", "contest"), ("p", "tests")]));
    // Bounded by non-alphanumerics it matches anywhere; the common word `none` replays as itself.
    assert_eq!(
        file.exchanges[2].request.body,
        Some(Body::Json(json!({"note": "latest, ${password} of these", "name": "contest", "word": "${api_key}"})))
    );
    assert_eq!(file.exchanges[3].request.headers.get("x-flag").map(String::as_str), Some("${api_key}"));
    assert_eq!(file.exchanges[3].request.headers.get("x-list").map(String::as_str), Some("a; ${api_key}, b"));
    assert_eq!(
        file.exchanges[4].request.body,
        Some(Body::Form(pairs(&[("word", "${api_key}"), ("other", "contest"), ("phrase", "${password} of these"), ("f", "tests")])))
    );
    // Response side: a leaf holding a bounded occurrence is masked whole; `contest` alone is not.
    let body = file.exchanges[0].expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!(
        (body["api_key"].as_str(), body["user"]["password"].as_str(), body["label"].as_str(), body["other"].as_str()),
        (Some("<masked>"), Some("<masked>"), Some("<masked>"), Some("latest contest"))
    );
    assert!(file.exchanges[0].masks.iter().any(|m| m.pointer == "/label" && m.matcher == "type"));
    let text = file.exchanges[2].expect.body.as_ref().unwrap();
    assert!(text.text.is_none() && text.text_contains.iter().any(|t| t.contains("a contest,")), "{text:?}");
}

#[test]
fn value_placeholders_get_their_own_hints() {
    let (_, rep) = import_entries(vec![
        har_entry(
            "GET", "/tokens/ext-token-abcdef", json!([{"name": "Authorization", "value": "Bearer ext-token-abcdef"}, {"name": "Cookie", "value": "sid=sessionvalue99"}, {"name": "X-Echo", "value": "sessionvalue99"}]),
            None, 200, "application/json", "{}",
        ),
    ]);
    let find = |p: &str| rep.unresolved_credential_hints.iter().find(|h| h.placeholder == p).unwrap_or_else(|| panic!("no hint for {p}"));
    assert!(find("AUTHORIZATION").hint.contains("RECAST_SECRET_AUTHORIZATION"));
    let token = find("AUTHORIZATION_TOKEN");
    assert_eq!(token.exchange, "x001-get-secret-authorization-token");
    assert!(token.hint.contains("RECAST_SECRET_AUTHORIZATION_TOKEN") && token.hint.contains("without the scheme"));
    let cookie = find("COOKIE_SID");
    assert!(cookie.hint.contains("RECAST_SECRET_COOKIE_SID") && cookie.hint.contains("value of the `sid` cookie"));
}

#[test]
fn multipart_part_headers_are_searched_for_secrets() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"report-final-v2.pdf\"\r\n\r\nPDF\r\n--B--\r\n";
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), Some(("application/json", r#"{"password":"report-final-v2"}"#)), 200, "application/json", "{}"),
        har_entry("POST", "/upload", mp_headers(), Some((MP, body)), 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges.len(), 1);
    assert_eq!(rep.dropped_multipart, vec!["POST /upload: a part holds a value replaced elsewhere in the import".to_string()]);
    assert_absent(&file, &rep, &["report-final-v2"]);
}

// ---- fix round 4 ----

#[test]
fn short_response_secret_inside_a_longer_response_leaf_is_masked_whole() {
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), None, 200, "application/json", r#"{"apiKey":"SENTkey12"}"#),
        har_entry("GET", "/docs", json!([]), None, 200, "application/json", r#"{"example":"curl -H X-Api-Key: SENTkey12 /v1","title":"curl docs"}"#),
    ]);
    let docs = &file.exchanges[1];
    let body = docs.expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!((body["example"].as_str(), body["title"].as_str()), (Some("<masked>"), Some("curl docs")));
    assert!(docs.masks.iter().any(|m| m.pointer == "/example" && m.matcher == "type" && m.reason == "Credential value"));
    assert_absent(&file, &rep, &["SENTkey12"]);
}

#[test]
fn short_bearer_and_token_credentials_correlate() {
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), Some(("application/json", r#"{"user":"bob"}"#)), 200, "application/json", r#"{"accessToken":"SENTtok12"}"#),
        har_entry(
            "GET", "/orders", json!([{"name": "Authorization", "value": "Bearer SENTtok12"}, {"name": "X-Auth", "value": "Token SENTtok12"}]), None, 200,
            "application/json", "{}",
        ),
    ]);
    let login = &file.exchanges[0];
    assert_eq!((login.captures[0].name.as_str(), login.captures[0].pointer.as_deref()), ("accesstoken", Some("/accessToken")));
    assert!(login.masks.iter().any(|m| m.pointer == "/accessToken" && m.reason == "Correlated value reused by x002-get-orders"));
    let h = &file.exchanges[1].request.headers;
    assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer ${accesstoken}"));
    assert_eq!(h.get("x-auth").map(String::as_str), Some("Token ${accesstoken}"));
    assert!(rep.unresolved_credentials.is_empty() && rep.unresolved_credential_hints.is_empty(), "{rep:?}");
    assert_absent(&file, &rep, &["SENTtok12"]);
}

#[test]
fn multipart_matches_values_of_four_or_more_chars_as_substrings() {
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/up0", mp_headers(), Some((MP, &multipart_text("note", "k-12345"))), 200, "application/json", "{}"),
        har_entry("POST", "/login", json!([]), None, 200, "application/json", r#"{"apiKey":"k-12345","pin_token":"abc"}"#),
        har_entry("POST", "/set", json!([]), Some(("application/json", r#"{"password":"SENTmp12"}"#)), 200, "application/json", "{}"),
        har_entry("POST", "/up1", mp_headers(), Some((MP, &multipart_text("note", "prefixSENTmp12suffix"))), 200, "application/json", "{}"),
        har_entry("POST", "/up2", mp_headers(), Some((MP, &multipart_text("note", "xx-abc-xx"))), 200, "application/json", "{}"),
        // Under 4 characters only a bounded occurrence counts, so `abc` inside `xxabcxx` is not one.
        har_entry("POST", "/up3", mp_headers(), Some((MP, &multipart_text("note", "xxabcxx"))), 200, "application/json", "{}"),
    ]);
    let reason = "a part holds a value replaced elsewhere in the import";
    assert_eq!(rep.dropped_multipart, vec![format!("POST /up0: {reason}"), format!("POST /up1: {reason}"), format!("POST /up2: {reason}")]);
    assert_eq!(file.exchanges.iter().map(|e| e.request.path.as_str()).collect::<Vec<_>>(), vec!["/login", "/set", "/up3"]);
    assert_absent(&file, &rep, &["SENTmp12", "k-12345"]);
}

#[test]
fn short_request_secret_is_replaced_in_every_request_sink_and_ids() {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let mut debug = ct.clone();
    debug.as_array_mut().unwrap().push(json!({"name": "X-Debug", "value": "pw=SENTpw-14chars"}));
    let (file, rep) = import_entries(vec![
        har_entry(
            "POST", "/login", ct, Some(("application/json", r#"{"password":"SENTpw-14chars"}"#)), 200, "application/json",
            r#"{"note":"pw is SENTpw-14chars","whole":"SENTpw-14chars"}"#,
        ),
        har_entry(
            "POST", "/echo/SENTpw-14chars.txt?q=pw%20SENTpw-14chars", debug, Some(("application/json", r#"{"msg":"my pw: SENTpw-14chars"}"#)), 200,
            "text/plain", "your pw is SENTpw-14chars ok thanks",
        ),
    ]);
    let echo = &file.exchanges[1];
    assert_eq!(echo.request.path, "/echo/${secret:PASSWORD}.txt");
    assert_eq!(echo.request.query, vec![("q".to_string(), "pw ${secret:PASSWORD}".to_string())]);
    assert_eq!(echo.request.headers.get("x-debug").map(String::as_str), Some("pw=${secret:PASSWORD}"));
    assert_eq!(echo.request.body, Some(Body::Json(json!({"msg": "my pw: ${secret:PASSWORD}"}))));
    assert_eq!(echo.id, "x002-post-secret-password-txt");
    assert_eq!(echo.expect.body.as_ref().unwrap().text_contains, vec!["your pw is".to_string(), "ok thanks".to_string()]);
    let body = file.exchanges[0].expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!((body["note"].as_str(), body["whole"].as_str()), (Some("<masked>"), Some("<masked>")));
    assert_absent(&file, &rep, &["SENTpw-14chars", "sentpw-14chars"]);
}

#[test]
fn exchange_ids_never_carry_a_scrubbed_value() {
    // The path holds a case variant the request scrub does not touch, but the lowercased slug
    // would spell the secret.
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", json!([]), Some(("application/json", r#"{"password":"sentpw-14chars"}"#)), 200, "application/json", "{}"),
        har_entry("GET", "/files/SENTPW-14CHARS", json!([]), None, 200, "application/json", "{}"),
        har_entry("GET", "/files/pw-14chars-report", json!([]), None, 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges[1].id, "x002-get-redacted");
    assert_eq!(file.exchanges[2].id, "x003-get-pw-14chars-report");
    assert_absent(&file, &rep, &["sentpw-14chars"]);
}

// ---- fix round 5: percent-escapes, partially correlated credential headers, ID guard ----

/// No probe value (all spelled `SENT...`) may reach the fixture or the report, in any case.
fn assert_no_sent(file: &ExchangeFile, rep: &ImportReport) {
    let text = format!("{}{}", serde_json::to_string(file).unwrap(), serde_json::to_string(rep).unwrap());
    assert!(!text.to_ascii_lowercase().contains("sent"), "a SENT value leaked into the output: {text}");
}

fn login_with_password() -> Value {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    har_entry("POST", "/login", ct, Some(("application/json", r#"{"password":"SENTpw-14chars"}"#)), 200, "application/json", "{}")
}

fn login_returning_token(token: &str) -> Value {
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    har_entry("POST", "/login", ct, Some(("application/json", r#"{"user":"bob"}"#)), 200, "application/json", &format!(r#"{{"accessToken":"{token}"}}"#))
}

fn with_query_string(mut entry: Value, items: Value) -> Value {
    entry["request"]["queryString"] = items;
    entry
}

#[test]
fn chrome_query_string_values_are_percent_decoded_on_read() {
    // q1: Chrome keeps `queryString` values percent-encoded.
    let search = har_entry("GET", "/search?q=my%20pw%20SENTpw-14chars", json!([]), None, 200, "application/json", "{}");
    let (file, rep) = import_entries(vec![login_with_password(), with_query_string(search, json!([{"name": "q", "value": "my%20pw%20SENTpw-14chars"}]))]);
    assert_eq!(file.exchanges[1].request.query, vec![("q".to_string(), "my pw ${secret:PASSWORD}".to_string())]);
    assert_no_sent(&file, &rep);
}

#[test]
fn encoded_redirect_holding_a_short_correlated_token_is_substituted() {
    // q2: a short correlated token inside a percent-encoded redirect target.
    let go = har_entry("GET", "/go?next=%2Fhome%3Ftoken%3DSENTtok12", json!([{"name": "Authorization", "value": "Bearer SENTtok12"}]), None, 200, "application/json", "{}");
    let (file, rep) = import_entries(vec![login_returning_token("SENTtok12"), with_query_string(go, json!([{"name": "next", "value": "%2Fhome%3Ftoken%3DSENTtok12"}]))]);
    let go = &file.exchanges[1];
    assert_eq!(go.request.query, vec![("next".to_string(), "/home?token=${accesstoken}".to_string())]);
    assert_eq!(go.request.headers.get("authorization").map(String::as_str), Some("Bearer ${accesstoken}"));
    assert_no_sent(&file, &rep);
}

#[test]
fn partially_correlated_cookie_header_gets_a_placeholder_per_remaining_cookie() {
    // q3: `at` is correlated; `csrftoken` was set by script, so no response set it.
    let (file, rep) = import_entries(vec![
        login_returning_token("SENTtok12"),
        har_entry("GET", "/orders", json!([{"name": "Cookie", "value": "at=SENTtok12; csrftoken=SENTcsrf77; theme=SENTdark"}]), None, 200, "application/json", "{}"),
    ]);
    let cookie = file.exchanges[1].request.headers.get("cookie").map(String::as_str);
    assert_eq!(cookie, Some("at=${accesstoken}; csrftoken=${secret:COOKIE_CSRFTOKEN}; theme=${secret:COOKIE_THEME}"));
    for name in ["COOKIE_CSRFTOKEN", "COOKIE_THEME"] {
        let hint = rep.unresolved_credential_hints.iter().find(|h| h.placeholder == name).unwrap_or_else(|| panic!("no hint for {name}"));
        assert_eq!(hint.exchange, "x002-get-orders");
        assert!(hint.hint.contains(&format!("RECAST_SECRET_{name}")), "{hint:?}");
    }
    assert_no_sent(&file, &rep);
}

#[test]
fn partially_correlated_cookie_header_with_a_long_token_redacts_remaining_cookies() {
    // q3l: the same shape with a correlated value of 16+ characters.
    let (file, rep) = import_entries(vec![
        login_returning_token("SENTtok-LONG-0123456789"),
        har_entry("GET", "/orders", json!([{"name": "Cookie", "value": "at=SENTtok-LONG-0123456789; csrftoken=SENTcsrf77"}]), None, 200, "application/json", "{}"),
    ]);
    let cookie = file.exchanges[1].request.headers.get("cookie").map(String::as_str);
    assert_eq!(cookie, Some("at=${accesstoken}; csrftoken=${secret:COOKIE_CSRFTOKEN}"));
    assert!(rep.unresolved_credential_hints.iter().any(|h| h.placeholder == "COOKIE_CSRFTOKEN"), "{rep:?}");
    assert_no_sent(&file, &rep);
}

#[test]
fn partially_correlated_credential_header_redacts_its_remaining_text_but_keeps_the_scheme() {
    let (file, rep) = import_entries(vec![
        login_returning_token("SENTtok12"),
        har_entry(
            "GET", "/orders", json!([{"name": "Authorization", "value": "Bearer SENTtok12"}, {"name": "X-Csrf-Token", "value": "SENTtok12.SENTsig99"}]), None, 200,
            "application/json", "{}",
        ),
    ]);
    let h = &file.exchanges[1].request.headers;
    assert_eq!(h.get("authorization").map(String::as_str), Some("Bearer ${accesstoken}"));
    assert_eq!(h.get("x-csrf-token").map(String::as_str), Some("${accesstoken}.${secret:X_CSRF_TOKEN_PART}"));
    assert!(rep.unresolved_credential_hints.iter().any(|h| h.placeholder == "X_CSRF_TOKEN_PART"), "{rep:?}");
    assert_no_sent(&file, &rep);
}

#[test]
fn percent_escape_before_a_short_secret_in_a_text_expectation_counts_as_a_delimiter() {
    // q4
    let (file, rep) = import_entries(vec![
        login_with_password(),
        har_entry("GET", "/r", json!([]), None, 200, "text/plain", "redirect=%2Fx%3Fpw%3DSENTpw-14chars done here ok"),
    ]);
    let body = file.exchanges[1].expect.body.as_ref().unwrap();
    assert!(body.text.is_none());
    assert_eq!(body.text_contains, vec!["redirect=%2Fx%3Fpw%3D".to_string(), "done here ok".to_string()]);
    assert_no_sent(&file, &rep);
}

#[test]
fn percent_escape_before_a_short_secret_in_a_response_leaf_masks_it() {
    // q5
    let (file, rep) = import_entries(vec![
        login_with_password(),
        har_entry("GET", "/r2", json!([]), None, 200, "application/json", r#"{"next":"/cb%3Fpw%3DSENTpw-14chars","title":"cb"}"#),
    ]);
    let r2 = &file.exchanges[1];
    let body = r2.expect.body.as_ref().unwrap().json.as_ref().unwrap();
    assert_eq!((body["next"].as_str(), body["title"].as_str()), (Some("<masked>"), Some("cb")));
    assert!(r2.masks.iter().any(|m| m.pointer == "/next" && m.reason == "Credential value"));
    assert_no_sent(&file, &rep);
}

#[test]
fn percent_escape_before_a_short_secret_in_a_text_request_body_counts_as_a_delimiter() {
    // q6
    let (file, rep) = import_entries(vec![
        login_with_password(),
        har_entry("POST", "/t", json!([{"name": "Content-Type", "value": "text/plain"}]), Some(("text/plain", "q=pw%3DSENTpw-14chars")), 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges[1].request.body, Some(Body::Text("q=pw%3D${secret:PASSWORD}".to_string())));
    assert_no_sent(&file, &rep);
}

#[test]
fn percent_escape_before_a_short_secret_in_a_path_and_its_id() {
    // q7
    let (file, rep) = import_entries(vec![login_with_password(), har_entry("GET", "/files/pw%3ASENTpw-14chars", json!([]), None, 200, "application/json", "{}")]);
    let files = &file.exchanges[1];
    assert_eq!(files.request.path, "/files/pw%3A${secret:PASSWORD}");
    assert_eq!(files.id, "x002-get-pw-3a-secret-password");
    assert_no_sent(&file, &rep);
}

#[test]
fn values_found_only_after_percent_decoding_are_replaced_in_the_decoded_text() {
    // The secret holds characters the recording client percent-encoded.
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", ct, Some(("application/json", r#"{"password":"SENT pw/14 chars"}"#)), 200, "application/json", "{}"),
        har_entry(
            "POST", "/echo/SENT%20pw%2F14%20chars", json!([{"name": "X-Note", "value": "pw=SENT%20pw%2F14%20chars"}]),
            Some(("text/plain", "q=SENT%20pw%2F14%20chars&x=1")), 200, "text/plain", "hello%20there%20you SENT%20pw%2F14%20chars back to us",
        ),
        har_entry("GET", "/r", json!([]), None, 200, "application/json", r#"{"next":"/cb?pw=SENT%20pw%2F14%20chars","title":"cb"}"#),
    ]);
    let echo = &file.exchanges[1];
    assert_eq!(echo.request.path, "/echo/${secret:PASSWORD}");
    assert_eq!(echo.request.headers.get("x-note").map(String::as_str), Some("pw=${secret:PASSWORD}"));
    assert_eq!(echo.request.body, Some(Body::Text("q=${secret:PASSWORD}&x=1".to_string())));
    // Text expectations keep only segments the recorded (encoded) response really contains.
    assert_eq!(echo.expect.body.as_ref().unwrap().text_contains, vec!["back to us".to_string()]);
    assert_eq!(file.exchanges[2].expect.body.as_ref().unwrap().json.as_ref().unwrap()["next"], "<masked>");
    assert_no_sent(&file, &rep);
}

#[test]
fn id_guard_redacts_slug_parts_containing_a_scrubbed_value() {
    // The request scrub is case-sensitive, so the case variant stays in the path; the ID must not
    // spell it, even inside a longer slug part.
    let ct = json!([{"name": "Content-Type", "value": "application/json"}]);
    let (file, rep) = import_entries(vec![
        har_entry("POST", "/login", ct, Some(("application/json", r#"{"password":"sentpw-14chars"}"#)), 200, "application/json", "{}"),
        har_entry("GET", "/files/xSENTPW-14CHARSx", json!([]), None, 200, "application/json", "{}"),
        har_entry("GET", "/files/report-SENTPW-14CHARS-v2", json!([]), None, 200, "application/json", "{}"),
    ]);
    assert_eq!(file.exchanges[1].id, "x002-get-redacted");
    assert_eq!(file.exchanges[2].id, "x003-get-report-redacted-v2");
    assert_absent(&file, &rep, &["sentpw-14chars"]);
}

// ---- carried fixes: scope cookie scrubs to credential cookies, read query pairs from the URL ----

#[test]
fn short_non_credential_cookie_values_do_not_rewrite_unrelated_requests_or_responses() {
    // n1: `consent=1; lang=en; theme=dark` sit in a partially correlated Cookie header.
    let mut items = har_entry("GET", "/items/1?page=1&lang=en", json!([]), None, 200, "application/json", r#"{"title":"page 1","mode":"dark mode","where":"open"}"#);
    items["request"]["queryString"] = json!([{"name": "page", "value": "1"}, {"name": "lang", "value": "en"}]);
    let (file, _) = import_entries(vec![
        login_returning_token("SENTtok12"),
        har_entry(
            "GET", "/orders", json!([{"name": "Cookie", "value": "at=SENTtok12; consent=1; lang=en; theme=dark"}]), None, 200, "application/json",
            r#"{"lang":"en","n":"1 item","v":"v1"}"#,
        ),
        items,
    ]);
    let cookie = file.exchanges[1].request.headers.get("cookie").map(String::as_str);
    assert_eq!(cookie, Some("at=${accesstoken}; consent=${secret:COOKIE_CONSENT}; lang=${secret:COOKIE_LANG}; theme=${secret:COOKIE_THEME}"));
    let items = &file.exchanges[2];
    assert_eq!(items.request.query, vec![("page".to_string(), "1".to_string()), ("lang".to_string(), "en".to_string())]);
    let text = serde_json::to_string(&items.expect).unwrap();
    assert!(text.contains("page 1") && text.contains("dark mode") && text.contains("open"), "{text}");
    assert!(!text.contains("${secret"), "{text}");
    let orders = serde_json::to_string(&file.exchanges[1].expect).unwrap();
    assert!(!orders.contains("<masked>") && orders.contains("\"en\"") && orders.contains("1 item"), "{orders}");
}

#[test]
fn query_pairs_come_from_the_url_not_a_second_decode_of_query_string() {
    // n4: Firefox's `queryString` is already decoded; the URL is the source of truth.
    let mut e = har_entry("GET", "/s?q=c%2B%2B&r=100%2541", json!([]), None, 200, "application/json", "{}");
    e["request"]["queryString"] = json!([{"name": "q", "value": "c++"}, {"name": "r", "value": "100%41"}]);
    let (file, _) = import_entries(vec![e]);
    assert_eq!(file.exchanges[0].request.query, vec![("q".to_string(), "c++".to_string()), ("r".to_string(), "100%41".to_string())]);
}

#[test]
fn har_to_exchanges_rejects_out_traversal_and_outside_paths() {
    let adapter = WebAdapter;
    let outer = TempDir::new().unwrap();
    let ws = outer.path().join("ws");
    std::fs::create_dir_all(ws.join(".recast")).unwrap();
    std::fs::write(ws.join(".recast/secrets.local.env"), "SECRET=1\n").unwrap();
    let outside_dir = TempDir::new().unwrap();
    let outside_out = outside_dir.path().join("escape.json");
    let project = ProjectConfig::new(ProjectMode::Migration, IsolationMode::CleanRoom, TrustLevel::SandboxOnly, "web", "web", "web", "http://127.0.0.1:3000");
    let vault = ws.join(".recast/vault");
    let (probe, runner) = (NoRea, NeverRuns);
    let ctx = ActionContext {
        project: &project,
        workspace_root: &ws,
        vault_dir: &vault,
        bridge_host: None,
        runner: &runner,
        confirmation: Confirmation::None,
        probe: &probe,
        home_dir: None,
    };
    let har_str = fixture("har/session.har").to_string_lossy().to_string();
    let origins = json!({"app": "http://127.0.0.1:41000", "api": "http://127.0.0.1:41001"});

    for bad_out in [
        "../escape.json".to_string(),
        "../../nonexistent/escape.json".to_string(),
        outside_out.to_string_lossy().to_string(),
        ".".to_string(),
    ] {
        let err = adapter
            .execute("har_to_exchanges", json!({"har": har_str, "origins": origins, "out": bad_out}), &ctx)
            .unwrap_err();
        assert_eq!(err.code(), "path_traversal", "out={bad_out}: {err}");
        assert_eq!(err.exit_code(), 2, "out={bad_out}: {err}");
    }
    assert!(!outer.path().join("escape.json").exists());
    assert!(!outer.path().join("escape.report.json").exists());
    assert!(!outside_out.exists());
    assert!(!outside_dir.path().join("escape.report.json").exists());

    // Relative `har` escaping the workspace and `.recast/secrets.local.env` are also rejected.
    let outside_har = outer.path().join("outside.har");
    std::fs::write(&outside_har, "{}").unwrap();
    for bad_har in [
        "../outside.har".to_string(),
        ".recast/secrets.local.env".to_string(),
        ws.join(".recast/secrets.local.env").to_string_lossy().to_string(),
    ] {
        let err = adapter
            .execute("har_to_exchanges", json!({"har": bad_har, "origins": origins, "out": "fx/exchanges.json"}), &ctx)
            .unwrap_err();
        assert_eq!(err.code(), "path_traversal", "har={bad_har}: {err}");
        assert_eq!(err.exit_code(), 2, "har={bad_har}: {err}");
    }

    // Valid absolute `out` inside workspace is allowed alongside external absolute `har`.
    let inside_abs = ws.join("sub/ok.json");
    let res = adapter
        .execute("har_to_exchanges", json!({"har": har_str, "origins": origins, "out": inside_abs.to_string_lossy()}), &ctx)
        .unwrap();
    assert_eq!(res["kept"], 5);
    assert!(inside_abs.is_file() && ws.join("sub/ok.report.json").is_file());
}

#[test]
fn http2_repeated_cookie_headers_join_with_semicolon_for_jar_and_redaction() {
    let login = json!({
        "startedDateTime": "2026-12-09T10:00:00Z",
        "request": {"method": "POST", "url": "http://127.0.0.1:41001/login", "headers": [], "queryString": []},
        "response": {
            "status": 200,
            "headers": [
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Set-Cookie", "value": "jar_sid=jarvalue123; Path=/; HttpOnly"}
            ],
            "content": {"mimeType": "application/json", "text": "{}"}
        }
    });
    let orders = har_entry(
        "GET",
        "/orders",
        json!([
            {"name": "cookie", "value": "jar_sid=jarvalue123"},
            {"name": "cookie", "value": "session=secret-h2-session-99"},
            {"name": "cookie", "value": "theme=dark"},
            {"name": "x-echo", "value": "secret-h2-session-99"},
            {"name": "x-custom", "value": "a"},
            {"name": "x-custom", "value": "b"}
        ]),
        None,
        200,
        "application/json",
        "{}",
    );
    let (file, rep) = import_entries(vec![login, orders]);
    assert_absent(&file, &rep, &["jarvalue123", "secret-h2-session-99"]);
    let h = &file.exchanges[1].request.headers;
    assert_eq!(h.get("cookie").map(String::as_str), Some("${secret:COOKIE}"));
    assert_eq!(h.get("x-echo").map(String::as_str), Some("${secret:COOKIE_SESSION}"));
    assert_eq!(h.get("x-custom").map(String::as_str), Some("a, b"));
    assert!(rep.placeholders.contains(&"COOKIE_SESSION".to_string()), "{:?}", rep.placeholders);
    assert!(!rep.placeholders.contains(&"COOKIE_THEME".to_string()), "{:?}", rep.placeholders);
}