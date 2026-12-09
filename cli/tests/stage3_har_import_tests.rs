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
    assert_eq!(rep.dropped_multipart, vec!["POST /upload".to_string()]);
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
