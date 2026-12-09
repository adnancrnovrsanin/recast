use recast::error::RecastError;
use recast::http_parity::model::ExchangeFile;
use recast::http_parity::replay::{format_transcript, replay, transcript_lines, ReplayOptions};
use recast::http_parity::secrets::{SecretSource, WorkspaceSecrets};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tempfile::TempDir;

#[derive(Debug, Clone)]
struct Recorded {
    headers: BTreeMap<String, String>,
    body: String,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

type Script = (&'static str, u16, &'static str, Vec<(&'static str, &'static str)>);

struct ScriptedServer {
    url: String,
    addr: String,
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<Recorded>>>,
    handle: Option<JoinHandle<()>>,
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, Recorded)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: BTreeMap<String, String> = lines
        .filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())))
        .collect();
    let want: usize = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    let path = target.split('?').next().unwrap_or("").to_string();
    Some((method, path, Recorded { headers, body: String::from_utf8_lossy(&body).to_string() }))
}

impl ScriptedServer {
    fn start(script: Vec<Script>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let url = format!("http://{addr}");
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (stop2, seen2, url2) = (stop.clone(), seen.clone(), url.clone());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let Some((method, path, rec)) = read_request(&mut stream) else { continue };
                seen2.lock().unwrap().push(rec);
                let key = format!("{method} {path}");
                let response = match script.iter().find(|(k, ..)| *k == key) {
                    Some((_, status, body, headers)) => {
                        let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                        if body.starts_with('{') {
                            out.push_str("Content-Type: application/json\r\n");
                        }
                        for (k, v) in headers {
                            out.push_str(&format!("{k}: {}\r\n", v.replace("LOCATION_SELF", &url2)));
                        }
                        format!("{out}\r\n{body}")
                    }
                    None => "HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self { url, addr, stop, seen, handle: Some(handle) }
    }

    fn url(&self) -> String {
        self.url.clone()
    }

    fn requests(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ScriptedServer {
    fn drop(&mut self) {
        self.stop();
    }
}

struct NoSecrets;
impl SecretSource for NoSecrets {
    fn get(&self, _: &str) -> Option<String> {
        None
    }
}

fn file_of(v: Value) -> ExchangeFile {
    serde_json::from_value(v).unwrap()
}

fn opts_for(url: &str) -> ReplayOptions {
    ReplayOptions { origins: BTreeMap::from([("app".into(), url.to_string())]), read_only: false, request_timeout_secs: 5 }
}

fn exchanges_login_then_order() -> ExchangeFile {
    file_of(json!({
        "schema_version": 1,
        "exchanges": [
            {
                "id": "login",
                "request": {"method": "POST", "path": "/auth/login", "body": {"json": {"user": "demo", "password": "${secret:DEMO_PASSWORD}"}}},
                "captures": [{"name": "token", "from": "body", "pointer": "/accessToken"}],
                "expect": {"status": 200, "body": {"json": {"accessToken": "<masked>"}}},
                "masks": [{"pointer": "/accessToken", "match": "type", "reason": "token differs per login"}]
            },
            {
                "id": "order",
                "request": {"method": "POST", "path": "/orders", "headers": {"Authorization": "Bearer ${token}"}, "body": {"json": {"qty": 2}}},
                "expect": {"status": 201, "body": {"json": {"id": "o-1", "qty": 2}}}
            }
        ]
    }))
}

fn exchanges_with_secret(name: &str) -> ExchangeFile {
    file_of(json!({
        "schema_version": 1,
        "exchanges": [{
            "id": "s",
            "request": {"method": "GET", "path": "/x", "headers": {"X-Key": format!("${{secret:{name}}}")}},
            "expect": {"status": 200}
        }]
    }))
}

fn exchanges_post_order() -> ExchangeFile {
    file_of(json!({
        "schema_version": 1,
        "exchanges": [{
            "id": "order",
            "request": {"method": "POST", "path": "/orders", "body": {"json": {}}},
            "expect": {"status": 201}
        }]
    }))
}

#[test]
fn captures_cookies_and_secrets_flow_through_a_session() {
    let srv = ScriptedServer::start(vec![
        ("POST /auth/login", 200, r#"{"accessToken":"tok-123456789012345"}"#, vec![("set-cookie", "sid=abc; Path=/")]),
        ("POST /orders", 201, r#"{"id":"o-1","qty":2}"#, vec![]),
    ]);
    std::env::set_var("RECAST_SECRET_DEMO_PASSWORD", "pw-from-env");
    let file = exchanges_login_then_order();
    let tmp = TempDir::new().unwrap();
    let res = replay(&file, &opts_for(&srv.url()), &WorkspaceSecrets::new(tmp.path())).unwrap();
    assert!(res.iter().all(|r| r.mismatches.is_empty() && r.transport_error.is_none()), "{res:?}");
    let reqs = srv.requests();
    assert!(reqs[0].body.contains("pw-from-env"));
    assert_eq!(reqs[1].header("authorization"), Some("Bearer tok-123456789012345"));
    assert_eq!(reqs[1].header("cookie"), Some("sid=abc"));
}

#[test]
fn secrets_file_supplies_values_after_the_environment() {
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".recast")).unwrap();
    fs::write(
        tmp.path().join(".recast/secrets.local.env"),
        "# comment\nFILE_ONLY=\"quoted value\"\nPLAIN=bare\nRECAST_FILE_BOTH=from-file\n",
    )
    .unwrap();
    std::env::set_var("RECAST_SECRET_RECAST_FILE_BOTH", "from-env");
    let secrets = WorkspaceSecrets::new(tmp.path());
    assert_eq!(secrets.get("FILE_ONLY").as_deref(), Some("quoted value"));
    assert_eq!(secrets.get("PLAIN").as_deref(), Some("bare"));
    assert_eq!(secrets.get("RECAST_FILE_BOTH").as_deref(), Some("from-env"));
    assert_eq!(secrets.get("ABSENT"), None);
}

#[test]
fn unresolved_secret_names_but_never_prints_values() {
    let file = exchanges_with_secret("MISSING_ONE");
    let err = replay(&file, &opts_for("http://127.0.0.1:9"), &NoSecrets).unwrap_err();
    assert_eq!(err.code(), "exchange_unresolved");
    assert!(err.to_string().contains("MISSING_ONE"));
}

#[test]
fn read_only_guard_blocks_mutating_methods() {
    let srv = ScriptedServer::start(vec![("POST /orders", 201, "{}", vec![])]);
    let res = replay(
        &exchanges_post_order(),
        &ReplayOptions { origins: BTreeMap::from([("app".into(), srv.url())]), read_only: true, request_timeout_secs: 5 },
        &NoSecrets,
    )
    .unwrap();
    assert_eq!(res[0].mismatches[0].kind, "guard");
    assert!(srv.requests().is_empty());
}

#[test]
fn an_exchange_origin_without_a_base_url_is_schema_invalid() {
    let mut file = exchanges_post_order();
    file.exchanges[0].origin = "api".into();
    let err = replay(&file, &opts_for("http://127.0.0.1:9"), &NoSecrets).unwrap_err();
    assert!(matches!(err, RecastError::SchemaInvalid { .. }), "{err:?}");
}

#[test]
fn transport_failures_are_recorded_and_replay_continues() {
    let mut srv = ScriptedServer::start(vec![]);
    let url = srv.url();
    srv.stop();
    let res = replay(&exchanges_post_order(), &opts_for(&url), &NoSecrets).unwrap();
    assert!(res[0].transport_error.is_some());
    assert!(res[0].actual.is_none());
}

fn exchange_expecting_location(expected: &str, recorded: &str) -> ExchangeFile {
    file_of(json!({
        "schema_version": 1,
        "recorded_origins": {"app": recorded},
        "exchanges": [{
            "id": "login",
            "request": {"method": "POST", "path": "/login", "headers": {"Referer": format!("{recorded}/signin")}, "body": {"form": [["next", format!("{recorded}/home")]]}},
            "expect": {"status": 302, "headers": {"location": expected}}
        }]
    }))
}

#[test]
fn location_headers_are_rewritten_through_origins() {
    let srv = ScriptedServer::start(vec![("POST /login", 302, "", vec![("location", "LOCATION_SELF/home")])]);
    let file = exchange_expecting_location("http://127.0.0.1:41000/home", "http://127.0.0.1:41000");
    let res = replay(&file, &opts_for(&srv.url()), &NoSecrets).unwrap();
    assert!(res[0].mismatches.is_empty(), "{:?}", res[0].mismatches);
    let req = &srv.requests()[0];
    assert_eq!(req.header("referer"), Some(format!("{}/signin", srv.url()).as_str()));
    assert!(req.body.contains(&format!("next={}", srv.url().replace(':', "%3A").replace('/', "%2F"))), "{}", req.body);
}

#[test]
fn transcript_is_lines_joined_with_one_trailing_newline() {
    let srv = ScriptedServer::start(vec![("POST /orders", 201, r#"{"id":"o-1"}"#, vec![])]);
    let file = exchanges_post_order();
    let res = replay(&file, &opts_for(&srv.url()), &NoSecrets).unwrap();
    let text = format_transcript(&transcript_lines(&file, &res));
    assert_eq!(text.lines().count(), 1);
    assert!(text.ends_with("}\n") && !text.ends_with("\n\n"), "{text:?}");
    assert_eq!(format_transcript(&[]), "");
}

// ---- CLI ----

fn recast(ws: &Path, args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(ws)
        .env("HOME", ws)
        .env("USERPROFILE", ws)
        .env_remove("RECAST_CONFIRM_TARGET_EXEC")
        .args(args)
        .output()
        .unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
}

/// A workspace whose `side` Stack serves `origin_url`, plus an exchange file with `orders` GET exchanges.
fn workspace(trust: &str, side: &str, origin_url: &str, count: usize) -> TempDir {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    let src = ws.join("src");
    fs::create_dir_all(&src).unwrap();
    let (code, ..) = recast(ws, &["init", "--source-dir", src.to_str().unwrap(), "--trust", trust]);
    assert_eq!(code, 0);
    let path = ws.join(".recast/project.json");
    let mut project: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    project["stacks"] = json!({ side: {"kind": "command", "start": ["true"], "origins": {"app": origin_url}} });
    fs::write(&path, serde_json::to_string_pretty(&project).unwrap()).unwrap();
    let exchanges: Vec<Value> = (0..count)
        .map(|i| json!({"id": format!("e{i}"), "request": {"method": "GET", "path": format!("/r{i}")}, "expect": {"status": 200, "body": {"json": {"n": i}}}}))
        .collect();
    fs::write(ws.join("ex.json"), json!({"schema_version": 1, "exchanges": exchanges}).to_string()).unwrap();
    tmp
}

fn matching_server() -> ScriptedServer {
    ScriptedServer::start(vec![("GET /r0", 200, r#"{"n":0}"#, vec![]), ("GET /r1", 200, r#"{"n":1}"#, vec![])])
}

#[test]
fn cli_exit_codes_follow_the_table() {
    // Candidate: matching responses exit 0.
    let mut srv = matching_server();
    let tmp = workspace("trusted", "candidate", &srv.url(), 2);
    let ws = tmp.path();
    let (code, ..) = recast(ws, &["http", "replay", "--exchanges", "ex.json", "--side", "candidate"]);
    assert_eq!(code, 0);

    // One mismatch exits 1 and the report lists it.
    let srv_bad = ScriptedServer::start(vec![("GET /r0", 200, r#"{"n":0}"#, vec![]), ("GET /r1", 200, r#"{"n":9}"#, vec![])]);
    let bad = workspace("trusted", "candidate", &srv_bad.url(), 2);
    let report = bad.path().join("report.json");
    let (code, ..) = recast(bad.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--report", report.to_str().unwrap()]);
    assert_eq!(code, 1);
    let r: Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["exchanges"][0]["ok"], true);
    assert_eq!(r["exchanges"][1]["ok"], false);
    assert_eq!(r["exchanges"][1]["mismatches"][0]["location"], "/n");

    // --emit-transcript prints the lines only and exits 0.
    let (code, out, _) = recast(ws, &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--emit-transcript"]);
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 2, "{out:?}");
    assert!(out.ends_with('\n') && !out.ends_with("\n\n"));
    assert!(out.lines().all(|l| serde_json::from_str::<Value>(l).is_ok()));

    // Server stopped: a transport error exits 1 on the candidate side, 2 with --emit-transcript.
    srv.stop();
    let (code, ..) = recast(ws, &["http", "replay", "--exchanges", "ex.json", "--side", "candidate"]);
    assert_eq!(code, 1);
    let (code, ..) = recast(ws, &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--emit-transcript"]);
    assert_eq!(code, 2);
}

#[test]
fn cli_target_side_transport_error_is_exit_2_and_trust_is_gated_first() {
    let mut srv = matching_server();
    let url = srv.url();
    srv.stop();
    let trusted = workspace("trusted", "target", &url, 2);
    let (code, out, _) = recast(trusted.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "target"]);
    assert_eq!(code, 2);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["error_code"], "http_transport");

    let live = matching_server();
    let prompt = workspace("prompt", "target", &live.url(), 2);
    let (code, out, _) = recast(prompt.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "target"]);
    assert_eq!(code, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "trust_denied");
    assert!(live.requests().is_empty());

    let (code, ..) = recast(prompt.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "target", "--confirm-target-exec"]);
    assert_eq!(code, 0);
}

#[test]
fn cli_report_lists_weak_and_any_mask_exchanges_even_when_all_match() {
    let srv = ScriptedServer::start(vec![("GET /r0", 200, r#"{"n":0}"#, vec![])]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 1);
    let ex = json!({"schema_version": 1, "exchanges": [{
        "id": "loose", "weak": true,
        "request": {"method": "GET", "path": "/r0"},
        "expect": {"status": 200, "body": {"json": {"n": "<masked>"}}},
        "masks": [{"pointer": "/n", "match": "any", "reason": "not stable"}]
    }]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let report = tmp.path().join("report.json");
    let (code, ..) = recast(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--report", report.to_str().unwrap()]);
    assert_eq!(code, 0);
    let r: Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["any_mask_exchanges"], json!(["loose"]));
    assert_eq!(r["weak_exchanges"], json!(["loose"]));
}

#[test]
fn cli_base_url_replays_read_only() {
    let srv = ScriptedServer::start(vec![("GET /r0", 200, r#"{"n":0}"#, vec![])]);
    let tmp = workspace("trusted", "candidate", "http://127.0.0.1:9", 1);
    let base = format!("app={}", srv.url());
    let (code, ..) = recast(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--base-url", &base]);
    assert_eq!(code, 0);
    fs::write(tmp.path().join("ex.json"), json!({"schema_version": 1, "exchanges": [{"id": "m", "request": {"method": "POST", "path": "/r0"}, "expect": {"status": 200}}]}).to_string()).unwrap();
    let before = srv.requests().len();
    let (code, ..) = recast(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--base-url", &base]);
    assert_eq!(code, 1);
    assert_eq!(srv.requests().len(), before);
}
