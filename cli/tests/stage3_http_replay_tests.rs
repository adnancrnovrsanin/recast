use recast::error::RecastError;
use recast::http_parity::model::ExchangeFile;
use recast::http_parity::replay::{format_transcript, replay, transcript_lines, ReplayOptions, Scrubber};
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
                let response: Vec<u8> = match script.iter().find(|(k, ..)| *k == key) {
                    Some((_, status, body, headers)) => {
                        // `LATIN1:` bodies are sent as one byte per char (not valid UTF-8 above U+007F).
                        let body_bytes: Vec<u8> = match body.strip_prefix("LATIN1:") {
                            Some(text) => text.chars().map(|c| c as u8).collect(),
                            None => body.as_bytes().to_vec(),
                        };
                        let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body_bytes.len());
                        if body.starts_with('{') {
                            out.push_str("Content-Type: application/json\r\n");
                        }
                        for (k, v) in headers {
                            out.push_str(&format!("{k}: {}\r\n", v.replace("LOCATION_SELF", &url2)));
                        }
                        out.push_str("\r\n");
                        [out.into_bytes(), body_bytes].concat()
                    }
                    None => b"HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
                };
                let _ = stream.write_all(&response);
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
    recast_env(ws, args, &[])
}

fn recast_env(ws: &Path, args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_recast"))
        .envs(envs.iter().copied())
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

fn edit_project(ws: &Path, f: impl FnOnce(&mut Value)) {
    let path = ws.join(".recast/project.json");
    let mut project: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    f(&mut project);
    fs::write(&path, serde_json::to_string_pretty(&project).unwrap()).unwrap();
}

#[test]
fn echoed_secrets_never_reach_reports_json_or_transcripts() {
    const SECRET: &str = "s3cret-echo-value-42";
    let srv = ScriptedServer::start(vec![("GET /echo", 200, r#"{"echo":"s3cret-echo-value-42","note":"x"}"#, vec![("x-echo", "s3cret-echo-value-42")])]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 0);
    let ex = json!({"schema_version": 1, "exchanges": [{
        "id": "echo",
        "request": {"method": "GET", "path": "/echo", "query": [["k", "${secret:ECHO_KEY}"]]},
        "expect": {"status": 200, "headers": {"x-echo": "other"}, "body": {"json": {"echo": "different", "note": "x"}}}
    }]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let envs = [("RECAST_SECRET_ECHO_KEY", SECRET)];
    let report = tmp.path().join("report.json");
    let (code, out, err) = recast_env(
        tmp.path(),
        &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--report", report.to_str().unwrap()],
        &envs,
    );
    assert_eq!(code, 1);
    let file_text = fs::read_to_string(&report).unwrap();
    for text in [&out, &err, &file_text] {
        assert!(!text.contains(SECRET), "{text}");
    }
    assert!(file_text.contains("${secret:ECHO_KEY}"), "{file_text}");
    let (code, out, err) = recast_env(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--emit-transcript"], &envs);
    assert_eq!(code, 0);
    assert!(!out.contains(SECRET) && !err.contains(SECRET), "{out}");
    assert!(out.contains("${secret:ECHO_KEY}"), "{out}");
}

fn login_then_order_file() -> Value {
    json!({"schema_version": 1, "exchanges": [
        {"id": "login", "request": {"method": "POST", "path": "/auth/login", "body": {"json": {}}},
         "captures": [{"name": "token", "from": "body", "pointer": "/accessToken"}],
         "expect": {"status": 200, "body": {"json": {"accessToken": "<masked>"}}},
         "masks": [{"pointer": "/accessToken", "match": "type", "reason": "differs per login"}]},
        {"id": "order", "request": {"method": "GET", "path": "/orders", "headers": {"Authorization": "Bearer ${token}"}},
         "expect": {"status": 200}}
    ]})
}

#[test]
fn a_missing_capture_is_a_parity_failure_with_a_report() {
    let srv = ScriptedServer::start(vec![("POST /auth/login", 401, "{}", vec![]), ("GET /orders", 200, "{}", vec![])]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 0);
    fs::write(tmp.path().join("ex.json"), login_then_order_file().to_string()).unwrap();
    let report = tmp.path().join("report.json");
    let (code, ..) = recast(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--report", report.to_str().unwrap()]);
    assert_eq!(code, 1);
    let r: Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    let kinds = |i: usize| -> Vec<String> {
        r["exchanges"][i]["mismatches"].as_array().unwrap().iter().map(|m| m["kind"].as_str().unwrap().to_string()).collect()
    };
    assert!(kinds(0).contains(&"capture".to_string()) && kinds(0).contains(&"status".to_string()), "{r}");
    assert_eq!(r["exchanges"][0]["mismatches"].as_array().unwrap().iter().find(|m| m["kind"] == "capture").unwrap()["actual"], "capture missing");
    assert_eq!(kinds(1), vec!["dependency".to_string()]);
    assert_eq!(srv.requests().len(), 1, "the dependent Exchange is not sent");
}

#[test]
fn an_undeclared_capture_name_is_exit_2_before_any_request() {
    let srv = ScriptedServer::start(vec![("GET /r0", 200, r#"{"n":0}"#, vec![])]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 0);
    let ex = json!({"schema_version": 1, "exchanges": [
        {"id": "first", "request": {"method": "GET", "path": "/r0"}, "expect": {"status": 200}},
        {"id": "second", "request": {"method": "GET", "path": "/r0", "headers": {"X": "${nope}"}}, "expect": {"status": 200}}
    ]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let (code, out, _) = recast(tmp.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "candidate"]);
    assert_eq!(code, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "exchange_unresolved");
    assert!(srv.requests().is_empty());
}

#[test]
fn base_url_replays_are_trust_gated_like_target() {
    let srv = matching_server();
    let tmp = workspace("sandbox-only", "candidate", "http://127.0.0.1:9", 2);
    let base = format!("app={}", srv.url());
    let (code, out, _) = recast(tmp.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--base-url", &base]);
    assert_eq!(code, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "trust_denied");
    assert!(srv.requests().is_empty());
}

#[test]
fn a_candidate_with_borrowed_components_is_trust_gated_without_reset() {
    let srv = matching_server();
    let tmp = workspace("prompt", "candidate", &srv.url(), 2);
    edit_project(tmp.path(), |p| p["stacks"]["candidate"]["borrowed"] = json!(["db"]));
    let (code, out, _) = recast(tmp.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "candidate"]);
    assert_eq!(code, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "trust_denied");
    assert!(srv.requests().is_empty());
    let (code, ..) = recast(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--confirm-target-exec"]);
    assert_eq!(code, 0);
}

#[test]
fn candidate_unhealthy_reset_exits_1_and_reports_the_unhealthy_log() {
    let tmp = workspace("trusted", "candidate", "http://127.0.0.1:9", 1);
    let bin = env!("CARGO_BIN_EXE_recast").to_string();
    edit_project(tmp.path(), |p| {
        let c = &mut p["stacks"]["candidate"];
        c["start"] = json!([bin, "--help"]);
        c["health_url"] = json!("http://127.0.0.1:9/");
        c["wait_timeout_secs"] = json!(1);
    });
    let report = tmp.path().join("report.json");
    let (code, ..) = recast(
        tmp.path(),
        &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--reset", "--report", report.to_str().unwrap()],
    );
    assert_eq!(code, 1);
    let r: Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert!(r["stack_error"].as_str().unwrap().contains("did not become healthy"), "{r}");
    let logs = r["logs"].as_str().unwrap_or_else(|| panic!("{r}"));
    assert!(logs.starts_with(".recast/vault/stacks/") && logs.ends_with("candidate-unhealthy.log"), "{logs}");
    assert!(tmp.path().join(logs).exists());
}

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

/// Runs one Exchange expecting `expect` against a server answering `body`, with the secret `value`,
/// and asserts the value is in none of the outputs.
fn assert_echo_hidden(value: &str, body: &'static str, headers: Vec<(&'static str, &'static str)>, expect: Value) {
    assert_echo_hidden_also(value, body, headers, expect, &[]);
}

fn assert_echo_hidden_also(value: &str, body: &'static str, headers: Vec<(&'static str, &'static str)>, expect: Value, also_absent: &[&str]) {
    let srv = ScriptedServer::start(vec![("GET /echo", 200, body, headers)]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 0);
    let ex = json!({"schema_version": 1, "exchanges": [{
        "id": "echo",
        "request": {"method": "GET", "path": "/echo", "query": [["k", "${secret:ECHO_KEY}"]]},
        "expect": expect
    }]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let envs = [("RECAST_SECRET_ECHO_KEY", value)];
    let report = tmp.path().join("report.json");
    let (code, out, err) = recast_env(
        tmp.path(),
        &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--report", report.to_str().unwrap()],
        &envs,
    );
    assert_eq!(code, 1, "{out}{err}");
    let (tcode, tout, terr) =
        recast_env(tmp.path(), &["http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--emit-transcript"], &envs);
    assert_eq!(tcode, 0, "{terr}");
    let file_text = fs::read_to_string(&report).unwrap();
    for text in [&out, &err, &file_text, &tout, &terr] {
        assert!(!text.contains(value), "secret leaked: {text}");
        for other in also_absent {
            assert!(!text.contains(other), "secret form `{other}` leaked: {text}");
        }
    }
    assert!(file_text.contains("${secret:ECHO_KEY}"), "{file_text}");
    let r: Value = serde_json::from_str(&file_text).unwrap();
    assert!(r["exchanges"][0]["transport_error"].is_null(), "the request must reach the server: {r}");
}

#[test]
fn escaped_echoes_of_secrets_stay_out_of_every_output() {
    let json_expect = json!({"status": 200, "body": {"json": {"echo": "different"}}});
    let backslash = '\\';
    let e = char::from(0xE9u8);
    // PHP escapes the slash.
    assert_echo_hidden("pa/ss", leak(format!("{{\"echo\":\"pa{backslash}/ss\"}}")), vec![], json_expect.clone());
    // Go escapes `&` as a unicode escape.
    assert_echo_hidden("a&b", leak(format!("{{\"echo\":\"a{backslash}u0026b\"}}")), vec![], json_expect.clone());
    // ASCII-only unicode escapes of a non-ASCII secret.
    assert_echo_hidden(&format!("caf{e}"), leak(format!("{{\"echo\":\"caf{backslash}u00e9\"}}")), vec![], json_expect.clone());
    // A Latin-1 (not UTF-8) text body.
    assert_echo_hidden(
        &format!("caf{e}"),
        leak(format!("LATIN1:token=caf{e}")),
        vec![("content-type", "text/plain")],
        json!({"status": 200, "body": {"text": "token=other"}}),
    );
    // A secret as an object key.
    assert_echo_hidden("key-secret-7", r#"{"key-secret-7":1}"#, vec![], json_expect);
}

#[test]
fn a_short_secret_does_not_change_the_parity_verdict() {
    let srv = ScriptedServer::start(vec![("GET /r", 200, r#"{"n":1,"id":"a1"}"#, vec![])]);
    let tmp = workspace("trusted", "candidate", &srv.url(), 0);
    let ex = json!({"schema_version": 1, "exchanges": [{
        "id": "short",
        "request": {"method": "GET", "path": "/r", "headers": {"X-Key": "${secret:SHORT}"}},
        "expect": {"status": 200, "body": {"json": {"n": 1, "id": "a1"}}}
    }]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let (code, ..) = recast_env(
        tmp.path(),
        &["http", "replay", "--exchanges", "ex.json", "--side", "candidate"],
        &[("RECAST_SECRET_SHORT", "1")],
    );
    assert_eq!(code, 0);
}

#[test]
fn an_invalid_fixture_exits_2_before_any_reset() {
    let tmp = workspace("trusted", "candidate", "http://127.0.0.1:9", 0);
    let bin = env!("CARGO_BIN_EXE_recast").to_string();
    edit_project(tmp.path(), |p| {
        let c = &mut p["stacks"]["candidate"];
        c["start"] = json!([bin, "--help"]);
        c["health_url"] = json!("http://127.0.0.1:9/");
        c["wait_timeout_secs"] = json!(1);
    });
    let ex = json!({"schema_version": 1, "exchanges": [
        {"id": "x", "request": {"method": "GET", "path": "/a", "headers": {"X": "${nope}"}}, "expect": {"status": 200}}
    ]});
    fs::write(tmp.path().join("ex.json"), ex.to_string()).unwrap();
    let (code, out, _) = recast(tmp.path(), &["--json", "http", "replay", "--exchanges", "ex.json", "--side", "candidate", "--reset"]);
    assert_eq!(code, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "exchange_unresolved");
    assert!(!tmp.path().join(".recast/vault/stacks").exists(), "no reset ran");
    assert!(!tmp.path().join(".recast/stacks/candidate.log").exists(), "no Stack was started");
}

#[test]
fn encoded_echoes_of_secrets_in_urls_and_locations_are_scrubbed() {
    // The request URL carries the form-encoded secret; the server echoes it back.
    assert_echo_hidden_also(
        "ab+c/d==",
        r#"{"echo":"/echo?k=ab%2Bc%2Fd%3D%3D","lower":"ab%2bc%2fd%3d%3d"}"#,
        vec![("location", "/echo?k=ab%2Bc%2Fd%3D%3D")],
        json!({"status": 200, "headers": {"location": "/other"}, "body": {"json": {"echo": "different"}}}),
        &["ab%2Bc", "ab%2bc", "d%3D%3D"],
    );
}

#[test]
fn a_secret_response_key_does_not_survive_in_pointer_form() {
    assert_echo_hidden_also(
        "pa/ss",
        r#"{"pa/ss":1}"#,
        vec![],
        json!({"status": 200, "body": {"json": {"other": 1}}}),
        &["pa~1ss"],
    );
}

#[test]
fn numeric_and_html_echoes_of_secrets_are_scrubbed() {
    assert_echo_hidden("12345", r#"{"n":12345}"#, vec![], json!({"status": 200, "body": {"json": {"n": 1}}}));
    assert_echo_hidden_also(
        "a&b",
        "<p>a&amp;b</p>",
        vec![("content-type", "text/plain")],
        json!({"status": 200, "body": {"text": "x"}}),
        &["a&amp;b"],
    );
}

#[test]
fn the_scrubber_never_rewrites_inside_markers() {
    let secrets = BTreeMap::from([("A".to_string(), "x".to_string()), ("E".to_string(), "e".to_string())]);
    let s = Scrubber::new(&secrets);
    let once = s.scrub_text("${secret:A} e x");
    assert_eq!(once, "${secret:A} ${secret:E} ${secret:A}");
    assert_eq!(s.scrub_text(&once), once, "scrubbing is idempotent");
    // The longest needle wins over a shorter one at the same position.
    let both = Scrubber::new(&BTreeMap::from([("S".to_string(), "ab".to_string()), ("L".to_string(), "abc".to_string())]));
    assert_eq!(both.scrub_text("abc ab"), "${secret:L} ${secret:S}");
}

fn scrub_one(secret: &str, text: &str) -> String {
    Scrubber::new(&BTreeMap::from([("K".to_string(), secret.to_string())])).scrub_text(text)
}

/// The echo `encoded` of `secret`, framed by other text, becomes exactly the marker.
fn assert_scrubbed(secret: &str, encoded: &str) {
    let out = scrub_one(secret, &format!("<{encoded}>"));
    assert_eq!(out, "<${secret:K}>", "echo `{encoded}` of `{secret}`");
    assert!(!out.contains(secret));
}

#[test]
fn dotnet_json_escapes_of_a_secret_are_scrubbed() {
    assert_scrubbed("ab+c/d==", "ab\\u002Bc/d==");
    assert_scrubbed("ab+c/d==", "ab\\u002bc/d==");
}

#[test]
fn go_json_escapes_of_a_secret_are_scrubbed() {
    assert_scrubbed("a&b+c", "a\\u0026b+c");
}

#[test]
fn go_html_template_entities_of_a_secret_are_scrubbed() {
    assert_scrubbed("ab+c/d==", "ab&#43;c/d==");
    assert_scrubbed("ab+c/d==", "ab&#x2b;c&#X2F;d&#0061;=");
}

#[test]
fn markupsafe_entities_of_a_secret_are_scrubbed() {
    assert_scrubbed("a\"b", "a&#34;b");
    assert_scrubbed("a\"b", "a&quot;b");
}

#[test]
fn python_quote_with_safe_slash_is_scrubbed() {
    assert_scrubbed("ab+c/d==", "ab%2Bc/d%3D%3D");
}

#[test]
fn js_encode_uri_component_is_scrubbed() {
    assert_scrubbed("a-b!c/d", "a-b!c%2Fd");
}

#[test]
fn double_percent_encoding_is_scrubbed() {
    assert_scrubbed("ab+c/d==", "ab%252Bc%252Fd%253D%253D");
}

#[test]
fn per_character_escapes_cover_astral_and_multibyte_characters() {
    assert_scrubbed("p\u{1F600}\u{e9} x", "p\\ud83d\\uDE00%C3%A9+x");
    assert_scrubbed("p\u{1F600}\u{e9} x", "p&#128512;&#xE9;%20x");
}

#[test]
fn a_huge_integer_secret_in_a_json_number_leaf_is_scrubbed() {
    let secret = "12345678901234567890123";
    let s = Scrubber::new(&BTreeMap::from([("K".to_string(), secret.to_string())]));
    let v: Value = serde_json::from_str(r#"{"n":12345678901234567890123,"m":[-12345678901234567890123],"ok":42}"#).unwrap();
    let out = s.scrub_value(&v);
    assert_eq!(out, json!({"n": "${secret:K}", "m": ["${secret:K}"], "ok": 42}));
    assert!(!out.to_string().contains("1234567890"), "{out}");
}

#[test]
fn scrubbing_is_idempotent_across_encodings() {
    let secrets = BTreeMap::from([
        ("A".to_string(), "ab+c/d==".to_string()),
        ("B".to_string(), "a&b".to_string()),
        ("C".to_string(), "s".to_string()),
    ]);
    let s = Scrubber::new(&secrets);
    let once = s.scrub_text("x ab%252Bc%252Fd%253D%253D a\\u0026b s ${secret:A} ${secret:Z} &#97;&amp;b");
    assert_eq!(once, "x ${secret:A} ${secret:B} ${secret:C} ${secret:A} ${${secret:C}ecret:Z} ${secret:B}");
    assert_eq!(s.scrub_text(&once), once);
}

#[test]
fn scrubbing_8_mib_with_20_secrets_is_fast() {
    let body = "the quick brown fox jumps over the lazy dog 0123456789 ".repeat(8 * 1024 * 1024 / 54);
    let secrets: BTreeMap<String, String> = (0..20).map(|i| (format!("S{i}"), format!("tok{i}+/=abcdefXYZ"))).collect();
    let s = Scrubber::new(&secrets);
    let started = std::time::Instant::now();
    let out = s.scrub_text(&format!("{body}tok7%2B%2F%3DabcdefXYZ"));
    let elapsed = started.elapsed();
    eprintln!("scrubbed {} MiB with 20 secrets in {elapsed:?}", body.len() / (1024 * 1024));
    assert!(out.ends_with("${secret:S7}"));
    assert!(elapsed < std::time::Duration::from_secs(10), "{elapsed:?}");
}

#[test]
fn per_character_encoded_echoes_stay_out_of_every_output() {
    assert_echo_hidden_also(
        "ab+c/d==",
        r#"{"net":"ab+c/d==","tmpl":"ab&#43;c/d==","py":"ab%2Bc/d%3D%3D","next":"ab%252Bc%252Fd%253D%253D"}"#,
        vec![],
        json!({"status": 200, "body": {"json": {"echo": "different"}}}),
        &["ab&#43;c", "ab%2Bc", "ab%252Bc"],
    );
}

#[test]
fn corrupt_project_json_fails_closed_before_any_http_request() {
    let srv = matching_server();
    let tmp = workspace("sandbox-only", "candidate", "http://127.0.0.1:9", 1);
    fs::write(tmp.path().join(".recast/project.json"), "{corrupt json").unwrap();
    let base = format!("app={}", srv.url());
    let (code, out, _) = recast(
        tmp.path(),
        &["--json", "http", "replay", "--exchanges", "ex.json", "--base-url", &base, "--confirm-target-exec"],
    );
    assert_eq!(code, 2, "{out}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "schema_invalid", "{out}");
    assert!(srv.requests().is_empty(), "corrupt project.json must not fail open to HTTP requests");

    // Outside any workspace (no `.recast/project.json`), `--base-url --confirm-target-exec` still works.
    let outside = TempDir::new().unwrap();
    fs::copy(tmp.path().join("ex.json"), outside.path().join("ex.json")).unwrap();
    let (code, out, err) = recast(
        outside.path(),
        &["http", "replay", "--exchanges", "ex.json", "--base-url", &base, "--confirm-target-exec"],
    );
    assert_eq!(code, 0, "{out}{err}");
}
