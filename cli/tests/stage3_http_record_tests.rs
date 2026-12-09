use recast::schema::project::TrustLevel;
use recast::state_store::StateStore;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tempfile::TempDir;

/// Answers every request with a small JSON body (the health probe included).
struct EchoServer {
    url: String,
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                drain_request(&mut stream);
                let body = r#"{"ok":true}"#;
                let response = format!(
                    "HTTP/1.1 200 X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self { url: format!("http://{addr}"), addr, stop, handle: Some(handle) }
    }
}

/// Reads the whole request, body included: closing early would reset the client's connection.
fn drain_request(stream: &mut TcpStream) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < head_end + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn python() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

/// `recast_bridges.web_cdp` and `recast_bridges.web_proxy` stand-ins: each copies `STUB_HAR` into the
/// Vault (`web_har/<sha12>-session.har`), appends its request to `STUB_LOG`, and answers like a bridge.
const STUB_BODY: &[&str] = &[
    "import hashlib, json, os, sys",
    "from pathlib import Path",
    "request = json.loads(sys.stdin.read())",
    "with open(os.environ['STUB_LOG'], 'a', encoding='utf-8') as log:",
    "    log.write(json.dumps({'module': MODULE, 'action': request['action'], 'params': request['params']}) + '\\n')",
    "fail = Path('fail_mode.txt')",
    "if fail.is_file() and request['params'].get('mode') == 'reverse:' + fail.read_text().strip():",
    "    print(json.dumps({'ok': False, 'error_code': 'proxy_capture_failed', 'message': 'mitmdump could not bind'}))",
    "    sys.exit(1)",
    "data = Path(os.environ['STUB_HAR']).read_bytes()",
    "digest = hashlib.sha256(data).hexdigest()",
    "dest = Path(request['vault_dir']) / 'web_har' / (digest[:12] + '-session.har')",
    "dest.parent.mkdir(parents=True, exist_ok=True)",
    "dest.write_bytes(data)",
    "entries = len(json.loads(data)['log']['entries'])",
    "artifact = {'kind': 'har_capture', 'vault_path': '.recast/vault/web_har/' + dest.name, 'sha256': digest, 'bytes': len(data)}",
    "summary = {'har_vault_path': artifact['vault_path'], 'entry_count': entries, 'timed_out': False}",
    "print(json.dumps({'ok': True, 'summary': summary, 'vault_artifacts': [artifact]}))",
];

fn stub_module(module: &str) -> String {
    format!("MODULE = '{module}'\n{}\n", STUB_BODY.join("\n"))
}

struct RecordWs {
    _tmp: TempDir,
    ws: PathBuf,
    stub_dir: PathBuf,
    _servers: Vec<EchoServer>,
    origins: Vec<(String, String)>,
}

impl RecordWs {
    fn log(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.ws.join("stub.log")).unwrap_or_default();
        text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn recast(&self, args: &[&str]) -> (i32, String, String) {
        self.recast_with_secrets(args, true)
    }

    /// `with_secrets: false` leaves the secrets the recorded session needs unset.
    fn recast_with_secrets(&self, args: &[&str], with_secrets: bool) -> (i32, String, String) {
        let secret = |name: &str| if with_secrets { Some((name.to_string(), "from-env".to_string())) } else { None };
        let o = Command::new(env!("CARGO_BIN_EXE_recast"))
            .envs(secret("RECAST_SECRET_PASSWORD"))
            .envs(secret("RECAST_SECRET_AUTHORIZATION"))
            .current_dir(&self.ws)
            .env("HOME", &self.ws)
            .env("USERPROFILE", &self.ws)
            .env("RECAST_PYTHON", python())
            .env("PYTHONPATH", &self.stub_dir)
            .env("STUB_LOG", self.ws.join("stub.log"))
            .env("STUB_HAR", self.ws.join("session.har"))
            .env_remove("RECAST_CONFIRM_TARGET_EXEC")
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
    }

    fn edit_project(&self, f: impl FnOnce(&mut Value)) {
        let path = self.ws.join(".recast/project.json");
        let mut project: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        f(&mut project);
        fs::write(&path, serde_json::to_string_pretty(&project).unwrap()).unwrap();
    }
}

impl Drop for RecordWs {
    /// The Stack leaves its `time.sleep` process running; stop it so nothing outlives the test.
    fn drop(&mut self) {
        self.recast(&["stack", "down", "target"]);
    }
}

fn write_stub(dir: &Path) {
    let pkg = dir.join("recast_bridges");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("__init__.py"), "").unwrap();
    fs::write(pkg.join("web_cdp.py"), stub_module("web_cdp")).unwrap();
    fs::write(pkg.join("web_proxy.py"), stub_module("web_proxy")).unwrap();
}

/// A workspace whose `target` command Stack has the origins `app` and `api` (two servers). The stub
/// bridges answer with `fixtures/stage3_samples/har/session.har`, its two local hosts pointed at those servers.
fn record_ws(trust: TrustLevel) -> RecordWs {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    let stub_dir = tmp.path().join("stubs");
    write_stub(&stub_dir);
    let servers = vec![EchoServer::start(), EchoServer::start()];
    let origins = vec![("app".to_string(), servers[0].url.clone()), ("api".to_string(), servers[1].url.clone())];
    let har = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/stage3_samples/har/session.har"))
        .unwrap()
        .replace("127.0.0.1:41000", &servers[0].addr)
        .replace("127.0.0.1:41001", &servers[1].addr);
    fs::write(ws.join("session.har"), har).unwrap();
    let t = RecordWs { _tmp: tmp, ws, stub_dir, _servers: servers, origins };
    let trust_arg = match trust {
        TrustLevel::Trusted => "trusted",
        TrustLevel::Prompt => "prompt",
        TrustLevel::SandboxOnly => "sandbox-only",
    };
    let src = t.ws.join("src");
    let (code, _, err) = t.recast(&["init", "--source-dir", src.to_str().unwrap(), "--trust", trust_arg]);
    assert_eq!(code, 0, "{err}");
    let origins: serde_json::Map<String, Value> = t.origins.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    t.edit_project(|p| {
        p["stacks"] = json!({"target": {
            "kind": "command",
            "start": [python(), "-I", "-c", "import time; time.sleep(3600)"],
            "health_url": t.origins[0].1,
            "origins": origins,
        }});
    });
    t
}

fn evidence_kinds(ws: &Path) -> Vec<String> {
    StateStore::new(ws).load_ledger().unwrap().evidence.into_iter().map(|e| e.kind).collect()
}

#[test]
fn record_is_trust_gated_before_reset() {
    let t = record_ws(TrustLevel::Prompt);
    let (c, out, _) = t.recast(&["http", "record", "--side", "target", "--json"]);
    assert_eq!(c, 2);
    assert!(out.contains("trust_denied"));
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
    assert!(t.log().is_empty(), "no bridge process before the gate");
}

#[test]
fn record_imports_into_pool_with_report() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--name", "s1", "--origin-key", "api", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let pool = t.ws.join(".recast/exchanges");
    assert!(pool.join("s1.json").is_file() && pool.join("s1.report.json").is_file());
    assert!(evidence_kinds(&t.ws).contains(&"har_capture".to_string()));
    let json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["ok"], true);
    assert!(json["recordings"][0]["kept"].as_u64().unwrap() > 0);
    assert_eq!(json["recordings"][0]["exchanges"], ".recast/exchanges/s1.json");
}

#[test]
fn browser_mode_records_the_origin_url_with_a_one_hour_timeout_and_imports_every_origin() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--name", "b1", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let log = t.log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!((log[0]["module"].as_str(), log[0]["action"].as_str()), (Some("web_cdp"), Some("har_record")));
    assert_eq!(log[0]["params"]["url"], json!(t.origins[0].1));
    assert_eq!(log[0]["params"]["timeout_secs"], 3600);
    let pool: Value = serde_json::from_str(&fs::read_to_string(t.ws.join(".recast/exchanges/b1.json")).unwrap()).unwrap();
    let origins: Vec<&str> = pool["exchanges"].as_array().unwrap().iter().filter_map(|x| x["origin"].as_str()).collect();
    assert!(origins.contains(&"app") && origins.contains(&"api"), "{origins:?}");
    // The unredacted HAR stays in the Vault; the pool holds the redacted Exchanges only.
    assert!(t.ws.join(".recast/vault/web_har").read_dir().unwrap().count() == 1);
    assert!(!fs::read_to_string(t.ws.join(".recast/exchanges/b1.json")).unwrap().contains("\"pw\""));
    assert!(fs::read_dir(t.ws.join(".recast/vault/web_har")).unwrap().flatten().any(|f| fs::read_to_string(f.path()).unwrap().contains("\\\"pw\\\"")));
}

#[test]
fn record_runs_a_two_run_probe_after_the_import() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--name", "p1", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let probe_path = t.ws.join(".recast/exchanges/p1.probe.json");
    assert!(probe_path.is_file(), "{out}\n{e}");
    let probe: Value = serde_json::from_str(&fs::read_to_string(probe_path).unwrap()).unwrap();
    assert_eq!(probe["runs"], 2);
    assert!(probe["volatile"].as_array().unwrap().is_empty(), "{probe}");
}

#[test]
fn a_probe_that_cannot_run_keeps_the_recording_and_says_why() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast_with_secrets(&["http", "record", "--side", "target", "--name", "q1", "--json"], false);
    assert_eq!(c, 0, "{out}
{e}");
    assert!(t.ws.join(".recast/exchanges/q1.json").is_file());
    assert!(!t.ws.join(".recast/exchanges/q1.probe.json").exists());
    let json: Value = serde_json::from_str(&out).unwrap();
    let recording = &json["recordings"][0];
    assert!(recording["probe_error"].as_str().unwrap().contains("PASSWORD"), "{recording}");
    assert_eq!(recording["unresolved_credentials"], json!(["x005-get-profile"]));
}

#[test]
fn record_default_session_name_is_timestamped() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let json: Value = serde_json::from_str(&out).unwrap();
    let name = json["name"].as_str().unwrap();
    let stamp = name.strip_prefix("session-").unwrap();
    assert!(stamp.len() == 15 && stamp.as_bytes()[8] == b'-' && stamp.bytes().filter(|b| *b != b'-').all(|b| b.is_ascii_digit()), "{name}");
    assert!(t.ws.join(format!(".recast/exchanges/{name}.json")).is_file());
}

#[test]
fn proxy_mode_runs_one_reverse_proxy_per_origin_each_on_its_own_port() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--mode", "proxy", "--name", "x1", "--duration-secs", "1", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let log = t.log();
    assert_eq!(log.len(), 2, "{log:?}");
    let mut modes: Vec<String> = log.iter().map(|l| l["params"]["mode"].as_str().unwrap().to_string()).collect();
    modes.sort();
    let mut want: Vec<String> = t.origins.iter().map(|(_, url)| format!("reverse:{url}")).collect();
    want.sort();
    assert_eq!(modes, want);
    let ports: Vec<u64> = log.iter().map(|l| l["params"]["listen_port"].as_u64().unwrap()).collect();
    assert!(ports.iter().all(|p| *p > 0) && ports[0] != ports[1], "{ports:?}");
    assert!(log.iter().all(|l| l["module"] == "web_proxy" && l["params"]["timeout_secs"] == 1));
    for key in ["app", "api"] {
        assert!(t.ws.join(format!(".recast/exchanges/x1-{key}.json")).is_file(), "{key}");
        assert!(t.ws.join(format!(".recast/exchanges/x1-{key}.report.json")).is_file(), "{key}");
    }
    assert!(e.contains("Point your client at http://127.0.0.1:") && e.contains(&format!("for {}", t.origins[0].1)), "{e}");
    assert_eq!(evidence_kinds(&t.ws).iter().filter(|k| *k == "har_capture").count(), 2);
}

#[test]
fn proxy_mode_with_origin_key_records_only_that_origin() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, e) =
        t.recast(&["http", "record", "--side", "target", "--mode", "proxy", "--origin-key", "api", "--name", "y1", "--duration-secs", "1", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    let log = t.log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0]["params"]["mode"], json!(format!("reverse:{}", t.origins[1].1)));
    assert!(t.ws.join(".recast/exchanges/y1.json").is_file());
    let pool: Value = serde_json::from_str(&fs::read_to_string(t.ws.join(".recast/exchanges/y1.json")).unwrap()).unwrap();
    assert!(pool["exchanges"].as_array().unwrap().iter().all(|x| x["origin"] == "api"));
}

#[test]
fn an_unknown_origin_key_is_refused_before_any_reset() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, _) = t.recast(&["http", "record", "--side", "target", "--origin-key", "nope", "--json"]);
    assert_eq!(c, 2, "{out}");
    assert!(out.contains("nope"));
    assert!(!t.ws.join(".recast/runtime/stacks/target.json").exists());
    assert!(t.log().is_empty());
}

#[test]
fn a_failed_proxy_does_not_discard_the_other_origins_recordings() {
    let t = record_ws(TrustLevel::Trusted);
    // The `api` proxy fails; the `app` proxy completes.
    fs::write(t.ws.join("fail_mode.txt"), &t.origins[1].1).unwrap();
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--mode", "proxy", "--name", "f1", "--duration-secs", "1", "--json"]);
    assert_eq!(c, 2, "{out}\n{e}");
    let json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["error_code"], "tool_error");
    assert!(json["message"].as_str().unwrap().contains("api"), "{json}");
    let pool = t.ws.join(".recast/exchanges");
    assert!(pool.join("f1-app.json").is_file() && pool.join("f1-app.report.json").is_file());
    assert!(!pool.join("f1-api.json").exists());
    assert_eq!(evidence_kinds(&t.ws).iter().filter(|k| *k == "har_capture").count(), 1);
    let recordings = json["recordings"].as_array().unwrap();
    assert_eq!(recordings.len(), 2);
    let failed = recordings.iter().find(|r| r["origin"] == "api").unwrap();
    assert!(failed["error"].as_str().unwrap().contains("could not bind"), "{failed}");
    let done = recordings.iter().find(|r| r["origin"] == "app").unwrap();
    assert!(done["evidence"].is_string() && done["kept"].as_u64().unwrap() > 0, "{done}");
}

#[test]
fn browser_mode_without_app_uses_the_only_origin() {
    let t = record_ws(TrustLevel::Trusted);
    let url = t.origins[0].1.clone();
    t.edit_project(|p| p["stacks"]["target"]["origins"] = json!({"web": url}));
    let (c, out, e) = t.recast(&["http", "record", "--side", "target", "--name", "w1", "--json"]);
    assert_eq!(c, 0, "{out}\n{e}");
    assert_eq!(t.log()[0]["params"]["url"], json!(t.origins[0].1));
}

#[test]
fn browser_mode_without_app_and_with_several_origins_lists_the_keys() {
    let t = record_ws(TrustLevel::Trusted);
    let (u0, u1) = (t.origins[0].1.clone(), t.origins[1].1.clone());
    t.edit_project(|p| p["stacks"]["target"]["origins"] = json!({"web": u0, "api": u1}));
    let (c, out, _) = t.recast(&["http", "record", "--side", "target", "--json"]);
    assert_eq!(c, 2, "{out}");
    assert!(out.contains("api, web"), "{out}");
    assert!(t.log().is_empty());
}

#[test]
fn record_refuses_the_candidate_side() {
    let t = record_ws(TrustLevel::Trusted);
    let (c, out, _) = t.recast(&["http", "record", "--side", "candidate", "--json"]);
    assert_eq!(c, 2, "{out}");
}
