//! Regression guard: a secret that enters through a Compose file or a recorded session must not
//! land anywhere under `.recast/`, except in the raw HAR the `Vault` keeps for `http record`.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use tempfile::TempDir;

const SENTINEL: &str = "SENTINEL_9F3A";

fn recast(cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_recast"))
        .current_dir(cwd)
        .envs(env.iter().copied())
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into(),
        String::from_utf8_lossy(&out.stderr).into(),
    )
}

fn compose_available() -> bool {
    Command::new("docker")
        .args(["compose", "version", "--short"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// A one-route-table HTTP server. With `echo` set, the login route echoes the request body, the
/// way a careless application would, so the replay report holds the secret unless it is scrubbed.
struct Server {
    url: String,
    addr: String,
    stop: Arc<AtomicBool>,
    bodies: Arc<Mutex<Vec<String>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(echo: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let bodies2 = bodies.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let Some((method, path, body)) = read_request(&mut stream) else { continue };
                bodies2.lock().unwrap().push(body.clone());
                let (status, payload) = match (method.as_str(), path.as_str()) {
                    ("POST", "/auth/login") if echo => {
                        (200, json!({"accessToken": "live-token-value-0123456789", "echo": body}))
                    }
                    ("POST", "/auth/login") => (200, json!({"accessToken": "live-token-value-0123456789"})),
                    ("GET", "/orders") => (200, json!({"items": []})),
                    _ => (404, json!({})),
                };
                let text = payload.to_string();
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    text.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(text.as_bytes());
            }
        });
        Self { url: format!("http://{addr}"), addr, stop, bodies, handle: Some(handle) }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let path = first.next()?.split('?').next()?.to_string();
    let want: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < want {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some((method, path, String::from_utf8_lossy(&body).to_string()))
}

fn request(method: &str, url: &str, headers: Value, post: Option<&str>) -> Value {
    let mut request = json!({"method": method, "url": url, "headers": headers, "queryString": []});
    if let Some(text) = post {
        request["postData"] = json!({"mimeType": "application/json", "text": text});
    }
    request
}

fn entry(secs: u32, request: Value, status: u16, set_cookie: bool, body: &str) -> Value {
    let mut response_headers = vec![json!({"name": "Content-Type", "value": "application/json"})];
    if set_cookie {
        response_headers.push(json!({"name": "Set-Cookie", "value": format!("sid={SENTINEL}_cookie; Path=/; HttpOnly")}));
    }
    json!({
        "startedDateTime": format!("2026-12-09T10:00:{secs:02}.000Z"),
        "request": request,
        "response": {
            "status": status,
            "headers": response_headers,
            "content": {"mimeType": "application/json", "text": body}
        }
    })
}

fn har(origin: &str) -> Value {
    let login_body = json!({"email": "demo@shop.test", "password": SENTINEL}).to_string();
    let login_response = json!({"accessToken": format!("{SENTINEL}_tokenvalue")}).to_string();
    json!({"log": {"version": "1.2", "creator": {"name": "fixture", "version": "1"}, "entries": [
        entry(
            1,
            request("POST", &format!("{origin}/auth/login"), json!([{"name": "Content-Type", "value": "application/json"}]), Some(&login_body)),
            200,
            true,
            &login_response,
        ),
        entry(
            2,
            request("GET", &format!("{origin}/orders"), json!([
                {"name": "Authorization", "value": format!("Bearer {SENTINEL}_tokenvalue")},
                {"name": "Cookie", "value": format!("sid={SENTINEL}_cookie")},
                {"name": "X-Api-Key", "value": SENTINEL}
            ]), None),
            200,
            false,
            &json!({"items": []}).to_string(),
        ),
    ]}})
}

fn compose_yaml() -> String {
    format!(
        "services:\n  api:\n    build:\n      context: ./api\n      args:\n        BUILD_TOKEN: {s}\n    environment:\n      API_KEY: {s}\n      DATABASE_URL: postgres://app:{s}@db:5432/shop\n    command: [\"node\", \"server.js\", \"--api-key={s}\"]\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"--header\", \"Authorization: Bearer {s}\", \"http://localhost:3000/health\"]\n    labels:\n      com.example.secret: {s}\n      traefik.http.middlewares.auth.basicauth.users: admin:{s}\n    ports:\n      - \"3000:3000\"\n    depends_on:\n      - db\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: {s}\n",
        s = SENTINEL
    )
}

/// Files under `.recast/` that may hold the sentinel: the raw HAR the `Vault` keeps for
/// `http record` and the opt-in `env.json` of a Component.
fn allowed(rel: &str) -> bool {
    rel.starts_with(".recast/vault/web_har/")
        || (rel.starts_with(".recast/vault/components/") && rel.ends_with("/env.json"))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn assert_clean(ws: &Path, when: &str) {
    let mut files = Vec::new();
    walk(ws, &mut files);
    for file in files {
        let rel = file.strip_prefix(ws).unwrap().to_string_lossy().replace('\\', "/");
        if allowed(&rel) {
            continue;
        }
        let bytes = fs::read(&file).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(SENTINEL),
            "{when}: {rel} holds the secret sentinel"
        );
    }
}

fn assert_quiet(step: &str, out: &(i32, String, String)) {
    assert!(!out.1.contains(SENTINEL) && !out.2.contains(SENTINEL), "{step} printed the sentinel:\n{}\n{}", out.1, out.2);
}

#[test]
fn secret_sentinel_never_lands_in_the_workspace() {
    // The user's inputs live next to the workspace, so the whole workspace can be walked.
    let project = TempDir::new().unwrap();
    let ws = project.path().join("ws");
    let src = project.path().join("src");
    let outside = TempDir::new().unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(src.join("api")).unwrap();
    fs::write(src.join("api/package.json"), "{\"name\":\"shop-api\",\"dependencies\":{\"express\":\"4.18.0\"}}\n").unwrap();
    fs::write(src.join("compose.yaml"), compose_yaml()).unwrap();
    // A secret-looking file in the source tree: `component acquire` may list its path, never its content.
    fs::write(src.join("api/.env"), format!("API_KEY={SENTINEL}\n")).unwrap();

    let ws_text = ws.to_string_lossy().to_string();
    let source = src.to_string_lossy().to_string();
    let compose = src.join("compose.yaml").to_string_lossy().to_string();
    let init = recast(
        &ws,
        &[
            "init", "--workspace", &ws_text, "--source-dir", &source, "--compose-file", &compose,
            "--trust", "trusted", "--json",
        ],
        &[],
    );
    assert_eq!(init.0, 0, "{}{}", init.1, init.2);
    assert_quiet("init", &init);
    assert_clean(&ws, "after init");

    // Steps that need Docker Compose: discovery and the managed Stack override.
    if compose_available() {
        let discover = recast(&ws, &["component", "discover", "--workspace", &ws_text, "--json"], &[]);
        assert_eq!(discover.0, 0, "{}{}", discover.1, discover.2);
        assert_quiet("component discover", &discover);
        let stack = recast(&ws, &["stack", "set", "target", "--kind", "compose", "--workspace", &ws_text, "--json"], &[]);
        assert_eq!(stack.0, 0, "{}{}", stack.1, stack.2);
        assert_quiet("stack set target", &stack);
        let listed = recast(&ws, &["component", "list", "--workspace", &ws_text, "--json"], &[]);
        let doc: Value = serde_json::from_str(&listed.1).unwrap();
        let mut acquired = 0;
        for id in doc["components"].as_array().unwrap().iter().filter_map(|c| c["id"].as_str()) {
            let out = recast(&ws, &["component", "acquire", id, "--workspace", &ws_text, "--json"], &[]);
            assert_quiet("component acquire", &out);
            acquired += usize::from(out.0 == 0);
        }
        assert!(acquired > 0, "at least one source Component must be acquired: {}", listed.1);
        let status = recast(&ws, &["status", "--workspace", &ws_text, "--json"], &[]);
        assert_quiet("status", &status);
        assert_clean(&ws, "after discover and stack set");
    } else {
        eprintln!("skip: docker compose unavailable (Compose steps)");
    }

    // Import a recorded session whose credentials all carry the sentinel.
    let server = Server::start(false);
    let har_path = outside.path().join("s.har");
    fs::write(&har_path, har(&server.url).to_string()).unwrap();
    let har_text = har_path.to_string_lossy().to_string();
    let origin = format!("app={}", server.url);
    let import = recast(
        &ws,
        &[
            "http", "import-har", "--workspace", &ws_text, "--har", &har_text, "--origin", &origin, "--out",
            ".recast/exchanges/s.json", "--json",
        ],
        &[],
    );
    assert_eq!(import.0, 0, "{}{}", import.1, import.2);
    assert_quiet("http import-har", &import);
    assert_clean(&ws, "after import-har");

    // Record-only replay with the password resolved from the environment, then a replay
    // against an application that echoes the password back, both writing a report.
    let secrets = [("RECAST_SECRET_PASSWORD", SENTINEL), ("RECAST_SECRET_X_API_KEY", SENTINEL)];
    let report = ".recast/exchanges/replay-report.json";
    let replay = recast(
        &ws,
        &[
            "http", "replay", "--workspace", &ws_text, "--exchanges", ".recast/exchanges/s.json", "--base-url", &origin,
            "--emit-transcript", "--report", report, "--allow-mutating",
        ],
        &secrets,
    );
    assert_eq!(replay.0, 0, "{}{}", replay.1, replay.2);
    assert_quiet("http replay --emit-transcript", &replay);
    assert!(ws.join(report).is_file(), "replay must write its report");
    assert_clean(&ws, "after record-only replay");

    let echo = Server::start(true);
    let echo_origin = format!("app={}", echo.url);
    let echoed = recast(
        &ws,
        &[
            "http", "replay", "--workspace", &ws_text, "--exchanges", ".recast/exchanges/s.json", "--base-url",
            &echo_origin, "--report", ".recast/exchanges/echo-report.json", "--allow-mutating", "--json",
        ],
        &secrets,
    );
    assert_eq!(echoed.0, 1, "an echoed body must be a mismatch: {}{}", echoed.1, echoed.2);
    assert!(
        echo.bodies.lock().unwrap().iter().any(|b| b.contains(SENTINEL)),
        "the echoing app must have received the resolved secret, or the scrub check proves nothing"
    );
    assert_quiet("http replay against an echoing app", &echoed);
    let echo_report = fs::read_to_string(ws.join(".recast/exchanges/echo-report.json")).unwrap();
    assert!(echo_report.contains("echo"), "the report must show the echoed field it scrubbed: {echo_report}");
    assert_clean(&ws, "after replay against an echoing app");
}

fn python_bin() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

#[test]
fn proxy_record_never_leaks_sentinel_outside_web_har() {
    let project = TempDir::new().unwrap();
    let ws = project.path().join("ws");
    let src = project.path().join("src");
    let wrapper_root = project.path().join("pywrap");
    let outside = TempDir::new().unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(wrapper_root.join("recast_bridges")).unwrap();

    let server = Server::start(false);
    let har_path = outside.path().join("proxy.har");
    fs::write(&har_path, har(&server.url).to_string()).unwrap();

    // Load the real `bridges/recast_bridges/web_proxy.py` and stub only mitmdump execution,
    // so both `cli/src/cli/http.rs` (`parse_contracts: false`) and the real Python bridge run.
    let bridges_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bridges");
    let real_common = bridges_dir.join("recast_bridges/common.py");
    let real_proxy = bridges_dir.join("recast_bridges/web_proxy.py");
    fs::write(wrapper_root.join("recast_bridges/__init__.py"), "").unwrap();
    fs::copy(&real_common, wrapper_root.join("recast_bridges/common.py")).unwrap();
    let wrapper_py = [
        "import importlib.util, json, os",
        "from pathlib import Path",
        "from recast_bridges.common import run_stdin_bridge",
        "spec = importlib.util.spec_from_file_location('real_web_proxy', os.environ['REAL_WEB_PROXY'])",
        "mod = importlib.util.module_from_spec(spec)",
        "spec.loader.exec_module(mod)",
        "def fake_runner(cmd, har_path, timeout_secs):",
        "    har_path.write_bytes(Path(os.environ['SENTINEL_HAR']).read_bytes())",
        "    return False",
        "mod._resolve_mitmdump_bin = lambda _b: 'mitmdump'",
        "mod._default_mitmdump_runner = fake_runner",
        "def handle(action, params, vault_dir):",
        "    with open(os.environ['PROXY_PARAMS_LOG'], 'a', encoding='utf-8') as f:",
        "        f.write(json.dumps(params) + '\\n')",
        "    return mod.handle_action(action, params, vault_dir)",
        "if __name__ == '__main__':",
        "    run_stdin_bridge(handle)",
    ]
    .join("\n");
    fs::write(wrapper_root.join("recast_bridges/web_proxy.py"), wrapper_py).unwrap();

    let ws_text = ws.to_string_lossy().to_string();
    let src_text = src.to_string_lossy().to_string();
    let init = recast(&ws, &["init", "--workspace", &ws_text, "--source-dir", &src_text, "--trust", "trusted", "--json"], &[]);
    assert_eq!(init.0, 0, "{}{}", init.1, init.2);

    // Configure a lightweight command Target Stack pointing at the in-process server.
    let project_json = ws.join(".recast/project.json");
    let mut cfg: Value = serde_json::from_str(&fs::read_to_string(&project_json).unwrap()).unwrap();
    cfg["stacks"] = json!({"target": {
        "kind": "command",
        "start": [python_bin(), "-I", "-c", "import time; time.sleep(3600)"],
        "health_url": format!("{}/orders", server.url),
        "origins": {"app": server.url},
    }});
    fs::write(&project_json, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

    let params_log = outside.path().join("params.jsonl");
    let py_str = python_bin();
    let wrap_str = wrapper_root.to_string_lossy().to_string();
    let real_proxy_str = real_proxy.to_string_lossy().to_string();
    let har_str = har_path.to_string_lossy().to_string();
    let log_str = params_log.to_string_lossy().to_string();
    let env = [
        ("HOME", ws_text.as_str()),
        ("USERPROFILE", ws_text.as_str()),
        ("RECAST_PYTHON", py_str),
        ("PYTHONPATH", wrap_str.as_str()),
        ("REAL_WEB_PROXY", real_proxy_str.as_str()),
        ("SENTINEL_HAR", har_str.as_str()),
        ("PROXY_PARAMS_LOG", log_str.as_str()),
        ("RECAST_SECRET_PASSWORD", SENTINEL),
        ("RECAST_SECRET_X_API_KEY", SENTINEL),
    ];
    let rec = recast(
        &ws,
        &["http", "record", "--side", "target", "--mode", "proxy", "--name", "px1", "--duration-secs", "1", "--json"],
        &env,
    );
    let _ = recast(&ws, &["stack", "down", "target"], &[]);
    assert_eq!(rec.0, 0, "{}\n{}", rec.1, rec.2);
    assert_quiet("http record --mode proxy", &rec);

    let logged: Value = serde_json::from_str(fs::read_to_string(&params_log).unwrap().lines().next().unwrap()).unwrap();
    assert_eq!(logged["parse_contracts"], json!(false), "capture_proxies must disable contract parsing: {logged}");
    assert!(!ws.join(".recast/vault/web_fixtures").exists(), "proxy recording must not write web_fixtures/");
    assert!(!ws.join(".recast/vault/web_contracts").exists(), "proxy recording must not write web_contracts/");
    assert!(ws.join(".recast/vault/web_har").read_dir().unwrap().count() >= 1);
    assert_clean(&ws, "after http record --mode proxy");
}
