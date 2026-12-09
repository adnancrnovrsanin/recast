use recast::http_parity::compare::ActualResponse;
use recast::http_parity::probe::volatile_locations;
use recast::http_parity::replay::ExchangeResult;
use recast::schema::project::TrustLevel;
use recast::schema::slice::{SliceRecord, SliceStatus};
use recast::state_store::StateStore;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tempfile::TempDir;

// ---- probe ----

fn result(id: &str, body: &str, headers: &[(&str, &str)]) -> ExchangeResult {
    ExchangeResult {
        id: id.to_string(),
        mismatches: Vec::new(),
        transport_error: None,
        actual: Some(ActualResponse {
            status: 200,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: body.as_bytes().to_vec(),
        }),
    }
}

#[test]
fn volatile_locations_find_changed_pointers_and_headers() {
    let a = vec![result("x1", r#"{"id":"a","n":1,"items":[{"t":"10:00"}]}"#, &[("etag", "1")])];
    let b = vec![result("x1", r#"{"id":"b","n":1,"items":[{"t":"10:01"}]}"#, &[("etag", "2")])];
    let v: Vec<String> = volatile_locations(&a, &b).into_iter().map(|f| f.location).collect();
    assert_eq!(v, ["/id", "/items/0/t", "header:etag"]);
}

#[test]
fn volatile_locations_order_pointers_in_key_order_then_headers_by_name() {
    let a = vec![result("x1", r#"{"z":1,"a":1,"m":{"k":1}}"#, &[("x-b", "1"), ("etag", "1")])];
    let b = vec![result("x1", r#"{"z":2,"a":2,"m":{"k":2}}"#, &[("x-b", "2"), ("etag", "2")])];
    let v: Vec<String> = volatile_locations(&a, &b).into_iter().map(|f| f.location).collect();
    assert_eq!(v, ["/a", "/m/k", "/z", "header:etag", "header:x-b"]);
}

#[test]
fn volatile_locations_report_stable_responses_as_empty_and_one_sided_keys_and_text_bodies() {
    let same = vec![result("x1", r#"{"a":1}"#, &[("etag", "1")])];
    assert!(volatile_locations(&same, &same).is_empty());
    let a = vec![result("x1", r#"{"a":1,"gone":true,"list":[1,2]}"#, &[])];
    let b = vec![result("x1", r#"{"a":1,"list":[1]}"#, &[])];
    let v: Vec<String> = volatile_locations(&a, &b).into_iter().map(|f| f.location).collect();
    assert_eq!(v, ["/gone", "/list"]);
    let (t1, t2) = (vec![result("t", "one", &[])], vec![result("t", "two", &[])]);
    assert_eq!(volatile_locations(&t1, &t2)[0].location, "body");
}

// ---- servers and workspaces ----

/// Per path: the answers to cycle through and how many were served.
type Script = Arc<Mutex<BTreeMap<String, (Vec<String>, usize)>>>;

/// A server whose answers per path cycle through a list that the test can replace.
struct SwitchServer {
    url: String,
    addr: String,
    stop: Arc<AtomicBool>,
    script: Script,
    handle: Option<JoinHandle<()>>,
}

fn request_path(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let target = head.lines().next()?.split(' ').nth(1)?.to_string();
    Some(target.split('?').next().unwrap_or("").to_string())
}

impl SwitchServer {
    fn start(routes: &[(&str, &str)]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let script: Script =
            Arc::new(Mutex::new(routes.iter().map(|(p, b)| (p.to_string(), (vec![b.to_string()], 0))).collect()));
        let (stop2, script2) = (stop.clone(), script.clone());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let Some(path) = request_path(&mut stream) else { continue };
                let body = {
                    let mut routes = script2.lock().unwrap();
                    routes.get_mut(&path).map(|(bodies, next)| {
                        let body = bodies[*next % bodies.len()].clone();
                        *next += 1;
                        body
                    })
                };
                let response = match body {
                    Some(body) => format!(
                        "HTTP/1.1 200 X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ),
                    // The health probe and unknown paths.
                    None => "HTTP/1.1 404 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self { url: format!("http://{addr}"), addr, stop, script, handle: Some(handle) }
    }

    /// Replace the answers of `path`; they cycle one per request, starting over.
    fn set(&self, path: &str, bodies: &[&str]) {
        self.script.lock().unwrap().insert(path.to_string(), (bodies.iter().map(|b| b.to_string()).collect(), 0));
    }
}

impl Drop for SwitchServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const ROUTES: [(&str, &str); 3] = [("/r0", r#"{"n":0}"#), ("/r1", r#"{"n":1}"#), ("/r2", r#"{"n":2}"#)];

struct HttpWs {
    _tmp: TempDir,
    ws: PathBuf,
    target: SwitchServer,
    candidate: SwitchServer,
}

fn python() -> &'static str {
    if cfg!(windows) { "python" } else { "python3" }
}

/// A workspace whose target and candidate command Stacks are served by two `SwitchServer`s, plus
/// slice `s1` in Build with no checks.
fn http_ws(trust: TrustLevel) -> HttpWs {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_path_buf();
    let target = SwitchServer::start(&ROUTES);
    let candidate = SwitchServer::start(&ROUTES);
    let t = HttpWs { _tmp: tmp, ws, target, candidate };
    let src = t.ws.join("src");
    fs::create_dir_all(&src).unwrap();
    let trust_arg = match trust {
        TrustLevel::Trusted => "trusted",
        TrustLevel::Prompt => "prompt",
        TrustLevel::SandboxOnly => "sandbox-only",
    };
    let (code, _, err) = t.recast(&["init", "--source-dir", src.to_str().unwrap(), "--trust", trust_arg]);
    assert_eq!(code, 0, "{err}");
    let stack = |url: &str| {
        json!({
            "kind": "command",
            "start": [python(), "-I", "-c", "import time; time.sleep(3600)"],
            "health_url": url,
            "origins": {"app": url},
        })
    };
    t.edit_project(|p| p["stacks"] = json!({"target": stack(&t.target.url), "candidate": stack(&t.candidate.url)}));
    t.reset_slice();
    t
}

impl Drop for HttpWs {
    /// The Stacks leave their `time.sleep` processes running; stop them so nothing outlives the test.
    fn drop(&mut self) {
        for side in ["target", "candidate"] {
            self.recast(&["stack", "down", side]);
        }
    }
}

impl HttpWs {
    fn bin_dir() -> PathBuf {
        Path::new(env!("CARGO_BIN_EXE_recast")).parent().unwrap().to_path_buf()
    }

    fn recast_env(&self, args: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
        // `CheckSpec` commands start with the bare program name `recast`.
        let mut dirs = vec![Self::bin_dir()];
        dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
        let path = std::env::join_paths(dirs).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_recast"))
            .envs(envs.iter().copied())
            .env("PATH", path)
            .current_dir(&self.ws)
            .env("HOME", &self.ws)
            .env("USERPROFILE", &self.ws)
            .env_remove("RECAST_CONFIRM_TARGET_EXEC")
            .args(args)
            .output()
            .unwrap();
        (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string())
    }

    fn recast(&self, args: &[&str]) -> (i32, String, String) {
        self.recast_env(args, &[])
    }

    fn edit_project(&self, f: impl FnOnce(&mut Value)) {
        let path = self.ws.join(".recast/project.json");
        let mut project: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        f(&mut project);
        fs::write(&path, serde_json::to_string_pretty(&project).unwrap()).unwrap();
    }

    /// Slice `s1` in Build with no failures, after Recon.
    fn reset_slice(&self) {
        let store = StateStore::new(&self.ws);
        store
            .mutate_atomically(|snap| {
                snap.state.recon_completed = true;
                let existing = snap.slices.remove("s1");
                let mut s1 = SliceRecord::planned("s1", "core", 1, vec![]);
                s1.status = SliceStatus::Build;
                s1.checks = existing.map(|s| s.checks).unwrap_or_default();
                snap.slices.insert("s1".into(), s1);
                Ok(())
            })
            .unwrap();
    }

    fn slice(&self) -> SliceRecord {
        StateStore::new(&self.ws).load_slice("s1").unwrap()
    }

    fn slice_check(&self, slice: &str, id: &str) -> Value {
        let text = fs::read_to_string(self.ws.join(format!(".recast/slices/{slice}/slice.json"))).unwrap();
        let slice: Value = serde_json::from_str(&text).unwrap();
        slice["checks"].as_array().unwrap().iter().find(|c| c["id"] == id).unwrap_or_else(|| panic!("no check {id}: {slice}")).clone()
    }
}

fn write_exchanges(path: &Path, count: usize) {
    let exchanges: Vec<Value> = (0..count)
        .map(|i| json!({"id": format!("e{i}"), "request": {"method": "GET", "path": format!("/r{i}")}, "expect": {"status": 200, "body": {"json": {"n": i}}}}))
        .collect();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, json!({"schema_version": 1, "exchanges": exchanges}).to_string()).unwrap();
}

fn write_exchanges_with_secret(path: &Path, name: &str) {
    let ex = json!({"id": "s", "request": {"method": "GET", "path": "/r0", "headers": {"X-Key": format!("${{secret:{name}}}")}}, "expect": {"status": 200}});
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, json!({"schema_version": 1, "exchanges": [ex]}).to_string()).unwrap();
}

fn write_weak_html(path: &Path) {
    let ex = json!({"id": "page", "weak": true, "request": {"method": "GET", "path": "/r0"}, "expect": {"status": 200, "headers": {"content-type": "text/html"}}});
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, json!({"schema_version": 1, "exchanges": [ex]}).to_string()).unwrap();
}

// ---- CLI ----

#[test]
fn check_add_writes_per_check_dir_timeout_and_golden() {
    let t = http_ws(TrustLevel::Trusted); // both Stacks reset by `recreate`, wait 180
    write_exchanges(&t.ws.join("pool/orders.json"), 3);
    fs::write(t.ws.join("pool/seed.json"), r#"{"entities":{}}"#).unwrap();
    let (c, _, e) = t.recast(&["http", "check-add", "s1", "--exchanges", "pool/orders.json", "--id", "chk-http-orders"]);
    assert_eq!(c, 0, "{e}");
    let dir = t.ws.join(".recast/slices/s1/checks/chk-http-orders");
    assert!(dir.join("exchanges.json").is_file() && dir.join("baseline.golden").is_file());
    assert!(dir.join("seed.json").is_file(), "seed.json next to the fixture is copied");
    let check = t.slice_check("s1", "chk-http-orders");
    assert_eq!(check["timeout_secs"], 2 * (180 + 180) + 2 * 3 + 60);
    assert_eq!(check["baseline_command"][6], "target");
    assert_eq!(check["fixtures_dir"], ".recast/slices/s1/checks/chk-http-orders");
    assert_eq!(
        check["command"],
        json!([
            "recast", "http", "replay", "--exchanges", ".recast/slices/s1/checks/chk-http-orders/exchanges.json", "--side", "candidate",
            "--reset", "--report", ".recast/slices/s1/runs/chk-http-orders-http-diff.json"
        ])
    );
    let golden = fs::read_to_string(dir.join("baseline.golden")).unwrap();
    assert_eq!(golden.lines().count(), 3);
    assert!(golden.ends_with("}\n") && !golden.ends_with("\n\n"), "{golden:?}");
    // The golden is exactly what the baseline command prints.
    let (c, out, e) = t.recast(&[
        "http", "replay", "--exchanges", ".recast/slices/s1/checks/chk-http-orders/exchanges.json", "--side", "target", "--reset", "--emit-transcript",
    ]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(out, golden);
}

#[test]
fn check_add_defaults_the_id_and_keeps_each_check_in_its_own_directory() {
    let t = http_ws(TrustLevel::Trusted);
    write_exchanges(&t.ws.join("pool/a.json"), 1);
    write_exchanges(&t.ws.join("pool/b.json"), 2);
    for f in ["pool/a.json", "pool/b.json"] {
        assert_eq!(t.recast(&["http", "check-add", "s1", "--exchanges", f, "--no-golden"]).0, 0);
    }
    let a = t.ws.join(".recast/slices/s1/checks/chk-http-1/exchanges.json");
    let b = t.ws.join(".recast/slices/s1/checks/chk-http-2/exchanges.json");
    assert!(a.is_file() && b.is_file());
    assert!(!t.ws.join(".recast/slices/s1/checks/chk-http-1/baseline.golden").exists());
    assert_ne!(fs::read_to_string(a).unwrap(), fs::read_to_string(b).unwrap());
}

#[test]
fn check_add_can_refresh_a_golden_from_the_checks_own_fixture() {
    let t = http_ws(TrustLevel::Trusted);
    write_exchanges(&t.ws.join("pool/orders.json"), 3);
    assert_eq!(t.recast(&["http", "check-add", "s1", "--exchanges", "pool/orders.json", "--id", "chk-http-1"]).0, 0);
    let dir = t.ws.join(".recast/slices/s1/checks/chk-http-1");
    let (fixture, golden) = (fs::read(dir.join("exchanges.json")).unwrap(), fs::read(dir.join("baseline.golden")).unwrap());
    fs::write(dir.join("baseline.golden"), "stale\n").unwrap();
    let own = ".recast/slices/s1/checks/chk-http-1/exchanges.json";
    let (c, _, e) = t.recast(&["http", "check-add", "s1", "--exchanges", own, "--id", "chk-http-1"]);
    assert_eq!(c, 0, "{e}");
    let after = fs::read(dir.join("exchanges.json")).unwrap();
    assert!(!after.is_empty());
    assert_eq!(after, fixture);
    assert_eq!(fs::read(dir.join("baseline.golden")).unwrap(), golden);
    assert_eq!(t.slice().checks.len(), 1);
}

#[test]
fn check_add_refuses_unresolved_secrets_and_weak_under_strict() {
    let t = http_ws(TrustLevel::Trusted);
    write_exchanges_with_secret(&t.ws.join("pool/a.json"), "NOT_SET_ANYWHERE");
    assert_eq!(t.recast(&["http", "check-add", "s1", "--exchanges", "pool/a.json", "--no-golden"]).0, 1);
    // A secret the environment supplies is accepted.
    let ok = t.recast_env(&["http", "check-add", "s1", "--exchanges", "pool/a.json", "--no-golden"], &[("RECAST_SECRET_NOT_SET_ANYWHERE", "v")]);
    assert_eq!(ok.0, 0, "{}", ok.2);
    write_weak_html(&t.ws.join("pool/b.json"));
    assert_eq!(t.recast(&["http", "check-add", "s1", "--exchanges", "pool/b.json", "--no-golden", "--strict"]).0, 1);
    // Without --strict a weak Exchange is only a warning line.
    let (c, out, e) = t.recast(&["http", "check-add", "s1", "--exchanges", "pool/b.json", "--no-golden", "--id", "chk-weak"]);
    assert_eq!(c, 0, "{e}");
    assert_eq!(out.lines().filter(|l| l.starts_with("warning:") && l.contains("page")).count(), 1, "{out}");
    // A refusal stores nothing.
    let ids: Vec<String> = t.slice().checks.into_iter().map(|c| c.id).collect();
    assert_eq!(ids, ["chk-http-1", "chk-weak"]);
    assert!(!t.ws.join(".recast/slices/s1/checks/chk-http-2").exists());
}

#[test]
fn check_add_under_prompt_needs_confirmation_before_any_reset_and_probe_needs_two_runs() {
    let t = http_ws(TrustLevel::Prompt);
    write_exchanges(&t.ws.join("pool/orders.json"), 3);
    let (c, out, _) = t.recast(&["--json", "http", "check-add", "s1", "--exchanges", "pool/orders.json"]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "trust_denied");
    assert!(t.slice().checks.is_empty());
    let (c, out, _) = t.recast(&["--json", "http", "probe", "--exchanges", "pool/orders.json", "--side", "target", "--runs", "1", "--confirm-target-exec"]);
    assert_eq!(c, 2);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["error_code"], "schema_invalid");
}

#[test]
fn probe_lists_the_pointers_that_changed_between_runs() {
    let t = http_ws(TrustLevel::Trusted);
    t.target.set("/r0", &[r#"{"n":0,"stamp":"a","fixed":1}"#, r#"{"n":0,"stamp":"b","fixed":1}"#]);
    write_exchanges(&t.ws.join("pool/orders.json"), 1);
    let (c, out, e) = t.recast(&["--json", "http", "probe", "--exchanges", "pool/orders.json", "--side", "target"]);
    assert_eq!(c, 0, "{e}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["volatile"], json!([{"exchange": "e0", "location": "/stamp"}]));
    // Stable responses report nothing.
    t.target.set("/r0", &[r#"{"n":0}"#]);
    let (c, out, _) = t.recast(&["--json", "http", "probe", "--exchanges", "pool/orders.json", "--side", "target", "--runs", "3"]);
    assert_eq!(c, 0);
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["volatile"], json!([]));
}

fn check_json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or_else(|e| panic!("{e}: {out}"))
}

#[test]
fn slice_check_routes_builder_on_candidate_mismatch_and_analyst_on_stable_drift() {
    let t = http_ws(TrustLevel::Trusted);
    write_exchanges(&t.ws.join("pool/orders.json"), 3);
    let (c, _, e) = t.recast(&["http", "check-add", "s1", "--exchanges", "pool/orders.json", "--id", "chk-http-orders"]);
    assert_eq!(c, 0, "{e}");
    let report = t.ws.join(".recast/slices/s1/runs/chk-http-orders-http-diff.json");

    // 0. Everything matches.
    let (c, out, e) = t.recast(&["slice", "check", "s1", "--json"]);
    assert_eq!(c, 0, "{out}{e}");

    // 1. A Candidate that answers differently routes the Builder and leaves a diff report.
    t.reset_slice();
    t.candidate.set("/r1", &[r#"{"n":99}"#]);
    let (c, out, e) = t.recast(&["slice", "check", "s1", "--json"]);
    assert_eq!(c, 1, "{out}{e}");
    assert_eq!(t.slice().last_route.unwrap().target, recast::schema::slice::RouteTarget::Builder);
    let r = check_json(&fs::read_to_string(&report).unwrap());
    assert_eq!(r["exchanges"][1]["ok"], false);
    assert_eq!(r["exchanges"][1]["mismatches"][0]["location"], "/n");
    t.candidate.set("/r1", &[r#"{"n":1}"#]);

    // 2. A Target that changed (the same way on both baseline runs) is stable drift for the Analyst.
    t.reset_slice();
    t.target.set("/r0", &[r#"{"n":50}"#]);
    let (c, out, e) = t.recast(&["slice", "check", "s1", "--json"]);
    assert_eq!(c, 1, "{out}{e}");
    assert_eq!(t.slice().last_route.unwrap().target, recast::schema::slice::RouteTarget::Analyst);

    // 3. A Target that answers differently on each baseline run is unstable: exit 2, nothing counted or routed.
    t.reset_slice();
    let before = t.slice();
    t.target.set("/r0", &[r#"{"n":1}"#, r#"{"n":2}"#]);
    let (c, out, e) = t.recast(&["slice", "check", "s1", "--json"]);
    assert_eq!(c, 2, "{out}{e}");
    assert_eq!(check_json(&out)["error_code"], "baseline_unstable");
    let after = t.slice();
    assert_eq!(after.consecutive_check_failures, before.consecutive_check_failures);
    assert_eq!(after.last_route, before.last_route);
    t.target.set("/r0", &[r#"{"n":0}"#]);

    // 4. Under `prompt`, the baseline replay needs the confirmation, which reaches it through the environment.
    t.edit_project(|p| p["target"]["trust"] = json!("prompt"));
    t.reset_slice();
    let (c, out, _) = t.recast(&["slice", "check", "s1", "--json"]);
    assert_eq!(c, 2, "{out}");
    assert_eq!(check_json(&out)["error_code"], "trust_denied");
    let (c, out, e) = t.recast(&["slice", "check", "s1", "--confirm-target-exec", "--json"]);
    assert_eq!(c, 0, "{out}{e}");
    assert!(!out.contains("trust_denied"), "{out}");
}
