//! `recast http` subcommands: `replay`, `import-har`, `probe`, `check-add`, `record`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::bridge_host::{BridgeHost, BridgeResponse};
use crate::check_runner::OsCommandRunner;
use crate::error::{RecastError, Result};
use crate::http_parity::import::{import_har_file, import_human, import_summary};
use crate::http_parity::model::{load_exchange_file, parse_exchange_file, ExchangeFile, Matcher};
use crate::http_parity::probe::{volatile_across, VolatileField};
use crate::http_parity::replay::{
    check_references, format_transcript, replay, transcript_lines, unresolved_secrets, ExchangeResult, ReplayOptions,
};
use crate::http_parity::secrets::WorkspaceSecrets;
use crate::schema::project::TrustLevel;
use crate::schema::slice::{CheckKind, CheckSpec};
use crate::schema::stack::{ResetStrategy, StackConfig, StackSide};
use crate::schema::validate_safe_id;
use crate::stacks::health::UreqHealthProbe;
use crate::stacks::process::OsProcessLauncher;
use crate::stacks::{free_port, stack_reset, unhealthy_log_path, StackEnv};
use crate::state_store::StateStore;
use crate::trust_guard::{self, confirmation_from_process, TrustAction};
use crate::workflow_engine;

use super::stacks::{side_of, SideArg};
use super::workspace::{register_evidence_bytes, resolve_home_dir};
use super::CommandOutput;

#[derive(Debug, Subcommand)]
pub enum HttpCommands {
    /// Replay recorded Exchanges against a Stack and compare the responses
    Replay(ReplayArgs),
    /// Import a recorded HAR into redacted, correlated Exchanges and an import report
    ImportHar(ImportHarArgs),
    /// Replay twice against a reset Target Stack and list the response locations that differed
    Probe(ProbeArgs),
    /// Add a Parity Check that replays Exchanges against the Candidate and the Target baseline
    CheckAdd(HttpCheckAddArgs),
    /// Record a session against the Target Stack (browser or reverse proxy) and import it
    Record(RecordArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum RecordMode {
    /// A headed Chromium window recording a HAR until it is closed
    Browser,
    /// One reverse proxy per origin; point your client at the printed ports
    Proxy,
}

#[derive(Debug, Args)]
pub struct RecordArgs {
    /// Stack to record against (only `target`)
    #[arg(long, value_enum)]
    pub side: SideArg,

    #[arg(long, value_enum, default_value = "browser")]
    pub mode: RecordMode,

    /// Session name; the Exchanges go to `.recast/exchanges/<name>.json` (default `session-<yyyymmdd-hhmmss>`)
    #[arg(long)]
    pub name: Option<String>,

    /// Proxy mode: seconds every reverse proxy stays up
    #[arg(long, default_value_t = 300)]
    pub duration_secs: u64,

    /// Origin to record (default: `app` in browser mode, every origin in proxy mode)
    #[arg(long, value_name = "KEY")]
    pub origin_key: Option<String>,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct ProbeArgs {
    /// Exchange fixture file
    #[arg(long, value_name = "FILE")]
    pub exchanges: PathBuf,

    /// Stack to probe (only `target`)
    #[arg(long, value_enum)]
    pub side: SideArg,

    /// Number of runs; every run is compared with the first (at least 2)
    #[arg(long, default_value_t = 2)]
    pub runs: u32,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
#[value(rename_all = "kebab-case")]
pub enum HttpCheckKind {
    Parity,
    Regression,
}

#[derive(Debug, Args)]
pub struct HttpCheckAddArgs {
    /// Slice ID
    pub slice: String,

    /// Exchange fixture file (copied into the check directory)
    #[arg(long, value_name = "FILE")]
    pub exchanges: PathBuf,

    /// Check ID (defaults to the first unused `chk-http-N`)
    #[arg(long)]
    pub id: Option<String>,

    #[arg(long, value_enum, default_value = "parity")]
    pub kind: HttpCheckKind,

    /// Refuse weak Exchanges
    #[arg(long)]
    pub strict: bool,

    /// Do not record `baseline.golden` from the Target
    #[arg(long)]
    pub no_golden: bool,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

#[derive(Debug, Args)]
pub struct ImportHarArgs {
    /// HAR file to import
    #[arg(long, value_name = "FILE")]
    pub har: PathBuf,

    /// Origin to keep as key=url (repeatable)
    #[arg(long, value_name = "KEY=URL", required = true)]
    pub origin: Vec<String>,

    /// Exchange fixture to write; the report goes next to it as `.report.json`
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,

    /// Keep static assets (.js, .css, images, fonts, .map)
    #[arg(long)]
    pub include_static: bool,

    /// Keep only request paths matching this regex
    #[arg(long, value_name = "RE")]
    pub include_path: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Exchange fixture file
    #[arg(long, value_name = "FILE")]
    pub exchanges: PathBuf,

    /// Replay against the origins of this Stack
    #[arg(long, value_enum, conflicts_with = "base_url")]
    pub side: Option<SideArg>,

    /// Origin override as key=url (repeatable); an unmanaged Stack
    #[arg(long = "base-url", value_name = "KEY=URL")]
    pub base_url: Vec<String>,

    /// Reset the Stack before replaying (needs --side)
    #[arg(long)]
    pub reset: bool,

    /// Print only the transcript lines to stdout
    #[arg(long)]
    pub emit_transcript: bool,

    /// Write the replay report JSON to this path
    #[arg(long, value_name = "PATH")]
    pub report: Option<PathBuf>,

    /// Send mutating methods to an unmanaged Stack (needs the `trusted` Trust Level)
    #[arg(long)]
    pub allow_mutating: bool,

    /// Confirm dynamic Target execution under the `prompt` Trust Level
    #[arg(long)]
    pub confirm_target_exec: bool,
}

pub(crate) fn cmd_http(store: &StateStore, command: HttpCommands) -> Result<CommandOutput> {
    match command {
        HttpCommands::Replay(args) => cmd_replay(store, args),
        HttpCommands::ImportHar(args) => cmd_import_har(args),
        HttpCommands::Probe(args) => cmd_probe(store, args),
        HttpCommands::CheckAdd(args) => cmd_check_add(store, args),
        HttpCommands::Record(args) => cmd_record(store, args),
    }
}

fn with_env<T>(store: &StateStore, confirm: bool, f: impl FnOnce(&StackEnv) -> Result<T>) -> Result<T> {
    let project = store.load_project()?;
    let env = StackEnv {
        store,
        project: &project,
        runner: &OsCommandRunner,
        launcher: &OsProcessLauncher,
        health: &UreqHealthProbe,
        confirmation: confirmation_from_process(confirm),
    };
    f(&env)
}

/// Resets the Target Stack, then replays every Exchange against it. A transport failure is exit 2.
fn replay_on_target(env: &StackEnv, file: &ExchangeFile) -> Result<Vec<ExchangeResult>> {
    let config = crate::stacks::resolve(env, StackSide::Target, "http replay", true)?;
    stack_reset(env, StackSide::Target)?;
    let opts = ReplayOptions { origins: config.origins.clone(), read_only: false, request_timeout_secs: 30 };
    let results = replay(file, &opts, &WorkspaceSecrets::new(env.store.root()))?;
    match results.iter().find_map(|r| r.transport_error.clone()) {
        Some(message) => Err(RecastError::HttpTransport { message }),
        None => Ok(results),
    }
}

/// Replays `file` `runs` times, each against a freshly reset Target Stack, and lists what differed.
fn probe_runs(env: &StackEnv, file: &ExchangeFile, runs: u32) -> Result<Vec<VolatileField>> {
    let results = (0..runs).map(|_| replay_on_target(env, file)).collect::<Result<Vec<_>>>()?;
    let slices: Vec<&[ExchangeResult]> = results.iter().map(Vec::as_slice).collect();
    Ok(volatile_across(&slices))
}

fn cmd_probe(store: &StateStore, args: ProbeArgs) -> Result<CommandOutput> {
    if args.runs < 2 {
        return Err(RecastError::SchemaInvalid { message: "--runs must be at least 2".to_string() });
    }
    if side_of(args.side) != StackSide::Target {
        return Err(RecastError::SchemaInvalid { message: "http probe runs against the Target Stack: pass --side target".to_string() });
    }
    let file = load_exchange_file(&args.exchanges)?;
    check_references(&file, &WorkspaceSecrets::new(store.root()))?;
    let volatile = with_env(store, args.confirm_target_exec, |env| probe_runs(env, &file, args.runs))?;
    let human = if volatile.is_empty() {
        format!("No differences across {} runs.", args.runs)
    } else {
        volatile.iter().map(|f: &VolatileField| format!("{}: {}", f.exchange, f.location)).collect::<Vec<_>>().join("\n")
    };
    Ok(CommandOutput::ok(json!({"ok": true, "runs": args.runs, "volatile": volatile}), human))
}

/// Seconds a check may run: two reset-and-wait cycles, 2 s per Exchange, and a minute of slack.
fn check_timeout_secs(env: &StackEnv, exchange_count: usize) -> Result<u64> {
    let config = env.project.stacks.get(StackSide::Target).ok_or_else(|| RecastError::GateBlocked {
        message: "no target Stack configured; run recast stack set target".to_string(),
    })?;
    let reset_budget = match config.reset {
        ResetStrategy::Restore => 30,
        ResetStrategy::Recreate => config.wait_timeout_secs,
    };
    Ok(2 * (reset_budget + config.wait_timeout_secs) + 2 * exchange_count as u64 + 60)
}

fn cmd_check_add(store: &StateStore, args: HttpCheckAddArgs) -> Result<CommandOutput> {
    validate_safe_id(&args.slice)?;
    if let Some(id) = &args.id {
        validate_safe_id(id)?;
    }
    // Read once: the fixture is parsed, replayed for the golden, and stored from these same bytes.
    // (The source may be the check directory's own copy, which must not be copied onto itself.)
    let fixture_bytes = std::fs::read(&args.exchanges)?;
    let fixture_text = String::from_utf8(fixture_bytes.clone()).map_err(|e| RecastError::SchemaInvalid {
        message: format!("{}: not valid UTF-8: {e}", args.exchanges.display()),
    })?;
    let file = parse_exchange_file(&args.exchanges, &fixture_text)?;
    let seed_bytes = match args.exchanges.parent().map(|p| p.join("seed.json")).filter(|p| p.is_file()) {
        Some(seed) => Some(std::fs::read(seed)?),
        None => None,
    };
    let secrets = WorkspaceSecrets::new(store.root());
    let missing = unresolved_secrets(&file, &secrets);
    if !missing.is_empty() {
        let list: Vec<String> = missing.iter().map(|(ex, name)| format!("`{name}` (Exchange `{ex}`)")).collect();
        return Err(RecastError::GateBlocked {
            message: format!(
                "no secret available for {}; set RECAST_SECRET_<NAME> or add it to .recast/secrets.local.env",
                list.join(", ")
            ),
        });
    }
    let weak: Vec<&str> = file.exchanges.iter().filter(|ex| ex.weak).map(|ex| ex.id.as_str()).collect();
    if args.strict && !weak.is_empty() {
        return Err(RecastError::GateBlocked {
            message: format!("--strict refuses weak Exchanges: {}; add text_contains assertions first", weak.join(", ")),
        });
    }
    check_references(&file, &secrets)?;

    let existing = store.load_slice(&args.slice)?;
    let id = args.id.clone().unwrap_or_else(|| {
        (1..).map(|n| format!("chk-http-{n}")).find(|c| !existing.checks.iter().any(|e| &e.id == c)).unwrap_or_default()
    });
    validate_safe_id(&id)?;
    if existing.checks_locked && existing.checks.iter().any(|c| c.id == id) {
        return Err(RecastError::GateBlocked {
            message: format!("cannot overwrite locked check '{id}' on slice '{}'", args.slice),
        });
    }

    let dir = store.slice_dir(&args.slice)?.join("checks").join(&id);
    let relative_dir = format!(".recast/slices/{}/checks/{id}", args.slice);
    let copied = format!("{relative_dir}/exchanges.json");
    let report = format!(".recast/slices/{}/runs/{id}-http-diff.json", args.slice);
    let strings = |parts: &[&str]| parts.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    let command = strings(&[
        "recast", "http", "replay", "--exchanges", &copied, "--side", "candidate", "--reset", "--report", &report,
    ]);
    let baseline_command =
        strings(&["recast", "http", "replay", "--exchanges", &copied, "--side", "target", "--reset", "--emit-transcript"]);

    // Trust-gated: resets and replays against the managed Target Stack before anything is stored.
    let (timeout_secs, golden) = with_env(store, args.confirm_target_exec, |env| {
        let timeout = check_timeout_secs(env, file.exchanges.len())?;
        let golden = if args.no_golden {
            None
        } else {
            let results = replay_on_target(env, &file)?;
            Some(format_transcript(&transcript_lines(&file, &results)))
        };
        Ok((timeout, golden))
    })?;

    let spec = CheckSpec {
        id: id.clone(),
        kind: match args.kind {
            HttpCheckKind::Parity => CheckKind::Parity,
            HttpCheckKind::Regression => CheckKind::Regression,
        },
        command,
        baseline_command: Some(baseline_command),
        fixtures_dir: relative_dir,
        timeout_secs,
        ui: None,
    };
    // The lock and duplicate-id checks run first; the files are written only once the check is accepted.
    store.mutate_atomically(|snap| {
        workflow_engine::add_slice_check(&mut snap.slices, &args.slice, spec.clone())?;
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("exchanges.json"), &fixture_bytes)?;
        if let Some(seed) = &seed_bytes {
            std::fs::write(dir.join("seed.json"), seed)?;
        }
        if let Some(text) = &golden {
            std::fs::write(dir.join("baseline.golden"), text)?;
        }
        Ok(())
    })?;

    let mut lines = vec![format!("Recorded HTTP check '{id}' on slice '{}' ({} Exchanges).", args.slice, file.exchanges.len())];
    lines.extend(weak.iter().map(|w| format!("warning: Exchange {w} is weak (add text_contains assertions)")));
    Ok(CommandOutput::ok(
        json!({"ok": true, "slice": args.slice, "check": spec, "golden": golden.is_some(), "weak_exchanges": weak}),
        lines.join("\n"),
    ))
}

fn cmd_import_har(args: ImportHarArgs) -> Result<CommandOutput> {
    let origins = parse_key_urls("--origin", &args.origin)?;
    let report = import_har_file(&args.har, origins, args.include_static, args.include_path.as_deref(), &args.out)?;
    let human = import_human(&report, &args.out);
    Ok(CommandOutput::ok(import_summary(&report, &args.out), human))
}

fn parse_base_urls(pairs: &[String]) -> Result<BTreeMap<String, String>> {
    parse_key_urls("--base-url", pairs)
}

fn parse_key_urls(flag: &str, pairs: &[String]) -> Result<BTreeMap<String, String>> {
    pairs
        .iter()
        .map(|pair| match pair.split_once('=') {
            Some((key, url)) if !key.is_empty() && !url.is_empty() => Ok((key.to_string(), url.to_string())),
            _ => Err(RecastError::SchemaInvalid { message: format!("{flag} expects key=url, got '{pair}'") }),
        })
        .collect()
}

fn mismatch_json(m: &crate::http_parity::compare::Mismatch) -> Value {
    json!({
        "exchange": m.exchange,
        "kind": m.kind,
        "location": m.location,
        "expected": m.expected,
        "actual": m.actual,
    })
}

/// Exchanges that use an `any` Mask and `weak` Exchanges are listed even when everything matches.
fn discouraged(file: &ExchangeFile) -> (Vec<String>, Vec<String>) {
    let any: BTreeSet<String> = file
        .exchanges
        .iter()
        .filter(|ex| ex.masks.iter().any(|m| matches!(Matcher::parse(&m.matcher), Ok(Matcher::Any))))
        .map(|ex| ex.id.clone())
        .collect();
    let weak = file.exchanges.iter().filter(|ex| ex.weak).map(|ex| ex.id.clone()).collect();
    (any.into_iter().collect(), weak)
}

fn build_report(file: &ExchangeFile, results: &[ExchangeResult], stack_error: Option<&str>, logs: Option<&str>) -> Value {
    let exchanges: Vec<Value> = results
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "ok": r.mismatches.is_empty() && r.transport_error.is_none(),
                "mismatches": r.mismatches.iter().map(mismatch_json).collect::<Vec<_>>(),
                "transport_error": r.transport_error,
            })
        })
        .collect();
    let (any_mask, weak) = discouraged(file);
    json!({
        "exchanges": exchanges,
        "stack_error": stack_error,
        "logs": logs,
        "any_mask_exchanges": any_mask,
        "weak_exchanges": weak,
    })
}

fn write_report(args: &ReplayArgs, report: &Value) -> Result<()> {
    if let Some(path) = &args.report {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(report)?)?;
    }
    Ok(())
}

fn human_summary(report: &Value) -> String {
    let exchanges = report["exchanges"].as_array().cloned().unwrap_or_default();
    let mut lines: Vec<String> = exchanges
        .iter()
        .map(|e| {
            let state = if e["ok"] == true { "ok" } else { "FAILED" };
            format!("{}: {state}", e["id"].as_str().unwrap_or("?"))
        })
        .collect();
    if let Some(msg) = report["stack_error"].as_str() {
        lines.push(format!("stack error: {msg}"));
    }
    for (key, label) in [("any_mask_exchanges", "uses an `any` Mask"), ("weak_exchanges", "is weak")] {
        for id in report[key].as_array().into_iter().flatten().filter_map(Value::as_str) {
            lines.push(format!("note: Exchange {id} {label}"));
        }
    }
    lines.join("\n")
}

fn finish(args: &ReplayArgs, report: Value, exit_code: i32) -> Result<CommandOutput> {
    write_report(args, &report)?;
    let human = human_summary(&report);
    Ok(CommandOutput { exit_code, json: report, human, raw: None })
}

fn cmd_replay(store: &StateStore, args: ReplayArgs) -> Result<CommandOutput> {
    let file = load_exchange_file(&args.exchanges)?;
    let side = args.side.map(side_of);
    if side.is_none() && args.base_url.is_empty() {
        return Err(RecastError::SchemaInvalid { message: "http replay needs --side or --base-url".to_string() });
    }
    if args.reset && side.is_none() {
        return Err(RecastError::SchemaInvalid { message: "--reset needs --side".to_string() });
    }
    // An invalid fixture must never reset a Stack or send a request.
    check_references(&file, &WorkspaceSecrets::new(store.root()))?;
    let project = if store.exists() { Some(store.load_project()?) } else { None };
    let trust = project.as_ref().map_or(TrustLevel::Prompt, |p| p.target.trust);
    let confirmation = confirmation_from_process(args.confirm_target_exec);

    let stack_env = project.as_ref().map(|project| StackEnv {
        store,
        project,
        runner: &OsCommandRunner,
        launcher: &OsProcessLauncher,
        health: &UreqHealthProbe,
        confirmation,
    });
    let gate = |target: &str| {
        trust_guard::authorize(
            trust,
            &TrustAction {
                tool: "http replay".to_string(),
                description: "replay Exchanges against a Stack".to_string(),
                target: target.to_string(),
            },
            confirmation,
        )
    };
    let (origins, managed) = match side {
        Some(side) => {
            let env = stack_env.as_ref().ok_or_else(|| RecastError::NotFound { message: "no Recast workspace".to_string() })?;
            // Gates the Target Stack and any Candidate Stack with borrowed Components.
            let config = crate::stacks::resolve(env, side, "http replay", true)?;
            (config.origins.clone(), config.managed)
        }
        None => {
            gate(project.as_ref().map_or("", |p| p.target.location.as_str()))?;
            (parse_base_urls(&args.base_url)?, false)
        }
    };
    let read_only = !managed && !(args.allow_mutating && trust == TrustLevel::Trusted);
    let candidate = side == Some(StackSide::Candidate);

    if args.reset {
        let side = side.expect("--reset needs --side");
        let env = stack_env.as_ref().expect("a Stack side needs a workspace");
        match stack_reset(env, side) {
            Ok(()) => {}
            Err(RecastError::StackUnhealthy { message }) if candidate && !args.emit_transcript => {
                // The Stack code stored the unhealthy tail; a failed store is named in the message.
                let logs = unhealthy_log_path(&message);
                return finish(&args, build_report(&file, &[], Some(&message), logs.as_deref()), 1);
            }
            Err(e) => return Err(e),
        }
    }

    let opts = ReplayOptions { origins, read_only, request_timeout_secs: 30 };
    let results = replay(&file, &opts, &WorkspaceSecrets::new(store.root()))?;
    let report = build_report(&file, &results, None, None);

    let transport = results.iter().find_map(|r| r.transport_error.clone());
    if let Some(message) = transport.as_ref().filter(|_| !candidate || args.emit_transcript) {
        write_report(&args, &report)?;
        return Err(RecastError::HttpTransport { message: message.clone() });
    }
    if args.emit_transcript {
        if let Some(guard) = results.iter().find(|r| r.mismatches.iter().any(|m| m.kind == "guard")) {
            write_report(&args, &report)?;
            return Err(RecastError::TrustDenied {
                message: format!("Exchange `{}`: mutating method blocked on unmanaged Stack; pass --allow-mutating under `trusted`", guard.id),
            });
        }
        write_report(&args, &report)?;
        return Ok(CommandOutput::raw(format_transcript(&transcript_lines(&file, &results))));
    }
    let failed = transport.is_some() || results.iter().any(|r| !r.mismatches.is_empty());
    finish(&args, report, i32::from(failed))
}

/// Seconds a browser session may stay open before the bridge closes it and flushes the HAR.
const BROWSER_RECORD_SECS: u64 = 3600;
/// Runs of the probe that follows an import.
const RECORD_PROBE_RUNS: u32 = 2;

/// An origin as `(key, url)`.
type Origin = (String, String);

/// One HAR a bridge left in the `Vault`.
struct Capture {
    /// The origin a proxy recorded; `None` for a browser session, which covers every origin.
    origin: Option<(String, String)>,
    har_vault_path: String,
    entry_count: u64,
    timed_out: bool,
}

fn capture_from(origin: Option<(String, String)>, resp: &BridgeResponse) -> Result<Capture> {
    let har_vault_path = resp.summary["har_vault_path"].as_str().map(str::to_string).ok_or_else(|| RecastError::ToolError {
        tool: "http record".to_string(),
        message: "the bridge did not report a har_vault_path".to_string(),
    })?;
    Ok(Capture {
        origin,
        har_vault_path,
        entry_count: resp.summary["entry_count"].as_u64().unwrap_or(0),
        timed_out: resp.summary["timed_out"].as_bool().unwrap_or(false),
    })
}

/// The `(key, url)` pairs to record: `--origin-key`, else `app` (browser) or every origin (proxy).
fn record_targets(config: &StackConfig, args: &RecordArgs) -> Result<Vec<(String, String)>> {
    let known = || config.origins.keys().cloned().collect::<Vec<_>>().join(", ");
    let wanted = match (&args.origin_key, args.mode) {
        (Some(key), _) => Some(key.as_str()),
        // `app`, else the only origin; with several and no `app` the lookup below fails listing the keys.
        (None, RecordMode::Browser) if config.origins.len() == 1 && !config.origins.contains_key("app") => {
            config.origins.keys().next().map(String::as_str)
        }
        (None, RecordMode::Browser) => Some("app"),
        (None, RecordMode::Proxy) => None,
    };
    match wanted {
        Some(key) => {
            let url = config.origins.get(key).ok_or_else(|| RecastError::SchemaInvalid {
                message: format!("origin '{key}' is not an origin of the target Stack (known: {}); pass --origin-key", known()),
            })?;
            Ok(vec![(key.to_string(), url.clone())])
        }
        None if config.origins.is_empty() => {
            Err(RecastError::SchemaInvalid { message: "the target Stack has no origins to record".to_string() })
        }
        None => Ok(config.origins.iter().map(|(k, v)| (k.clone(), v.clone())).collect()),
    }
}

fn capture_browser(host: &BridgeHost, store: &StateStore, url: &str) -> Result<Vec<Capture>> {
    let resp = host.invoke_one_shot(
        &OsCommandRunner,
        "recast_bridges.web_cdp",
        "har_record",
        json!({"url": url, "timeout_secs": BROWSER_RECORD_SECS, "headless": false}),
        &store.vault_dir(),
        BROWSER_RECORD_SECS + 60,
    )?;
    Ok(vec![capture_from(None, &resp)?])
}

/// One reverse proxy per origin, each on its own free port, all running at once for `duration_secs`.
fn capture_proxies(host: &BridgeHost, store: &StateStore, targets: &[(String, String)], duration_secs: u64) -> Result<Vec<(Origin, Result<Capture>)>> {
    let mut ports: Vec<u16> = Vec::new();
    for _ in targets {
        // The port is released again before the bridge binds it, so make sure no two proxies are given the same one.
        let port = loop {
            let port = free_port(None)?;
            if !ports.contains(&port) {
                break port;
            }
        };
        ports.push(port);
    }
    for ((_, url), port) in targets.iter().zip(&ports) {
        eprintln!("Point your client at http://127.0.0.1:{port} for {url}");
    }
    let vault = store.vault_dir();
    let results: Vec<Result<BridgeResponse>> = std::thread::scope(|scope| {
        let handles: Vec<_> = targets
            .iter()
            .zip(&ports)
            .map(|((_, url), port)| {
                let vault = &vault;
                scope.spawn(move || {
                    host.invoke_one_shot(
                        &OsCommandRunner,
                        "recast_bridges.web_proxy",
                        "record",
                        json!({
                            "mode": format!("reverse:{url}"),
                            "listen_port": port,
                            "timeout_secs": duration_secs,
                            "parse_contracts": false,
                        }),
                        vault,
                        duration_secs + 30,
                    )
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("a proxy bridge thread panicked")).collect()
    });
    // One failed proxy must not discard the other origins' completed recordings.
    Ok(targets.iter().zip(results).map(|(target, resp)| (target.clone(), resp.and_then(|r| capture_from(Some(target.clone()), &r)))).collect())
}

/// Replays the imported pool twice against the Target Stack. `Ok(None)` when there is nothing to replay.
fn probe_pool(env: &StackEnv, pool: &Path) -> Result<Option<Vec<VolatileField>>> {
    let file = load_exchange_file(pool)?;
    if file.exchanges.is_empty() {
        return Ok(None);
    }
    check_references(&file, &WorkspaceSecrets::new(env.store.root()))?;
    probe_runs(env, &file, RECORD_PROBE_RUNS).map(Some)
}

/// Registers the HAR as Evidence, imports it into `.recast/exchanges/<stem>.json`, then probes it.
fn import_capture(env: &StackEnv, capture: &Capture, stem: &str, origins: BTreeMap<String, String>) -> Result<(Value, Vec<String>)> {
    let store = env.store;
    let har_path = store.validate_vault_path(&capture.har_vault_path)?;
    let evidence = register_evidence_bytes(
        store,
        "web_har",
        "session.har",
        &std::fs::read(&har_path)?,
        "har_capture",
        &format!("HAR recording of the Target ({} entries)", capture.entry_count),
    )?;
    let pool_rel = format!(".recast/exchanges/{stem}.json");
    let pool = store.root().join(&pool_rel);
    let report = import_har_file(&har_path, origins, false, None, &pool)?;
    let mut lines = vec![import_human(&report, &pool)];

    let probe_rel = format!(".recast/exchanges/{stem}.probe.json");
    let (volatile, probe_file, probe_error) = match probe_pool(env, &pool) {
        Ok(Some(volatile)) => {
            let doc = json!({"runs": RECORD_PROBE_RUNS, "volatile": volatile});
            std::fs::write(store.root().join(&probe_rel), serde_json::to_string_pretty(&doc)?)?;
            lines.push(if volatile.is_empty() {
                format!("no volatile locations across {RECORD_PROBE_RUNS} runs")
            } else {
                volatile.iter().map(|f| format!("volatile {}: {}", f.exchange, f.location)).collect::<Vec<_>>().join("\n")
            });
            (volatile, Some(probe_rel), None)
        }
        Ok(None) => (Vec::new(), None, None),
        // The recording is already stored; a failed probe must not lose it.
        Err(e) => {
            lines.push(format!("warning: probe skipped: {e}"));
            (Vec::new(), None, Some(e.to_string()))
        }
    };
    let origin = capture.origin.as_ref().map(|(key, _)| key.clone());
    let json = json!({
        "origin": origin,
        "evidence": evidence.id,
        "har": capture.har_vault_path,
        "entry_count": capture.entry_count,
        "timed_out": capture.timed_out,
        "exchanges": pool_rel,
        "report": format!(".recast/exchanges/{stem}.report.json"),
        "probe": probe_file,
        "probe_error": probe_error,
        "kept": report.kept,
        "placeholders": report.placeholders,
        "unresolved_credentials": report.unresolved_credentials,
        "weak": report.weak,
        "volatile": volatile,
    });
    Ok((json, lines))
}

fn cmd_record(store: &StateStore, args: RecordArgs) -> Result<CommandOutput> {
    if side_of(args.side) != StackSide::Target {
        return Err(RecastError::SchemaInvalid { message: "http record records the Target Stack: pass --side target".to_string() });
    }
    if args.duration_secs == 0 {
        return Err(RecastError::SchemaInvalid { message: "--duration-secs must be at least 1".to_string() });
    }
    let name = match &args.name {
        Some(name) => {
            validate_safe_id(name)?;
            name.clone()
        }
        None => format!("session-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S")),
    };
    let mode = match args.mode {
        RecordMode::Browser => "browser",
        RecordMode::Proxy => "proxy",
    };
    with_env(store, args.confirm_target_exec, |env| {
        // Recording runs Target code: the gate comes before the reset and before any bridge process.
        let config = crate::stacks::resolve(env, StackSide::Target, "http record", true)?;
        let targets = record_targets(config, &args)?;
        let host = BridgeHost::discover(&resolve_home_dir()?, None)?;
        stack_reset(env, StackSide::Target)?;

        let outcomes: Vec<(Option<Origin>, Result<Capture>)> = match args.mode {
            RecordMode::Browser => capture_browser(&host, store, &targets[0].1)?.into_iter().map(|c| (None, Ok(c))).collect(),
            RecordMode::Proxy => {
                capture_proxies(&host, store, &targets, args.duration_secs)?.into_iter().map(|(t, r)| (Some(t), r)).collect()
            }
        };
        let total = outcomes.len();
        let mut recordings = Vec::new();
        let mut lines = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        for (origin, outcome) in &outcomes {
            let capture = match outcome {
                Ok(capture) => capture,
                Err(e) => {
                    let key = origin.as_ref().map_or("?", |(key, _)| key.as_str());
                    lines.push(format!("error: origin '{key}' failed: {e}"));
                    recordings.push(json!({"origin": key, "error": e.to_string()}));
                    failed.push(key.to_string());
                    continue;
                }
            };
            // Several proxies write one pool each, each imported with only its own origin.
            let (stem, origins) = match &capture.origin {
                Some((key, url)) if total > 1 => {
                    validate_safe_id(key)?;
                    (format!("{name}-{key}"), BTreeMap::from([(key.clone(), url.clone())]))
                }
                Some((key, url)) => (name.clone(), BTreeMap::from([(key.clone(), url.clone())])),
                None => (name.clone(), config.origins.clone()),
            };
            let (json, mut human) = import_capture(env, capture, &stem, origins)?;
            recordings.push(json);
            lines.append(&mut human);
        }
        if !failed.is_empty() {
            // The successful recordings are stored above; the failure is still a tool error.
            let message = format!("recording failed for origin(s): {}", failed.join(", "));
            lines.push(message.clone());
            let json = json!({
                "ok": false, "error_code": "tool_error", "exit_code": 2, "message": message,
                "name": name, "mode": mode, "recordings": recordings,
            });
            return Ok(CommandOutput { exit_code: 2, json, human: lines.join("\n"), raw: None });
        }
        Ok(CommandOutput::ok(json!({"ok": true, "name": name, "mode": mode, "recordings": recordings}), lines.join("\n")))
    })
}
