//! `recast http` subcommands: `replay`, `import-har`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::check_runner::OsCommandRunner;
use crate::error::{RecastError, Result};
use crate::http_parity::import::{import_har_file, import_summary, report_path_for};
use crate::http_parity::model::{load_exchange_file, ExchangeFile, Matcher};
use crate::http_parity::replay::{check_references, format_transcript, replay, transcript_lines, ExchangeResult, ReplayOptions};
use crate::http_parity::secrets::WorkspaceSecrets;
use crate::schema::project::TrustLevel;
use crate::schema::stack::StackSide;
use crate::stacks::health::UreqHealthProbe;
use crate::stacks::process::OsProcessLauncher;
use crate::stacks::{stack_reset, unhealthy_log_path, StackEnv};
use crate::state_store::StateStore;
use crate::trust_guard::{self, confirmation_from_process, TrustAction};

use super::stacks::{side_of, SideArg};
use super::CommandOutput;

#[derive(Debug, Subcommand)]
pub enum HttpCommands {
    /// Replay recorded Exchanges against a Stack and compare the responses
    Replay(ReplayArgs),
    /// Import a recorded HAR into redacted, correlated Exchanges and an import report
    ImportHar(ImportHarArgs),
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
    }
}

fn cmd_import_har(args: ImportHarArgs) -> Result<CommandOutput> {
    let origins = parse_key_urls("--origin", &args.origin)?;
    let report = import_har_file(&args.har, origins, args.include_static, args.include_path.as_deref(), &args.out)?;
    let human = format!(
        "kept {} Exchange(s), dropped {} static and {} preflight, {} secret placeholder(s), {} unresolved credential(s)
wrote {} and {}",
        report.kept,
        report.dropped_static,
        report.dropped_preflight,
        report.placeholders.len(),
        report.unresolved_credentials.len(),
        args.out.display(),
        report_path_for(&args.out).display(),
    );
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
    let project = store.load_project().ok();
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
