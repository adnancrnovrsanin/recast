pub mod state_hash;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::error::{RecastError, Result};
use crate::schema::now_rfc3339;
use crate::schema::project::{IsolationMode, ProjectConfig, ProjectMode, TrustLevel};
use crate::schema::slice::{SliceRecord, SliceStatus};
use crate::schema::state::{PauseKind, RuntimeState, StopSessionEntry};
use crate::schema::study::{StudyRecord, StudyStatus};
use crate::state_store::StateStore;

pub use state_hash::canonical_state_hash;

const MAX_STOP_BLOCKS: u32 = 6;
const MAX_STOP_SESSIONS: usize = 64;

/// Supported AI host dialects for SessionStart and Stop hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Claude,
    Codex,
    OpenCode,
    Antigravity,
}

/// Normalized host hook payload fields extracted from stdin JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInput {
    pub cwd: PathBuf,
    pub session_id: String,
    pub termination_reason: Option<String>,
}

/// Workspace evaluation result for SessionStart hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStartVerdict {
    Empty,
    Inject(String),
}

/// Workspace evaluation result for Stop hooks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopVerdict {
    Empty,
    AllowWithNotice(String),
    Block { reason: String },
}

/// Adapter interface translating between host-specific wire formats and Recast's core hook logic.
pub trait HostDialect {
    fn parse_input(&self, raw_stdin: &str, fallback_cwd: &Path) -> Result<HookInput>;
    fn format_session_start(&self, verdict: &SessionStartVerdict) -> String;
    fn format_stop(&self, verdict: &StopVerdict) -> String;
    fn supports_stop_blocking(&self) -> bool;
}

struct StandardHookDialect {
    session_start_wrapped: bool,
    stop_decision: Option<&'static str>,
}

impl HostDialect for StandardHookDialect {
    fn parse_input(&self, raw_stdin: &str, fallback_cwd: &Path) -> Result<HookInput> {
        parse_common_input(raw_stdin, fallback_cwd)
    }

    fn format_session_start(&self, verdict: &SessionStartVerdict) -> String {
        match verdict {
            SessionStartVerdict::Empty => String::new(),
            SessionStartVerdict::Inject(context) => {
                if self.session_start_wrapped {
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "SessionStart",
                            "additionalContext": context,
                        }
                    })
                    .to_string()
                } else {
                    json!({ "context": context }).to_string()
                }
            }
        }
    }

    fn format_stop(&self, verdict: &StopVerdict) -> String {
        let Some(decision) = self.stop_decision else {
            return String::new();
        };
        match verdict {
            StopVerdict::Empty => String::new(),
            StopVerdict::Block { reason } => json!({
                "decision": decision,
                "reason": reason,
            })
            .to_string(),
            StopVerdict::AllowWithNotice(notice) => json!({
                "systemMessage": notice,
            })
            .to_string(),
        }
    }

    fn supports_stop_blocking(&self) -> bool {
        self.stop_decision.is_some()
    }
}

struct AntigravityDialect;

impl HostDialect for AntigravityDialect {
    fn parse_input(&self, raw_stdin: &str, fallback_cwd: &Path) -> Result<HookInput> {
        parse_common_input(raw_stdin, fallback_cwd)
    }

    fn format_session_start(&self, verdict: &SessionStartVerdict) -> String {
        match verdict {
            SessionStartVerdict::Empty => String::new(),
            SessionStartVerdict::Inject(context) => json!({
                "injectSteps": [{
                    "systemMessage": {
                        "systemMessage": context,
                    }
                }]
            })
            .to_string(),
        }
    }

    fn format_stop(&self, verdict: &StopVerdict) -> String {
        match verdict {
            StopVerdict::Empty => String::new(),
            StopVerdict::Block { reason } => json!({
                "decision": "continue",
                "reason": reason,
            })
            .to_string(),
            StopVerdict::AllowWithNotice(notice) => json!({
                "systemMessage": notice,
            })
            .to_string(),
        }
    }

    fn supports_stop_blocking(&self) -> bool {
        true
    }
}

/// Returns the `HostDialect` adapter for the requested AI host.
pub fn dialect_for(host: HostKind) -> Box<dyn HostDialect> {
    match host {
        HostKind::Claude | HostKind::Codex => Box::new(StandardHookDialect {
            session_start_wrapped: true,
            stop_decision: Some("block"),
        }),
        HostKind::OpenCode => Box::new(StandardHookDialect {
            session_start_wrapped: false,
            stop_decision: None,
        }),
        HostKind::Antigravity => Box::new(AntigravityDialect),
    }
}

/// Evaluates SessionStart for `host` and returns the wire payload (or empty string on dormancy/error).
pub fn dispatch_session_start(host: HostKind, raw_stdin: &str, fallback_cwd: &Path) -> String {
    let dialect = dialect_for(host);
    evaluate_session_start(dialect.as_ref(), raw_stdin, fallback_cwd)
        .map(|verdict| dialect.format_session_start(&verdict))
        .unwrap_or_default()
}

/// Evaluates Stop for `host` and returns the wire payload (or empty string on allow/error).
pub fn dispatch_stop(host: HostKind, raw_stdin: &str, fallback_cwd: &Path) -> String {
    let dialect = dialect_for(host);
    evaluate_stop(host, dialect.as_ref(), raw_stdin, fallback_cwd)
        .map(|verdict| dialect.format_stop(&verdict))
        .unwrap_or_default()
}

fn parse_common_input(raw_stdin: &str, fallback_cwd: &Path) -> Result<HookInput> {
    let value = if raw_stdin.trim().is_empty() {
        Value::Object(Default::default())
    } else {
        serde_json::from_str::<Value>(raw_stdin)?
    };
    if !value.is_object() {
        return Err(RecastError::SchemaInvalid {
            message: "hook payload must be a JSON object".to_string(),
        });
    }

    let cwd = value
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            value
                .get("workspacePaths")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback_cwd.to_path_buf());

    let session_id = ["session_id", "sessionId", "conversationId"]
        .iter()
        .find_map(|key| {
            value
                .get(*key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("anonymous")
        .to_string();

    let termination_reason = value
        .get("terminationReason")
        .or_else(|| value.get("termination_reason"))
        .and_then(|v| v.as_str())
        .map(String::from);

    Ok(HookInput {
        cwd,
        session_id,
        termination_reason,
    })
}

fn evaluate_session_start(
    dialect: &dyn HostDialect,
    raw_stdin: &str,
    fallback_cwd: &Path,
) -> Result<SessionStartVerdict> {
    let input = dialect.parse_input(raw_stdin, fallback_cwd)?;
    let store = StateStore::new(&input.cwd);
    if !store.exists() {
        return Ok(SessionStartVerdict::Empty);
    }

    let project = store.load_project()?;
    let state = store.load_state()?;
    let slices = store.load_all_slices()?;
    let studies = store.load_all_studies()?;

    match project.project_mode {
        ProjectMode::Study => {
            let active_studies: Vec<&StudyRecord> = studies
                .values()
                .filter(|s| s.status == StudyStatus::Active)
                .collect();
            if active_studies.is_empty() {
                return Ok(SessionStartVerdict::Empty);
            }
            Ok(SessionStartVerdict::Inject(render_study_state(
                &project,
                &active_studies,
            )))
        }
        ProjectMode::Migration => Ok(SessionStartVerdict::Inject(render_migration_state(
            &project,
            &state,
            &slices,
        ))),
    }
}

fn evaluate_stop(
    host: HostKind,
    dialect: &dyn HostDialect,
    raw_stdin: &str,
    fallback_cwd: &Path,
) -> Result<StopVerdict> {
    let input = dialect.parse_input(raw_stdin, fallback_cwd)?;
    if !dialect.supports_stop_blocking() {
        return Ok(StopVerdict::Empty);
    }

    if host == HostKind::Antigravity {
        if let Some(reason) = input.termination_reason.as_deref() {
            if reason != "NO_TOOL_CALL" {
                return Ok(StopVerdict::Empty);
            }
        }
    }

    let store = StateStore::new(&input.cwd);
    if !store.exists() {
        return Ok(StopVerdict::Empty);
    }

    let project = store.load_project()?;
    if project.project_mode != ProjectMode::Migration {
        return Ok(StopVerdict::Empty);
    }
    let state = store.load_state()?;
    if state.active_run.is_none() || state.pause.is_some() {
        return Ok(StopVerdict::Empty);
    }

    store.mutate_atomically(|snapshot| {
        if snapshot.project.project_mode != ProjectMode::Migration
            || snapshot.state.active_run.is_none()
            || snapshot.state.pause.is_some()
        {
            return Ok(StopVerdict::Empty);
        }

        let state_hash = canonical_state_hash(snapshot);
        let next_count = match snapshot.state.stop_guard.sessions.get(&input.session_id) {
            Some(existing) if existing.state_hash == state_hash => {
                existing.block_count.saturating_add(1)
            }
            _ => 1,
        };

        snapshot.state.stop_guard.sessions.insert(
            input.session_id.clone(),
            StopSessionEntry {
                state_hash,
                block_count: next_count,
                updated_at: now_rfc3339(),
            },
        );
        evict_oldest_sessions(&mut snapshot.state.stop_guard.sessions, MAX_STOP_SESSIONS);

        if next_count <= MAX_STOP_BLOCKS {
            Ok(StopVerdict::Block {
                reason: build_stop_block_reason(&snapshot.state, next_count),
            })
        } else {
            Ok(StopVerdict::AllowWithNotice(build_stop_notice(
                &snapshot.state,
                next_count,
            )))
        }
    })
}

fn evict_oldest_sessions(sessions: &mut BTreeMap<String, StopSessionEntry>, limit: usize) {
    while sessions.len() > limit {
        let Some(oldest_key) = sessions
            .iter()
            .min_by(|(ka, a), (kb, b)| a.updated_at.cmp(&b.updated_at).then_with(|| ka.cmp(kb)))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        sessions.remove(&oldest_key);
    }
}

fn render_migration_state(
    project: &ProjectConfig,
    state: &RuntimeState,
    slices: &BTreeMap<String, SliceRecord>,
) -> String {
    let isolation = match project.isolation_mode {
        IsolationMode::CleanRoom => "clean-room",
        IsolationMode::LegacyPort => "legacy-port",
    };
    let trust = match project.target.trust {
        TrustLevel::Prompt => "prompt",
        TrustLevel::Trusted => "trusted",
        TrustLevel::SandboxOnly => "sandbox-only",
    };
    let run_summary = match &state.active_run {
        Some(run) => format!(
            "{} (slice: {}, phase: {})",
            run.run_id,
            run.active_slice_id.as_deref().unwrap_or("none"),
            run.phase
        ),
        None => "none".to_string(),
    };
    let pause_summary = match &state.pause {
        Some(pause) => {
            let kind = match pause.kind {
                PauseKind::Milestone => "milestone",
                PauseKind::Escalation => "escalation",
            };
            format!("{kind} [{}]: {}", pause.reason_code, pause.message)
        }
        None => "none".to_string(),
    };

    let mut verified = 0usize;
    let mut reopened = 0usize;
    let mut active = 0usize;
    let mut planned = 0usize;
    for slice in slices.values() {
        match slice.status {
            SliceStatus::Verified => verified += 1,
            SliceStatus::Reopened => reopened += 1,
            SliceStatus::Planned => planned += 1,
            SliceStatus::Study | SliceStatus::Decide | SliceStatus::Build | SliceStatus::Check => {
                active += 1
            }
        }
    }

    format!(
        "<RECAST-STATE>\nmode: migration | isolation: {isolation} | profile: {}/{}\ntarget: {} {} (trust: {trust})\nrecon_completed: {} | first_slice_verified: {}\nactive_run: {run_summary}\npause: {pause_summary}\nslices: {} total (verified: {verified}, active: {active}, reopened: {reopened}, planned: {planned})\nnext: Run `recast status --json` or `/recast` to continue.\n</RECAST-STATE>",
        project.profile,
        project.subprofile,
        project.target.kind,
        project.target.location,
        state.recon_completed,
        state.first_slice_verified,
        slices.len(),
    )
}

fn render_study_state(project: &ProjectConfig, active_studies: &[&StudyRecord]) -> String {
    let studies_list: Vec<String> = active_studies
        .iter()
        .map(|s| format!("{} ({})", s.id, s.target))
        .collect();
    format!(
        "<RECAST-STATE>\nmode: study | profile: {}/{}\ntarget: {} {}\nactive_studies: {}\nnext: Run `recast status --json` or `/recast-study` to continue.\n</RECAST-STATE>",
        project.profile,
        project.subprofile,
        project.target.kind,
        project.target.location,
        studies_list.join(", "),
    )
}

fn build_stop_block_reason(state: &RuntimeState, block_count: u32) -> String {
    let run = state.active_run.as_ref();
    let slice = run
        .and_then(|r| r.active_slice_id.as_deref())
        .unwrap_or("none");
    let phase = run.map(|r| r.phase.as_str()).unwrap_or("unknown");
    format!(
        "Recast migration active_run is open (slice: {slice}, phase: {phase}; stop block {block_count}/{MAX_STOP_BLOCKS}). Continue the slice loop or trigger a Milestone/Escalation pause before stopping."
    )
}

fn build_stop_notice(state: &RuntimeState, block_count: u32) -> String {
    let run = state.active_run.as_ref();
    let slice = run
        .and_then(|r| r.active_slice_id.as_deref())
        .unwrap_or("none");
    let phase = run.map(|r| r.phase.as_str()).unwrap_or("unknown");
    format!(
        "Recast stop loop guard released after {MAX_STOP_BLOCKS} identical blocks (count {block_count}; slice: {slice}, phase: {phase}). Run `recast status --json` to inspect or resume."
    )
}
