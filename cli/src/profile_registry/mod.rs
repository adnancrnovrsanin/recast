pub mod desktop_native;
pub mod dotnet_ilspy;
pub mod electron_asar;
pub mod java_cfr;
pub mod pyinstaller;
pub mod rea;
pub mod tshark;
pub mod ui_tree;
pub mod vault_io;
pub mod web;
pub mod web_components;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::bridge_host::BridgeHost;
use crate::check_runner::CommandRunner;
use crate::error::{RecastError, Result};
use crate::schema::project::ProjectConfig;
use crate::schema::recon::{SubsystemSummary, TriageResult};
use crate::setup_doctor::{ToolProbe, ToolStatus};
use crate::trust_guard::{self, Confirmation, TrustAction};

/// Subsystems and dependencies optionally discovered during `Recon`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconProbeOutput {
    pub subsystems: Vec<SubsystemSummary>,
    pub dependencies: Vec<String>,
}

/// Execution context passed to `ProfileAdapter` triage and tool actions.
pub struct ActionContext<'a> {
    pub project: &'a ProjectConfig,
    pub workspace_root: &'a Path,
    pub vault_dir: &'a Path,
    pub bridge_host: Option<&'a BridgeHost>,
    pub runner: &'a dyn CommandRunner,
    pub confirmation: Confirmation,
    pub probe: &'a dyn ToolProbe,
    pub home_dir: Option<&'a Path>,
}

/// Technology-specific adapter seam behind `ProfileRegistry`.
pub trait ProfileAdapter: Send + Sync {
    fn subprofile(&self) -> &'static str;
    fn probe_tools(&self, probe: &dyn ToolProbe, home_dir: &Path) -> Result<Vec<ToolStatus>>;
    fn triage(&self, ctx: &ActionContext<'_>) -> Result<TriageResult>;
    fn supported_actions(&self) -> &'static [&'static str];
    fn execute(
        &self,
        action: &str,
        params: Value,
        ctx: &ActionContext<'_>,
    ) -> Result<Value>;
    fn recon_probe(
        &self,
        _ctx: &ActionContext<'_>,
        _triage: &TriageResult,
    ) -> Result<ReconProbeOutput> {
        Ok(ReconProbeOutput::default())
    }
}

/// Registry mapping `Subprofile` identifiers to their active `ProfileAdapter`.
#[derive(Default)]
pub struct ProfileRegistry {
    adapters: BTreeMap<&'static str, Box<dyn ProfileAdapter>>,
}

impl ProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build the Stage 1 registry containing `desktop:native` and `web`.
    pub fn stage1_default() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(desktop_native::DesktopNativeAdapter));
        reg.register(Box::new(web::WebAdapter));
        reg
    }

    /// Build the default registry: the six Stage 2 runtime adapters plus the nine `web:*` Component adapters.
    pub fn default_registry() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(desktop_native::DesktopNativeAdapter));
        reg.register(Box::new(dotnet_ilspy::DesktopDotnetAdapter));
        reg.register(Box::new(java_cfr::DesktopJavaAdapter));
        reg.register(Box::new(electron_asar::DesktopElectronAdapter));
        reg.register(Box::new(pyinstaller::DesktopPyinstallerAdapter));
        reg.register(Box::new(web::WebAdapter));
        for key in web_components::WEB_COMPONENT_KEYS {
            reg.register(Box::new(web_components::WebComponentAdapter { key }));
        }
        reg
    }

    pub fn register(&mut self, adapter: Box<dyn ProfileAdapter>) {
        self.adapters.insert(adapter.subprofile(), adapter);
    }

    pub fn get(&self, subprofile: &str) -> Option<&dyn ProfileAdapter> {
        self.adapters.get(subprofile).map(|b| b.as_ref())
    }

    pub fn require(&self, subprofile: &str) -> Result<&dyn ProfileAdapter> {
        self.get(subprofile).ok_or_else(|| RecastError::ToolError {
            tool: "profile_registry".to_string(),
            message: format!("unsupported profile adapter '{subprofile}'"),
        })
    }

    pub fn subprofiles(&self) -> Vec<&'static str> {
        self.adapters.keys().copied().collect()
    }
}

pub(crate) fn authorize_dynamic_action(
    ctx: &ActionContext<'_>,
    tool: &str,
    description: &str,
    target_override: Option<&str>,
) -> Result<()> {
    let target = target_override
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&ctx.project.target.location);
    let trust_action = TrustAction {
        tool: tool.to_string(),
        description: description.to_string(),
        target: target.to_string(),
    };
    trust_guard::authorize(ctx.project.target.trust, &trust_action, ctx.confirmation)
}

pub(crate) fn extract_timeout_secs(params: &Value, default_secs: u64, buffer_secs: u64) -> u64 {
    let raw = params
        .get("timeout_secs")
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.ceil() as u64)
        .unwrap_or(default_secs);
    raw.saturating_add(buffer_secs).max(1)
}

pub(crate) fn ensure_object_params(params: Value, tool: &str) -> Result<Map<String, Value>> {
    match params {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(map),
        _ => Err(RecastError::SchemaInvalid {
            message: format!("params for '{tool}' must be a JSON object"),
        }),
    }
}

pub(crate) fn validate_safe_arg(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: format!("invalid '{field}' value"),
        });
    }
    Ok(trimmed.to_string())
}

pub(crate) fn optional_safe_string(
    map: &Map<String, Value>,
    field: &str,
) -> Result<Option<String>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' must be a string"),
    })?;
    Ok(Some(validate_safe_arg(raw, field)?))
}

pub(crate) fn require_safe_string(map: &Map<String, Value>, field: &str) -> Result<String> {
    optional_safe_string(map, field)?.ok_or_else(|| RecastError::SchemaInvalid {
        message: format!("missing required string parameter '{field}'"),
    })
}

pub(crate) fn optional_filter(map: &Map<String, Value>) -> Result<Option<String>> {
    let Some(val) = map.get("filter") else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let raw = val.as_str().ok_or_else(|| RecastError::SchemaInvalid {
        message: "parameter 'filter' must be a string".to_string(),
    })?;
    if raw.contains('\0') {
        return Err(RecastError::SchemaInvalid {
            message: "invalid 'filter' value".to_string(),
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

pub(crate) fn optional_pos_usize(map: &Map<String, Value>, field: &str) -> Result<Option<usize>> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let parsed = val.as_u64().filter(|&n| n > 0).ok_or_else(|| {
        RecastError::SchemaInvalid {
            message: format!("parameter '{field}' must be a positive integer"),
        }
    })?;
    let as_usize = usize::try_from(parsed).map_err(|_| RecastError::SchemaInvalid {
        message: format!("parameter '{field}' exceeds platform range"),
    })?;
    Ok(Some(as_usize))
}

pub(crate) fn require_bridge_host<'a>(
    ctx: &'a ActionContext<'_>,
    tool: &str,
) -> Result<&'a BridgeHost> {
    ctx.bridge_host.ok_or_else(|| RecastError::ToolError {
        tool: tool.to_string(),
        message: format!("Python bridge host is required for '{tool}'"),
    })
}

pub(crate) fn resolve_target_path(ctx: &ActionContext<'_>, override_path: Option<&str>) -> PathBuf {
    let raw = override_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&ctx.project.target.location);
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        path
    } else {
        ctx.workspace_root.join(path)
    }
}
