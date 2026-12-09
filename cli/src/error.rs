use thiserror::Error;

pub type Result<T> = std::result::Result<T, RecastError>;

#[derive(Debug, Error)]
pub enum RecastError {
    #[error("gate blocked: {message}")]
    GateBlocked { message: String },

    #[error("parity mismatch: {message}")]
    ParityMismatch { message: String },

    #[error("clean-room spec lint failed: {message}")]
    LintFailed { message: String },

    #[error("workspace paused: {message}")]
    Paused { message: String },

    #[error("invalid transition: {message}")]
    InvalidTransition { message: String },

    #[error("not found: {message}")]
    NotFound { message: String },

    #[error("trust denied: {message}")]
    TrustDenied { message: String },

    #[error("invalid schema: {message}")]
    SchemaInvalid { message: String },

    #[error("unsafe path or identifier: {message}")]
    PathTraversal { message: String },

    #[error("operation timed out: {message}")]
    Timeout { message: String },

    #[error("docker unavailable: {message}")]
    DockerUnavailable { message: String },

    #[error("invalid compose configuration: {message}")]
    ComposeInvalid { message: String },

    #[error("stack port conflict: {message}")]
    StackPortConflict { message: String },

    #[error("stack unhealthy: {message}")]
    StackUnhealthy { message: String },

    #[error("exchange unresolved: {message}")]
    ExchangeUnresolved { message: String },

    #[error("http transport error: {message}")]
    HttpTransport { message: String },

    #[error("baseline unstable: {message}")]
    BaselineUnstable { message: String },

    #[error("tool error ({tool}): {message}")]
    ToolError { tool: String, message: String },

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl RecastError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::GateBlocked { .. }
            | Self::ParityMismatch { .. }
            | Self::LintFailed { .. }
            | Self::Paused { .. }
            | Self::InvalidTransition { .. }
            | Self::NotFound { .. } => 1,
            Self::TrustDenied { .. }
            | Self::SchemaInvalid { .. }
            | Self::PathTraversal { .. }
            | Self::Timeout { .. }
            | Self::DockerUnavailable { .. }
            | Self::ComposeInvalid { .. }
            | Self::StackPortConflict { .. }
            | Self::StackUnhealthy { .. }
            | Self::ExchangeUnresolved { .. }
            | Self::HttpTransport { .. }
            | Self::BaselineUnstable { .. }
            | Self::ToolError { .. }
            | Self::Io(_)
            | Self::Json(_) => 2,
        }
    }

    pub fn code(&self) -> &str {
        match self {
            Self::GateBlocked { .. } => "gate_blocked",
            Self::ParityMismatch { .. } => "parity_mismatch",
            Self::LintFailed { .. } => "lint_failed",
            Self::Paused { .. } => "paused",
            Self::InvalidTransition { .. } => "invalid_transition",
            Self::NotFound { .. } => "not_found",
            Self::TrustDenied { .. } => "trust_denied",
            Self::SchemaInvalid { .. } => "schema_invalid",
            Self::PathTraversal { .. } => "path_traversal",
            Self::Timeout { .. } => "timeout",
            Self::DockerUnavailable { .. } => "docker_unavailable",
            Self::ComposeInvalid { .. } => "compose_invalid",
            Self::StackPortConflict { .. } => "stack_port_conflict",
            Self::StackUnhealthy { .. } => "stack_unhealthy",
            Self::ExchangeUnresolved { .. } => "exchange_unresolved",
            Self::HttpTransport { .. } => "http_transport",
            Self::BaselineUnstable { .. } => "baseline_unstable",
            Self::ToolError { .. } => "tool_error",
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
        }
    }
}
