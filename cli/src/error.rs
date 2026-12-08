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
            Self::ToolError { .. } => "tool_error",
            Self::Io(_) => "io_error",
            Self::Json(_) => "json_error",
        }
    }
}
