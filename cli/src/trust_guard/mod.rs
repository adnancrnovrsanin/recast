use crate::error::{RecastError, Result};
use crate::schema::project::TrustLevel;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAction {
    pub tool: String,
    pub description: String,
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    None,
    InteractiveApproved,
    ExplicitFlag,
}

/// Environment variable that confirms Target execution exactly like `--confirm-target-exec`.
pub const CONFIRM_TARGET_EXEC_ENV: &str = "RECAST_CONFIRM_TARGET_EXEC";

/// `ExplicitFlag` when the flag is set or the env value is exactly `1`.
pub fn confirmation_from(flag: bool, env_value: Option<&str>) -> Confirmation {
    if flag || env_value == Some("1") {
        Confirmation::ExplicitFlag
    } else {
        Confirmation::None
    }
}

/// Like `confirmation_from`, reading `RECAST_CONFIRM_TARGET_EXEC` from the process environment.
pub fn confirmation_from_process(flag: bool) -> Confirmation {
    let value = std::env::var(CONFIRM_TARGET_EXEC_ENV).ok();
    confirmation_from(flag, value.as_deref())
}

/// Authorize dynamic Target execution or instrumentation under the Target's Trust Level.
pub fn authorize(
    trust: TrustLevel,
    action: &TrustAction,
    confirmation: Confirmation,
) -> Result<()> {
    match trust {
        TrustLevel::Trusted => Ok(()),
        TrustLevel::Prompt => match confirmation {
            Confirmation::InteractiveApproved | Confirmation::ExplicitFlag => Ok(()),
            Confirmation::None => Err(RecastError::TrustDenied {
                message: format!(
                    "trust level 'prompt' requires explicit confirmation to run '{}' on '{}' ({})",
                    action.tool, action.target, action.description
                ),
            }),
        },
        TrustLevel::SandboxOnly => Err(RecastError::TrustDenied {
            message: format!(
                "trust level 'sandbox-only' forbids running '{}' on '{}' ({})",
                action.tool, action.target, action.description
            ),
        }),
    }
}
