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
