//! Managed `Stack` generation and configuration.

pub mod generate;
pub mod yaml;

pub use generate::{
    free_port, generate_target_override, project_name, ExternalEnv, GenerateInput, GeneratedOverride,
};
