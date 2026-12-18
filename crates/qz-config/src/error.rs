//! Errors.

/// The builder refused its input. The message is for the user, in Chinese.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ConfigError {
    /// What is wrong.
    pub message: String,
}

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// The validator refused a configuration: every broken invariant, in Chinese.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("配置未通过安全校验：{}", problems.join("；"))]
pub struct Rejected {
    /// Each broken invariant.
    pub problems: Vec<String>,
}

/// Building, serializing or validating failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmitError {
    /// The builder refused its input.
    #[error(transparent)]
    Build(#[from] ConfigError),
    /// The validator refused the result.
    #[error(transparent)]
    Rejected(#[from] Rejected),
}
