use thiserror::Error;

/// Errors returned by `nokey-mcp` store adapters, server setup, and transports.
#[derive(Debug, Error)]
pub enum McpError {
    /// Failed to access or update the secret store.
    #[error("{0}")]
    Store(String),

    /// Policy error.
    #[error(transparent)]
    Policy(#[from] nokey_core::policy::PolicyError),

    /// Token error.
    #[error(transparent)]
    Token(#[from] nokey_core::token::TokenError),

    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// MCP server transport or lifecycle error.
    #[error("MCP server error: {0}")]
    Serve(String),

    /// Invalid configuration or input.
    #[error("{0}")]
    Invalid(String),
}

impl From<nokey_core::error::StoreError> for McpError {
    fn from(err: nokey_core::error::StoreError) -> Self {
        Self::Store(err.to_string())
    }
}
