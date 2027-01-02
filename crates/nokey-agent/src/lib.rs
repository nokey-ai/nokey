//! Agent identity on Linux: the broker, which holds secrets and uses them for
//! agents that prove who they are, and the shim that runs in an agent's sandbox.
//!
//! See `docs/design/agent-identity.md`.
#![cfg(target_os = "linux")]

pub mod auth;
pub mod broker;
mod budget;
mod gate;
pub mod key;
mod redact;
pub mod shim;
pub mod socket;
mod upstream;

/// Errors of the broker and the shim.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("{0}")]
    Message(String),

    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error(transparent)]
    Proxy(#[from] nokey_proxy::ProxyError),
}

impl AgentError {
    pub(crate) fn msg(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }

    pub(crate) fn io(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Self {
        let context = context.into();
        move |source| Self::Io { context, source }
    }
}
