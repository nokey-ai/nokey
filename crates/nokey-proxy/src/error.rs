use thiserror::Error;

/// Errors returned by the MITM proxy and local CA subsystem.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// CA generation, loading, or validation error.
    #[error("{0}")]
    Ca(String),

    /// Policy error propagated from `nokey_core::policy`.
    #[error(transparent)]
    Policy(#[from] nokey_core::policy::PolicyError),

    /// Keyring / CA key store error.
    #[error("{0}")]
    KeyStore(String),

    /// Failed to bind or serve on the proxy listen address.
    #[error("{0}")]
    Listen(String),

    /// Listen address failed validation (e.g. non-loopback or missing port).
    #[error("{0}")]
    InvalidAddr(String),

    /// Underlying I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// TLS configuration or handshake error.
    #[error("{0}")]
    Tls(String),

    /// Proxy rule / header template resolution error.
    #[error("{0}")]
    Rules(String),
}
