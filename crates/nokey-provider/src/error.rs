use nokey_core::error::StoreError;
use thiserror::Error;

/// Errors returned by `SecretProvider`, `KeyringStore`, and `FileProvider` operations.
#[derive(Debug, Error)]
pub enum ProviderError {
    /// The requested secret or key does not exist.
    #[error("secret not found: {0}")]
    NotFound(String),

    /// A user secret attempted to use a reserved key (`__nokey_*`) or reserved environment variable name.
    #[error("{0}")]
    ReservedKey(String),

    /// A secret or internal key name is malformed.
    #[error("{0}")]
    InvalidKey(String),

    /// The requested backend or operation is unsupported.
    #[error("unsupported operation: {0}")]
    Unsupported(String),

    /// Access to the keyring or secret was denied (e.g. wrong passphrase or locked keychain).
    /// For remote backends this is the "permission denied" case: the credential is
    /// valid but its policy does not allow the path.
    #[error("access denied: {0}")]
    AccessDenied(String),

    /// The interactive prompt or user presence check was cancelled.
    #[error("operation cancelled: {0}")]
    Cancelled(String),

    /// Backend-specific failure (serialization, crypto, keychain API, etc.).
    #[error("{0}")]
    Backend(String),

    /// Underlying filesystem or terminal I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The remote server could not serve the request: transport failure,
    /// rate limit, standby redirect or a 5xx other than sealed.
    #[cfg(feature = "remote")]
    #[error("remote unavailable: {0}")]
    Unavailable(String),

    /// The remote server is sealed and cannot read or write any secret.
    #[cfg(feature = "remote")]
    #[error("remote sealed: {0}")]
    Sealed(String),

    /// The credential nokey uses to reach the remote server has expired or
    /// was revoked, and the auth method cannot log in again by itself.
    #[cfg(feature = "remote")]
    #[error("remote authentication expired: {0}")]
    AuthExpired(String),

    /// A check-and-set write lost to a concurrent writer.
    #[cfg(feature = "remote")]
    #[error("write conflict: {0}")]
    Conflict(String),
}

impl ProviderError {
    /// Returns `true` if this error indicates the requested secret or key was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }
}

impl From<StoreError> for ProviderError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(msg) => Self::NotFound(msg),
            StoreError::ReservedKey(msg) => Self::ReservedKey(msg),
            StoreError::InvalidKey(msg) => Self::InvalidKey(msg),
            StoreError::Untrusted(msg) => Self::AccessDenied(msg),
            StoreError::Backend(msg) => Self::Backend(msg),
        }
    }
}

impl From<ProviderError> for StoreError {
    fn from(err: ProviderError) -> Self {
        match err {
            ProviderError::NotFound(msg) => Self::NotFound(msg),
            ProviderError::ReservedKey(msg) => Self::ReservedKey(msg),
            ProviderError::InvalidKey(msg) => Self::InvalidKey(msg),
            other => Self::Backend(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_not_found_matches_only_not_found() {
        assert!(ProviderError::NotFound("API_KEY".into()).is_not_found());
        assert!(!ProviderError::ReservedKey("PATH".into()).is_not_found());
        assert!(!ProviderError::InvalidKey("bad".into()).is_not_found());
        assert!(!ProviderError::Unsupported("pass".into()).is_not_found());
        assert!(!ProviderError::AccessDenied("locked".into()).is_not_found());
        assert!(!ProviderError::Cancelled("user".into()).is_not_found());
        assert!(!ProviderError::Backend("err".into()).is_not_found());
    }

    #[test]
    fn round_trip_store_error_conversions() {
        let nf = ProviderError::from(StoreError::NotFound("K".into()));
        assert!(nf.is_not_found());
        assert_eq!(StoreError::from(nf), StoreError::NotFound("K".into()));

        let rk = ProviderError::from(StoreError::ReservedKey("PATH".into()));
        assert!(matches!(rk, ProviderError::ReservedKey(_)));
        assert_eq!(StoreError::from(rk), StoreError::ReservedKey("PATH".into()));

        let ik = ProviderError::from(StoreError::InvalidKey("empty".into()));
        assert!(matches!(ik, ProviderError::InvalidKey(_)));
        assert_eq!(StoreError::from(ik), StoreError::InvalidKey("empty".into()));

        let bk = ProviderError::from(StoreError::Backend("boom".into()));
        assert!(matches!(bk, ProviderError::Backend(_)));
        assert_eq!(StoreError::from(bk), StoreError::Backend("boom".into()));

        let denied = StoreError::from(ProviderError::AccessDenied("bad pw".into()));
        assert!(matches!(denied, StoreError::Backend(msg) if msg.contains("bad pw")));
    }
}
