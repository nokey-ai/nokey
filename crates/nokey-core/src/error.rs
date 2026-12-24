use thiserror::Error;

/// Errors returned by `InternalKvStore` and secret-name validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    /// The requested secret or internal key does not exist.
    #[error("secret not found: {0}")]
    NotFound(String),

    /// A user secret attempted to use a reserved key or environment variable name.
    #[error("{0}")]
    ReservedKey(String),

    /// A secret or internal key name is malformed.
    #[error("{0}")]
    InvalidKey(String),

    /// The record exists, but nothing shows that nokey wrote it.
    #[error("{0}")]
    Untrusted(String),

    /// Underlying storage backend or UTF-8 decoding failure.
    #[error("{0}")]
    Backend(String),
}

impl StoreError {
    /// Returns `true` if this error indicates the key was not found.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_))
    }

    /// Returns `true` if a record was found but cannot be trusted.
    #[must_use]
    pub fn is_untrusted(&self) -> bool {
        matches!(self, Self::Untrusted(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_not_found_matches_only_not_found() {
        assert!(StoreError::NotFound("API_KEY".into()).is_not_found());
        assert!(!StoreError::ReservedKey("PATH".into()).is_not_found());
        assert!(!StoreError::InvalidKey("bad".into()).is_not_found());
        assert!(!StoreError::Backend("io".into()).is_not_found());
    }

    #[test]
    fn not_found_display_matches_go_prefix() {
        let err = StoreError::NotFound("MY_KEY".into());
        assert_eq!(err.to_string(), "secret not found: MY_KEY");
    }
}
