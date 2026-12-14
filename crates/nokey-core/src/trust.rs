use std::sync::LazyLock;

use regex::Regex;

use crate::env;
use crate::error::StoreError;

/// Key prefix reserved for internal nokey state (PIN hash, audit log, policy digest, etc.).
pub const RESERVED_PREFIX: &str = "__nokey_";

static SECRET_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*$").expect("valid secret name regex")
});

/// Synchronous local key-value store abstraction for reserved `__nokey_*` state.
///
/// Implemented by `LocalTrustStore` backends in `nokey-provider` and mock stores
/// in tests, allowing `nokey-core` (`auth`, `audit`, `policy::PolicyStore`) to
/// remain synchronous with zero `tokio` dependency.
pub trait InternalKvStore: Send + Sync {
    /// Retrieves a UTF-8 internal value by key.
    fn get_internal(&self, key: &str) -> Result<String, StoreError> {
        let bytes = self.get_internal_bytes(key)?;
        String::from_utf8(bytes).map_err(|e| {
            StoreError::Backend(format!("internal key {key:?} is not valid UTF-8: {e}"))
        })
    }

    /// Stores a UTF-8 internal value by key.
    fn set_internal(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.set_internal_bytes(key, value.as_bytes())
    }

    /// Deletes an internal key.
    fn delete_internal(&self, key: &str) -> Result<(), StoreError>;

    /// Retrieves raw internal bytes (e.g., non-UTF-8 legacy NaCl secretbox blobs).
    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError>;

    /// Stores raw internal bytes.
    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError>;
}

/// Validates that a user-facing secret name is well-formed and safe.
///
/// Names must:
/// - be non-empty and at most 128 bytes,
/// - not begin with `__nokey_` (`RESERVED_PREFIX`),
/// - match `^[A-Za-z0-9_][A-Za-z0-9_.\-]*$`,
/// - not be a reserved environment variable name (`env::reserved_secret_name`).
pub fn validate_secret_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty() {
        return Err(StoreError::InvalidKey(
            "secret name cannot be empty".to_string(),
        ));
    }
    if name.len() > 128 {
        return Err(StoreError::InvalidKey(
            "secret name too long (max 128 characters)".to_string(),
        ));
    }
    if name.starts_with(RESERVED_PREFIX) {
        return Err(StoreError::ReservedKey(
            "secret name cannot use reserved prefix '__nokey_'".to_string(),
        ));
    }
    if !SECRET_NAME_RE.is_match(name) {
        return Err(StoreError::InvalidKey(format!(
            "invalid secret name {name:?}: must match [A-Za-z0-9_][A-Za-z0-9_.\\-]*"
        )));
    }
    if env::reserved_secret_name(name) {
        return Err(reserved_name_error(name));
    }
    Ok(())
}

/// Returns the standardized error for a secret name that collides with a reserved
/// environment variable.
#[must_use]
pub fn reserved_name_error(name: &str) -> StoreError {
    StoreError::ReservedKey(format!(
        "secret name {name:?} is reserved: injected as an environment variable it would change which code a command runs or where it connects; use another name (nokey rename can move an existing secret)"
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

    impl InternalKvStore for MemKv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            let mut map = self.0.lock().unwrap();
            map.remove(key)
                .map(|_| ())
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }

        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            let map = self.0.lock().unwrap();
            map.get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }

        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            let mut map = self.0.lock().unwrap();
            map.insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }

    #[test]
    fn internal_kv_store_utf8_and_binary() {
        let kv = MemKv(Mutex::new(BTreeMap::new()));
        kv.set_internal("__nokey_test__", "hello").unwrap();
        assert_eq!(kv.get_internal("__nokey_test__").unwrap(), "hello");

        kv.set_internal_bytes("__nokey_bin__", &[0xff, 0x00, 0xfe])
            .unwrap();
        assert_eq!(
            kv.get_internal_bytes("__nokey_bin__").unwrap(),
            vec![0xff, 0x00, 0xfe]
        );
        assert!(matches!(
            kv.get_internal("__nokey_bin__"),
            Err(StoreError::Backend(_))
        ));

        kv.delete_internal("__nokey_test__").unwrap();
        assert!(
            kv.get_internal("__nokey_test__")
                .unwrap_err()
                .is_not_found()
        );
    }

    #[test]
    fn validate_secret_name_valid_cases() {
        for name in [
            "OPENAI_API_KEY",
            "db.password-1",
            "_PRIVATE_KEY",
            "a",
            "CARGO_REGISTRY_TOKEN",
            "GEM_HOST_API_KEY",
        ] {
            assert!(validate_secret_name(name).is_ok(), "expected ok for {name}");
        }
        let max_len = "A".repeat(128);
        assert!(validate_secret_name(&max_len).is_ok());
    }

    #[test]
    fn validate_secret_name_rejects_invalid_and_reserved() {
        assert!(matches!(
            validate_secret_name(""),
            Err(StoreError::InvalidKey(msg)) if msg == "secret name cannot be empty"
        ));
        assert!(matches!(
            validate_secret_name(&"A".repeat(129)),
            Err(StoreError::InvalidKey(msg)) if msg.contains("max 128")
        ));
        assert!(matches!(
            validate_secret_name("__nokey_pin_hash__"),
            Err(StoreError::ReservedKey(msg)) if msg.contains("__nokey_")
        ));
        for bad in [
            "-starts-with-dash",
            ".starts-with-dot",
            "has space",
            "a/b",
            "a=b",
        ] {
            assert!(
                matches!(validate_secret_name(bad), Err(StoreError::InvalidKey(_))),
                "expected InvalidKey for {bad}"
            );
        }
        for reserved in [
            "PATH",
            "ld_preload",
            "HTTPS_PROXY",
            "GIT_ASKPASS",
            "PIP_INDEX_URL",
        ] {
            assert!(
                matches!(
                    validate_secret_name(reserved),
                    Err(StoreError::ReservedKey(_))
                ),
                "expected ReservedKey for {reserved}"
            );
        }
    }
}
