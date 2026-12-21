use std::collections::BTreeMap;
use std::str::FromStr;

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use zeroize::Zeroizing;

use crate::error::ProviderError;

/// Supported keyring backend identifiers.
///
/// `pass`, `passage`, `kwallet`, and `1password` (`op`, `op-connect`, `op-desktop`)
/// were explicitly dropped in the Rust migration and are rejected as unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendKind {
    /// Platform default backend selection.
    Auto,
    /// macOS Security.framework keychain (login or dedicated `.keychain-db`).
    MacOsKeychain,
    /// Linux Secret Service over pure-Rust D-Bus (`oo7` / `zbus`).
    SecretService,
    /// Linux kernel `keyctl` keyring (`linux-keyutils`).
    Keyctl,
    /// Windows Credential Manager (`wincred`).
    Wincred,
    /// JWE-encrypted local file backend (`~/.config/nokey/keyring`).
    File,
    /// In-memory provider (primarily for testing).
    Memory,
}

impl BackendKind {
    /// Canonical string identifier matching Go `nokey` configuration values.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "",
            Self::MacOsKeychain => "keychain",
            Self::SecretService => "secret-service",
            Self::Keyctl => "keyctl",
            Self::Wincred => "wincred",
            Self::File => "file",
            Self::Memory => "memory",
        }
    }
}

impl FromStr for BackendKind {
    type Err = ProviderError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "" | "auto" => Ok(Self::Auto),
            "keychain" => Ok(Self::MacOsKeychain),
            "secret-service" => Ok(Self::SecretService),
            "keyctl" => Ok(Self::Keyctl),
            "wincred" => Ok(Self::Wincred),
            "file" => Ok(Self::File),
            "memory" => Ok(Self::Memory),
            "pass" | "passage" | "kwallet" | "1password" | "op" | "op-connect" | "op-desktop" => {
                Err(ProviderError::Unsupported(format!(
                    "backend {s:?} has been dropped and is not supported in nokey; \
                     to migrate existing secrets, back them up using Go release v0.11.5 with \
                     `nokey keychain backup --out snapshot.enc`, update `default_backend` in \
                     config.yaml to a supported backend (keychain, secret-service, keyctl, \
                     wincred, file, or \"\" / \"auto\"), and restore with \
                     `nokey keychain restore --in snapshot.enc` (see CHANGELOG.md)"
                )))
            }
            other => Err(ProviderError::Unsupported(format!(
                "unknown keyring backend {other:?}"
            ))),
        }
    }
}

/// Capabilities exposed by a [`SecretProvider`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProviderCapabilities {
    pub backend_name: &'static str,
    pub supports_write: bool,
    pub supports_delete: bool,
    pub supports_list: bool,
    pub supports_rename_atomic: bool,
    pub is_remote: bool,
    pub supports_namespaces: bool,
}

/// Asynchronous provider abstraction for user-facing secrets.
///
/// Implementations cover OS keyrings, JWE `file` storage, in-memory mocks,
/// and future remote secret stores (HashiCorp Vault, OpenBao, etc.).
#[async_trait]
pub trait SecretProvider: Send + Sync {
    /// Reports capability metadata for this provider.
    fn capabilities(&self) -> ProviderCapabilities;

    /// Retrieves raw secret bytes for `key` within an optional `namespace`.
    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError>;

    /// Retrieves raw secret bytes for multiple `keys` within an optional `namespace`.
    async fn get_many_raw(
        &self,
        namespace: Option<&str>,
        keys: &[String],
    ) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, ProviderError> {
        let mut out = BTreeMap::new();
        for key in keys {
            let val = self.get_raw(namespace, key).await?;
            out.insert(key.clone(), val);
        }
        Ok(out)
    }

    /// Stores raw secret bytes for `key` with an optional human-readable `label`.
    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError>;

    /// Removes `key` from storage.
    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError>;

    /// Lists all keys present in storage (within `namespace` if applicable).
    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError>;

    /// Versioned reads and check-and-set writes, for backends that keep
    /// versions. Every other backend inherits `None`.
    #[cfg(feature = "remote")]
    fn versioned(&self) -> Option<&dyn crate::remote::VersionedSecrets> {
        None
    }
}

/// Synchronous strictly-local storage for `__nokey_*` trust anchors
/// (PIN hash, auth failure backoff, policy digest, audit encryption key,
/// CA private key, and migration sentinels).
///
/// Extending [`InternalKvStore`] allows any `Arc<dyn LocalTrustStore>` to be
/// passed directly to synchronous `nokey-core` subsystems (`auth`, `audit`,
/// `policy::PolicyStore`) without requiring a Tokio runtime in `nokey-core`.
pub trait LocalTrustStore: InternalKvStore + Send + Sync {
    /// Returns the name of the local trust-anchor backend.
    fn backend_name(&self) -> &'static str;

    /// Checks whether an internal key exists without returning its value.
    ///
    /// Fails closed on any error other than `StoreError::NotFound`.
    fn has_item(&self, key: &str) -> Result<bool, StoreError> {
        match self.get_internal_bytes(key) {
            Ok(_) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_kind_rejects_dropped_backends() {
        for dropped in [
            "pass",
            "passage",
            "kwallet",
            "1password",
            "op",
            "op-connect",
            "op-desktop",
        ] {
            let err = BackendKind::from_str(dropped).unwrap_err();
            assert!(
                matches!(err, ProviderError::Unsupported(_)),
                "expected Unsupported for {dropped}, got {err:?}"
            );
            let msg = err.to_string();
            for needle in [
                "v0.11.5",
                "nokey keychain backup --out snapshot.enc",
                "default_backend",
                "config.yaml",
                "nokey keychain restore --in snapshot.enc",
                "CHANGELOG.md",
            ] {
                assert!(
                    msg.contains(needle),
                    "expected error for {dropped} to mention {needle:?}, got {msg:?}"
                );
            }
        }

        assert_eq!(BackendKind::from_str("").unwrap(), BackendKind::Auto);
        assert_eq!(
            BackendKind::from_str("keychain").unwrap(),
            BackendKind::MacOsKeychain
        );
        assert_eq!(
            BackendKind::from_str("secret-service").unwrap(),
            BackendKind::SecretService
        );
        assert_eq!(
            BackendKind::from_str("keyctl").unwrap(),
            BackendKind::Keyctl
        );
        assert_eq!(
            BackendKind::from_str("wincred").unwrap(),
            BackendKind::Wincred
        );
        assert_eq!(BackendKind::from_str("file").unwrap(), BackendKind::File);
        assert_eq!(
            BackendKind::from_str("memory").unwrap(),
            BackendKind::Memory
        );
    }

    #[test]
    fn backend_kind_as_str_round_trips_through_from_str() {
        for kind in [
            BackendKind::Auto,
            BackendKind::MacOsKeychain,
            BackendKind::SecretService,
            BackendKind::Keyctl,
            BackendKind::Wincred,
            BackendKind::File,
            BackendKind::Memory,
        ] {
            assert_eq!(BackendKind::from_str(kind.as_str()).unwrap(), kind);
        }
        assert_eq!(BackendKind::from_str(" auto ").unwrap(), BackendKind::Auto);
    }

    #[test]
    fn backend_kind_rejects_unknown_names() {
        let err = BackendKind::from_str("vault").unwrap_err();
        assert!(matches!(err, ProviderError::Unsupported(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("unknown keyring backend \"vault\"")
        );
    }

    /// A provider that keeps no versions inherits `versioned() == None`, so
    /// callers fall back to plain reads and writes.
    #[cfg(feature = "remote")]
    #[test]
    fn providers_without_versions_inherit_none() {
        let p = crate::memory::MemoryProvider::new();
        assert!(SecretProvider::versioned(&p).is_none());
        let dynp: &dyn SecretProvider = &p;
        assert!(dynp.versioned().is_none());
    }

    struct Stub(Result<Vec<u8>, fn() -> StoreError>);

    impl InternalKvStore for Stub {
        fn delete_internal(&self, _: &str) -> Result<(), StoreError> {
            Ok(())
        }
        fn get_internal_bytes(&self, _: &str) -> Result<Vec<u8>, StoreError> {
            self.0.clone().map_err(|f| f())
        }
        fn set_internal_bytes(&self, _: &str, _: &[u8]) -> Result<(), StoreError> {
            Ok(())
        }
    }

    impl LocalTrustStore for Stub {
        fn backend_name(&self) -> &'static str {
            "stub"
        }
    }

    #[test]
    fn has_item_fails_closed_on_errors_other_than_not_found() {
        assert!(Stub(Ok(vec![1])).has_item("k").unwrap());
        assert!(
            !Stub(Err(|| StoreError::NotFound("k".into())))
                .has_item("k")
                .unwrap()
        );
        let err = Stub(Err(|| StoreError::Backend("locked".into())))
            .has_item("k")
            .unwrap_err();
        assert!(matches!(err, StoreError::Backend(ref m) if m == "locked"));
    }
}
