pub mod keyctl;
pub mod secret_service;

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use zeroize::Zeroizing;

pub use keyctl::{KeyctlProvider, KeyctlScope};
pub use secret_service::SecretServiceProvider;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Selected Linux OS-keyring backend (`secret-service` with `keyctl` fallback).
#[derive(Debug, Clone)]
pub enum LinuxProvider {
    SecretService(SecretServiceProvider),
    Keyctl(KeyctlProvider),
}

impl LinuxProvider {
    /// Selects the default Linux backend matching Go `nokey`: tries pure-Rust
    /// Secret Service (`oo7`/`zbus`) first, falling back to kernel `keyctl`.
    pub async fn auto(service_name: impl Into<String>) -> Result<Self, ProviderError> {
        let name = service_name.into();
        match SecretServiceProvider::connect(name.clone()).await {
            Ok(ss) => Ok(Self::SecretService(ss)),
            Err(_) => Ok(Self::Keyctl(KeyctlProvider::new(name, KeyctlScope::User))),
        }
    }
}

#[async_trait]
impl SecretProvider for LinuxProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        match self {
            Self::SecretService(p) => p.capabilities(),
            Self::Keyctl(p) => p.capabilities(),
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        match self {
            Self::SecretService(p) => p.get_raw(namespace, key).await,
            Self::Keyctl(p) => p.get_raw(namespace, key).await,
        }
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        match self {
            Self::SecretService(p) => p.set_raw(namespace, key, value, label).await,
            Self::Keyctl(p) => p.set_raw(namespace, key, value, label).await,
        }
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        match self {
            Self::SecretService(p) => p.delete_raw(namespace, key).await,
            Self::Keyctl(p) => p.delete_raw(namespace, key).await,
        }
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        match self {
            Self::SecretService(p) => p.list_keys(namespace).await,
            Self::Keyctl(p) => p.list_keys(namespace).await,
        }
    }
}

impl InternalKvStore for LinuxProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        match self {
            Self::SecretService(p) => p.delete_internal(key),
            Self::Keyctl(p) => p.delete_internal(key),
        }
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        match self {
            Self::SecretService(p) => p.get_internal_bytes(key),
            Self::Keyctl(p) => p.get_internal_bytes(key),
        }
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        match self {
            Self::SecretService(p) => p.set_internal_bytes(key, value),
            Self::Keyctl(p) => p.set_internal_bytes(key, value),
        }
    }
}

impl LocalTrustStore for LinuxProvider {
    fn backend_name(&self) -> &'static str {
        match self {
            Self::SecretService(p) => p.backend_name(),
            Self::Keyctl(p) => p.backend_name(),
        }
    }
}
