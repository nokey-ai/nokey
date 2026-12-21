use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Item stored inside [`MemoryProvider`].
#[derive(Debug, Clone)]
pub struct StoredItem {
    pub data: Zeroizing<Vec<u8>>,
    pub label: Option<String>,
}

type ItemKey = (Option<String>, String);
type ItemMap = BTreeMap<ItemKey, StoredItem>;

/// Thread-safe in-memory implementation of both [`SecretProvider`] and [`LocalTrustStore`].
#[derive(Debug, Clone, Default)]
pub struct MemoryProvider {
    items: Arc<RwLock<ItemMap>>,
}

impl MemoryProvider {
    /// Creates an empty [`MemoryProvider`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_ns(namespace: Option<&str>) -> Option<String> {
        namespace.filter(|ns| !ns.is_empty()).map(str::to_owned)
    }

    fn read_guard(&self) -> Result<std::sync::RwLockReadGuard<'_, ItemMap>, ProviderError> {
        self.items
            .read()
            .map_err(|_| ProviderError::Backend("memory provider lock poisoned".to_string()))
    }

    fn write_guard(&self) -> Result<std::sync::RwLockWriteGuard<'_, ItemMap>, ProviderError> {
        self.items
            .write()
            .map_err(|_| ProviderError::Backend("memory provider lock poisoned".to_string()))
    }
}

#[async_trait]
impl SecretProvider for MemoryProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "memory",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: false,
            supports_namespaces: true,
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let ns = Self::normalize_ns(namespace);
        let guard = self.read_guard()?;
        guard
            .get(&(ns, key.to_string()))
            .map(|item| item.data.clone())
            .ok_or_else(|| ProviderError::NotFound(key.to_string()))
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        let ns = Self::normalize_ns(namespace);
        let mut guard = self.write_guard()?;
        guard.insert(
            (ns, key.to_string()),
            StoredItem {
                data: Zeroizing::new(value.to_vec()),
                label: label.map(str::to_owned),
            },
        );
        Ok(())
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        let ns = Self::normalize_ns(namespace);
        let mut guard = self.write_guard()?;
        guard
            .remove(&(ns, key.to_string()))
            .map(|_| ())
            .ok_or_else(|| ProviderError::NotFound(key.to_string()))
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        let ns = Self::normalize_ns(namespace);
        let guard = self.read_guard()?;
        let keys = guard
            .keys()
            .filter_map(|(item_ns, key)| {
                if item_ns == &ns {
                    Some(key.clone())
                } else {
                    None
                }
            })
            .collect();
        Ok(keys)
    }
}

impl InternalKvStore for MemoryProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        let mut guard = self
            .items
            .write()
            .map_err(|_| StoreError::Backend("memory provider lock poisoned".to_string()))?;
        guard
            .remove(&(None, key.to_string()))
            .map(|_| ())
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        let guard = self
            .items
            .read()
            .map_err(|_| StoreError::Backend("memory provider lock poisoned".to_string()))?;
        guard
            .get(&(None, key.to_string()))
            .map(|item| item.data.to_vec())
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let mut guard = self
            .items
            .write()
            .map_err(|_| StoreError::Backend("memory provider lock poisoned".to_string()))?;
        guard.insert(
            (None, key.to_string()),
            StoredItem {
                data: Zeroizing::new(value.to_vec()),
                label: Some(format!("nokey: {key}")),
            },
        );
        Ok(())
    }
}

impl LocalTrustStore for MemoryProvider {
    fn backend_name(&self) -> &'static str {
        "memory"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_provider_crud_namespaces_and_bytes() {
        let mem = MemoryProvider::new();

        assert_eq!(mem.capabilities().backend_name, "memory");
        assert!(mem.capabilities().supports_namespaces);
        assert!(!mem.capabilities().is_remote);

        mem.set_raw(None, "API_KEY", b"secret-1", Some("nokey: API_KEY"))
            .await
            .unwrap();
        mem.set_raw(Some("prod"), "API_KEY", b"secret-prod", None)
            .await
            .unwrap();

        assert_eq!(
            mem.get_raw(None, "API_KEY").await.unwrap().as_slice(),
            b"secret-1"
        );
        assert_eq!(
            mem.get_raw(Some("prod"), "API_KEY")
                .await
                .unwrap()
                .as_slice(),
            b"secret-prod"
        );
        assert_eq!(mem.list_keys(None).await.unwrap(), vec!["API_KEY"]);
        assert_eq!(mem.list_keys(Some("prod")).await.unwrap(), vec!["API_KEY"]);

        mem.delete_raw(None, "API_KEY").await.unwrap();
        assert!(
            mem.get_raw(None, "API_KEY")
                .await
                .unwrap_err()
                .is_not_found()
        );
        assert_eq!(
            mem.get_raw(Some("prod"), "API_KEY")
                .await
                .unwrap()
                .as_slice(),
            b"secret-prod"
        );

        // InternalKvStore UTF-8 and arbitrary binary bytes
        mem.set_internal("__nokey_pin_hash__", "argon2id-hash")
            .unwrap();
        assert_eq!(
            mem.get_internal("__nokey_pin_hash__").unwrap(),
            "argon2id-hash"
        );
        assert!(mem.has_item("__nokey_pin_hash__").unwrap());
        assert!(!mem.has_item("__nokey_missing__").unwrap());

        mem.set_internal_bytes("__nokey_bin__", &[0x00, 0xff, 0x80, 0xfe])
            .unwrap();
        assert_eq!(
            mem.get_internal_bytes("__nokey_bin__").unwrap(),
            vec![0x00, 0xff, 0x80, 0xfe]
        );
        assert!(matches!(
            mem.get_internal("__nokey_bin__"),
            Err(StoreError::Backend(_))
        ));

        mem.delete_internal("__nokey_bin__").unwrap();
        assert!(
            mem.get_internal_bytes("__nokey_bin__")
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn poisoned_lock_fails_every_operation_closed() {
        let mem = MemoryProvider::new();
        mem.set_raw(None, "K", b"v", None).await.unwrap();
        let items = mem.items.clone();
        let _ = std::thread::spawn(move || {
            let _guard = items.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(mem.items.is_poisoned());

        let is_poison = |e: &ProviderError| e.to_string().contains("lock poisoned");
        assert!(is_poison(&mem.get_raw(None, "K").await.unwrap_err()));
        assert!(is_poison(
            &mem.set_raw(None, "K", b"x", None).await.unwrap_err()
        ));
        assert!(is_poison(&mem.delete_raw(None, "K").await.unwrap_err()));
        assert!(is_poison(&mem.list_keys(None).await.unwrap_err()));

        // Internal reads must fail closed, not report "not found".
        for err in [
            mem.get_internal_bytes("__nokey_k__").unwrap_err(),
            mem.set_internal_bytes("__nokey_k__", b"v").unwrap_err(),
            mem.delete_internal("__nokey_k__").unwrap_err(),
        ] {
            assert!(matches!(err, StoreError::Backend(ref m) if m.contains("lock poisoned")));
        }
        assert!(mem.has_item("__nokey_k__").is_err());
    }
}
