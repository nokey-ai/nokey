use std::collections::BTreeMap;
use std::sync::{Arc, Once, RwLock};

use nokey_core::error::StoreError;
use nokey_core::trust::{InternalKvStore, RESERVED_PREFIX, validate_secret_name};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Reserved key storing the Argon2id PIN hash in `LocalTrustStore`.
pub const PIN_HASH_KEY: &str = "__nokey_pin_hash__";

/// Sentinel written after `MigrateAllItems` updates macOS keychain ACLs.
pub const KEYCHAIN_MIGRATED_KEY: &str = "__nokey_keychain_migrated__";

/// Sentinel written on the destination store after migrating login -> dedicated keychain.
pub const MIGRATED_TO_DEDICATED_KEY: &str = "__nokey_migrated_to_dedicated__";

type TrustBuildHook = Arc<dyn Fn() + Send + Sync>;
type UnlockHook = Arc<dyn Fn() -> Result<(), ProviderError> + Send + Sync>;
type LockCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// High-level secret and trust-anchor store coordinating a [`SecretProvider`]
/// (user-facing secrets) and a [`LocalTrustStore`] (strictly local `__nokey_*`
/// trust anchors).
///
/// Enforces strict isolation:
/// - User methods (`set`, `get`, `get_many`, `get_all`, `delete`, `rename`, `list`)
///   always reject `__nokey_*` keys and never read or mutate `trust`.
/// - Internal methods (`get_internal`, `set_internal`, `delete_internal`,
///   `get_internal_bytes`, `set_internal_bytes`) always require `__nokey_*`
///   and route exclusively to `trust`, never to `secrets`.
pub struct KeyringStore {
    secrets: Arc<dyn SecretProvider>,
    /// The provider that [`Self::with_secrets`] replaced.
    replaced: Option<Arc<dyn SecretProvider>>,
    trust: Arc<dyn LocalTrustStore>,
    namespace: Option<String>,
    cache: RwLock<BTreeMap<String, Zeroizing<Vec<u8>>>>,
    unlock_hook: Option<UnlockHook>,
    lock_check: Option<LockCheck>,
    trust_build_hook: Option<TrustBuildHook>,
    trust_build_once: Once,
}

impl std::fmt::Debug for KeyringStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyringStore")
            .field("secrets_backend", &self.secrets.capabilities().backend_name)
            .field("trust_backend", &self.trust.backend_name())
            .field("namespace", &self.namespace)
            .finish()
    }
}

impl KeyringStore {
    /// Creates a [`KeyringStore`] with separate secret and local trust providers.
    #[must_use]
    pub fn new(secrets: Arc<dyn SecretProvider>, trust: Arc<dyn LocalTrustStore>) -> Self {
        Self {
            secrets,
            replaced: None,
            trust,
            namespace: None,
            cache: RwLock::new(BTreeMap::new()),
            unlock_hook: None,
            lock_check: None,
            trust_build_hook: None,
            trust_build_once: Once::new(),
        }
    }

    /// Creates a [`KeyringStore`] backed by a single provider implementing both traits.
    #[must_use]
    pub fn with_shared<P>(provider: Arc<P>) -> Self
    where
        P: SecretProvider + LocalTrustStore + 'static,
    {
        let secrets: Arc<dyn SecretProvider> = provider.clone();
        let trust: Arc<dyn LocalTrustStore> = provider;
        Self::new(secrets, trust)
    }

    /// Serves user secrets from `secrets` instead, keeping the trust store and
    /// its hook.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretProvider>) -> Self {
        self.replaced = Some(std::mem::replace(&mut self.secrets, secrets));
        self
    }

    /// The store as it was before [`Self::with_secrets`], which serves user
    /// secrets from the local provider. `None` if they were never redirected.
    #[must_use]
    pub fn before_with_secrets(&self) -> Option<Self> {
        let mut local = Self::new(self.replaced.clone()?, self.trust.clone());
        local.namespace.clone_from(&self.namespace);
        local.unlock_hook.clone_from(&self.unlock_hook);
        local.lock_check.clone_from(&self.lock_check);
        local.trust_build_hook.clone_from(&self.trust_build_hook);
        Some(local)
    }

    /// Configures an optional namespace for user secret operations.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        let ns = namespace.into();
        self.namespace = if ns.is_empty() { None } else { Some(ns) };
        self
    }

    /// Attaches a one-time hook executed before the first uncached secret read
    /// (and never during `list`).
    #[must_use]
    pub fn with_trust_build_hook(mut self, hook: TrustBuildHook) -> Self {
        self.trust_build_hook = Some(hook);
        self
    }

    /// Attaches a hook that unlocks the backend. It runs before the trust-build
    /// hook on every uncached read, so it must be cheap once unlocked. If it
    /// fails, the read fails and the trust-build hook does not run.
    #[must_use]
    pub fn with_unlock_hook(mut self, hook: UnlockHook) -> Self {
        self.unlock_hook = Some(hook);
        self
    }

    /// Attaches the check behind [`Self::is_locked`]. It must never prompt.
    #[must_use]
    pub fn with_lock_check(mut self, check: LockCheck) -> Self {
        self.lock_check = Some(check);
        self
    }

    /// Reports whether the local backend is locked, so that reading from it
    /// would ask the person at the machine. Never prompts. Always `false` for
    /// a backend that can't tell.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.lock_check.as_ref().is_some_and(|check| check())
    }

    /// Returns capabilities of the underlying user-secret provider.
    #[must_use]
    pub fn capabilities(&self) -> ProviderCapabilities {
        self.secrets.capabilities()
    }

    /// Returns a reference to the underlying user-secret provider.
    #[must_use]
    pub fn secrets_provider(&self) -> &Arc<dyn SecretProvider> {
        &self.secrets
    }

    /// Returns a reference to the underlying local trust-anchor store.
    #[must_use]
    pub fn trust_store(&self) -> &Arc<dyn LocalTrustStore> {
        &self.trust
    }

    /// Returns the configured namespace, if any.
    #[must_use]
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    fn run_trust_build_once(&self) {
        if let Some(hook) = &self.trust_build_hook {
            self.trust_build_once.call_once(|| hook());
        }
    }

    /// Unlocks the backend, then runs the trust-build hook once. The order
    /// matters: the trust-build hook reads item access lists, which makes macOS
    /// ask for the keychain password while the keychain is locked.
    fn prepare_read(&self) -> Result<(), ProviderError> {
        if let Some(unlock) = &self.unlock_hook {
            unlock()?;
        }
        self.run_trust_build_once();
        Ok(())
    }

    /// [`Self::prepare_read`] for async callers: the unlock can wait on a person,
    /// so it runs off the async worker threads.
    async fn prepare_read_async(&self) -> Result<(), ProviderError> {
        if let Some(unlock) = &self.unlock_hook {
            let unlock = Arc::clone(unlock);
            tokio::task::spawn_blocking(move || unlock())
                .await
                .map_err(|e| ProviderError::Backend(format!("unlock task failed: {e}")))??;
        }
        self.run_trust_build_once();
        Ok(())
    }

    fn check_user_key_readable(key: &str) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        if key.starts_with(RESERVED_PREFIX) {
            return Err(ProviderError::ReservedKey(
                "secret name cannot use reserved prefix '__nokey_'".to_string(),
            ));
        }
        Ok(())
    }

    fn check_internal_key(key: &str) -> Result<(), StoreError> {
        if !key.starts_with(RESERVED_PREFIX) {
            return Err(StoreError::InvalidKey(format!(
                "internal key {key:?} must use the reserved prefix"
            )));
        }
        Ok(())
    }

    fn bytes_to_zeroizing_string(
        key: &str,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<String>, ProviderError> {
        let raw = bytes.to_vec();
        match String::from_utf8(raw) {
            Ok(s) => Ok(Zeroizing::new(s)),
            Err(e) => {
                // Zeroize the owned buffer inside FromUtf8Error before dropping.
                let mut invalid = e.into_bytes();
                nokey_core::sensitive::clear_bytes(&mut invalid);
                Err(ProviderError::Backend(format!(
                    "secret {key:?} is not valid UTF-8"
                )))
            }
        }
    }

    /// Validates and stores a user secret.
    pub async fn set(&self, key: &str, value: &str) -> Result<(), ProviderError> {
        validate_secret_name(key)?;
        let label = format!("nokey: {key}");
        self.secrets
            .set_raw(
                self.namespace.as_deref(),
                key,
                value.as_bytes(),
                Some(&label),
            )
            .await?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
        cache.insert(key.to_string(), Zeroizing::new(value.as_bytes().to_vec()));
        Ok(())
    }

    /// Retrieves raw bytes for a user secret.
    pub async fn get_bytes(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        Self::check_user_key_readable(key)?;

        {
            let cache = self
                .cache
                .read()
                .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
            if let Some(cached) = cache.get(key) {
                return Ok(cached.clone());
            }
        }

        self.prepare_read_async().await?;
        let val = self.secrets.get_raw(self.namespace.as_deref(), key).await?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
        cache.insert(key.to_string(), val.clone());
        Ok(val)
    }

    /// Retrieves a UTF-8 user secret.
    pub async fn get(&self, key: &str) -> Result<Zeroizing<String>, ProviderError> {
        let bytes = self.get_bytes(key).await?;
        Self::bytes_to_zeroizing_string(key, bytes)
    }

    /// Retrieves only the requested user secrets.
    pub async fn get_many(
        &self,
        keys: &[String],
    ) -> Result<BTreeMap<String, Zeroizing<String>>, ProviderError> {
        for key in keys {
            Self::check_user_key_readable(key)?;
        }
        if keys.is_empty() {
            return Ok(BTreeMap::new());
        }

        let mut out = BTreeMap::new();
        let mut misses = Vec::new();
        {
            let cache = self
                .cache
                .read()
                .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
            for key in keys {
                if let Some(cached) = cache.get(key) {
                    out.insert(
                        key.clone(),
                        Self::bytes_to_zeroizing_string(key, cached.clone())?,
                    );
                } else if !misses.contains(key) {
                    misses.push(key.clone());
                }
            }
        }

        if !misses.is_empty() {
            self.prepare_read_async().await?;
            let fetched = self
                .secrets
                .get_many_raw(self.namespace.as_deref(), &misses)
                .await?;
            let mut cache = self
                .cache
                .write()
                .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
            for (key, val) in fetched {
                let text = Self::bytes_to_zeroizing_string(&key, val.clone())?;
                cache.insert(key.clone(), val);
                out.insert(key, text);
            }
        }

        Ok(out)
    }

    /// Retrieves all user secrets (excluding internal `__nokey_*` keys).
    pub async fn get_all(&self) -> Result<BTreeMap<String, Zeroizing<String>>, ProviderError> {
        let keys = self.list().await?;
        self.get_many(&keys).await
    }

    /// Forgets the secret values read or written so far. Later reads ask the
    /// backend again, and so see changes made by other processes.
    pub fn clear_cache(&self) -> Result<(), ProviderError> {
        self.cache
            .write()
            .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?
            .clear();
        Ok(())
    }

    /// Deletes a user secret.
    pub async fn delete(&self, key: &str) -> Result<(), ProviderError> {
        Self::check_user_key_readable(key)?;
        self.secrets
            .delete_raw(self.namespace.as_deref(), key)
            .await?;

        let mut cache = self
            .cache
            .write()
            .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
        cache.remove(key);
        Ok(())
    }

    /// Lists all user secret keys (sorted, filtering out `__nokey_*` keys).
    ///
    /// Does not invoke `trust_build_hook`.
    pub async fn list(&self) -> Result<Vec<String>, ProviderError> {
        let keys = self
            .secrets
            .list_keys(self.namespace.as_deref())
            .await
            .map_err(|e| ProviderError::Backend(format!("failed to list secrets: {e}")))?;

        let mut filtered: Vec<String> = keys
            .into_iter()
            .filter(|k| !k.starts_with(RESERVED_PREFIX))
            .collect();
        filtered.sort();
        filtered.dedup();
        Ok(filtered)
    }

    /// Lists all keys returned by the underlying secret provider without filtering.
    pub async fn all_keys(&self) -> Result<Vec<String>, ProviderError> {
        let mut keys = self
            .secrets
            .list_keys(self.namespace.as_deref())
            .await
            .map_err(|e| ProviderError::Backend(format!("failed to list keys: {e}")))?;
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    /// Safely renames a user secret from `old_key` to `new_key`.
    ///
    /// Checks `list_keys` for `new_key` collisions (avoiding access prompts),
    /// reads `old_key`, writes `new_key`, reads back `new_key` and verifies
    /// exact byte equality, then deletes `old_key` (rolling back `new_key` on
    /// verification or delete failure).
    pub async fn rename(&self, old_key: &str, new_key: &str) -> Result<(), ProviderError> {
        Self::check_user_key_readable(old_key)?;
        validate_secret_name(new_key)?;
        if old_key == new_key {
            return Err(ProviderError::InvalidKey(format!(
                "old and new names are the same: {old_key}"
            )));
        }

        let keys = self
            .secrets
            .list_keys(self.namespace.as_deref())
            .await
            .map_err(|e| ProviderError::Backend(format!("failed to list secrets: {e}")))?;
        if keys.iter().any(|k| k == new_key) {
            return Err(ProviderError::Backend(format!(
                "secret already exists: {new_key}"
            )));
        }

        self.prepare_read_async().await?;
        let val = self
            .secrets
            .get_raw(self.namespace.as_deref(), old_key)
            .await
            .map_err(|e| {
                if e.is_not_found() {
                    e
                } else {
                    ProviderError::Backend(format!("failed to retrieve secret: {e}"))
                }
            })?;

        let new_label = format!("nokey: {new_key}");
        self.secrets
            .set_raw(self.namespace.as_deref(), new_key, &val, Some(&new_label))
            .await
            .map_err(|e| ProviderError::Backend(format!("failed to store secret: {e}")))?;

        match self
            .secrets
            .get_raw(self.namespace.as_deref(), new_key)
            .await
        {
            Ok(check) => {
                if check.as_slice().ct_eq(val.as_slice()).unwrap_u8() != 1 {
                    let _ = self
                        .secrets
                        .delete_raw(self.namespace.as_deref(), new_key)
                        .await;
                    return Err(ProviderError::Backend(
                        "failed to verify renamed secret: stored value does not match".to_string(),
                    ));
                }
            }
            Err(e) => {
                let _ = self
                    .secrets
                    .delete_raw(self.namespace.as_deref(), new_key)
                    .await;
                return Err(ProviderError::Backend(format!(
                    "failed to verify renamed secret: {e}"
                )));
            }
        }

        if let Err(del_err) = self
            .secrets
            .delete_raw(self.namespace.as_deref(), old_key)
            .await
        {
            if let Err(rb_err) = self
                .secrets
                .delete_raw(self.namespace.as_deref(), new_key)
                .await
            {
                return Err(ProviderError::Backend(format!(
                    "failed to delete old secret {old_key}: {del_err} (the copy at {new_key} could not be removed: {rb_err})"
                )));
            }
            return Err(ProviderError::Backend(format!(
                "failed to delete old secret {old_key}: {del_err}"
            )));
        }

        let mut cache = self
            .cache
            .write()
            .map_err(|_| ProviderError::Backend("store cache lock poisoned".to_string()))?;
        cache.remove(old_key);
        cache.insert(new_key.to_string(), val);
        Ok(())
    }

    // --- Strictly local internal methods (routed ONLY to `self.trust`) ---

    /// Retrieves a UTF-8 `__nokey_*` entry from `LocalTrustStore`.
    pub fn get_internal(&self, key: &str) -> Result<String, StoreError> {
        Self::check_internal_key(key)?;
        self.prepare_read()?;
        self.trust.get_internal(key)
    }

    /// Stores a UTF-8 `__nokey_*` entry in `LocalTrustStore`.
    pub fn set_internal(&self, key: &str, value: &str) -> Result<(), StoreError> {
        Self::check_internal_key(key)?;
        self.trust.set_internal(key, value)
    }

    /// Deletes a `__nokey_*` entry from `LocalTrustStore`.
    pub fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        Self::check_internal_key(key)?;
        self.trust.delete_internal(key)
    }

    /// Retrieves raw bytes for a `__nokey_*` entry from `LocalTrustStore`.
    pub fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        Self::check_internal_key(key)?;
        self.prepare_read()?;
        self.trust.get_internal_bytes(key)
    }

    /// Stores raw bytes for a `__nokey_*` entry in `LocalTrustStore`.
    pub fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        Self::check_internal_key(key)?;
        self.trust.set_internal_bytes(key, value)
    }

    // --- PIN lifecycle ---

    /// Reports whether a PIN is configured in `LocalTrustStore`.
    ///
    /// Fails closed: any error other than `NotFound` is propagated so callers
    /// never treat a locked/errored store as "no PIN".
    pub fn has_pin(&self) -> Result<bool, ProviderError> {
        match self.get_internal(PIN_HASH_KEY) {
            Ok(_) => Ok(true),
            Err(err) if err.is_not_found() => Ok(false),
            Err(err) => Err(ProviderError::Backend(format!(
                "check whether a PIN is configured: {err}"
            ))),
        }
    }

    /// Reports whether a PIN record exists that nokey cannot show it wrote.
    /// Only setting a new PIN gets past it.
    #[must_use]
    pub fn pin_is_untrusted(&self) -> bool {
        matches!(self.get_internal(PIN_HASH_KEY), Err(err) if err.is_untrusted())
    }

    /// Retrieves the stored Argon2id (or legacy SHA-256) PIN hash.
    pub fn get_pin_hash(&self) -> Result<Zeroizing<String>, ProviderError> {
        match self.get_internal(PIN_HASH_KEY) {
            Ok(val) => Ok(Zeroizing::new(val)),
            Err(err) if err.is_not_found() => Err(ProviderError::NotFound(
                "no PIN configured (run: nokey auth setup)".to_string(),
            )),
            Err(err) => Err(ProviderError::Backend(format!(
                "failed to retrieve PIN hash: {err}"
            ))),
        }
    }

    /// Stores the PIN hash in `LocalTrustStore`.
    pub fn set_pin_hash(&self, hash: &str) -> Result<(), ProviderError> {
        self.set_internal(PIN_HASH_KEY, hash)
            .map_err(|e| ProviderError::Backend(format!("failed to store PIN hash: {e}")))
    }

    /// Removes the PIN hash from `LocalTrustStore`.
    pub fn delete_pin_hash(&self) -> Result<(), ProviderError> {
        match self.delete_internal(PIN_HASH_KEY) {
            Ok(()) => Ok(()),
            Err(err) if err.is_not_found() => {
                Err(ProviderError::NotFound("no PIN configured".to_string()))
            }
            Err(err) => Err(ProviderError::Backend(format!(
                "failed to delete PIN: {err}"
            ))),
        }
    }

    // --- Migration sentinels ---

    /// Returns `true` if `__nokey_keychain_migrated__` is set to `"1"`.
    #[must_use]
    pub fn is_keychain_migrated(&self) -> bool {
        matches!(self.get_internal(KEYCHAIN_MIGRATED_KEY), Ok(v) if v == "1")
    }

    /// Sets the `__nokey_keychain_migrated__` sentinel to `"1"`.
    pub fn set_keychain_migrated(&self) -> Result<(), ProviderError> {
        self.set_internal(KEYCHAIN_MIGRATED_KEY, "1")
            .map_err(ProviderError::from)
    }

    /// Returns `true` if `__nokey_migrated_to_dedicated__` is set to `"1"`.
    #[must_use]
    pub fn is_migrated_to_dedicated(&self) -> bool {
        matches!(self.get_internal(MIGRATED_TO_DEDICATED_KEY), Ok(v) if v == "1")
    }

    /// Sets the `__nokey_migrated_to_dedicated__` sentinel to `"1"`.
    pub fn set_migrated_to_dedicated(&self) -> Result<(), ProviderError> {
        self.set_internal(MIGRATED_TO_DEDICATED_KEY, "1")
            .map_err(ProviderError::from)
    }

    /// Clears `__nokey_migrated_to_dedicated__` idempotently.
    pub fn delete_migrated_to_dedicated(&self) -> Result<(), ProviderError> {
        match self.delete_internal(MIGRATED_TO_DEDICATED_KEY) {
            Ok(()) => Ok(()),
            Err(err) if err.is_not_found() => Ok(()),
            Err(err) => Err(ProviderError::from(err)),
        }
    }
}

impl InternalKvStore for KeyringStore {
    fn get_internal(&self, key: &str) -> Result<String, StoreError> {
        KeyringStore::get_internal(self, key)
    }

    fn set_internal(&self, key: &str, value: &str) -> Result<(), StoreError> {
        KeyringStore::set_internal(self, key, value)
    }

    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        KeyringStore::delete_internal(self, key)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        KeyringStore::get_internal_bytes(self, key)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        KeyringStore::set_internal_bytes(self, key, value)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;

    use super::*;
    use crate::memory::MemoryProvider;

    /// Configurable mock SecretProvider for testing rename failures, error
    /// propagation, and strict isolation from LocalTrustStore.
    #[derive(Default)]
    struct FaultySecretProvider {
        items: Mutex<BTreeMap<String, Vec<u8>>>,
        list_err: Mutex<Option<String>>,
        get_err: Mutex<HashMap<String, ProviderError>>,
        set_err: Mutex<HashMap<String, String>>,
        delete_err: Mutex<HashMap<String, String>>,
        corrupt_on_set: Mutex<bool>,
    }

    impl FaultySecretProvider {
        fn insert(&self, k: &str, v: &[u8]) {
            self.items.lock().unwrap().insert(k.to_string(), v.to_vec());
        }
    }

    #[async_trait]
    impl SecretProvider for FaultySecretProvider {
        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities {
                backend_name: "faulty-remote",
                supports_write: true,
                supports_delete: true,
                supports_list: true,
                supports_rename_atomic: false,
                is_remote: true,
                supports_namespaces: false,
            }
        }

        async fn get_raw(
            &self,
            _namespace: Option<&str>,
            key: &str,
        ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
            if let Some(err) = self.get_err.lock().unwrap().get(key) {
                return Err(match err {
                    ProviderError::AccessDenied(m) => ProviderError::AccessDenied(m.clone()),
                    _ => ProviderError::Backend(err.to_string()),
                });
            }
            self.items
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .map(Zeroizing::new)
                .ok_or_else(|| ProviderError::NotFound(key.to_string()))
        }

        async fn set_raw(
            &self,
            _namespace: Option<&str>,
            key: &str,
            value: &[u8],
            _label: Option<&str>,
        ) -> Result<(), ProviderError> {
            if let Some(msg) = self.set_err.lock().unwrap().get(key) {
                return Err(ProviderError::Backend(msg.clone()));
            }
            let stored = if *self.corrupt_on_set.lock().unwrap() {
                b"corrupted".to_vec()
            } else {
                value.to_vec()
            };
            self.items.lock().unwrap().insert(key.to_string(), stored);
            Ok(())
        }

        async fn delete_raw(
            &self,
            _namespace: Option<&str>,
            key: &str,
        ) -> Result<(), ProviderError> {
            if let Some(msg) = self.delete_err.lock().unwrap().get(key) {
                return Err(ProviderError::Backend(msg.clone()));
            }
            self.items
                .lock()
                .unwrap()
                .remove(key)
                .map(|_| ())
                .ok_or_else(|| ProviderError::NotFound(key.to_string()))
        }

        async fn list_keys(&self, _namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
            if let Some(msg) = self.list_err.lock().unwrap().as_ref() {
                return Err(ProviderError::Backend(msg.clone()));
            }
            Ok(self.items.lock().unwrap().keys().cloned().collect())
        }
    }

    struct FailingTrustStore {
        err: StoreError,
    }

    impl InternalKvStore for FailingTrustStore {
        fn delete_internal(&self, _key: &str) -> Result<(), StoreError> {
            Err(self.err.clone())
        }
        fn get_internal_bytes(&self, _key: &str) -> Result<Vec<u8>, StoreError> {
            Err(self.err.clone())
        }
        fn set_internal_bytes(&self, _key: &str, _value: &[u8]) -> Result<(), StoreError> {
            Err(self.err.clone())
        }
    }

    impl LocalTrustStore for FailingTrustStore {
        fn backend_name(&self) -> &'static str {
            "failing-trust"
        }
    }

    #[tokio::test]
    async fn strict_local_isolation_never_sends_internal_keys_to_secrets() {
        let secrets = Arc::new(MemoryProvider::new());
        let trust = Arc::new(MemoryProvider::new());
        let store = KeyringStore::new(secrets.clone(), trust.clone());

        // Set user secret -> goes to secrets, NOT trust.
        store.set("OPENAI_API_KEY", "sk-123").await.unwrap();
        assert_eq!(
            secrets.list_keys(None).await.unwrap(),
            vec!["OPENAI_API_KEY"]
        );
        assert!(trust.list_keys(None).await.unwrap().is_empty());

        // Set internal state -> goes to trust, NEVER secrets.
        store.set_internal(PIN_HASH_KEY, "$argon2id$hash").unwrap();
        store
            .set_internal_bytes("__nokey_audit_log__", &[0xff, 0x00, 0x01])
            .unwrap();
        assert_eq!(
            secrets.list_keys(None).await.unwrap(),
            vec!["OPENAI_API_KEY"]
        );
        assert_eq!(store.get_internal(PIN_HASH_KEY).unwrap(), "$argon2id$hash");
        assert_eq!(
            store.get_internal_bytes("__nokey_audit_log__").unwrap(),
            vec![0xff, 0x00, 0x01]
        );

        // User methods ALWAYS reject __nokey_* keys.
        assert!(matches!(
            store.set("__nokey_pin_hash__", "evil").await,
            Err(ProviderError::ReservedKey(_))
        ));
        assert!(matches!(
            store.get("__nokey_pin_hash__").await,
            Err(ProviderError::ReservedKey(_))
        ));
        assert!(matches!(
            store.delete("__nokey_pin_hash__").await,
            Err(ProviderError::ReservedKey(_))
        ));
        assert!(matches!(
            store.rename("__nokey_pin_hash__", "NEW_KEY").await,
            Err(ProviderError::ReservedKey(_))
        ));
        assert!(matches!(
            store.rename("OPENAI_API_KEY", "__nokey_pin_hash__").await,
            Err(ProviderError::ReservedKey(_))
        ));

        // Internal methods ALWAYS reject non-__nokey_* keys.
        assert!(matches!(
            store.set_internal("USER_KEY", "v"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            store.get_internal("USER_KEY"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            store.delete_internal("USER_KEY"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            store.get_internal_bytes("USER_KEY"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            store.set_internal_bytes("USER_KEY", b"v"),
            Err(StoreError::InvalidKey(_))
        ));

        // Even if secrets provider somehow has __nokey_* entries, list() filters them out.
        secrets
            .set_raw(None, "__nokey_leaked__", b"x", None)
            .await
            .unwrap();
        assert_eq!(store.list().await.unwrap(), vec!["OPENAI_API_KEY"]);
    }

    fn store_recording_hooks(
        unlock_ok: bool,
    ) -> (KeyringStore, Arc<std::sync::Mutex<Vec<&'static str>>>) {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (c1, c2) = (Arc::clone(&calls), Arc::clone(&calls));
        let store = KeyringStore::with_shared(Arc::new(crate::memory::MemoryProvider::new()))
            .with_trust_build_hook(Arc::new(move || c1.lock().unwrap().push("trust")))
            .with_unlock_hook(Arc::new(move || {
                c2.lock().unwrap().push("unlock");
                if unlock_ok {
                    Ok(())
                } else {
                    Err(ProviderError::Cancelled("no".into()))
                }
            }));
        (store, calls)
    }

    #[tokio::test]
    async fn unlock_runs_before_trust_build_on_every_read_path() {
        let (store, calls) = store_recording_hooks(true);
        let _ = store.get("A").await;
        assert_eq!(*calls.lock().unwrap(), ["unlock", "trust"]);

        let (store, calls) = store_recording_hooks(true);
        let _ = store.get_many(&["A".to_string()]).await;
        assert_eq!(*calls.lock().unwrap(), ["unlock", "trust"]);

        let (store, calls) = store_recording_hooks(true);
        assert!(!store.has_pin().unwrap());
        assert_eq!(*calls.lock().unwrap(), ["unlock", "trust"]);

        let (store, calls) = store_recording_hooks(true);
        store.set("A", "value").await.unwrap();
        store.rename("A", "B").await.unwrap();
        assert_eq!(*calls.lock().unwrap(), ["unlock", "trust"]);
    }

    #[tokio::test]
    async fn failed_unlock_fails_the_read_and_skips_trust_build() {
        let (store, calls) = store_recording_hooks(false);
        assert!(matches!(
            store.get("A").await,
            Err(ProviderError::Cancelled(_))
        ));
        assert!(store.has_pin().is_err());
        assert_eq!(*calls.lock().unwrap(), ["unlock", "unlock"]);
    }

    #[tokio::test]
    async fn clear_cache_makes_reads_see_changes_by_other_processes() {
        let secrets = Arc::new(MemoryProvider::new());
        let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()));
        secrets.set_raw(None, "A", b"old", None).await.unwrap();
        assert_eq!(store.get("A").await.unwrap().as_str(), "old");

        secrets.set_raw(None, "A", b"new", None).await.unwrap();
        assert_eq!(store.get("A").await.unwrap().as_str(), "old");
        store.clear_cache().unwrap();
        assert_eq!(store.get("A").await.unwrap().as_str(), "new");

        secrets.delete_raw(None, "A").await.unwrap();
        store.clear_cache().unwrap();
        assert!(store.get("A").await.unwrap_err().is_not_found());
    }

    #[tokio::test]
    async fn trust_build_hook_runs_once_on_first_uncached_read_not_on_list() {
        let secrets = Arc::new(MemoryProvider::new());
        let trust = Arc::new(MemoryProvider::new());
        secrets.set_raw(None, "A", b"va", None).await.unwrap();
        secrets.set_raw(None, "B", b"vb", None).await.unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let store = KeyringStore::new(secrets, trust).with_trust_build_hook(Arc::new(move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
        }));

        assert_eq!(store.list().await.unwrap(), vec!["A", "B"]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        assert_eq!(store.get("A").await.unwrap().as_str(), "va");
        assert_eq!(store.get("B").await.unwrap().as_str(), "vb");
        assert_eq!(store.get("A").await.unwrap().as_str(), "va");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn trust_build_hook_runs_once_on_internal_reads_and_has_pin() {
        // 1. Trigger via get_internal before any user secret read
        let secrets = Arc::new(MemoryProvider::new());
        let trust = Arc::new(MemoryProvider::new());
        secrets
            .set_raw(None, "API_KEY", b"val", None)
            .await
            .unwrap();
        trust.set_internal(PIN_HASH_KEY, "$argon2id$hash").unwrap();
        trust
            .set_internal_bytes("__nokey_audit_encryption_key__", &[7u8; 32])
            .unwrap();

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = calls.clone();
        let store = KeyringStore::new(secrets, trust).with_trust_build_hook(Arc::new(move || {
            calls_clone.fetch_add(1, Ordering::SeqCst);
        }));

        assert_eq!(store.list().await.unwrap(), vec!["API_KEY"]);
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        assert_eq!(store.get_internal(PIN_HASH_KEY).unwrap(), "$argon2id$hash");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .get_internal_bytes("__nokey_audit_encryption_key__")
                .unwrap(),
            vec![7u8; 32]
        );
        assert!(store.has_pin().unwrap());
        assert_eq!(store.get("API_KEY").await.unwrap().as_str(), "val");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Trigger via get_internal_bytes before any user secret read
        let secrets2 = Arc::new(MemoryProvider::new());
        let trust2 = Arc::new(MemoryProvider::new());
        trust2
            .set_internal_bytes("__nokey_audit_encryption_key__", &[9u8; 32])
            .unwrap();
        let calls2 = Arc::new(AtomicUsize::new(0));
        let calls2_clone = calls2.clone();
        let store2 =
            KeyringStore::new(secrets2, trust2).with_trust_build_hook(Arc::new(move || {
                calls2_clone.fetch_add(1, Ordering::SeqCst);
            }));

        assert!(store2.list().await.unwrap().is_empty());
        assert_eq!(calls2.load(Ordering::SeqCst), 0);
        assert_eq!(
            store2
                .get_internal_bytes("__nokey_audit_encryption_key__")
                .unwrap(),
            vec![9u8; 32]
        );
        assert_eq!(calls2.load(Ordering::SeqCst), 1);

        // 3. Trigger via has_pin before any user secret read
        let secrets3 = Arc::new(MemoryProvider::new());
        let trust3 = Arc::new(MemoryProvider::new());
        let calls3 = Arc::new(AtomicUsize::new(0));
        let calls3_clone = calls3.clone();
        let store3 =
            KeyringStore::new(secrets3, trust3).with_trust_build_hook(Arc::new(move || {
                calls3_clone.fetch_add(1, Ordering::SeqCst);
            }));

        assert!(store3.list().await.unwrap().is_empty());
        assert_eq!(calls3.load(Ordering::SeqCst), 0);
        assert!(!store3.has_pin().unwrap());
        assert_eq!(calls3.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn steering_env_names_refused_in_set_and_rename() {
        let store = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
        for bad in [
            "BASH_ENV",
            "PATH",
            "LD_PRELOAD",
            "HTTPS_PROXY",
            "NODE_OPTIONS",
        ] {
            assert!(matches!(
                store.set(bad, "x").await,
                Err(ProviderError::ReservedKey(_))
            ));
        }
        for ok in ["CARGO_REGISTRY_TOKEN", "GEM_HOST_API_KEY", "OPENAI_API_KEY"] {
            store.set(ok, "x").await.unwrap();
        }
        assert!(matches!(
            store.rename("OPENAI_API_KEY", "BASH_ENV").await,
            Err(ProviderError::ReservedKey(_))
        ));
    }

    #[tokio::test]
    async fn rename_happy_path_and_rollback_matrix() {
        // Happy path
        let store = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
        store.set("OLD", "val-123").await.unwrap();
        store.rename("OLD", "NEW").await.unwrap();
        assert!(store.get("OLD").await.unwrap_err().is_not_found());
        assert_eq!(store.get("NEW").await.unwrap().as_str(), "val-123");

        // Collision check uses list_keys (no get_raw call on NEW)
        let faulty = Arc::new(FaultySecretProvider::default());
        faulty.insert("OLD", b"v1");
        faulty.insert("TAKEN", b"v2");
        faulty.get_err.lock().unwrap().insert(
            "TAKEN".into(),
            ProviderError::AccessDenied("prompt triggered!".into()),
        );
        let store = KeyringStore::new(faulty.clone(), Arc::new(MemoryProvider::new()));
        let err = store.rename("OLD", "TAKEN").await.unwrap_err();
        assert!(err.to_string().contains("already exists"));

        // Corrupt readback rolls back NEW
        let faulty = Arc::new(FaultySecretProvider::default());
        faulty.insert("OLD", b"v1");
        *faulty.corrupt_on_set.lock().unwrap() = true;
        let store = KeyringStore::new(faulty.clone(), Arc::new(MemoryProvider::new()));
        let err = store.rename("OLD", "NEW").await.unwrap_err();
        assert!(err.to_string().contains("does not match"));
        assert!(!faulty.items.lock().unwrap().contains_key("NEW"));
        assert_eq!(faulty.items.lock().unwrap().get("OLD").unwrap(), b"v1");

        // Delete old failure rolls back NEW
        let faulty = Arc::new(FaultySecretProvider::default());
        faulty.insert("OLD", b"v1");
        faulty
            .delete_err
            .lock()
            .unwrap()
            .insert("OLD".into(), "delete denied".into());
        let store = KeyringStore::new(faulty.clone(), Arc::new(MemoryProvider::new()));
        let err = store.rename("OLD", "NEW").await.unwrap_err();
        assert!(err.to_string().contains("failed to delete old secret"));
        assert!(!err.to_string().contains("could not be removed"));
        assert!(!faulty.items.lock().unwrap().contains_key("NEW"));
        assert_eq!(faulty.items.lock().unwrap().get("OLD").unwrap(), b"v1");

        // Delete old failure + rollback failure reports both
        faulty
            .delete_err
            .lock()
            .unwrap()
            .insert("NEW".into(), "rollback denied".into());
        let err = store.rename("OLD", "NEW").await.unwrap_err();
        assert!(err.to_string().contains("could not be removed"));
    }

    #[test]
    fn has_pin_fails_closed_and_pin_lifecycle_works() {
        let store = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
        assert!(!store.has_pin().unwrap());
        assert!(store.get_pin_hash().unwrap_err().is_not_found());
        assert!(store.delete_pin_hash().unwrap_err().is_not_found());

        store.set_pin_hash("$argon2id$test").unwrap();
        assert!(store.has_pin().unwrap());
        assert_eq!(store.get_pin_hash().unwrap().as_str(), "$argon2id$test");

        store.delete_pin_hash().unwrap();
        assert!(!store.has_pin().unwrap());

        // Non-NotFound trust error must NOT be treated as "no PIN" (fail closed)
        let locked = KeyringStore::new(
            Arc::new(MemoryProvider::new()),
            Arc::new(FailingTrustStore {
                err: StoreError::Backend("keychain locked".into()),
            }),
        );
        let err = locked.has_pin().unwrap_err();
        assert!(err.to_string().contains("keychain locked"));

        // Migration sentinels
        assert!(!store.is_keychain_migrated());
        store.set_keychain_migrated().unwrap();
        assert!(store.is_keychain_migrated());

        assert!(!store.is_migrated_to_dedicated());
        store.set_migrated_to_dedicated().unwrap();
        assert!(store.is_migrated_to_dedicated());
        store.delete_migrated_to_dedicated().unwrap();
        assert!(!store.is_migrated_to_dedicated());
        store.delete_migrated_to_dedicated().unwrap(); // idempotent
    }

    #[tokio::test]
    async fn poisoned_cache_lock_fails_closed_on_every_user_method() {
        let faulty = Arc::new(FaultySecretProvider::default());
        faulty.insert("A", b"va");
        faulty.insert("B", b"vb");
        let store = KeyringStore::new(
            faulty.clone(),
            Arc::new(FailingTrustStore {
                err: StoreError::Backend("trust offline".into()),
            }),
        );
        assert_eq!(store.capabilities().backend_name, "faulty-remote");
        assert!(store.capabilities().is_remote);
        assert_eq!(store.trust_store().backend_name(), "failing-trust");

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.cache.write().unwrap();
            panic!("poison the cache");
        }));
        assert!(store.cache.is_poisoned());

        let poisoned = |e: ProviderError| {
            assert!(
                matches!(e, ProviderError::Backend(ref m) if m.contains("cache lock poisoned")),
                "{e:?}"
            );
        };
        poisoned(store.get("A").await.unwrap_err());
        poisoned(store.get_many(&["A".into()]).await.unwrap_err());
        poisoned(store.set("C", "vc").await.unwrap_err());
        poisoned(store.delete("B").await.unwrap_err());
        poisoned(store.rename("A", "D").await.unwrap_err());

        // Trust-store write and delete failures surface, never succeed silently.
        assert!(store.set_pin_hash("h").is_err());
        assert!(matches!(
            store.delete_internal(PIN_HASH_KEY),
            Err(StoreError::Backend(_))
        ));
        assert!(
            faulty
                .get_raw(None, "MISSING")
                .await
                .unwrap_err()
                .is_not_found()
        );
        assert!(
            faulty
                .delete_raw(None, "MISSING")
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn before_with_secrets_is_the_local_store() {
        let local = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
        assert!(local.before_with_secrets().is_none());
        local.set("LOCAL", "local-value").await.unwrap();
        local.set_pin_hash("fake-hash").unwrap();

        let redirected = local.with_secrets(Arc::new(MemoryProvider::new()));
        assert!(redirected.list().await.unwrap().is_empty());
        let before = redirected.before_with_secrets().unwrap();
        assert_eq!(before.list().await.unwrap(), ["LOCAL"]);
        assert_eq!(&*before.get("LOCAL").await.unwrap(), "local-value");
        assert!(before.has_pin().unwrap());
    }
}
