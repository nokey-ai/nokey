use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use nokey_core::auth::PIN_HASH_KEY;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use nokey_macos_sys::{
    Accessible, KeychainItemWrite, MacOsError, Synchronizable, TrustMode, delete_item, get_item,
    keychain_create, keychain_lock, keychain_status, keychain_unlock, list_accounts,
    login_keychain_path, read_if_created_by, set_item,
};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::file::PasswordPrompt;
use crate::macos::{buildtrust, handover, settings, touchid};
use crate::origin;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Configuration for [`MacOsProvider`].
#[derive(Clone)]
pub struct MacOsConfig {
    /// Service name (`kSecAttrService`), defaulting to `"nokey"`.
    pub service_name: String,
    /// Whether to use a dedicated `.keychain-db` instead of the login keychain.
    pub dedicated: bool,
    /// Dedicated keychain name (resolves to `~/Library/Keychains/<name>.keychain-db`).
    pub keychain_name: String,
    /// Optional explicit path override for the dedicated `.keychain-db` (primarily for tests).
    pub keychain_path: Option<PathBuf>,
    /// Enables Touch ID unlock for a dedicated keychain.
    pub use_biometrics: bool,
    /// When true, skips the `LAContext` prompt if the dedicated keychain is already unlocked.
    pub biometrics_only_when_locked: bool,
    /// Optional passphrase prompt used when creating a dedicated keychain or setting up Touch ID.
    pub password_prompt: Option<Arc<dyn PasswordPrompt>>,
}

impl Default for MacOsConfig {
    fn default() -> Self {
        Self {
            service_name: "nokey".to_string(),
            dedicated: false,
            keychain_name: String::new(),
            keychain_path: None,
            use_biometrics: false,
            biometrics_only_when_locked: false,
            password_prompt: None,
        }
    }
}

impl std::fmt::Debug for MacOsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacOsConfig")
            .field("service_name", &self.service_name)
            .field("dedicated", &self.dedicated)
            .field("keychain_name", &self.keychain_name)
            .field("keychain_path", &self.keychain_path)
            .field("use_biometrics", &self.use_biometrics)
            .field(
                "biometrics_only_when_locked",
                &self.biometrics_only_when_locked,
            )
            .finish()
    }
}

/// macOS Security.framework keychain backend supporting both login keychain and
/// dedicated `.keychain-db` files with optional Touch ID unlock.
#[derive(Clone)]
pub struct MacOsProvider {
    service_name: String,
    dedicated: bool,
    keychain_name: String,
    keychain_path: Option<PathBuf>,
    use_biometrics: bool,
    biometrics_only_when_locked: bool,
    password_prompt: Option<Arc<dyn PasswordPrompt>>,
    touch_id_authenticated: Arc<AtomicBool>,
}

impl std::fmt::Debug for MacOsProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacOsProvider")
            .field("service_name", &self.service_name)
            .field("dedicated", &self.dedicated)
            .field("keychain_name", &self.keychain_name)
            .field("keychain_path", &self.keychain_path)
            .field("use_biometrics", &self.use_biometrics)
            .field(
                "biometrics_only_when_locked",
                &self.biometrics_only_when_locked,
            )
            .finish()
    }
}

impl MacOsProvider {
    /// Creates a [`MacOsProvider`] from `config`.
    pub fn new(config: MacOsConfig) -> Result<Self, ProviderError> {
        let service_name = if config.service_name.is_empty() {
            "nokey".to_string()
        } else {
            config.service_name
        };

        let keychain_path = if config.dedicated {
            if let Some(explicit) = config.keychain_path {
                Some(explicit)
            } else if !config.keychain_name.is_empty() {
                Some(
                    settings::dedicated_keychain_path(&config.keychain_name).ok_or_else(|| {
                        ProviderError::Backend("failed to resolve user home directory".to_string())
                    })?,
                )
            } else {
                None
            }
        } else {
            None
        };

        Ok(Self {
            service_name,
            dedicated: config.dedicated && keychain_path.is_some(),
            keychain_name: config.keychain_name,
            keychain_path,
            use_biometrics: config.use_biometrics,
            biometrics_only_when_locked: config.biometrics_only_when_locked,
            password_prompt: config.password_prompt,
            touch_id_authenticated: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Creates a login-keychain [`MacOsProvider`] for `service_name`.
    pub fn login(service_name: impl Into<String>) -> Result<Self, ProviderError> {
        Self::new(MacOsConfig {
            service_name: service_name.into(),
            ..MacOsConfig::default()
        })
    }

    /// Creates a dedicated `.keychain-db` [`MacOsProvider`] at an explicit path
    /// (useful for isolated tests without touching `~/Library/Keychains`).
    pub fn dedicated_at(
        service_name: impl Into<String>,
        keychain_name: impl Into<String>,
        keychain_path: impl Into<PathBuf>,
        password_prompt: Option<Arc<dyn PasswordPrompt>>,
    ) -> Result<Self, ProviderError> {
        Self::new(MacOsConfig {
            service_name: service_name.into(),
            dedicated: true,
            keychain_name: keychain_name.into(),
            keychain_path: Some(keychain_path.into()),
            use_biometrics: false,
            biometrics_only_when_locked: false,
            password_prompt,
        })
    }

    /// Returns the configured service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Returns the dedicated keychain path, or `None` when using the login keychain.
    #[must_use]
    pub fn keychain_path(&self) -> Option<&Path> {
        self.keychain_path.as_deref()
    }

    /// Returns `true` when Touch ID unlock is active:
    /// `dedicated && !keychain_name.is_empty() && use_biometrics`.
    ///
    /// Login-keychain access (`!dedicated`) always ignores `use_biometrics`,
    /// matching `byteness/keyring` v1.9.0.
    #[must_use]
    pub fn touch_id_active(&self) -> bool {
        self.dedicated && !self.keychain_name.is_empty() && self.use_biometrics
    }

    /// Applies nokey's lock-policy settings (`-l -u -t 300`) to the dedicated
    /// keychain, if one is configured.
    pub fn apply_settings(&self) -> Result<(), ProviderError> {
        if let Some(path) = &self.keychain_path {
            settings::apply_keychain_settings(path)?;
        }
        Ok(())
    }

    /// Builds a hook for `KeyringStore::with_unlock_hook` that unlocks the
    /// dedicated keychain with Touch ID when that is active.
    #[must_use]
    pub fn unlock_hook(&self) -> Arc<dyn Fn() -> Result<(), ProviderError> + Send + Sync> {
        let provider = self.clone();
        Arc::new(move || provider.unlock_if_needed_for_read())
    }

    /// Reports whether the keychain nokey reads exists and is locked. Never
    /// prompts. A keychain whose state can't be read counts as not locked, so
    /// that a read still reports the error.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        let path = match &self.keychain_path {
            Some(path) => path.clone(),
            None => match login_keychain_path() {
                Some(path) => PathBuf::from(path),
                None => return false,
            },
        };
        let status = settings::keychain_status_info(&path);
        status.exists && !status.unlocked
    }

    /// Builds a one-time trust-build + Developer ID handover hook suitable for
    /// `KeyringStore::with_trust_build_hook`. Returns `None` for login-keychain
    /// providers.
    #[must_use]
    pub fn trust_build_hook(&self) -> Option<Arc<dyn Fn() + Send + Sync>> {
        let path = self.keychain_path.clone()?;
        if !self.dedicated {
            return None;
        }
        let provider = self.clone();
        let service = self.service_name.clone();
        Some(Arc::new(move || {
            handover::await_handover(&path);
            let res = provider
                .list_sync()
                .and_then(|keys| buildtrust::trust_running_build(&path, &service, &keys));
            if let Err(err) = res {
                eprintln!(
                    "nokey: warning: could not let this build read the keychain without prompts: {err}"
                );
            }
            if let Err(err) =
                handover::handover_to_developer_id(&path, &service, || provider.list_sync())
            {
                eprintln!(
                    "nokey: warning: could not let releases signed with Developer ID read the keychain without prompts: {err}"
                );
            }
        }))
    }

    fn kc_path_str(&self) -> Result<Option<&str>, ProviderError> {
        match &self.keychain_path {
            Some(p) => p
                .to_str()
                .map(Some)
                .ok_or_else(|| ProviderError::Backend("keychain path is not valid UTF-8".into())),
            None => Ok(None),
        }
    }

    fn check_namespace(namespace: Option<&str>) -> Result<(), ProviderError> {
        if let Some(ns) = namespace
            && !ns.is_empty()
        {
            return Err(ProviderError::Unsupported(
                "namespaces are not supported by the macOS keychain backend".to_string(),
            ));
        }
        Ok(())
    }

    fn map_macos_error(key: &str, err: MacOsError) -> ProviderError {
        if err.is_not_found() || err.is_no_such_keychain() {
            ProviderError::NotFound(key.to_string())
        } else if err.is_interaction_not_allowed() || err.is_auth_failed() {
            ProviderError::AccessDenied(err.to_string())
        } else {
            ProviderError::Backend(err.to_string())
        }
    }

    fn ensure_parent_dir(path: &Path) -> Result<(), ProviderError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        Ok(())
    }

    fn unlock_with_touch_id(&self, kc_path: &Path, kc_str: &str) -> Result<(), ProviderError> {
        // The keychain locks again on sleep and when idle, so an earlier
        // unlock only counts while it is still unlocked.
        if self.touch_id_authenticated.load(Ordering::Acquire)
            && settings::keychain_unlocked(kc_path)
        {
            return Ok(());
        }
        if self.biometrics_only_when_locked && settings::keychain_unlocked(kc_path) {
            return Ok(());
        }

        touchid::authenticate_touch_id(&self.keychain_name)?;
        self.touch_id_authenticated.store(true, Ordering::Release);

        if let Some(passphrase) =
            touchid::read_touch_id_passphrase_for_keychain(&self.service_name, &self.keychain_name)?
        {
            keychain_unlock(kc_str, &passphrase).map_err(|e| {
                if e.is_auth_failed() {
                    ProviderError::AccessDenied(format!("failed to unlock keychain: {e}"))
                } else {
                    ProviderError::Backend(format!("failed to unlock keychain: {e}"))
                }
            })?;
            return Ok(());
        }

        // Touch ID stash does not exist yet: prompt for dedicated keychain passphrase,
        // verify it unlocks the keychain, and store it in the login keychain.
        let prompt = self.password_prompt.as_ref().ok_or_else(|| {
            ProviderError::AccessDenied(
                "Touch ID setup requires a keychain password prompt".to_string(),
            )
        })?;
        let pw = prompt.prompt(&format!("Enter passphrase for {:?}", kc_path))?;

        keychain_lock(kc_str)
            .map_err(|e| ProviderError::Backend(format!("failed to lock keychain: {e}")))?;
        keychain_unlock(kc_str, pw.as_bytes()).map_err(|e| {
            if e.is_auth_failed() {
                ProviderError::AccessDenied(format!("failed to unlock keychain: {e}"))
            } else {
                ProviderError::Backend(format!("failed to unlock keychain: {e}"))
            }
        })?;

        touchid::store_touch_id_passphrase(&self.service_name, &self.keychain_name, pw.as_bytes())?;
        Ok(())
    }

    fn create_or_open_dedicated(&self) -> Result<(), ProviderError> {
        let Some(kc_path) = &self.keychain_path else {
            return Ok(());
        };
        let kc_str = kc_path
            .to_str()
            .ok_or_else(|| ProviderError::Backend("keychain path is not valid UTF-8".into()))?;

        match keychain_status(kc_str) {
            Ok(()) => {
                if self.touch_id_active() {
                    self.unlock_with_touch_id(kc_path, kc_str)?;
                }
                Ok(())
            }
            Err(err) if err.is_no_such_keychain() => {
                Self::ensure_parent_dir(kc_path)?;
                let pw: Option<Zeroizing<String>> = match &self.password_prompt {
                    Some(prompt) => Some(prompt.prompt("Enter passphrase for keychain")?),
                    None => None,
                };
                if let Some(pw) = &pw {
                    nokey_core::typed::check_new(pw)
                        .map_err(|e| ProviderError::Backend(e.to_string()))?;
                }
                keychain_create(kc_str, pw.as_ref().map(|p| p.as_bytes()))
                    .map_err(|e| ProviderError::Backend(format!("create keychain: {e}")))?;
                if self.touch_id_active()
                    && let Some(passphrase) = pw
                {
                    touchid::store_touch_id_passphrase(
                        &self.service_name,
                        &self.keychain_name,
                        passphrase.as_bytes(),
                    )?;
                    self.touch_id_authenticated.store(true, Ordering::Release);
                }
                Ok(())
            }
            Err(err) => Err(ProviderError::Backend(err.to_string())),
        }
    }

    fn unlock_if_needed_for_read(&self) -> Result<(), ProviderError> {
        if !self.touch_id_active() {
            return Ok(());
        }
        let Some(kc_path) = &self.keychain_path else {
            return Ok(());
        };
        let Some(kc_str) = kc_path.to_str() else {
            return Ok(());
        };
        match keychain_status(kc_str) {
            Ok(()) => self.unlock_with_touch_id(kc_path, kc_str),
            Err(err) if err.is_no_such_keychain() => Ok(()),
            Err(err) => Err(ProviderError::Backend(err.to_string())),
        }
    }

    /// Synchronously retrieves raw bytes for `key`.
    pub fn get_sync(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        if let Some(p) = &self.keychain_path
            && !p.exists()
        {
            return Err(ProviderError::NotFound(key.to_string()));
        }
        self.unlock_if_needed_for_read()?;
        let kc = self.kc_path_str()?;
        let item =
            get_item(kc, &self.service_name, key).map_err(|e| Self::map_macos_error(key, e))?;
        Ok(Zeroizing::new(item.data))
    }

    /// Synchronously stores `value` under `key` with optional `label`.
    pub fn set_sync(
        &self,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        // Renaming such a secret would turn it into a trust record.
        if origin::looks_sealed(value) {
            return Err(ProviderError::ReservedKey(
                "this value starts like an internal nokey record and cannot be stored".to_string(),
            ));
        }
        if self.dedicated {
            self.create_or_open_dedicated()?;
        }
        self.write_item(self.kc_path_str()?, key, value, label)
    }

    /// The keychain that holds protected records. It is always one file:
    /// any program can add its own keychain to the user's search list.
    fn protected_keychain(&self) -> Result<String, ProviderError> {
        match self.kc_path_str()? {
            Some(path) => Ok(path.to_string()),
            None => login_keychain_path().ok_or_else(|| {
                ProviderError::Backend("failed to find the login keychain".to_string())
            }),
        }
    }

    fn untrusted(key: &str) -> StoreError {
        StoreError::Untrusted(format!(
            "the keychain record {key} was not written by this version of nokey or was changed by another program, so it is ignored{}",
            if key == PIN_HASH_KEY {
                "; set your PIN again with: nokey auth setup"
            } else {
                ""
            }
        ))
    }

    /// Reads a protected record, if nokey wrote it for this place.
    fn get_protected(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        let kc = self.protected_keychain()?;
        if !Path::new(&kc).exists() {
            return Err(StoreError::NotFound(key.to_string()));
        }
        self.unlock_if_needed_for_read()?;
        let creator = buildtrust::creator_partition()?;
        let raw = read_if_created_by(&kc, &self.service_name, key, &creator)
            .map_err(|e| Self::map_macos_error(key, e))?
            .map(Zeroizing::new)
            .ok_or_else(|| Self::untrusted(key))?;
        origin::open(&self.service_name, key, &raw)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| Self::untrusted(key))
    }

    /// Writes a protected record. An item nokey did not create is removed
    /// first, because updating it would keep its creator and access list.
    fn set_protected(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        if self.dedicated {
            self.create_or_open_dedicated()?;
        }
        let kc = self.protected_keychain()?;
        match self.get_protected(key) {
            Err(err) if err.is_untrusted() => delete_item(Some(&kc), &self.service_name, key)
                .map_err(|e| Self::map_macos_error(key, e))?,
            Err(err) if !err.is_not_found() => return Err(err),
            _ => {}
        }
        let sealed = Zeroizing::new(origin::seal(&self.service_name, key, value));
        self.write_item(Some(&kc), key, &sealed, None)?;
        // Another program could have planted an item in between.
        if self.get_protected(key)? != value {
            return Err(Self::untrusted(key));
        }
        Ok(())
    }

    fn write_item(
        &self,
        kc: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        let default_label = format!("nokey: {key}");
        let effective_label = label.unwrap_or(&default_label);
        set_item(&KeychainItemWrite {
            keychain_path: kc,
            service: &self.service_name,
            account: key,
            label: Some(effective_label),
            description: None,
            data: value,
            synchronizable: Synchronizable::Default,
            accessible: Accessible::Default,
            trust_mode: TrustMode::SelfOnly,
        })
        .map_err(|e| Self::map_macos_error(key, e))
    }

    /// Synchronously deletes `key`.
    pub fn delete_sync(&self, key: &str) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        if let Some(p) = &self.keychain_path
            && !p.exists()
        {
            return Err(ProviderError::NotFound(key.to_string()));
        }
        let kc = self.kc_path_str()?;
        delete_item(kc, &self.service_name, key).map_err(|e| Self::map_macos_error(key, e))
    }

    /// Synchronously lists all account keys under this provider's service.
    ///
    /// Maps `errSecNoSuchKeychain` and `errSecItemNotFound` to `Ok(vec![])`.
    pub fn list_sync(&self) -> Result<Vec<String>, ProviderError> {
        if let Some(p) = &self.keychain_path
            && !p.exists()
        {
            return Ok(Vec::new());
        }
        let kc = self.kc_path_str()?;
        list_accounts(kc, &self.service_name)
            .map_err(|e| ProviderError::Backend(format!("list keychain items: {e}")))
    }

    /// Re-creates all keychain items so they pick up the current trusted-app ACL.
    ///
    /// Reads all item payloads into [`Zeroizing`] memory first, then removes and
    /// re-creates each item (retrying `set_item` once on transient failure).
    /// Secret buffers are zeroized on all exit paths.
    pub fn migrate_all_items(&self) -> Result<usize, ProviderError> {
        let kc = self.kc_path_str()?;
        let keys = self.list_sync()?;

        struct LoadedItem {
            key: String,
            data: Zeroizing<Vec<u8>>,
            label: Option<String>,
            description: Option<String>,
        }

        let mut entries = Vec::with_capacity(keys.len());
        for k in keys {
            // Re-creating a planted record would make it look like nokey's own.
            if origin::is_protected(&k) {
                continue;
            }
            match get_item(kc, &self.service_name, &k) {
                Ok(item) if origin::looks_sealed(&item.data) => {
                    eprintln!(
                        "Warning: skipping {k:?} during migration: it imitates an internal nokey record"
                    );
                }
                Ok(item) => {
                    entries.push(LoadedItem {
                        key: k,
                        data: Zeroizing::new(item.data),
                        label: item.label,
                        description: item.description,
                    });
                }
                Err(err) => {
                    eprintln!("Warning: skipping {k:?} during migration: {err}");
                }
            }
        }

        let count = entries.len();
        for entry in &entries {
            delete_item(kc, &self.service_name, &entry.key).map_err(|e| {
                ProviderError::Backend(format!(
                    "failed to remove key {:?} during migration: {e}",
                    entry.key
                ))
            })?;

            let default_label = format!("nokey: {}", entry.key);
            let label = entry.label.as_deref().unwrap_or(&default_label);
            let write = KeychainItemWrite {
                keychain_path: kc,
                service: &self.service_name,
                account: &entry.key,
                label: Some(label),
                description: entry.description.as_deref(),
                data: entry.data.as_slice(),
                synchronizable: Synchronizable::Default,
                accessible: Accessible::Default,
                trust_mode: TrustMode::SelfOnly,
            };

            if let Err(first_err) = set_item(&write)
                && let Err(retry_err) = set_item(&write)
            {
                return Err(ProviderError::Backend(format!(
                    "failed to re-create key {:?} during migration (data may need manual recovery): retry: {retry_err} (original: {first_err})",
                    entry.key
                )));
            }
        }

        Ok(count)
    }
}

#[async_trait]
impl SecretProvider for MacOsProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "keychain",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: false,
            supports_namespaces: false,
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.get_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("macos provider task failed: {e}")))?
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        let value = Zeroizing::new(value.to_vec());
        let label = label.map(str::to_owned);
        tokio::task::spawn_blocking(move || this.set_sync(&key, &value, label.as_deref()))
            .await
            .map_err(|e| ProviderError::Backend(format!("macos provider task failed: {e}")))?
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.delete_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("macos provider task failed: {e}")))?
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.list_sync())
            .await
            .map_err(|e| ProviderError::Backend(format!("macos provider task failed: {e}")))?
    }
}

impl InternalKvStore for MacOsProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.delete_sync(key).map_err(StoreError::from)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        if origin::is_protected(key) {
            return self.get_protected(key);
        }
        self.get_sync(key)
            .map(|z| z.to_vec())
            .map_err(StoreError::from)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        if origin::is_protected(key) {
            return self.set_protected(key, value);
        }
        let label = format!("nokey: {key}");
        self.set_sync(key, value, Some(&label))
            .map_err(StoreError::from)
    }
}

impl LocalTrustStore for MacOsProvider {
    fn backend_name(&self) -> &'static str {
        "keychain"
    }

    /// Looks for the name only. Reading the value of a dedicated keychain
    /// asks for Touch ID, even for an item that does not exist.
    fn has_item(&self, key: &str) -> Result<bool, StoreError> {
        Ok(self.list_sync()?.iter().any(|k| k == key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undecodable_passphrase_does_not_create_a_keychain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.keychain-db");
        let provider = MacOsProvider::new(MacOsConfig {
            service_name: "nokey-test".into(),
            dedicated: true,
            keychain_name: "new".into(),
            keychain_path: Some(path.clone()),
            use_biometrics: false,
            biometrics_only_when_locked: false,
            password_prompt: Some(Arc::new(crate::file::StaticPasswordPrompt::new(
                "caf\u{FFFD}",
            ))),
        })
        .unwrap();
        let err = provider.create_or_open_dedicated().unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "{err}");
        assert!(!path.exists());
    }

    #[test]
    fn touch_id_active_requires_dedicated_nonempty_name_and_use_biometrics() {
        let login_bio = MacOsProvider::new(MacOsConfig {
            service_name: "nokey".into(),
            dedicated: false,
            keychain_name: "nokey".into(),
            keychain_path: None,
            use_biometrics: true,
            biometrics_only_when_locked: false,
            password_prompt: None,
        })
        .unwrap();
        assert!(!login_bio.touch_id_active());

        let ded_empty_name = MacOsProvider::new(MacOsConfig {
            service_name: "nokey".into(),
            dedicated: true,
            keychain_name: String::new(),
            keychain_path: Some(PathBuf::from("/tmp/x.keychain-db")),
            use_biometrics: true,
            biometrics_only_when_locked: false,
            password_prompt: None,
        })
        .unwrap();
        assert!(!ded_empty_name.touch_id_active());

        let ded_no_bio = MacOsProvider::new(MacOsConfig {
            service_name: "nokey".into(),
            dedicated: true,
            keychain_name: "nokey".into(),
            keychain_path: Some(PathBuf::from("/tmp/nokey.keychain-db")),
            use_biometrics: false,
            biometrics_only_when_locked: false,
            password_prompt: None,
        })
        .unwrap();
        assert!(!ded_no_bio.touch_id_active());

        let ded_bio = MacOsProvider::new(MacOsConfig {
            service_name: "nokey".into(),
            dedicated: true,
            keychain_name: "nokey".into(),
            keychain_path: Some(PathBuf::from("/tmp/nokey.keychain-db")),
            use_biometrics: true,
            biometrics_only_when_locked: true,
            password_prompt: None,
        })
        .unwrap();
        assert!(ded_bio.touch_id_active());
    }
}
