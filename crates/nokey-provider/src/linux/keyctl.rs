use std::str::FromStr;

use async_trait::async_trait;
use linux_keyutils::{
    Key, KeyError, KeyPermissions, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, KeyType,
    Links, Permission,
};
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Target Linux kernel keyring scope (`man 7 keyrings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyctlScope {
    /// UID-specific keyring (`KEY_SPEC_USER_KEYRING`, default).
    #[default]
    User,
    /// UID-session keyring (`KEY_SPEC_USER_SESSION_KEYRING`).
    UserSession,
    /// Process session keyring (`KEY_SPEC_SESSION_KEYRING`).
    Session,
    /// Process-specific keyring (`KEY_SPEC_PROCESS_KEYRING`).
    Process,
    /// Thread-specific keyring (`KEY_SPEC_THREAD_KEYRING`).
    Thread,
}

impl KeyctlScope {
    #[must_use]
    pub const fn to_identifier(self) -> KeyRingIdentifier {
        match self {
            Self::User => KeyRingIdentifier::User,
            Self::UserSession => KeyRingIdentifier::UserSession,
            Self::Session => KeyRingIdentifier::Session,
            Self::Process => KeyRingIdentifier::Process,
            Self::Thread => KeyRingIdentifier::Thread,
        }
    }
}

impl FromStr for KeyctlScope {
    type Err = ProviderError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "user" => Ok(Self::User),
            "usersession" | "user-session" => Ok(Self::UserSession),
            "session" => Ok(Self::Session),
            "process" => Ok(Self::Process),
            "thread" => Ok(Self::Thread),
            other => Err(ProviderError::Backend(format!(
                "unknown keyctl scope {other:?}"
            ))),
        }
    }
}

/// Pure-Rust Linux kernel `keyctl` keyring provider backed by `linux-keyutils`.
#[derive(Debug, Clone)]
pub struct KeyctlProvider {
    service_name: String,
    scope: KeyctlScope,
}

impl KeyctlProvider {
    /// Creates a [`KeyctlProvider`] using `service_name` (default `"nokey"`)
    /// and `scope` (default [`KeyctlScope::User`]).
    #[must_use]
    pub fn new(service_name: impl Into<String>, scope: KeyctlScope) -> Self {
        let name = service_name.into();
        let service_name = if name.is_empty() {
            "nokey".to_string()
        } else {
            name
        };
        Self {
            service_name,
            scope,
        }
    }

    /// Returns the configured service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Returns the configured kernel keyring scope.
    #[must_use]
    pub const fn scope(&self) -> KeyctlScope {
        self.scope
    }

    fn check_namespace(namespace: Option<&str>) -> Result<(), ProviderError> {
        if let Some(ns) = namespace
            && !ns.is_empty()
        {
            return Err(ProviderError::Unsupported(
                "namespaces are not supported by the keyctl backend".to_string(),
            ));
        }
        Ok(())
    }

    fn get_links_growable(ring: &KeyRing) -> Result<Links, ProviderError> {
        let mut cap = 256usize;
        loop {
            match ring.get_links(cap) {
                Ok(links) => return Ok(links),
                Err(KeyError::BufferTooSmall) if cap < 65_536 => {
                    cap *= 2;
                }
                Err(err) => {
                    return Err(ProviderError::Backend(format!(
                        "reading keyring failed: {err}"
                    )));
                }
            }
        }
    }

    fn open_keyring(&self) -> Result<KeyRing, ProviderError> {
        let id = self.scope.to_identifier();
        let create_if_needed = matches!(self.scope, KeyctlScope::Process | KeyctlScope::Thread);
        let parent = match KeyRing::from_special_id(id, create_if_needed) {
            Ok(ring) => ring,
            Err(KeyError::KeyDoesNotExist | KeyError::KeyringDoesNotExist) => {
                KeyRing::from_special_id(id, true).map_err(|e| {
                    ProviderError::Backend(format!(
                        "accessing {:?} keyring failed: {e}",
                        self.scope
                    ))
                })?
            }
            Err(e) => {
                return Err(ProviderError::Backend(format!(
                    "accessing {:?} keyring failed: {e}",
                    self.scope
                )));
            }
        };

        // If a named sub-keyring matching `service_name` (e.g. created by Go
        // `byteness/keyring`) already exists under `parent`, use it for full
        // backward compatibility.
        if !self.service_name.is_empty()
            && let Ok(links) = Self::get_links_growable(&parent)
        {
            for node in links.iter() {
                if let Some(sub_ring) = node.as_ring()
                    && let Ok(meta) = sub_ring.metadata()
                    && meta.get_description() == self.service_name
                {
                    return Ok(sub_ring);
                }
            }
        }

        Ok(parent)
    }

    fn read_key_payload(key: &Key) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        match key.read_to_vec() {
            Ok(bytes) => Ok(Zeroizing::new(bytes)),
            Err(KeyError::BufferTooSmall) => {
                let len = key
                    .read(&mut [])
                    .map_err(|e| ProviderError::Backend(format!("keyctl read size failed: {e}")))?;
                let mut buf = Zeroizing::new(vec![0u8; len]);
                let actual = key
                    .read(buf.as_mut_slice())
                    .map_err(|e| ProviderError::Backend(format!("keyctl read failed: {e}")))?;
                buf.truncate(actual.min(len));
                Ok(buf)
            }
            Err(err) => Err(ProviderError::Backend(format!("keyctl read failed: {err}"))),
        }
    }

    /// Synchronously retrieves raw bytes for `key`.
    pub fn get_sync(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        let ring = self.open_keyring()?;
        let found = ring.search(key).map_err(|e| map_key_error(key, e))?;
        Self::read_key_payload(&found)
    }

    /// Synchronously stores raw `value` bytes under `key`.
    pub fn set_sync(
        &self,
        key: &str,
        value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        let ring = self.open_keyring()?;
        if self.scope == KeyctlScope::Thread {
            let added = ring
                .add_key(key, value)
                .map_err(|e| map_key_error(key, e))?;
            return added
                .set_perms(new_key_perms())
                .map_err(|e| map_key_error(key, e));
        }

        // A new key gets the kernel's default permissions: everything for a
        // process that possesses it, view only for the rest of the user. In the
        // user keyring nothing possesses it unless the session keyring links
        // the user keyring (a desktop login does; a service, container or CI
        // runner may not), so the key could be stored but never read back.
        // Permissions can only be changed by a possessor, so add the key to
        // this thread's keyring, which this thread always possesses, set them
        // there, then link it into the target keyring. The link replaces any
        // key of the same name already there.
        let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true)
            .map_err(|e| ProviderError::Backend(format!("accessing thread keyring failed: {e}")))?;
        let added = staging
            .add_key(key, value)
            .map_err(|e| map_key_error(key, e))?;
        let linked = added
            .set_perms(new_key_perms())
            .and_then(|()| ring.link_key(added));
        // Drop the staging link either way. If this fails, the copy goes when
        // the thread exits; the target keyring already holds the key.
        let _ = staging.unlink_key(added);
        linked.map_err(|e| map_key_error(key, e))
    }

    /// Synchronously removes `key` from the keyring.
    pub fn delete_sync(&self, key: &str) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        let ring = self.open_keyring()?;
        let found = ring.search(key).map_err(|e| map_key_error(key, e))?;
        ring.unlink_key(found).map_err(|e| map_key_error(key, e))
    }

    /// Synchronously lists all `"user"` key descriptions linked in the keyring.
    pub fn list_sync(&self) -> Result<Vec<String>, ProviderError> {
        let ring = self.open_keyring()?;
        let links = Self::get_links_growable(&ring)?;
        let mut results = Vec::new();
        for node in links.iter() {
            if let Some(k) = node.as_key()
                && let Ok(meta) = k.metadata()
                && meta.get_type() == KeyType::User
            {
                results.push(meta.get_description().to_string());
            }
        }
        Ok(results)
    }
}

/// Permissions for keys nokey adds: everything for a possessor, and view,
/// read and search for the owning user, so the user's own processes can find
/// and read them even where nothing possesses the keyring. Group and others
/// get nothing.
fn new_key_perms() -> KeyPermissions {
    KeyPermissionsBuilder::builder()
        .posessor(Permission::ALL)
        .user(Permission::VIEW | Permission::READ | Permission::SEARCH)
        .build()
}

fn map_key_error(key: &str, err: KeyError) -> ProviderError {
    match err {
        KeyError::KeyDoesNotExist | KeyError::KeyringDoesNotExist => {
            ProviderError::NotFound(key.to_string())
        }
        KeyError::AccessDenied | KeyError::PermissionDenied => {
            ProviderError::AccessDenied(format!("keyctl permission denied for {key}: {err}"))
        }
        KeyError::KeyExpired | KeyError::KeyRevoked | KeyError::KeyRejected => {
            ProviderError::NotFound(key.to_string())
        }
        other => ProviderError::Backend(format!("keyctl error for {key}: {other}")),
    }
}

#[async_trait]
impl SecretProvider for KeyctlProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "keyctl",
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
            .map_err(|e| ProviderError::Backend(format!("keyctl provider task failed: {e}")))?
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
            .map_err(|e| ProviderError::Backend(format!("keyctl provider task failed: {e}")))?
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.delete_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("keyctl provider task failed: {e}")))?
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.list_sync())
            .await
            .map_err(|e| ProviderError::Backend(format!("keyctl provider task failed: {e}")))?
    }
}

impl InternalKvStore for KeyctlProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.delete_sync(key).map_err(StoreError::from)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.get_sync(key)
            .map(|z| z.to_vec())
            .map_err(StoreError::from)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let label = format!("nokey: {key}");
        self.set_sync(key, value, Some(&label))
            .map_err(StoreError::from)
    }
}

impl LocalTrustStore for KeyctlProvider {
    fn backend_name(&self) -> &'static str {
        "keyctl"
    }
}
