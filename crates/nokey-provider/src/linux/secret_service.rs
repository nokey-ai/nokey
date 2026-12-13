use std::collections::HashMap;
use std::sync::{Arc, OnceLock, mpsc};

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use oo7::Secret;
use oo7::dbus::{Collection, Error as Oo7Error, Item, Service, ServiceError};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::file::jwe::KeyringItem;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

const DBUS_COLLECTION_PREFIX: &str = "/org/freedesktop/secrets/collection/";

/// Decodes D-Bus object-path `_XX` hex escape sequences (matching
/// `github.com/byteness/keyring/secretservice.go`'s `decodeKeyringString`).
#[must_use]
pub fn decode_dbus_collection_path(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_' {
            if i + 3 > bytes.len() {
                return src.to_string();
            }
            let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) else {
                return src.to_string();
            };
            let Ok(val) = u8::from_str_radix(hex_str, 16) else {
                return src.to_string();
            };
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

enum ActorCmd {
    Get {
        key: String,
        reply: mpsc::SyncSender<Result<Zeroizing<Vec<u8>>, ProviderError>>,
    },
    Set {
        key: String,
        value: Zeroizing<Vec<u8>>,
        label: Option<String>,
        reply: mpsc::SyncSender<Result<(), ProviderError>>,
    },
    Delete {
        key: String,
        reply: mpsc::SyncSender<Result<(), ProviderError>>,
    },
}

struct SyncActor {
    tx: mpsc::Sender<ActorCmd>,
}

impl SyncActor {
    fn spawn(service_name: String) -> Result<Self, ProviderError> {
        let (tx, rx) = mpsc::channel::<ActorCmd>();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), ProviderError>>(1);

        std::thread::Builder::new()
            .name("nokey-secret-service-actor".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = init_tx.send(Err(ProviderError::Backend(format!(
                            "failed to start Secret Service tokio runtime: {e}"
                        ))));
                        return;
                    }
                };
                let _ = init_tx.send(Ok(()));

                let provider = SecretServiceProvider::new(service_name);
                rt.block_on(async move {
                    while let Ok(cmd) = rx.recv() {
                        match cmd {
                            ActorCmd::Get { key, reply } => {
                                let res = provider.get_raw(None, &key).await;
                                let _ = reply.send(res);
                            }
                            ActorCmd::Set {
                                key,
                                value,
                                label,
                                reply,
                            } => {
                                let res = provider
                                    .set_raw(None, &key, value.as_slice(), label.as_deref())
                                    .await;
                                let _ = reply.send(res);
                            }
                            ActorCmd::Delete { key, reply } => {
                                let res = provider.delete_raw(None, &key).await;
                                let _ = reply.send(res);
                            }
                        }
                    }
                });
            })
            .map_err(|e| {
                ProviderError::Backend(format!("failed to spawn Secret Service actor thread: {e}"))
            })?;

        init_rx.recv().map_err(|e| {
            ProviderError::Backend(format!("Secret Service actor initialization failed: {e}"))
        })??;

        Ok(Self { tx })
    }

    fn get(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ActorCmd::Get {
                key: key.to_string(),
                reply,
            })
            .map_err(|_| ProviderError::Backend("Secret Service actor disconnected".to_string()))?;
        rx.recv()
            .map_err(|_| ProviderError::Backend("Secret Service actor reply dropped".to_string()))?
    }

    fn set(&self, key: &str, value: &[u8], label: Option<&str>) -> Result<(), ProviderError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ActorCmd::Set {
                key: key.to_string(),
                value: Zeroizing::new(value.to_vec()),
                label: label.map(str::to_owned),
                reply,
            })
            .map_err(|_| ProviderError::Backend("Secret Service actor disconnected".to_string()))?;
        rx.recv()
            .map_err(|_| ProviderError::Backend("Secret Service actor reply dropped".to_string()))?
    }

    fn delete(&self, key: &str) -> Result<(), ProviderError> {
        let (reply, rx) = mpsc::sync_channel(1);
        self.tx
            .send(ActorCmd::Delete {
                key: key.to_string(),
                reply,
            })
            .map_err(|_| ProviderError::Backend("Secret Service actor disconnected".to_string()))?;
        rx.recv()
            .map_err(|_| ProviderError::Backend("Secret Service actor reply dropped".to_string()))?
    }
}

/// Pure-Rust Freedesktop Secret Service provider over `oo7::dbus` (`zbus` +
/// pure-Rust crypto; zero OpenSSL, zero `libsecret`).
///
/// Backward-compatible with Go `byteness/keyring/secretservice.go` (`go-libsecret`).
#[derive(Clone)]
pub struct SecretServiceProvider {
    service_name: String,
    sync_actor: Arc<OnceLock<SyncActor>>,
}

impl std::fmt::Debug for SecretServiceProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretServiceProvider")
            .field("service_name", &self.service_name)
            .finish()
    }
}

impl SecretServiceProvider {
    /// Creates a [`SecretServiceProvider`] targeting the collection named `service_name`
    /// (defaulting to `"nokey"` when empty).
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        let name = service_name.into();
        let service_name = if name.is_empty() {
            "nokey".to_string()
        } else {
            name
        };
        Self {
            service_name,
            sync_actor: Arc::new(OnceLock::new()),
        }
    }

    /// Verifies that a D-Bus Secret Service session can be opened, returning a
    /// connected [`SecretServiceProvider`].
    pub async fn connect(service_name: impl Into<String>) -> Result<Self, ProviderError> {
        let provider = Self::new(service_name);
        let _ = Service::new()
            .await
            .map_err(|e| map_oo7_error("connect Secret Service", e))?;
        Ok(provider)
    }

    /// Returns the collection / service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    fn check_namespace(namespace: Option<&str>) -> Result<(), ProviderError> {
        if let Some(ns) = namespace
            && !ns.is_empty()
        {
            return Err(ProviderError::Unsupported(
                "namespaces are not supported by the Secret Service backend".to_string(),
            ));
        }
        Ok(())
    }

    async fn find_collection<'a>(
        &self,
        service: &'a Service<'a>,
    ) -> Result<Option<Collection<'a>>, ProviderError> {
        let collections = service
            .collections()
            .await
            .map_err(|e| map_oo7_error("list collections", e))?;
        let target_path = format!("{DBUS_COLLECTION_PREFIX}{}", self.service_name);

        let mut label_match = None;
        for collection in collections {
            if decode_dbus_collection_path(collection.path().as_str()) == target_path {
                return Ok(Some(collection));
            }
            if label_match.is_none()
                && let Ok(label) = collection.label().await
                && label == self.service_name
            {
                label_match = Some(collection);
            }
        }

        Ok(label_match)
    }

    async fn ensure_collection_unlocked(collection: &Collection<'_>) -> Result<(), ProviderError> {
        if collection
            .is_locked()
            .await
            .map_err(|e| map_oo7_error("check collection lock state", e))?
        {
            collection
                .unlock(None)
                .await
                .map_err(|e| map_oo7_error("unlock collection", e))?;
        }
        Ok(())
    }

    async fn find_item<'a>(
        collection: &'a Collection<'a>,
        key: &str,
    ) -> Result<Option<Item<'a>>, ProviderError> {
        let mut attrs = HashMap::new();
        attrs.insert("profile", key);

        let mut items = collection
            .search_items(&attrs)
            .await
            .map_err(|e| map_oo7_error("search Secret Service items", e))?;
        if !items.is_empty() {
            return Ok(Some(items.swap_remove(0)));
        }

        // Fall back to scanning collection items by label for items written
        // without the `"profile"` attribute.
        let all = collection
            .items()
            .await
            .map_err(|e| map_oo7_error("list collection items", e))?;
        for item in all {
            if let Ok(label) = item.label().await
                && label == key
            {
                return Ok(Some(item));
            }
        }

        Ok(None)
    }

    fn actor(&self) -> Result<&SyncActor, ProviderError> {
        if let Some(actor) = self.sync_actor.get() {
            return Ok(actor);
        }
        let spawned = SyncActor::spawn(self.service_name.clone())?;
        let _ = self.sync_actor.set(spawned);
        self.sync_actor
            .get()
            .ok_or_else(|| ProviderError::Backend("Secret Service actor unavailable".to_string()))
    }
}

fn map_oo7_error(op: &str, err: Oo7Error) -> ProviderError {
    match err {
        Oo7Error::Dismissed => ProviderError::Cancelled(format!("{op}: prompt was dismissed")),
        Oo7Error::NotFound(msg) => ProviderError::NotFound(msg),
        Oo7Error::Service(ServiceError::IsLocked(msg)) => {
            ProviderError::AccessDenied(format!("{op}: {msg}"))
        }
        Oo7Error::Service(ServiceError::NoSuchObject(msg)) => ProviderError::NotFound(msg),
        other => ProviderError::Backend(format!("{op}: {other}")),
    }
}

/// Decodes a Secret Service secret payload written either as a `byteness/keyring`
/// [`KeyringItem`] JSON blob or as raw bytes.
pub(crate) fn decode_secret_payload(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    if let Ok(item) = KeyringItem::from_json_bytes(bytes) {
        return item.data;
    }
    Zeroizing::new(bytes.to_vec())
}

#[async_trait]
impl SecretProvider for SecretServiceProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "secret-service",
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
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }

        let service = Service::new()
            .await
            .map_err(|e| map_oo7_error("open Secret Service session", e))?;
        let Some(collection) = self.find_collection(&service).await? else {
            return Err(ProviderError::NotFound(key.to_string()));
        };
        let Some(item) = Self::find_item(&collection, key).await? else {
            return Err(ProviderError::NotFound(key.to_string()));
        };

        if item
            .is_locked()
            .await
            .map_err(|e| map_oo7_error("check item lock state", e))?
        {
            item.unlock(None)
                .await
                .map_err(|e| map_oo7_error("unlock item", e))?;
        }

        let secret = item
            .secret()
            .await
            .map_err(|e| map_oo7_error("read Secret Service item", e))?;
        Ok(decode_secret_payload(secret.as_bytes()))
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }

        let service = Service::new()
            .await
            .map_err(|e| map_oo7_error("open Secret Service session", e))?;
        let collection = match self.find_collection(&service).await? {
            Some(c) => c,
            None => service
                .create_collection(&self.service_name, "", None)
                .await
                .map_err(|e| map_oo7_error("create Secret Service collection", e))?,
        };
        Self::ensure_collection_unlocked(&collection).await?;

        let item = KeyringItem {
            key: key.to_string(),
            data: Zeroizing::new(value.to_vec()),
            label: label
                .map(str::to_owned)
                .unwrap_or_else(|| format!("nokey: {key}")),
            description: String::new(),
            keychain_not_trust_application: false,
            keychain_not_synchronizable: false,
        };
        let json = item.to_json_bytes()?;

        let mut attrs = HashMap::new();
        attrs.insert("profile", key);

        collection
            .create_item(key, &attrs, Secret::blob(json.as_slice()), true, None)
            .await
            .map_err(|e| map_oo7_error("write Secret Service item", e))?;
        Ok(())
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }

        let service = Service::new()
            .await
            .map_err(|e| map_oo7_error("open Secret Service session", e))?;
        let Some(collection) = self.find_collection(&service).await? else {
            return Err(ProviderError::NotFound(key.to_string()));
        };
        let Some(item) = Self::find_item(&collection, key).await? else {
            return Err(ProviderError::NotFound(key.to_string()));
        };

        if item
            .is_locked()
            .await
            .map_err(|e| map_oo7_error("check item lock state", e))?
        {
            item.unlock(None)
                .await
                .map_err(|e| map_oo7_error("unlock item", e))?;
        }

        item.delete(None)
            .await
            .map_err(|e| map_oo7_error("delete Secret Service item", e))?;
        Ok(())
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Self::check_namespace(namespace)?;

        let service = Service::new()
            .await
            .map_err(|e| map_oo7_error("open Secret Service session", e))?;
        let Some(collection) = self.find_collection(&service).await? else {
            return Ok(Vec::new());
        };
        Self::ensure_collection_unlocked(&collection).await?;

        let items = collection
            .items()
            .await
            .map_err(|e| map_oo7_error("list Secret Service items", e))?;

        let mut keys = Vec::with_capacity(items.len());
        for item in items {
            if let Ok(label) = item.label().await {
                keys.push(label);
            }
        }
        Ok(keys)
    }
}

impl InternalKvStore for SecretServiceProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        let actor = self.actor().map_err(StoreError::from)?;
        actor.delete(key).map_err(StoreError::from)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        let actor = self.actor().map_err(StoreError::from)?;
        actor.get(key).map(|z| z.to_vec()).map_err(StoreError::from)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let actor = self.actor().map_err(StoreError::from)?;
        let label = format!("nokey: {key}");
        actor
            .set(key, value, Some(&label))
            .map_err(StoreError::from)
    }
}

impl LocalTrustStore for SecretServiceProvider {
    fn backend_name(&self) -> &'static str {
        "secret-service"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_dbus_path_handles_hex_escapes() {
        assert_eq!(
            decode_dbus_collection_path("/org/freedesktop/secrets/collection/nokey"),
            "/org/freedesktop/secrets/collection/nokey"
        );
        assert_eq!(
            decode_dbus_collection_path("/org/freedesktop/secrets/collection/my_2dapp_5fv1"),
            "/org/freedesktop/secrets/collection/my-app_v1"
        );
        assert_eq!(
            decode_dbus_collection_path("/org/freedesktop/secrets/collection/bad_zz"),
            "/org/freedesktop/secrets/collection/bad_zz"
        );
    }

    #[test]
    fn decode_secret_payload_handles_go_keyring_item_and_raw_bytes() {
        let go_json = br#"{"Key":"OPENAI_API_KEY","Data":"c2stMTIzNA==","Label":"nokey: OPENAI_API_KEY","Description":"","KeychainNotTrustApplication":false,"KeychainNotSynchronizable":false}"#;
        assert_eq!(decode_secret_payload(go_json).as_slice(), b"sk-1234");

        let raw = b"plain-raw-secret";
        assert_eq!(decode_secret_payload(raw).as_slice(), raw);
    }
}
