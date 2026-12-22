//! Fail-closed and error-path coverage for `KeyringStore`, `FileProvider`,
//! the JWE codec, legacy directory migration, and the provider traits.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::file::jwe::{self, KeyringItem};
use nokey_provider::file::migrate::{
    default_file_backend_dir, legacy_file_backend_dir, migrate_file_backend_dir, safe_move_file,
};
use nokey_provider::file::{FileProvider, FnPasswordPrompt, StaticPasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::store::{
    KEYCHAIN_MIGRATED_KEY, KeyringStore, MIGRATED_TO_DEDICATED_KEY, PIN_HASH_KEY,
};
use nokey_provider::traits::{BackendKind, LocalTrustStore, ProviderCapabilities, SecretProvider};
use tempfile::TempDir;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

/// Secret provider with per-key, per-operation fault injection.
#[derive(Default)]
struct ScriptedProvider {
    items: Mutex<BTreeMap<String, Vec<u8>>>,
    list_err: Mutex<Option<String>>,
    get_err: Mutex<BTreeMap<String, String>>,
    set_err: Mutex<BTreeMap<String, String>>,
    delete_err: Mutex<BTreeMap<String, String>>,
    get_calls: AtomicUsize,
    many_calls: AtomicUsize,
    extra_list: Mutex<Vec<String>>,
}

impl ScriptedProvider {
    fn insert(&self, k: &str, v: &[u8]) {
        self.items.lock().unwrap().insert(k.to_string(), v.to_vec());
    }
    fn has(&self, k: &str) -> bool {
        self.items.lock().unwrap().contains_key(k)
    }
}

#[async_trait]
impl SecretProvider for ScriptedProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "scripted",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            ..ProviderCapabilities::default()
        }
    }

    async fn get_raw(
        &self,
        _namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(msg) = self.get_err.lock().unwrap().get(key) {
            return Err(ProviderError::AccessDenied(msg.clone()));
        }
        self.items
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .map(Zeroizing::new)
            .ok_or_else(|| ProviderError::NotFound(key.to_string()))
    }

    async fn get_many_raw(
        &self,
        namespace: Option<&str>,
        keys: &[String],
    ) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, ProviderError> {
        self.many_calls.fetch_add(1, Ordering::SeqCst);
        let mut out = BTreeMap::new();
        for key in keys {
            out.insert(key.clone(), self.get_raw(namespace, key).await?);
        }
        Ok(out)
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
        self.insert(key, value);
        Ok(())
    }

    async fn delete_raw(&self, _namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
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
        let mut keys: Vec<String> = self.items.lock().unwrap().keys().cloned().collect();
        keys.extend(self.extra_list.lock().unwrap().iter().cloned());
        Ok(keys)
    }
}

/// Trust store whose every operation fails with a fixed error.
struct BrokenTrust(StoreError);

impl InternalKvStore for BrokenTrust {
    fn delete_internal(&self, _key: &str) -> Result<(), StoreError> {
        Err(self.0.clone())
    }
    fn get_internal_bytes(&self, _key: &str) -> Result<Vec<u8>, StoreError> {
        Err(self.0.clone())
    }
    fn set_internal_bytes(&self, _key: &str, _value: &[u8]) -> Result<(), StoreError> {
        Err(self.0.clone())
    }
}

impl LocalTrustStore for BrokenTrust {
    fn backend_name(&self) -> &'static str {
        "broken-trust"
    }
}

fn broken_store(err: StoreError) -> KeyringStore {
    KeyringStore::new(Arc::new(MemoryProvider::new()), Arc::new(BrokenTrust(err)))
}

fn file_provider(dir: &Path, pw: &str) -> FileProvider {
    FileProvider::new(dir, Arc::new(StaticPasswordPrompt::new(pw)))
}

// ---------------------------------------------------------------------------
// KeyringStore
// ---------------------------------------------------------------------------

#[tokio::test]
async fn store_accessors_namespace_and_debug_do_not_leak_values() {
    let secrets = Arc::new(MemoryProvider::new());
    let trust = Arc::new(MemoryProvider::new());
    let store = KeyringStore::new(secrets.clone(), trust).with_namespace("prod");
    assert_eq!(store.namespace(), Some("prod"));
    assert_eq!(store.capabilities().backend_name, "memory");
    assert_eq!(
        store.secrets_provider().capabilities().backend_name,
        "memory"
    );
    assert_eq!(store.trust_store().backend_name(), "memory");

    store.set("API_KEY", "sk-very-secret").await.unwrap();
    // Value lands in the namespace, not the default namespace.
    assert!(
        secrets
            .get_raw(None, "API_KEY")
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert_eq!(
        secrets
            .get_raw(Some("prod"), "API_KEY")
            .await
            .unwrap()
            .as_slice(),
        b"sk-very-secret"
    );

    let dbg = format!("{store:?}");
    assert!(dbg.contains("memory") && dbg.contains("prod"), "{dbg}");
    assert!(
        !dbg.contains("sk-very-secret"),
        "debug leaked a value: {dbg}"
    );

    // An empty namespace means "no namespace".
    let plain = KeyringStore::with_shared(Arc::new(MemoryProvider::new())).with_namespace("");
    assert_eq!(plain.namespace(), None);
}

#[tokio::test]
async fn store_get_rejects_empty_and_reserved_and_invalid_utf8() {
    let secrets = Arc::new(MemoryProvider::new());
    let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()));

    assert!(matches!(
        store.get("").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        store.get_bytes("__nokey_pin_hash__").await,
        Err(ProviderError::ReservedKey(_))
    ));
    assert!(store.get("MISSING").await.unwrap_err().is_not_found());

    secrets
        .set_raw(None, "BIN", &[0xff, 0xfe, 0x00], None)
        .await
        .unwrap();
    // Raw bytes are readable, but the UTF-8 view fails without echoing the bytes.
    assert_eq!(
        store.get_bytes("BIN").await.unwrap().as_slice(),
        &[0xff, 0xfe, 0x00]
    );
    let err = store.get("BIN").await.unwrap_err();
    assert!(matches!(err, ProviderError::Backend(ref m) if m.contains("not valid UTF-8")));
}

#[tokio::test]
async fn store_set_rejects_invalid_names_and_populates_cache() {
    let secrets = Arc::new(ScriptedProvider::default());
    let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()));

    assert!(matches!(
        store.set("", "v").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        store.set("has space", "v").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        store.set(&"A".repeat(129), "v").await,
        Err(ProviderError::InvalidKey(_))
    ));

    secrets
        .set_err
        .lock()
        .unwrap()
        .insert("DENIED".into(), "write refused".into());
    let err = store.set("DENIED", "v").await.unwrap_err();
    assert!(err.to_string().contains("write refused"));
    // A failed write must not populate the cache.
    assert!(store.get("DENIED").await.unwrap_err().is_not_found());

    store.set("OK", "value").await.unwrap();
    let before = secrets.get_calls.load(Ordering::SeqCst);
    assert_eq!(store.get("OK").await.unwrap().as_str(), "value");
    assert_eq!(
        secrets.get_calls.load(Ordering::SeqCst),
        before,
        "set() should seed the cache so the read skips the provider"
    );
}

#[tokio::test]
async fn store_get_many_validates_dedups_and_uses_cache() {
    let secrets = Arc::new(ScriptedProvider::default());
    secrets.insert("A", b"va");
    secrets.insert("B", b"vb");
    secrets.insert("C", &[0xc3, 0x28]); // invalid UTF-8
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let hc = hook_calls.clone();
    let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()))
        .with_trust_build_hook(Arc::new(move || {
            hc.fetch_add(1, Ordering::SeqCst);
        }));

    // Empty request returns empty without touching the provider or the hook.
    assert!(store.get_many(&[]).await.unwrap().is_empty());
    assert_eq!(secrets.many_calls.load(Ordering::SeqCst), 0);
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);

    // Any reserved or empty key rejects the whole batch before any read.
    for bad in [
        vec!["A".to_string(), "__nokey_pin_hash__".to_string()],
        vec!["A".to_string(), String::new()],
    ] {
        assert!(store.get_many(&bad).await.is_err());
    }
    assert_eq!(secrets.get_calls.load(Ordering::SeqCst), 0);

    // Duplicate misses are fetched once.
    let got = store
        .get_many(&["A".into(), "A".into(), "B".into()])
        .await
        .unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got["A"].as_str(), "va");
    assert_eq!(got["B"].as_str(), "vb");
    assert_eq!(secrets.get_calls.load(Ordering::SeqCst), 2);
    assert_eq!(hook_calls.load(Ordering::SeqCst), 1);

    // Everything now cached: no provider round-trip.
    let got = store.get_many(&["B".into(), "A".into()]).await.unwrap();
    assert_eq!(got["A"].as_str(), "va");
    assert_eq!(secrets.many_calls.load(Ordering::SeqCst), 1);

    // Invalid UTF-8 from the provider fails the batch.
    let err = store.get_many(&["C".into()]).await.unwrap_err();
    assert!(err.to_string().contains("not valid UTF-8"));
    // ...and a cached invalid value fails too (get_bytes caches it).
    store.get_bytes("C").await.unwrap();
    let err = store.get_many(&["A".into(), "C".into()]).await.unwrap_err();
    assert!(err.to_string().contains("not valid UTF-8"));

    // Provider error propagates.
    secrets
        .get_err
        .lock()
        .unwrap()
        .insert("LOCKED".into(), "keychain locked".into());
    let err = store.get_many(&["LOCKED".into()]).await.unwrap_err();
    assert!(matches!(err, ProviderError::AccessDenied(_)));
}

#[tokio::test]
async fn store_get_many_uses_default_trait_impl_on_memory_provider() {
    // MemoryProvider relies on the default SecretProvider::get_many_raw.
    let store = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
    store.set("X", "1").await.unwrap();
    store.set("Y", "2").await.unwrap();
    let fresh = KeyringStore::new(
        store.secrets_provider().clone(),
        Arc::new(MemoryProvider::new()),
    );
    let all = fresh.get_all().await.unwrap();
    assert_eq!(all.keys().cloned().collect::<Vec<_>>(), vec!["X", "Y"]);
    assert_eq!(all["Y"].as_str(), "2");

    // A missing key makes the default impl fail the whole batch.
    let err = fresh
        .get_many(&["X".into(), "NOPE".into()])
        .await
        .unwrap_err();
    assert!(err.is_not_found());
}

#[tokio::test]
async fn store_get_all_filters_reserved_and_list_errors_are_wrapped() {
    let secrets = Arc::new(ScriptedProvider::default());
    secrets.insert("USER", b"u");
    secrets.insert("__nokey_pin_hash__", b"leaked");
    secrets.extra_list.lock().unwrap().push("USER".into()); // duplicate listing
    let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()));

    assert_eq!(store.list().await.unwrap(), vec!["USER"]);
    assert_eq!(
        store.all_keys().await.unwrap(),
        vec!["USER", "__nokey_pin_hash__"]
    );
    let all = store.get_all().await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all["USER"].as_str(), "u");

    *secrets.list_err.lock().unwrap() = Some("dbus down".into());
    let err = store.list().await.unwrap_err();
    assert!(err.to_string().contains("failed to list secrets: "));
    assert!(err.to_string().contains("dbus down"));
    let err = store.all_keys().await.unwrap_err();
    assert!(err.to_string().contains("failed to list keys: "));
    assert!(store.get_all().await.is_err());
}

#[tokio::test]
async fn store_delete_validates_and_evicts_cache() {
    let secrets = Arc::new(ScriptedProvider::default());
    let store = KeyringStore::new(secrets.clone(), Arc::new(MemoryProvider::new()));
    store.set("GONE", "v").await.unwrap();
    store.delete("GONE").await.unwrap();
    assert!(!secrets.has("GONE"));
    // Not served from a stale cache.
    assert!(store.get("GONE").await.unwrap_err().is_not_found());

    assert!(matches!(
        store.delete("").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(store.delete("MISSING").await.unwrap_err().is_not_found());

    store.set("STUCK", "v").await.unwrap();
    secrets
        .delete_err
        .lock()
        .unwrap()
        .insert("STUCK".into(), "delete refused".into());
    assert!(store.delete("STUCK").await.is_err());
    // Delete failed, so the cached value is still served.
    assert_eq!(store.get("STUCK").await.unwrap().as_str(), "v");
}

#[tokio::test]
async fn store_rename_error_matrix_fails_closed() {
    // Same name.
    let store = KeyringStore::with_shared(Arc::new(MemoryProvider::new()));
    store.set("SAME", "v").await.unwrap();
    let err = store.rename("SAME", "SAME").await.unwrap_err();
    assert!(matches!(err, ProviderError::InvalidKey(ref m) if m.contains("same")));
    assert!(matches!(
        store.rename("", "NEW").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        store.rename("SAME", "bad name").await,
        Err(ProviderError::InvalidKey(_))
    ));

    // Source missing keeps NotFound unwrapped.
    assert!(
        store
            .rename("MISSING", "NEW")
            .await
            .unwrap_err()
            .is_not_found()
    );

    // list_keys failure aborts before any read.
    let p = Arc::new(ScriptedProvider::default());
    p.insert("OLD", b"v");
    *p.list_err.lock().unwrap() = Some("list broke".into());
    let s = KeyringStore::new(p.clone(), Arc::new(MemoryProvider::new()));
    let err = s.rename("OLD", "NEW").await.unwrap_err();
    assert!(err.to_string().contains("failed to list secrets"));
    assert_eq!(p.get_calls.load(Ordering::SeqCst), 0);

    // Non-NotFound read error is wrapped as Backend.
    let p = Arc::new(ScriptedProvider::default());
    p.insert("OLD", b"v");
    p.get_err
        .lock()
        .unwrap()
        .insert("OLD".into(), "locked".into());
    let s = KeyringStore::new(p.clone(), Arc::new(MemoryProvider::new()));
    let err = s.rename("OLD", "NEW").await.unwrap_err();
    assert!(
        matches!(err, ProviderError::Backend(ref m) if m.contains("failed to retrieve secret"))
    );
    assert!(!p.has("NEW"));

    // Write failure leaves the source intact.
    let p = Arc::new(ScriptedProvider::default());
    p.insert("OLD", b"v");
    p.set_err
        .lock()
        .unwrap()
        .insert("NEW".into(), "quota".into());
    let s = KeyringStore::new(p.clone(), Arc::new(MemoryProvider::new()));
    let err = s.rename("OLD", "NEW").await.unwrap_err();
    assert!(err.to_string().contains("failed to store secret"));
    assert!(p.has("OLD") && !p.has("NEW"));

    // Read-back failure rolls back the new copy.
    let p = Arc::new(ScriptedProvider::default());
    p.insert("OLD", b"v");
    p.get_err
        .lock()
        .unwrap()
        .insert("NEW".into(), "readback denied".into());
    let s = KeyringStore::new(p.clone(), Arc::new(MemoryProvider::new()));
    let err = s.rename("OLD", "NEW").await.unwrap_err();
    assert!(err.to_string().contains("failed to verify renamed secret"));
    assert!(err.to_string().contains("readback denied"));
    assert!(p.has("OLD") && !p.has("NEW"));
}

#[tokio::test]
async fn store_rename_success_moves_cache_entry() {
    let p = Arc::new(ScriptedProvider::default());
    let store = KeyringStore::new(p.clone(), Arc::new(MemoryProvider::new()));
    store.set("OLD", "v1").await.unwrap();
    store.rename("OLD", "NEW").await.unwrap();
    assert!(!p.has("OLD"));
    let calls = p.get_calls.load(Ordering::SeqCst);
    assert_eq!(store.get("NEW").await.unwrap().as_str(), "v1");
    assert_eq!(p.get_calls.load(Ordering::SeqCst), calls, "NEW cached");
    assert!(store.get("OLD").await.unwrap_err().is_not_found());
}

#[test]
fn store_pin_and_sentinels_fail_closed_on_trust_errors() {
    let s = broken_store(StoreError::Backend("keychain locked".into()));

    let err = s.has_pin().unwrap_err();
    assert!(
        err.to_string()
            .contains("check whether a PIN is configured")
    );
    let err = s.get_pin_hash().unwrap_err();
    assert!(
        matches!(err, ProviderError::Backend(ref m) if m.contains("failed to retrieve PIN hash"))
    );
    let err = s.set_pin_hash("$argon2id$x").unwrap_err();
    assert!(err.to_string().contains("failed to store PIN hash"));
    let err = s.delete_pin_hash().unwrap_err();
    assert!(matches!(err, ProviderError::Backend(ref m) if m.contains("failed to delete PIN")));

    // Locked trust store never reports a sentinel as set.
    assert!(!s.is_keychain_migrated());
    assert!(!s.is_migrated_to_dedicated());
    assert!(matches!(
        s.set_keychain_migrated(),
        Err(ProviderError::Backend(_))
    ));
    assert!(matches!(
        s.set_migrated_to_dedicated(),
        Err(ProviderError::Backend(_))
    ));
    // Only NotFound is idempotent; other delete errors propagate.
    assert!(matches!(
        s.delete_migrated_to_dedicated(),
        Err(ProviderError::Backend(ref m)) if m.contains("keychain locked")
    ));

    // Reserved-key errors from the trust store keep their variant.
    let s = broken_store(StoreError::ReservedKey("nope".into()));
    assert!(matches!(
        s.delete_migrated_to_dedicated(),
        Err(ProviderError::ReservedKey(_))
    ));
}

#[test]
fn store_sentinel_requires_exact_value() {
    let trust = Arc::new(MemoryProvider::new());
    let s = KeyringStore::new(Arc::new(MemoryProvider::new()), trust.clone());
    trust.set_internal(KEYCHAIN_MIGRATED_KEY, "0").unwrap();
    trust
        .set_internal(MIGRATED_TO_DEDICATED_KEY, "yes")
        .unwrap();
    assert!(!s.is_keychain_migrated());
    assert!(!s.is_migrated_to_dedicated());
}

#[tokio::test]
async fn store_internal_kv_trait_routes_only_to_trust() {
    let secrets = Arc::new(MemoryProvider::new());
    let trust = Arc::new(MemoryProvider::new());
    let store = KeyringStore::new(secrets.clone(), trust.clone());
    let kv: &dyn InternalKvStore = &store;

    kv.set_internal(PIN_HASH_KEY, "hash").unwrap();
    kv.set_internal_bytes("__nokey_blob__", &[1, 2, 3]).unwrap();
    assert_eq!(kv.get_internal(PIN_HASH_KEY).unwrap(), "hash");
    assert_eq!(
        kv.get_internal_bytes("__nokey_blob__").unwrap(),
        vec![1, 2, 3]
    );
    assert!(secrets.list_keys(None).await.unwrap().is_empty());
    assert_eq!(trust.get_internal(PIN_HASH_KEY).unwrap(), "hash");

    kv.delete_internal("__nokey_blob__").unwrap();
    assert!(
        kv.get_internal_bytes("__nokey_blob__")
            .unwrap_err()
            .is_not_found()
    );

    for res in [
        kv.set_internal("USER", "v"),
        kv.set_internal_bytes("USER", b"v"),
        kv.delete_internal("USER"),
        kv.get_internal("USER").map(|_| ()),
        kv.get_internal_bytes("USER").map(|_| ()),
    ] {
        assert!(matches!(res, Err(StoreError::InvalidKey(_))));
    }
}

// ---------------------------------------------------------------------------
// FileProvider
// ---------------------------------------------------------------------------

#[tokio::test]
async fn file_wrong_passphrase_is_access_denied_and_never_returns_data() {
    let dir = TempDir::new().unwrap();
    file_provider(dir.path(), "right")
        .set_raw(None, "API_KEY", b"top-secret", None)
        .await
        .unwrap();

    let wrong = file_provider(dir.path(), "wrong");
    let err = wrong.get_raw(None, "API_KEY").await.unwrap_err();
    assert!(matches!(err, ProviderError::AccessDenied(_)), "{err:?}");
    assert!(!err.to_string().contains("top-secret"));

    // InternalKvStore maps it to a Backend error, not NotFound (fail closed).
    let ierr = wrong.get_internal_bytes("API_KEY").unwrap_err();
    assert!(matches!(ierr, StoreError::Backend(_)));
    assert!(!ierr.is_not_found());
    assert!(wrong.has_item("API_KEY").is_err());
}

#[test]
fn file_has_item_fails_closed_on_wrong_passphrase() {
    let dir = TempDir::new().unwrap();
    file_provider(dir.path(), "right")
        .set_sync("__nokey_pin_hash__", b"h", None)
        .unwrap();
    let wrong = file_provider(dir.path(), "wrong");
    assert!(wrong.has_item("__nokey_pin_hash__").is_err());
    assert!(!wrong.has_item("__nokey_absent__").unwrap());
    let right = file_provider(dir.path(), "right");
    assert!(right.has_item("__nokey_pin_hash__").unwrap());
}

#[test]
fn file_corrupt_entries_fail_with_typed_errors() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");

    fs::write(dir.path().join("GARBAGE"), "not a jwe").unwrap();
    assert!(matches!(
        fp.get_sync("GARBAGE"),
        Err(ProviderError::Backend(ref m)) if m.contains("5 dot-separated parts")
    ));

    // Valid JWE whose plaintext is not a KeyringItem.
    let compact = jwe::encrypt_jwe(b"[1,2,3]", "pw").unwrap();
    fs::write(dir.path().join("NOT_ITEM"), compact).unwrap();
    assert!(matches!(
        fp.get_sync("NOT_ITEM"),
        Err(ProviderError::Backend(ref m)) if m.contains("parse keyring item JSON")
    ));

    // Bit-flipped ciphertext is AccessDenied.
    fp.set_sync("GOOD", b"value", None).unwrap();
    let good = fs::read_to_string(dir.path().join("GOOD")).unwrap();
    let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
    let mut ct = URL_SAFE_NO_PAD.decode(&parts[3]).unwrap();
    ct[0] ^= 0x01;
    parts[3] = URL_SAFE_NO_PAD.encode(ct);
    fs::write(dir.path().join("GOOD"), parts.join(".")).unwrap();
    assert!(matches!(
        fp.get_sync("GOOD"),
        Err(ProviderError::AccessDenied(_))
    ));
}

#[test]
fn file_rejects_bad_keys_and_bad_dirs() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    for bad in ["", ".", ".."] {
        assert!(matches!(
            fp.get_sync(bad),
            Err(ProviderError::InvalidKey(_))
        ));
        assert!(matches!(
            fp.set_sync(bad, b"v", None),
            Err(ProviderError::InvalidKey(_))
        ));
        assert!(matches!(
            fp.delete_sync(bad),
            Err(ProviderError::InvalidKey(_))
        ));
    }
    // "/" is percent-encoded so it cannot escape the directory.
    fp.set_sync("../escape", b"v", None).unwrap();
    assert!(dir.path().join("..%2Fescape").exists());
    assert!(!dir.path().parent().unwrap().join("escape").exists());

    // Empty dir path.
    let empty = file_provider(Path::new(""), "pw");
    assert!(matches!(
        empty.list_sync(),
        Err(ProviderError::Backend(ref m)) if m.contains("no directory")
    ));

    // Dir path is a regular file.
    let file_path = dir.path().join("plainfile");
    fs::write(&file_path, "x").unwrap();
    let on_file = file_provider(&file_path, "pw");
    assert!(matches!(
        on_file.get_sync("K"),
        Err(ProviderError::Backend(ref m)) if m.contains("not a directory")
    ));

    // Path under a regular file: stat fails with a non-NotFound error.
    let under_file = file_provider(&file_path.join("sub"), "pw");
    assert!(under_file.list_sync().is_err());

    // Missing directory is created on first use.
    let nested = dir.path().join("a").join("b");
    let fresh = file_provider(&nested, "pw");
    assert!(fresh.list_sync().unwrap().is_empty());
    assert!(nested.is_dir());
    assert_eq!(fresh.dir(), nested.as_path());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

#[tokio::test]
async fn file_namespaces_rejected_for_every_operation() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    assert!(!fp.capabilities().supports_namespaces);
    assert_eq!(fp.backend_name(), "file");
    assert!(matches!(
        fp.set_raw(Some("ns"), "K", b"v", None).await,
        Err(ProviderError::Unsupported(_))
    ));
    assert!(matches!(
        fp.delete_raw(Some("ns"), "K").await,
        Err(ProviderError::Unsupported(_))
    ));
    assert!(matches!(
        fp.list_keys(Some("ns")).await,
        Err(ProviderError::Unsupported(_))
    ));
    // Empty namespace is treated as none.
    fp.set_raw(Some(""), "K", b"v", None).await.unwrap();
    assert_eq!(fp.list_keys(Some("")).await.unwrap(), vec!["K"]);
    fp.delete_raw(Some(""), "K").await.unwrap();
    assert!(fp.delete_raw(None, "K").await.unwrap_err().is_not_found());
    assert!(fs::read_dir(dir.path()).unwrap().next().is_none());
}

#[test]
fn file_list_skips_dirs_dotfiles_and_tmp_and_rejects_bad_utf8_names() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    fp.set_sync("REAL", b"v", None).unwrap();
    fs::create_dir(dir.path().join("subdir")).unwrap();
    fs::write(dir.path().join(".nokey-tmp-abc"), "x").unwrap();
    fs::write(dir.path().join("half.tmp"), "x").unwrap();
    assert_eq!(fp.list_sync().unwrap(), vec!["REAL"]);

    // A name that percent-decodes to invalid UTF-8 fails the listing.
    fs::write(dir.path().join("%FF"), "x").unwrap();
    assert!(fp.list_sync().is_err());
}

#[test]
fn file_io_errors_are_not_reported_as_not_found() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    // An entry path that is a directory: read and remove both fail with Io.
    fs::create_dir(dir.path().join("ADIR")).unwrap();
    assert!(matches!(fp.get_sync("ADIR"), Err(ProviderError::Io(_))));
    assert!(matches!(fp.delete_sync("ADIR"), Err(ProviderError::Io(_))));
    assert!(fp.delete_internal("ADIR").is_err());
    assert!(!fp.delete_internal("ADIR").unwrap_err().is_not_found());
}

#[cfg(unix)]
#[test]
fn file_unreadable_entry_is_io_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    fp.set_sync("LOCKED", b"v", None).unwrap();
    let path = dir.path().join("LOCKED");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&path).is_ok() {
        // Running as root: permission bits are not enforced.
        return;
    }
    assert!(matches!(fp.get_sync("LOCKED"), Err(ProviderError::Io(_))));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn file_prompt_cancel_and_empty_password_are_not_cached() {
    let dir = TempDir::new().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let fp = FileProvider::new(
        dir.path(),
        Arc::new(FnPasswordPrompt(move |msg: &str| {
            assert!(msg.contains("Enter passphrase"));
            match c.fetch_add(1, Ordering::SeqCst) {
                0 => Err(ProviderError::Cancelled("user hit ctrl-d".into())),
                1 | 2 => Ok(Zeroizing::new(String::new())),
                _ => Ok(Zeroizing::new("pw".to_string())),
            }
        })),
    );

    // Cancellation propagates and nothing is written.
    assert!(matches!(
        fp.set_sync("K", b"v", None),
        Err(ProviderError::Cancelled(_))
    ));
    assert!(fp.list_sync().unwrap().is_empty());

    // Empty password is used but not cached: each call prompts again.
    fp.set_sync("EMPTY", b"v", None).unwrap();
    assert_eq!(fp.get_sync("EMPTY").unwrap().as_slice(), b"v");
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    // Non-empty password is cached; clearing the cache forces a new prompt.
    fp.set_sync("K", b"v", None).unwrap();
    fp.get_sync("K").unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    fp.clear_cached_password();
    fp.get_sync("K").unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 5);

    // Debug output names the dir and nothing else.
    let dbg = format!("{fp:?}");
    assert_eq!(dbg, format!("FileProvider {{ dir: {:?} }}", dir.path()));
}

#[test]
fn file_internal_kv_round_trip_and_labels() {
    let dir = TempDir::new().unwrap();
    let fp = file_provider(dir.path(), "pw");
    fp.set_internal("__nokey_pin_hash__", "h").unwrap();
    assert_eq!(fp.get_internal("__nokey_pin_hash__").unwrap(), "h");

    // The stored item carries the "nokey: <key>" label.
    let compact = fs::read_to_string(dir.path().join("__nokey_pin_hash__")).unwrap();
    let item = KeyringItem::from_json_bytes(&jwe::decrypt_jwe(&compact, "pw").unwrap()).unwrap();
    assert_eq!(item.label, "nokey: __nokey_pin_hash__");
    assert_eq!(item.key, "__nokey_pin_hash__");

    fp.delete_internal("__nokey_pin_hash__").unwrap();
    assert!(
        fp.get_internal("__nokey_pin_hash__")
            .unwrap_err()
            .is_not_found()
    );
    assert!(
        fp.delete_internal("__nokey_pin_hash__")
            .unwrap_err()
            .is_not_found()
    );

    let _ = FileProvider::with_terminal_prompt(dir.path());
}

#[tokio::test]
async fn keyring_store_over_file_provider_wrong_passphrase_fails_closed() {
    let dir = TempDir::new().unwrap();
    let good = Arc::new(file_provider(dir.path(), "right"));
    KeyringStore::with_shared(good)
        .set_pin_hash("$argon2id$h")
        .unwrap();

    let bad = KeyringStore::with_shared(Arc::new(file_provider(dir.path(), "wrong")));
    // A store that cannot decrypt must not claim "no PIN".
    assert!(bad.has_pin().is_err());
    assert!(bad.get_pin_hash().is_err());
}

// ---------------------------------------------------------------------------
// JWE
// ---------------------------------------------------------------------------

fn b64(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s)
}

fn header(alg: &str, enc: &str, p2c: u32, p2s: &str) -> String {
    b64(&format!(
        r#"{{"alg":"{alg}","enc":"{enc}","p2c":{p2c},"p2s":"{p2s}"}}"#
    ))
}

fn assert_jwe_err(compact: &str, needle: &str) {
    let err = jwe::decrypt_jwe(compact, "pw").unwrap_err();
    assert!(
        err.to_string().contains(needle),
        "expected {needle:?} for {compact:?}, got {err}"
    );
}

#[test]
fn jwe_rejects_malformed_fields_with_specific_errors() {
    let good_salt = URL_SAFE_NO_PAD.encode([7u8; 12]);
    let hdr = header(jwe::JWE_ALG, jwe::JWE_ENC, 10, &good_salt);
    let iv = URL_SAFE_NO_PAD.encode([0u8; 12]);
    let tag = URL_SAFE_NO_PAD.encode([0u8; 16]);
    let cek = URL_SAFE_NO_PAD.encode([0u8; 40]);

    assert_jwe_err(&format!("{}.a.b.c.d", b64("not json")), "header JSON");
    assert!(matches!(
        jwe::decrypt_jwe(
            &format!("{}.a.b.c.d", header("dir", jwe::JWE_ENC, 1, &good_salt)),
            "pw"
        ),
        Err(ProviderError::Unsupported(ref m)) if m.contains("alg")
    ));
    assert!(matches!(
        jwe::decrypt_jwe(
            &format!("{}.a.b.c.d", header(jwe::JWE_ALG, "A128GCM", 1, &good_salt)),
            "pw"
        ),
        Err(ProviderError::Unsupported(ref m)) if m.contains("enc")
    ));
    assert_jwe_err(
        &format!("{}.a.b.c.d", header(jwe::JWE_ALG, jwe::JWE_ENC, 1, "!!")),
        "p2s base64url",
    );
    assert_jwe_err(
        &format!("{}.a.b.c.d", header(jwe::JWE_ALG, jwe::JWE_ENC, 1, "")),
        "salt length: 0",
    );
    let huge_salt = URL_SAFE_NO_PAD.encode(vec![1u8; 1025]);
    assert_jwe_err(
        &format!(
            "{}.a.b.c.d",
            header(jwe::JWE_ALG, jwe::JWE_ENC, 1, &huge_salt)
        ),
        "salt length: 1025",
    );
    assert_jwe_err(
        &format!("{hdr}.!!.{iv}.AA.{tag}"),
        "encrypted key base64url",
    );
    assert_jwe_err(&format!("{hdr}.{cek}.!!.AA.{tag}"), "IV base64url");
    assert_jwe_err(&format!("{hdr}.{cek}.AAAA.AA.{tag}"), "IV length");
    assert_jwe_err(
        &format!("{hdr}.{cek}.{iv}.!!.{tag}"),
        "ciphertext base64url",
    );
    assert_jwe_err(&format!("{hdr}.{cek}.{iv}.AA.!!"), "tag base64url");
    assert_jwe_err(&format!("{hdr}.{cek}.{iv}.AA.AAAA"), "tag length");
    // Well-formed but unwrap fails: AccessDenied, never a panic.
    assert!(matches!(
        jwe::decrypt_jwe(&format!("{hdr}.{cek}.{iv}.AA.{tag}"), "pw"),
        Err(ProviderError::AccessDenied(_))
    ));
}

#[test]
fn jwe_accepts_surrounding_whitespace_and_fresh_salt_per_encrypt() {
    let a = jwe::encrypt_jwe(b"hello", "pw").unwrap();
    let b = jwe::encrypt_jwe(b"hello", "pw").unwrap();
    assert_ne!(a, b, "salt/iv/cek must be random per call");
    let padded = format!("  {a}\n");
    assert_eq!(
        jwe::decrypt_jwe(&padded, "pw").unwrap().as_slice(),
        b"hello"
    );

    // Header advertises the expected algorithm and iteration count.
    let hdr: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(a.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(hdr["alg"], jwe::JWE_ALG);
    assert_eq!(hdr["enc"], jwe::JWE_ENC);
    assert_eq!(hdr["p2c"], jwe::DEFAULT_P2C);
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(hdr["p2s"].as_str().unwrap())
            .unwrap()
            .len(),
        jwe::SALT_LEN
    );
}

#[test]
fn keyring_item_json_edge_cases() {
    // Missing optional fields default; null Data is empty.
    let item = KeyringItem::from_json_bytes(br#"{"Key":"K","Data":null}"#).unwrap();
    assert_eq!(item.key, "K");
    assert!(item.data.is_empty());
    assert!(item.label.is_empty());
    let item = KeyringItem::from_json_bytes(br#"{"Key":"K"}"#).unwrap();
    assert!(item.data.is_empty());

    // Invalid base64 in Data is rejected.
    let err = KeyringItem::from_json_bytes(br#"{"Key":"K","Data":"***"}"#).unwrap_err();
    assert!(err.to_string().contains("parse keyring item JSON"));
    // Missing Key is rejected.
    assert!(KeyringItem::from_json_bytes(br#"{"Data":"AA=="}"#).is_err());

    // Serialization uses Go-compatible PascalCase and standard base64.
    let item = KeyringItem {
        key: "K".into(),
        data: Zeroizing::new(vec![0xfb, 0xff]),
        label: "L".into(),
        description: "D".into(),
        keychain_not_trust_application: true,
        keychain_not_synchronizable: true,
    };
    let json: serde_json::Value = serde_json::from_slice(&item.to_json_bytes().unwrap()).unwrap();
    assert_eq!(json["Data"], "+/8=");
    assert_eq!(json["KeychainNotTrustApplication"], true);
    assert_eq!(json["KeychainNotSynchronizable"], true);
    assert_eq!(json["Description"], "D");
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

#[test]
fn migrate_default_dirs_are_nested_under_config_nokey() {
    let (Some(new_dir), Some(old_dir)) = (default_file_backend_dir(), legacy_file_backend_dir())
    else {
        return;
    };
    assert!(new_dir.ends_with(Path::new(".config/nokey/keyring")));
    assert!(old_dir.ends_with(Path::new(".config/nokey")));
    assert_eq!(new_dir.parent(), Some(old_dir.as_path()));
}

#[test]
fn migrate_same_dir_and_stat_errors() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("SECRET"), "c").unwrap();
    // Same dir is a no-op.
    migrate_file_backend_dir(tmp.path(), tmp.path()).unwrap();
    assert!(tmp.path().join("SECRET").exists());

    // new_dir under a regular file: stat error other than NotFound (ENOTDIR
    // on unix; Windows reports NotFound there, so the checks are unix-only).
    let file = tmp.path().join("plain");
    fs::write(&file, "x").unwrap();
    #[cfg(unix)]
    {
        let err = migrate_file_backend_dir(tmp.path(), &file.join("keyring")).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(ref m) if m.starts_with("stat ")));
        assert!(tmp.path().join("SECRET").exists());

        // old_dir is a regular file: read_dir fails with a non-NotFound error.
        let err = migrate_file_backend_dir(&file, &tmp.path().join("newkr")).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(ref m) if m.starts_with("read ")));
        assert!(!tmp.path().join("newkr").exists());
    }
}

#[test]
fn migrate_rolls_back_when_destination_rename_fails() {
    let tmp = TempDir::new().unwrap();
    let old = tmp.path();
    let parent = TempDir::new().unwrap();
    let new_dir = parent.path().join("keyring");

    fs::write(old.join("SECRET_A"), "cipher-a").unwrap();
    // The move target is a non-empty directory, so the final rename fails.
    fs::create_dir_all(new_dir.join("SECRET_A").join("blocker")).unwrap();
    assert!(safe_move_file(&old.join("SECRET_A"), &new_dir.join("SECRET_A")).is_err());
    // Source kept, temp file cleaned up.
    assert_eq!(
        fs::read_to_string(old.join("SECRET_A")).unwrap(),
        "cipher-a"
    );
    assert!(!new_dir.join("SECRET_A.tmp").exists());
}

#[test]
fn safe_move_file_missing_source_and_tmp_collision() {
    let tmp = TempDir::new().unwrap();
    let err = safe_move_file(&tmp.path().join("nope"), &tmp.path().join("dst")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    assert!(!tmp.path().join("dst").exists());

    // <dst>.tmp is a directory: opening the temp file fails, source kept.
    fs::write(tmp.path().join("src"), "payload").unwrap();
    fs::create_dir(tmp.path().join("dst.tmp")).unwrap();
    assert!(safe_move_file(&tmp.path().join("src"), &tmp.path().join("dst")).is_err());
    assert_eq!(
        fs::read_to_string(tmp.path().join("src")).unwrap(),
        "payload"
    );
    assert!(!tmp.path().join("dst").exists());
}

#[cfg(unix)]
#[test]
fn safe_move_file_preserves_mode() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    fs::write(&src, "x").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
    safe_move_file(&src, &tmp.path().join("dst")).unwrap();
    let mode = fs::metadata(tmp.path().join("dst"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
}

#[cfg(unix)]
#[test]
fn migrate_reports_create_and_move_failures_and_keeps_sources() {
    use std::os::unix::fs::PermissionsExt;

    // Unreadable source entry: move fails, error names the entry, source kept.
    let old = TempDir::new().unwrap();
    let parent = TempDir::new().unwrap();
    let new_dir = parent.path().join("keyring");
    let src = old.path().join("SECRET_X");
    fs::write(&src, "cipher").unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&src).is_ok() {
        // Running as root: permission bits are not enforced.
        return;
    }
    let err = migrate_file_backend_dir(old.path(), &new_dir).unwrap_err();
    assert!(matches!(err, ProviderError::Backend(ref m) if m.starts_with("migrate SECRET_X")));
    fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read_to_string(&src).unwrap(), "cipher");
    assert!(!new_dir.join("SECRET_X").exists());

    // Read-only parent: creating new_dir fails, nothing moves.
    let parent = TempDir::new().unwrap();
    let ro = parent.path().join("ro");
    fs::create_dir(&ro).unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
    let err = migrate_file_backend_dir(old.path(), &ro.join("keyring")).unwrap_err();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(err, ProviderError::Backend(ref m) if m.starts_with("create ")));
    assert!(src.exists());
}

#[test]
fn migrate_then_file_provider_reads_moved_entries() {
    let old = TempDir::new().unwrap();
    let new_dir = old.path().join("keyring");
    // Write a real entry into the legacy dir using a provider pointed at it.
    file_provider(old.path(), "pw")
        .set_sync("LEGACY", b"legacy-value", None)
        .unwrap();
    fs::write(old.path().join("config.yaml"), "x: 1\n").unwrap();

    migrate_file_backend_dir(old.path(), &new_dir).unwrap();
    let fp = file_provider(&new_dir, "pw");
    assert_eq!(fp.list_sync().unwrap(), vec!["LEGACY"]);
    assert_eq!(fp.get_sync("LEGACY").unwrap().as_slice(), b"legacy-value");
    assert!(old.path().join("config.yaml").exists());
    assert!(!new_dir.join("config.yaml").exists());

    // Second run is a no-op because new_dir exists.
    fs::write(old.path().join("LATE"), "x").unwrap();
    migrate_file_backend_dir(old.path(), &new_dir).unwrap();
    assert!(old.path().join("LATE").exists());
}

// ---------------------------------------------------------------------------
// Traits and MemoryProvider
// ---------------------------------------------------------------------------

#[test]
fn backend_kind_round_trips_and_rejects_unknown() {
    let all = [
        BackendKind::Auto,
        BackendKind::MacOsKeychain,
        BackendKind::SecretService,
        BackendKind::Keyctl,
        BackendKind::Wincred,
        BackendKind::File,
        BackendKind::Memory,
    ];
    let mut seen = HashSet::new();
    for kind in all {
        assert!(seen.insert(kind.as_str()), "duplicate id {}", kind.as_str());
        assert_eq!(BackendKind::from_str(kind.as_str()).unwrap(), kind);
    }
    assert_eq!(BackendKind::from_str("auto").unwrap(), BackendKind::Auto);
    assert_eq!(
        BackendKind::from_str("  file  ").unwrap(),
        BackendKind::File
    );
    let err = BackendKind::from_str("vault-ish").unwrap_err();
    assert!(
        matches!(err, ProviderError::Unsupported(ref m) if m.contains("unknown keyring backend"))
    );

    let caps = ProviderCapabilities::default();
    assert!(!caps.supports_write && !caps.is_remote && caps.backend_name.is_empty());
}

#[test]
fn has_item_propagates_non_not_found_errors() {
    let t = BrokenTrust(StoreError::Backend("locked".into()));
    assert!(matches!(
        t.has_item("__nokey_x__"),
        Err(StoreError::Backend(_))
    ));
    let t = BrokenTrust(StoreError::NotFound("x".into()));
    assert!(!t.has_item("__nokey_x__").unwrap());
}

#[tokio::test]
async fn memory_provider_not_found_and_namespace_isolation() {
    let mem = MemoryProvider::new();
    assert!(mem.delete_raw(None, "K").await.unwrap_err().is_not_found());
    assert!(
        mem.delete_internal("__nokey_k__")
            .unwrap_err()
            .is_not_found()
    );

    mem.set_raw(Some(""), "K", b"v", Some("label"))
        .await
        .unwrap();
    // "" namespace normalises to none.
    assert_eq!(mem.get_raw(None, "K").await.unwrap().as_slice(), b"v");
    assert!(mem.list_keys(Some("other")).await.unwrap().is_empty());
    assert!(
        mem.get_raw(Some("other"), "K")
            .await
            .unwrap_err()
            .is_not_found()
    );

    // Internal entries live in the default namespace only.
    mem.set_internal("__nokey_t__", "x").unwrap();
    assert!(
        mem.list_keys(None)
            .await
            .unwrap()
            .contains(&"__nokey_t__".to_string())
    );
    assert!(mem.list_keys(Some("ns")).await.unwrap().is_empty());

    // Clones share storage.
    let clone = mem.clone();
    clone.delete_raw(None, "K").await.unwrap();
    assert!(mem.get_raw(None, "K").await.unwrap_err().is_not_found());
    assert_eq!(LocalTrustStore::backend_name(&mem), "memory");
    let many = mem
        .get_many_raw(None, &["__nokey_t__".to_string()])
        .await
        .unwrap();
    assert_eq!(many["__nokey_t__"].as_slice(), b"x");
}
