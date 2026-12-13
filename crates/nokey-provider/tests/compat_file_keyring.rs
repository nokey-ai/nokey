use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::file::jwe::{self, KeyringItem};
use nokey_provider::file::migrate::migrate_file_backend_dir;
use nokey_provider::file::{FileProvider, StaticPasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::store::{KeyringStore, PIN_HASH_KEY};
use nokey_provider::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};
use serde::Deserialize;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
struct CompatManifest {
    passphrase: String,
    entries: Vec<CompatEntry>,
}

#[derive(Debug, Deserialize)]
struct CompatEntry {
    key: String,
    filename: String,
    value: String,
    label: String,
    internal: bool,
}

fn compat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/compat/keyring_file")
}

fn load_manifest() -> CompatManifest {
    let raw = fs::read_to_string(compat_dir().join("manifest.json"))
        .expect("read testdata/compat/keyring_file/manifest.json");
    serde_json::from_str(&raw).expect("parse compat manifest.json")
}

#[tokio::test]
async fn compat_decrypts_all_go_jwe_entries_and_verifies_metadata() {
    let manifest = load_manifest();
    let entries_dir = compat_dir().join("entries");
    assert!(
        entries_dir.is_dir(),
        "missing compat entries dir: {}",
        entries_dir.display()
    );

    let fp = FileProvider::new(
        &entries_dir,
        Arc::new(StaticPasswordPrompt::new(&manifest.passphrase)),
    );

    // 1. list_keys decodes percent-encoded filenames
    let mut listed = fp.list_keys(None).await.unwrap();
    listed.sort();
    let mut expected_keys: Vec<String> = manifest.entries.iter().map(|e| e.key.clone()).collect();
    expected_keys.sort();
    assert_eq!(listed, expected_keys);

    // 2. Decrypt every fixture both via FileProvider and directly via jwe::decrypt_jwe
    for entry in &manifest.entries {
        let path = entries_dir.join(&entry.filename);
        assert!(path.exists(), "expected compat file {}", path.display());

        let raw_bytes = fp.get_raw(None, &entry.key).await.unwrap();
        assert_eq!(
            std::str::from_utf8(raw_bytes.as_slice()).unwrap(),
            entry.value
        );

        let compact = fs::read_to_string(&path).unwrap();
        let pt = jwe::decrypt_jwe(&compact, &manifest.passphrase).unwrap();
        let item = KeyringItem::from_json_bytes(&pt).unwrap();
        assert_eq!(item.key, entry.key);
        assert_eq!(item.label, entry.label);
        assert_eq!(item.data.as_slice(), entry.value.as_bytes());
    }

    // 3. KeyringStore on top of Go-generated entries filters __nokey_* on list()
    //    and reads PIN hash via LocalTrustStore.
    let store = KeyringStore::with_shared(Arc::new(fp));
    let user_keys = store.list().await.unwrap();
    assert!(
        !user_keys.iter().any(|k| k.starts_with("__nokey_")),
        "list() leaked internal key: {user_keys:?}"
    );
    assert!(user_keys.contains(&"OPENAI_API_KEY".to_string()));
    assert_eq!(
        store.get("OPENAI_API_KEY").await.unwrap().as_str(),
        "sk-compat-test-secret-123"
    );
    assert!(store.has_pin().unwrap());
    let pin_entry = manifest
        .entries
        .iter()
        .find(|e| e.internal && e.key == PIN_HASH_KEY)
        .expect("pin hash compat entry");
    assert_eq!(store.get_pin_hash().unwrap().as_str(), pin_entry.value);

    // 4. Wrong passphrase fails with AccessDenied
    let bad_fp = FileProvider::new(
        &entries_dir,
        Arc::new(StaticPasswordPrompt::new("wrong-passphrase")),
    );
    for entry in &manifest.entries {
        let err = bad_fp.get_raw(None, &entry.key).await.unwrap_err();
        assert!(
            matches!(err, ProviderError::AccessDenied(_)),
            "expected AccessDenied for {}, got {err:?}",
            entry.key
        );
    }
}

#[tokio::test]
async fn rust_written_jwe_round_trips_and_matches_go_structure() {
    let tmp = TempDir::new().unwrap();
    let fp = FileProvider::new(
        tmp.path(),
        Arc::new(StaticPasswordPrompt::new("file-backend-test-pw")),
    );

    fp.set_raw(
        None,
        "org/repo%token",
        b"tok_slash_and_percent_\xf0\x9f\x94\x90",
        Some("nokey: org/repo%token"),
    )
    .await
    .unwrap();

    let encoded_path = tmp.path().join("org%2Frepo%25token");
    assert!(encoded_path.exists());

    let compact = fs::read_to_string(&encoded_path).unwrap();
    assert_eq!(compact.split('.').count(), 5);

    let got = fp.get_raw(None, "org/repo%token").await.unwrap();
    assert_eq!(
        std::str::from_utf8(got.as_slice()).unwrap(),
        "tok_slash_and_percent_🔐"
    );
}

#[tokio::test]
async fn migrate_filedir_preserves_go_jwe_entries_and_config_files() {
    let manifest = load_manifest();
    let src_entries = compat_dir().join("entries");

    let tmp = TempDir::new().unwrap();
    let old_dir = tmp.path().join("nokey");
    let new_dir = old_dir.join("keyring");
    fs::create_dir_all(&old_dir).unwrap();

    // Copy real Go JWE files into legacy ~/.config/nokey layout
    for entry in &manifest.entries {
        fs::copy(
            src_entries.join(&entry.filename),
            old_dir.join(&entry.filename),
        )
        .unwrap();
    }

    // Add reserved nokey files, dotfile, and subdirectory
    for reserved in [
        "config.yaml",
        "policies.yaml",
        "audit.log",
        "audit.lock",
        "chain_head.json",
        "session_ticket",
        ".DS_Store",
    ] {
        fs::write(old_dir.join(reserved), format!("reserved:{reserved}")).unwrap();
    }
    fs::create_dir(old_dir.join("backups")).unwrap();
    fs::write(old_dir.join("backups/v1.enc"), "backup").unwrap();

    migrate_file_backend_dir(&old_dir, &new_dir).unwrap();

    // Reserved files & directories stay in old_dir
    for reserved in [
        "config.yaml",
        "policies.yaml",
        "audit.log",
        "audit.lock",
        "chain_head.json",
        "session_ticket",
        ".DS_Store",
    ] {
        assert!(old_dir.join(reserved).exists());
        assert!(!new_dir.join(reserved).exists());
    }
    assert!(old_dir.join("backups/v1.enc").exists());

    // Entries moved into new_dir and decrypt cleanly
    for entry in &manifest.entries {
        assert!(!old_dir.join(&entry.filename).exists());
        assert!(new_dir.join(&entry.filename).exists());
    }

    let fp = FileProvider::new(
        &new_dir,
        Arc::new(StaticPasswordPrompt::new(&manifest.passphrase)),
    );
    for entry in &manifest.entries {
        let got = fp.get_raw(None, &entry.key).await.unwrap();
        assert_eq!(std::str::from_utf8(got.as_slice()).unwrap(), entry.value);
    }

    // Second migration call is an idempotent no-op
    migrate_file_backend_dir(&old_dir, &new_dir).unwrap();
}

#[derive(Default)]
struct SpyRemoteSecretProvider {
    seen_keys: Mutex<Vec<String>>,
    data: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>>,
}

#[async_trait]
impl SecretProvider for SpyRemoteSecretProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "vault-spy",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: true,
            supports_namespaces: true,
        }
    }

    async fn get_raw(
        &self,
        _namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.seen_keys.lock().unwrap().push(key.to_string());
        self.data
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| ProviderError::NotFound(key.to_string()))
    }

    async fn set_raw(
        &self,
        _namespace: Option<&str>,
        key: &str,
        value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        self.seen_keys.lock().unwrap().push(key.to_string());
        self.data
            .lock()
            .unwrap()
            .insert(key.to_string(), Zeroizing::new(value.to_vec()));
        Ok(())
    }

    async fn delete_raw(&self, _namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        self.seen_keys.lock().unwrap().push(key.to_string());
        self.data
            .lock()
            .unwrap()
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| ProviderError::NotFound(key.to_string()))
    }

    async fn list_keys(&self, _namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Ok(self.data.lock().unwrap().keys().cloned().collect())
    }
}

struct LockedTrustStore;

impl InternalKvStore for LockedTrustStore {
    fn delete_internal(&self, _key: &str) -> Result<(), StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }

    fn get_internal_bytes(&self, _key: &str) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }

    fn set_internal_bytes(&self, _key: &str, _value: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }
}

impl LocalTrustStore for LockedTrustStore {
    fn backend_name(&self) -> &'static str {
        "locked-local"
    }
}

#[tokio::test]
async fn keyring_store_isolates_internal_state_from_remote_secret_provider() {
    let remote = Arc::new(SpyRemoteSecretProvider::default());
    let local_trust = Arc::new(MemoryProvider::new());
    let store = KeyringStore::new(remote.clone(), local_trust.clone()).with_namespace("prod");

    // User secret operations go to remote
    store.set("OPENAI_API_KEY", "sk-prod").await.unwrap();
    assert_eq!(
        store.get("OPENAI_API_KEY").await.unwrap().as_str(),
        "sk-prod"
    );
    store
        .rename("OPENAI_API_KEY", "PROD_OPENAI_KEY")
        .await
        .unwrap();
    assert_eq!(store.list().await.unwrap(), vec!["PROD_OPENAI_KEY"]);

    // Internal operations go exclusively to local_trust
    store.set_pin_hash("$argon2id$prod-pin").unwrap();
    assert!(store.has_pin().unwrap());
    store
        .set_internal_bytes("__nokey_audit_encryption_key__", &[42u8; 32])
        .unwrap();
    store.set_keychain_migrated().unwrap();
    store.set_migrated_to_dedicated().unwrap();

    // User attempts to touch __nokey_* fail before reaching remote
    assert!(matches!(
        store.set("__nokey_pin_hash__", "x").await,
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

    // Verify remote NEVER saw any __nokey_* key
    let seen = remote.seen_keys.lock().unwrap();
    assert!(
        seen.iter().all(|k| !k.starts_with("__nokey_")),
        "remote provider received internal key: {seen:?}"
    );
    drop(seen);
    assert!(local_trust.has_item(PIN_HASH_KEY).unwrap());

    // Verify fail-closed has_pin when trust store errors
    let locked_store = KeyringStore::new(remote, Arc::new(LockedTrustStore));
    assert!(locked_store.has_pin().is_err());
}

#[tokio::test]
async fn trust_build_hook_runs_once_on_internal_reads_before_user_get_and_skips_list() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let manifest = load_manifest();
    let entries_dir = compat_dir().join("entries");
    let fp = Arc::new(FileProvider::new(
        &entries_dir,
        Arc::new(StaticPasswordPrompt::new(&manifest.passphrase)),
    ));

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_clone = calls.clone();
    let store = KeyringStore::with_shared(fp).with_trust_build_hook(Arc::new(move || {
        calls_clone.fetch_add(1, Ordering::SeqCst);
    }));

    // list() must NOT fire trust_build_hook
    let keys = store.list().await.unwrap();
    assert!(keys.contains(&"OPENAI_API_KEY".to_string()));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // has_pin / get_internal before any user secret read MUST fire trust_build_hook once
    assert!(store.has_pin().unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Subsequent internal & user reads reuse the same Once guard
    assert!(!store.get_internal(PIN_HASH_KEY).unwrap().is_empty());
    assert!(!store.get_internal_bytes(PIN_HASH_KEY).unwrap().is_empty());
    assert_eq!(
        store.get("OPENAI_API_KEY").await.unwrap().as_str(),
        "sk-compat-test-secret-123"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
