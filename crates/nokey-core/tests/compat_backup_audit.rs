use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use tempfile::TempDir;

use nokey_core::audit::{
    AUDIT_ENCRYPTION_KEY_KEY, AUDIT_LOG_KEY, AuditContext, AuditEntry, ChainHead,
};
use nokey_core::backup::{self, BackupError, Payload};
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;

#[derive(Debug, Deserialize)]
struct BackupMeta {
    password: String,
    expected_payload: Payload,
}

#[derive(Debug, Deserialize)]
struct AuditMeta {
    encryption_key_b64: String,
    expected_entries: Vec<AuditEntry>,
    expected_head: ChainHead,
}

#[derive(Debug, Deserialize)]
struct LegacyBlobMeta {
    blob_b64: String,
    encryption_key_b64: String,
    expected_entries: Vec<AuditEntry>,
}

struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

impl MemKv {
    fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }
}

impl InternalKvStore for MemKv {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.0
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }
}

fn compat_dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/compat")
        .join(sub)
}

#[test]
fn compat_backup_decrypts_go_v1_blob() {
    let dir = compat_dir("backup");
    let blob = backup::read(&dir.join("sample_v1.enc")).expect("read sample_v1.enc");
    let meta_bytes =
        std::fs::read(dir.join("sample_v1_meta.json")).expect("read sample_v1_meta.json");
    let meta: BackupMeta = serde_json::from_slice(&meta_bytes).expect("parse sample_v1_meta.json");

    let payload = backup::decrypt(&blob, &meta.password).expect("decrypt sample_v1.enc");
    assert_eq!(payload, meta.expected_payload);

    let err = backup::decrypt(&blob, "wrong-password").unwrap_err();
    assert!(matches!(err, BackupError::DecryptionFailed));
}

#[test]
fn compat_audit_verifies_go_log_and_appends_cleanly() {
    let dir = compat_dir("audit");
    let meta_bytes = std::fs::read(dir.join("meta.json")).expect("read audit/meta.json");
    let meta: AuditMeta = serde_json::from_slice(&meta_bytes).expect("parse audit/meta.json");

    let ch_bytes = std::fs::read(dir.join("chain_head.json")).expect("read chain_head.json");
    let ch: ChainHead = serde_json::from_slice(&ch_bytes).expect("parse chain_head.json");
    assert_eq!(ch, meta.expected_head);

    let tmp = TempDir::new().unwrap();
    std::fs::copy(dir.join("audit.log"), tmp.path().join("audit.log")).unwrap();
    std::fs::copy(
        dir.join("chain_head.json"),
        tmp.path().join("chain_head.json"),
    )
    .unwrap();

    let store = MemKv::new();
    store
        .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &meta.encryption_key_b64)
        .unwrap();

    let ctx = AuditContext::new();
    let loaded = ctx.load_in(&store, tmp.path()).expect("load Go audit.log");
    assert!(
        loaded.warnings.is_empty(),
        "unexpected warnings: {:?}",
        loaded.warnings
    );
    assert_eq!(loaded.entries, meta.expected_entries);

    // Append a Rust entry onto the Go chain and verify full chain integrity.
    let next_entry = AuditEntry::new(
        "exec",
        "echo hello",
        "pin",
        vec!["OPENAI_API_KEY".to_string()],
        true,
        "",
    );
    ctx.record_in(&store, tmp.path(), &next_entry, 1000, 90)
        .expect("record onto Go chain");

    let reloaded = ctx
        .load_in(&store, tmp.path())
        .expect("reload mixed Go+Rust audit.log");
    assert!(
        reloaded.warnings.is_empty(),
        "unexpected warnings after append: {:?}",
        reloaded.warnings
    );
    assert_eq!(reloaded.entries.len(), meta.expected_entries.len() + 1);
    assert_eq!(reloaded.entries.last().unwrap().command, "echo hello");
}

#[test]
fn compat_audit_migrates_go_legacy_keyring_blob() {
    let dir = compat_dir("audit");
    let blob_json =
        std::fs::read(dir.join("legacy_keyring_blob.json")).expect("read legacy_keyring_blob.json");
    let legacy: LegacyBlobMeta =
        serde_json::from_slice(&blob_json).expect("parse legacy_keyring_blob.json");

    let raw_bytes = STANDARD
        .decode(legacy.blob_b64.trim())
        .expect("decode blob_b64");

    let tmp = TempDir::new().unwrap();
    let store = MemKv::new();
    store
        .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &legacy.encryption_key_b64)
        .unwrap();
    store.set_internal_bytes(AUDIT_LOG_KEY, &raw_bytes).unwrap();

    let ctx = AuditContext::new();
    let loaded = ctx
        .load_in(&store, tmp.path())
        .expect("migrate legacy audit blob");
    assert!(
        loaded.warnings.is_empty(),
        "unexpected warnings after migration: {:?}",
        loaded.warnings
    );
    assert_eq!(loaded.entries, legacy.expected_entries);

    assert!(tmp.path().join("audit.log").exists());
    assert!(tmp.path().join("chain_head.json").exists());
    assert!(
        store
            .get_internal_bytes(AUDIT_LOG_KEY)
            .unwrap_err()
            .is_not_found()
    );

    // Subsequent load reads migrated file with intact chain.
    let reloaded = ctx.load_in(&store, tmp.path()).unwrap();
    assert!(reloaded.warnings.is_empty());
    assert_eq!(reloaded.entries, legacy.expected_entries);
}
