use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, TimeDelta, Utc};
use crypto_secretbox::XSalsa20Poly1305;
use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use hmac::{Hmac, Mac as _};
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::Sha256;
use tempfile::Builder;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use crate::config;
use crate::filelock::FileLockGuard;
use crate::trust::InternalKvStore;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

type HmacSha256 = Hmac<Sha256>;

/// Legacy keyring key where encrypted audit log blob was stored.
pub const AUDIT_LOG_KEY: &str = "__nokey_audit_log__";

/// Keyring key where the 32-byte base64-encoded audit encryption key is stored.
pub const AUDIT_ENCRYPTION_KEY_KEY: &str = "__nokey_audit_encryption_key__";

/// Legacy keyring key where the audit chain head checkpoint was stored.
pub const AUDIT_CHAIN_HEAD_KEY: &str = "__nokey_audit_chain_head__";

/// Tag used to derive the HMAC key from the encryption key.
pub const HMAC_DERIVATION_TAG: &str = "nokey-audit-chain-v1";

/// Initial `prev_hmac` for the first entry in a hash chain (64 hex zeros).
pub const ZERO_HMAC: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const AUDIT_LOG_FILE_NAME: &str = "audit.log";
const CHAIN_HEAD_FILE_NAME: &str = "chain_head.json";
const LOCK_FILE_NAME: &str = "audit.lock";
const NONCE_LEN: usize = 24;
const MAX_LINE_BYTES: usize = 1024 * 1024;

static DEFAULT_CTX: LazyLock<AuditContext> = LazyLock::new(AuditContext::new);

/// Errors returned by audit log operations.
#[derive(Debug, Error)]
pub enum AuditError {
    /// Configuration directory resolution failed.
    #[error("failed to resolve audit directory: {0}")]
    Config(#[from] config::ConfigError),

    /// Failed to read or write the audit encryption key or legacy keyring state.
    #[error("{0}")]
    Keyring(String),

    /// Filesystem or lock I/O error.
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization/deserialization error.
    #[error("{context}: {source}")]
    Json {
        context: &'static str,
        #[source]
        source: serde_json::Error,
    },

    /// Cryptographic encryption/decryption error.
    #[error("{0}")]
    Crypto(String),
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A single encrypted audit log record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secret_names: Vec<String>,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub auth_method: String,
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub pid: i64,
    #[serde(rename = "error", default, skip_serializing_if = "String::is_empty")]
    pub error_message: String,
    #[serde(default)]
    pub operation: String,
}

impl AuditEntry {
    /// Creates a new [`AuditEntry`] populated with the current UTC timestamp and OS metadata.
    #[must_use]
    pub fn new(
        operation: impl Into<String>,
        command: impl Into<String>,
        auth_method: impl Into<String>,
        secret_names: Vec<String>,
        success: bool,
        error_msg: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            secret_names,
            command: command.into(),
            auth_method: auth_method.into(),
            success,
            user: current_username(),
            hostname: current_hostname(),
            pid: i64::from(std::process::id()),
            error_message: error_msg.into(),
            operation: operation.into(),
        }
    }
}

fn current_username() -> String {
    for var in ["USER", "USERNAME"] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
        {
            return val;
        }
    }
    "unknown".to_string()
}

fn current_hostname() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(var)
            && !val.is_empty()
        {
            return val;
        }
    }
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(output) = std::process::Command::new("hostname").output()
        && output.status.success()
        && let Ok(name) = String::from_utf8(output.stdout)
    {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredEntry {
    entry: AuditEntry,
    prev_hmac: String,
}

/// Checkpoint persisted in `chain_head.json` beside `audit.log` to detect truncation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    #[serde(default)]
    pub hmac: String,
    #[serde(default)]
    pub count: usize,
}

/// Criteria for filtering audit entries; empty/None fields match everything.
#[derive(Debug, Clone, Default)]
pub struct FilterOptions {
    pub since: Option<DateTime<Utc>>,
    pub secret_name: String,
    pub command: String,
    pub operation: String,
    pub limit: usize,
}

/// Decrypted audit log entries alongside any chain-integrity warnings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub entries: Vec<AuditEntry>,
    #[serde(skip)]
    pub warnings: Vec<String>,
}

impl AuditLog {
    /// Applies count and age retention rules in place, retaining the newest survivors
    /// sorted oldest-first.
    pub fn apply_retention_policy(&mut self, max_entries: i64, retention_days: i64) {
        self.apply_retention_policy_at(max_entries, retention_days, Utc::now());
    }

    /// Applies retention rules using an explicit `now` timestamp.
    pub fn apply_retention_policy_at(
        &mut self,
        max_entries: i64,
        retention_days: i64,
        now: DateTime<Utc>,
    ) {
        if self.entries.is_empty() {
            return;
        }

        // Sort oldest first.
        self.entries.sort_by_key(|e| e.timestamp);

        if retention_days > 0 {
            let cutoff = now - TimeDelta::days(retention_days);
            self.entries.retain(|e| e.timestamp > cutoff);
        }

        if max_entries <= 0 {
            self.entries.clear();
        } else if let Ok(cap) = usize::try_from(max_entries)
            && self.entries.len() > cap
        {
            let drop_count = self.entries.len() - cap;
            self.entries.drain(..drop_count);
        }
    }

    /// Filters entries according to `opts`, returning matches sorted most-recent-first.
    #[must_use]
    pub fn filter(&self, opts: &FilterOptions) -> Vec<AuditEntry> {
        let mut filtered: Vec<AuditEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                if let Some(since) = opts.since
                    && entry.timestamp < since
                {
                    return false;
                }
                if !opts.secret_name.is_empty()
                    && !entry.secret_names.iter().any(|n| n == &opts.secret_name)
                {
                    return false;
                }
                if !opts.command.is_empty() && entry.command != opts.command {
                    return false;
                }
                if !opts.operation.is_empty() && entry.operation != opts.operation {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        filtered.sort_by_key(|a| std::cmp::Reverse(a.timestamp));

        if opts.limit > 0 && filtered.len() > opts.limit {
            filtered.truncate(opts.limit);
        }

        filtered
    }

    /// Serializes `entries` as pretty-printed JSON.
    pub fn export_json(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        serde_json::to_vec_pretty(entries).map_err(|e| AuditError::Json {
            context: "failed to export JSON",
            source: e,
        })
    }

    /// Serializes `entries` as CSV with Go-compatible headers and RFC 3339 timestamps.
    pub fn export_csv(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        use std::fmt::Write as _;

        let mut out = String::from(
            "Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error\n",
        );

        for entry in entries {
            let secrets_str = if entry.secret_names.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&entry.secret_names).map_err(|e| AuditError::Json {
                    context: "failed to serialize secret names",
                    source: e,
                })?
            };

            let ts = entry
                .timestamp
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let _ = writeln!(
                out,
                "{},{},{},{},{},{},{},{},{},{}",
                ts,
                entry.operation,
                csv_escape(&entry.command),
                csv_escape(&secrets_str),
                entry.auth_method,
                entry.success,
                csv_escape(&entry.user),
                csv_escape(&entry.hostname),
                entry.pid,
                csv_escape(&entry.error_message),
            );
        }

        Ok(out.into_bytes())
    }
}

fn csv_escape(s: &str) -> String {
    if !s.contains([',', '"', '\n']) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

/// Isolated audit context holding the cached encryption key and in-process record mutex.
///
/// Parallel tests should instantiate independent `AuditContext::new()` instances paired
/// with distinct `TempDir` directories to avoid cross-test cache/lock contention.
#[derive(Debug, Default)]
pub struct AuditContext {
    cached_enc_key: Mutex<Option<Zeroizing<[u8; 32]>>>,
    record_mu: Mutex<()>,
}

impl AuditContext {
    /// Creates a new isolated `AuditContext`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears the in-process cached encryption key.
    pub fn reset_enc_key_cache(&self) {
        if let Ok(mut guard) = self.cached_enc_key.lock() {
            *guard = None;
        }
    }

    /// Loads and verifies the encrypted audit log from `dir` using `store`.
    pub fn load_in(&self, store: &dyn InternalKvStore, dir: &Path) -> Result<AuditLog, AuditError> {
        let maybe_key = self
            .encryption_key(store, false)
            .map_err(|e| AuditError::Keyring(format!("failed to get encryption key: {e}")))?;

        let _lock = lock_audit_dir_for_load(dir)?;

        let enc_key = match maybe_key {
            Some(k) => k,
            None => self
                .get_or_create_encryption_key(store)
                .map_err(|e| AuditError::Keyring(format!("failed to get encryption key: {e}")))?,
        };
        let hmac_key = derive_hmac_key(&enc_key);

        let file_path = dir.join(AUDIT_LOG_FILE_NAME);
        let ch_path = dir.join(CHAIN_HEAD_FILE_NAME);

        migrate_from_keyring(store, &enc_key, &hmac_key, &file_path)
            .map_err(|e| AuditError::Keyring(format!("failed to migrate audit log: {e}")))?;

        migrate_chain_head_from_keyring(store, &ch_path)
            .map_err(|e| AuditError::Keyring(format!("failed to migrate chain head: {e}")))?;

        let head = load_chain_head(&ch_path)?;
        read_and_verify_file(&file_path, &enc_key, &hmac_key, &head)
    }

    /// Appends `entry` to the audit log in `dir` with hash-chain integrity and lazy compaction.
    pub fn record_in(
        &self,
        store: &dyn InternalKvStore,
        dir: &Path,
        entry: &AuditEntry,
        max_entries: i64,
        retention_days: i64,
    ) -> Result<(), AuditError> {
        let _record_guard = self.record_mu.lock().expect("audit record mutex poisoned");

        // Fetch key before taking the cross-process file lock so a slow keychain prompt
        // does not stall other processes. Only first-time key creation holds the lock.
        let maybe_key = self
            .encryption_key(store, false)
            .map_err(|e| AuditError::Keyring(format!("failed to get encryption key: {e}")))?;

        let _lock = lock_audit_dir(dir)?;

        let enc_key = match maybe_key {
            Some(k) => k,
            None => self
                .get_or_create_encryption_key(store)
                .map_err(|e| AuditError::Keyring(format!("failed to get encryption key: {e}")))?,
        };
        let hmac_key = derive_hmac_key(&enc_key);

        let file_path = dir.join(AUDIT_LOG_FILE_NAME);
        let ch_path = dir.join(CHAIN_HEAD_FILE_NAME);

        migrate_from_keyring(store, &enc_key, &hmac_key, &file_path)
            .map_err(|e| AuditError::Keyring(format!("failed to migrate audit log: {e}")))?;

        migrate_chain_head_from_keyring(store, &ch_path)
            .map_err(|e| AuditError::Keyring(format!("failed to migrate chain head: {e}")))?;

        remove_stale_chain_head_temps(&ch_path);

        let mut head = load_chain_head(&ch_path)?;

        if max_entries > 0
            && let Ok(max_u) = usize::try_from(max_entries)
            && head.count >= max_u.saturating_mul(2)
        {
            compact_file(
                &file_path,
                &ch_path,
                &enc_key,
                &hmac_key,
                max_entries,
                retention_days,
            )?;
            head = load_chain_head(&ch_path)?;
        }

        let prev_hmac = if head.hmac.is_empty() {
            ZERO_HMAC.to_string()
        } else {
            head.hmac.clone()
        };

        let se = StoredEntry {
            entry: entry.clone(),
            prev_hmac,
        };
        let line_bytes = encrypt_entry(&se, &enc_key)?;

        ensure_dir_0700(dir, "failed to create audit log directory")?;

        let mut f = open_append_0600(&file_path)?;
        let mut line_with_nl = Vec::with_capacity(line_bytes.len() + 1);
        line_with_nl.extend_from_slice(&line_bytes);
        line_with_nl.push(b'\n');
        f.write_all(&line_with_nl).map_err(|e| AuditError::Io {
            context: "failed to write audit entry",
            source: e,
        })?;
        drop(f);

        let new_hmac = compute_line_hmac(&hmac_key, &line_bytes);
        head.hmac = new_hmac;
        head.count += 1;

        save_chain_head(&ch_path, &head)
    }

    /// Removes `audit.log`, `chain_head.json`, and any legacy keyring audit keys.
    pub fn clear_in(&self, store: &dyn InternalKvStore, dir: &Path) -> Result<(), AuditError> {
        let _lock = lock_audit_dir(dir)?;

        let file_path = dir.join(AUDIT_LOG_FILE_NAME);
        match std::fs::remove_file(&file_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(AuditError::Io {
                    context: "failed to remove audit log",
                    source: e,
                });
            }
        }

        let ch_path = dir.join(CHAIN_HEAD_FILE_NAME);
        let _ = std::fs::remove_file(&ch_path);

        let _ = store.delete_internal(AUDIT_CHAIN_HEAD_KEY);
        let _ = store.delete_internal(AUDIT_LOG_KEY);

        Ok(())
    }

    fn get_or_create_encryption_key(
        &self,
        store: &dyn InternalKvStore,
    ) -> Result<Zeroizing<[u8; 32]>, String> {
        self.encryption_key(store, true)?
            .ok_or_else(|| "encryption key missing after creation".to_string())
    }

    fn encryption_key(
        &self,
        store: &dyn InternalKvStore,
        create: bool,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        let mut guard = self
            .cached_enc_key
            .lock()
            .expect("audit key cache mutex poisoned");
        if let Some(ref key) = *guard {
            return Ok(Some(key.clone()));
        }
        let Some(key) = load_or_create_encryption_key(store, create)? else {
            return Ok(None);
        };
        *guard = Some(key.clone());
        Ok(Some(key))
    }
}

/// Clears the global [`DEFAULT_CTX`] encryption key cache.
pub fn reset_enc_key_cache() {
    DEFAULT_CTX.reset_enc_key_cache();
}

/// Loads the audit log from the default config directory using `DEFAULT_CTX`.
pub fn load(store: &dyn InternalKvStore) -> Result<AuditLog, AuditError> {
    let dir = config::config_dir()?;
    DEFAULT_CTX.load_in(store, &dir)
}

/// Appends an entry to the audit log in the default config directory using `DEFAULT_CTX`.
pub fn record(
    store: &dyn InternalKvStore,
    entry: &AuditEntry,
    max_entries: i64,
    retention_days: i64,
) -> Result<(), AuditError> {
    let dir = config::config_dir()?;
    DEFAULT_CTX.record_in(store, &dir, entry, max_entries, retention_days)
}

/// Clears the audit log in the default config directory using `DEFAULT_CTX`.
pub fn clear(store: &dyn InternalKvStore) -> Result<(), AuditError> {
    let dir = config::config_dir()?;
    DEFAULT_CTX.clear_in(store, &dir)
}

fn load_or_create_encryption_key(
    store: &dyn InternalKvStore,
    create: bool,
) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
    match store.get_internal(AUDIT_ENCRYPTION_KEY_KEY) {
        Ok(key_str) => {
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(key_str.trim())
                    .map_err(|_| "invalid encryption key length".to_string())?,
            );
            if decoded.len() != 32 {
                return Err("invalid encryption key length".to_string());
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&decoded);
            return Ok(Some(key));
        }
        // Only a key that isn't there may be created. Any other read failure,
        // such as a denied keychain prompt, leaves the stored key in place:
        // writing a new one over it would make the existing log unreadable.
        Err(crate::error::StoreError::NotFound(_)) if !create => return Ok(None),
        Err(crate::error::StoreError::NotFound(_)) => {}
        Err(e) => return Err(format!("failed to read encryption key: {e}")),
    }

    let mut key = Zeroizing::new([0u8; 32]);
    SysRng.try_fill_bytes(&mut *key).expect("OS RNG failed");
    let encoded = Zeroizing::new(STANDARD.encode(*key));
    store
        .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &encoded)
        .map_err(|e| format!("failed to store encryption key: {e}"))?;

    Ok(Some(key))
}

fn ensure_dir_0700(dir: &Path, context: &'static str) -> Result<(), AuditError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(dir)
        .map_err(|e| AuditError::Io { context, source: e })
}

fn open_append_0600(path: &Path) -> Result<File, AuditError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path).map_err(|e| AuditError::Io {
        context: "failed to open audit log",
        source: e,
    })
}

fn lock_audit_dir(dir: &Path) -> Result<FileLockGuard, AuditError> {
    ensure_dir_0700(dir, "failed to create audit log directory")?;
    let lock_path = dir.join(LOCK_FILE_NAME);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let f = opts.open(&lock_path).map_err(|e| AuditError::Io {
        context: "failed to open audit lock",
        source: e,
    })?;
    FileLockGuard::acquire_exclusive(f).map_err(|e| AuditError::Io {
        context: "failed to lock audit log",
        source: e,
    })
}

fn lock_audit_dir_for_load(dir: &Path) -> Result<Option<FileLockGuard>, AuditError> {
    let lock_path = dir.join(LOCK_FILE_NAME);
    let file = match File::open(&lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create(true);
            #[cfg(unix)]
            opts.mode(0o600);
            match opts.open(&lock_path) {
                Ok(f) => f,
                Err(err) if is_ignorable_load_lock_err(&err) => return Ok(None),
                Err(err) => {
                    return Err(AuditError::Io {
                        context: "failed to open audit lock",
                        source: err,
                    });
                }
            }
        }
        Err(e) if is_ignorable_load_lock_err(&e) => return Ok(None),
        Err(e) => {
            return Err(AuditError::Io {
                context: "failed to open audit lock",
                source: e,
            });
        }
    };

    FileLockGuard::acquire_exclusive(file)
        .map(Some)
        .map_err(|e| AuditError::Io {
            context: "failed to lock audit log",
            source: e,
        })
}

fn is_ignorable_load_lock_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::ReadOnlyFilesystem
    ) || err.raw_os_error() == Some(30) // EROFS on Unix
}

fn derive_hmac_key(enc_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        <HmacSha256 as hmac::Mac>::new_from_slice(enc_key).expect("HMAC accepts 32-byte key");
    mac.update(HMAC_DERIVATION_TAG.as_bytes());
    let res = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&res);
    out
}

fn compute_line_hmac(hmac_key: &[u8; 32], line_bytes: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as hmac::Mac>::new_from_slice(hmac_key).expect("HMAC accepts 32-byte key");
    mac.update(line_bytes);
    hex::encode(mac.finalize().into_bytes())
}

fn encrypt_bytes(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, AuditError> {
    let mut nonce = [0u8; NONCE_LEN];
    SysRng.try_fill_bytes(&mut nonce).expect("OS RNG failed");

    let cipher = XSalsa20Poly1305::new(key.into());
    let ct = cipher
        .encrypt((&nonce).into(), data)
        .map_err(|e| AuditError::Crypto(format!("failed to encrypt audit entry: {e}")))?;

    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    nonce.zeroize();
    Ok(out)
}

fn decrypt_bytes(data: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, AuditError> {
    if data.len() < NONCE_LEN {
        return Err(AuditError::Crypto("encrypted data too short".to_string()));
    }
    let nonce = &data[..NONCE_LEN];
    let ciphertext = &data[NONCE_LEN..];
    let cipher = XSalsa20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| AuditError::Crypto("decryption failed".to_string()))?;
    Ok(Zeroizing::new(plaintext))
}

fn encrypt_entry(se: &StoredEntry, enc_key: &[u8; 32]) -> Result<Vec<u8>, AuditError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(se).map_err(|e| AuditError::Json {
        context: "failed to serialize audit entry",
        source: e,
    })?);
    let ciphertext = encrypt_bytes(&plaintext, enc_key)?;
    Ok(STANDARD.encode(ciphertext).into_bytes())
}

fn load_chain_head(ch_path: &Path) -> Result<ChainHead, AuditError> {
    let data = match std::fs::read(ch_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ChainHead::default()),
        Err(e) => {
            return Err(AuditError::Io {
                context: "failed to load chain head",
                source: e,
            });
        }
    };
    serde_json::from_slice(&data).map_err(|e| AuditError::Json {
        context: "failed to parse chain head",
        source: e,
    })
}

fn save_chain_head(ch_path: &Path, head: &ChainHead) -> Result<(), AuditError> {
    let data = serde_json::to_vec(head).map_err(|e| AuditError::Json {
        context: "failed to serialize chain head",
        source: e,
    })?;
    let parent = ch_path.parent().unwrap_or_else(|| Path::new("."));
    let prefix = format!("{CHAIN_HEAD_FILE_NAME}.");
    let mut builder = Builder::new();
    builder.prefix(&prefix);
    builder.suffix(".tmp");
    #[cfg(unix)]
    builder.permissions(std::fs::Permissions::from_mode(0o600));

    let mut tmp = builder.tempfile_in(parent).map_err(|e| AuditError::Io {
        context: "failed to write chain head",
        source: e,
    })?;
    tmp.write_all(&data).map_err(|e| AuditError::Io {
        context: "failed to write chain head",
        source: e,
    })?;
    tmp.persist(ch_path).map_err(|e| AuditError::Io {
        context: "failed to save chain head",
        source: e.error,
    })?;
    Ok(())
}

fn remove_stale_chain_head_temps(ch_path: &Path) {
    let Some(dir) = ch_path.parent() else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && name.starts_with(CHAIN_HEAD_FILE_NAME)
            && name.ends_with(".tmp")
            && entry.file_type().is_ok_and(|ft| !ft.is_dir())
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn migrate_from_keyring(
    store: &dyn InternalKvStore,
    enc_key: &[u8; 32],
    hmac_key: &[u8; 32],
    file_path: &Path,
) -> Result<(), String> {
    if std::fs::symlink_metadata(file_path).is_ok() {
        return Ok(());
    }

    // Legacy __nokey_audit_log__ stores raw binary secretbox ciphertext (non-UTF-8).
    let old_data = match store.get_internal_bytes(AUDIT_LOG_KEY) {
        Ok(b) => b,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(format!("failed to read old audit log: {e}")),
    };

    let decrypted = decrypt_bytes(&old_data, enc_key)
        .map_err(|e| format!("failed to decrypt old audit log: {e}"))?;

    #[derive(Deserialize)]
    struct LegacyLog {
        #[serde(default, deserialize_with = "deserialize_null_default")]
        entries: Vec<AuditEntry>,
    }

    let old_log: LegacyLog = serde_json::from_slice(&decrypted)
        .map_err(|e| format!("failed to parse old audit log: {e}"))?;

    if old_log.entries.is_empty() {
        let _ = store.delete_internal(AUDIT_LOG_KEY);
        return Ok(());
    }

    let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir_0700(dir, "failed to create audit log directory").map_err(|e| e.to_string())?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(file_path)
        .map_err(|e| format!("failed to create audit log file: {e}"))?;

    let mut prev_hmac = ZERO_HMAC.to_string();
    let mut last_hmac = String::new();
    let mut count = 0usize;

    for entry in old_log.entries {
        let se = StoredEntry {
            entry,
            prev_hmac: prev_hmac.clone(),
        };
        let line_bytes = match encrypt_entry(&se, enc_key) {
            Ok(b) => b,
            Err(e) => {
                drop(f);
                let _ = std::fs::remove_file(file_path);
                return Err(e.to_string());
            }
        };
        if let Err(e) = f.write_all(&line_bytes).and_then(|()| f.write_all(b"\n")) {
            drop(f);
            let _ = std::fs::remove_file(file_path);
            return Err(format!("failed to write migrated entry: {e}"));
        }
        last_hmac = compute_line_hmac(hmac_key, &line_bytes);
        prev_hmac = last_hmac.clone();
        count += 1;
    }

    drop(f);

    let ch_path = dir.join(CHAIN_HEAD_FILE_NAME);
    let head = ChainHead {
        hmac: last_hmac,
        count,
    };
    save_chain_head(&ch_path, &head).map_err(|e| e.to_string())?;

    let _ = store.delete_internal(AUDIT_LOG_KEY);
    Ok(())
}

fn migrate_chain_head_from_keyring(
    store: &dyn InternalKvStore,
    ch_path: &Path,
) -> Result<(), String> {
    if std::fs::symlink_metadata(ch_path).is_ok() {
        return Ok(());
    }
    let data = match store.get_internal(AUDIT_CHAIN_HEAD_KEY) {
        Ok(s) => s,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(format!("failed to read chain head from keyring: {e}")),
    };
    let head: ChainHead = serde_json::from_str(&data)
        .map_err(|e| format!("failed to parse chain head from keyring: {e}"))?;
    save_chain_head(ch_path, &head).map_err(|e| e.to_string())?;
    let _ = store.delete_internal(AUDIT_CHAIN_HEAD_KEY);
    Ok(())
}

fn compact_file(
    file_path: &Path,
    ch_path: &Path,
    enc_key: &[u8; 32],
    hmac_key: &[u8; 32],
    max_entries: i64,
    retention_days: i64,
) -> Result<(), AuditError> {
    let head = load_chain_head(ch_path)?;
    let mut log = read_and_verify_file(file_path, enc_key, hmac_key, &head)?;
    log.apply_retention_policy(max_entries, retention_days);

    let parent = file_path.parent().unwrap_or_else(|| Path::new("."));
    let prefix = format!("{AUDIT_LOG_FILE_NAME}.");
    let mut builder = Builder::new();
    builder.prefix(&prefix);
    builder.suffix(".tmp");
    #[cfg(unix)]
    builder.permissions(std::fs::Permissions::from_mode(0o600));

    let mut tmp = builder.tempfile_in(parent).map_err(|e| AuditError::Io {
        context: "failed to create temp audit log",
        source: e,
    })?;

    let mut prev_hmac = ZERO_HMAC.to_string();
    let mut last_hmac = String::new();
    let mut count = 0usize;

    for entry in log.entries {
        let se = StoredEntry {
            entry,
            prev_hmac: prev_hmac.clone(),
        };
        let line_bytes = encrypt_entry(&se, enc_key)?;
        tmp.write_all(&line_bytes)
            .and_then(|()| tmp.write_all(b"\n"))
            .map_err(|e| AuditError::Io {
                context: "failed to write compacted entry",
                source: e,
            })?;
        last_hmac = compute_line_hmac(hmac_key, &line_bytes);
        prev_hmac = last_hmac.clone();
        count += 1;
    }

    tmp.persist(file_path).map_err(|e| AuditError::Io {
        context: "failed to replace audit log",
        source: e.error,
    })?;

    let new_head = ChainHead {
        hmac: last_hmac,
        count,
    };
    save_chain_head(ch_path, &new_head)
}

fn read_and_verify_file(
    file_path: &Path,
    enc_key: &[u8; 32],
    hmac_key: &[u8; 32],
    head: &ChainHead,
) -> Result<AuditLog, AuditError> {
    let f = match File::open(file_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AuditLog::default()),
        Err(e) => {
            return Err(AuditError::Io {
                context: "failed to open audit log",
                source: e,
            });
        }
    };

    let mut reader = BufReader::new(f);
    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    let mut expected_prev_hmac = ZERO_HMAC.to_string();
    let mut last_line_hmac = String::new();
    let mut line_count = 0usize;
    let mut decrypt_fail_count = 0usize;
    let mut buf = Vec::with_capacity(1024);

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| AuditError::Io {
                context: "failed to read audit log",
                source: e,
            })?;
        if n == 0 {
            break;
        }
        if buf.ends_with(b"\n") {
            buf.pop();
            if buf.ends_with(b"\r") {
                buf.pop();
            }
        }
        if buf.is_empty() {
            continue;
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(AuditError::Io {
                context: "failed to read audit log",
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "audit log line exceeds maximum length",
                ),
            });
        }

        line_count += 1;
        let line_hmac = compute_line_hmac(hmac_key, &buf);

        let Ok(ciphertext) = STANDARD.decode(&buf) else {
            warnings.push(format!("line {line_count}: base64 decode failed"));
            expected_prev_hmac = line_hmac.clone();
            last_line_hmac = line_hmac;
            continue;
        };

        let Ok(plaintext) = decrypt_bytes(&ciphertext, enc_key) else {
            decrypt_fail_count += 1;
            expected_prev_hmac = line_hmac.clone();
            last_line_hmac = line_hmac;
            continue;
        };

        let Ok(se) = serde_json::from_slice::<StoredEntry>(&plaintext) else {
            warnings.push(format!("line {line_count}: JSON parse failed"));
            expected_prev_hmac = line_hmac.clone();
            last_line_hmac = line_hmac;
            continue;
        };

        if se.prev_hmac != expected_prev_hmac {
            warnings.push(format!(
                "line {line_count}: chain break detected (expected prev_hmac {}..., got {}...)",
                trunc_hex(&expected_prev_hmac),
                trunc_hex(&se.prev_hmac)
            ));
        }

        entries.push(se.entry);
        expected_prev_hmac = line_hmac.clone();
        last_line_hmac = line_hmac;
    }

    if decrypt_fail_count > 0 {
        if decrypt_fail_count == line_count {
            warnings.push(format!(
                "all {decrypt_fail_count} entries failed decryption (encryption key was likely reset — consider running 'nokey audit clear')"
            ));
        } else {
            warnings.push(format!(
                "{decrypt_fail_count} entries failed decryption (possible tampering)"
            ));
        }
    }

    if head.count > 0 {
        if line_count < head.count {
            warnings.push(format!(
                "truncation detected: expected {}, found {line_count}",
                head.count
            ));
        }
        if line_count > head.count {
            warnings.push(format!(
                "appended entries detected: expected {}, found {line_count} (possible tampering)",
                head.count
            ));
        }
        if line_count > 0 && last_line_hmac != head.hmac && line_count == head.count {
            warnings
                .push("chain head HMAC mismatch (possible tampering of last entry)".to_string());
        }
    }

    Ok(AuditLog { entries, warnings })
}

fn trunc_hex(h: &str) -> &str {
    if h.len() > 8 { &h[..8] } else { h }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::thread;

    use tempfile::TempDir;

    use super::*;
    use crate::error::StoreError;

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

    /// Fails every read the way a denied keychain prompt does; writes succeed.
    struct UnreadableKv(MemKv);

    impl InternalKvStore for UnreadableKv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            self.0.delete_internal(key)
        }

        fn get_internal_bytes(&self, _key: &str) -> Result<Vec<u8>, StoreError> {
            Err(StoreError::Backend("the user denied access".to_string()))
        }

        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            self.0.set_internal_bytes(key, value)
        }
    }

    #[test]
    fn read_failure_keeps_stored_encryption_key() {
        let ctx = AuditContext::new();
        let inner = MemKv::new();
        inner
            .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &STANDARD.encode([7u8; 32]))
            .unwrap();
        let store = UnreadableKv(inner);

        for create in [false, true] {
            assert!(
                ctx.encryption_key(&store, create).is_err(),
                "create={create}: succeeded although the key could not be read"
            );
        }
        let stored = store.0.get_internal(AUDIT_ENCRYPTION_KEY_KEY).unwrap();
        assert_eq!(
            stored,
            STANDARD.encode([7u8; 32]),
            "stored key was replaced"
        );
    }

    #[test]
    fn record_load_clear_and_concurrent_appends() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(MemKv::new());
        let ctx = Arc::new(AuditContext::new());

        // Load on non-existent dir does not create dir
        let missing_dir = dir.path().join("never-created");
        let empty = ctx.load_in(&*store, &missing_dir).unwrap();
        assert!(empty.entries.is_empty());
        assert!(!missing_dir.exists());

        let log_dir = dir.path().join("audit");
        ctx.record_in(
            &*store,
            &log_dir,
            &AuditEntry::new("setup", "prime", "none", vec![], true, ""),
            1000,
            90,
        )
        .unwrap();

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(log_dir.join(AUDIT_LOG_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let workers = 6;
        let per_worker = 10;
        let mut handles = Vec::with_capacity(workers);
        for w in 0..workers {
            let s = Arc::clone(&store);
            let c = Arc::clone(&ctx);
            let d = log_dir.clone();
            handles.push(thread::spawn(move || {
                for i in 0..per_worker {
                    let e = AuditEntry::new(
                        "exec",
                        format!("w{w}-{i}"),
                        "pin",
                        vec!["KEY".to_string()],
                        true,
                        "",
                    );
                    c.record_in(&*s, &d, &e, 1000, 90).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        let loaded = ctx.load_in(&*store, &log_dir).unwrap();
        assert_eq!(loaded.entries.len(), 1 + workers * per_worker);
        assert!(
            loaded.warnings.is_empty(),
            "warnings: {:?}",
            loaded.warnings
        );

        ctx.clear_in(&*store, &log_dir).unwrap();
        assert!(!log_dir.join(AUDIT_LOG_FILE_NAME).exists());
        assert!(!log_dir.join(CHAIN_HEAD_FILE_NAME).exists());
    }

    #[test]
    fn tamper_detection_and_compaction_and_exports() {
        let dir = TempDir::new().unwrap();
        let store = MemKv::new();
        let ctx = AuditContext::new();

        for i in 0..5 {
            let e = AuditEntry::new(
                "exec",
                format!("cmd-{i}"),
                "pin",
                vec!["API_KEY".to_string()],
                i != 2,
                if i == 2 { "failed" } else { "" },
            );
            ctx.record_in(&store, dir.path(), &e, 2, 90).unwrap();
        }

        // Compaction triggers at 2 * max_entries (= 4): 5th record compacted 4 -> 2 + 1 = 3 entries
        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        assert!(log.warnings.is_empty());

        // Filter & Export
        let filtered = log.filter(&FilterOptions {
            operation: "exec".to_string(),
            limit: 2,
            ..Default::default()
        });
        assert_eq!(filtered.len(), 2);

        let csv = String::from_utf8(log.export_csv(&log.entries).unwrap()).unwrap();
        assert!(csv.starts_with(
            "Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error\n"
        ));
        assert!(csv.contains("cmd-4"));

        let json_bytes = log.export_json(&log.entries).unwrap();
        assert!(String::from_utf8(json_bytes).unwrap().contains("API_KEY"));

        // Truncation detection
        let log_path = dir.path().join(AUDIT_LOG_FILE_NAME);
        let content = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        std::fs::write(&log_path, format!("{}\n", lines[0])).unwrap();

        let truncated = ctx.load_in(&store, dir.path()).unwrap();
        assert!(
            truncated
                .warnings
                .iter()
                .any(|w| w.contains("truncation detected")),
            "warnings: {:?}",
            truncated.warnings
        );
    }

    #[test]
    fn legacy_chain_head_migration_and_stale_temp_cleanup() {
        let dir = TempDir::new().unwrap();
        let store = MemKv::new();
        let ctx = AuditContext::new();

        std::fs::write(dir.path().join("chain_head.json.1234.tmp"), b"{}").unwrap();
        store
            .set_internal(AUDIT_CHAIN_HEAD_KEY, r#"{"hmac":"","count":0}"#)
            .unwrap();

        ctx.record_in(
            &store,
            dir.path(),
            &AuditEntry::new("set", "nokey set K", "none", vec![], true, ""),
            1000,
            90,
        )
        .unwrap();

        assert!(!dir.path().join("chain_head.json.1234.tmp").exists());
        assert!(
            store
                .get_internal(AUDIT_CHAIN_HEAD_KEY)
                .unwrap_err()
                .is_not_found()
        );
        let loaded = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert!(loaded.warnings.is_empty());
    }
}
