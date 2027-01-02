use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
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

use crate::config::{self, AuditConfig, AuditCopy};
use crate::filelock::FileLockGuard;
use crate::trust::InternalKvStore;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

mod agent_log;
mod syslog;

pub use agent_log::{AgentLog, MAX_AGENT_ENTRIES, agent_log_dir};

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

    /// An agent's log has reached its cap.
    #[error("the log is full; archive it with 'nokey agent archive-log'")]
    Full,

    /// The second copy was not sent. A recorded entry is in `audit.log`.
    #[error("failed to send to {destination}: {source}")]
    Copy {
        destination: &'static str,
        #[source]
        source: std::io::Error,
    },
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
    /// Set for what an enrolled agent did or tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentAccess>,
}

/// Which agent asked for what, and on whose authority.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentAccess {
    /// SPIFFE ID of the agent.
    pub principal: String,
    /// How it proved that: `key:<alg>:<thumbprint>` or `unix:<uid>`.
    pub attestation: String,
    /// The sponsor, and the digest of the policy that enrols the agent.
    pub delegated_by: String,
    pub host: String,
    pub method: String,
    /// The path of the grant that matched, or the path that was refused.
    pub path: String,
    /// Identifies the request; also sent to the agent in the response.
    pub request_id: String,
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
            agent: None,
        }
    }
}

/// Why an entry is out of bounds: nokey refused the request instead of
/// running it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFlag {
    /// The policy does not allow the command to use the secrets.
    PolicyDenied,
    /// The proxy refused the request.
    ProxyBlocked,
    /// The broker refused an agent.
    AgentDenied,
    /// Approval was needed and was not given.
    ApprovalRefused,
}

impl AuditFlag {
    /// The name used in JSON and CSV output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDenied => "policy_denied",
            Self::ProxyBlocked => "proxy_blocked",
            Self::AgentDenied => "agent_denied",
            Self::ApprovalRefused => "approval_refused",
        }
    }

    /// The wording used in text output.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::PolicyDenied => "denied by policy",
            Self::ProxyBlocked => "blocked by the proxy",
            Self::AgentDenied => "agent denied",
            Self::ApprovalRefused => "approval refused",
        }
    }
}

impl AuditEntry {
    /// Returns why this entry is out of bounds, or `None` if it is not.
    ///
    /// Derived from the operation name, which nokey sets and a caller cannot
    /// influence. It is not stored, so it also covers entries written before
    /// flags existed, and an older nokey can still read the log.
    #[must_use]
    pub fn flag(&self) -> Option<AuditFlag> {
        if self.success {
            return None;
        }
        match self.operation.rsplit_once(':')?.1 {
            "policy_deny" => Some(AuditFlag::PolicyDenied),
            "blocked" => Some(AuditFlag::ProxyBlocked),
            "agent_denied" => Some(AuditFlag::AgentDenied),
            "approval" | "approval_denied" => Some(AuditFlag::ApprovalRefused),
            _ => None,
        }
    }
}

/// An entry as JSON output shows it: the stored fields and the derived flag.
#[derive(Serialize)]
struct FlaggedEntry<'a> {
    #[serde(flatten)]
    entry: &'a AuditEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    flag: Option<AuditFlag>,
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
    /// Keep only entries that have an [`AuditFlag`].
    pub flagged: bool,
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
                if opts.flagged && entry.flag().is_none() {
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

    /// Serializes `entries` as pretty-printed JSON, each with its `flag` if
    /// it has one.
    pub fn export_json(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        let flagged: Vec<FlaggedEntry<'_>> = entries
            .iter()
            .map(|entry| FlaggedEntry {
                entry,
                flag: entry.flag(),
            })
            .collect();
        serde_json::to_vec_pretty(&flagged).map_err(|e| AuditError::Json {
            context: "failed to export JSON",
            source: e,
        })
    }

    /// Serializes `entries` as CSV with RFC 3339 timestamps. `Flag` comes last,
    /// so the columns before it keep their positions.
    pub fn export_csv(&self, entries: &[AuditEntry]) -> Result<Vec<u8>, AuditError> {
        use std::fmt::Write as _;

        let mut out = String::from(
            "Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error,Flag,Agent,Request\n",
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
                "{},{},{},{},{},{},{},{},{},{},{},{},{}",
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
                entry.flag().map_or("", AuditFlag::as_str),
                entry.agent.as_ref().map_or("", |a| &a.principal),
                entry.agent.as_ref().map_or("", |a| &a.request_id),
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
    /// Stands in for the system's syslog socket in tests.
    syslog_socket: Option<PathBuf>,
}

impl AuditContext {
    /// Creates a new isolated `AuditContext`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a context that sends syslog copies to `socket` instead of the
    /// system's syslog socket. For tests.
    #[must_use]
    pub fn with_syslog_socket(socket: PathBuf) -> Self {
        Self {
            syslog_socket: Some(socket),
            ..Self::default()
        }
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
        self.append(store, dir, entry, max_entries, retention_days)
            .map(drop)
    }

    /// Appends `entry` as [`Self::record_in`] does, then sends the copy that
    /// `cfg.copy` asks for. A copy that fails is an [`AuditError::Copy`]; the
    /// entry is in the log all the same.
    pub fn record_with(
        &self,
        store: &dyn InternalKvStore,
        dir: &Path,
        entry: &AuditEntry,
        cfg: &AuditConfig,
    ) -> Result<(), AuditError> {
        let head = self.append(store, dir, entry, cfg.max_entries, cfg.retention_days)?;
        self.send_copy(cfg.copy, entry, &head)
    }

    /// Sends the copy of `entry` that `copy` asks for. `head` is the chain
    /// head after the entry was appended, or the default for an event that
    /// has no line in the log.
    pub fn send_copy(
        &self,
        copy: AuditCopy,
        entry: &AuditEntry,
        head: &ChainHead,
    ) -> Result<(), AuditError> {
        match copy {
            AuditCopy::None => Ok(()),
            AuditCopy::Syslog => {
                let message = syslog::message(entry, head).map_err(|e| AuditError::Json {
                    context: "failed to serialize audit copy",
                    source: e,
                })?;
                syslog::send(self.syslog_socket.as_deref(), &message).map_err(|e| {
                    AuditError::Copy {
                        destination: copy.as_str(),
                        source: e,
                    }
                })
            }
        }
    }

    /// Checks that the destination of `copy` can take entries now.
    pub fn check_copy(&self, copy: AuditCopy) -> std::io::Result<()> {
        match copy {
            AuditCopy::None => Ok(()),
            AuditCopy::Syslog => syslog::probe(self.syslog_socket.as_deref()),
        }
    }

    fn append(
        &self,
        store: &dyn InternalKvStore,
        dir: &Path,
        entry: &AuditEntry,
        max_entries: i64,
        retention_days: i64,
    ) -> Result<ChainHead, AuditError> {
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

        save_chain_head(&ch_path, &head)?;
        Ok(head)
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
        <HmacSha256 as hmac::KeyInit>::new_from_slice(enc_key).expect("HMAC accepts 32-byte key");
    mac.update(HMAC_DERIVATION_TAG.as_bytes());
    let res = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&res);
    out
}

fn compute_line_hmac(hmac_key: &[u8; 32], line_bytes: &[u8]) -> String {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(hmac_key).expect("HMAC accepts 32-byte key");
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
    // Without its checkpoint the migrated log must not stay: a later load
    // would see the file, skip the migration, and never write the checkpoint
    // or drop the legacy copy. Remove it so the next load retries in full.
    if let Err(e) = save_chain_head(&ch_path, &head) {
        let _ = std::fs::remove_file(file_path);
        return Err(e.to_string());
    }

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
            "Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error,Flag,Agent,Request\n"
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

    /// Fails reads (or writes) of one key with a backend error; delegates the rest.
    struct FailKv {
        inner: MemKv,
        fail_get: Option<&'static str>,
        fail_set: bool,
    }

    impl FailKv {
        fn failing_get(key: &'static str) -> Self {
            Self {
                inner: MemKv::new(),
                fail_get: Some(key),
                fail_set: false,
            }
        }
    }

    impl InternalKvStore for FailKv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            self.inner.delete_internal(key)
        }

        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            if self.fail_get == Some(key) {
                return Err(StoreError::Backend(format!("read of {key} denied")));
            }
            self.inner.get_internal_bytes(key)
        }

        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            if self.fail_set {
                return Err(StoreError::Backend("keychain is read-only".to_string()));
            }
            self.inner.set_internal_bytes(key, value)
        }
    }

    fn entry_at(command: &str, ts: DateTime<Utc>) -> AuditEntry {
        let mut e = AuditEntry::new("exec", command, "pin", vec!["K".to_string()], true, "");
        e.timestamp = ts;
        e
    }

    fn stored_key(store: &dyn InternalKvStore) -> [u8; 32] {
        let raw = STANDARD
            .decode(store.get_internal(AUDIT_ENCRYPTION_KEY_KEY).unwrap())
            .unwrap();
        raw.try_into().unwrap()
    }

    fn log_lines(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join(AUDIT_LOG_FILE_NAME))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn write_lines(dir: &Path, lines: &[String]) {
        let mut text = lines.join("\n");
        text.push('\n');
        std::fs::write(dir.join(AUDIT_LOG_FILE_NAME), text).unwrap();
    }

    /// Records three entries and returns the store and context used.
    fn three_entry_log(dir: &Path) -> (MemKv, AuditContext) {
        let store = MemKv::new();
        let ctx = AuditContext::new();
        for i in 0..3 {
            ctx.record_in(
                &store,
                dir,
                &entry_at(&format!("cmd-{i}"), Utc::now()),
                1000,
                0,
            )
            .unwrap();
        }
        (store, ctx)
    }

    fn has_warning(log: &AuditLog, needle: &str) -> bool {
        log.warnings.iter().any(|w| w.contains(needle))
    }

    #[test]
    fn retention_drops_expired_then_oldest_and_zero_max_clears() {
        let now = DateTime::parse_from_rfc3339("2026-06-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut empty = AuditLog::default();
        empty.apply_retention_policy_at(10, 30, now);
        assert!(empty.entries.is_empty());

        let mut log = AuditLog {
            entries: vec![
                entry_at("d1", now - TimeDelta::days(1)),
                entry_at("d100", now - TimeDelta::days(100)),
                entry_at("h1", now - TimeDelta::hours(1)),
                entry_at("d10", now - TimeDelta::days(10)),
            ],
            warnings: vec![],
        };
        log.apply_retention_policy_at(2, 30, now);
        let cmds: Vec<&str> = log.entries.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(cmds, ["d1", "h1"], "newest two survive, oldest first");

        // retention_days <= 0 keeps every age; max_entries <= 0 keeps nothing.
        let mut log = AuditLog {
            entries: vec![entry_at("old", now - TimeDelta::days(5000))],
            warnings: vec![],
        };
        log.apply_retention_policy_at(5, 0, now);
        assert_eq!(log.entries.len(), 1);
        log.apply_retention_policy_at(0, 0, now);
        assert!(log.entries.is_empty());
    }

    #[test]
    fn filter_applies_every_criterion_newest_first() {
        let t = Utc::now();
        let mut a = entry_at("git", t - TimeDelta::hours(3));
        a.secret_names = vec!["GH".to_string()];
        let mut b = entry_at("curl", t - TimeDelta::hours(2));
        b.secret_names = vec!["API".to_string(), "GH".to_string()];
        let mut c = entry_at("git", t - TimeDelta::hours(1));
        c.operation = "set".to_string();
        c.secret_names = vec![];
        let log = AuditLog {
            entries: vec![a, b, c],
            warnings: vec![],
        };

        let cmds = |opts: FilterOptions| -> Vec<String> {
            log.filter(&opts).into_iter().map(|e| e.command).collect()
        };
        assert_eq!(cmds(FilterOptions::default()), ["git", "curl", "git"]);
        assert_eq!(
            cmds(FilterOptions {
                since: Some(t - TimeDelta::minutes(150)),
                ..Default::default()
            }),
            ["git", "curl"]
        );
        assert_eq!(
            cmds(FilterOptions {
                secret_name: "GH".to_string(),
                ..Default::default()
            }),
            ["curl", "git"]
        );
        assert_eq!(
            cmds(FilterOptions {
                command: "git".to_string(),
                operation: "exec".to_string(),
                ..Default::default()
            }),
            ["git"]
        );
        assert!(
            cmds(FilterOptions {
                secret_name: "NOPE".to_string(),
                ..Default::default()
            })
            .is_empty()
        );
    }

    #[test]
    fn flags_mark_refusals_and_nothing_else() {
        let entry = |op: &str, success: bool| {
            let mut e = entry_at("cmd", Utc::now());
            e.operation = op.to_string();
            e.success = success;
            e
        };
        for (op, want) in [
            ("exec:policy_deny", AuditFlag::PolicyDenied),
            ("mcp:exec:policy_deny", AuditFlag::PolicyDenied),
            ("mcp:exec_with_secrets:policy_deny", AuditFlag::PolicyDenied),
            ("proxy:http:blocked", AuditFlag::ProxyBlocked),
            ("proxy:https:blocked", AuditFlag::ProxyBlocked),
            ("exec:approval_denied", AuditFlag::ApprovalRefused),
            ("set:approval_denied", AuditFlag::ApprovalRefused),
            ("mcp:exec:approval", AuditFlag::ApprovalRefused),
            ("mcp:mint_token:approval", AuditFlag::ApprovalRefused),
        ] {
            assert_eq!(entry(op, false).flag(), Some(want), "{op}");
            assert_eq!(entry(op, true).flag(), None, "{op} succeeded");
        }
        // A command that ran and failed, and other failures, are in bounds.
        for op in [
            "exec",
            "mcp:exec",
            "proxy:https",
            "proxy:https:tunnel",
            "proxy:unauthorized",
            "policy:approve",
            "blocked",
            "",
        ] {
            assert_eq!(entry(op, false).flag(), None, "{op}");
        }
    }

    #[test]
    fn flags_are_filtered_and_exported_but_not_stored() {
        let mut denied = entry_at("curl", Utc::now());
        denied.operation = "exec:policy_deny".to_string();
        denied.success = false;
        let log = AuditLog {
            entries: vec![entry_at("git", Utc::now()), denied.clone()],
            warnings: vec![],
        };

        let hits = log.filter(&FilterOptions {
            flagged: true,
            ..Default::default()
        });
        assert_eq!(hits, std::slice::from_ref(&denied));

        let json = log.export_json(&log.entries).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert!(v[0].get("flag").is_none(), "{v}");
        assert_eq!(v[1]["flag"], "policy_denied");
        assert_eq!(v[1]["operation"], "exec:policy_deny");

        let csv = String::from_utf8(log.export_csv(&log.entries).unwrap()).unwrap();
        let rows: Vec<&str> = csv.lines().collect();
        assert!(rows[1].ends_with(",,,"), "{csv}");
        assert!(rows[2].ends_with(",policy_denied,,"), "{csv}");

        let stored = serde_json::to_value(&denied).unwrap();
        assert!(stored.get("flag").is_none(), "{stored}");
        for flag in [
            AuditFlag::PolicyDenied,
            AuditFlag::ProxyBlocked,
            AuditFlag::ApprovalRefused,
        ] {
            assert_eq!(serde_json::to_value(flag).unwrap(), flag.as_str());
        }
    }

    #[test]
    fn export_csv_quotes_fields_that_need_it() {
        let ts = DateTime::parse_from_rfc3339("2026-01-02T03:04:05.678Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut e = entry_at("echo \"a,b\"", ts);
        e.secret_names = vec!["A".to_string(), "B".to_string()];
        e.user = "doe, j".to_string();
        e.hostname = "box".to_string();
        e.pid = 42;
        e.success = false;
        e.error_message = "line1\nline2".to_string();
        let mut plain = entry_at("ls", ts);
        plain.secret_names = vec![];
        plain.user = "u".to_string();
        plain.hostname = "h".to_string();
        plain.pid = 7;

        let log = AuditLog::default();
        let csv = String::from_utf8(log.export_csv(&[e, plain]).unwrap()).unwrap();
        let expected = "Timestamp,Operation,Command,Secrets,AuthMethod,Success,User,Hostname,PID,Error,Flag,Agent,Request\n\
            2026-01-02T03:04:05Z,exec,\"echo \"\"a,b\"\"\",\"[\"\"A\"\",\"\"B\"\"]\",pin,false,\"doe, j\",box,42,\"line1\nline2\",,,\n\
            2026-01-02T03:04:05Z,exec,ls,,pin,true,u,h,7,,,,\n";
        assert_eq!(csv, expected);
    }

    #[test]
    fn cached_key_survives_store_changes_until_reset() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());

        // Another key in the store: the cached key still reads the log.
        store
            .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &STANDARD.encode([9u8; 32]))
            .unwrap();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);

        // After a reset the new key is read, and no entry decrypts.
        ctx.reset_enc_key_cache();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert!(log.entries.is_empty());
        assert!(
            has_warning(&log, "all 3 entries failed decryption"),
            "{:?}",
            log.warnings
        );
    }

    #[test]
    fn malformed_stored_key_fails_closed() {
        let dir = TempDir::new().unwrap();
        for bad in ["***not base64***".to_string(), STANDARD.encode([1u8; 16])] {
            let store = MemKv::new();
            store.set_internal(AUDIT_ENCRYPTION_KEY_KEY, &bad).unwrap();
            let ctx = AuditContext::new();
            let err = ctx.load_in(&store, dir.path()).unwrap_err();
            assert!(
                matches!(&err, AuditError::Keyring(m) if m.contains("invalid encryption key length")),
                "{err}"
            );
            let err = ctx
                .record_in(&store, dir.path(), &entry_at("x", Utc::now()), 10, 0)
                .unwrap_err();
            assert!(matches!(err, AuditError::Keyring(_)), "{err}");
            // The bad key is left alone, and nothing was written.
            assert_eq!(store.get_internal(AUDIT_ENCRYPTION_KEY_KEY).unwrap(), bad);
            assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
        }
    }

    #[test]
    fn key_creation_failure_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let store = FailKv {
            inner: MemKv::new(),
            fail_get: None,
            fail_set: true,
        };
        let err = AuditContext::new()
            .record_in(&store, dir.path(), &entry_at("x", Utc::now()), 10, 0)
            .unwrap_err();
        assert!(
            matches!(&err, AuditError::Keyring(m) if m.contains("failed to store encryption key")),
            "{err}"
        );
        assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
    }

    fn legacy_blob(json: &[u8], key: &[u8; 32]) -> Vec<u8> {
        encrypt_bytes(json, key).unwrap()
    }

    fn store_with_key(key: [u8; 32]) -> MemKv {
        let store = MemKv::new();
        store
            .set_internal(AUDIT_ENCRYPTION_KEY_KEY, &STANDARD.encode(key))
            .unwrap();
        store
    }

    #[test]
    fn legacy_keyring_log_migrates_into_a_verified_file() {
        let dir = TempDir::new().unwrap();
        let key = [3u8; 32];
        let store = store_with_key(key);
        let t = Utc::now();
        let legacy = serde_json::json!({
            "entries": [entry_at("old-1", t - TimeDelta::hours(2)), entry_at("old-2", t - TimeDelta::hours(1))]
        });
        store
            .set_internal_bytes(
                AUDIT_LOG_KEY,
                &legacy_blob(legacy.to_string().as_bytes(), &key),
            )
            .unwrap();

        let ctx = AuditContext::new();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        let cmds: Vec<&str> = log.entries.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(cmds, ["old-1", "old-2"]);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
        assert!(
            store
                .get_internal_bytes(AUDIT_LOG_KEY)
                .unwrap_err()
                .is_not_found()
        );
        let head: ChainHead =
            serde_json::from_slice(&std::fs::read(dir.path().join(CHAIN_HEAD_FILE_NAME)).unwrap())
                .unwrap();
        assert_eq!(head.count, 2);

        // New records extend the migrated chain without warnings.
        ctx.record_in(&store, dir.path(), &entry_at("new", t), 1000, 0)
            .unwrap();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    }

    #[test]
    fn empty_legacy_log_is_dropped_without_a_file() {
        let dir = TempDir::new().unwrap();
        let key = [4u8; 32];
        let store = store_with_key(key);
        store
            .set_internal_bytes(AUDIT_LOG_KEY, &legacy_blob(br#"{"entries":null}"#, &key))
            .unwrap();
        let log = AuditContext::new().load_in(&store, dir.path()).unwrap();
        assert!(log.entries.is_empty());
        assert!(
            store
                .get_internal_bytes(AUDIT_LOG_KEY)
                .unwrap_err()
                .is_not_found()
        );
        assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
    }

    #[test]
    fn unreadable_legacy_log_fails_and_is_kept() {
        let key = [5u8; 32];
        let cases: [(Vec<u8>, &str); 3] = [
            (
                legacy_blob(b"{}", &[6u8; 32]),
                "failed to decrypt old audit log",
            ),
            (vec![1, 2, 3], "encrypted data too short"),
            (
                legacy_blob(b"not json", &key),
                "failed to parse old audit log",
            ),
        ];
        for (blob, want) in cases {
            let dir = TempDir::new().unwrap();
            let store = store_with_key(key);
            store.set_internal_bytes(AUDIT_LOG_KEY, &blob).unwrap();
            let err = AuditContext::new().load_in(&store, dir.path()).unwrap_err();
            assert!(
                matches!(&err, AuditError::Keyring(m) if m.contains(want)),
                "want {want:?}, got {err}"
            );
            assert_eq!(store.get_internal_bytes(AUDIT_LOG_KEY).unwrap(), blob);
            assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
        }
    }

    #[test]
    fn keyring_read_errors_during_migration_fail_closed() {
        for (key, want) in [
            (AUDIT_LOG_KEY, "failed to read old audit log"),
            (
                AUDIT_CHAIN_HEAD_KEY,
                "failed to read chain head from keyring",
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let store = FailKv::failing_get(key);
            let ctx = AuditContext::new();
            let err = ctx.load_in(&store, dir.path()).unwrap_err();
            assert!(
                matches!(&err, AuditError::Keyring(m) if m.contains(want)),
                "want {want:?}, got {err}"
            );
            let err = ctx
                .record_in(&store, dir.path(), &entry_at("x", Utc::now()), 10, 0)
                .unwrap_err();
            assert!(matches!(&err, AuditError::Keyring(m) if m.contains(want)));
            // Clearing never needs to read the keyring.
            ctx.clear_in(&store, dir.path()).unwrap();
        }
    }

    #[test]
    fn migration_that_cannot_save_its_chain_head_fails_and_keeps_the_legacy_log() {
        let dir = TempDir::new().unwrap();
        let key = [8u8; 32];
        let store = store_with_key(key);
        let legacy = serde_json::json!({ "entries": [entry_at("old", Utc::now())] });
        let blob = legacy_blob(legacy.to_string().as_bytes(), &key);
        store.set_internal_bytes(AUDIT_LOG_KEY, &blob).unwrap();
        let ch = dir.path().join(CHAIN_HEAD_FILE_NAME);
        std::fs::create_dir(&ch).unwrap();
        std::fs::write(ch.join("inside"), b"x").unwrap();

        let err = AuditContext::new().load_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(&err, AuditError::Keyring(m) if m.contains("failed to migrate audit log") && m.contains("failed to save chain head")),
            "{err}"
        );
        assert_eq!(store.get_internal_bytes(AUDIT_LOG_KEY).unwrap(), blob);
    }

    /// A migration that fails to save its checkpoint must not leave the
    /// migrated `audit.log` behind: a later load would see the file, skip the
    /// migration, and never write the checkpoint or drop the legacy log.
    #[test]
    fn failed_checkpoint_save_leaves_no_log_and_the_next_load_retries() {
        let dir = TempDir::new().unwrap();
        let key = [9u8; 32];
        let store = store_with_key(key);
        let legacy = serde_json::json!({ "entries": [entry_at("old", Utc::now())] });
        let blob = legacy_blob(legacy.to_string().as_bytes(), &key);
        store.set_internal_bytes(AUDIT_LOG_KEY, &blob).unwrap();
        let ch = dir.path().join(CHAIN_HEAD_FILE_NAME);
        std::fs::create_dir(&ch).unwrap();
        std::fs::write(ch.join("inside"), b"x").unwrap();

        let ctx = AuditContext::new();
        ctx.load_in(&store, dir.path()).unwrap_err();
        assert!(
            !dir.path().join(AUDIT_LOG_FILE_NAME).exists(),
            "a migrated log without its checkpoint was left behind"
        );

        // Once the checkpoint can be written, the next load migrates in full.
        std::fs::remove_dir_all(&ch).unwrap();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        let cmds: Vec<&str> = log.entries.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(cmds, ["old"]);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
        assert!(
            store
                .get_internal_bytes(AUDIT_LOG_KEY)
                .unwrap_err()
                .is_not_found()
        );
    }

    #[test]
    fn malformed_legacy_chain_head_is_rejected() {
        let dir = TempDir::new().unwrap();
        let store = MemKv::new();
        store
            .set_internal(AUDIT_CHAIN_HEAD_KEY, "{not json")
            .unwrap();
        let err = AuditContext::new().load_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(&err, AuditError::Keyring(m) if m.contains("failed to parse chain head from keyring")),
            "{err}"
        );
        assert!(!dir.path().join(CHAIN_HEAD_FILE_NAME).exists());
    }

    #[test]
    fn corrupt_chain_head_file_is_an_error() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        std::fs::write(dir.path().join(CHAIN_HEAD_FILE_NAME), "garbage").unwrap();
        let err = ctx.load_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Json {
                    context: "failed to parse chain head",
                    ..
                }
            ),
            "{err}"
        );

        std::fs::remove_file(dir.path().join(CHAIN_HEAD_FILE_NAME)).unwrap();
        std::fs::create_dir(dir.path().join(CHAIN_HEAD_FILE_NAME)).unwrap();
        let err = ctx.load_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to load chain head",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn inserted_garbage_line_breaks_chain_and_count() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let mut lines = log_lines(dir.path());
        lines.insert(1, "!!! not base64 !!!".to_string());
        write_lines(dir.path(), &lines);

        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        assert!(
            has_warning(&log, "line 2: base64 decode failed"),
            "{:?}",
            log.warnings
        );
        assert!(
            has_warning(&log, "line 3: chain break detected"),
            "{:?}",
            log.warnings
        );
        assert!(
            has_warning(&log, "appended entries detected: expected 3, found 4"),
            "{:?}",
            log.warnings
        );
    }

    #[test]
    fn replaced_line_that_fails_decryption_is_reported() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let mut lines = log_lines(dir.path());
        lines[1] = STANDARD.encode([0u8; 5]);
        write_lines(dir.path(), &lines);

        let log = ctx.load_in(&store, dir.path()).unwrap();
        let cmds: Vec<&str> = log.entries.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(cmds, ["cmd-0", "cmd-2"]);
        assert!(
            has_warning(&log, "1 entries failed decryption (possible tampering)"),
            "{:?}",
            log.warnings
        );
        assert!(
            has_warning(&log, "line 3: chain break detected"),
            "{:?}",
            log.warnings
        );
    }

    #[test]
    fn decryptable_non_entry_line_is_reported() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let key = stored_key(&store);
        let mut lines = log_lines(dir.path());
        lines[2] = STANDARD.encode(encrypt_bytes(b"[1,2,3]", &key).unwrap());
        write_lines(dir.path(), &lines);

        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 2);
        assert!(
            has_warning(&log, "line 3: JSON parse failed"),
            "{:?}",
            log.warnings
        );
        assert!(
            has_warning(&log, "chain head HMAC mismatch"),
            "{:?}",
            log.warnings
        );
    }

    #[test]
    fn swapped_lines_break_the_chain() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let mut lines = log_lines(dir.path());
        lines.swap(0, 1);
        write_lines(dir.path(), &lines);

        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        for n in 1..=3 {
            assert!(
                has_warning(&log, &format!("line {n}: chain break detected")),
                "line {n}: {:?}",
                log.warnings
            );
        }
        let w = log
            .warnings
            .iter()
            .find(|w| w.starts_with("line 1:"))
            .unwrap();
        assert!(w.contains("expected prev_hmac 00000000..."), "{w}");
    }

    #[test]
    fn re_signed_last_entry_is_caught_by_the_chain_head() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let key = stored_key(&store);
        let hmac_key = derive_hmac_key(&key);
        let mut lines = log_lines(dir.path());
        // A forged last entry that chains correctly onto line 2.
        let forged = StoredEntry {
            entry: entry_at("forged", Utc::now()),
            prev_hmac: compute_line_hmac(&hmac_key, lines[1].as_bytes()),
        };
        lines[2] = String::from_utf8(encrypt_entry(&forged, &key).unwrap()).unwrap();
        write_lines(dir.path(), &lines);

        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries[2].command, "forged");
        assert_eq!(
            log.warnings,
            ["chain head HMAC mismatch (possible tampering of last entry)"]
        );
    }

    #[test]
    fn crlf_and_blank_lines_are_tolerated() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let lines = log_lines(dir.path());
        let text = format!("\n{}\r\n\r\n", lines.join("\r\n\n"));
        std::fs::write(dir.path().join(AUDIT_LOG_FILE_NAME), text).unwrap();

        let log = ctx.load_in(&store, dir.path()).unwrap();
        assert_eq!(log.entries.len(), 3);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    }

    #[test]
    fn oversized_line_is_rejected() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        let mut lines = log_lines(dir.path());
        lines.push("A".repeat(MAX_LINE_BYTES + 1));
        write_lines(dir.path(), &lines);

        let err = ctx.load_in(&store, dir.path()).unwrap_err();
        match err {
            AuditError::Io { context, source } => {
                assert_eq!(context, "failed to read audit log");
                assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
                assert!(source.to_string().contains("exceeds maximum length"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn audit_log_path_that_is_a_directory_is_an_io_error() {
        let dir = TempDir::new().unwrap();
        let store = MemKv::new();
        let ctx = AuditContext::new();
        std::fs::create_dir(dir.path().join(AUDIT_LOG_FILE_NAME)).unwrap();

        let err = ctx.load_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to read audit log" | "failed to open audit log",
                    ..
                }
            ),
            "{err}"
        );
        let err = ctx
            .record_in(&store, dir.path(), &entry_at("x", Utc::now()), 10, 0)
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to open audit log",
                    ..
                }
            ),
            "{err}"
        );
        let err = ctx.clear_in(&store, dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to remove audit log",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn lock_path_that_is_a_directory_blocks_recording() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join(LOCK_FILE_NAME)).unwrap();
        let err = AuditContext::new()
            .record_in(&MemKv::new(), dir.path(), &entry_at("x", Utc::now()), 10, 0)
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to open audit lock",
                    ..
                }
            ),
            "{err}"
        );
        assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
    }

    #[cfg(unix)]
    #[test]
    fn audit_dir_that_is_a_file_is_an_error() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        let ctx = AuditContext::new();
        let err = ctx.load_in(&MemKv::new(), &file).unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to open audit lock",
                    ..
                }
            ),
            "{err}"
        );
        let err = ctx
            .record_in(&MemKv::new(), &file, &entry_at("x", Utc::now()), 10, 0)
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditError::Io {
                    context: "failed to create audit log directory",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn compaction_applies_age_retention() {
        let dir = TempDir::new().unwrap();
        let store = MemKv::new();
        let ctx = AuditContext::new();
        let old = Utc::now() - TimeDelta::days(400);
        for i in 0..2 {
            ctx.record_in(
                &store,
                dir.path(),
                &entry_at(&format!("old-{i}"), old),
                1,
                30,
            )
            .unwrap();
        }
        // head.count (2) >= 2 * max_entries: compaction drops both expired entries.
        ctx.record_in(&store, dir.path(), &entry_at("fresh", Utc::now()), 1, 30)
            .unwrap();
        let log = ctx.load_in(&store, dir.path()).unwrap();
        let cmds: Vec<&str> = log.entries.iter().map(|e| e.command.as_str()).collect();
        assert_eq!(cmds, ["fresh"]);
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
    }

    #[test]
    fn clear_works_when_keyring_reads_are_denied() {
        let dir = TempDir::new().unwrap();
        let (store, ctx) = three_entry_log(dir.path());
        drop(store);
        let denied = UnreadableKv(MemKv::new());
        denied.set_internal(AUDIT_LOG_KEY, "legacy").unwrap();
        ctx.clear_in(&denied, dir.path()).unwrap();
        assert!(!dir.path().join(AUDIT_LOG_FILE_NAME).exists());
        assert!(!dir.path().join(CHAIN_HEAD_FILE_NAME).exists());
        assert!(
            denied
                .0
                .get_internal(AUDIT_LOG_KEY)
                .unwrap_err()
                .is_not_found()
        );
    }

    #[cfg(unix)]
    mod syslog_copy {
        use std::os::unix::net::UnixDatagram;
        use std::time::{Duration, Instant};

        use super::*;

        const SYSLOG: AuditConfig = AuditConfig {
            enabled: true,
            max_entries: 1000,
            retention_days: 0,
            copy: AuditCopy::Syslog,
        };

        /// A socket standing in for the system logger, and a context that
        /// sends to it.
        fn logger(dir: &Path) -> (UnixDatagram, AuditContext) {
            let path = dir.join("log.sock");
            let sock = UnixDatagram::bind(&path).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            (sock, AuditContext::with_syslog_socket(path))
        }

        fn receive(sock: &UnixDatagram) -> String {
            let mut buf = vec![0u8; 16 * 1024];
            let n = sock.recv(&mut buf).unwrap();
            String::from_utf8(buf[..n].to_vec()).unwrap()
        }

        /// Splits a received line into its header and its JSON fields.
        fn parse(line: &str) -> (&str, serde_json::Value) {
            let (header, json) = line.split_once(": ").unwrap();
            (header, serde_json::from_str(json).unwrap())
        }

        #[test]
        fn a_copy_names_the_agent_that_acted() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            let mut entry = entry_at("GET api.example.com:443/", Utc::now());
            entry.agent = Some(AgentAccess {
                principal: "spiffe://x.nokey.internal/agent/one".into(),
                ..AgentAccess::default()
            });
            ctx.record_with(&MemKv::new(), &dir.path().join("audit"), &entry, &SYSLOG)
                .unwrap();
            let line = receive(&sock);
            assert_eq!(
                parse(&line).1["agent"],
                "spiffe://x.nokey.internal/agent/one"
            );
        }

        #[test]
        fn each_entry_is_copied_with_its_place_in_the_chain() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            let store = MemKv::new();
            let log_dir = dir.path().join("audit");

            for i in 1..=2 {
                let entry = entry_at(&format!("cmd-{i}"), Utc::now());
                ctx.record_with(&store, &log_dir, &entry, &SYSLOG).unwrap();

                let line = receive(&sock);
                let (header, copy) = parse(&line);
                assert!(header.starts_with("<85>"), "{line}");
                assert!(
                    header.ends_with(&format!(" nokey[{}]", std::process::id())),
                    "{line}"
                );
                let head = load_chain_head(&log_dir.join(CHAIN_HEAD_FILE_NAME)).unwrap();
                assert_eq!(copy["seq"], i);
                assert_eq!(copy["hmac"], head.hmac);
                assert_eq!(
                    copy["timestamp"],
                    serde_json::to_value(entry.timestamp).unwrap()
                );
                assert_eq!(copy["operation"], "exec");
                assert_eq!(copy["success"], true);
                assert_eq!(copy["secret_names"], serde_json::json!(["K"]));
                assert!(copy.get("flag").is_none(), "{line}");
            }
            assert_eq!(ctx.load_in(&store, &log_dir).unwrap().entries.len(), 2);
        }

        #[test]
        fn copy_leaves_out_free_text_and_cannot_forge_a_line() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            let mut entry = AuditEntry::new(
                "exec:policy_deny\n<85>forged",
                "curl -H 'Authorization: Bearer hunter2'",
                "pin",
                vec!["API_KEY".to_string()],
                false,
                "refused: hunter2",
            );
            entry.user = "eve\nroot".to_string();
            ctx.record_with(&MemKv::new(), dir.path(), &entry, &SYSLOG)
                .unwrap();

            let line = receive(&sock);
            assert!(!line.contains("hunter2"), "{line}");
            assert!(!line.contains("curl"), "{line}");
            assert!(!line.contains('\n'), "{line}");
            let (_, copy) = parse(&line);
            assert_eq!(copy["user"], "eve\nroot");
            assert!(copy.get("command").is_none() && copy.get("error").is_none());
        }

        #[test]
        fn refused_request_is_copied_with_its_flag_as_a_warning() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            let mut entry = entry_at("curl", Utc::now());
            entry.operation = "exec:policy_deny".to_string();
            entry.success = false;
            ctx.record_with(&MemKv::new(), dir.path(), &entry, &SYSLOG)
                .unwrap();

            let line = receive(&sock);
            let (header, copy) = parse(&line);
            assert!(header.starts_with("<84>"), "{line}");
            assert_eq!(copy["flag"], "policy_denied");
            assert_eq!(copy["success"], false);
        }

        #[test]
        fn long_name_list_is_replaced_by_its_count() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            let mut entry = entry_at("env", Utc::now());
            entry.secret_names = (0..100).map(|i| format!("SECRET_{i:0>120}")).collect();
            ctx.record_with(&MemKv::new(), dir.path(), &entry, &SYSLOG)
                .unwrap();

            let line = receive(&sock);
            assert!(line.len() < 2048, "{} bytes", line.len());
            let (_, copy) = parse(&line);
            assert_eq!(copy["secret_names"], serde_json::json!(["100 names"]));
            assert_eq!(copy["seq"], 1);
        }

        #[test]
        fn failed_copy_is_an_error_and_the_entry_is_still_logged() {
            let dir = TempDir::new().unwrap();
            let ctx = AuditContext::with_syslog_socket(dir.path().join("no-logger.sock"));
            let store = MemKv::new();
            assert!(ctx.check_copy(AuditCopy::Syslog).is_err());

            let err = ctx
                .record_with(&store, dir.path(), &entry_at("x", Utc::now()), &SYSLOG)
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    AuditError::Copy {
                        destination: "syslog",
                        ..
                    }
                ),
                "{err}"
            );
            assert_eq!(ctx.load_in(&store, dir.path()).unwrap().entries.len(), 1);
        }

        #[test]
        fn no_copy_is_sent_unless_configured() {
            let dir = TempDir::new().unwrap();
            let (sock, ctx) = logger(dir.path());
            sock.set_nonblocking(true).unwrap();
            let off = AuditConfig {
                copy: AuditCopy::None,
                ..SYSLOG
            };
            ctx.record_with(&MemKv::new(), dir.path(), &entry_at("x", Utc::now()), &off)
                .unwrap();
            ctx.record_in(&MemKv::new(), dir.path(), &entry_at("y", Utc::now()), 10, 0)
                .unwrap();
            assert!(sock.recv(&mut [0u8; 16]).is_err());
            assert!(ctx.check_copy(AuditCopy::None).is_ok());
            assert!(ctx.check_copy(AuditCopy::Syslog).is_ok());
        }

        /// Reads the copies back from the real log: macOS accepts messages on
        /// its syslog socket and drops them, so a send that works proves nothing.
        #[cfg(target_os = "macos")]
        #[test]
        fn copies_reach_the_macos_system_log_whole() {
            let marker = format!(
                "NOKEY_TEST_{}_{}",
                std::process::id(),
                Utc::now().timestamp_micros()
            );
            let mut short = entry_at("x", Utc::now());
            short.secret_names = vec![format!("{marker}_SHORT")];
            // Exactly as long as a message gets.
            let mut long = entry_at("x", Utc::now());
            long.secret_names = vec![format!("{marker}_LONG_")];
            let sent = syslog::message(&long, &ChainHead::default()).unwrap();
            let room = syslog::MAX_MESSAGE_BYTES - sent.json.len();
            long.secret_names[0].push_str(&"x".repeat(room));

            let ctx = AuditContext::default();
            for entry in [&short, &long] {
                ctx.send_copy(AuditCopy::Syslog, entry, &ChainHead::default())
                    .unwrap();
            }

            // `log` logs its own arguments, so look only at this process.
            let predicate = format!(
                "processIdentifier == {} AND eventMessage CONTAINS \"{marker}\"",
                std::process::id()
            );
            let end = Instant::now() + Duration::from_secs(60);
            let found = loop {
                let out = std::process::Command::new("/usr/bin/log")
                    .args(["show", "--last", "2m", "--style", "ndjson"])
                    .args(["--predicate", &predicate])
                    .output()
                    .unwrap();
                assert!(out.status.success(), "log show: {out:?}");
                let found: Vec<serde_json::Value> = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                    .filter_map(|event| {
                        event["eventMessage"]
                            .as_str()
                            .map(|msg| serde_json::from_str(msg).expect(msg))
                    })
                    .collect();
                if found.len() >= 2 || Instant::now() > end {
                    break found;
                }
                std::thread::sleep(Duration::from_millis(500));
            };
            let names: Vec<_> = found.iter().map(|copy| &copy["secret_names"]).collect();
            assert_eq!(
                names,
                [
                    &serde_json::json!(short.secret_names),
                    &serde_json::json!(long.secret_names)
                ]
            );
        }

        /// A logger that has stopped reading must not hold the command up.
        #[test]
        fn stalled_logger_fails_the_copy_within_the_timeout() {
            let dir = TempDir::new().unwrap();
            let (_sock, ctx) = logger(dir.path());
            let entry = entry_at("x", Utc::now());
            let head = ChainHead::default();
            // Nothing reads the socket, so its queue fills up.
            let failed = (0..100_000).any(|_| {
                let start = Instant::now();
                let res = ctx.send_copy(AuditCopy::Syslog, &entry, &head);
                assert!(start.elapsed() < Duration::from_secs(2), "send blocked");
                res.is_err()
            });
            assert!(failed, "the queue never filled");
        }
    }

    #[test]
    fn trunc_hex_keeps_short_values() {
        assert_eq!(trunc_hex("abc"), "abc");
        assert_eq!(trunc_hex("0123456789"), "01234567");
    }
}
