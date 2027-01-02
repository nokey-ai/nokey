//! One log per agent, so that no agent can push another's history, or yours,
//! out of a log.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{SecondsFormat, TimeDelta, Utc};

use super::{
    AUDIT_ENCRYPTION_KEY_KEY, AUDIT_LOG_FILE_NAME, AuditConfig, AuditContext, AuditEntry,
    AuditError, AuditLog, CHAIN_HEAD_FILE_NAME, ChainHead, MAX_LINE_BYTES, compact_file,
    compute_line_hmac, derive_hmac_key, load_chain_head, lock_audit_dir, read_and_verify_file,
    save_chain_head,
};
use crate::error::StoreError;
use crate::trust::InternalKvStore;

/// Most entries an agent's log holds. Nothing is dropped to make room: the
/// agent is denied until a person archives the log.
pub const MAX_AGENT_ENTRIES: usize = 100_000;

/// Refuses every access. An [`AgentLog`] has its key from the start, so that
/// writing an entry never reads the keyring and never raises a prompt.
struct NoKeyring;

impl InternalKvStore for NoKeyring {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        Err(StoreError::NotFound(key.to_string()))
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        // `NotFound` for the audit key would make the caller create one.
        if key == AUDIT_ENCRYPTION_KEY_KEY {
            return Err(StoreError::Backend("no keyring here".to_string()));
        }
        Err(StoreError::NotFound(key.to_string()))
    }

    fn set_internal_bytes(&self, _: &str, _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Backend("no keyring here".to_string()))
    }
}

/// The log of one agent, in a directory of its own.
pub struct AgentLog {
    dir: PathBuf,
    ctx: AuditContext,
    cfg: AuditConfig,
    max_entries: usize,
    append: Mutex<()>,
}

/// Returns the directory with the log of agent `id`.
#[must_use]
pub fn agent_log_dir(config_dir: &Path, id: &str) -> PathBuf {
    config_dir.join("agent-state").join(id)
}

impl AgentLog {
    /// Opens the log in `dir`. This reads the audit key from `store`, and is the
    /// only call that does.
    pub fn open(
        store: &dyn InternalKvStore,
        dir: &Path,
        cfg: &AuditConfig,
        max_entries: usize,
    ) -> Result<Self, AuditError> {
        let ctx = AuditContext::new();
        ctx.get_or_create_encryption_key(store)
            .map_err(|e| AuditError::Keyring(format!("failed to get encryption key: {e}")))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            ctx,
            cfg: cfg.clone(),
            max_entries,
            append: Mutex::new(()),
        })
    }

    /// Gets the log ready for a broker: completes an append that a crash cut
    /// short and drops entries past the retention time. A log that was damaged
    /// or changed is an error.
    pub fn prepare(&self) -> Result<(), AuditError> {
        self.repair_head()?;
        let log = self.load()?;
        if let Some(warning) = log.warnings.first() {
            return Err(AuditError::Crypto(format!("damaged or changed: {warning}")));
        }
        let days = self.cfg.retention_days;
        let cutoff = TimeDelta::try_days(days).and_then(|age| Utc::now().checked_sub_signed(age));
        if days > 0
            && let (Some(cutoff), Some(first)) = (cutoff, log.entries.first())
            && first.timestamp <= cutoff
        {
            let key = self.key()?;
            let _lock = lock_audit_dir(&self.dir)?;
            compact_file(
                &self.dir.join(AUDIT_LOG_FILE_NAME),
                &self.dir.join(CHAIN_HEAD_FILE_NAME),
                &key,
                &derive_hmac_key(&key),
                i64::MAX,
                days,
            )?;
        }
        Ok(())
    }

    fn key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, AuditError> {
        self.ctx
            .get_or_create_encryption_key(&NoKeyring)
            .map_err(AuditError::Keyring)
    }

    /// An entry is appended before the chain head is saved. If nokey died in
    /// between, the log has exactly one entry more than the head counts, and
    /// everything else checks out.
    fn repair_head(&self) -> Result<(), AuditError> {
        let key = self.key()?;
        let hmac_key = derive_hmac_key(&key);
        let _lock = lock_audit_dir(&self.dir)?;
        let path = self.dir.join(AUDIT_LOG_FILE_NAME);
        let head_path = self.dir.join(CHAIN_HEAD_FILE_NAME);
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(AuditError::Io {
                    context: "failed to read audit log",
                    source: e,
                });
            }
        };
        let head = load_chain_head(&head_path)?;
        let lines: Vec<&[u8]> = data
            .split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .collect();
        if !data.ends_with(b"\n") || lines.len() != head.count + 1 {
            return Ok(());
        }
        let known =
            head.count == 0 || compute_line_hmac(&hmac_key, lines[head.count - 1]) == head.hmac;
        let repaired = ChainHead {
            hmac: compute_line_hmac(&hmac_key, lines[head.count]),
            count: lines.len(),
        };
        if known
            && read_and_verify_file(&path, &key, &hmac_key, &repaired)?
                .warnings
                .is_empty()
        {
            save_chain_head(&head_path, &repaired)?;
        }
        Ok(())
    }

    /// Appends `entry`. The caller must deny the access it describes if this
    /// fails, except with [`AuditError::Copy`], when the entry is in the log.
    pub fn record(&self, entry: &AuditEntry) -> Result<(), AuditError> {
        let _guard = self.append.lock().unwrap_or_else(|e| e.into_inner());
        let count = load_chain_head(&self.dir.join(CHAIN_HEAD_FILE_NAME))?.count;
        if count >= self.max_entries {
            return Err(AuditError::Full);
        }
        // Far below the longest line that can be read back, which encryption
        // and encoding make longer than the entry.
        if serde_json::to_vec(entry).map_or(true, |json| json.len() > MAX_LINE_BYTES / 2) {
            return Err(AuditError::Crypto("the entry is too long".to_string()));
        }
        let path = self.dir.join(AUDIT_LOG_FILE_NAME);
        let before = std::fs::metadata(&path).map_or(0, |meta| meta.len());
        let head = match self.ctx.append(&NoKeyring, &self.dir, entry, 0, 0) {
            Ok(head) => head,
            Err(e) => {
                self.undo_append(&path, before, count);
                return Err(e);
            }
        };
        self.ctx.send_copy(self.cfg.copy, entry, &head)
    }

    /// Removes what a failed append left behind, for example on a full disk.
    /// The next entry would otherwise not follow on from the last one.
    fn undo_append(&self, path: &Path, before: u64, count: usize) {
        let head = load_chain_head(&self.dir.join(CHAIN_HEAD_FILE_NAME));
        if head.is_ok_and(|head| head.count == count)
            && let Ok(file) = std::fs::OpenOptions::new().write(true).open(path)
            && file.metadata().is_ok_and(|meta| meta.len() > before)
        {
            let _ = file.set_len(before);
        }
    }

    pub fn load(&self) -> Result<AuditLog, AuditError> {
        self.ctx.load_in(&NoKeyring, &self.dir)
    }

    /// Moves the log into a new directory beside it and returns that. The
    /// next entry starts an empty log.
    pub fn archive(&self) -> Result<PathBuf, AuditError> {
        let io = |source| AuditError::Io {
            context: "failed to archive the log",
            source,
        };
        let _lock = lock_audit_dir(&self.dir)?;
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let dest = self.dir.join(format!("archive-{}", now.replace(':', "")));
        std::fs::create_dir(&dest).map_err(io)?;
        for name in [AUDIT_LOG_FILE_NAME, CHAIN_HEAD_FILE_NAME] {
            match std::fs::rename(self.dir.join(name), dest.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(e)),
            }
        }
        Ok(dest)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[derive(Default)]
    struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

    impl InternalKvStore for MemKv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            let map = self.0.lock().unwrap();
            map.get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }
        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            self.0.lock().unwrap().insert(key.into(), value.to_vec());
            Ok(())
        }
    }

    fn open(kv: &MemKv, dir: &Path, max: usize) -> AgentLog {
        let cfg = AuditConfig {
            enabled: true,
            retention_days: 90,
            ..AuditConfig::default()
        };
        AgentLog::open(kv, dir, &cfg, max).unwrap()
    }

    fn entry(command: &str) -> AuditEntry {
        AuditEntry::new("agent:use", command, "agent", vec!["K".into()], true, "")
    }

    #[test]
    fn a_full_log_refuses_and_an_archived_one_starts_again() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 2);
        log.prepare().unwrap();
        log.record(&entry("a")).unwrap();
        log.record(&entry("b")).unwrap();
        assert!(matches!(log.record(&entry("c")), Err(AuditError::Full)));
        assert_eq!(log.load().unwrap().entries.len(), 2);

        let archived = log.archive().unwrap();
        log.record(&entry("c")).unwrap();
        assert_eq!(log.load().unwrap().entries.len(), 1);
        let old = open(&kv, &archived, 2).load().unwrap();
        assert_eq!((old.entries.len(), old.warnings.len()), (2, 0));
    }

    #[test]
    fn an_entry_too_long_to_read_back_is_refused() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 9);
        log.record(&entry(&"x".repeat(MAX_LINE_BYTES))).unwrap_err();
        log.record(&entry("a")).unwrap();
        assert_eq!(log.load().unwrap().entries.len(), 1);
    }

    #[test]
    fn a_failed_append_leaves_nothing_behind() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 9);
        log.record(&entry("a")).unwrap();
        let path = dir.path().join(AUDIT_LOG_FILE_NAME);
        let before = std::fs::read(&path).unwrap();
        // As if the head could not be saved after the line was written.
        std::fs::write(&path, [&before[..], b"half a line"].concat()).unwrap();
        log.undo_append(&path, before.len() as u64, 1);
        log.record(&entry("b")).unwrap();
        log.prepare().unwrap();
        assert_eq!(log.load().unwrap().entries.len(), 2);
    }

    #[test]
    fn repairs_one_unfinished_append_and_nothing_else() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 100);
        let head = dir.path().join(CHAIN_HEAD_FILE_NAME);
        log.record(&entry("a")).unwrap();
        let after_one = std::fs::read(&head).unwrap();
        log.record(&entry("b")).unwrap();
        std::fs::write(&head, &after_one).unwrap();
        log.prepare().unwrap();
        assert!(log.load().unwrap().warnings.is_empty());

        log.record(&entry("c")).unwrap();
        std::fs::write(&head, &after_one).unwrap();
        let err = log.prepare().unwrap_err().to_string();
        assert!(err.contains("appended entries"), "{err}");
    }

    #[test]
    fn a_shortened_log_is_reported() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 100);
        log.record(&entry("a")).unwrap();
        log.record(&entry("b")).unwrap();
        let path = dir.path().join(AUDIT_LOG_FILE_NAME);
        let data = std::fs::read(&path).unwrap();
        let first = data.iter().position(|b| *b == b'\n').unwrap() + 1;
        std::fs::write(&path, &data[..first]).unwrap();
        let err = log.prepare().unwrap_err().to_string();
        assert!(err.contains("truncation"), "{err}");
    }

    #[test]
    fn prepare_drops_old_entries() {
        let (kv, dir) = (MemKv::default(), tempfile::tempdir().unwrap());
        let log = open(&kv, dir.path(), 100);
        let mut old = entry("old");
        old.timestamp -= TimeDelta::days(91);
        log.record(&old).unwrap();
        log.record(&entry("new")).unwrap();
        log.prepare().unwrap();
        let log = log.load().unwrap();
        assert!(log.warnings.is_empty());
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0].command, "new");
    }
}
