//! The keyring record of which `policies.yaml` a person approved.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::agent::Agent;
use crate::error::StoreError;
use crate::policy::{self, PolicyError};
use crate::trust::InternalKvStore;

/// Reserved keyring key holding the [`ApprovalRecord`].
pub const RECORD_KEY: &str = "__nokey_policy_approval_v2__";

/// Key that releases up to v0.13 use: a bare SHA-256 of `policies.yaml`.
///
/// It is never honoured here. Each approval overwrites it with [`RETIRED`],
/// because older releases can still read the keyring and would go on applying
/// whatever policy it names.
pub const LEGACY_DIGEST_KEY: &str = "__nokey_policy_digest__";

/// Value written to [`LEGACY_DIGEST_KEY`]. It is not a SHA-256, so an older
/// release finds no file that matches it.
pub const RETIRED: &str = "superseded-by-v2";

const SCHEMA_VERSION: u32 = 2;

/// What was approved, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    version: u32,
    /// Lowercase hex SHA-256 of the approved file.
    pub digest: String,
    /// RFC 3339 time of the approval, in UTC.
    pub approved_at: String,
}

/// State of the approval in the keyring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// Nothing was ever approved, or running without a policy was approved.
    None,
    /// Only an older release's approval exists, or a record that nokey cannot
    /// show it wrote. It is not honoured.
    Superseded,
    Approved(ApprovalRecord),
}

impl Approval {
    /// Returns the digest to hand to [`policy::load_approved`].
    ///
    /// For [`Self::Superseded`] this is a value no file matches, so an existing
    /// policy needs approving again and a deleted one is reported as removed
    /// instead of silently lifting its rules.
    #[must_use]
    pub fn digest(&self) -> &str {
        match self {
            Self::None => "",
            Self::Superseded => RETIRED,
            Self::Approved(rec) => &rec.digest,
        }
    }
}

#[derive(Deserialize)]
struct VersionOnly {
    version: u32,
}

/// Reads the approval state. An unreadable, malformed or newer record is an
/// error, never "nothing approved".
pub fn load(store: &dyn InternalKvStore) -> Result<Approval, StoreError> {
    let raw = match store.get_internal(RECORD_KEY) {
        Ok(raw) => raw,
        // Not "none": a missing policies.yaml must still count as removed.
        Err(err) if err.is_untrusted() => return Ok(Approval::Superseded),
        Err(err) if err.is_not_found() => {
            return match store.get_internal(LEGACY_DIGEST_KEY) {
                Ok(_) => Ok(Approval::Superseded),
                Err(err) if err.is_not_found() => Ok(Approval::None),
                Err(err) => Err(err),
            };
        }
        Err(err) => return Err(err),
    };

    let malformed = |e: serde_json::Error| {
        StoreError::Backend(format!("the policy approval record is malformed: {e}"))
    };
    let VersionOnly { version } = serde_json::from_str(&raw).map_err(malformed)?;
    if version != SCHEMA_VERSION {
        return Err(StoreError::Backend(format!(
            "the policy was approved by a different nokey version (record version {version}, this one reads {SCHEMA_VERSION}); update nokey"
        )));
    }
    let rec: ApprovalRecord = serde_json::from_str(&raw).map_err(malformed)?;
    if rec.digest.len() != 64 || !rec.digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StoreError::Backend(
            "the policy approval record is malformed: digest is not a SHA-256".to_string(),
        ));
    }
    Ok(Approval::Approved(rec))
}

/// Records `digest` as approved at `now`, retiring any older release's approval first.
pub fn store(
    store: &dyn InternalKvStore,
    digest: &str,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    retire_legacy(store)?;
    let rec = ApprovalRecord {
        version: SCHEMA_VERSION,
        digest: digest.to_string(),
        approved_at: now.to_rfc3339_opts(SecondsFormat::Secs, true),
    };
    let raw = serde_json::to_string(&rec)
        .map_err(|e| StoreError::Backend(format!("encode the policy approval record: {e}")))?;
    store.set_internal(RECORD_KEY, &raw)
}

/// Makes an approval written by an older release match no file.
pub fn retire_legacy(store: &dyn InternalKvStore) -> Result<(), StoreError> {
    match store.get_internal(LEGACY_DIGEST_KEY) {
        Ok(v) if v == RETIRED => return Ok(()),
        Ok(_) => {}
        Err(err) if err.is_not_found() => {}
        Err(err) => return Err(err),
    }
    store.set_internal(LEGACY_DIGEST_KEY, RETIRED)
}

/// Records that running without a policy was approved.
pub fn clear(store: &dyn InternalKvStore) -> Result<(), StoreError> {
    // The current record goes last: if the first delete fails, it still says
    // that a policy is in force.
    for key in [LEGACY_DIGEST_KEY, RECORD_KEY] {
        match store.delete_internal(key) {
            Ok(()) => {}
            Err(err) if err.is_not_found() => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Path of the copy of the last approved policy, kept to show what changed.
#[must_use]
pub fn copy_path(config_dir: &Path) -> PathBuf {
    config_dir.join("policies.approved.yaml")
}

/// Saves `data` as the last approved policy.
pub fn save_copy(config_dir: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(config_dir)?;
    tmp.write_all(data)?;
    tmp.persist(copy_path(config_dir)).map_err(|e| e.error)?;
    Ok(())
}

/// Returns the last approved policy text, if the copy is really what `approval`
/// records. Any program can edit the copy, so a mismatch means there is none.
#[must_use]
pub fn load_copy(config_dir: &Path, approval: &Approval) -> Option<String> {
    let Approval::Approved(rec) = approval else {
        return None;
    };
    let data = std::fs::read(copy_path(config_dir)).ok()?;
    if policy::digest(&data) != rec.digest {
        return None;
    }
    String::from_utf8(data).ok()
}

/// Returns the agents of the last approved policy, which `policies.yaml` may
/// have moved on from. Empty if no approved text is at hand.
pub fn agents(config_dir: &Path, approval: &Approval) -> Result<Vec<Agent>, PolicyError> {
    let Approval::Approved(rec) = approval else {
        return Ok(Vec::new());
    };
    let text = match std::fs::read(policy::path(config_dir)) {
        Ok(data) if policy::digest(&data) == rec.digest => data,
        _ => match load_copy(config_dir, approval) {
            Some(text) => text.into_bytes(),
            None => return Ok(Vec::new()),
        },
    };
    policy::parse(&text)?.agents()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::{store as record, *};

    #[derive(Default)]
    struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

    impl InternalKvStore for MemKv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            let removed = self.0.lock().unwrap().remove(key);
            removed
                .map(|_| ())
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }

        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            let map = self.0.lock().unwrap();
            map.get(key)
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

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_798_000_000, 0).unwrap()
    }

    #[test]
    fn round_trip_retires_the_legacy_digest() {
        let kv = MemKv::default();
        assert_eq!(load(&kv).unwrap(), Approval::None);

        let digest = policy::digest(b"x");
        kv.set_internal(LEGACY_DIGEST_KEY, &digest).unwrap();
        assert_eq!(load(&kv).unwrap(), Approval::Superseded);

        record(&kv, &digest, now()).unwrap();
        let got = load(&kv).unwrap();
        assert_eq!(got.digest(), digest);
        let Approval::Approved(rec) = got else {
            panic!("not approved");
        };
        assert_eq!(rec.approved_at, "2026-12-23T04:26:40Z");
        assert_eq!(kv.get_internal(LEGACY_DIGEST_KEY).unwrap(), RETIRED);

        clear(&kv).unwrap();
        assert_eq!(load(&kv).unwrap(), Approval::None);
        clear(&kv).unwrap();
    }

    #[test]
    fn a_superseded_approval_approves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = b"approval: never\n";
        let kv = MemKv::default();
        kv.set_internal(LEGACY_DIGEST_KEY, &policy::digest(yaml))
            .unwrap();
        let digest = load(&kv).unwrap().digest().to_string();

        std::fs::write(policy::path(dir.path()), yaml).unwrap();
        assert!(matches!(
            policy::load_approved(dir.path(), &digest),
            Err(policy::PolicyError::NotApproved { removed: false, .. })
        ));
        std::fs::remove_file(policy::path(dir.path())).unwrap();
        assert!(matches!(
            policy::load_approved(dir.path(), &digest),
            Err(policy::PolicyError::NotApproved { removed: true, .. })
        ));
    }

    #[test]
    fn an_untrusted_record_approves_nothing() {
        struct Untrusted;
        impl InternalKvStore for Untrusted {
            fn delete_internal(&self, _: &str) -> Result<(), StoreError> {
                Ok(())
            }
            fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
                Err(StoreError::Untrusted(key.to_string()))
            }
            fn set_internal_bytes(&self, _: &str, _: &[u8]) -> Result<(), StoreError> {
                Ok(())
            }
        }
        assert_eq!(load(&Untrusted).unwrap(), Approval::Superseded);
        assert_eq!(crate::floor::load(&Untrusted).unwrap(), None);
        assert_eq!(crate::remote::approved(&Untrusted).unwrap(), None);
    }

    #[test]
    fn bad_records_are_errors() {
        let kv = MemKv::default();
        let digest = policy::digest(b"x");
        for (raw, want) in [
            (String::new(), "malformed"),
            ("{}".to_string(), "malformed"),
            (
                format!(r#"{{"version":3,"digest":"{digest}","approved_at":"t","new":1}}"#),
                "different nokey version",
            ),
            (
                format!(r#"{{"version":2,"digest":"{digest}","approved_at":"t","new":1}}"#),
                "malformed",
            ),
            (
                r#"{"version":2,"digest":"","approved_at":"t"}"#.to_string(),
                "not a SHA-256",
            ),
        ] {
            kv.set_internal(RECORD_KEY, &raw).unwrap();
            let err = load(&kv).unwrap_err().to_string();
            assert!(err.contains(want), "{raw}: {err}");
        }
    }

    #[test]
    fn copy_counts_only_when_it_matches_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let kv = MemKv::default();
        save_copy(dir.path(), b"approval: never\n").unwrap();
        assert_eq!(load_copy(dir.path(), &Approval::None), None);

        record(&kv, &policy::digest(b"approval: never\n"), now()).unwrap();
        let approval = load(&kv).unwrap();
        assert_eq!(
            load_copy(dir.path(), &approval).as_deref(),
            Some("approval: never\n")
        );

        save_copy(dir.path(), b"approval: always\n").unwrap();
        assert_eq!(load_copy(dir.path(), &approval), None);
    }
}
