//! The approved floor for the security settings in `config.yaml`.
//!
//! `config.yaml` is a file any program running as the user can rewrite, so an
//! edit to it must not be able to switch off audit logging, wipe the audit
//! history, lengthen the PIN session or widen MCP approvals. `nokey config
//! approve` records the settings the person at the machine approved under
//! [`FLOOR_KEY`] in the keyring. At load, each covered setting takes whichever
//! of the file and the floor is stricter, so the file can tighten a setting at
//! once but loosens it only after a new approval.

use serde::{Deserialize, Serialize};

use crate::audit::AUDIT_ENCRYPTION_KEY_KEY;
use crate::config::{AuditConfig, AuditCopy, AuthConfig, Config};
use crate::error::StoreError;
use crate::session;
use crate::trust::InternalKvStore;

/// Keyring key holding the approved floor as JSON.
pub const FLOOR_KEY: &str = "__nokey_config_floor__";

/// The security settings of `config.yaml` that a file edit can only tighten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFloor {
    pub audit_enabled: bool,
    pub audit_max_entries: i64,
    pub audit_retention_days: i64,
    /// Absent from floors approved before the setting existed.
    #[serde(default)]
    pub audit_copy: AuditCopy,
    pub session_ttl: String,
    pub auto_mint_token: bool,
    pub redact_by_default: bool,
    pub require_auth: bool,
}

impl ConfigFloor {
    /// The floor that the covered settings of `cfg` would set if approved.
    #[must_use]
    pub fn from_config(cfg: &Config) -> Self {
        Self {
            audit_enabled: cfg.audit.enabled,
            audit_max_entries: cfg.audit.max_entries,
            audit_retention_days: cfg.audit.retention_days,
            audit_copy: cfg.audit.copy,
            session_ttl: cfg.auth.session_ttl.clone(),
            auto_mint_token: cfg.auth.auto_mint_token,
            redact_by_default: cfg.redact_by_default,
            require_auth: cfg.require_auth,
        }
    }

    /// The floor used before anything is approved: the built-in defaults,
    /// with audit logging on when an audit key shows it has been used.
    #[must_use]
    pub fn unapproved(audit_in_use: bool) -> Self {
        let mut floor = Self::from_config(&Config::default());
        floor.audit_enabled = audit_in_use;
        floor
    }

    /// Raises each covered setting of `cfg` to at least this floor, and
    /// returns the `config.yaml` names of the settings it changed.
    pub fn apply(&self, cfg: &mut Config) -> Vec<&'static str> {
        let mut raised = Vec::new();
        let audit = &mut cfg.audit;

        if self.audit_enabled && !audit.enabled {
            audit.enabled = true;
            raised.push("audit.enabled");
        }
        if audit.max_entries < self.audit_max_entries {
            audit.max_entries = self.audit_max_entries;
            raised.push("audit.max_entries");
        }
        if retention_span(audit.retention_days) < retention_span(self.audit_retention_days) {
            audit.retention_days = self.audit_retention_days;
            raised.push("audit.retention_days");
        }
        if self.audit_copy != AuditCopy::None && audit.copy != self.audit_copy {
            audit.copy = self.audit_copy;
            raised.push("audit.copy");
        }
        // An invalid file value is left for the caller's own parse to reject.
        if let (Ok(file_ttl), Ok(floor_ttl)) = (
            session::parse_ttl(&cfg.auth.session_ttl),
            session::parse_ttl(&self.session_ttl),
        ) && file_ttl > floor_ttl
        {
            cfg.auth.session_ttl.clone_from(&self.session_ttl);
            raised.push("auth.session_ttl");
        }
        if cfg.auth.auto_mint_token && !self.auto_mint_token {
            cfg.auth.auto_mint_token = false;
            raised.push("auth.auto_mint_token");
        }
        if self.redact_by_default && !cfg.redact_by_default {
            cfg.redact_by_default = true;
            raised.push("redact_by_default");
        }
        if self.require_auth && !cfg.require_auth {
            cfg.require_auth = true;
            raised.push("require_auth");
        }
        raised
    }

    /// Lists the covered settings where `other` is looser than this floor.
    #[must_use]
    pub fn loosened_by(&self, other: &Self) -> Vec<&'static str> {
        let mut cfg = config_with(other);
        self.apply(&mut cfg)
    }
}

/// How long `retention_days` keeps entries: zero or less keeps them forever.
fn retention_span(days: i64) -> i64 {
    if days <= 0 { i64::MAX } else { days }
}

fn config_with(floor: &ConfigFloor) -> Config {
    let defaults = Config::default();
    Config {
        audit: AuditConfig {
            enabled: floor.audit_enabled,
            max_entries: floor.audit_max_entries,
            retention_days: floor.audit_retention_days,
            copy: floor.audit_copy,
        },
        auth: AuthConfig {
            session_ttl: floor.session_ttl.clone(),
            auto_mint_token: floor.auto_mint_token,
            ..defaults.auth
        },
        redact_by_default: floor.redact_by_default,
        require_auth: floor.require_auth,
        ..defaults
    }
}

/// Reads the approved floor, or [`ConfigFloor::unapproved`] when none is
/// stored. Any other read error is returned, so a locked or unreadable
/// keyring never falls back to the looser file values.
pub fn load(store: &dyn InternalKvStore) -> Result<Option<ConfigFloor>, StoreError> {
    match store.get_internal(FLOOR_KEY) {
        Ok(json) => serde_json::from_str(&json).map(Some).map_err(|e| {
            StoreError::Backend(format!("approved config floor is not valid JSON: {e}"))
        }),
        // The unapproved floor is the strict default.
        Err(err) if err.is_not_found() || err.is_untrusted() => Ok(None),
        Err(err) => Err(err),
    }
}

/// Returns the floor in force: the approved one, or the unapproved default.
pub fn effective(store: &dyn InternalKvStore) -> Result<ConfigFloor, StoreError> {
    if let Some(floor) = load(store)? {
        return Ok(floor);
    }
    let audit_in_use = match store.get_internal_bytes(AUDIT_ENCRYPTION_KEY_KEY) {
        Ok(_) => true,
        Err(err) if err.is_not_found() => false,
        Err(err) => return Err(err),
    };
    Ok(ConfigFloor::unapproved(audit_in_use))
}

/// Applies the floor in force to `cfg`, returning the names it raised.
pub fn secure(
    cfg: &mut Config,
    store: &dyn InternalKvStore,
) -> Result<Vec<&'static str>, StoreError> {
    Ok(effective(store)?.apply(cfg))
}

/// Stores `floor` as the approved floor.
pub fn store(store: &dyn InternalKvStore, floor: &ConfigFloor) -> Result<(), StoreError> {
    let json = serde_json::to_string(floor)
        .map_err(|e| StoreError::Backend(format!("encode config floor: {e}")))?;
    store.set_internal(FLOOR_KEY, &json)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Kv {
        items: Mutex<HashMap<String, Vec<u8>>>,
        fail: Option<StoreError>,
    }

    impl InternalKvStore for Kv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            self.items.lock().unwrap().remove(key);
            Ok(())
        }

        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            if let Some(err) = &self.fail {
                return Err(err.clone());
            }
            self.items
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }

        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            self.items
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_vec());
            Ok(())
        }
    }

    fn loose_config() -> Config {
        let mut cfg = Config::default();
        cfg.audit.enabled = false;
        cfg.audit.max_entries = 0;
        cfg.audit.retention_days = 1;
        cfg.auth.session_ttl = "8h".to_string();
        cfg.auth.auto_mint_token = true;
        cfg
    }

    #[test]
    fn unapproved_floor_ignores_loosening_edits() {
        let mut cfg = loose_config();
        let raised = ConfigFloor::unapproved(true).apply(&mut cfg);
        assert_eq!(
            raised,
            [
                "audit.enabled",
                "audit.max_entries",
                "audit.retention_days",
                "auth.session_ttl",
                "auth.auto_mint_token",
            ]
        );
        assert!(cfg.audit.enabled);
        assert_eq!(cfg.audit.max_entries, 1000);
        assert_eq!(cfg.audit.retention_days, 90);
        assert_eq!(cfg.auth.session_ttl, "");
        assert!(!cfg.auth.auto_mint_token);
    }

    #[test]
    fn unapproved_floor_leaves_audit_off_when_never_used() {
        let mut cfg = Config::default();
        assert!(ConfigFloor::unapproved(false).apply(&mut cfg).is_empty());
        assert!(!cfg.audit.enabled);
    }

    #[test]
    fn stricter_file_values_are_kept() {
        let mut cfg = Config::default();
        cfg.audit.enabled = true;
        cfg.audit.max_entries = 5000;
        cfg.audit.retention_days = 0;
        cfg.auth.session_ttl = "1m".to_string();
        cfg.redact_by_default = true;
        cfg.require_auth = true;
        let want = cfg.clone();
        assert!(ConfigFloor::unapproved(false).apply(&mut cfg).is_empty());
        assert_eq!(cfg, want);
    }

    #[test]
    fn approved_floor_allows_what_was_approved() {
        let approved = ConfigFloor::from_config(&loose_config());
        let mut cfg = loose_config();
        assert!(approved.apply(&mut cfg).is_empty());
        assert_eq!(cfg, loose_config());
    }

    #[test]
    fn retention_forever_beats_any_day_count() {
        let mut floor = ConfigFloor::unapproved(false);
        floor.audit_retention_days = 0;
        let mut cfg = Config::default();
        cfg.audit.retention_days = 3650;
        assert_eq!(floor.apply(&mut cfg), ["audit.retention_days"]);
        assert_eq!(cfg.audit.retention_days, 0);
    }

    #[test]
    fn approved_strict_settings_cannot_be_dropped() {
        let strict = Config {
            redact_by_default: true,
            require_auth: true,
            ..Config::default()
        };
        let floor = ConfigFloor::from_config(&strict);
        let mut cfg = Config::default();
        assert_eq!(floor.apply(&mut cfg), ["redact_by_default", "require_auth"]);
        assert!(cfg.redact_by_default && cfg.require_auth);
    }

    #[test]
    fn approved_audit_copy_cannot_be_dropped() {
        let mut on = Config::default();
        on.audit.copy = AuditCopy::Syslog;
        let floor = ConfigFloor::from_config(&on);
        let mut cfg = Config::default();
        assert_eq!(floor.apply(&mut cfg), ["audit.copy"]);
        assert_eq!(cfg.audit.copy, AuditCopy::Syslog);

        // The file can turn the copy on without an approval.
        assert!(ConfigFloor::unapproved(false).apply(&mut on).is_empty());
        assert_eq!(on.audit.copy, AuditCopy::Syslog);
    }

    #[test]
    fn floor_approved_before_audit_copy_existed_still_loads() {
        let kv = Kv::default();
        let old = r#"{"audit_enabled":true,"audit_max_entries":1000,"audit_retention_days":90,"session_ttl":"","auto_mint_token":false,"redact_by_default":false,"require_auth":false}"#;
        kv.set_internal(FLOOR_KEY, old).unwrap();
        let floor = effective(&kv).unwrap();
        assert!(floor.audit_enabled);
        assert_eq!(floor.audit_copy, AuditCopy::None);
    }

    #[test]
    fn invalid_file_ttl_is_left_for_the_caller() {
        let mut cfg = Config::default();
        cfg.auth.session_ttl = "forever".to_string();
        ConfigFloor::unapproved(false).apply(&mut cfg);
        assert_eq!(cfg.auth.session_ttl, "forever");
    }

    #[test]
    fn effective_reads_the_stored_floor() {
        let kv = Kv::default();
        let approved = ConfigFloor::from_config(&loose_config());
        store(&kv, &approved).unwrap();
        assert_eq!(effective(&kv).unwrap(), approved);
    }

    #[test]
    fn effective_turns_audit_on_when_an_audit_key_exists() {
        let kv = Kv::default();
        assert!(!effective(&kv).unwrap().audit_enabled);
        kv.set_internal_bytes(AUDIT_ENCRYPTION_KEY_KEY, b"k")
            .unwrap();
        assert!(effective(&kv).unwrap().audit_enabled);
    }

    #[test]
    fn effective_fails_closed_on_read_errors() {
        let kv = Kv {
            fail: Some(StoreError::Backend("locked".to_string())),
            ..Kv::default()
        };
        assert!(effective(&kv).is_err());
    }

    #[test]
    fn effective_rejects_a_corrupt_floor() {
        let kv = Kv::default();
        kv.set_internal(FLOOR_KEY, "not json").unwrap();
        assert!(effective(&kv).is_err());
    }

    #[test]
    fn loosened_by_names_each_weaker_setting() {
        let floor = ConfigFloor::unapproved(true);
        let proposed = ConfigFloor::from_config(&loose_config());
        assert_eq!(floor.loosened_by(&proposed).len(), 5);
        assert!(floor.loosened_by(&floor).is_empty());
    }
}
