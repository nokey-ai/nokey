//! Decides whether a stored trust record really comes from nokey.
//!
//! Any program running as the user can add keychain items and rename existing
//! ones, so finding a record under the right name proves nothing. A protected
//! record counts only if both of these hold:
//!
//! - macOS says this nokey signer created the item (its first partition ID);
//! - its value is sealed to the service and account it is stored under, so a
//!   user secret that nokey stored cannot be renamed into a record.
//!
//! The seal is not a secret. It works because nokey refuses to store any other
//! value that starts with [`SEAL_PREFIX`].

use nokey_core::{approval, auth, floor, remote};

/// Start of every sealed value.
pub const SEAL_PREFIX: &[u8] = b"nokey-sealed-record-v1:";

/// Reports whether `account` holds a decision that a person has to make.
#[must_use]
pub fn is_protected(account: &str) -> bool {
    [
        approval::RECORD_KEY,
        auth::PIN_HASH_KEY,
        floor::FLOOR_KEY,
        remote::APPROVED_KEY,
    ]
    .contains(&account)
}

/// Reports whether `value` could pass for a sealed record.
#[must_use]
pub fn looks_sealed(value: &[u8]) -> bool {
    value.starts_with(SEAL_PREFIX)
}

fn header(service: &str, account: &str) -> Vec<u8> {
    let mut out = SEAL_PREFIX.to_vec();
    // The lengths keep one service and account pair from reading as another.
    out.extend_from_slice(
        format!("{}:{}:{service}:{account}:", service.len(), account.len()).as_bytes(),
    );
    out
}

/// Binds `value` to the place it is stored in.
#[must_use]
pub fn seal(service: &str, account: &str, value: &[u8]) -> Vec<u8> {
    let mut out = header(service, account);
    out.extend_from_slice(value);
    out
}

/// Returns the value inside `raw`, or `None` if it was not sealed for this place.
#[must_use]
pub fn open<'a>(service: &str, account: &str, raw: &'a [u8]) -> Option<&'a [u8]> {
    raw.strip_prefix(header(service, account).as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seal_opens_only_where_it_was_made() {
        let raw = seal("nokey", approval::RECORD_KEY, b"value");
        assert!(looks_sealed(&raw));
        assert_eq!(
            open("nokey", approval::RECORD_KEY, &raw),
            Some(&b"value"[..])
        );
        assert_eq!(open("other", approval::RECORD_KEY, &raw), None);
        assert_eq!(open("nokey", auth::PIN_HASH_KEY, &raw), None);
        assert_eq!(open("nokey", approval::RECORD_KEY, b"value"), None);
        assert_ne!(seal("a:b", "c", b""), seal("a", "b:c", b""));
    }

    #[test]
    fn only_human_decisions_are_protected() {
        assert!(is_protected("__nokey_policy_approval_v2__"));
        assert!(is_protected("__nokey_pin_hash__"));
        assert!(is_protected("__nokey_config_floor__"));
        assert!(is_protected("__nokey_remote_approved__"));
        assert!(!is_protected("__nokey_audit_encryption_key__"));
        assert!(!is_protected("API_KEY"));
    }
}
