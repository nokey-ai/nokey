use std::process::Command;

use nokey_macos_sys::{
    Accessible, KeychainItemWrite, LaContext, LaError, LaPolicy, Synchronizable, TrustMode,
    get_item, login_password, set_item,
};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::origin;

/// Login-keychain account under which the dedicated keychain's passphrase is
/// stored for Touch ID unlock.
pub const TOUCH_ID_ACCOUNT: &str = "com.nokey.biometrics";

/// Exit status `/usr/bin/security find-generic-password` uses when no item matches.
const SECURITY_ITEM_NOT_FOUND: i32 = 44;

/// Returns the login-keychain item label expected for a dedicated keychain's
/// Touch ID unlock passphrase.
#[must_use]
pub fn touch_id_label(keychain_name: &str) -> String {
    format!("Passphrase for {keychain_name}.keychain")
}

/// Describes a Touch ID item in the login keychain that was written for a
/// different dedicated keychain than the configured one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleTouchIdItem {
    pub service: String,
    pub label: String,
}

impl StaleTouchIdItem {
    /// Returns the `security` CLI command that removes the stale item.
    #[must_use]
    pub fn delete_command(&self) -> String {
        format!(
            "security delete-generic-password -s {} -a {TOUCH_ID_ACCOUNT}",
            self.service
        )
    }
}

/// Extracts the item label from `/usr/bin/security find-generic-password` output.
///
/// Handles both `"labl"<blob>="..."` and `0x00000007 <blob>="..."` (as well as `<NULL>`).
/// A missing or `<NULL>` label returns `""`.
#[must_use]
pub fn parse_security_label(out: &str) -> String {
    for line in out.lines() {
        let trimmed = line.trim();
        let rest = if let Some(r) = trimmed.strip_prefix("\"labl\"") {
            r
        } else if let Some(r) = trimmed.strip_prefix("0x00000007") {
            r
        } else {
            continue;
        };

        let rest = rest.trim_start();
        let Some(val) = rest.strip_prefix("<blob>=") else {
            continue;
        };
        let val = val.trim_end();
        if val == "<NULL>" {
            return String::new();
        }
        if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
            return val[1..val.len() - 1].to_string();
        }
    }
    String::new()
}

/// Reports a Touch ID item in the login keychain that belongs to a different
/// dedicated keychain than `keychain_name`, or `None` if there is none.
///
/// Reads only the item's attributes via `/usr/bin/security`, never its secret
/// data, so it never triggers a keychain access prompt.
pub fn find_stale_touchid_item(
    service: &str,
    keychain_name: &str,
) -> Result<Option<StaleTouchIdItem>, ProviderError> {
    let output = Command::new("/usr/bin/security")
        .arg("find-generic-password")
        .arg("-s")
        .arg(service)
        .arg("-a")
        .arg(TOUCH_ID_ACCOUNT)
        .output()
        .map_err(|e| ProviderError::Backend(format!("security find-generic-password: {e}")))?;

    if !output.status.success() {
        if output.status.code() == Some(SECURITY_ITEM_NOT_FOUND) {
            return Ok(None);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ProviderError::Backend(format!(
            "security find-generic-password: exit {} (stderr: {stderr})",
            output.status
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let label = parse_security_label(&stdout);
    if label == touch_id_label(keychain_name) {
        return Ok(None);
    }

    Ok(Some(StaleTouchIdItem {
        service: service.to_string(),
        label,
    }))
}

/// Reads the dedicated keychain's Touch ID unlock passphrase stored in the login
/// keychain (`service`, `TOUCH_ID_ACCOUNT`).
pub fn read_login_touch_id_passphrase(service: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    login_password(service, TOUCH_ID_ACCOUNT)
        .map(Zeroizing::new)
        .map_err(|e| {
            if e.is_not_found() {
                ProviderError::NotFound(format!("Touch ID passphrase for {service}"))
            } else if e.is_interaction_not_allowed() || e.is_auth_failed() {
                ProviderError::AccessDenied(format!("read Touch ID passphrase: {e}"))
            } else {
                ProviderError::Backend(format!("read Touch ID passphrase: {e}"))
            }
        })
}

/// Looks up the Touch ID unlock passphrase in the login keychain matching the
/// expected label `"Passphrase for <keychain_name>.keychain"`.
///
/// Returns `Ok(None)` if no matching item exists or if its label differs.
pub fn read_touch_id_passphrase_for_keychain(
    service: &str,
    keychain_name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, ProviderError> {
    match get_item(None, service, TOUCH_ID_ACCOUNT) {
        Ok(item) => {
            let expected = touch_id_label(keychain_name);
            if item.label.as_deref() == Some(expected.as_str()) {
                Ok(Some(Zeroizing::new(item.data)))
            } else {
                let mut data = item.data;
                nokey_core::sensitive::clear_bytes(&mut data);
                Ok(None)
            }
        }
        Err(err) if err.is_not_found() => Ok(None),
        Err(err) if err.is_interaction_not_allowed() || err.is_auth_failed() => Err(
            ProviderError::AccessDenied(format!("failed to query Touch ID item: {err}")),
        ),
        Err(err) => Err(ProviderError::Backend(format!(
            "failed to query Touch ID item: {err}"
        ))),
    }
}

/// Stores the dedicated keychain's unlock passphrase in the login keychain for
/// Touch ID unlock (`Synchronizable::No`, `Accessible::WhenUnlocked`).
pub fn store_touch_id_passphrase(
    service: &str,
    keychain_name: &str,
    passphrase: &[u8],
) -> Result<(), ProviderError> {
    if origin::looks_sealed(passphrase) {
        return Err(ProviderError::ReservedKey(
            "this passphrase starts like an internal nokey record and cannot be stored".to_string(),
        ));
    }
    let label = touch_id_label(keychain_name);
    set_item(&KeychainItemWrite {
        keychain_path: None,
        service,
        account: TOUCH_ID_ACCOUNT,
        label: Some(&label),
        description: None,
        data: passphrase,
        synchronizable: Synchronizable::No,
        accessible: Accessible::WhenUnlocked,
        trust_mode: TrustMode::SelfOnly,
    })
    .map_err(|e| ProviderError::Backend(format!("failed to store Touch ID passphrase: {e}")))
}

/// Evaluates macOS `LAContext` (`DeviceOwnerAuthentication`) with reason
/// `"unlock <keychain_name>.keychain"`.
pub fn authenticate_touch_id(keychain_name: &str) -> Result<(), ProviderError> {
    let ctx = LaContext::new().map_err(map_biometric_error)?;
    let reason = touch_id_unlock_reason(keychain_name);
    ctx.evaluate(LaPolicy::DeviceOwnerAuthentication, &reason, None)
        .map_err(map_biometric_error)
}

#[must_use]
pub(crate) fn touch_id_unlock_reason(keychain_name: &str) -> String {
    format!("unlock {keychain_name}.keychain")
}

fn map_biometric_error(err: LaError) -> ProviderError {
    if err.is_cancelled() {
        ProviderError::Cancelled(err.to_string())
    } else {
        ProviderError::AccessDenied(format!("failed to authenticate with biometrics: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_security_label_handles_variants() {
        let sample_labl = r#"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="com.nokey.biometrics"
    "labl"<blob>="Passphrase for nokey.keychain"
    "svce"<blob>="nokey"
"#;
        assert_eq!(
            parse_security_label(sample_labl),
            "Passphrase for nokey.keychain"
        );

        let sample_hex_attr = r#"
    0x00000007 <blob>="Passphrase for custom.keychain"
"#;
        assert_eq!(
            parse_security_label(sample_hex_attr),
            "Passphrase for custom.keychain"
        );

        let sample_null = r#"
    "labl"<blob>=<NULL>
"#;
        assert_eq!(parse_security_label(sample_null), "");

        assert_eq!(parse_security_label("no label attribute"), "");
    }

    #[test]
    fn stale_touchid_item_delete_command() {
        let item = StaleTouchIdItem {
            service: "nokey".to_string(),
            label: "Passphrase for old.keychain".to_string(),
        };
        assert_eq!(
            item.delete_command(),
            "security delete-generic-password -s nokey -a com.nokey.biometrics"
        );
    }
}
