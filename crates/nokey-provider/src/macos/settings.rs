use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::ProviderError;

/// Non-interactive status snapshot of a macOS dedicated keychain file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainStatusInfo {
    pub exists: bool,
    pub unlocked: bool,
    pub error: Option<String>,
}

/// Returns the canonical path nokey uses for a dedicated macOS keychain:
/// `~/Library/Keychains/<name>.keychain-db`.
///
/// Returns `None` if `name` is empty or the user's home directory cannot be resolved.
#[must_use]
pub fn dedicated_keychain_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Keychains")
            .join(format!("{name}.keychain-db")),
    )
}

/// Configures a macOS keychain's lock policy so it auto-locks on sleep (`-l`)
/// and after a 5 minute idle timeout (`-u -t 300`).
///
/// Idempotent — invoking on an existing keychain re-applies the settings.
pub fn apply_keychain_settings(keychain_path: &Path) -> Result<(), ProviderError> {
    let output = Command::new("/usr/bin/security")
        .arg("set-keychain-settings")
        .arg("-l")
        .arg("-u")
        .arg("-t")
        .arg("300")
        .arg(keychain_path)
        .output()
        .map_err(|e| {
            ProviderError::Backend(format!(
                "security set-keychain-settings {}: {e}",
                keychain_path.display()
            ))
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ProviderError::Backend(format!(
            "security set-keychain-settings {}: exit {} (stderr: {stderr})",
            keychain_path.display(),
            output.status
        )));
    }
    Ok(())
}

/// Reports whether the keychain file at `path` exists and is currently unlocked.
/// Checking never triggers a user prompt.
#[must_use]
pub fn keychain_unlocked(path: &Path) -> bool {
    let Some(s) = path.to_str() else {
        return false;
    };
    nokey_macos_sys::keychain_unlocked(s)
}

/// Queries whether the keychain at `path` exists and whether it is unlocked,
/// without ever prompting the user.
#[must_use]
pub fn keychain_status_info(path: &Path) -> KeychainStatusInfo {
    let Some(s) = path.to_str() else {
        return KeychainStatusInfo {
            exists: false,
            unlocked: false,
            error: Some("invalid UTF-8 keychain path".to_string()),
        };
    };
    match nokey_macos_sys::keychain_status(s) {
        Ok(()) => KeychainStatusInfo {
            exists: true,
            unlocked: nokey_macos_sys::keychain_unlocked(s),
            error: None,
        },
        Err(err) if err.is_no_such_keychain() => KeychainStatusInfo {
            exists: false,
            unlocked: false,
            error: None,
        },
        Err(err) => KeychainStatusInfo {
            exists: false,
            unlocked: false,
            error: Some(err.to_string()),
        },
    }
}
