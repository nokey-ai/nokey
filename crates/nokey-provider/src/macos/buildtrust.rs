use std::path::Path;

use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::macos::{handover, touchid};
use crate::origin;

fn path_str(path: &Path) -> Result<&str, ProviderError> {
    path.to_str()
        .ok_or_else(|| ProviderError::Backend("keychain path is not valid UTF-8".to_string()))
}

/// Returns the partition ID macOS assigns to the running binary (`"cdhash:<hex>"`),
/// and whether the binary is certificate-signed (rather than ad-hoc/unsigned).
pub fn running_build_partition() -> Result<(String, bool), ProviderError> {
    let (hex, has_cert) = nokey_macos_sys::self_cdhash()
        .map_err(|e| ProviderError::Backend(format!("read code signature: {e}")))?;
    Ok((format!("cdhash:{hex}"), has_cert))
}

/// Returns the partition ID macOS gives to items this build creates.
pub fn creator_partition() -> Result<String, ProviderError> {
    if handover::self_meets(handover::DEVELOPER_ID_REQUIREMENT)? {
        return Ok(handover::DEVELOPER_ID_PARTITION.to_string());
    }
    Ok(running_build_partition()?.0)
}

/// Reports whether the keychain item's partition list restricts access and lacks `partition`.
pub fn partition_missing(
    keychain_path: &Path,
    service: &str,
    account: &str,
    partition: &str,
) -> Result<bool, ProviderError> {
    nokey_macos_sys::partition_missing(path_str(keychain_path)?, service, account, partition)
        .map_err(|e| ProviderError::Backend(format!("read access for {account}: {e}")))
}

/// Returns the item's partition list entries (empty if unrestricted).
pub fn partitions_of(
    keychain_path: &Path,
    service: &str,
    account: &str,
) -> Result<Vec<String>, ProviderError> {
    nokey_macos_sys::partition_list(path_str(keychain_path)?, service, account)
        .map_err(|e| ProviderError::Backend(format!("read access for {account}: {e}")))
}

/// Appends each comma-separated partition ID in `partitions` that the item lacks.
pub fn add_partition(
    keychain_path: &Path,
    service: &str,
    account: &str,
    partitions: &str,
    password: &[u8],
) -> Result<(), ProviderError> {
    nokey_macos_sys::add_partition(
        path_str(keychain_path)?,
        service,
        account,
        partitions,
        password,
    )
    .map_err(|e| ProviderError::Backend(format!("update access for {account}: {e}")))
}

/// Checks whether the running binary can read an item's data without macOS
/// prompting the user.
pub fn read_without_prompt(
    keychain_path: &Path,
    service: &str,
    account: &str,
) -> Result<(), ProviderError> {
    nokey_macos_sys::read_noninteractive(path_str(keychain_path)?, service, account)
        .map_err(|e| ProviderError::Backend(format!("read {account}: {e}")))
}

/// Lets the running certificate-signed nokey build read `accounts` in a dedicated
/// keychain without prompting by adding its `cdhash:<hex>` partition ID.
///
/// Ad-hoc builds are skipped (`Ok(0)`). Returns the number of updated items.
pub fn trust_running_build(
    keychain_path: &Path,
    service: &str,
    accounts: &[String],
) -> Result<usize, ProviderError> {
    let (partition, signed) = running_build_partition()?;
    if !signed {
        return Ok(0);
    }
    trust_build(
        keychain_path,
        service,
        accounts,
        &partition,
        touchid::read_login_touch_id_passphrase,
    )
}

/// Adds `partition` to each item in `accounts` that lacks it, fetching the
/// keychain passphrase only when at least one item needs updating.
pub fn trust_build<F>(
    keychain_path: &Path,
    service: &str,
    accounts: &[String],
    partition: &str,
    passphrase_fn: F,
) -> Result<usize, ProviderError>
where
    F: FnOnce(&str) -> Result<Zeroizing<Vec<u8>>, ProviderError>,
{
    let mut missing = Vec::new();
    for acct in accounts {
        // nokey creates these with access for all its releases. One without
        // it was planted, and must not get it here.
        if origin::is_protected(acct) {
            continue;
        }
        if partition_missing(keychain_path, service, acct, partition)? {
            missing.push(acct.as_str());
        }
    }
    if missing.is_empty() {
        return Ok(0);
    }

    let Ok(pw) = passphrase_fn(service) else {
        // Without Touch ID set up there is no stored passphrase, and macOS
        // prompts per item as before.
        return Ok(0);
    };

    for acct in &missing {
        add_partition(keychain_path, service, acct, partition, &pw)?;
    }
    eprintln!(
        "nokey: allowed this build to read {} keychain item(s) without prompting",
        missing.len()
    );
    Ok(missing.len())
}
