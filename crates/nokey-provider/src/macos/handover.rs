use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use nokey_core::filelock::FileLockGuard;
use nokey_macos_sys::TrustStatus;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::macos::{buildtrust, touchid};

/// Team ID used for Developer ID-signed nokey releases.
pub const TEAM_ID: &str = "9RGYS99MSY";

/// Designated requirement of nokey releases signed with Developer ID.
pub const DEVELOPER_ID_REQUIREMENT: &str = concat!(
    r#"identifier "com.nokey-ai.nokey" and anchor apple generic and "#,
    r#"certificate 1[field.1.2.840.113635.100.6.2.6] exists and "#,
    r#"certificate leaf[field.1.2.840.113635.100.6.1.13] exists and "#,
    r#"certificate leaf[subject.OU] = "9RGYS99MSY""#,
);

/// Partition ID macOS assigns to Developer ID-signed nokey releases.
pub const DEVELOPER_ID_PARTITION: &str = "teamid:9RGYS99MSY";

/// Requirement met by releases signed with the earlier self-issued certificate.
pub const RELEASE_CERT_REQUIREMENT: &str = r#"identifier "com.nokey-ai.nokey" and certificate leaf = H"b0ae4543f28a964b60c1725330576c42f9db4076""#;

/// Account prefix used for temporary crash-safe handover copies.
pub const STAGED_PREFIX: &str = "__nokey_staged__";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Todo {
    Nothing,
    Recreate,
    Partition,
}

fn path_str(path: &Path) -> Result<&str, ProviderError> {
    path.to_str()
        .ok_or_else(|| ProviderError::Backend("keychain path is not valid UTF-8".to_string()))
}

/// Returns the lockfile path `<keychainPath>.lock` used to serialize handover passes.
#[must_use]
pub fn handover_lock_path(keychain_path: &Path) -> PathBuf {
    let mut os = keychain_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Acquires the exclusive handover lock for `keychain_path`.
pub fn lock_handover(keychain_path: &Path) -> Result<FileLockGuard, ProviderError> {
    let lock_path = handover_lock_path(keychain_path);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    FileLockGuard::acquire_exclusive(file).map_err(ProviderError::Io)
}

/// Waits until no other nokey process is running a handover pass on `keychain_path`.
pub fn await_handover(keychain_path: &Path) {
    let lock_path = handover_lock_path(keychain_path);
    let Ok(file) = File::open(&lock_path) else {
        return;
    };
    if let Ok(guard) = FileLockGuard::acquire_exclusive(file) {
        let _ = guard.unlock();
    }
}

/// Canonicalizes a macOS code requirement string via Security.framework.
pub fn canonical_requirement(text: &str) -> Result<String, ProviderError> {
    nokey_macos_sys::canonical_requirement(text)
        .map_err(|e| ProviderError::Backend(format!("read code requirement: {e}")))
}

/// Returns the running binary's designated code requirement.
pub fn self_requirement() -> Result<String, ProviderError> {
    nokey_macos_sys::self_requirement()
        .map_err(|e| ProviderError::Backend(format!("read code signature: {e}")))
}

/// Reports whether the running binary's code signature satisfies `requirement`.
pub fn self_meets(requirement: &str) -> Result<bool, ProviderError> {
    nokey_macos_sys::self_meets(requirement)
        .map_err(|e| ProviderError::Backend(format!("check code signature: {e}")))
}

/// Hands over dedicated keychain items from the earlier self-issued release
/// certificate to Developer ID-signed nokey releases so upgrades do not prompt.
pub fn handover_to_developer_id<L>(
    keychain_path: &Path,
    service: &str,
    list_fn: L,
) -> Result<usize, ProviderError>
where
    L: FnMut() -> Result<Vec<String>, ProviderError>,
{
    if !nokey_macos_sys::handover_available() {
        return Ok(0);
    }
    if !self_meets(RELEASE_CERT_REQUIREMENT)? {
        return Ok(0);
    }
    let n = handover(
        keychain_path,
        service,
        list_fn,
        DEVELOPER_ID_REQUIREMENT,
        DEVELOPER_ID_PARTITION,
        touchid::read_login_touch_id_passphrase,
    )?;
    if n > 0 {
        eprintln!(
            "nokey: allowed nokey releases signed with Developer ID to read {n} keychain item(s) without prompting"
        );
    }
    Ok(n)
}

/// Runs a handover pass updating items in `keychain_path` to trust `requirement`
/// and include `partition` in their partition lists.
pub fn handover<L, P>(
    keychain_path: &Path,
    service: &str,
    mut list_fn: L,
    requirement: &str,
    partition: &str,
    passphrase_fn: P,
) -> Result<usize, ProviderError>
where
    L: FnMut() -> Result<Vec<String>, ProviderError>,
    P: FnOnce(&str) -> Result<Zeroizing<Vec<u8>>, ProviderError>,
{
    let self_req = self_requirement()?;
    let want_req = canonical_requirement(requirement)?;

    let ctx = HandoverCtx {
        keychain_path,
        kc_str: path_str(keychain_path)?,
        service,
        self_req,
        want_req,
        requirement,
        partition,
    };

    let accounts = list_fn()?;
    if !ctx.pending(&accounts)? {
        return Ok(0);
    }

    let Ok(pw) = passphrase_fn(service) else {
        // Without Touch ID set up there is no stored passphrase, and items stay as they are.
        return Ok(0);
    };

    let _guard = lock_handover(keychain_path)
        .map_err(|e| ProviderError::Backend(format!("lock keychain items: {e}")))?;

    // Re-list under lock in case another process completed the pass while waiting.
    let accounts = list_fn()?;
    nokey_macos_sys::handover_unlock(ctx.kc_str, &pw)
        .map_err(|e| ProviderError::Backend(format!("unlock keychain: {e}")))?;

    ctx.run(&accounts, &pw)
}

struct HandoverCtx<'a> {
    keychain_path: &'a Path,
    kc_str: &'a str,
    service: &'a str,
    self_req: String,
    want_req: String,
    requirement: &'a str,
    partition: &'a str,
}

impl HandoverCtx<'_> {
    fn todo(&self, account: &str) -> Result<Todo, ProviderError> {
        let state = match nokey_macos_sys::trust_status(
            self.kc_str,
            self.service,
            account,
            &self.self_req,
            &self.want_req,
        ) {
            Ok(s) => s,
            Err(err) if err.is_not_found() => return Ok(Todo::Nothing),
            Err(err) => {
                return Err(ProviderError::Backend(format!(
                    "read access for {account}: {err}"
                )));
            }
        };

        match state {
            TrustStatus::Lacks => Ok(Todo::Recreate),
            TrustStatus::Has => {
                if buildtrust::partition_missing(
                    self.keychain_path,
                    self.service,
                    account,
                    self.partition,
                )? {
                    Ok(Todo::Partition)
                } else {
                    Ok(Todo::Nothing)
                }
            }
            TrustStatus::Leave => Ok(Todo::Nothing),
        }
    }

    fn pending(&self, accounts: &[String]) -> Result<bool, ProviderError> {
        for account in accounts {
            if account.starts_with(STAGED_PREFIX) {
                return Ok(true);
            }
            if self.todo(account)? != Todo::Nothing {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn run(&self, accounts: &[String], pw: &[u8]) -> Result<usize, ProviderError> {
        let mut n = 0usize;

        // Finish any interrupted pass left behind under STAGED_PREFIX.
        for staged in accounts {
            let Some(account) = staged.strip_prefix(STAGED_PREFIX) else {
                continue;
            };
            if accounts.iter().any(|a| a == account) {
                self.drop_copy(account, pw)?;
                continue;
            }
            self.restore(account, pw)?;
            n += 1;
        }

        for account in accounts {
            if account.starts_with(STAGED_PREFIX) {
                continue;
            }
            match self.todo(account)? {
                Todo::Nothing => {}
                Todo::Recreate => {
                    if self.recreate(account, pw)? {
                        n += 1;
                    }
                }
                Todo::Partition => {
                    buildtrust::add_partition(
                        self.keychain_path,
                        self.service,
                        account,
                        self.partition,
                        pw,
                    )?;
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    fn recreate(&self, account: &str, pw: &[u8]) -> Result<bool, ProviderError> {
        let Ok(raw) = nokey_macos_sys::handover_read(self.kc_str, self.service, account) else {
            return Ok(false);
        };
        let value = Zeroizing::new(raw);
        let staged = format!("{STAGED_PREFIX}{account}");
        let staged_label = format!("nokey: {staged}");

        nokey_macos_sys::handover_add(
            self.kc_str,
            self.service,
            &staged,
            &staged_label,
            &value,
            None,
        )
        .map_err(|e| ProviderError::Backend(format!("copy {account}: {e}")))?;

        if let Err(err) = self.copy_partitions(account, &staged, pw) {
            let _ = nokey_macos_sys::handover_delete(self.kc_str, self.service, &staged);
            return Err(err);
        }

        if let Err(err) = nokey_macos_sys::handover_delete(self.kc_str, self.service, account) {
            let _ = nokey_macos_sys::handover_delete(self.kc_str, self.service, &staged);
            return Err(ProviderError::Backend(format!("delete {account}: {err}")));
        }

        self.restore(account, pw)?;
        Ok(true)
    }

    fn restore(&self, account: &str, pw: &[u8]) -> Result<(), ProviderError> {
        let staged = format!("{STAGED_PREFIX}{account}");
        let fail = |msg: String| {
            ProviderError::Backend(format!(
                "re-create {account} (its value is kept in the keychain item {staged}): {msg}"
            ))
        };

        let raw = nokey_macos_sys::handover_read(self.kc_str, self.service, &staged)
            .map_err(|e| fail(format!("read {staged}: {e}")))?;
        let value = Zeroizing::new(raw);
        let label = format!("nokey: {account}");

        nokey_macos_sys::handover_add(
            self.kc_str,
            self.service,
            account,
            &label,
            &value,
            Some(self.requirement),
        )
        .map_err(|e| fail(format!("add {account}: {e}")))?;

        self.drop_copy(account, pw)
            .map_err(|e| fail(e.to_string()))?;

        Ok(())
    }

    fn drop_copy(&self, account: &str, pw: &[u8]) -> Result<(), ProviderError> {
        let staged = format!("{STAGED_PREFIX}{account}");
        self.copy_partitions(&staged, account, pw)?;
        nokey_macos_sys::handover_delete(self.kc_str, self.service, &staged)
            .map_err(|e| ProviderError::Backend(format!("delete {staged}: {e}")))
    }

    fn copy_partitions(&self, from: &str, to: &str, pw: &[u8]) -> Result<(), ProviderError> {
        let mut partitions = buildtrust::partitions_of(self.keychain_path, self.service, from)?;
        partitions.push(self.partition.to_string());
        let joined = partitions.join(",");
        buildtrust::add_partition(self.keychain_path, self.service, to, &joined, pw)
    }
}
