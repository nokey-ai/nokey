use std::ffi::OsStr;
use std::iter::once;
use std::os::windows::ffi::OsStrExt;

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, FILETIME, GetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_MAX_GENERIC_TARGET_NAME_LENGTH, CRED_PERSIST_ENTERPRISE,
    CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW,
};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

const DEFAULT_PREFIX: &str = "keyring";
const DEFAULT_SERVICE: &str = "nokey";

/// Windows Credential Manager (`wincred`) backend compatible with
/// `github.com/byteness/keyring/wincred.go` and `danieljoos/wincred`.
#[derive(Debug, Clone)]
pub struct WindowsWincredProvider {
    prefix: String,
    service_name: String,
}

impl Default for WindowsWincredProvider {
    fn default() -> Self {
        Self::new(DEFAULT_SERVICE)
    }
}

impl WindowsWincredProvider {
    /// Creates a [`WindowsWincredProvider`] using prefix `"keyring"` and
    /// `service_name` (defaulting to `"nokey"` when empty).
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        Self::with_prefix(DEFAULT_PREFIX, service_name)
    }

    /// Creates a [`WindowsWincredProvider`] with an explicit target-name prefix.
    #[must_use]
    pub fn with_prefix(prefix: impl Into<String>, service_name: impl Into<String>) -> Self {
        let p = prefix.into();
        let s = service_name.into();
        Self {
            prefix: if p.is_empty() {
                DEFAULT_PREFIX.to_string()
            } else {
                p
            },
            service_name: if s.is_empty() {
                DEFAULT_SERVICE.to_string()
            } else {
                s
            },
        }
    }

    /// Returns the configured service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Returns the credential target name prefix (`"<prefix>:<service_name>:"`).
    #[must_use]
    pub fn target_prefix(&self) -> String {
        format!("{}:{}:", self.prefix, self.service_name)
    }

    /// Formats the Windows Credential Manager `TargetName` for `key`.
    #[must_use]
    pub fn target_name(&self, key: &str) -> String {
        format!("{}:{}:{}", self.prefix, self.service_name, key)
    }

    fn check_namespace(namespace: Option<&str>) -> Result<(), ProviderError> {
        if let Some(ns) = namespace
            && !ns.is_empty()
        {
            return Err(ProviderError::Unsupported(
                "namespaces are not supported by the Windows Credential Manager backend"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Synchronously retrieves raw bytes for `key`.
    pub fn get_sync(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        let target = encode_wide_nul(&self.target_name(key))?;
        wincred_read(key, &target)
    }

    /// Synchronously stores `value` under `key`.
    pub fn set_sync(
        &self,
        key: &str,
        value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        if value.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
            return Err(ProviderError::Backend(format!(
                "credential value exceeds Windows maximum blob size of {} bytes (got {})",
                CRED_MAX_CREDENTIAL_BLOB_SIZE,
                value.len()
            )));
        }
        let mut target = encode_wide_nul(&self.target_name(key))?;
        let mut blob = Zeroizing::new(value.to_vec());
        wincred_write(&mut target, blob.as_mut_slice())
    }

    /// Synchronously deletes `key`.
    pub fn delete_sync(&self, key: &str) -> Result<(), ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        let target = encode_wide_nul(&self.target_name(key))?;
        wincred_delete(key, &target)
    }

    /// Synchronously lists all keys stored under `<prefix>:<service_name>:`.
    ///
    /// Maps `ERROR_NOT_FOUND` (`1168`) to `Ok(vec![])`.
    pub fn list_sync(&self) -> Result<Vec<String>, ProviderError> {
        let prefix = self.target_prefix();
        let targets = wincred_enumerate_targets()?;
        let mut keys = Vec::new();
        for target in targets {
            if let Some(key) = target.strip_prefix(&prefix) {
                keys.push(key.to_string());
            }
        }
        Ok(keys)
    }
}

fn encode_wide_nul(s: &str) -> Result<Vec<u16>, ProviderError> {
    if s.contains('\0') {
        return Err(ProviderError::InvalidKey(
            "credential key contains interior NUL byte".to_string(),
        ));
    }
    Ok(OsStr::new(s).encode_wide().chain(once(0)).collect())
}

struct CredGuard(*mut CREDENTIALW);

impl Drop for CredGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was returned by CredReadW.
            unsafe { CredFree(self.0.cast()) };
        }
    }
}

struct CredListGuard(*mut *mut CREDENTIALW);

impl Drop for CredListGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: pointer was returned by CredEnumerateW.
            unsafe { CredFree(self.0.cast()) };
        }
    }
}

#[allow(unsafe_code)]
fn last_win32_error() -> u32 {
    // SAFETY: GetLastError has no preconditions.
    unsafe { GetLastError() }
}

fn win32_err_msg(op: &str, code: u32) -> ProviderError {
    let io_err = std::io::Error::from_raw_os_error(code as i32);
    ProviderError::Backend(format!("{op}: {io_err} (win32 error {code})"))
}

#[allow(unsafe_code)]
fn wincred_read(key: &str, target: &[u16]) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let mut ptr: *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: target is NUL-terminated UTF-16 and ptr is a valid out-pointer.
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_NOT_FOUND {
            return Err(ProviderError::NotFound(key.to_string()));
        }
        return Err(win32_err_msg("CredReadW", code));
    }
    if ptr.is_null() {
        return Err(ProviderError::NotFound(key.to_string()));
    }
    let _guard = CredGuard(ptr);

    // SAFETY: ptr is non-null and valid until _guard drops.
    let cred = unsafe { &*ptr };
    if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    // SAFETY: CredentialBlob points to CredentialBlobSize bytes owned by CredReadW allocation.
    let slice = unsafe {
        std::slice::from_raw_parts(cred.CredentialBlob, cred.CredentialBlobSize as usize)
    };
    Ok(Zeroizing::new(slice.to_vec()))
}

#[allow(unsafe_code)]
fn wincred_write(target: &mut [u16], blob: &mut [u8]) -> Result<(), ProviderError> {
    let blob_len = u32::try_from(blob.len())
        .map_err(|_| ProviderError::Backend("credential blob length exceeds u32".to_string()))?;
    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: blob_len,
        CredentialBlob: if blob.is_empty() {
            std::ptr::null_mut()
        } else {
            blob.as_mut_ptr()
        },
        Persist: CRED_PERSIST_ENTERPRISE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: std::ptr::null_mut(),
    };

    // SAFETY: cred fields point to valid buffers for the duration of CredWriteW.
    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        return Err(win32_err_msg("CredWriteW", last_win32_error()));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn wincred_delete(key: &str, target: &[u16]) -> Result<(), ProviderError> {
    // SAFETY: target is NUL-terminated UTF-16.
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_NOT_FOUND {
            return Err(ProviderError::NotFound(key.to_string()));
        }
        return Err(win32_err_msg("CredDeleteW", code));
    }
    Ok(())
}

#[allow(unsafe_code)]
fn wincred_enumerate_targets() -> Result<Vec<String>, ProviderError> {
    let mut count: u32 = 0;
    let mut ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();
    // SAFETY: NULL filter enumerates credentials for current logon session; count and ptr are valid out-pointers.
    let ok = unsafe { CredEnumerateW(std::ptr::null(), 0, &mut count, &mut ptr) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_NOT_FOUND {
            return Ok(Vec::new());
        }
        return Err(win32_err_msg("CredEnumerateW", code));
    }
    if ptr.is_null() || count == 0 {
        return Ok(Vec::new());
    }
    let _guard = CredListGuard(ptr);

    // SAFETY: ptr points to `count` CREDENTIALW pointers valid until _guard drops.
    let creds = unsafe { std::slice::from_raw_parts(ptr, count as usize) };
    let mut out = Vec::with_capacity(creds.len());
    let max_len = CRED_MAX_GENERIC_TARGET_NAME_LENGTH as usize + 1;

    for &cred_ptr in creds {
        if cred_ptr.is_null() {
            continue;
        }
        // SAFETY: cred_ptr is a valid CREDENTIALW entry inside the enumerated array.
        let cred = unsafe { &*cred_ptr };
        if cred.Type != CRED_TYPE_GENERIC || cred.TargetName.is_null() {
            continue;
        }
        // SAFETY: TargetName is a NUL-terminated UTF-16 string within max_len bounds.
        let mut len = 0usize;
        while len < max_len && unsafe { *cred.TargetName.add(len) } != 0 {
            len += 1;
        }
        let wide = unsafe { std::slice::from_raw_parts(cred.TargetName, len) };
        out.push(String::from_utf16_lossy(wide));
    }
    Ok(out)
}

#[async_trait]
impl SecretProvider for WindowsWincredProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "wincred",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: false,
            supports_namespaces: false,
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.get_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("wincred provider task failed: {e}")))?
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        let value = Zeroizing::new(value.to_vec());
        let label = label.map(str::to_owned);
        tokio::task::spawn_blocking(move || this.set_sync(&key, &value, label.as_deref()))
            .await
            .map_err(|e| ProviderError::Backend(format!("wincred provider task failed: {e}")))?
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.delete_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("wincred provider task failed: {e}")))?
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.list_sync())
            .await
            .map_err(|e| ProviderError::Backend(format!("wincred provider task failed: {e}")))?
    }
}

impl InternalKvStore for WindowsWincredProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.delete_sync(key).map_err(StoreError::from)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.get_sync(key)
            .map(|z| z.to_vec())
            .map_err(StoreError::from)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        let label = format!("nokey: {key}");
        self.set_sync(key, value, Some(&label))
            .map_err(StoreError::from)
    }
}

impl LocalTrustStore for WindowsWincredProvider {
    fn backend_name(&self) -> &'static str {
        "wincred"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_name_formatting_and_blob_limit() {
        let p = WindowsWincredProvider::default();
        assert_eq!(
            p.target_name("OPENAI_API_KEY"),
            "keyring:nokey:OPENAI_API_KEY"
        );
        assert_eq!(p.target_prefix(), "keyring:nokey:");

        let too_large = vec![0u8; CRED_MAX_CREDENTIAL_BLOB_SIZE as usize + 1];
        let err = p.set_sync("BIG_KEY", &too_large, None).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(msg) if msg.contains("2560")));
    }
}
