pub mod jwe;
pub mod migrate;
pub mod percent;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use tempfile::Builder;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

/// Strategy for obtaining the passphrase used to encrypt/decrypt `file` backend entries.
pub trait PasswordPrompt: Send + Sync {
    /// Prompts the user (or returns a test passphrase) for the file keyring.
    fn prompt(&self, prompt: &str) -> Result<Zeroizing<String>, ProviderError>;
}

/// Interactive terminal prompt using `rpassword` on stderr/tty.
#[derive(Debug, Default, Clone, Copy)]
pub struct TerminalPasswordPrompt;

impl PasswordPrompt for TerminalPasswordPrompt {
    fn prompt(&self, prompt: &str) -> Result<Zeroizing<String>, ProviderError> {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "File-based keyring requires a password.")?;
        write!(stderr, "{prompt}: ")?;
        stderr.flush()?;
        drop(stderr);

        let pw = rpassword::read_password().map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                ProviderError::Cancelled("password prompt cancelled".to_string())
            } else {
                ProviderError::Io(e)
            }
        })?;
        let _ = writeln!(io::stderr());
        Ok(Zeroizing::new(pw))
    }
}

/// Fixed passphrase prompt for tests and non-interactive fixtures.
#[derive(Debug, Clone)]
pub struct StaticPasswordPrompt {
    password: Zeroizing<String>,
}

impl StaticPasswordPrompt {
    /// Creates a prompt that always returns `password`.
    #[must_use]
    pub fn new(password: impl Into<String>) -> Self {
        Self {
            password: Zeroizing::new(password.into()),
        }
    }
}

impl PasswordPrompt for StaticPasswordPrompt {
    fn prompt(&self, _prompt: &str) -> Result<Zeroizing<String>, ProviderError> {
        Ok(self.password.clone())
    }
}

/// Closure-backed password prompt useful for testing prompt caching and cancellation.
pub struct FnPasswordPrompt<F>(pub F);

impl<F> PasswordPrompt for FnPasswordPrompt<F>
where
    F: Fn(&str) -> Result<Zeroizing<String>, ProviderError> + Send + Sync,
{
    fn prompt(&self, prompt: &str) -> Result<Zeroizing<String>, ProviderError> {
        (self.0)(prompt)
    }
}

/// JWE-encrypted local directory keyring backend compatible with `github.com/byteness/keyring`.
#[derive(Clone)]
pub struct FileProvider {
    dir: PathBuf,
    prompt: Arc<dyn PasswordPrompt>,
    cached_password: Arc<Mutex<Option<Zeroizing<String>>>>,
}

impl std::fmt::Debug for FileProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileProvider")
            .field("dir", &self.dir)
            .finish()
    }
}

impl FileProvider {
    /// Creates a [`FileProvider`] storing JWE files in `dir` and prompting via `prompt`.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, prompt: Arc<dyn PasswordPrompt>) -> Self {
        Self {
            dir: dir.into(),
            prompt,
            cached_password: Arc::new(Mutex::new(None)),
        }
    }

    /// Creates a [`FileProvider`] using the interactive terminal password prompt.
    #[must_use]
    pub fn with_terminal_prompt(dir: impl Into<PathBuf>) -> Self {
        Self::new(dir, Arc::new(TerminalPasswordPrompt))
    }

    /// Opens the default `~/.config/nokey/keyring` directory, running one-time
    /// legacy `~/.config/nokey` migration if needed.
    pub fn open_default() -> Result<Self, ProviderError> {
        let dir = migrate::default_file_backend_dir().ok_or_else(|| {
            ProviderError::Backend("failed to determine user home directory".to_string())
        })?;
        if let Some(old_dir) = migrate::legacy_file_backend_dir()
            && old_dir != dir
        {
            migrate::migrate_file_backend_dir(&old_dir, &dir)?;
        }
        Ok(Self::with_terminal_prompt(dir))
    }

    /// Returns the keyring directory path.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Clears and zeroizes any cached passphrase held by this provider.
    pub fn clear_cached_password(&self) {
        if let Ok(mut guard) = self.cached_password.lock() {
            *guard = None;
        }
    }

    fn check_namespace(namespace: Option<&str>) -> Result<(), ProviderError> {
        if let Some(ns) = namespace
            && !ns.is_empty()
        {
            return Err(ProviderError::Unsupported(
                "namespaces are not supported by the file backend".to_string(),
            ));
        }
        Ok(())
    }

    fn resolve_dir(&self) -> Result<(), ProviderError> {
        if self.dir.as_os_str().is_empty() {
            return Err(ProviderError::Backend(
                "no directory provided for file keyring".to_string(),
            ));
        }

        match fs::metadata(&self.dir) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(ProviderError::Backend(format!(
                        "{} is a file, not a directory",
                        self.dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                migrate::create_dir_0700(&self.dir)?;
            }
            Err(e) => return Err(ProviderError::Io(e)),
        }
        Ok(())
    }

    fn unlock_password(&self) -> Result<Zeroizing<String>, ProviderError> {
        let mut guard = self.cached_password.lock().map_err(|_| {
            ProviderError::Backend("file provider password lock poisoned".to_string())
        })?;
        if let Some(pw) = guard.as_ref() {
            return Ok(pw.clone());
        }

        self.resolve_dir()?;
        let msg = format!("Enter passphrase to unlock {:?}", self.dir);
        let pw = self.prompt.prompt(&msg)?;
        if !pw.is_empty() {
            *guard = Some(pw.clone());
        }
        Ok(pw)
    }

    fn forget_password(&self) {
        if let Ok(mut guard) = self.cached_password.lock() {
            *guard = None;
        }
    }

    fn entry_path(&self, key: &str) -> Result<PathBuf, ProviderError> {
        if key.is_empty() {
            return Err(ProviderError::InvalidKey("key cannot be empty".to_string()));
        }
        if key == "." || key == ".." {
            return Err(ProviderError::InvalidKey(format!(
                "invalid keyring entry key {key:?}"
            )));
        }
        let encoded = percent::encode(key, "/");
        Ok(self.dir.join(encoded))
    }

    /// Synchronously retrieves raw bytes for `key`.
    pub fn get_sync(&self, key: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.resolve_dir()?;
        let path = self.entry_path(key)?;
        let compact = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(ProviderError::NotFound(key.to_string()));
            }
            Err(e) => return Err(ProviderError::Io(e)),
        };

        let password = self.unlock_password()?;
        let plaintext = jwe::decrypt_jwe(&compact, &password)?;
        let item = jwe::KeyringItem::from_json_bytes(&plaintext)?;
        Ok(item.data)
    }

    /// Synchronously stores `value` under `key` using atomic `0o600` temp-file replacement.
    pub fn set_sync(
        &self,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        self.resolve_dir()?;
        let path = self.entry_path(key)?;
        let item = jwe::KeyringItem {
            key: key.to_string(),
            data: Zeroizing::new(value.to_vec()),
            label: label.unwrap_or_default().to_string(),
            description: String::new(),
            keychain_not_trust_application: false,
            keychain_not_synchronizable: false,
        };
        let json = item.to_json_bytes()?;
        let password = self.unlock_password()?;
        // The first entry decides the passphrase. Later ones must keep to it,
        // even if it was mistyped this way before nokey refused it.
        if let Err(e) = nokey_core::typed::check_new(&password)
            && self.list_sync()?.is_empty()
        {
            self.forget_password();
            return Err(ProviderError::Backend(e.to_string()));
        }
        let compact = jwe::encrypt_jwe(&json, &password)?;

        let mut tmp = Builder::new()
            .prefix(".nokey-tmp-")
            .tempfile_in(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.as_file_mut().write_all(compact.as_bytes())?;
        tmp.as_file_mut().flush()?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path).map_err(|e| ProviderError::Io(e.error))?;
        Ok(())
    }

    /// Synchronously deletes `key`.
    pub fn delete_sync(&self, key: &str) -> Result<(), ProviderError> {
        self.resolve_dir()?;
        let path = self.entry_path(key)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(ProviderError::NotFound(key.to_string()))
            }
            Err(e) => Err(ProviderError::Io(e)),
        }
    }

    /// Synchronously lists all keys stored in the directory.
    pub fn list_sync(&self) -> Result<Vec<String>, ProviderError> {
        self.resolve_dir()?;
        let mut keys = Vec::new();
        for entry_res in fs::read_dir(&self.dir)? {
            let entry = entry_res?;
            if entry.file_type()?.is_dir() {
                continue;
            }
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if name.starts_with('.') || name.ends_with(".tmp") {
                continue;
            }
            keys.push(percent::decode(&name)?);
        }
        keys.sort();
        Ok(keys)
    }
}

#[async_trait]
impl SecretProvider for FileProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "file",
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
            .map_err(|e| ProviderError::Backend(format!("file provider task failed: {e}")))?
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
            .map_err(|e| ProviderError::Backend(format!("file provider task failed: {e}")))?
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        let key = key.to_string();
        tokio::task::spawn_blocking(move || this.delete_sync(&key))
            .await
            .map_err(|e| ProviderError::Backend(format!("file provider task failed: {e}")))?
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Self::check_namespace(namespace)?;
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.list_sync())
            .await
            .map_err(|e| ProviderError::Backend(format!("file provider task failed: {e}")))?
    }
}

impl InternalKvStore for FileProvider {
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

impl LocalTrustStore for FileProvider {
    fn backend_name(&self) -> &'static str {
        "file"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn undecodable_passphrase_cannot_start_a_keyring_but_still_opens_one() {
        let dir = TempDir::new().unwrap();
        let prompt = Arc::new(StaticPasswordPrompt::new("caf\u{FFFD}"));

        let fp = FileProvider::new(dir.path(), prompt.clone());
        let err = fp.set_sync("API_KEY", b"v", None).unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "{err}");
        assert!(fp.list_sync().unwrap().is_empty());

        // A keyring that was already encrypted with such a passphrase.
        let item = jwe::KeyringItem {
            key: "OLD".to_string(),
            data: Zeroizing::new(b"old".to_vec()),
            label: String::new(),
            description: String::new(),
            keychain_not_trust_application: false,
            keychain_not_synchronizable: false,
        };
        let sealed = jwe::encrypt_jwe(&item.to_json_bytes().unwrap(), "caf\u{FFFD}").unwrap();
        fs::write(dir.path().join("OLD"), sealed).unwrap();
        let fp = FileProvider::new(dir.path(), prompt);
        assert_eq!(fp.get_sync("OLD").unwrap().as_slice(), b"old");
        fp.set_sync("NEW", b"new", None).unwrap();
        assert_eq!(fp.get_sync("NEW").unwrap().as_slice(), b"new");
    }

    #[tokio::test]
    async fn file_provider_crud_permissions_prompt_caching_and_binary_internal() {
        let dir = TempDir::new().unwrap();
        let prompt_calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = prompt_calls.clone();
        let prompt = Arc::new(FnPasswordPrompt(move |_: &str| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new("test-passphrase".to_string()))
        }));

        let fp = FileProvider::new(dir.path(), prompt);

        // Getting nonexistent key returns NotFound without prompting for password.
        assert!(
            fp.get_raw(None, "MISSING")
                .await
                .unwrap_err()
                .is_not_found()
        );
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 0);

        // Set + Get + List + Delete
        fp.set_raw(None, "API_KEY", b"secret-val", Some("nokey: API_KEY"))
            .await
            .unwrap();
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

        // Second operation uses cached password.
        assert_eq!(
            fp.get_raw(None, "API_KEY").await.unwrap().as_slice(),
            b"secret-val"
        );
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

        // Verify 0600 file permissions on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("API_KEY"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Percent-encoded key on disk
        fp.set_raw(None, "org/repo%token", b"tok", None)
            .await
            .unwrap();
        assert!(dir.path().join("org%2Frepo%25token").exists());
        assert_eq!(
            fp.list_keys(None).await.unwrap(),
            vec!["API_KEY", "org/repo%token"]
        );

        // Namespaces rejected cleanly
        assert!(matches!(
            fp.get_raw(Some("prod"), "API_KEY").await,
            Err(ProviderError::Unsupported(_))
        ));

        // InternalKvStore raw binary bytes
        fp.set_internal_bytes("__nokey_bin__", &[0xde, 0xad, 0x00, 0xbe, 0xef])
            .unwrap();
        assert_eq!(
            fp.get_internal_bytes("__nokey_bin__").unwrap(),
            vec![0xde, 0xad, 0x00, 0xbe, 0xef]
        );

        fp.delete_raw(None, "API_KEY").await.unwrap();
        assert!(
            fp.get_raw(None, "API_KEY")
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[test]
    fn poisoned_password_lock_fails_closed() {
        let dir = TempDir::new().unwrap();
        let fp = FileProvider::new(dir.path(), Arc::new(StaticPasswordPrompt::new("pw")));
        fp.set_sync("K", b"v", None).unwrap();
        let cached = fp.cached_password.clone();
        let _ = std::thread::spawn(move || {
            let _guard = cached.lock().unwrap();
            panic!("poison the lock");
        })
        .join();

        let err = fp.get_sync("K").unwrap_err();
        assert!(matches!(err, ProviderError::Backend(ref m) if m.contains("lock poisoned")));
        assert!(fp.set_sync("K2", b"v", None).is_err());
        assert!(!dir.path().join("K2").exists());
        // clear_cached_password tolerates the poisoned lock.
        fp.clear_cached_password();
    }
}
