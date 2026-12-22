use std::io::{self, Write as _};
use std::path::Path;
use std::str::FromStr as _;
use std::sync::Arc;

use nokey_core::config::Config;
use nokey_provider::error::ProviderError;
use nokey_provider::file::migrate::{
    default_file_backend_dir, legacy_file_backend_dir, migrate_file_backend_dir,
};
use nokey_provider::file::{FileProvider, PasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::BackendKind;
use zeroize::Zeroizing;

use crate::CliError;

type MigrateItemsFn = Box<dyn Fn() -> Result<usize, ProviderError> + Send + Sync>;

/// Auxiliary handle paired with [`KeyringStore`] for backend-specific operations
/// such as macOS ACL item migration.
pub struct KeyringHandle {
    migrate_items: Option<MigrateItemsFn>,
}

impl KeyringHandle {
    /// Creates a handle with no backend-specific migration hook.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            migrate_items: None,
        }
    }

    /// Creates a handle with a custom `migrate_all_items` hook (primarily for tests).
    #[must_use]
    pub fn with_migrate<F>(f: F) -> Self
    where
        F: Fn() -> Result<usize, ProviderError> + Send + Sync + 'static,
    {
        Self {
            migrate_items: Some(Box::new(f)),
        }
    }

    /// Re-creates keychain items with updated trusted-app ACLs on macOS.
    pub fn migrate_all_items(&self) -> Result<usize, ProviderError> {
        match &self.migrate_items {
            Some(f) => f(),
            None => Err(ProviderError::Unsupported(
                "keychain migration is only supported on macOS keychain".to_string(),
            )),
        }
    }
}

/// Dedicated passphrase prompt for macOS dedicated `.keychain-db` creation and
/// Touch ID passphrase setup. Unlike `file::TerminalPasswordPrompt`, it does
/// not print `"File-based keyring requires a password."`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacOsPassphrasePrompt;

impl PasswordPrompt for MacOsPassphrasePrompt {
    fn prompt(&self, prompt: &str) -> Result<Zeroizing<String>, ProviderError> {
        {
            let mut stderr = io::stderr().lock();
            write!(stderr, "{prompt}: ")?;
            stderr.flush()?;
        }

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

/// Computes whether biometrics (Touch ID) should be enabled for opening a
/// macOS dedicated keychain.
#[must_use]
pub fn use_biometrics(
    cfg: &Config,
    dedicated: bool,
    keychain_name: &str,
    keychain_unlocked: &dyn Fn(&Path) -> bool,
) -> bool {
    let bio = cfg.auth.use_biometrics.unwrap_or(true);
    if bio && dedicated && cfg.auth.biometrics_only_when_locked {
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = nokey_provider::macos::dedicated_keychain_path(keychain_name)
                && keychain_unlocked(&path)
            {
                return false;
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (keychain_name, keychain_unlocked);
        }
    }
    bio
}

/// Opens the configured keyring backend, running one-time legacy file-backend
/// directory migration first if applicable.
pub fn open_keyring(
    cfg: &Config,
    dedicated_override: Option<bool>,
    keychain_unlocked: &dyn Fn(&Path) -> bool,
) -> Result<(KeyringStore, KeyringHandle), CliError> {
    if let (Some(old_dir), Some(new_dir)) = (legacy_file_backend_dir(), default_file_backend_dir())
        && old_dir != new_dir
    {
        migrate_file_backend_dir(&old_dir, &new_dir)?;
    }

    let kind = BackendKind::from_str(&cfg.default_backend)?;
    let service_name = if cfg.service_name.is_empty() {
        "nokey".to_string()
    } else {
        cfg.service_name.clone()
    };

    let dedicated = dedicated_override.unwrap_or_else(|| cfg.keyring.dedicated.unwrap_or(false));
    let keychain_name = if dedicated && cfg.keyring.name.is_empty() {
        "nokey".to_string()
    } else {
        cfg.keyring.name.clone()
    };
    let bio = use_biometrics(cfg, dedicated, &keychain_name, keychain_unlocked);

    match kind {
        BackendKind::Memory => {
            let provider = Arc::new(MemoryProvider::new());
            Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
        }
        BackendKind::File => {
            let provider = Arc::new(FileProvider::open_default()?);
            Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
        }
        BackendKind::MacOsKeychain => open_macos(&service_name, dedicated, &keychain_name, bio),
        BackendKind::SecretService => open_secret_service(&service_name),
        BackendKind::Keyctl => open_keyctl(&service_name),
        BackendKind::Wincred => open_wincred(&service_name),
        BackendKind::Auto => open_auto(&service_name, dedicated, &keychain_name, bio),
    }
}

fn open_macos(
    service_name: &str,
    dedicated: bool,
    keychain_name: &str,
    use_biometrics: bool,
) -> Result<(KeyringStore, KeyringHandle), CliError> {
    #[cfg(target_os = "macos")]
    {
        use nokey_provider::macos::{MacOsConfig, MacOsProvider};

        let provider = Arc::new(MacOsProvider::new(MacOsConfig {
            service_name: service_name.to_string(),
            dedicated,
            keychain_name: keychain_name.to_string(),
            keychain_path: None,
            use_biometrics,
            biometrics_only_when_locked: false,
            password_prompt: Some(Arc::new(MacOsPassphrasePrompt)),
        })?);

        let mut store = KeyringStore::with_shared(provider.clone());
        if dedicated && let Some(hook) = provider.trust_build_hook() {
            store = store
                .with_unlock_hook(provider.unlock_hook())
                .with_trust_build_hook(hook);
        }
        let handle = KeyringHandle::with_migrate(move || provider.migrate_all_items());
        Ok((store, handle))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (service_name, dedicated, keychain_name, use_biometrics);
        Err(CliError::Provider(ProviderError::Unsupported(
            "macOS keychain backend is only available on macOS".to_string(),
        )))
    }
}

fn open_secret_service(service_name: &str) -> Result<(KeyringStore, KeyringHandle), CliError> {
    #[cfg(target_os = "linux")]
    {
        use nokey_provider::linux::SecretServiceProvider;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let provider = Arc::new(rt.block_on(SecretServiceProvider::connect(service_name))?);
        Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = service_name;
        Err(CliError::Provider(ProviderError::Unsupported(
            "secret-service backend is only available on Linux".to_string(),
        )))
    }
}

fn open_keyctl(service_name: &str) -> Result<(KeyringStore, KeyringHandle), CliError> {
    #[cfg(target_os = "linux")]
    {
        use nokey_provider::linux::{KeyctlProvider, KeyctlScope};

        let provider = Arc::new(KeyctlProvider::new(service_name, KeyctlScope::User));
        Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = service_name;
        Err(CliError::Provider(ProviderError::Unsupported(
            "keyctl backend is only available on Linux".to_string(),
        )))
    }
}

fn open_wincred(service_name: &str) -> Result<(KeyringStore, KeyringHandle), CliError> {
    #[cfg(target_os = "windows")]
    {
        use nokey_provider::windows::WindowsWincredProvider;

        let provider = Arc::new(WindowsWincredProvider::new(service_name));
        Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = service_name;
        Err(CliError::Provider(ProviderError::Unsupported(
            "wincred backend is only available on Windows".to_string(),
        )))
    }
}

fn open_auto(
    service_name: &str,
    dedicated: bool,
    keychain_name: &str,
    use_biometrics: bool,
) -> Result<(KeyringStore, KeyringHandle), CliError> {
    #[cfg(target_os = "macos")]
    {
        open_macos(service_name, dedicated, keychain_name, use_biometrics)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = (dedicated, keychain_name, use_biometrics);
        use nokey_provider::linux::LinuxProvider;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let provider = Arc::new(rt.block_on(LinuxProvider::auto(service_name))?);
        Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
    }
    #[cfg(target_os = "windows")]
    {
        let _ = (dedicated, keychain_name, use_biometrics);
        open_wincred(service_name)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (service_name, dedicated, keychain_name, use_biometrics);
        let provider = Arc::new(FileProvider::open_default()?);
        Ok((KeyringStore::with_shared(provider), KeyringHandle::noop()))
    }
}
