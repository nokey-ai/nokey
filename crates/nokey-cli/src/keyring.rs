use std::io::{self, Write as _};
use std::path::Path;
use std::str::FromStr as _;
use std::sync::Arc;

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::remote::{self, RemoteDestination, RemoteKind};
use nokey_provider::error::ProviderError;
use nokey_provider::file::migrate::{
    default_file_backend_dir, legacy_file_backend_dir, migrate_file_backend_dir,
};
use nokey_provider::file::{FileProvider, PasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::{BackendKind, ProviderCapabilities, SecretProvider};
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

/// Opens the configured keyring backend, and the remote server for user
/// secrets if `config.yaml` names one (see [`select_secrets`]).
pub fn open_keyring(
    cfg: &Config,
    dedicated_override: Option<bool>,
    keychain_unlocked: &dyn Fn(&Path) -> bool,
) -> Result<(KeyringStore, KeyringHandle), CliError> {
    let (store, handle) = open_local(cfg, dedicated_override, keychain_unlocked)?;
    Ok((select_secrets(cfg, dedicated_override, store), handle))
}

/// Points `local` at the remote server in `cfg.remote`, if there is one, for
/// user secrets. Trust anchors stay in `local`. `dedicated_override` asks for
/// one particular macOS keychain, so user secrets then stay in `local` too.
///
/// When the destination is not exactly the approved one, or cannot be used,
/// every operation on a user secret fails with the reason and nothing is sent.
/// Opening still succeeds: `auth`, `audit`, `config approve` and `remote
/// login` need only the trust store, and some of them are the way out.
#[must_use]
pub fn select_secrets(
    cfg: &Config,
    dedicated_override: Option<bool>,
    local: KeyringStore,
) -> KeyringStore {
    let secrets = match remote_secrets(cfg, dedicated_override, &local) {
        Ok(None) => return local,
        Ok(Some(remote)) => remote,
        Err(reason) => Arc::new(RefusedSecrets(reason)),
    };
    local.with_secrets(secrets)
}

/// Fails when `config.yaml` exists but did not load. The defaults in use then
/// may name another keyring than the file does, one with no trace of an
/// approved server, so no keyring can be trusted to hold the right secrets.
pub(crate) fn check_config_loaded(cfg: &Config) -> Result<(), String> {
    match &cfg.load_error {
        None => Ok(()),
        Some(err) => Err(format!(
            "config.yaml could not be loaded, so nokey cannot tell where your secrets are: {err}. Fix the file, then run 'nokey config validate'"
        )),
    }
}

fn remote_secrets(
    cfg: &Config,
    dedicated_override: Option<bool>,
    local: &KeyringStore,
) -> Result<Option<Arc<dyn SecretProvider>>, String> {
    check_config_loaded(cfg)?;
    if dedicated_override.is_some() {
        return Ok(None);
    }
    let Some(block) = &cfg.remote else {
        // Removing the block switches the source of every secret, so it needs
        // an approval too. Look for the record without reading it: the usual
        // answer is that there is none, and that must not cost a prompt.
        return match local.trust_store().has_item(remote::APPROVED_KEY) {
            Ok(false) => Ok(None),
            Ok(true) => Err(
                "config.yaml has no remote: block, but secrets are approved to come from a remote server. Restore the block, or run 'nokey config approve' in a terminal to use the local keyring"
                    .to_string(),
            ),
            Err(e) => Err(format!(
                "cannot check whether a remote server is approved: {e}"
            )),
        };
    };
    let dest = block.resolve()?;
    check_remote_built(dest.kind)?;
    let approved = remote::approved(local)
        .and_then(|record| remote::matches_record(Some(&dest), record.as_deref()))
        .map_err(|e| format!("cannot read the approved remote server: {e}"))?;
    if !approved {
        return Err(format!(
            "the remote: block in config.yaml ({dest}) is not approved, so nokey did not contact that server. If the block is right, run 'nokey config approve' in a terminal"
        ));
    }
    build_remote(&dest, local).map(Some)
}

/// Fails in a build that has no provider for `kind`.
pub(crate) fn check_remote_built(kind: RemoteKind) -> Result<(), String> {
    let (built, feature) = match kind {
        RemoteKind::Vault | RemoteKind::OpenBao => (cfg!(feature = "remote-vault"), "remote-vault"),
        RemoteKind::AwsSm => (cfg!(feature = "remote-aws-sm"), "remote-aws-sm"),
    };
    if built {
        Ok(())
    } else {
        Err(format!(
            "config.yaml has a remote: block, but this nokey was not built with remote servers (cargo feature {feature})"
        ))
    }
}

fn build_remote(
    dest: &RemoteDestination,
    local: &KeyringStore,
) -> Result<Arc<dyn SecretProvider>, String> {
    let credential = remote::load_credential(local, dest)
        .map_err(|e| format!("cannot read the remote server credential: {e}"))?
        .ok_or_else(|| format!(
            "no credential is stored for {dest}; one stored for another server or other settings is not sent there. Run 'nokey remote login' in a terminal"
        ))?;
    // `load_credential` returns the kind of credential `dest.auth` names.
    match (dest.kind, credential) {
        #[cfg(feature = "remote-vault")]
        (RemoteKind::Vault | RemoteKind::OpenBao, credential) => build_vault(dest, credential),
        #[cfg(feature = "remote-aws-sm")]
        (
            RemoteKind::AwsSm,
            remote::Credential::Aws {
                access_key_id,
                secret_access_key,
                session_token,
            },
        ) => {
            use nokey_provider::remote::{aws_sm::AwsSmProvider, sigv4::AwsCredentials};
            let credentials = AwsCredentials {
                access_key_id,
                secret_access_key,
                session_token,
            };
            let region = dest.region.as_deref().unwrap_or_default();
            AwsSmProvider::new(&dest.address, region, &dest.prefix, credentials)
                .map(|provider| Arc::new(provider) as Arc<dyn SecretProvider>)
                .map_err(|e| format!("{dest}: {e}"))
        }
        _ => Err(format!("this nokey cannot use {dest}")),
    }
}

#[cfg(feature = "remote-vault")]
fn build_vault(
    dest: &RemoteDestination,
    credential: remote::Credential,
) -> Result<Arc<dyn SecretProvider>, String> {
    use nokey_core::remote::{Credential, RemoteAuth};
    use nokey_provider::remote::auth::{AppRoleAuth, Authenticator, TokenAuth};
    use nokey_provider::remote::vault::{Flavour, KvVersion, VaultKvConfig, VaultKvProvider};

    let auth: Arc<dyn Authenticator> = match (credential, &dest.auth) {
        (Credential::Token(token), RemoteAuth::Token) => Arc::new(TokenAuth::new(token)),
        (Credential::AppRole { role_id, secret_id }, RemoteAuth::AppRole { mount }) => {
            Arc::new(AppRoleAuth::new(mount, role_id, secret_id))
        }
        _ => return Err(format!("this nokey cannot use {dest}")),
    };
    let flavour = match dest.kind {
        RemoteKind::OpenBao => Flavour::OpenBao,
        _ => Flavour::Vault,
    };
    let mut cfg = VaultKvConfig::new(&dest.address, flavour);
    cfg.server_namespace.clone_from(&dest.namespace);
    if let Some(mount) = &dest.mount {
        cfg.mount.clone_from(mount);
    }
    cfg.kv = match dest.kv_version {
        Some(1) => KvVersion::V1,
        _ => KvVersion::V2,
    };
    cfg.prefix.clone_from(&dest.prefix);
    cfg.ca_cert = dest.ca_cert.as_ref().map(|ca| ca.der.clone());
    let provider = VaultKvProvider::new(cfg, auth).map_err(|e| format!("{dest}: {e}"))?;
    Ok(Arc::new(provider))
}

/// Stands in for a remote server nokey will not talk to: every operation
/// fails with the reason.
struct RefusedSecrets(String);

impl RefusedSecrets {
    fn refuse<T>(&self) -> Result<T, ProviderError> {
        Err(ProviderError::Backend(self.0.clone()))
    }
}

#[async_trait]
impl SecretProvider for RefusedSecrets {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "refused",
            ..ProviderCapabilities::default()
        }
    }

    async fn get_raw(&self, _: Option<&str>, _: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        self.refuse()
    }

    async fn set_raw(
        &self,
        _: Option<&str>,
        _: &str,
        _: &[u8],
        _: Option<&str>,
    ) -> Result<(), ProviderError> {
        self.refuse()
    }

    async fn delete_raw(&self, _: Option<&str>, _: &str) -> Result<(), ProviderError> {
        self.refuse()
    }

    async fn list_keys(&self, _: Option<&str>) -> Result<Vec<String>, ProviderError> {
        self.refuse()
    }
}

/// Opens the configured local backend, running one-time legacy file-backend
/// directory migration first if applicable.
fn open_local(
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

        let lock_check = provider.clone();
        let mut store = KeyringStore::with_shared(provider.clone())
            .with_lock_check(Arc::new(move || lock_check.is_locked()));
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
