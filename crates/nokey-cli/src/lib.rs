pub mod app;
pub mod commands;
pub mod diff;
pub mod gate;
pub mod keyring;
#[cfg(target_os = "linux")]
pub mod pin_dialog;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nokey_core::audit::{AuditContext, AuditError};
use nokey_core::auth::AuthError;
use nokey_core::backup::BackupError;
use nokey_core::config::{self, Config, ConfigError};
use nokey_core::env::EnvError;
use nokey_core::error::StoreError;
use nokey_core::policy::PolicyError;
use nokey_core::session::{self, SessionError};
use nokey_core::trust::InternalKvStore;
use nokey_exec::ExecError;
use nokey_mcp::McpError;
use nokey_provider::error::ProviderError;
use nokey_provider::presence::{self, PresenceError};
use nokey_provider::store::KeyringStore;
use nokey_proxy::ProxyError;
use nokey_update::UpdateError;
use thiserror::Error;
use zeroize::Zeroizing;

pub use app::{Cli, build_clap_command, run_cli};
pub use keyring::KeyringHandle;

/// Unified error type returned by `nokey-cli` handlers.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Message(String),

    #[error(transparent)]
    Io(#[from] io::Error),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    Auth(#[from] AuthError),

    /// The PIN that guards reading secrets was not given.
    #[error("PIN authentication failed: {0}")]
    PinRefused(#[source] AuthError),

    #[error(transparent)]
    Audit(#[from] AuditError),

    #[error(transparent)]
    Backup(#[from] BackupError),

    #[error(transparent)]
    Session(#[from] SessionError),

    #[error(transparent)]
    Env(#[from] EnvError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Provider(#[from] ProviderError),

    #[error(transparent)]
    Exec(#[from] ExecError),

    #[error(transparent)]
    Proxy(#[from] ProxyError),

    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Agent(#[from] nokey_agent::AgentError),

    #[error(transparent)]
    Mcp(#[from] McpError),

    #[error(transparent)]
    Update(#[from] UpdateError),

    #[error(transparent)]
    Presence(#[from] PresenceError),

    #[error("failed to marshal JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl CliError {
    /// Formats an error with a static context prefix matching Go's `fmt.Errorf("<ctx>: %w", err)`.
    #[must_use]
    pub fn context(ctx: &str, err: impl std::fmt::Display) -> Self {
        Self::Message(format!("{ctx}: {err}"))
    }
}

/// Platform-independent representation of a stale Touch ID login-keychain item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleTouchIdInfo {
    pub service: String,
    pub label: String,
    pub delete_command: String,
}

pub type OpenKeyringFn =
    Box<dyn FnMut(&Config, Option<bool>) -> Result<(KeyringStore, KeyringHandle), CliError> + Send>;
pub type PresenceConfirmFn = Box<dyn FnMut(&str) -> Result<(), PresenceError> + Send>;
pub type AuthAuthenticateFn =
    Box<dyn FnMut(&str, Option<&dyn InternalKvStore>) -> Result<(), AuthError> + Send>;
pub type AuthSetupPinFn = Box<dyn FnMut() -> Result<String, AuthError> + Send>;
pub type AuthChangePinFn =
    Box<dyn FnMut(&str, Option<&dyn InternalKvStore>) -> Result<String, AuthError> + Send>;
pub type ExecRunFn = Box<
    dyn FnMut(
            &str,
            &[String],
            &BTreeMap<String, Zeroizing<String>>,
            &[String],
            bool,
        ) -> Result<i32, ExecError>
        + Send,
>;
pub type PromptSecretFn = Box<dyn FnMut(&str) -> Result<Zeroizing<String>, CliError> + Send>;
pub type ReadStdinLineFn = Box<dyn FnMut() -> Result<String, CliError> + Send>;
pub type ReadStdinAllFn = Box<dyn FnMut() -> Result<Zeroizing<String>, CliError> + Send>;
pub type IsStdinTtyFn = Box<dyn Fn() -> bool + Send>;
pub type DedicatedKeychainPathFn = Box<dyn Fn(&str) -> Option<PathBuf> + Send>;
pub type KeychainUnlockedFn = Box<dyn Fn(&Path) -> bool + Send>;
pub type ApplyKeychainSettingsFn = Box<dyn FnMut(&Path) -> Result<(), ProviderError> + Send>;
pub type FindStaleTouchIdItemFn =
    Box<dyn FnMut(&str, &str) -> Result<Option<StaleTouchIdInfo>, ProviderError> + Send>;
pub type DeleteOrphanStashFn = Box<dyn FnMut() -> Result<(), CliError> + Send>;
pub type FileExistsFn = Box<dyn Fn(&Path) -> bool + Send>;

/// Dependency-injection container for CLI execution, enabling deterministic
/// in-process testing of interactive, gated, and OS-specific commands.
pub struct RuntimeDeps {
    pub open_keyring: OpenKeyringFn,
    pub presence_confirm: PresenceConfirmFn,
    pub auth_authenticate: AuthAuthenticateFn,
    pub auth_setup_pin: AuthSetupPinFn,
    pub auth_change_pin: AuthChangePinFn,
    pub exec_run: ExecRunFn,
    pub prompt_secret: PromptSecretFn,
    pub read_stdin_line: ReadStdinLineFn,
    pub read_stdin_all: ReadStdinAllFn,
    pub is_stdin_tty: IsStdinTtyFn,
    pub stdout: Box<dyn Write + Send>,
    pub stderr: Box<dyn Write + Send>,
    pub is_macos: bool,
    pub dedicated_keychain_path: DedicatedKeychainPathFn,
    pub keychain_unlocked: KeychainUnlockedFn,
    pub apply_keychain_settings: ApplyKeychainSettingsFn,
    pub find_stale_touchid_item: FindStaleTouchIdItemFn,
    pub delete_orphan_stash: DeleteOrphanStashFn,
    pub file_exists: FileExistsFn,
    /// Optional config/session/audit directory override (`None` resolves via `nokey_core::config::config_dir()`).
    pub config_dir: Option<PathBuf>,
    /// Isolated audit encryption-key cache and in-process append lock.
    pub audit_ctx: Arc<AuditContext>,
    /// Optional `NOKEY_BACKEND` override (`None` reads `std::env::var("NOKEY_BACKEND")`;
    /// `Some(None)` simulates an unset env var; `Some(Some(b))` forces `b`).
    pub env_backend: Option<Option<String>>,
}

impl RuntimeDeps {
    /// Reads a value that will be stored from a hidden prompt, and refuses one
    /// that could not be decoded.
    pub fn prompt_new_secret(&mut self, prompt: &str) -> Result<Zeroizing<String>, CliError> {
        let typed = (self.prompt_secret)(prompt)?;
        nokey_core::typed::check_new(&typed).map_err(|e| CliError::Message(e.to_string()))?;
        Ok(typed)
    }

    /// Constructs production dependencies wired to real OS stdio, keyring,
    /// presence, auth, and subprocess execution.
    #[must_use]
    pub fn production() -> Self {
        Self {
            open_keyring: Box::new(|cfg, dedicated_override| {
                keyring::open_keyring(cfg, dedicated_override, &default_keychain_unlocked)
            }),
            presence_confirm: Box::new(|reason| presence::confirm_blocking(reason, None)),
            auth_authenticate: Box::new(nokey_core::auth::authenticate),
            auth_setup_pin: Box::new(nokey_core::auth::setup_pin),
            auth_change_pin: Box::new(nokey_core::auth::change_pin),
            exec_run: Box::new(|cmd, args, secrets, extra_env, redact| {
                nokey_exec::run(cmd, args, secrets, extra_env, redact)
            }),
            prompt_secret: Box::new(|_prompt| {
                if !io::stdin().is_terminal() {
                    return Err(CliError::Message(
                        "cannot read password: stdin is not a terminal".to_string(),
                    ));
                }
                let pw = rpassword::read_password()
                    .map_err(|e| CliError::Message(format!("read password: {e}")))?;
                Ok(Zeroizing::new(pw))
            }),
            read_stdin_line: Box::new(|| {
                let mut line = String::new();
                let mut reader = io::BufReader::new(io::stdin());
                reader
                    .read_line(&mut line)
                    .map_err(|e| CliError::Message(format!("failed to read stdin: {e}")))?;
                Ok(line)
            }),
            read_stdin_all: Box::new(|| {
                let mut buf = String::new();
                io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| CliError::Message(format!("failed to read from stdin: {e}")))?;
                Ok(Zeroizing::new(buf))
            }),
            is_stdin_tty: Box::new(|| io::stdin().is_terminal()),
            stdout: Box::new(io::stdout()),
            stderr: Box::new(io::stderr()),
            is_macos: cfg!(target_os = "macos"),
            dedicated_keychain_path: Box::new(default_dedicated_keychain_path),
            keychain_unlocked: Box::new(default_keychain_unlocked),
            apply_keychain_settings: Box::new(default_apply_keychain_settings),
            find_stale_touchid_item: Box::new(default_find_stale_touchid_item),
            delete_orphan_stash: Box::new(default_delete_orphan_stash),
            file_exists: Box::new(|path| !path.as_os_str().is_empty() && path.exists()),
            config_dir: None,
            audit_ctx: Arc::new(AuditContext::new()),
            env_backend: None,
        }
    }

    /// Resolves the effective configuration directory, honoring `self.config_dir`
    /// when set and falling back to `nokey_core::config::config_dir()`.
    pub fn resolve_config_dir(&self) -> Result<PathBuf, CliError> {
        match &self.config_dir {
            Some(dir) => Ok(dir.clone()),
            None => Ok(config::config_dir()?),
        }
    }

    /// Resolves the effective `config.yaml` path inside [`Self::resolve_config_dir`].
    pub fn resolve_config_path(&self) -> Result<PathBuf, CliError> {
        Ok(config::config_path_in(&self.resolve_config_dir()?))
    }

    /// Resolves `NOKEY_BACKEND` from `self.env_backend` if overridden, or from
    /// the process environment otherwise.
    #[must_use]
    pub fn resolve_env_backend(&self) -> Option<String> {
        match &self.env_backend {
            Some(val) => val.clone().filter(|s| !s.is_empty()),
            None => std::env::var("NOKEY_BACKEND")
                .ok()
                .filter(|s| !s.is_empty()),
        }
    }

    /// Checks whether a session ticket is valid in `self.config_dir` (or the
    /// default session directory when `None`).
    #[must_use]
    pub fn session_valid(&self, pin_hash: &str, ttl: std::time::Duration) -> bool {
        match &self.config_dir {
            Some(dir) => session::valid_in(dir, pin_hash, ttl),
            None => session::valid(pin_hash, ttl),
        }
    }

    /// Creates a session ticket in `self.config_dir` (or the default session
    /// directory when `None`).
    pub fn session_create(&self, pin_hash: &str) -> Result<(), SessionError> {
        match &self.config_dir {
            Some(dir) => session::create_in(dir, pin_hash),
            None => session::create(pin_hash),
        }
    }

    /// Clears any session ticket in `self.config_dir` (or the default session
    /// directory when `None`).
    pub fn session_clear(&self) -> Result<(), SessionError> {
        match &self.config_dir {
            Some(dir) => session::clear_in(dir),
            None => session::clear(),
        }
    }
}

/// Convenience helper invoking `run_cli` from an iterator of string-like args.
pub fn run_cli_args<I, S>(args: I, deps: &mut RuntimeDeps) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    run_cli(args.into_iter().map(Into::into), deps)
}

fn default_dedicated_keychain_path(name: &str) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        nokey_provider::macos::dedicated_keychain_path(name)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = name;
        None
    }
}

pub(crate) fn default_keychain_unlocked(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        nokey_provider::macos::keychain_unlocked(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn default_apply_keychain_settings(path: &Path) -> Result<(), ProviderError> {
    #[cfg(target_os = "macos")]
    {
        nokey_provider::macos::apply_keychain_settings(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Ok(())
    }
}

fn default_find_stale_touchid_item(
    service: &str,
    keychain_name: &str,
) -> Result<Option<StaleTouchIdInfo>, ProviderError> {
    #[cfg(target_os = "macos")]
    {
        Ok(
            nokey_provider::macos::find_stale_touchid_item(service, keychain_name)?.map(|item| {
                StaleTouchIdInfo {
                    delete_command: item.delete_command(),
                    service: item.service,
                    label: item.label,
                }
            }),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (service, keychain_name);
        Ok(None)
    }
}

fn default_delete_orphan_stash() -> Result<(), CliError> {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                "nokey",
                "-a",
                nokey_provider::macos::TOUCH_ID_ACCOUNT,
            ])
            .status();
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}
