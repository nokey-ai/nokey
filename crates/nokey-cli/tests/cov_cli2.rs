//! Coverage for `keychain`, `proxy`, `mcp`, `config` and `update` commands and
//! for `keyring` backend selection. Commands run in-process through
//! `run_cli_args` with injected `RuntimeDeps`; the few paths that call the real
//! `open_keyring` run the `nokey` binary with `HOME` pointed at a temp dir and
//! the in-memory backend.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nokey_cli::app::AppContext;
use nokey_cli::{CliError, KeyringHandle, RuntimeDeps, StaleTouchIdInfo, run_cli_args};
use nokey_core::approval;
use nokey_core::audit::AuditContext;
use nokey_core::auth::{AuthError, hash_pin_argon2id};
use nokey_core::config::Config;
use nokey_core::error::StoreError;
use nokey_core::policy;
use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::{KeyringStore, MIGRATED_TO_DEDICATED_KEY};
use nokey_provider::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------------

/// [`MemoryProvider`] wrapper whose operations can be made to fail on demand.
#[derive(Default)]
struct FlakyProvider {
    inner: MemoryProvider,
    fail_get: AtomicBool,
    fail_set: AtomicBool,
    fail_list: AtomicBool,
    /// Stores a different value than the one written.
    mangle_set: AtomicBool,
    fail_internal_delete: Mutex<HashSet<String>>,
    fail_internal_get: Mutex<HashSet<String>>,
    fail_internal_set: Mutex<HashSet<String>>,
}

impl FlakyProvider {
    fn backend_err(op: &str) -> ProviderError {
        ProviderError::Backend(format!("injected {op} failure"))
    }

    fn fail_internal_get_of(&self, key: &str) {
        self.fail_internal_get
            .lock()
            .unwrap()
            .insert(key.to_string());
    }

    fn fail_internal_set_of(&self, key: &str) {
        self.fail_internal_set
            .lock()
            .unwrap()
            .insert(key.to_string());
    }
}

#[async_trait]
impl SecretProvider for FlakyProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.inner.capabilities()
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if self.fail_get.load(Ordering::SeqCst) {
            return Err(Self::backend_err("get"));
        }
        self.inner.get_raw(namespace, key).await
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        label: Option<&str>,
    ) -> Result<(), ProviderError> {
        if self.fail_set.load(Ordering::SeqCst) {
            return Err(Self::backend_err("set"));
        }
        if self.mangle_set.load(Ordering::SeqCst) {
            let mut other = value.to_vec();
            other.extend_from_slice(b"-mangled");
            return self.inner.set_raw(namespace, key, &other, label).await;
        }
        self.inner.set_raw(namespace, key, value, label).await
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        self.inner.delete_raw(namespace, key).await
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        if self.fail_list.load(Ordering::SeqCst) {
            return Err(Self::backend_err("list"));
        }
        self.inner.list_keys(namespace).await
    }
}

impl InternalKvStore for FlakyProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        if self.fail_internal_delete.lock().unwrap().contains(key) {
            return Err(StoreError::Backend(format!("injected delete of {key}")));
        }
        self.inner.delete_internal(key)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        if self.fail_internal_get.lock().unwrap().contains(key) {
            return Err(StoreError::Backend(format!("injected read of {key}")));
        }
        self.inner.get_internal_bytes(key)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        if self.fail_internal_set.lock().unwrap().contains(key) {
            return Err(StoreError::Backend(format!("injected write of {key}")));
        }
        self.inner.set_internal_bytes(key, value)
    }
}

impl LocalTrustStore for FlakyProvider {
    fn backend_name(&self) -> &'static str {
        "flaky-memory"
    }
}

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writer that fails any write whose bytes contain `needle`.
struct FailOn(&'static str);

impl Write for FailOn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if String::from_utf8_lossy(buf).contains(self.0) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdout closed"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct State {
    presence_calls: Vec<String>,
    presence_results: VecDeque<Result<(), PresenceError>>,
    auth_calls: usize,
    auth_results: VecDeque<Result<(), AuthError>>,
    prompt_secrets: VecDeque<String>,
    stdin_lines: VecDeque<String>,
    is_tty: bool,
    is_macos: bool,
    open_login_err: Option<String>,
    open_dedicated_err: Option<String>,
    migrate_result: Option<Result<usize, String>>,
    stale_err: Option<String>,
    stale: Option<StaleTouchIdInfo>,
    dedicated_path: Option<PathBuf>,
    apply_err: Option<String>,
    applied: Vec<PathBuf>,
    orphan_err: Option<String>,
    orphan_deletes: usize,
    existing_files: Vec<PathBuf>,
    /// The keyring is locked, so reading it prompts.
    locked: bool,
    unlock_prompts: usize,
    /// Locks the keyring when the proxy next asks whether it is locked, which
    /// is never in the middle of a reload.
    lock_at_next_check: bool,
}

struct Harness {
    dir: TempDir,
    login: Arc<FlakyProvider>,
    dedicated: Arc<FlakyProvider>,
    rt: tokio::runtime::Runtime,
    state: Arc<Mutex<State>>,
    stdout: SharedBuf,
    stderr: SharedBuf,
}

impl Harness {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let state = State {
            dedicated_path: Some(dir.path().join("nokey.keychain-db")),
            ..State::default()
        };
        Self {
            dir,
            login: Arc::new(FlakyProvider::default()),
            dedicated: Arc::new(FlakyProvider::default()),
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            state: Arc::new(Mutex::new(state)),
            stdout: SharedBuf::default(),
            stderr: SharedBuf::default(),
        }
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn store(&self) -> KeyringStore {
        KeyringStore::with_shared(self.login.clone())
    }

    fn dedicated_store(&self) -> KeyringStore {
        KeyringStore::with_shared(self.dedicated.clone())
    }

    fn set_secret(&self, key: &str, val: &str) {
        self.rt.block_on(self.store().set(key, val)).unwrap();
    }

    fn set_dedicated_secret(&self, key: &str, val: &str) {
        self.rt
            .block_on(self.dedicated_store().set(key, val))
            .unwrap();
    }

    fn get_secret(&self, store: &KeyringStore, key: &str) -> Option<String> {
        match self.rt.block_on(store.get(key)) {
            Ok(v) => Some(v.as_str().to_string()),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("get({key}): {e}"),
        }
    }

    fn write_config(&self, yaml: &str) {
        fs::write(self.dir.path().join("config.yaml"), yaml).unwrap();
    }

    fn write_policy(&self, yaml: &str) {
        fs::write(self.dir.path().join("policies.yaml"), yaml).unwrap();
    }

    fn write_and_approve_policy(&self, yaml: &str) {
        self.write_policy(yaml);
        approval::store(
            &self.store(),
            &policy::digest(yaml.as_bytes()),
            chrono::Utc::now(),
        )
        .unwrap();
    }

    fn set_pin(&self, pin: &str) {
        let hash = hash_pin_argon2id(pin).unwrap();
        self.store().set_pin_hash(&hash).unwrap();
    }

    fn audit_ops(&self) -> Vec<(String, String, bool)> {
        AuditContext::new()
            .load_in(&self.store(), self.dir.path())
            .map(|log| {
                log.entries
                    .into_iter()
                    .map(|e| (e.operation, e.auth_method, e.success))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.stdout.0.lock().unwrap().clear();
        self.stderr.0.lock().unwrap().clear();
        let mut deps = self.deps();
        let code = run_cli_args(
            std::iter::once("nokey").chain(args.iter().copied()),
            &mut deps,
        );
        (code, self.stdout.text(), self.stderr.text())
    }

    /// Runs with a stdout that fails on the write containing `needle`, and
    /// checks the command reports it.
    fn run_stdout_fails(&self, args: &[&str], needle: &'static str) {
        self.stderr.0.lock().unwrap().clear();
        let mut deps = self.deps();
        deps.stdout = Box::new(FailOn(needle));
        let code = run_cli_args(
            std::iter::once("nokey").chain(args.iter().copied()),
            &mut deps,
        );
        let err = self.stderr.text();
        assert_eq!(code, 1, "{args:?} / {needle:?}: {err}");
        assert!(
            err.contains("stdout closed"),
            "{args:?} / {needle:?}: {err}"
        );
    }

    fn app(&self, deps: &mut RuntimeDeps) -> AppContext {
        AppContext::load(None, deps).unwrap()
    }

    fn deps(&self) -> RuntimeDeps {
        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(self.dir.path().to_path_buf());
        deps.audit_ctx = Arc::new(AuditContext::new());
        deps.env_backend = Some(None);
        deps.stdout = Box::new(self.stdout.clone());
        deps.stderr = Box::new(self.stderr.clone());
        deps.is_macos = self.st().is_macos;

        let (login, dedicated, s) = (
            self.login.clone(),
            self.dedicated.clone(),
            self.state.clone(),
        );
        deps.open_keyring = Box::new(move |cfg, dedicated_override| {
            let use_dedicated =
                dedicated_override.unwrap_or_else(|| cfg.keyring.dedicated.unwrap_or(false));
            let g = s.lock().unwrap();
            let err = if use_dedicated {
                g.open_dedicated_err.clone()
            } else {
                g.open_login_err.clone()
            };
            if let Some(msg) = err {
                return Err(CliError::Message(msg));
            }
            let migrate = g.migrate_result.clone();
            drop(g);
            let handle = match migrate {
                Some(res) => {
                    KeyringHandle::with_migrate(move || res.clone().map_err(ProviderError::Backend))
                }
                None => KeyringHandle::noop(),
            };
            let store = if use_dedicated {
                KeyringStore::with_shared(dedicated.clone())
            } else {
                KeyringStore::with_shared(login.clone())
            };
            let (check, unlock) = (s.clone(), s.clone());
            let store = store
                .with_lock_check(Arc::new(move || {
                    let mut g = check.lock().unwrap();
                    if std::mem::take(&mut g.lock_at_next_check) {
                        g.locked = true;
                    }
                    g.locked
                }))
                .with_unlock_hook(Arc::new(move || {
                    let mut g = unlock.lock().unwrap();
                    if g.locked {
                        g.unlock_prompts += 1;
                        return Err(ProviderError::Cancelled("user cancel".to_string()));
                    }
                    Ok(())
                }));
            Ok((store, handle))
        });

        let s = self.state.clone();
        deps.presence_confirm = Box::new(move |reason| {
            let mut g = s.lock().unwrap();
            g.presence_calls.push(reason.to_string());
            g.presence_results.pop_front().unwrap_or(Ok(()))
        });
        let s = self.state.clone();
        deps.auth_authenticate = Box::new(move |_hash, _backoff| {
            let mut g = s.lock().unwrap();
            g.auth_calls += 1;
            g.auth_results.pop_front().unwrap_or(Ok(()))
        });
        let s = self.state.clone();
        deps.prompt_secret = Box::new(move |_| {
            let v = s.lock().unwrap().prompt_secrets.pop_front();
            Ok(Zeroizing::new(v.unwrap_or_else(|| "test-pw".to_string())))
        });
        let s = self.state.clone();
        deps.read_stdin_line = Box::new(move || {
            Ok(s.lock()
                .unwrap()
                .stdin_lines
                .pop_front()
                .unwrap_or_default())
        });
        let s = self.state.clone();
        deps.is_stdin_tty = Box::new(move || s.lock().unwrap().is_tty);
        let s = self.state.clone();
        deps.dedicated_keychain_path = Box::new(move |_| s.lock().unwrap().dedicated_path.clone());
        let s = self.state.clone();
        deps.apply_keychain_settings = Box::new(move |p| {
            let mut g = s.lock().unwrap();
            if let Some(msg) = g.apply_err.clone() {
                return Err(ProviderError::Backend(msg));
            }
            g.applied.push(p.to_path_buf());
            Ok(())
        });
        let s = self.state.clone();
        deps.find_stale_touchid_item = Box::new(move |_, _| {
            let g = s.lock().unwrap();
            match &g.stale_err {
                Some(msg) => Err(ProviderError::Backend(msg.clone())),
                None => Ok(g.stale.clone()),
            }
        });
        let s = self.state.clone();
        deps.delete_orphan_stash = Box::new(move || {
            let mut g = s.lock().unwrap();
            if let Some(msg) = g.orphan_err.clone() {
                return Err(CliError::Message(msg));
            }
            g.orphan_deletes += 1;
            Ok(())
        });
        let s = self.state.clone();
        deps.file_exists =
            Box::new(move |p| s.lock().unwrap().existing_files.iter().any(|f| f == p));
        deps
    }
}

fn dedicated_config(h: &Harness) {
    h.write_config("keyring:\n  dedicated: true\n");
}

// ---------------------------------------------------------------------------
// keychain backup / restore
// ---------------------------------------------------------------------------

#[test]
fn backup_with_pin_authenticates_and_audits_pin_method() {
    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v1");
    h.set_pin("1234");
    {
        let mut g = h.st();
        g.stdin_lines.push_back("backup-pw\r\n".to_string());
    }
    let out_path = h.dir.path().join("snap.enc");
    let (code, out, err) = h.run(&[
        "keychain",
        "backup",
        "--out",
        out_path.to_str().unwrap(),
        "--password-stdin",
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Wrote 1 secret(s)"), "{out}");
    assert!(out_path.is_file());
    assert_eq!(h.st().auth_calls, 1);
    assert!(
        h.audit_ops()
            .iter()
            .any(|(op, m, ok)| op == "keychain:backup" && m == "pin" && *ok),
        "{:?}",
        h.audit_ops()
    );

    // The password read from stdin had its CRLF stripped: it decrypts.
    let blob = nokey_core::backup::read(&out_path).unwrap();
    let payload = nokey_core::backup::decrypt(&blob, "backup-pw").unwrap();
    assert_eq!(payload.secrets["API_KEY"], "v1");
    assert!(!payload.secrets.keys().any(|k| k.starts_with("__nokey_")));
}

#[test]
fn backup_pin_failure_stops_before_writing() {
    let h = Harness::new();
    h.set_secret("API_KEY", "v1");
    h.set_pin("1234");
    h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
    let out_path = h.dir.path().join("snap.enc");
    let (code, _, err) = h.run(&["keychain", "backup", "--out", out_path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("load secrets"), "{err}");
    assert!(!out_path.exists());
}

#[test]
fn backup_password_sources_are_validated() {
    let h = Harness::new();
    h.set_secret("API_KEY", "v1");
    let out_path = h.dir.path().join("snap.enc");
    let out = out_path.to_str().unwrap();

    // --password-stdin refuses a terminal.
    h.st().is_tty = true;
    let (code, _, err) = h.run(&["keychain", "backup", "--out", out, "--password-stdin"]);
    assert_eq!(code, 1);
    assert!(err.contains("requires a non-terminal stdin"), "{err}");

    // The prompt refuses a non-terminal.
    h.st().is_tty = false;
    let (code, _, err) = h.run(&["keychain", "backup", "--out", out]);
    assert_eq!(code, 1);
    assert!(err.contains("Backup password: "), "{err}");
    assert!(err.contains("stdin is not a terminal"), "{err}");

    // An empty password is refused.
    {
        let mut g = h.st();
        g.is_tty = true;
        g.prompt_secrets.push_back(String::new());
    }
    let (code, _, err) = h.run(&["keychain", "backup", "--out", out]);
    assert_eq!(code, 1);
    assert!(err.contains("password cannot be empty"), "{err}");
    assert!(!out_path.exists());
}

#[test]
fn undecodable_typed_input_is_not_stored() {
    let h = Harness::new();
    h.set_secret("API_KEY", "v1");
    let out_path = h.dir.path().join("snap.enc");
    let out = out_path.to_str().unwrap();
    h.st().is_tty = true;

    for args in [
        &["set", "NEW_KEY"][..],
        &["keychain", "backup", "--out", out],
    ] {
        h.st().prompt_secrets.push_back("caf\u{FFFD}".to_string());
        let (code, _, err) = h.run(args);
        assert_eq!(code, 1, "{args:?}: {err}");
        assert!(err.contains("UTF-8"), "{args:?}: {err}");
    }
    assert!(!out_path.exists());
    let (_, listed, _) = h.run(&["list"]);
    assert!(!listed.contains("NEW_KEY"), "{listed}");

    // A backup made before with such a password can still be restored: the
    // prompt passes it on, and only the password itself is wrong here.
    let (code, _, err) = h.run(&["keychain", "backup", "--out", out]);
    assert_eq!(code, 0, "{err}");
    h.st().prompt_secrets.push_back("caf\u{FFFD}".to_string());
    let (code, _, err) = h.run(&["keychain", "restore", "--in", out]);
    assert_eq!(code, 1);
    assert!(!err.contains("UTF-8"), "{err}");
}

#[test]
fn backup_write_failure_is_audited_as_failed() {
    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v1");
    h.st().is_tty = true;
    // A regular file where the parent directory should be.
    let blocker = h.dir.path().join("blocker");
    fs::write(&blocker, "x").unwrap();
    let out_path = blocker.join("snap.enc");
    let (code, _, _) = h.run(&["keychain", "backup", "--out", out_path.to_str().unwrap()]);
    assert_eq!(code, 1);
    let ops = h.audit_ops();
    assert!(
        ops.iter()
            .any(|(op, m, ok)| op == "keychain:backup" && m == "presence" && !*ok),
        "{ops:?}"
    );
}

#[test]
fn restore_rejects_bad_input_and_reports_store_errors() {
    let h = Harness::new();
    h.set_secret("A_KEY", "a");
    h.set_secret("B_KEY", "b");
    h.st().is_tty = true;
    let snap = h.dir.path().join("snap.enc");
    let (code, _, err) = h.run(&["keychain", "backup", "--out", snap.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    let snap = snap.to_str().unwrap();

    // Missing file.
    let missing = h.dir.path().join("nope.enc");
    let (code, _, _) = h.run(&["keychain", "restore", "--in", missing.to_str().unwrap()]);
    assert_eq!(code, 1);

    // Wrong password.
    h.st().prompt_secrets.push_back("wrong".to_string());
    let (code, _, _) = h.run(&["keychain", "restore", "--in", snap]);
    assert_eq!(code, 1);

    // Restore into a fresh keyring whose reads fail.
    let fresh = Harness::new();
    fresh.st().is_tty = true;
    fresh.login.fail_get.store(true, Ordering::SeqCst);
    let (code, _, err) = fresh.run(&["keychain", "restore", "--in", snap]);
    assert_eq!(code, 1);
    assert!(err.contains("inspect A_KEY"), "{err}");

    // Reads work, writes fail.
    fresh.login.fail_get.store(false, Ordering::SeqCst);
    fresh.login.fail_set.store(true, Ordering::SeqCst);
    let (code, _, err) = fresh.run(&["keychain", "restore", "--in", snap]);
    assert_eq!(code, 1);
    assert!(err.contains("write A_KEY"), "{err}");

    // Writes work: both secrets land.
    fresh.login.fail_set.store(false, Ordering::SeqCst);
    let (code, out, err) = fresh.run(&["keychain", "restore", "--in", snap]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Restored 2 secret(s) (skipped 0 already present)"));
    assert_eq!(
        fresh.get_secret(&fresh.store(), "B_KEY").as_deref(),
        Some("b")
    );
}

// ---------------------------------------------------------------------------
// keychain migrate / prune-orphan
// ---------------------------------------------------------------------------

#[test]
fn migrate_on_macos_handles_empty_failures_and_sentinel_warning() {
    let h = Harness::new();
    h.st().is_macos = true;

    let (code, out, _) = h.run(&["keychain", "migrate", "--yes"]);
    assert_eq!(code, 0);
    assert!(out.contains("No keychain items to migrate."), "{out}");

    h.set_secret("API_KEY", "v1");
    h.login.fail_list.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "migrate", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("injected list failure"), "{err}");
    h.login.fail_list.store(false, Ordering::SeqCst);

    // The default handle has no migration hook.
    let (code, _, err) = h.run(&["keychain", "migrate", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("migration failed"), "{err}");
    assert!(err.contains("only supported on macOS keychain"), "{err}");

    h.st().migrate_result = Some(Err("item busy".to_string()));
    let (code, _, err) = h.run(&["keychain", "migrate", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("migration failed: "), "{err}");
    assert!(err.contains("item busy"), "{err}");

    // Migration works but the sentinel cannot be written: a warning, not an error.
    h.st().migrate_result = Some(Ok(1));
    h.login
        .fail_internal_set_of(nokey_provider::store::KEYCHAIN_MIGRATED_KEY);
    h.st().stdin_lines.push_back("yes\n".to_string());
    let (code, out, err) = h.run(&["keychain", "migrate"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Continue? [y/N]"), "{out}");
    assert!(out.contains("Migrated 1 keychain item(s)"), "{out}");
    assert!(
        err.contains("migration succeeded but failed to write sentinel"),
        "{err}"
    );
}

#[test]
fn prune_orphan_reports_list_open_and_delete_failures() {
    let h = Harness::new();
    h.st().is_macos = true;

    h.st().open_login_err = Some("login locked".to_string());
    let (code, _, err) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 1);
    assert!(err.contains("open login keychain: login locked"), "{err}");
    h.st().open_login_err = None;

    h.login.fail_list.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 1);
    assert!(err.contains("list login keychain"), "{err}");
    h.login.fail_list.store(false, Ordering::SeqCst);

    // Stash present, dedicated keychain path unknown: treated as orphan.
    h.rt.block_on(
        h.login
            .inner
            .set_raw(None, "com.nokey.biometrics", b"x", None),
    )
    .unwrap();
    h.st().dedicated_path = None;
    h.st().orphan_err = Some("security failed".to_string());
    let (code, _, err) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("delete orphan stash: security failed"),
        "{err}"
    );
    assert_eq!(h.st().orphan_deletes, 0);
}

// ---------------------------------------------------------------------------
// keychain to-dedicated / from-dedicated
// ---------------------------------------------------------------------------

#[test]
fn to_dedicated_prompt_abort_and_preflight_failures() {
    let h = Harness::new();
    dedicated_config(&h);
    h.set_secret("API_KEY", "v1");

    h.st().stdin_lines.push_back("n\n".to_string());
    let (code, out, _) = h.run(&["keychain", "to-dedicated"]);
    assert_eq!(code, 0);
    assert!(out.contains("Continue? [y/N]"), "{out}");
    assert!(out.contains("Aborted."), "{out}");
    assert_eq!(h.get_secret(&h.dedicated_store(), "API_KEY"), None);

    h.st().stale_err = Some("keychain search failed".to_string());
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("check login keychain for Touch ID item"),
        "{err}"
    );

    // With biometrics off the stale-item check is skipped entirely.
    h.write_config("keyring:\n  dedicated: true\nauth:\n  use_biometrics: false\n");
    h.st().open_login_err = Some("login locked".to_string());
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("open login keychain: login locked"), "{err}");
    h.st().open_login_err = None;

    h.st().open_dedicated_err = Some("no passphrase".to_string());
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("open dedicated keychain: no passphrase"),
        "{err}"
    );
    // The keychain file does not exist yet: the one-time setup note is shown.
    assert!(err.contains("One-time setup."), "{err}");
}

#[test]
fn to_dedicated_reports_destination_write_verify_and_settings_failures() {
    let h = Harness::new();
    dedicated_config(&h);
    h.set_secret("API_KEY", "v1");
    let kc = h.st().dedicated_path.clone().unwrap();
    h.st().existing_files.push(kc.clone());

    h.dedicated.fail_get.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("inspect destination API_KEY"), "{err}");
    assert!(!err.contains("One-time setup."), "{err}");
    h.dedicated.fail_get.store(false, Ordering::SeqCst);

    h.dedicated.fail_set.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("write API_KEY to dedicated keychain"), "{err}");
    h.dedicated.fail_set.store(false, Ordering::SeqCst);

    h.st().apply_err = Some("settings refused".to_string());
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("apply keychain settings: ") && err.contains("settings refused"),
        "{err}"
    );
    h.st().apply_err = None;

    h.dedicated.fail_internal_set_of(MIGRATED_TO_DEDICATED_KEY);
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("write migration sentinel"), "{err}");
    assert!(!h.dedicated_store().is_migrated_to_dedicated());
}

#[test]
fn to_dedicated_with_pin_and_backup_writes_a_restorable_snapshot() {
    let h = Harness::new();
    dedicated_config(&h);
    h.set_secret("API_KEY", "v1");
    h.set_pin("1234");

    // The backup prompt needs a terminal.
    h.st().is_tty = false;
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("stdin is not a terminal"), "{err}");

    {
        let mut g = h.st();
        g.is_tty = true;
        g.prompt_secrets.push_back("snap-pw".to_string());
    }
    let auth_before = h.st().auth_calls;
    let (code, out, err) = h.run(&["keychain", "to-dedicated", "--yes"]);
    assert_eq!(code, 0, "{err}");
    assert!(h.st().auth_calls > auth_before, "PIN must gate the copy");
    assert!(
        out.contains("Migrated 1 secret(s) to the dedicated keychain (0 already present)."),
        "{out}"
    );
    let backup_line = out
        .lines()
        .find_map(|l| l.strip_prefix("Backup: "))
        .expect("backup line");
    let blob = nokey_core::backup::read(Path::new(backup_line)).unwrap();
    let payload = nokey_core::backup::decrypt(&blob, "snap-pw").unwrap();
    assert_eq!(payload.secrets["API_KEY"], "v1");
    assert_eq!(
        h.get_secret(&h.dedicated_store(), "API_KEY").as_deref(),
        Some("v1")
    );
    assert!(h.dedicated_store().is_migrated_to_dedicated());
    assert_eq!(h.st().applied.len(), 1);
}

#[test]
fn from_dedicated_preconditions_and_failures() {
    let h = Harness::new();

    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("nothing to roll back from"), "{err}");
    assert!(err.contains("dedicated: true"), "{err}");

    dedicated_config(&h);
    h.st().open_dedicated_err = Some("no passphrase".to_string());
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("open dedicated keychain: no passphrase"),
        "{err}"
    );
    h.st().open_dedicated_err = None;

    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("no migration sentinel found"), "{err}");

    h.dedicated_store().set_migrated_to_dedicated().unwrap();
    h.set_dedicated_secret("API_KEY", "v1");

    h.st().open_login_err = Some("login locked".to_string());
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("open login keychain: login locked"), "{err}");
    h.st().open_login_err = None;

    h.st().stdin_lines.push_back("no\n".to_string());
    let (code, out, _) = h.run(&["keychain", "from-dedicated"]);
    assert_eq!(code, 0);
    assert!(out.contains("Aborted."), "{out}");

    h.login.fail_get.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("inspect login API_KEY"), "{err}");
    h.login.fail_get.store(false, Ordering::SeqCst);

    h.login.fail_set.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("write API_KEY to login keychain"), "{err}");
    h.login.fail_set.store(false, Ordering::SeqCst);
    assert!(h.dedicated_store().is_migrated_to_dedicated());

    // Success with no dedicated path known: no delete-keychain hint.
    h.st().dedicated_path = None;
    h.st().stdin_lines.push_back("y\n".to_string());
    let (code, out, err) = h.run(&["keychain", "from-dedicated"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("Rolled back 1 secret(s) to the login keychain (0 already present)."),
        "{out}"
    );
    assert!(!out.contains("security delete-keychain"), "{out}");
    assert!(!h.dedicated_store().is_migrated_to_dedicated());
    assert_eq!(h.get_secret(&h.store(), "API_KEY").as_deref(), Some("v1"));
    assert_eq!(h.st().orphan_deletes, 1);
}

#[test]
fn keychain_helpers_follow_config_and_sentinels() {
    use nokey_cli::commands::keychain::{
        dedicated_config_enabled, effective_keychain_name, keychain_migration_pending,
    };

    let h = Harness::new();
    let mut deps = h.deps();
    let mut app = h.app(&mut deps);
    let store = h.store();
    h.set_secret("A_KEY", "a");
    h.set_secret("B_KEY", "b");

    assert!(!dedicated_config_enabled(&app.config));
    assert_eq!(effective_keychain_name(&app.config), "nokey");
    assert_eq!(keychain_migration_pending(&app, &store, false), 0);
    assert_eq!(keychain_migration_pending(&app, &store, true), 2);

    app.config.auth.use_biometrics = Some(false);
    assert_eq!(keychain_migration_pending(&app, &store, true), 0);
    app.config.auth.use_biometrics = None;

    app.config.keyring.dedicated = Some(true);
    app.config.keyring.name = "work".to_string();
    assert!(dedicated_config_enabled(&app.config));
    assert_eq!(effective_keychain_name(&app.config), "work");
    assert_eq!(keychain_migration_pending(&app, &store, true), 0);
    app.config.keyring.dedicated = None;

    store.set_keychain_migrated().unwrap();
    assert_eq!(keychain_migration_pending(&app, &store, true), 0);

    // A list failure counts as nothing pending.
    let other = Harness::new();
    other.login.fail_list.store(true, Ordering::SeqCst);
    let mut deps = other.deps();
    let app = other.app(&mut deps);
    assert_eq!(keychain_migration_pending(&app, &other.store(), true), 0);
}

// ---------------------------------------------------------------------------
// config validate / approve
// ---------------------------------------------------------------------------

#[test]
fn config_validate_human_output() {
    let h = Harness::new();
    let (code, out, err) = h.run(&["config", "validate"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("config.yaml: OK"), "{out}");
    assert!(out.contains("policies.yaml: not found"), "{out}");

    h.write_policy(
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
    );
    let (code, out, err) = h.run(&["config", "validate"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("policies.yaml: OK"), "{out}");

    h.write_policy("rules: [ this is not valid\n");
    let (code, out, err) = h.run(&["config", "validate"]);
    assert_eq!(code, 1);
    assert!(out.contains("config.yaml: OK"), "{out}");
    assert!(err.contains("policies.yaml"), "{err}");

    h.write_config("audit: [unterminated\n");
    let (code, out, err) = h.run(&["config", "validate"]);
    assert_eq!(code, 1);
    assert!(!out.contains("config.yaml: OK"), "{out}");
    assert!(err.contains("config.yaml"), "{err}");
}

#[test]
fn config_validate_json_output() {
    let h = Harness::new();
    let (code, out, err) = h.run(&["config", "validate", "--json"]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["config"]["valid"], true);
    assert_eq!(v["config"]["found"], false);
    assert_eq!(v["policy"]["valid"], true);
    assert_eq!(v["policy"]["found"], false);
    assert!(v["config"].get("error").is_none());
    assert!(
        v["policy"]["path"]
            .as_str()
            .unwrap()
            .ends_with("policies.yaml")
    );

    h.write_config("audit: [unterminated\n");
    h.write_policy("rules: [ this is not valid\n");
    let (code, out, err) = h.run(&["config", "validate", "--json"]);
    assert_eq!(code, 1);
    assert!(err.contains("validation failed"), "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["config"]["valid"], false);
    assert_eq!(v["config"]["found"], true);
    assert!(!v["config"]["error"].as_str().unwrap().is_empty());
    assert_eq!(v["policy"]["valid"], false);
    assert_eq!(v["policy"]["found"], true);
    assert!(!v["policy"]["error"].as_str().unwrap().is_empty());
}

#[test]
fn config_approve_open_and_floor_errors() {
    let h = Harness::new();
    h.st().open_login_err = Some("login locked".to_string());
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 1);
    assert!(
        err.contains("failed to open keyring: login locked"),
        "{err}"
    );
    h.st().open_login_err = None;

    h.store()
        .set_internal(nokey_core::floor::FLOOR_KEY, "not json")
        .unwrap();
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read the approved config"), "{err}");
}

#[test]
fn config_approve_tightening_then_loosening_an_approved_floor() {
    let h = Harness::new();
    // Tighter than the defaults: nothing loosened, explicit session TTL shown.
    h.write_config("audit:\n  enabled: true\nauth:\n  session_ttl: 5m\n");
    let (code, out, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Approved"), "{out}");
    assert!(err.contains("auth.session_ttl: 5m\n"), "{err}");
    assert!(err.contains("audit.enabled: true\n"), "{err}");
    assert!(!err.contains("looser than now"), "{err}");
    assert_eq!(
        h.st().presence_calls.last().map(String::as_str),
        Some("approve the security settings in config.yaml")
    );

    // Loosen against the approved floor (the Some(floor) branch).
    h.write_config("audit:\n  enabled: false\nauth:\n  session_ttl: 5m\n");
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("audit.enabled: false  (looser than now)"),
        "{err}"
    );
    assert!(
        h.st()
            .presence_calls
            .last()
            .unwrap()
            .contains("loosening audit.enabled"),
        "{:?}",
        h.st().presence_calls
    );
    let approved = nokey_core::floor::load(&h.store()).unwrap().unwrap();
    assert!(!approved.audit_enabled);
}

// ---------------------------------------------------------------------------
// proxy
// ---------------------------------------------------------------------------

const PROXY_POLICY: &str = "proxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n";

#[test]
fn proxy_open_policy_and_ca_failures() {
    let h = Harness::new();

    h.st().open_login_err = Some("login locked".to_string());
    for cmd in ["init-ca", "start"] {
        let (code, _, err) = h.run(&["proxy", cmd]);
        assert_eq!(code, 1, "{cmd}");
        assert!(
            err.contains("failed to open keyring: login locked"),
            "{cmd}: {err}"
        );
    }
    h.st().open_login_err = None;

    // A policy that was never approved.
    h.write_policy(PROXY_POLICY);
    for cmd in ["init-ca", "start"] {
        let (code, _, err) = h.run(&["proxy", cmd]);
        assert_eq!(code, 1, "{cmd}");
        assert!(err.contains("failed to load policy"), "{cmd}: {err}");
    }

    // The CA key cannot be read from the keyring.
    h.write_and_approve_policy(PROXY_POLICY);
    h.login.fail_internal_get_of(nokey_proxy::PROXY_CA_KEY);
    let (code, _, err) = h.run(&["proxy", "init-ca"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to create CA"), "{err}");
    let (code, _, err) = h.run(&["proxy", "start"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to load/create CA"), "{err}");
    assert!(h.st().presence_calls.is_empty());
}

#[test]
fn store_ca_key_store_round_trips_and_maps_errors() {
    use nokey_cli::commands::proxy::StoreCaKeyStore;
    use nokey_proxy::CaKeyStore;

    let h = Harness::new();
    let store = h.store();
    let ks = StoreCaKeyStore(&store);
    assert!(ks.ca_key().unwrap().is_none());
    ks.set_ca_key("PEM").unwrap();
    assert_eq!(ks.ca_key().unwrap().unwrap().as_str(), "PEM");
    // Kept as an internal entry, invisible to `list`.
    assert!(h.rt.block_on(store.list()).unwrap().is_empty());

    h.login.fail_internal_get_of(nokey_proxy::PROXY_CA_KEY);
    h.login.fail_internal_set_of(nokey_proxy::PROXY_CA_KEY);
    let err = ks.ca_key().unwrap_err();
    assert!(matches!(err, nokey_proxy::ProxyError::KeyStore(_)), "{err}");
    let err = ks.set_ca_key("PEM2").unwrap_err();
    assert!(matches!(err, nokey_proxy::ProxyError::KeyStore(_)), "{err}");
}

#[test]
fn proxy_trust_ca_without_policy_omits_hosts_and_start_with_audit() {
    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(PROXY_POLICY);
    h.set_secret("API_KEY", "secret-val");
    let (code, _, err) = h.run(&["proxy", "init-ca"]);
    assert_eq!(code, 0, "{err}");
    let cert = h.dir.path().join("ca").join("ca-cert.pem");
    h.st().existing_files.push(cert.clone());

    // Start with audit enabled, then shut down immediately.
    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let (tx, rx) = tokio::sync::oneshot::channel();
    tx.send(()).unwrap();
    h.stdout.0.lock().unwrap().clear();
    nokey_cli::commands::proxy::run_start_with_shutdown(
        &app,
        &nokey_cli::commands::proxy::ProxyStartArgs {
            addr: "127.0.0.1:0".to_string(),
        },
        &mut deps,
        Some(rx),
    )
    .unwrap();
    let out = h.stdout.text();
    assert!(out.contains("1 rule(s) covering 1 secret(s)"), "{out}");
    assert!(
        out.contains(&format!("CA cert: {}", cert.display())),
        "{out}"
    );
    assert!(!out.contains("secret-val"), "{out}");
    assert!(
        h.st()
            .presence_calls
            .last()
            .unwrap()
            .contains("start the proxy with secrets API_KEY")
    );

    fs::remove_file(h.dir.path().join("policies.yaml")).unwrap();
    let (code, out, err) = h.run(&["proxy", "trust-ca"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(&format!("CA certificate: {}", cert.display())));
    assert!(out.contains("Pass --system to"), "{out}");
    assert!(!out.contains("Configured proxy hosts"), "{out}");
}

// ---------------------------------------------------------------------------
// mcp
// ---------------------------------------------------------------------------

struct FixedRequester(nokey_mcp::approval::ElicitationAction);

#[async_trait]
impl nokey_mcp::approval::ApprovalRequester for FixedRequester {
    async fn request_elicitation(
        &self,
        _ctx: &tokio_util::sync::CancellationToken,
        _message: &str,
        _schema: Value,
    ) -> Result<nokey_mcp::approval::ElicitationAction, nokey_mcp::approval::ElicitationError> {
        Ok(self.0.clone())
    }
}

fn recording_presence(
    results: Vec<Result<(), PresenceError>>,
) -> (
    nokey_cli::commands::mcp::AsyncPresenceConfirmFn,
    Arc<Mutex<Vec<String>>>,
) {
    let reasons = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(VecDeque::from(results)));
    let r = Arc::clone(&reasons);
    let f: nokey_cli::commands::mcp::AsyncPresenceConfirmFn = Arc::new(move |reason| {
        r.lock().unwrap().push(reason);
        let res = queue.lock().unwrap().pop_front().unwrap_or(Ok(()));
        Box::pin(async move { res })
    });
    (f, reasons)
}

#[test]
fn mcp_approval_gates_combine_elicitation_and_presence() {
    use nokey_cli::commands::mcp::{mcp_approval_fn, mcp_remember_approval_fn};
    use nokey_mcp::approval::ElicitationAction;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ctx = tokio_util::sync::CancellationToken::new();
    let names = vec!["API_KEY".to_string()];

    // Declined elicitation never reaches presence.
    let (presence, reasons) = recording_presence(vec![]);
    let gate = mcp_approval_fn(presence);
    let err = rt
        .block_on(gate(
            ctx.clone(),
            Arc::new(FixedRequester(ElicitationAction::Decline)),
            "curl".to_string(),
            names.clone(),
            String::new(),
        ))
        .unwrap_err();
    assert!(err.contains("declined"), "{err}");
    assert!(reasons.lock().unwrap().is_empty());

    // Accepted elicitation, presence cancelled: fails closed.
    let (presence, reasons) = recording_presence(vec![Err(PresenceError::Cancelled)]);
    let gate = mcp_approval_fn(presence);
    let err = rt
        .block_on(gate(
            ctx.clone(),
            Arc::new(FixedRequester(ElicitationAction::Accept(None))),
            "curl".to_string(),
            names.clone(),
            "args: -s".to_string(),
        ))
        .unwrap_err();
    assert!(!err.is_empty());
    let got = reasons.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert!(got[0].contains("curl"), "{got:?}");

    // Remembered approval states the session-wide scope to presence.
    let (presence, reasons) = recording_presence(vec![Ok(())]);
    let gate = mcp_remember_approval_fn(presence);
    let remember = rt
        .block_on(gate(
            ctx,
            Arc::new(FixedRequester(ElicitationAction::Accept(Some(
                serde_json::json!({ "remember": true }),
            )))),
            "curl".to_string(),
            names,
            String::new(),
        ))
        .unwrap();
    assert!(remember);
    assert!(
        reasons.lock().unwrap()[0].contains("for the rest of this session"),
        "{:?}",
        reasons.lock().unwrap()
    );
}

#[test]
fn keyring_secret_store_adapts_and_maps_errors() {
    use nokey_cli::commands::mcp::KeyringSecretStore;
    use nokey_mcp::{McpError, SecretStore};

    let h = Harness::new();
    h.set_secret("OLD_KEY", "v");
    let adapter = KeyringSecretStore {
        store: Arc::new(h.store()),
        config_dir: h.dir.path().to_path_buf(),
    };
    h.rt.block_on(async {
        adapter.rename("OLD_KEY", "NEW_KEY").await.unwrap();
        assert_eq!(adapter.list().await.unwrap(), vec!["NEW_KEY".to_string()]);
        assert_eq!(adapter.get("NEW_KEY").await.unwrap().as_str(), "v");
        assert!(matches!(
            adapter.rename("MISSING", "OTHER").await,
            Err(McpError::Store(_))
        ));
        assert!(matches!(
            adapter.get("MISSING").await,
            Err(McpError::Store(_))
        ));
    });
    h.login.fail_list.store(true, Ordering::SeqCst);
    let err = h.rt.block_on(adapter.list()).unwrap_err();
    assert!(
        matches!(err, McpError::Store(ref m) if m.contains("injected list")),
        "{err}"
    );
}

#[test]
fn mcp_audit_fn_respects_config_and_opener_failures() {
    use nokey_cli::commands::mcp::{KeyringOpenerFn, make_mcp_audit_fn};

    let h = Harness::new();
    let login = h.login.clone();
    let opener: KeyringOpenerFn = Arc::new(move || Ok(KeyringStore::with_shared(login.clone())));
    let ctx = Arc::new(AuditContext::new());

    let mut cfg = Config::default();
    cfg.audit.enabled = false;
    assert!(
        make_mcp_audit_fn(
            &cfg,
            h.dir.path().into(),
            Arc::clone(&ctx),
            Arc::clone(&opener)
        )
        .is_none()
    );

    cfg.audit.enabled = true;
    let failing: KeyringOpenerFn = Arc::new(|| Err(CliError::Message("locked".to_string())));
    let audit = make_mcp_audit_fn(&cfg, h.dir.path().into(), Arc::clone(&ctx), failing).unwrap();
    h.rt.block_on(audit(
        "mcp:list_secrets".into(),
        "list".into(),
        String::new(),
        true,
        String::new(),
    ));
    assert!(h.audit_ops().is_empty());

    let audit = make_mcp_audit_fn(&cfg, h.dir.path().into(), ctx, opener).unwrap();
    h.rt.block_on(audit(
        "mcp:list_secrets".into(),
        "list".into(),
        String::new(),
        true,
        String::new(),
    ));
    let log = AuditContext::new()
        .load_in(&h.store(), h.dir.path())
        .unwrap();
    assert_eq!(log.entries.len(), 1);
    assert_eq!(log.entries[0].operation, "mcp:list_secrets");
    assert!(log.entries[0].secret_names.is_empty());
    assert_eq!(log.entries[0].auth_method, "keyring_acl");
}

#[test]
fn mcp_build_handler_inside_a_runtime_and_policy_errors() {
    use nokey_cli::commands::mcp::{KeyringOpenerFn, build_handler};

    let h = Harness::new();
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
    );
    let login = h.login.clone();
    let opener: KeyringOpenerFn = Arc::new(move || Ok(KeyringStore::with_shared(login.clone())));
    let (presence, _) = recording_presence(vec![]);
    let dir = h.dir.path().to_path_buf();

    // Inside a Tokio runtime the approved digest is read on a fresh thread.
    let handler =
        h.rt.block_on(async {
            build_handler(
                Config::default(),
                dir.clone(),
                Arc::new(AuditContext::new()),
                Arc::clone(&opener),
                Arc::clone(&presence),
            )
        })
        .unwrap();
    drop(handler);

    // A keyring that cannot be opened fails the policy load, in and out of a runtime.
    let failing: KeyringOpenerFn = Arc::new(|| Err(CliError::Message("locked".to_string())));
    let err = build_handler(
        Config::default(),
        dir.clone(),
        Arc::new(AuditContext::new()),
        Arc::clone(&failing),
        Arc::clone(&presence),
    )
    .err()
    .expect("policy load must fail");
    assert!(err.to_string().contains("failed to load policy"), "{err}");

    let panicking: KeyringOpenerFn = Arc::new(|| panic!("opener exploded"));
    let err =
        h.rt.block_on(async {
            build_handler(
                Config::default(),
                dir.clone(),
                Arc::new(AuditContext::new()),
                panicking,
                presence,
            )
        })
        .err()
        .expect("policy load must fail");
    assert!(
        err.to_string().contains("policy check thread panicked"),
        "{err}"
    );
}

// ---------------------------------------------------------------------------
// The real `open_keyring`, through the `nokey` binary with an isolated HOME.
// ---------------------------------------------------------------------------

fn nokey_bin(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nokey"));
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData"))
        .env_remove("NOKEY_BACKEND")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn nokey_config_dir(home: &Path) -> PathBuf {
    if cfg!(windows) {
        home.join("AppData").join("nokey")
    } else {
        home.join(".config").join("nokey")
    }
}

fn run_bin(home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = nokey_bin(home).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn open_keyring_memory_backend_with_dedicated_and_default_service_name() {
    let home = TempDir::new().unwrap();
    let dir = nokey_config_dir(home.path());
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("config.yaml"),
        "default_backend: memory\nservice_name: \"\"\nkeyring:\n  dedicated: true\n  name: \"\"\nauth:\n  biometrics_only_when_locked: true\n",
    )
    .unwrap();
    let (code, out, err) = run_bin(home.path(), &["list"]);
    assert_eq!(code, 0, "stdout={out} stderr={err}");
    // A fresh in-memory keyring holds nothing.
    assert!(!out.contains("API_KEY"), "{out}");
}

#[test]
fn open_keyring_rejects_unknown_and_foreign_backends() {
    let home = TempDir::new().unwrap();
    let (code, _, err) = run_bin(home.path(), &["--backend", "no-such-backend", "list"]);
    assert_eq!(code, 1);
    assert!(!err.is_empty());

    let mut foreign: Vec<(&str, &str)> = Vec::new();
    if !cfg!(target_os = "macos") {
        // The macOS backend's id is "keychain" (BackendKind::from_str).
        foreign.push(("keychain", "only available on macOS"));
    }
    if !cfg!(windows) {
        foreign.push(("wincred", "only available on Windows"));
    }
    if !cfg!(target_os = "linux") {
        foreign.push(("secret-service", "only available on Linux"));
        foreign.push(("keyctl", "only available on Linux"));
    }
    for (backend, msg) in foreign {
        let (code, _, err) = run_bin(home.path(), &["--backend", backend, "list"]);
        assert_eq!(code, 1, "{backend}");
        assert!(err.contains(msg), "{backend}: {err}");
    }
}

#[test]
fn mcp_serve_runs_over_stdio_with_the_configured_backend() {
    use std::io::Read as _;

    let home = TempDir::new().unwrap();
    let mut child = nokey_bin(home.path())
        .args(["--backend", "memory", "mcp", "serve"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let init = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "cov", "version": "0.1" },
                "capabilities": {}
            }
        });
        writeln!(stdin, "{init}").unwrap();
        // Dropping stdin ends the session.
    }
    let mut stdout = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    let status = child.wait().unwrap();
    let first = stdout.lines().next().unwrap_or_default();
    let resp: Value = serde_json::from_str(first).unwrap_or(Value::Null);
    assert_eq!(resp["result"]["serverInfo"]["name"], "nokey", "{stdout}");
    assert!(status.code().is_some());
}

#[test]
fn keyring_handle_and_biometrics_rules() {
    use nokey_cli::keyring::use_biometrics;

    let err = KeyringHandle::noop().migrate_all_items().unwrap_err();
    assert!(matches!(err, ProviderError::Unsupported(_)), "{err}");
    assert_eq!(
        KeyringHandle::with_migrate(|| Ok(7))
            .migrate_all_items()
            .unwrap(),
        7
    );

    let locked = |_: &Path| false;
    let mut cfg = Config::default();
    assert!(use_biometrics(&cfg, false, "nokey", &locked));
    cfg.auth.biometrics_only_when_locked = true;
    // A locked (or absent) dedicated keychain still uses biometrics.
    assert!(use_biometrics(&cfg, true, "nokey-cov-test-absent", &locked));
    cfg.auth.use_biometrics = Some(false);
    assert!(!use_biometrics(&cfg, true, "nokey", &locked));
}

// ---------------------------------------------------------------------------
// update
// ---------------------------------------------------------------------------

struct ReleaseServer {
    base_url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ReleaseServer {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

const ARCHIVE: &str = "nokey_0.9.0_linux_amd64.tar.gz";

fn start_release_server() -> ReleaseServer {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest as _, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let payload = b"new-nokey-binary";
    let mut archive = Vec::new();
    {
        let gz = GzEncoder::new(&mut archive, Compression::default());
        let mut tw = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        tw.append_data(&mut header, "nokey", &payload[..]).unwrap();
        tw.into_inner().unwrap().finish().unwrap();
    }
    let sums = format!("{}  {ARCHIVE}\n", hex::encode(Sha256::digest(&archive))).into_bytes();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let base = base_url.clone();
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let thread = std::thread::spawn(move || {
        rt.block_on(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { continue };
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                        let body = if path == "/repos/nokey-ai/nokey/releases/latest" {
                            serde_json::to_vec(&serde_json::json!({
                                "tag_name": "v0.9.0",
                                "assets": [
                                    { "name": ARCHIVE, "browser_download_url": format!("{base}/{ARCHIVE}") },
                                    { "name": "checksums.txt", "browser_download_url": format!("{base}/checksums.txt") }
                                ]
                            })).unwrap()
                        } else if path == "/checksums.txt" {
                            sums.clone()
                        } else if path == format!("/{ARCHIVE}") {
                            archive.clone()
                        } else {
                            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            continue;
                        };
                        let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    }
                }
            }
        });
    });
    ReleaseServer {
        base_url,
        stop: Some(tx),
        thread: Some(thread),
    }
}

fn hooks(
    base_url: &str,
    current: &str,
    exe: PathBuf,
    verify: nokey_cli::commands::update::VerifyBinaryFn,
    replace: nokey_cli::commands::update::ReplaceBinaryFn,
) -> nokey_cli::commands::update::UpdateHooks {
    let url = base_url.to_string();
    nokey_cli::commands::update::UpdateHooks {
        client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
        executable_fn: Box::new(move || Ok(exe)),
        current_version: current.to_string(),
        os: "linux",
        arch: "amd64",
        brew_fn: Box::new(|| Err(CliError::Message("brew must not run".to_string()))),
        replace_fn: replace,
        verify_fn: verify,
    }
}

#[test]
fn update_production_hooks_describe_this_build() {
    use nokey_cli::commands::update::UpdateHooks;
    use nokey_cli::commands::version::{VERSION, go_arch, go_os};

    let hooks = UpdateHooks::production();
    assert_eq!(hooks.current_version, VERSION);
    assert_eq!(hooks.os, go_os());
    assert_eq!(hooks.arch, go_arch());
    let client = (hooks.client_fn)().unwrap();
    assert_eq!(client.base_url(), nokey_update::DEFAULT_BASE_URL);
    // Only darwin binaries carry an OS signature to check.
    (hooks.verify_fn)(b"not a binary", "linux").unwrap();
}

#[test]
fn update_verify_and_replace_failures_stop_the_update() {
    use nokey_cli::commands::update::{UpdateArgs, run_with_hooks};

    let srv = start_release_server();
    let h = Harness::new();
    let exe_dir = TempDir::new().unwrap();
    let exe = exe_dir.path().join("nokey");
    fs::write(&exe, b"old").unwrap();
    let args = UpdateArgs {
        check: false,
        force: false,
    };

    // The signature check rejects the download: nothing is replaced.
    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let replaced = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&replaced);
    let err = run_with_hooks(
        &app,
        &args,
        &mut deps,
        hooks(
            &srv.base_url,
            "0.8.0",
            exe.clone(),
            Box::new(|bin, os| {
                assert_eq!(bin, b"new-nokey-binary");
                assert_eq!(os, "linux");
                Err(nokey_update::UpdateError::Signature("unsigned".into()))
            }),
            Box::new(move |_, _, _| {
                r.store(true, Ordering::SeqCst);
                Ok(())
            }),
        ),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unsigned"), "{err}");
    assert!(!replaced.load(Ordering::SeqCst));
    assert!(
        h.stdout
            .text()
            .contains("Downloading nokey 0.9.0 for linux/amd64...")
    );

    // The replace fails: the error suggests sudo for the install directory.
    let err = run_with_hooks(
        &app,
        &args,
        &mut deps,
        hooks(
            &srv.base_url,
            "0.8.0",
            exe.clone(),
            Box::new(|_, _| Ok(())),
            Box::new(|_, _, _| {
                Err(nokey_update::UpdateError::Replace(
                    "permission denied".into(),
                ))
            }),
        ),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("permission denied"), "{msg}");
    assert!(msg.contains("is not writable, re-run with sudo"), "{msg}");
    let dir = fs::canonicalize(exe_dir.path()).unwrap();
    assert!(msg.contains(&dir.display().to_string()), "{msg}");
}

#[test]
fn update_propagates_stdout_write_failures() {
    use nokey_cli::commands::update::{UpdateArgs, run_with_hooks};

    let srv = start_release_server();
    let h = Harness::new();
    let ok_verify = || -> nokey_cli::commands::update::VerifyBinaryFn { Box::new(|_, _| Ok(())) };
    let no_replace = || -> nokey_cli::commands::update::ReplaceBinaryFn {
        Box::new(|_, _, _| panic!("must not replace"))
    };
    let cases: [(&str, &str, bool, PathBuf, &'static str); 5] = [
        (
            "dev",
            "dev",
            false,
            PathBuf::from("/x/nokey"),
            "development build",
        ),
        (
            "newer",
            "0.8.0",
            true,
            PathBuf::from("/x/nokey"),
            "is available",
        ),
        (
            "hint",
            "dev",
            false,
            PathBuf::from("/x/nokey"),
            "Run 'nokey update --force'",
        ),
        (
            "brew",
            "0.8.0",
            true,
            PathBuf::from("/opt/homebrew/Caskroom/nokey/0.8.0/nokey"),
            "Installed with Homebrew",
        ),
        (
            "download",
            "0.8.0",
            true,
            PathBuf::from("/x/nokey"),
            "Downloading nokey ",
        ),
    ];
    for (name, current, force, exe, needle) in cases {
        let mut deps = h.deps();
        let app = h.app(&mut deps);
        deps.stdout = Box::new(FailOn(needle));
        let err = run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force,
            },
            &mut deps,
            hooks(&srv.base_url, current, exe, ok_verify(), no_replace()),
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Io(_)), "{name}: {err}");
    }
}

#[test]
fn update_client_errors_are_returned() {
    use nokey_cli::commands::update::{UpdateArgs, run_with_hooks};

    let h = Harness::new();
    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let mut hk = hooks(
        "http://127.0.0.1:9",
        "0.8.0",
        PathBuf::from("/x/nokey"),
        Box::new(|_, _| Ok(())),
        Box::new(|_, _, _| Ok(())),
    );
    hk.client_fn = Box::new(|| Err(nokey_update::UpdateError::Http("no client".into())));
    let err = run_with_hooks(
        &app,
        &UpdateArgs {
            check: true,
            force: false,
        },
        &mut deps,
        hk,
    )
    .unwrap_err();
    assert!(err.to_string().contains("no client"), "{err}");
    assert!(h.stdout.text().is_empty());
}

// ---------------------------------------------------------------------------
// More keychain edges
// ---------------------------------------------------------------------------

#[test]
fn backup_stdin_read_error_is_reported() {
    let h = Harness::new();
    h.set_secret("API_KEY", "v1");
    let out_path = h.dir.path().join("snap.enc");
    let mut deps = h.deps();
    deps.read_stdin_line = Box::new(|| Err(CliError::Message("pipe closed".to_string())));
    let code = run_cli_args(
        [
            "nokey",
            "keychain",
            "backup",
            "--out",
            out_path.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut deps,
    );
    assert_eq!(code, 1);
    let err = h.stderr.text();
    assert!(
        err.contains("read password from stdin: pipe closed"),
        "{err}"
    );
    assert!(!out_path.exists());
}

#[test]
fn restore_skips_internal_entries_in_the_backup() {
    let h = Harness::new();
    h.st().is_tty = true;
    let payload = nokey_core::backup::Payload {
        version: nokey_core::backup::CURRENT_VERSION,
        timestamp: chrono::Utc::now(),
        secrets: [
            ("API_KEY".to_string(), "v1".to_string()),
            ("__nokey_pin_hash__".to_string(), "forged".to_string()),
        ]
        .into_iter()
        .collect(),
    };
    let blob = nokey_core::backup::encrypt(&payload, "test-pw").unwrap();
    let path = h.dir.path().join("crafted.enc");
    nokey_core::backup::write(&path, &blob).unwrap();

    let (code, out, err) = h.run(&["keychain", "restore", "--in", path.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Restored 1 secret(s)"), "{out}");
    assert_eq!(h.get_secret(&h.store(), "API_KEY").as_deref(), Some("v1"));
    assert!(
        !h.store().has_pin().unwrap(),
        "internal entry must not be restored"
    );
}

#[test]
fn to_dedicated_pin_failure_and_no_path_success() {
    let h = Harness::new();
    dedicated_config(&h);
    h.set_secret("API_KEY", "v1");

    // An empty keychain path never shows the first-run note.
    h.st().dedicated_path = Some(PathBuf::new());
    h.set_pin("1234");
    h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
    h.st().stdin_lines.push_back("y\n".to_string());
    let (code, out, err) = h.run(&["keychain", "to-dedicated", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(out.contains("Continue? [y/N]"), "{out}");
    assert!(err.contains("load login secrets"), "{err}");
    assert!(!err.contains("One-time setup."), "{err}");

    // No keychain path: settings are not applied, migration still completes.
    h.st().dedicated_path = None;
    let (code, out, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Backup: skipped"), "{out}");
    assert!(h.st().applied.is_empty());
    assert!(h.dedicated_store().is_migrated_to_dedicated());
}

#[test]
fn from_dedicated_pin_and_sentinel_failures() {
    let h = Harness::new();
    dedicated_config(&h);
    h.dedicated_store().set_migrated_to_dedicated().unwrap();
    h.set_dedicated_secret("API_KEY", "v1");

    let hash = hash_pin_argon2id("1234").unwrap();
    h.dedicated_store().set_pin_hash(&hash).unwrap();
    h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("load dedicated secrets"), "{err}");

    h.dedicated
        .fail_internal_delete
        .lock()
        .unwrap()
        .insert(MIGRATED_TO_DEDICATED_KEY.to_string());
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("clear migration sentinel"), "{err}");
    assert!(h.dedicated_store().is_migrated_to_dedicated());
}

#[test]
fn keychain_commands_report_stdout_failures() {
    let h = Harness::new();
    h.st().is_macos = true;
    h.st().is_tty = true;
    h.set_secret("API_KEY", "v1");
    h.st().migrate_result = Some(Ok(1));

    h.run_stdout_fails(&["keychain", "migrate", "--dry-run"], "Would migrate");
    h.run_stdout_fails(&["keychain", "migrate"], "This will re-create");
    h.run_stdout_fails(&["keychain", "migrate", "--yes"], "Migrated ");

    let snap = h.dir.path().join("snap.enc");
    let (code, _, err) = h.run(&["keychain", "backup", "--out", snap.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    let fresh = Harness::new();
    fresh.st().is_tty = true;
    let snap = snap.to_str().unwrap();
    fresh.run_stdout_fails(
        &["keychain", "restore", "--in", snap, "--dry-run"],
        "Dry-run: would write",
    );
    fresh.run_stdout_fails(&["keychain", "restore", "--in", snap], "Restored ");

    dedicated_config(&h);
    h.run_stdout_fails(
        &["keychain", "to-dedicated"],
        "from your login keychain into the dedicated",
    );
    h.run_stdout_fails(
        &["keychain", "to-dedicated", "--yes", "--no-backup"],
        "Migrated ",
    );

    h.run_stdout_fails(
        &["keychain", "from-dedicated"],
        "back into the login keychain",
    );
    for needle in [
        "Rolled back ",
        "Dedicated keychain file left at ",
        "Delete it manually with",
    ] {
        h.dedicated_store().set_migrated_to_dedicated().unwrap();
        h.run_stdout_fails(&["keychain", "from-dedicated", "--yes"], needle);
    }

    h.rt.block_on(
        h.login
            .inner
            .set_raw(None, "com.nokey.biometrics", b"x", None),
    )
    .unwrap();
    let kc = h.st().dedicated_path.clone().unwrap();
    h.st().existing_files.push(kc);
    h.run_stdout_fails(&["keychain", "prune-orphan"], "Touch ID stash present");
    h.st().existing_files.clear();
    h.run_stdout_fails(
        &["keychain", "prune-orphan", "--dry-run"],
        "Dry-run: would delete orphan stash",
    );
    h.run_stdout_fails(&["keychain", "prune-orphan"], "Deleted orphan");
}

// ---------------------------------------------------------------------------
// More config / proxy edges
// ---------------------------------------------------------------------------

#[test]
fn config_approve_fails_when_the_audit_key_cannot_be_read() {
    let h = Harness::new();
    h.login
        .fail_internal_get_of(nokey_core::audit::AUDIT_ENCRYPTION_KEY_KEY);
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read the approved config"), "{err}");
    assert!(h.st().presence_calls.is_empty());

    h.run_stdout_fails(&["config", "validate"], "policies.yaml: not found");
}

#[test]
fn proxy_commands_report_stdout_failures() {
    let h = Harness::new();
    h.write_and_approve_policy(PROXY_POLICY);
    h.set_secret("API_KEY", "secret-val");
    h.run_stdout_fails(&["proxy", "init-ca"], "It can sign only");
    h.run_stdout_fails(&["proxy", "init-ca"], "nokey replaces it when those hosts");
    let cert = h.dir.path().join("ca").join("ca-cert.pem");
    h.st().existing_files.push(cert);

    for needle in [
        "Trust it per process",
        "export NODE_EXTRA_CA_CERTS=",
        "export SSL_CERT_FILE=",
        "export REQUESTS_CA_BUNDLE=",
        "curl --cacert ",
        "SSL_CERT_FILE, REQUESTS_CA_BUNDLE",
        "proxy rule pass through",
        "point the variable",
        "sets these variables",
        "System-wide trust is not recommended",
        "and nokey replaces it when your proxy hosts change",
        "print those commands anyway",
        "Configured proxy hosts",
    ] {
        h.run_stdout_fails(&["proxy", "trust-ca"], needle);
    }
    let os_needles: &[&'static str] = if cfg!(target_os = "macos") {
        &["add-trusted-cert"]
    } else if cfg!(target_os = "linux") {
        &["sudo cp ", "sudo update-ca-certificates"]
    } else if cfg!(windows) {
        &["certutil -addstore"]
    } else {
        &[]
    };
    for needle in [
        "System trust store (not recommended)",
        "Every program on the machine",
        "have to repeat this",
    ]
    .iter()
    .chain(os_needles)
    {
        h.run_stdout_fails(&["proxy", "trust-ca", "--system"], needle);
    }

    for needle in [
        "To use (the URL holds",
        "Headers are injected only",
        "Injecting headers for ",
    ] {
        let mut deps = h.deps();
        let app = h.app(&mut deps);
        deps.stdout = Box::new(FailOn(needle));
        let (tx, rx) = tokio::sync::oneshot::channel();
        tx.send(()).unwrap();
        let err = nokey_cli::commands::proxy::run_start_with_shutdown(
            &app,
            &nokey_cli::commands::proxy::ProxyStartArgs {
                addr: "127.0.0.1:0".to_string(),
            },
            &mut deps,
            Some(rx),
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Io(_)), "{needle}: {err}");
    }
}

#[test]
fn running_proxy_audits_rejected_requests() {
    use std::io::{BufRead as _, BufReader, Read as _};

    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(PROXY_POLICY);
    h.set_secret("API_KEY", "secret-val");

    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let srv = std::thread::spawn(move || {
        nokey_cli::commands::proxy::run_start_with_shutdown(
            &app,
            &nokey_cli::commands::proxy::ProxyStartArgs {
                addr: "127.0.0.1:0".to_string(),
            },
            &mut deps,
            Some(rx),
        )
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let (addr, url) = loop {
        let out = h.stdout.text();
        let addr = out
            .lines()
            .find_map(|l| l.strip_prefix("nokey proxy listening on "))
            .map(str::to_string);
        let url = out
            .lines()
            .find_map(|l| l.trim().strip_prefix("export http_proxy="))
            .map(str::to_string);
        if let (Some(a), Some(u)) = (addr, url) {
            break (a, u);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "proxy did not start: {out}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };

    let request = |extra: &str| -> String {
        let mut sock = std::net::TcpStream::connect(&addr).unwrap();
        write!(
            sock,
            "GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n{extra}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut status = String::new();
        let mut reader = BufReader::new(sock);
        reader.read_line(&mut status).unwrap();
        let mut rest = String::new();
        let _ = reader.read_to_string(&mut rest);
        status
    };

    // No proxy credential: refused.
    let status = request("");
    assert!(status.contains("407"), "{status}");

    // With the credential, plain HTTP to a rule host is blocked.
    let creds = url
        .strip_prefix("http://")
        .and_then(|u| u.split('@').next())
        .unwrap();
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(creds);
    let status = request(&format!("Proxy-Authorization: Basic {basic}\r\n"));
    assert!(status.contains("403"), "{status}");

    tx.send(()).unwrap();
    srv.join().unwrap().unwrap();

    let ops = h.audit_ops();
    assert!(
        ops.iter()
            .any(|(op, m, ok)| op == "proxy:unauthorized" && m == "keyring_acl" && !*ok),
        "{ops:?}"
    );
    assert!(
        ops.iter()
            .any(|(op, _, ok)| op == "proxy:http:blocked" && !*ok),
        "{ops:?}"
    );
}

/// A running proxy takes on a newly approved policy, and keeps the rules it
/// has when the file is not approved or cannot be parsed.
#[test]
fn running_proxy_reloads_only_an_approved_readable_policy() {
    use std::io::{BufRead as _, BufReader};
    use std::time::{Duration, Instant};

    use nokey_cli::commands::proxy::{ProxyStartArgs, ReloadEvery, run_start_reloading};

    let rule_for = |host: &str| {
        format!(
            "proxy:\n  rules:\n    - hosts: [\"{host}\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n"
        )
    };

    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(&rule_for("127.0.0.1"));
    h.set_secret("API_KEY", "secret-val");

    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let srv = std::thread::spawn(move || {
        let args = ProxyStartArgs {
            addr: "127.0.0.1:0".to_string(),
        };
        let every = ReloadEvery {
            policy: Duration::from_millis(20),
            secrets: Duration::from_millis(100),
        };
        run_start_reloading(&app, &args, &mut deps, Some(rx), every)
    });

    let wait_for = |what: &str, buf: &SharedBuf, needle: &str| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !buf.text().contains(needle) {
            assert!(Instant::now() < deadline, "{what}: {}", buf.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for("proxy did not start", &h.stdout, "Press Ctrl+C to stop");
    let out = h.stdout.text();
    let addr = out
        .lines()
        .find_map(|l| l.strip_prefix("nokey proxy listening on "))
        .unwrap();
    let url = out
        .lines()
        .find_map(|l| l.trim().strip_prefix("export http_proxy="))
        .unwrap();
    let creds = url
        .strip_prefix("http://")
        .and_then(|u| u.split('@').next())
        .unwrap();
    use base64::Engine as _;
    let basic = base64::engine::general_purpose::STANDARD.encode(creds);

    // Plain HTTP to a host with a rule is refused (403). Without a rule it is
    // forwarded, and nothing listens on port 9, so the answer is 502.
    let status = || -> String {
        let mut sock = std::net::TcpStream::connect(addr).unwrap();
        write!(
            sock,
            "GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: Basic {basic}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut line = String::new();
        BufReader::new(sock).read_line(&mut line).unwrap();
        line
    };
    assert!(status().contains("403"), "{}", status());

    // Edited but not approved: the rule stays.
    h.write_policy(&rule_for("localhost"));
    wait_for("no warning", &h.stderr, "has not been approved");
    assert!(
        h.stderr
            .text()
            .contains("still using the last approved rules"),
        "{}",
        h.stderr.text()
    );
    assert!(status().contains("403"), "{}", status());

    // Approved but not parseable: the rule stays.
    h.write_and_approve_policy("proxy: [");
    wait_for("no warning", &h.stderr, "failed to parse policy file");
    assert!(status().contains("403"), "{}", status());

    // Approved and valid: the rule for 127.0.0.1 is gone.
    h.write_and_approve_policy(&rule_for("localhost"));
    wait_for("not reloaded", &h.stdout, "Reloaded policies.yaml");
    assert!(status().contains("502"), "{}", status());

    // A deleted secret is dropped at the next refresh, with a warning.
    h.rt.block_on(h.store().delete("API_KEY")).unwrap();
    wait_for("no warning", &h.stderr, "secret(s) API_KEY not found");

    tx.send(()).unwrap();
    srv.join().unwrap().unwrap();
    assert!(!h.stdout.text().contains("secret-val"));
    assert!(!h.stderr.text().contains("secret-val"));

    let ops = h.audit_ops();
    let count = |want: &str, want_ok: bool| {
        ops.iter()
            .filter(|(op, _, ok)| op == want && *ok == want_ok)
            .count()
    };
    // A refusal is recorded once, however often the proxy checks: one for the
    // unapproved file, one for the unreadable one, and one more if a check
    // fell between writing the last file and approving it.
    let blocked = count("proxy:reload:blocked", false);
    assert!((2..=3).contains(&blocked), "{ops:?}");
    assert_eq!(count("proxy:reload", true), 1, "{ops:?}");
}

/// A background reload never asks anyone to unlock the keyring. It warns once,
/// keeps what it has, and catches up after the keyring is unlocked.
#[test]
fn running_proxy_does_not_prompt_while_the_keyring_is_locked() {
    use std::time::{Duration, Instant};

    use nokey_cli::commands::proxy::{ProxyStartArgs, ReloadEvery, run_start_reloading};

    let h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(PROXY_POLICY);
    h.set_secret("API_KEY", "secret-val");

    let mut deps = h.deps();
    let app = h.app(&mut deps);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let srv = std::thread::spawn(move || {
        let args = ProxyStartArgs {
            addr: "127.0.0.1:0".to_string(),
        };
        let every = ReloadEvery {
            policy: Duration::from_millis(20),
            secrets: Duration::from_millis(60),
        };
        run_start_reloading(&app, &args, &mut deps, Some(rx), every)
    });
    let wait_for = |what: &str, buf: &SharedBuf, needle: &str| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !buf.text().contains(needle) {
            assert!(Instant::now() < deadline, "{what}: {}", buf.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_for("proxy did not start", &h.stdout, "Press Ctrl+C to stop");

    h.st().lock_at_next_check = true;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !h.st().locked {
        assert!(Instant::now() < deadline, "the proxy never checked");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Both reasons to reload: the secrets are due, and the policy changes.
    h.rt.block_on(h.store().delete("API_KEY")).unwrap();
    h.write_and_approve_policy(&format!("{PROXY_POLICY}# edited\n"));
    wait_for(
        "no warning",
        &h.stderr,
        "still using the last approved rules",
    );
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(h.st().unlock_prompts, 0, "{}", h.stderr.text());
    assert_eq!(h.stderr.text().matches("Warning:").count(), 1);
    assert!(!h.stdout.text().contains("Reloaded policies.yaml"));

    h.st().locked = false;
    wait_for("not reloaded", &h.stdout, "Reloaded policies.yaml");
    wait_for("no warning", &h.stderr, "secret(s) API_KEY not found");

    tx.send(()).unwrap();
    srv.join().unwrap().unwrap();
    assert_eq!(h.st().unlock_prompts, 0);
}

/// `to-dedicated` and `from-dedicated` re-read each written secret from the
/// backend, not from `KeyringStore`'s write cache, so a destination that
/// stored a different value fails verification.
#[test]
fn migration_verify_detects_a_backend_that_stores_a_different_value() {
    let h = Harness::new();
    dedicated_config(&h);
    h.set_secret("API_KEY", "v1");
    h.dedicated.mangle_set.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1, "a mismatching destination must fail verification");
    assert!(
        err.contains("verify API_KEY: destination value differs from source"),
        "{err}"
    );

    let h = Harness::new();
    dedicated_config(&h);
    h.dedicated_store().set_migrated_to_dedicated().unwrap();
    h.set_dedicated_secret("API_KEY", "v1");
    h.login.mangle_set.store(true, Ordering::SeqCst);
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1, "a mismatching login value must fail verification");
    assert!(
        err.contains("verify API_KEY: login value differs from dedicated source"),
        "{err}"
    );
}
