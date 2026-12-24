use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use nokey_cli::{KeyringHandle, RuntimeDeps, StaleTouchIdInfo, run_cli_args};
use nokey_core::approval::{self, RECORD_KEY};
use nokey_core::audit::AuditContext;
use nokey_core::auth::{self, FAILURE_KEY, hash_pin_argon2id};
use nokey_core::backup::{self, CURRENT_VERSION, Payload};
use nokey_core::policy;
use nokey_core::session;
use nokey_provider::file::{FileProvider, StaticPasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        let guard = self.0.lock().unwrap();
        String::from_utf8_lossy(&guard).into_owned()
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

#[derive(Clone)]
struct ExecInvocation {
    cmd: String,
    args: Vec<String>,
    secrets: BTreeMap<String, String>,
    extra_env: Vec<String>,
    redact: bool,
}

#[derive(Default)]
struct HarnessState {
    presence_calls: Vec<String>,
    presence_results: VecDeque<Result<(), PresenceError>>,
    auth_calls: usize,
    auth_saw_backoff_store: bool,
    auth_results: VecDeque<Result<(), nokey_core::auth::AuthError>>,
    setup_pin_result: Option<Result<String, nokey_core::auth::AuthError>>,
    change_pin_calls: usize,
    change_pin_result: Option<Result<String, nokey_core::auth::AuthError>>,
    exec_calls: Vec<ExecInvocation>,
    exec_exit_code: i32,
    prompt_secrets: VecDeque<String>,
    stdin_lines: VecDeque<String>,
    stdin_all: Option<String>,
    is_tty: bool,
    is_macos: bool,
    migrate_calls: usize,
    migrate_count: usize,
    applied_keychain_settings: Vec<PathBuf>,
    stale_touchid: Option<StaleTouchIdInfo>,
    orphan_stash_deletes: usize,
    existing_files: Vec<PathBuf>,
}

struct TestHarness {
    config_dir: TempDir,
    login_provider: Arc<MemoryProvider>,
    dedicated_provider: Arc<MemoryProvider>,
    rt: tokio::runtime::Runtime,
    state: Arc<Mutex<HarnessState>>,
    stdout: SharedBuf,
    stderr: SharedBuf,
    dedicated_keychain_file: PathBuf,
}

impl TestHarness {
    fn new() -> Self {
        let config_dir = TempDir::new().unwrap();
        let dedicated_keychain_file = config_dir.path().join("nokey.keychain-db");
        Self {
            config_dir,
            login_provider: Arc::new(MemoryProvider::new()),
            dedicated_provider: Arc::new(MemoryProvider::new()),
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            state: Arc::new(Mutex::new(HarnessState::default())),
            stdout: SharedBuf::default(),
            stderr: SharedBuf::default(),
            dedicated_keychain_file,
        }
    }

    fn store(&self) -> KeyringStore {
        KeyringStore::with_shared(self.login_provider.clone())
    }

    fn dedicated_store(&self) -> KeyringStore {
        KeyringStore::with_shared(self.dedicated_provider.clone())
    }

    fn set_secret(&self, key: &str, val: &str) {
        self.rt.block_on(self.store().set(key, val)).unwrap();
    }

    fn set_dedicated_secret(&self, key: &str, val: &str) {
        self.rt
            .block_on(self.dedicated_store().set(key, val))
            .unwrap();
    }

    fn get_secret(&self, key: &str) -> Option<String> {
        match self.rt.block_on(self.store().get(key)) {
            Ok(v) => Some(v.as_str().to_string()),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("unexpected get({key}) error: {e}"),
        }
    }

    fn get_dedicated_secret(&self, key: &str) -> Option<String> {
        match self.rt.block_on(self.dedicated_store().get(key)) {
            Ok(v) => Some(v.as_str().to_string()),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("unexpected dedicated get({key}) error: {e}"),
        }
    }

    fn write_config(&self, yaml: &str) {
        fs::write(self.config_dir.path().join("config.yaml"), yaml).unwrap();
    }

    fn write_and_approve_policy(&self, yaml: &str) {
        let path = self.config_dir.path().join("policies.yaml");
        fs::write(&path, yaml).unwrap();
        let digest = policy::digest(yaml.as_bytes());
        approval::store(&self.store(), &digest, chrono::Utc::now()).unwrap();
    }

    fn set_pin(&self, pin: &str) -> String {
        let hash = hash_pin_argon2id(pin).unwrap();
        self.store().set_pin_hash(&hash).unwrap();
        hash
    }

    fn run(&mut self, args: &[&str]) -> (i32, String, String) {
        self.stdout.0.lock().unwrap().clear();
        self.stderr.0.lock().unwrap().clear();

        let mut deps = self.build_deps();
        let full_args = std::iter::once("nokey").chain(args.iter().copied());
        let code = run_cli_args(full_args, &mut deps);
        (code, self.stdout.text(), self.stderr.text())
    }

    fn build_deps(&self) -> RuntimeDeps {
        let login = self.login_provider.clone();
        let dedicated = self.dedicated_provider.clone();
        let state_open = self.state.clone();
        let state_pres = self.state.clone();
        let state_auth = self.state.clone();
        let state_setup = self.state.clone();
        let state_change = self.state.clone();
        let state_exec = self.state.clone();
        let state_prompt = self.state.clone();
        let state_line = self.state.clone();
        let state_all = self.state.clone();
        let state_tty = self.state.clone();
        let state_apply = self.state.clone();
        let state_stale = self.state.clone();
        let state_orphan = self.state.clone();
        let state_exists = self.state.clone();
        let kc_path = self.dedicated_keychain_file.clone();
        let is_macos = self.state.lock().unwrap().is_macos;

        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(self.config_dir.path().to_path_buf());
        deps.audit_ctx = Arc::new(AuditContext::new());
        deps.env_backend = Some(None);
        deps.stdout = Box::new(self.stdout.clone());
        deps.stderr = Box::new(self.stderr.clone());
        deps.is_macos = is_macos;

        deps.open_keyring = Box::new(move |cfg, dedicated_override| {
            let use_dedicated =
                dedicated_override.unwrap_or_else(|| cfg.keyring.dedicated.unwrap_or(false));
            let provider = if use_dedicated {
                dedicated.clone()
            } else {
                login.clone()
            };
            let st = state_open.clone();
            let handle = KeyringHandle::with_migrate(move || {
                let mut g = st.lock().unwrap();
                g.migrate_calls += 1;
                Ok(g.migrate_count)
            });
            Ok((KeyringStore::with_shared(provider), handle))
        });

        deps.presence_confirm = Box::new(move |reason| {
            let mut g = state_pres.lock().unwrap();
            g.presence_calls.push(reason.to_string());
            g.presence_results.pop_front().unwrap_or(Ok(()))
        });

        deps.auth_authenticate = Box::new(move |_hash, backoff| {
            let mut g = state_auth.lock().unwrap();
            g.auth_calls += 1;
            g.auth_saw_backoff_store = backoff.is_some();
            g.auth_results.pop_front().unwrap_or(Ok(()))
        });

        deps.auth_setup_pin = Box::new(move || {
            let mut g = state_setup.lock().unwrap();
            g.setup_pin_result
                .take()
                .unwrap_or_else(|| hash_pin_argon2id("123456"))
        });

        deps.auth_change_pin = Box::new(move |_old_hash, backoff| {
            let mut g = state_change.lock().unwrap();
            g.change_pin_calls += 1;
            g.auth_saw_backoff_store = backoff.is_some();
            g.change_pin_result
                .take()
                .unwrap_or_else(|| hash_pin_argon2id("654321"))
        });

        deps.exec_run = Box::new(move |cmd, args, secrets, extra, redact| {
            let mut g = state_exec.lock().unwrap();
            let copied: BTreeMap<String, String> = secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                .collect();
            g.exec_calls.push(ExecInvocation {
                cmd: cmd.to_string(),
                args: args.to_vec(),
                secrets: copied,
                extra_env: extra.to_vec(),
                redact,
            });
            Ok(g.exec_exit_code)
        });

        deps.prompt_secret = Box::new(move |_prompt| {
            let mut g = state_prompt.lock().unwrap();
            let val = g
                .prompt_secrets
                .pop_front()
                .unwrap_or_else(|| "test-pw".to_string());
            Ok(Zeroizing::new(val))
        });

        deps.read_stdin_line = Box::new(move || {
            let mut g = state_line.lock().unwrap();
            Ok(g.stdin_lines.pop_front().unwrap_or_default())
        });

        deps.read_stdin_all = Box::new(move || {
            let mut g = state_all.lock().unwrap();
            Ok(Zeroizing::new(g.stdin_all.take().unwrap_or_default()))
        });

        deps.is_stdin_tty = Box::new(move || state_tty.lock().unwrap().is_tty);
        deps.dedicated_keychain_path = Box::new(move |_name| Some(kc_path.clone()));
        deps.apply_keychain_settings = Box::new(move |p| {
            state_apply
                .lock()
                .unwrap()
                .applied_keychain_settings
                .push(p.to_path_buf());
            Ok(())
        });
        deps.find_stale_touchid_item =
            Box::new(move |_svc, _kc| Ok(state_stale.lock().unwrap().stale_touchid.clone()));
        deps.delete_orphan_stash = Box::new(move || {
            state_orphan.lock().unwrap().orphan_stash_deletes += 1;
            Ok(())
        });
        deps.file_exists = Box::new(move |p| {
            let g = state_exists.lock().unwrap();
            g.existing_files.iter().any(|f| f == p) || p.exists()
        });

        deps
    }
}

#[test]
fn set_new_vs_replace_presence_and_pin_fallback() {
    let mut h = TestHarness::new();

    // New key via --stdin does not call presence_confirm
    h.state.lock().unwrap().stdin_all = Some("secret-v1\n".to_string());
    let (code, out, _) = h.run(&["set", "API_KEY", "--stdin"]);
    assert_eq!(code, 0);
    assert!(out.contains("Secret 'API_KEY' stored successfully"));
    assert_eq!(h.get_secret("API_KEY").as_deref(), Some("secret-v1"));
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // Empty value is rejected (both `--stdin` empty/newline and non-TTY whitespace)
    h.state.lock().unwrap().stdin_all = Some("\n".to_string());
    let (code, _, err) = h.run(&["set", "EMPTY_KEY", "--stdin"]);
    assert_eq!(code, 1);
    assert!(err.contains("value cannot be empty"));

    {
        let mut g = h.state.lock().unwrap();
        g.is_tty = false;
        g.stdin_lines.push_back("   \n".to_string());
    }
    let (code, _, err) = h.run(&["set", "EMPTY_KEY"]);
    assert_eq!(code, 1);
    assert!(err.contains("value cannot be empty"));

    // Replacing existing key triggers presence_confirm; cancelled preserves old value
    {
        let mut g = h.state.lock().unwrap();
        g.stdin_all = Some("secret-v2\n".to_string());
        g.presence_results.push_back(Err(PresenceError::Cancelled));
    }
    let (code, _, err) = h.run(&["set", "API_KEY", "--stdin"]);
    assert_eq!(code, 1);
    assert!(err.contains("cancelled"));
    assert_eq!(h.get_secret("API_KEY").as_deref(), Some("secret-v1"));
    assert_eq!(h.state.lock().unwrap().presence_calls.len(), 1);
    assert!(
        h.state.lock().unwrap().presence_calls[0].contains("replace the secret"),
        "{:?}",
        h.state.lock().unwrap().presence_calls
    );

    // Presence unavailable without PIN -> actionable error
    {
        let mut g = h.state.lock().unwrap();
        g.stdin_all = Some("secret-v2\n".to_string());
        g.presence_results
            .push_back(Err(PresenceError::Unavailable("no GUI".into())));
    }
    let (code, _, err) = h.run(&["set", "API_KEY", "--stdin"]);
    assert_eq!(code, 1);
    assert!(err.contains("nokey auth setup"));

    // The same on a platform without the dialog
    {
        let mut g = h.state.lock().unwrap();
        g.stdin_all = Some("secret-v2\n".to_string());
        g.presence_results
            .push_back(Err(PresenceError::Unsupported("linux".into())));
    }
    let (code, _, err) = h.run(&["set", "API_KEY", "--stdin"]);
    assert_eq!(code, 1);
    assert!(err.contains("nokey auth setup"));

    // Presence unavailable WITH PIN -> falls back to auth_authenticate
    h.set_pin("1234");
    {
        let mut g = h.state.lock().unwrap();
        g.is_tty = true;
        g.prompt_secrets.push_back("secret-v2".to_string());
        g.presence_results
            .push_back(Err(PresenceError::Unavailable("no GUI".into())));
    }
    let (code, out, _) = h.run(&["set", "API_KEY"]);
    assert_eq!(code, 0);
    assert!(out.contains("Secret 'API_KEY' stored successfully"));
    assert_eq!(h.get_secret("API_KEY").as_deref(), Some("secret-v2"));
    assert_eq!(h.state.lock().unwrap().auth_calls, 1);
}

#[test]
fn rename_and_delete_gates_and_behavior() {
    let mut h = TestHarness::new();
    h.set_secret("OLD_KEY", "val-123");

    // Declined rename keeps OLD_KEY
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["rename", "OLD_KEY", "NEW_KEY"]);
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("OLD_KEY").as_deref(), Some("val-123"));
    assert_eq!(h.get_secret("NEW_KEY"), None);

    // Approved rename moves value
    let (code, out, _) = h.run(&["rename", "OLD_KEY", "NEW_KEY"]);
    assert_eq!(code, 0);
    assert!(out.contains("Secret 'OLD_KEY' renamed to 'NEW_KEY'"));
    assert_eq!(h.get_secret("OLD_KEY"), None);
    assert_eq!(h.get_secret("NEW_KEY").as_deref(), Some("val-123"));
    assert!(
        h.state
            .lock()
            .unwrap()
            .presence_calls
            .last()
            .unwrap()
            .contains("rename the secret")
    );

    // Declined delete keeps NEW_KEY
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["delete", "NEW_KEY"]);
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("NEW_KEY").as_deref(), Some("val-123"));

    // Approved delete removes NEW_KEY
    let (code, out, _) = h.run(&["delete", "NEW_KEY"]);
    assert_eq!(code, 0);
    assert!(out.contains("Secret 'NEW_KEY' deleted successfully"));
    assert_eq!(h.get_secret("NEW_KEY"), None);
}

#[test]
fn import_new_vs_existing_and_dry_run() {
    let mut h = TestHarness::new();
    let env_path = h.config_dir.path().join("test.env");
    fs::write(&env_path, "KEY_A=one\nexport KEY_B='two'\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let env_str = env_path.to_str().unwrap().to_string();

    // --dry-run touches neither store nor presence
    let (code, out, _) = h.run(&["import", "--dry-run", &env_str]);
    assert_eq!(code, 0);
    assert!(out.contains("Would import 2 secret(s)"));
    assert_eq!(h.get_secret("KEY_A"), None);
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // First import (all new keys) does not call presence_confirm
    let (code, out, _) = h.run(&["import", &env_str]);
    assert_eq!(code, 0);
    assert!(out.contains("Successfully imported 2 secret(s)"));
    assert_eq!(h.get_secret("KEY_A").as_deref(), Some("one"));
    assert_eq!(h.get_secret("KEY_B").as_deref(), Some("two"));
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // Re-import with mix of existing + new key: declined presence writes nothing
    fs::write(&env_path, "KEY_A=updated\nKEY_C=three\n").unwrap();
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["import", &env_str]);
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("KEY_A").as_deref(), Some("one"));
    assert_eq!(h.get_secret("KEY_C"), None);
    assert_eq!(h.state.lock().unwrap().presence_calls.len(), 1);

    // Approved overwrite succeeds
    let (code, out, _) = h.run(&["import", &env_str]);
    assert_eq!(code, 0);
    assert!(out.contains("Successfully imported 2 secret(s)"));
    assert_eq!(h.get_secret("KEY_A").as_deref(), Some("updated"));
    assert_eq!(h.get_secret("KEY_C").as_deref(), Some("three"));
}

#[test]
fn export_shells_presence_pin_and_bypasses_session_cache() {
    let mut h = TestHarness::new();
    h.set_secret("TOKEN", "a'b\\c");
    h.set_secret("OTHER", "skip-me");
    let pin_hash = h.set_pin("1234");
    session::create_in(h.config_dir.path(), &pin_hash).unwrap();
    assert!(session::valid_in(
        h.config_dir.path(),
        &pin_hash,
        std::time::Duration::from_secs(600)
    ));

    // Invalid shell rejected before opening keyring
    let (code, _, err) = h.run(&["export", "--shell", "tcsh"]);
    assert_eq!(code, 1);
    assert!(err.contains("unsupported shell type"));

    // All 5 shell variants + --only filtering + presence + PIN (even with valid session ticket!)
    for (shell, expected) in [
        ("bash", "export TOKEN='a'\\''b\\c'"),
        ("zsh", "export TOKEN='a'\\''b\\c'"),
        ("fish", "set -gx TOKEN 'a\\'b\\\\c'"),
        ("powershell", "$env:TOKEN='a''b\\c'"),
        ("pwsh", "$env:TOKEN='a''b\\c'"),
    ] {
        // Test presence Unavailable -> pin_follows=true -> still calls auth_authenticate!
        h.state
            .lock()
            .unwrap()
            .presence_results
            .push_back(Err(PresenceError::Unavailable("headless".into())));
        let before_auth = h.state.lock().unwrap().auth_calls;
        let (code, out, _) = h.run(&["export", "--shell", shell, "--only", "TOKEN"]);
        assert_eq!(code, 0, "shell={shell}");
        assert_eq!(out.trim(), expected);
        assert!(!out.contains("OTHER"));
        assert_eq!(
            h.state.lock().unwrap().auth_calls,
            before_auth + 1,
            "export must never reuse session cache"
        );
    }
}

#[test]
fn policy_approve_lifecycle_validation_and_removal() {
    let mut h = TestHarness::new();
    let pol_path = h.config_dir.path().join("policies.yaml");

    // 1. Absent policy + no stored digest -> nothing to approve
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("nothing to approve"));
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // 2. Invalid/unknown key in policies.yaml -> fails before presence
    fs::write(&pol_path, "approval: never\nunknown_field: 1\n").unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("unknown_field"));
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // 3. Valid policy, declined presence -> does not store digest
    let valid_yaml =
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"*\"]\n    approval: never\n";
    fs::write(&pol_path, valid_yaml).unwrap();
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(h.store().get_internal(RECORD_KEY).is_err());

    // 4. Valid policy, approved -> stores digest & records stderr preview
    let (code, out, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("Approved"));
    assert!(err.contains("sha256 "));
    assert_eq!(
        approval::load(&h.store()).unwrap().digest(),
        policy::digest(valid_yaml.as_bytes())
    );

    // 5. Re-running with unchanged file -> already approved, no presence call
    let before = h.state.lock().unwrap().presence_calls.len();
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("already approved"));
    assert_eq!(h.state.lock().unwrap().presence_calls.len(), before);

    // 6. Removing policies.yaml after approval -> confirms and clears stored digest
    fs::remove_file(&pol_path).unwrap();
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("Approved running without"));
    assert!(
        h.store()
            .get_internal(RECORD_KEY)
            .unwrap_err()
            .is_not_found()
    );
}

#[test]
fn auth_setup_change_disable_status_and_session_clear() {
    let mut h = TestHarness::new();

    // Status when disabled
    let (code, out, _) = h.run(&["auth", "status"]);
    assert_eq!(code, 0);
    assert!(out.contains("DISABLED"));

    // Setup cancelled at presence prompt -> no PIN stored
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["auth", "setup"]);
    assert_eq!(code, 1);
    assert!(!h.store().has_pin().unwrap());

    // A dialog that can't be shown right now does not count as confirmed
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Unavailable("headless".into())));
    let (code, _, err) = h.run(&["auth", "setup"]);
    assert_eq!(code, 1);
    assert!(err.contains("not over SSH"), "{err}");
    assert!(!h.store().has_pin().unwrap());

    // Setup succeeds on a platform that has no such dialog
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Unsupported("linux".into())));
    let (code, out, _) = h.run(&["auth", "setup"]);
    assert_eq!(code, 0);
    assert!(out.contains("PIN authentication enabled"));
    assert!(h.store().has_pin().unwrap());

    // Setup again fails
    let (code, _, err) = h.run(&["auth", "setup"]);
    assert_eq!(code, 1);
    assert!(err.contains("PIN already configured"));

    // Status when enabled
    let (code, out, _) = h.run(&["auth", "status"]);
    assert_eq!(code, 0);
    assert!(out.contains("ENABLED"));

    // Create a session ticket, then `auth change` passes backoff store and clears ticket
    let h1 = h.store().get_pin_hash().unwrap();
    session::create_in(h.config_dir.path(), &h1).unwrap();
    assert!(session::ticket_path_in(h.config_dir.path()).exists());
    let new_hash = hash_pin_argon2id("9999").unwrap();
    h.state.lock().unwrap().change_pin_result = Some(Ok(new_hash.clone()));

    let (code, out, _) = h.run(&["auth", "change"]);
    assert_eq!(code, 0);
    assert!(out.contains("PIN changed successfully"));
    assert_eq!(h.store().get_pin_hash().unwrap().as_str(), new_hash);
    assert!(h.state.lock().unwrap().auth_saw_backoff_store);
    assert!(!session::ticket_path_in(h.config_dir.path()).exists());

    // `auth disable` passes backoff store, deletes hash, and clears ticket
    session::create_in(h.config_dir.path(), &new_hash).unwrap();
    let (code, out, _) = h.run(&["auth", "disable"]);
    assert_eq!(code, 0);
    assert!(out.contains("PIN authentication disabled"));
    assert!(!h.store().has_pin().unwrap());
    assert!(h.state.lock().unwrap().auth_saw_backoff_store);
    assert!(!session::ticket_path_in(h.config_dir.path()).exists());
}

#[test]
fn audit_list_export_and_clear_with_pin() {
    let mut h = TestHarness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
    );

    h.state.lock().unwrap().stdin_all = Some("val-1\n".to_string());
    assert_eq!(h.run(&["set", "API_KEY", "--stdin"]).0, 0);
    assert_eq!(
        h.run(&["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"])
            .0,
        0
    );

    // List human + JSON + filter
    let (code, out, _) = h.run(&["audit", "list", "--operation", "exec"]);
    assert_eq!(code, 0);
    assert!(out.contains("Audit Entries (1):"));
    assert!(out.contains("Operation: exec"));

    let (code, out, _) = h.run(&["audit", "list", "--json", "--secret", "API_KEY"]);
    assert_eq!(code, 0);
    let entries: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(entries.as_array().unwrap().len(), 2);

    // Export CSV to file (0600) and JSON to stdout
    let csv_out = h.config_dir.path().join("audit.csv");
    let (code, out, _) = h.run(&[
        "audit",
        "export",
        "--format",
        "csv",
        "--output",
        csv_out.to_str().unwrap(),
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Exported 2 entries"));
    let csv_text = fs::read_to_string(&csv_out).unwrap();
    assert!(csv_text.starts_with("Timestamp,Operation,Command,"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&csv_out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let (code, out, _) = h.run(&["audit", "export", "--format", "json"]);
    assert_eq!(code, 0);
    let exported: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 2);

    // Clear requires PIN when PIN is configured
    h.set_pin("1234");
    h.state
        .lock()
        .unwrap()
        .auth_results
        .push_back(Err(auth::AuthError::IncorrectPin));
    let (code, _, _) = h.run(&["audit", "clear"]);
    assert_eq!(code, 1);

    let (code, out, _) = h.run(&["audit", "clear"]);
    assert_eq!(code, 0);
    assert!(out.contains("Audit log cleared successfully"));
    let (code, out, _) = h.run(&["audit", "list", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "[]");
}

#[test]
fn config_edit_cannot_switch_audit_off_until_approved() {
    let mut h = TestHarness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
    );
    h.set_secret("API_KEY", "val-1");
    let exec = ["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"];
    let audit_count = |h: &mut TestHarness| {
        let (code, out, _) = h.run(&["audit", "list", "--json", "--operation", "exec"]);
        assert_eq!(code, 0);
        serde_json::from_str::<Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .len()
    };

    assert_eq!(h.run(&exec).0, 0);
    assert_eq!(audit_count(&mut h), 1);

    // An unapproved edit is ignored: audit stays on, the history is kept.
    h.write_config("audit:\n  enabled: false\n  max_entries: 0\n");
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 0);
    assert!(err.contains("audit.enabled, audit.max_entries"), "{err}");
    assert!(err.contains("nokey config approve"), "{err}");
    assert_eq!(audit_count(&mut h), 2);

    // A declined approval changes nothing.
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    assert_eq!(h.run(&["config", "approve"]).0, 1);
    assert_eq!(h.run(&exec).0, 0);
    assert_eq!(audit_count(&mut h), 3);

    let (code, out, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Approved"));
    assert!(
        err.contains("audit.enabled: false  (looser than now)"),
        "{err}"
    );
    let reason = h
        .state
        .lock()
        .unwrap()
        .presence_calls
        .last()
        .cloned()
        .unwrap();
    assert!(
        reason.contains("loosening audit.enabled, audit.max_entries"),
        "{reason}"
    );

    // Once approved, the file's values apply and audit is off.
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 0);
    assert!(!err.contains("looser"), "{err}");
    let (_, _, err) = h.run(&["audit", "list"]);
    assert!(err.contains("Audit logging is not enabled"), "{err}");

    let (code, out, _) = h.run(&["config", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("already approved"));
}

#[test]
fn config_approve_refuses_a_file_that_does_not_parse() {
    let mut h = TestHarness::new();
    h.write_config("audit: [\n");
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("config.yaml"), "{err}");
    assert!(h.state.lock().unwrap().presence_calls.is_empty());
}

#[test]
fn keychain_backup_and_restore_and_conflict_abort() {
    let mut h = TestHarness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("SECRET_A", "val-a");
    h.set_secret("SECRET_B", "val-b");
    h.set_pin("1234");
    // Internal keys must be stripped from backup
    h.store().set_internal(FAILURE_KEY, "2").unwrap();

    let backup_path = h.config_dir.path().join("snap.nokey-backup");
    let backup_str = backup_path.to_str().unwrap().to_string();

    // Backup gates on presence (when available, pin still prompts via load_all_secrets) + --password-stdin
    h.state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("backup-secret-pw\n".to_string());
    let (code, out, _) = h.run(&[
        "keychain",
        "backup",
        "--out",
        &backup_str,
        "--password-stdin",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Wrote 2 secret(s)"));
    assert_eq!(h.state.lock().unwrap().presence_calls.len(), 1);
    assert_eq!(h.state.lock().unwrap().auth_calls, 1);

    // Verify encrypted payload excludes __nokey_*
    let blob = backup::read(&backup_path).unwrap();
    let dec = backup::decrypt(&blob, "backup-secret-pw").unwrap();
    assert_eq!(dec.secrets.len(), 2);
    assert!(!dec.secrets.keys().any(|k| k.starts_with("__nokey_")));

    // Restore into fresh harness: --dry-run then real restore
    let mut fresh = TestHarness::new();
    fresh
        .state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("backup-secret-pw\n".to_string());
    let (code, out, _) = fresh.run(&[
        "keychain",
        "restore",
        "--in",
        &backup_str,
        "--password-stdin",
        "--dry-run",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Dry-run: would write 2, already-present 0, conflicts 0"));
    assert_eq!(fresh.get_secret("SECRET_A"), None);

    // Conflict abort: if SECRET_A conflicts, SECRET_B (which is missing) must NOT be written!
    fresh.set_secret("SECRET_A", "DIFFERENT");
    fresh
        .state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("backup-secret-pw\n".to_string());
    let (code, _, err) = fresh.run(&[
        "keychain",
        "restore",
        "--in",
        &backup_str,
        "--password-stdin",
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("conflicting values"));
    assert_eq!(fresh.get_secret("SECRET_A").as_deref(), Some("DIFFERENT"));
    assert_eq!(fresh.get_secret("SECRET_B"), None);

    // Fix conflict -> restore writes only SECRET_B
    fresh.set_secret("SECRET_A", "val-a");
    fresh
        .state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("backup-secret-pw\n".to_string());
    let (code, out, _) = fresh.run(&[
        "keychain",
        "restore",
        "--in",
        &backup_str,
        "--password-stdin",
    ]);
    assert_eq!(code, 0);
    assert!(out.contains("Restored 1 secret(s) (skipped 1 already present)"));
    assert_eq!(fresh.get_secret("SECRET_B").as_deref(), Some("val-b"));

    // Unsupported backup version rejected
    let bad_path = h.config_dir.path().join("v99.bak");
    let bad_blob = backup::encrypt(
        &Payload {
            version: CURRENT_VERSION + 99,
            timestamp: Utc::now(),
            secrets: BTreeMap::new(),
        },
        "pw",
    )
    .unwrap();
    backup::write(&bad_path, &bad_blob).unwrap();
    fresh
        .state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("pw\n".to_string());
    let (code, _, err) = fresh.run(&[
        "keychain",
        "restore",
        "--in",
        bad_path.to_str().unwrap(),
        "--password-stdin",
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("not supported"));
}

#[test]
fn keychain_migrate_to_dedicated_from_dedicated_and_prune_orphan() {
    let mut h = TestHarness::new();

    // Non-macOS no-ops
    let (code, out, _) = h.run(&["keychain", "migrate"]);
    assert_eq!(code, 0);
    assert!(out.contains("only needed on macOS"));
    let (code, out, _) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 0);
    assert!(out.contains("only meaningful on macOS"));

    // macOS migrate: --dry-run, abort, --yes
    h.state.lock().unwrap().is_macos = true;
    h.state.lock().unwrap().migrate_count = 2;
    h.set_secret("K1", "v1");
    h.set_secret("K2", "v2");

    let (code, out, _) = h.run(&["keychain", "migrate", "--dry-run"]);
    assert_eq!(code, 0);
    assert!(out.contains("Would migrate 2 keychain item(s)"));
    assert_eq!(h.state.lock().unwrap().migrate_calls, 0);

    h.state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("n\n".to_string());
    let (code, out, _) = h.run(&["keychain", "migrate"]);
    assert_eq!(code, 0);
    assert!(out.contains("Aborted."));
    assert_eq!(h.state.lock().unwrap().migrate_calls, 0);

    let (code, out, _) = h.run(&["keychain", "migrate", "--yes"]);
    assert_eq!(code, 0);
    assert!(out.contains("Migrated 2 keychain item(s)"));
    assert_eq!(h.state.lock().unwrap().migrate_calls, 1);
    assert!(h.store().is_keychain_migrated());

    // to-dedicated fails when config lacks keyring.dedicated: true
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("dedicated keychain is not enabled"));

    // Enable dedicated in config; test stale Touch ID rejection
    h.write_config("keyring:\n  dedicated: true\n");
    h.state.lock().unwrap().stale_touchid = Some(StaleTouchIdInfo {
        service: "nokey".into(),
        label: "other".into(),
        delete_command: "security delete-generic-password ...".into(),
    });
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("already has a Touch ID item"));
    h.state.lock().unwrap().stale_touchid = None;

    // Conflict abort in to-dedicated
    h.set_dedicated_secret("K1", "CONFLICT");
    let (code, _, err) = h.run(&["keychain", "to-dedicated", "--yes", "--no-backup"]);
    assert_eq!(code, 1);
    assert!(err.contains("conflicting values"));
    assert_eq!(h.get_dedicated_secret("K2"), None);

    // Fix conflict, run to-dedicated WITH pre-migration backup
    h.set_dedicated_secret("K1", "v1");
    {
        let mut g = h.state.lock().unwrap();
        g.is_tty = true;
        g.prompt_secrets.push_back("pre-mig-pw".to_string());
    }
    let (code, out, _) = h.run(&["keychain", "to-dedicated", "--yes"]);
    assert_eq!(code, 0);
    assert!(out.contains("Migrated 1 secret(s) to the dedicated keychain (1 already present)"));
    assert_eq!(h.get_dedicated_secret("K2").as_deref(), Some("v2"));
    assert!(h.dedicated_store().is_migrated_to_dedicated());
    assert_eq!(h.state.lock().unwrap().applied_keychain_settings.len(), 1);
    assert!(
        fs::read_dir(h.config_dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e.file_name().to_string_lossy().contains("backup"))
    );

    // from-dedicated: conflict abort first, then clean rollback + orphan stash cleanup
    h.set_secret("K2", "LOGIN_CONFLICT");
    let (code, _, err) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 1);
    assert!(err.contains("conflicting values"));
    assert!(h.dedicated_store().is_migrated_to_dedicated());

    h.set_secret("K2", "v2");
    h.set_dedicated_secret("K3", "v3");
    let (code, out, _) = h.run(&["keychain", "from-dedicated", "--yes"]);
    assert_eq!(code, 0);
    assert!(out.contains("Rolled back 1 secret(s) to the login keychain (2 already present)"));
    assert_eq!(h.get_secret("K3").as_deref(), Some("v3"));
    assert!(!h.dedicated_store().is_migrated_to_dedicated());
    assert_eq!(h.state.lock().unwrap().orphan_stash_deletes, 1);

    // prune-orphan: no stash -> none; stash + existing dedicated file -> keeps; missing dedicated file -> deletes
    let (code, out, _) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 0);
    assert!(out.contains("No orphan Touch ID stash detected"));

    h.set_secret("com.nokey.biometrics", "pw");
    fs::write(&h.dedicated_keychain_file, b"db").unwrap();
    let (code, out, _) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 0);
    assert!(out.contains("still exists"));
    assert_eq!(h.state.lock().unwrap().orphan_stash_deletes, 1);

    fs::remove_file(&h.dedicated_keychain_file).unwrap();
    let (code, out, _) = h.run(&["keychain", "prune-orphan", "--dry-run"]);
    assert_eq!(code, 0);
    assert!(out.contains("Dry-run: would delete orphan stash"));
    assert_eq!(h.state.lock().unwrap().orphan_stash_deletes, 1);

    let (code, out, _) = h.run(&["keychain", "prune-orphan"]);
    assert_eq!(code, 0);
    assert!(out.contains("Deleted orphan Touch ID stash"));
    assert_eq!(h.state.lock().unwrap().orphan_stash_deletes, 2);
}

#[test]
fn exec_policy_gates_prompts_redaction_flags_and_exit_codes() {
    let mut h = TestHarness::new();
    h.set_secret("API_KEY", "secret-val");
    h.set_secret("OTHER", "other-val");

    // 1. No policies.yaml + non-empty secrets -> presence gate invoked
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, err) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"]);
    assert_eq!(code, 1);
    assert!(err.contains("approval denied"));
    assert!(h.state.lock().unwrap().exec_calls.is_empty());

    // 2. Policy denies unknown command & denies unallowed secret
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n  - commands: [\"tokcmd\"]\n    secrets: [\"API_KEY\"]\n    token_required: true\n  - commands: [\"askcmd\"]\n    secrets: [\"API_KEY\"]\n    approval: always\n",
    );

    let (code, _, err) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "curl", "x"]);
    assert_eq!(code, 1);
    assert!(err.contains("policies.yaml"));

    let (code, _, err) = h.run(&["exec", "--yes", "--", "echo", "hi"]);
    assert_eq!(code, 1);
    assert!(err.contains("OTHER"));

    // 3. token_required refused in CLI exec with MCP guidance
    let (code, _, err) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "tokcmd"]);
    assert_eq!(code, 1);
    assert!(err.contains("session tokens exist only in the MCP server"));

    // 4. approval: always triggers presence_confirm even with --yes
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, err) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "askcmd"]);
    assert_eq!(code, 1);
    assert!(err.contains("approval denied"));

    // 5. Continue? [y/N] prompt: 'n' aborts, 'y' proceeds
    h.state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("n\n".to_string());
    let (code, _, err) = h.run(&["exec", "--only", "API_KEY", "--", "echo", "hi"]);
    assert_eq!(code, 1);
    assert!(err.contains("aborted"));

    h.state
        .lock()
        .unwrap()
        .stdin_lines
        .push_back("y\n".to_string());
    let (code, _, err) = h.run(&["exec", "--only", "API_KEY", "--", "echo", "hi"]);
    assert_eq!(code, 0);
    assert!(err.contains("Continue? [y/N]:"));

    // 6. redact_by_default = true overridden by --redact=false; exit code propagated
    h.write_config("redact_by_default: true\n");
    h.state.lock().unwrap().exec_exit_code = 42;
    let (code, _, _) = h.run(&[
        "exec",
        "--yes",
        "--only",
        "API_KEY",
        "--redact=false",
        "--",
        "echo",
        "hi",
    ]);
    assert_eq!(code, 42);
    let last_exec = h.state.lock().unwrap().exec_calls.last().unwrap().clone();
    assert!(!last_exec.redact);
    assert_eq!(
        last_exec.secrets.get("API_KEY").map(String::as_str),
        Some("secret-val")
    );

    // Default uses redact_by_default = true
    h.state.lock().unwrap().exec_exit_code = 0;
    let (code, _, _) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"]);
    assert_eq!(code, 0);
    assert!(h.state.lock().unwrap().exec_calls.last().unwrap().redact);

    // 7. `nokey exec cmd --help` without `--` passes `--help` to child command
    let (code, _, _) = h.run(&["exec", "--yes", "--only", "API_KEY", "echo", "--help"]);
    assert_eq!(code, 0);
    let last = h.state.lock().unwrap().exec_calls.last().unwrap().clone();
    assert_eq!(last.cmd, "echo");
    assert_eq!(last.args, vec!["--help"]);
}

#[test]
fn exec_pin_session_ticket_and_file_provider_integration() {
    let dir = TempDir::new().unwrap();
    let file_dir = dir.path().join("keyring");
    let provider = Arc::new(FileProvider::new(
        &file_dir,
        Arc::new(StaticPasswordPrompt::new("file-pw")),
    ));
    let store = KeyringStore::with_shared(provider.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(store.set("FILE_SECRET", "from-file-jwe"))
        .unwrap();
    let pin_hash = hash_pin_argon2id("1234").unwrap();
    store.set_pin_hash(&pin_hash).unwrap();

    let pol_yaml = "rules:\n  - commands: [\"printenv\"]\n    secrets: [\"FILE_SECRET\"]\n    approval: never\n";
    fs::write(dir.path().join("policies.yaml"), pol_yaml).unwrap();
    approval::store(
        &store,
        &policy::digest(pol_yaml.as_bytes()),
        chrono::Utc::now(),
    )
    .unwrap();

    let auth_calls = Arc::new(Mutex::new(0usize));
    let captured = Arc::new(Mutex::new(Vec::new()));

    for expected_auth_calls in [1usize, 1usize] {
        let p = provider.clone();
        let ac = auth_calls.clone();
        let cap = captured.clone();
        let stdout = SharedBuf::default();
        let stderr = SharedBuf::default();

        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(dir.path().to_path_buf());
        deps.env_backend = Some(None);
        deps.stdout = Box::new(stdout);
        deps.stderr = Box::new(stderr);
        deps.open_keyring = Box::new(move |_cfg, _| {
            Ok((KeyringStore::with_shared(p.clone()), KeyringHandle::noop()))
        });
        deps.auth_authenticate = Box::new(move |_hash, _| {
            *ac.lock().unwrap() += 1;
            Ok(())
        });
        deps.exec_run = Box::new(move |_cmd, _args, secrets, _extra, _redact| {
            cap.lock().unwrap().push(
                secrets
                    .get("FILE_SECRET")
                    .map(|z| z.as_str().to_string())
                    .unwrap_or_default(),
            );
            Ok(0)
        });

        let code = run_cli_args(["nokey", "exec", "--yes", "--", "printenv"], &mut deps);
        assert_eq!(code, 0);
        assert_eq!(*auth_calls.lock().unwrap(), expected_auth_calls);
    }

    assert_eq!(
        *captured.lock().unwrap(),
        vec!["from-file-jwe".to_string(), "from-file-jwe".to_string()]
    );
    assert!(session::ticket_path_in(dir.path()).exists());
}

#[test]
fn audit_list_since_rejects_multibyte_utf8_and_overflows() {
    let mut h = TestHarness::new();
    h.write_config("audit:\n  enabled: true\n");

    for bad_since in [
        "1é",
        "é",
        "9223372036854775807h",
        "9223372036854775807d",
        "9223372036854775807w",
        "9223372036854775807m",
        "-9223372036854775808h",
    ] {
        let flag = format!("--since={bad_since}");
        let (code, _, err) = h.run(&["audit", "list", &flag]);
        assert_eq!(
            code, 1,
            "expected exit 1 for --since {bad_since:?}, err={err}"
        );
        assert!(
            err.contains("Error: invalid time"),
            "unexpected stderr for --since {bad_since:?}: {err}"
        );
    }
}

#[test]
fn proxy_init_ca_trust_ca_and_start_validation_and_lifecycle() {
    let mut h = TestHarness::new();

    // 1. Non-loopback listen addr rejected BEFORE opening keyring or presence
    let open_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let open_calls_clone = Arc::clone(&open_calls);
    let login_provider = Arc::clone(&h.login_provider);
    let mut deps = h.build_deps();
    deps.open_keyring = Box::new(move |_, _| {
        open_calls_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok((
            KeyringStore::with_shared(login_provider.clone()),
            KeyringHandle::noop(),
        ))
    });
    let code = run_cli_args(
        ["nokey", "proxy", "start", "--addr", "0.0.0.0:8080"],
        &mut deps,
    );
    assert_eq!(code, 1);
    assert!(h.stderr.text().contains("loopback"));
    assert_eq!(open_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(h.state.lock().unwrap().presence_calls.is_empty());

    // 2. init-ca and start fail with no proxy rules
    let (code, _, err) = h.run(&["proxy", "init-ca"]);
    assert_eq!(code, 1);
    assert!(err.contains("no proxy rules"));

    let (code, _, err) = h.run(&["proxy", "start"]);
    assert_eq!(code, 1);
    assert!(err.contains("no proxy rules"));

    // 3. trust-ca fails when CA cert doesn't exist
    let (code, _, err) = h.run(&["proxy", "trust-ca"]);
    assert_eq!(code, 1);
    assert!(err.contains("CA certificate not found"));

    // 4. Write & approve proxy policy, run init-ca -> cert created, key in keyring only
    h.write_and_approve_policy(
        "proxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n",
    );
    let (code, out, err) = h.run(&["proxy", "init-ca"]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("CA certificate:"));
    assert!(out.contains("nokey proxy trust-ca"));
    assert!(h.config_dir.path().join("ca").join("ca-cert.pem").is_file());
    assert!(!h.config_dir.path().join("ca").join("ca-key.pem").exists());
    let ca_key = h
        .store()
        .get_internal(nokey_proxy::PROXY_CA_KEY)
        .expect("CA key in keyring");
    assert!(ca_key.contains("PRIVATE KEY"));
    assert!(h.rt.block_on(h.store().list()).unwrap().is_empty());

    // 5. trust-ca without vs with --system
    let (code, out, _) = h.run(&["proxy", "trust-ca"]);
    assert_eq!(code, 0);
    assert!(out.contains("NODE_EXTRA_CA_CERTS="));
    assert!(out.contains("SSL_CERT_FILE="));
    assert!(out.contains("REQUESTS_CA_BUNDLE="));
    assert!(out.contains("Configured proxy hosts: api.example.com"));
    assert!(!out.contains("sudo") && !out.contains("certutil"));

    let (code, out, _) = h.run(&["proxy", "trust-ca", "--system"]);
    assert_eq!(code, 0);
    assert!(out.contains("System trust store (not recommended):"));
    assert!(out.contains("sudo") || out.contains("certutil"));

    // 6. proxy start presence cancelled
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, err) = h.run(&["proxy", "start"]);
    assert_eq!(code, 1);
    assert!(err.contains("cancelled"));

    // 7. proxy start missing secret
    let (code, _, err) = h.run(&["proxy", "start"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to get secret"));

    // 8. proxy start live start + shutdown via channel
    h.set_secret("API_KEY", "secret-val-123");
    let mut deps = h.build_deps();
    let app = nokey_cli::app::AppContext::load(None, &mut deps).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _ = tx.send(());
    h.stdout.0.lock().unwrap().clear();
    h.stderr.0.lock().unwrap().clear();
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
    assert!(out.contains("nokey proxy listening on 127.0.0.1:"));
    assert!(out.contains("export http_proxy=http://nokey:"));
    assert!(out.contains("export https_proxy=http://nokey:"));
    assert!(out.contains("Press Ctrl+C to stop"));
    assert!(out.contains("Shutting down proxy..."));
    assert!(out.contains("Proxy stopped."));
}

#[test]
fn mcp_serve_wiring_tools_approval_and_audit() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let h = TestHarness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "super-secret-value");

    let cfg = nokey_core::config::load_from_dir(h.config_dir.path()).unwrap();
    let login = h.login_provider.clone();
    let opener: nokey_cli::commands::mcp::KeyringOpenerFn =
        Arc::new(move || Ok(KeyringStore::with_shared(login.clone())));

    let presence_answers: Arc<Mutex<VecDeque<Result<(), PresenceError>>>> =
        Arc::new(Mutex::new(VecDeque::from([
            Err(PresenceError::Cancelled),
            Ok(()),
        ])));
    let pres_clone = Arc::clone(&presence_answers);
    let presence_fn: nokey_cli::commands::mcp::AsyncPresenceConfirmFn = Arc::new(move |_reason| {
        let res = pres_clone.lock().unwrap().pop_front().unwrap_or(Ok(()));
        Box::pin(async move { res })
    });

    let audit_ctx = Arc::new(AuditContext::new());
    let handler = nokey_cli::commands::mcp::build_handler(
        cfg,
        h.config_dir.path().to_path_buf(),
        Arc::clone(&audit_ctx),
        opener,
        presence_fn,
    )
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (server_r, server_w) = tokio::io::split(server_io);
        let (client_r, mut client_w) = tokio::io::split(client_io);

        let srv_task = tokio::spawn(async move {
            nokey_mcp::serve_transport(
                handler,
                nokey_cli::commands::version::VERSION,
                (server_r, server_w),
            )
            .await
        });

        let mut reader = tokio::io::BufReader::new(client_r);
        async fn send(w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, msg: Value) {
            let mut line = serde_json::to_string(&msg).unwrap();
            line.push('\n');
            w.write_all(line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        }

        // 1. Initialize with elicitation capability
        send(
            &mut client_w,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "clientInfo": { "name": "test-client", "version": "0.1" },
                    "capabilities": { "elicitation": {} }
                }
            }),
        )
        .await;

        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let init_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "nokey");
        assert_eq!(
            init_resp["result"]["instructions"],
            nokey_mcp::MCP_INSTRUCTIONS
        );

        send(
            &mut client_w,
            serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;

        // 2. tools/list returns all 7 tools
        send(
            &mut client_w,
            serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
        )
        .await;
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let list_resp: Value = serde_json::from_str(&line).unwrap();
        let tool_names: Vec<&str> = list_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        for name in [
            "list_secrets",
            "rename_secret",
            "exec",
            "exec_with_secrets",
            "mint_token",
            "revoke_token",
            "list_tokens",
        ] {
            assert!(
                tool_names.contains(&name),
                "missing tool {name}: {tool_names:?}"
            );
        }

        // 3. list_secrets succeeds and records audit
        send(
            &mut client_w,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_secrets", "arguments": {} }
            }),
        )
        .await;
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ls_resp: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ls_resp["result"]["isError"], false);
        assert!(
            ls_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("API_KEY")
        );

        // 4. exec_with_secrets: elicitation accept + presence cancelled -> fails closed
        send(
            &mut client_w,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "exec_with_secrets",
                    "arguments": { "command": "echo", "args": ["${{NOKEY:API_KEY}}"] }
                }
            }),
        )
        .await;

        let call_4_resp: Value = loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg.get("method").and_then(Value::as_str) == Some("elicitation/create") {
                send(
                    &mut client_w,
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": { "action": "accept", "content": {} }
                    }),
                )
                .await;
                continue;
            }
            if msg.get("id") == Some(&serde_json::json!(4)) {
                break msg;
            }
        };
        assert_eq!(call_4_resp["result"]["isError"], true);
        let text4 = call_4_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text4.contains("not confirmed"), "text4={text4}");
        assert!(!text4.contains("super-secret-value"));

        // 5. exec_with_secrets: elicitation accept + presence ok -> redacted output
        send(
            &mut client_w,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "exec_with_secrets",
                    "arguments": { "command": "echo", "args": ["${{NOKEY:API_KEY}}"] }
                }
            }),
        )
        .await;

        let call_5_resp: Value = loop {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg.get("method").and_then(Value::as_str) == Some("elicitation/create") {
                send(
                    &mut client_w,
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": msg["id"],
                        "result": { "action": "accept", "content": {} }
                    }),
                )
                .await;
                continue;
            }
            if msg.get("id") == Some(&serde_json::json!(5)) {
                break msg;
            }
        };
        assert_eq!(call_5_resp["result"]["isError"], false);
        let text5 = call_5_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        assert!(text5.contains("[REDACTED:API_KEY]"), "text5={text5}");
        assert!(!text5.contains("super-secret-value"));

        drop(client_w);
        drop(reader);
        srv_task.await.unwrap().unwrap();
    });

    // Verify audit log recorded mcp:list_secrets & mcp:exec_with_secrets
    let log = audit_ctx
        .load_in(&h.store(), h.config_dir.path())
        .expect("audit log");
    assert!(
        log.entries
            .iter()
            .any(|e| e.operation == "mcp:list_secrets")
    );
    assert!(
        log.entries
            .iter()
            .any(|e| e.operation == "mcp:exec_with_secrets" && e.success)
    );
}

#[test]
fn update_check_dev_homebrew_and_mock_download_replace() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use nokey_cli::commands::update::{UpdateArgs, UpdateHooks, run_with_hooks};
    use sha2::{Digest as _, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Build a valid .tar.gz containing "nokey"
    let payload = b"updated-nokey-binary-v0.7.0";
    let mut archive = Vec::new();
    {
        let gz = GzEncoder::new(&mut archive, Compression::default());
        let mut tw = tar::Builder::new(gz);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        tw.append_data(&mut header, "nokey", &payload[..]).unwrap();
        tw.finish().unwrap();
        tw.into_inner().unwrap().finish().unwrap();
    }
    let archive_name = "nokey_0.7.0_linux_amd64.tar.gz";
    let sha = hex::encode(Sha256::digest(&archive));
    let checksums = format!("{sha}  {archive_name}\n").into_bytes();

    // Start local HTTP/1.1 mock release server
    let server_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listener = server_rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let archive_clone = archive.clone();
    let sums_clone = checksums.clone();
    let base_clone = base_url.clone();
    let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();

    let srv_thread = std::thread::spawn(move || {
        server_rt.block_on(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut sock, _)) = accepted else { continue };
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let (ct, body): (&str, Vec<u8>) = match path {
                            "/repos/nokey-ai/nokey/releases/latest" => (
                                "application/json",
                                serde_json::to_vec(&serde_json::json!({
                                    "tag_name": "v0.7.0",
                                    "assets": [
                                        { "name": archive_name, "browser_download_url": format!("{base_clone}/{archive_name}") },
                                        { "name": "checksums.txt", "browser_download_url": format!("{base_clone}/checksums.txt") }
                                    ]
                                }))
                                .unwrap(),
                            ),
                            "/checksums.txt" => ("text/plain", sums_clone.clone()),
                            p if p == format!("/{archive_name}") => ("application/octet-stream", archive_clone.clone()),
                            _ => {
                                let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                                continue;
                            }
                        };
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    }
                }
            }
        });
    });

    let h = TestHarness::new();
    let mut deps = h.build_deps();
    let app = nokey_cli::app::AppContext::load(None, &mut deps).unwrap();

    // 1. --check when newer release exists
    {
        h.stdout.0.lock().unwrap().clear();
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(|| Ok(PathBuf::from("/tmp/nokey"))),
            current_version: "0.6.5".to_string(),
            os: "linux",
            arch: "amd64",
            brew_fn: Box::new(|| panic!("--check must not run brew")),
            replace_fn: Box::new(|_, _, _| panic!("--check must not replace")),
            verify_fn: Box::new(|_, _| Ok(())),
        };
        run_with_hooks(
            &app,
            &UpdateArgs {
                check: true,
                force: false,
            },
            &mut deps,
            hooks,
        )
        .unwrap();
        assert!(
            h.stdout
                .text()
                .contains("nokey 0.7.0 is available (installed: 0.6.5).")
        );
    }

    // 2. Already latest
    {
        h.stdout.0.lock().unwrap().clear();
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(|| Ok(PathBuf::from("/tmp/nokey"))),
            current_version: "0.7.0".to_string(),
            os: "linux",
            arch: "amd64",
            brew_fn: Box::new(|| panic!("latest must not run brew")),
            replace_fn: Box::new(|_, _, _| panic!("latest must not replace")),
            verify_fn: Box::new(|_, _| Ok(())),
        };
        run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force: false,
            },
            &mut deps,
            hooks,
        )
        .unwrap();
        assert!(
            h.stdout
                .text()
                .contains("nokey 0.7.0 is the latest release.")
        );
    }

    // 3. Dev build without --force refuses to replace and prints --force hint
    {
        h.stdout.0.lock().unwrap().clear();
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(|| Ok(PathBuf::from("/tmp/nokey"))),
            current_version: "dev".to_string(),
            os: "linux",
            arch: "amd64",
            brew_fn: Box::new(|| panic!("dev without --force must not run brew")),
            replace_fn: Box::new(|_, _, _| panic!("dev without --force must not replace")),
            verify_fn: Box::new(|_, _| Ok(())),
        };
        run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force: false,
            },
            &mut deps,
            hooks,
        )
        .unwrap();
        let out = h.stdout.text();
        assert!(out.contains("development build"));
        assert!(out.contains("--force"));
    }

    // 4. Homebrew path delegates to brew_fn
    {
        h.stdout.0.lock().unwrap().clear();
        let brew_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let brew_flag = Arc::clone(&brew_ran);
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(|| {
                Ok(PathBuf::from("/opt/homebrew/Caskroom/nokey/0.6.5/nokey"))
            }),
            current_version: "0.6.5".to_string(),
            os: "darwin",
            arch: "arm64",
            brew_fn: Box::new(move || {
                brew_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }),
            replace_fn: Box::new(|_, _, _| panic!("homebrew must not call replace_fn")),
            verify_fn: Box::new(|_, _| Ok(())),
        };
        run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force: false,
            },
            &mut deps,
            hooks,
        )
        .unwrap();
        assert!(brew_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            h.stdout
                .text()
                .contains("brew upgrade --cask nokey-ai/tap/nokey")
        );
    }

    // 5. Dev build with --force downloads, verifies checksum, extracts, and replaces target path
    {
        h.stdout.0.lock().unwrap().clear();
        let target_exe = h.config_dir.path().join("nokey-bin");
        fs::write(&target_exe, b"old-dev-binary").unwrap();
        let exe_for_hook = target_exe.clone();
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(move || Ok(exe_for_hook)),
            current_version: "v0.6.5-3-gabc1234".to_string(),
            os: "linux",
            arch: "amd64",
            brew_fn: Box::new(|| panic!("non-homebrew must not run brew")),
            replace_fn: Box::new(nokey_update::replace_path),
            verify_fn: Box::new(|_, _| Ok(())),
        };
        run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force: true,
            },
            &mut deps,
            hooks,
        )
        .unwrap();
        assert_eq!(fs::read(&target_exe).unwrap(), payload);
        assert!(h.stdout.text().contains("to nokey 0.7.0."));
    }

    // 6. A binary that fails the signature check is never installed
    {
        h.stdout.0.lock().unwrap().clear();
        let target_exe = h.config_dir.path().join("nokey-bin");
        fs::write(&target_exe, b"old-binary").unwrap();
        let exe_for_hook = target_exe.clone();
        let url = base_url.clone();
        let hooks = UpdateHooks {
            client_fn: Box::new(move || nokey_update::UpdateClient::with_base_url(url)),
            executable_fn: Box::new(move || Ok(exe_for_hook)),
            current_version: "0.6.5".to_string(),
            os: "linux",
            arch: "amd64",
            brew_fn: Box::new(|| panic!("non-homebrew must not run brew")),
            replace_fn: Box::new(|_, _, _| panic!("an unverified binary must not be installed")),
            verify_fn: Box::new(|bin, os| {
                assert_eq!(os, "linux");
                assert!(!bin.is_empty());
                Err(nokey_update::UpdateError::Signature("bad".to_string()))
            }),
        };
        let err = run_with_hooks(
            &app,
            &UpdateArgs {
                check: false,
                force: false,
            },
            &mut deps,
            hooks,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("not signed by nokey's release identity")
        );
        assert_eq!(fs::read(&target_exe).unwrap(), b"old-binary");
    }

    let _ = stop_tx.send(());
    let _ = srv_thread.join();
}

#[test]
fn exec_isolate_requires_rules_and_injects_proxy_env() {
    use base64::Engine as _;
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;

    let mut h = TestHarness::new();
    h.set_secret("API_KEY", "secret-val-xyz");

    // 1. --isolate without proxy rules fails before exec_run
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"curl\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
    );
    let (code, _, err) = h.run(&[
        "exec",
        "--yes",
        "--isolate",
        "--",
        "curl",
        "https://api.example.com",
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("--isolate requires at least one proxy rule"));
    assert!(h.state.lock().unwrap().exec_calls.is_empty());

    // 2. --isolate with approved proxy rule injects all 11 env vars and runs live blocking proxy
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"curl\"]\n    secrets: [\"API_KEY\"]\n    approval: never\nproxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n",
    );

    let captured_proxy_addr = Arc::new(Mutex::new(None::<String>));
    let addr_capture = Arc::clone(&captured_proxy_addr);
    let mut deps = h.build_deps();
    let state_exec = Arc::clone(&h.state);
    deps.exec_run = Box::new(move |cmd, args, secrets, extra_env, redact| {
        let proxy_url = extra_env
            .iter()
            .find_map(|kv| kv.strip_prefix("http_proxy="))
            .expect("http_proxy must be present")
            .to_string();

        // Parse credential and host:port from http://nokey:<cred>@127.0.0.1:<port>
        let without_scheme = proxy_url.strip_prefix("http://").unwrap();
        let (userinfo, host_port) = without_scheme.split_once('@').unwrap();
        *addr_capture.lock().unwrap() = Some(host_port.to_string());

        // Unauthorized request -> 407
        let mut s1 = TcpStream::connect(host_port).unwrap();
        s1.write_all(b"GET http://blocked.example.com/ HTTP/1.1\r\nHost: blocked.example.com\r\nConnection: close\r\n\r\n").unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 407"), "expected 407, got:\n{r1}");

        // Authorized request to unmatched host -> 403 egress blocked
        let auth = base64::engine::general_purpose::STANDARD.encode(userinfo.as_bytes());
        let mut s2 = TcpStream::connect(host_port).unwrap();
        let req2 = format!(
            "GET http://blocked.example.com/ HTTP/1.1\r\nHost: blocked.example.com\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 403"), "expected 403, got:\n{r2}");
        assert!(r2.contains("egress blocked"), "r2=\n{r2}");

        let mut g = state_exec.lock().unwrap();
        g.exec_calls.push(ExecInvocation {
            cmd: cmd.to_string(),
            args: args.to_vec(),
            secrets: secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                .collect(),
            extra_env: extra_env.to_vec(),
            redact,
        });
        Ok(0)
    });

    let code = run_cli_args(
        [
            "nokey",
            "exec",
            "--yes",
            "--isolate",
            "--",
            "curl",
            "https://api.example.com",
        ],
        &mut deps,
    );
    assert_eq!(code, 0, "stderr={}", h.stderr.text());

    let calls = &h.state.lock().unwrap().exec_calls;
    assert_eq!(calls.len(), 1);
    let extra = &calls[0].extra_env;
    assert_eq!(extra.len(), 11, "extra_env={extra:?}");
    for prefix in [
        "http_proxy=http://nokey:",
        "https_proxy=http://nokey:",
        "HTTP_PROXY=http://nokey:",
        "HTTPS_PROXY=http://nokey:",
        "all_proxy=http://nokey:",
        "ALL_PROXY=http://nokey:",
        "no_proxy=",
        "NO_PROXY=",
        "SSL_CERT_FILE=",
        "NODE_EXTRA_CA_CERTS=",
        "REQUESTS_CA_BUNDLE=",
    ] {
        assert!(
            extra.iter().any(|e| e.starts_with(prefix)),
            "missing {prefix} in {extra:?}"
        );
    }

    // Proxy must be stopped and closed after `exec --isolate` returns
    let addr = captured_proxy_addr.lock().unwrap().clone().unwrap();
    assert!(
        TcpStream::connect(&addr).is_err(),
        "isolation proxy should be shut down after exec returns"
    );
}
