use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use nokey_cli::{KeyringHandle, RuntimeDeps, StaleTouchIdInfo, run_cli_args};
use nokey_core::audit::AuditContext;
use nokey_core::auth::{self, FAILURE_KEY, hash_pin_argon2id};
use nokey_core::backup::{self, CURRENT_VERSION, Payload};
use nokey_core::policy::{self, DIGEST_KEY};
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
        self.store().set_internal(DIGEST_KEY, &digest).unwrap();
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
        deps.audit_ctx = AuditContext::new();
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

        deps.exec_run = Box::new(move |cmd, args, secrets, _extra, redact| {
            let mut g = state_exec.lock().unwrap();
            let copied: BTreeMap<String, String> = secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                .collect();
            g.exec_calls.push(ExecInvocation {
                cmd: cmd.to_string(),
                args: args.to_vec(),
                secrets: copied,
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
    assert!(h.store().get_internal(DIGEST_KEY).is_err());

    // 4. Valid policy, approved -> stores digest & records stderr preview
    let (code, out, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("Approved"));
    assert!(err.contains("sha256 "));
    assert_eq!(
        h.store().get_internal(DIGEST_KEY).unwrap(),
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
            .get_internal(DIGEST_KEY)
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

    // Setup succeeds even if presence is Unavailable
    h.state
        .lock()
        .unwrap()
        .presence_results
        .push_back(Err(PresenceError::Unavailable("headless".into())));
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
    store
        .set_internal(DIGEST_KEY, &policy::digest(pol_yaml.as_bytes()))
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
