//! Deny, fail-closed and edge paths of the approval gate and the exec,
//! import, export, audit and policy commands, driven in-process through
//! `run_cli_args` with injected `RuntimeDeps` and a fault-injecting store.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nokey_cli::gate;
use nokey_cli::{CliError, KeyringHandle, RuntimeDeps, run_cli_args};
use nokey_core::approval::{self, RECORD_KEY};
use nokey_core::audit::AuditContext;
use nokey_core::auth::{AuthError, PIN_HASH_KEY, hash_pin_argon2id};
use nokey_core::config::Config;
use nokey_core::error::StoreError;
use nokey_core::floor::FLOOR_KEY;
use nokey_core::policy;
use nokey_core::session;
use nokey_core::trust::InternalKvStore;
use nokey_exec::ExecError;
use nokey_provider::error::ProviderError;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Fault-injecting provider
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Faults {
    fail_list: bool,
    fail_get: bool,
    fail_set: HashSet<String>,
    fail_internal_get: HashSet<String>,
    fail_internal_delete: HashSet<String>,
    internal_delete_not_found: HashSet<String>,
}

#[derive(Default)]
struct FaultyProvider {
    inner: MemoryProvider,
    faults: Mutex<Faults>,
}

impl FaultyProvider {
    fn faults(&self) -> std::sync::MutexGuard<'_, Faults> {
        self.faults.lock().unwrap()
    }
}

#[async_trait]
impl SecretProvider for FaultyProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        self.inner.capabilities()
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        if self.faults().fail_get {
            return Err(ProviderError::Backend("injected get failure".into()));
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
        if self.faults().fail_set.contains(key) {
            return Err(ProviderError::Backend(format!(
                "injected set failure for {key}"
            )));
        }
        self.inner.set_raw(namespace, key, value, label).await
    }

    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        self.inner.delete_raw(namespace, key).await
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        if self.faults().fail_list {
            return Err(ProviderError::Backend("injected list failure".into()));
        }
        self.inner.list_keys(namespace).await
    }
}

impl InternalKvStore for FaultyProvider {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        {
            let f = self.faults();
            if f.fail_internal_delete.contains(key) {
                return Err(StoreError::Backend(format!(
                    "injected delete failure for {key}"
                )));
            }
            if f.internal_delete_not_found.contains(key) {
                return Err(StoreError::NotFound(key.to_string()));
            }
        }
        InternalKvStore::delete_internal(&self.inner, key)
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        if self.faults().fail_internal_get.contains(key) {
            return Err(StoreError::Backend(format!(
                "injected read failure for {key}"
            )));
        }
        InternalKvStore::get_internal_bytes(&self.inner, key)
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        InternalKvStore::set_internal_bytes(&self.inner, key, value)
    }
}

impl LocalTrustStore for FaultyProvider {
    fn backend_name(&self) -> &'static str {
        "faulty"
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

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

/// Writes into a `SharedBuf` until `budget` bytes are used, then fails every
/// write, as a closed pipe would.
struct BudgetWriter {
    inner: SharedBuf,
    budget: Option<usize>,
    used: usize,
}

impl Write for BudgetWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(b) = self.budget
            && self.used + buf.len() > b
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected write failure",
            ));
        }
        self.used += buf.len();
        self.inner.write(buf)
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
    stdin_lines: VecDeque<Result<String, String>>,
    exec_calls: Vec<(String, BTreeMap<String, String>)>,
    exec_results: VecDeque<Result<i32, ExecError>>,
    open_fail: bool,
    seen_backends: Vec<String>,
}

struct Harness {
    dir: TempDir,
    provider: Arc<FaultyProvider>,
    rt: tokio::runtime::Runtime,
    state: Arc<Mutex<State>>,
    stdout: SharedBuf,
    stderr: SharedBuf,
    stdout_budget: Option<usize>,
    stderr_budget: Option<usize>,
    /// Stands in for the system's syslog socket.
    syslog_socket: Option<std::path::PathBuf>,
}

impl Harness {
    fn new() -> Self {
        Self {
            dir: TempDir::new().unwrap(),
            provider: Arc::new(FaultyProvider::default()),
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            state: Arc::new(Mutex::new(State::default())),
            stdout: SharedBuf::default(),
            stderr: SharedBuf::default(),
            stdout_budget: None,
            stderr_budget: None,
            syslog_socket: None,
        }
    }

    fn store(&self) -> KeyringStore {
        KeyringStore::new(self.provider.clone(), self.provider.clone())
    }

    fn st(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn set_secret(&self, key: &str, val: &str) {
        self.rt.block_on(self.store().set(key, val)).unwrap();
    }

    fn get_secret(&self, key: &str) -> Option<String> {
        match self.rt.block_on(self.store().get(key)) {
            Ok(v) => Some(v.as_str().to_string()),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("get({key}): {e}"),
        }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn write_config(&self, yaml: &str) {
        fs::write(self.path("config.yaml"), yaml).unwrap();
    }

    fn write_and_approve_policy(&self, yaml: &str) {
        fs::write(self.path("policies.yaml"), yaml).unwrap();
        approval::store(
            &self.store(),
            &policy::digest(yaml.as_bytes()),
            chrono::Utc::now(),
        )
        .unwrap();
    }

    fn set_pin(&self) -> String {
        let hash = hash_pin_argon2id("1234").unwrap();
        self.store().set_pin_hash(&hash).unwrap();
        hash
    }

    fn deps(&self) -> RuntimeDeps {
        let provider = self.provider.clone();
        let (s_open, s_pres, s_auth, s_line, s_exec) = (
            self.state.clone(),
            self.state.clone(),
            self.state.clone(),
            self.state.clone(),
            self.state.clone(),
        );
        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(self.dir.path().to_path_buf());
        deps.audit_ctx = Arc::new(match &self.syslog_socket {
            Some(socket) => AuditContext::with_syslog_socket(socket.clone()),
            None => AuditContext::new(),
        });
        deps.env_backend = Some(None);
        deps.stdout = Box::new(BudgetWriter {
            inner: self.stdout.clone(),
            budget: self.stdout_budget,
            used: 0,
        });
        deps.stderr = Box::new(BudgetWriter {
            inner: self.stderr.clone(),
            budget: self.stderr_budget,
            used: 0,
        });
        deps.open_keyring = Box::new(move |cfg, _| {
            let mut g = s_open.lock().unwrap();
            g.seen_backends.push(cfg.default_backend.clone());
            if g.open_fail {
                return Err(CliError::Message("injected keyring open failure".into()));
            }
            Ok((
                KeyringStore::new(provider.clone(), provider.clone()),
                KeyringHandle::noop(),
            ))
        });
        deps.presence_confirm = Box::new(move |reason| {
            let mut g = s_pres.lock().unwrap();
            g.presence_calls.push(reason.to_string());
            g.presence_results.pop_front().unwrap_or(Ok(()))
        });
        deps.auth_authenticate = Box::new(move |_hash, _| {
            let mut g = s_auth.lock().unwrap();
            g.auth_calls += 1;
            g.auth_results.pop_front().unwrap_or(Ok(()))
        });
        let s_change = self.state.clone();
        deps.auth_change_pin = Box::new(move |old_hash, _| {
            let result = s_change.lock().unwrap().auth_results.pop_front();
            result.unwrap_or(Ok(())).map(|()| old_hash.to_string())
        });
        deps.read_stdin_line =
            Box::new(
                move || match s_line.lock().unwrap().stdin_lines.pop_front() {
                    Some(Ok(l)) => Ok(l),
                    Some(Err(e)) => Err(CliError::Message(e)),
                    None => Ok(String::new()),
                },
            );
        deps.exec_run = Box::new(move |cmd, _args, secrets, _extra, _redact| {
            let mut g = s_exec.lock().unwrap();
            g.exec_calls.push((
                cmd.to_string(),
                secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                    .collect(),
            ));
            g.exec_results.pop_front().unwrap_or(Ok(0))
        });
        deps
    }

    fn run(&mut self, args: &[&str]) -> (i32, String, String) {
        self.stdout.0.lock().unwrap().clear();
        self.stderr.0.lock().unwrap().clear();
        let mut deps = self.deps();
        let code = run_cli_args(
            std::iter::once("nokey").chain(args.iter().copied()),
            &mut deps,
        );
        (code, self.stdout.text(), self.stderr.text())
    }

    /// Runs `args` with stdout (`on_stdout`) or stderr cut off just before
    /// the first byte of `marker`, which a clean `reference` output places at
    /// that offset. Returns the exit code and the text written before the cut.
    fn run_cut_before(
        &mut self,
        args: &[&str],
        on_stdout: bool,
        reference: &str,
        marker: &str,
    ) -> (i32, String) {
        let at = reference
            .find(marker)
            .unwrap_or_else(|| panic!("{marker:?} not in {reference:?}"));
        if on_stdout {
            self.stdout_budget = Some(at);
        } else {
            self.stderr_budget = Some(at);
        }
        let (code, out, err) = self.run(args);
        self.stdout_budget = None;
        self.stderr_budget = None;
        (code, if on_stdout { out } else { err })
    }

    fn audit_entries(&mut self, op: &str) -> Vec<Value> {
        let (code, out, err) = self.run(&["audit", "list", "--json", "--operation", op]);
        assert_eq!(code, 0, "{err}");
        serde_json::from_str::<Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .clone()
    }
}

const ECHO_POLICY: &str =
    "rules:\n  - commands: [\"echo\"]\n    secrets: [\"API_KEY\"]\n    approval: never\n";

// ---------------------------------------------------------------------------
// gate.rs: pure formatting helpers
// ---------------------------------------------------------------------------

#[test]
fn go_quote_escapes_every_control_class_like_strconv_quote() {
    assert_eq!(
        gate::go_quote("a\"b\\c\x07\x08\x0c\n\r\t\x0b"),
        r#""a\"b\\c\a\b\f\n\r\t\v""#
    );
    assert_eq!(gate::go_quote("\x01\x1f\x7f"), r#""\x01\x1f\x7f""#);
    // C1 control characters are escaped as \u; plain non-ASCII passes through.
    assert_eq!(gate::go_quote("\u{85}é"), "\"\\u0085é\"");
}

#[test]
fn quote_caps_long_values_on_a_char_boundary() {
    let short = "x".repeat(256);
    assert_eq!(gate::quote(&short), format!("\"{short}\""));

    // 255 ASCII bytes then a 2-byte char straddling the 256-byte cap.
    let long = format!("{}é tail", "a".repeat(255));
    let q = gate::quote(&long);
    assert_eq!(q, format!("\"{}\" …(truncated)", "a".repeat(255)));
    assert!(!q.contains('é'));

    assert_eq!(gate::quote_capped("hello", 2), "\"he\" …(truncated)");
}

#[test]
fn format_args_quotes_risky_args_and_reports_hidden_bytes() {
    assert_eq!(
        gate::format_args(&[String::new(), "tab\there".into(), "q\"".into(), "ok".into()]),
        "args: \"\" \"tab\\there\" \"q\\\"\" ok"
    );

    let args: Vec<String> = (0..100).map(|i| format!("argument-{i:03}")).collect();
    let line = gate::format_args(&args);
    assert!(
        line.starts_with("args: argument-000 argument-001"),
        "{line}"
    );
    assert!(line.ends_with("; 100 args in all)"), "{line}");
    assert!(line.contains(" more bytes"), "{line}");
    let shown = line.split(" … (+").next().unwrap();
    assert_eq!(shown.len(), 512);

    // A multi-byte char across the 512-byte cap is not split.
    let wide = vec![format!("{}{}", "b".repeat(505), "é".repeat(10))];
    let line = gate::format_args(&wide);
    let shown = line.split(" … (+").next().unwrap();
    assert_eq!(shown.len(), 511, "{line}");
    assert!(
        line.ends_with(" … (+20 more bytes; 1 args in all)"),
        "{line}"
    );
}

#[test]
fn presence_reason_truncates_long_detail_and_never_hides_secret_names() {
    let detail = format!("{}é", "d".repeat(199));
    let reason = gate::presence_reason("cmd", &["A".into(), "B".into()], &detail, false);
    assert_eq!(
        reason,
        format!("approve \"cmd\"\n\n{}…\n\nsecrets: A, B", "d".repeat(199))
    );

    let no_detail = gate::presence_reason("cmd", &["A".into()], "", false);
    assert_eq!(no_detail, "approve \"cmd\"\n\nsecrets: A");
}

#[test]
fn invalid_auth_method_names_removed_oauth_methods() {
    for m in ["oauth", "both"] {
        let msg = gate::invalid_auth_method(m, " in config").to_string();
        assert!(msg.contains("removed in nokey v0.9.0"), "{msg}");
        assert!(msg.contains(&format!("'{m}' in config")), "{msg}");
    }
    let msg = gate::invalid_auth_method("totp", "").to_string();
    assert_eq!(msg, "invalid auth method 'totp' (supported: pin, none)");
}

// ---------------------------------------------------------------------------
// gate.rs: auth method resolution and secret reads
// ---------------------------------------------------------------------------

#[test]
fn resolve_auth_method_only_strengthens_never_weakens() {
    let h = Harness::new();
    let store = h.store();
    let mut cfg = Config::default();

    assert_eq!(gate::resolve_auth_method(&cfg, &store, "").unwrap(), "none");
    assert_eq!(
        gate::resolve_auth_method(&cfg, &store, "none").unwrap(),
        "none"
    );
    assert_eq!(
        gate::resolve_auth_method(&cfg, &store, "pin").unwrap(),
        "pin"
    );
    let err = gate::resolve_auth_method(&cfg, &store, "both").unwrap_err();
    assert!(err.to_string().contains("removed in nokey v0.9.0"));
    let err = gate::resolve_auth_method(&cfg, &store, "weird").unwrap_err();
    assert!(err.to_string().contains("invalid auth method 'weird'"));

    cfg.auth.default_method = "pin".into();
    assert_eq!(gate::resolve_auth_method(&cfg, &store, "").unwrap(), "pin");
    let err = gate::resolve_auth_method(&cfg, &store, "none").unwrap_err();
    assert!(
        err.to_string().contains("can only add authentication"),
        "{err}"
    );

    cfg.auth.default_method = "oauth".into();
    let err = gate::resolve_auth_method(&cfg, &store, "pin").unwrap_err();
    assert!(err.to_string().contains("'oauth' in config"), "{err}");

    // require_auth or a stored PIN forces pin even with default_method none.
    cfg.auth.default_method = "none".into();
    cfg.require_auth = true;
    assert_eq!(gate::resolve_auth_method(&cfg, &store, "").unwrap(), "pin");
    cfg.require_auth = false;
    h.set_pin();
    assert_eq!(gate::resolve_auth_method(&cfg, &store, "").unwrap(), "pin");
    assert!(gate::resolve_auth_method(&cfg, &store, "none").is_err());

    // A PIN check that cannot run fails closed instead of reading as "no PIN".
    h.provider
        .faults()
        .fail_internal_get
        .insert(PIN_HASH_KEY.into());
    assert!(gate::resolve_auth_method(&Config::default(), &store, "").is_err());
}

#[test]
fn get_secrets_for_method_reads_authenticates_and_fails_closed() {
    let h = Harness::new();
    h.set_secret("A", "1");
    h.set_secret("B", "2");
    let store = h.store();
    let mut deps = h.deps();
    let ttl = Duration::from_secs(600);
    let names = vec!["A".to_string()];

    let err = gate::get_secrets_for_method(&h.rt, &store, "oauth", ttl, true, None, &mut deps)
        .unwrap_err();
    assert!(err.to_string().contains("removed in nokey v0.9.0"));

    let all =
        gate::get_secrets_for_method(&h.rt, &store, "none", ttl, false, None, &mut deps).unwrap();
    assert_eq!(all.keys().collect::<Vec<_>>(), ["A", "B"]);

    // pin without a stored PIN refuses.
    let err = gate::get_secrets_for_method(&h.rt, &store, "pin", ttl, true, None, &mut deps)
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("PIN authentication failed"), "{err}");
    assert_eq!(h.st().auth_calls, 0);

    let hash = h.set_pin();

    // A wrong PIN reads nothing and starts no session.
    h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
    let err = gate::get_secrets_for_method(&h.rt, &store, "pin", ttl, true, None, &mut deps)
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("PIN authentication failed"), "{err}");
    assert!(!session::ticket_path_in(h.dir.path()).exists());

    // Without a session the PIN is asked, and no ticket is created.
    let all =
        gate::get_secrets_for_method(&h.rt, &store, "pin", ttl, false, None, &mut deps).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(h.st().auth_calls, 2);
    assert!(!session::ticket_path_in(h.dir.path()).exists());

    // A valid session ticket skips the PIN prompt.
    session::create_in(h.dir.path(), &hash).unwrap();
    let all =
        gate::get_secrets_for_method(&h.rt, &store, "pin", ttl, true, None, &mut deps).unwrap();
    assert_eq!(all.len(), 2);
    let one =
        gate::get_secrets_for_method(&h.rt, &store, "pin", ttl, true, Some(&names), &mut deps)
            .unwrap();
    assert_eq!(one.keys().collect::<Vec<_>>(), ["A"]);
    assert_eq!(h.st().auth_calls, 2);

    // Read failures surface as errors on every path.
    h.provider.faults().fail_list = true;
    let fresh = h.store();
    for use_session in [true, false] {
        let err =
            gate::get_secrets_for_method(&h.rt, &fresh, "pin", ttl, use_session, None, &mut deps)
                .unwrap_err()
                .to_string();
        assert!(err.contains("PIN authentication failed"), "{err}");
        assert!(err.contains("injected list failure"), "{err}");
    }
    let err = gate::get_secrets_for_method(&h.rt, &fresh, "none", ttl, false, None, &mut deps)
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("failed to retrieve secrets"), "{err}");
}

#[test]
fn approved_policy_digest_and_policy_approved_fail_closed() {
    let h = Harness::new();
    let store = h.store();

    assert_eq!(gate::approved_policy_digest(&store).unwrap(), "");
    assert!(gate::policy_approved(&store, h.dir.path()));
    assert!(
        gate::load_approved_policy(&store, h.dir.path())
            .unwrap()
            .is_none()
    );

    h.write_and_approve_policy(ECHO_POLICY);
    assert!(gate::policy_approved(&store, h.dir.path()));
    assert!(
        gate::load_approved_policy(&store, h.dir.path())
            .unwrap()
            .is_some()
    );

    // An edit after approval is not applied.
    fs::write(h.path("policies.yaml"), format!("{ECHO_POLICY}# edit\n")).unwrap();
    assert!(!gate::policy_approved(&store, h.dir.path()));

    // An unreadable digest is an error, never "no policy approved".
    h.provider
        .faults()
        .fail_internal_get
        .insert(RECORD_KEY.into());
    let err = gate::approved_policy_digest(&store).unwrap_err();
    assert!(err.to_string().contains("injected read failure"), "{err}");
    let err = gate::load_approved_policy(&store, h.dir.path()).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("failed to read the approved policy digest"),
        "{err}"
    );
    fs::remove_file(h.path("policies.yaml")).unwrap();
    assert!(!gate::policy_approved(&store, h.dir.path()));
}

// ---------------------------------------------------------------------------
// exec: fail-closed paths
// ---------------------------------------------------------------------------

#[test]
fn exec_refuses_when_policy_state_cannot_be_trusted() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    let exec = ["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"];

    // Policy edited after approval.
    h.write_and_approve_policy(ECHO_POLICY);
    fs::write(
        h.path("policies.yaml"),
        "rules:\n  - commands: [\"*\"]\n    secrets: [\"*\"]\n    approval: never\n",
    )
    .unwrap();
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(err.contains("failed to load policy"), "{err}");

    // Approved policy removed.
    fs::remove_file(h.path("policies.yaml")).unwrap();
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(err.contains("failed to load policy"), "{err}");

    // Approved digest unreadable.
    h.write_and_approve_policy(ECHO_POLICY);
    h.provider
        .faults()
        .fail_internal_get
        .insert(RECORD_KEY.into());
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(
        err.contains("failed to read the approved policy digest"),
        "{err}"
    );
    h.provider.faults().fail_internal_get.clear();

    // Approved config floor unreadable.
    h.provider
        .faults()
        .fail_internal_get
        .insert(FLOOR_KEY.into());
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read the approved config"), "{err}");

    assert!(h.st().exec_calls.is_empty());
    assert!(h.st().presence_calls.is_empty());
}

#[test]
fn exec_refuses_a_stored_secret_with_a_reserved_env_name() {
    let mut h = Harness::new();
    // Bypass the store's name validation, as a hand-edited backend could.
    h.rt.block_on(
        h.provider
            .inner
            .set_raw(None, "LD_PRELOAD", b"/evil.so", None),
    )
    .unwrap();
    let (code, _, err) = h.run(&["exec", "--yes", "--", "echo"]);
    assert_eq!(code, 1);
    assert!(err.contains("LD_PRELOAD"), "{err}");
    assert!(h.st().exec_calls.is_empty());
    assert!(h.st().presence_calls.is_empty());
}

#[test]
fn exec_auth_method_flag_and_config_errors() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy(ECHO_POLICY);
    let run = |h: &mut Harness, extra: &[&str]| {
        let mut args = vec!["exec", "--yes", "--only", "API_KEY"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "echo"]);
        h.run(&args)
    };

    let (code, _, err) = run(&mut h, &["--auth-method", "bogus"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid auth method 'bogus'"), "{err}");

    // --auth-method pin without a PIN fails closed.
    let (code, _, err) = run(&mut h, &["--auth-method", "pin"]);
    assert_eq!(code, 1);
    assert!(err.contains("PIN authentication failed"), "{err}");

    h.set_pin();
    let (code, _, err) = run(&mut h, &["--auth-method", "none"]);
    assert_eq!(code, 1);
    assert!(err.contains("can only add authentication"), "{err}");

    // A wrong PIN injects nothing.
    h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
    let (code, _, err) = run(&mut h, &[]);
    assert_eq!(code, 1);
    assert!(err.contains("PIN authentication failed"), "{err}");

    h.write_config("auth:\n  session_ttl: forever\n");
    let (code, _, err) = run(&mut h, &[]);
    assert_eq!(code, 1);
    assert!(err.contains("config error"), "{err}");

    h.write_config("auth:\n  default_method: oauth\n");
    let (code, _, err) = run(&mut h, &[]);
    assert_eq!(code, 1);
    assert!(err.contains("'oauth' in config was removed"), "{err}");
    h.write_config("");

    let (code, _, err) = h.run(&["exec", "--only", "A", "--except", "B", "--", "echo"]);
    assert_eq!(code, 1);
    assert!(err.contains("cannot use both --only and --except"), "{err}");

    assert!(h.st().exec_calls.is_empty());
}

#[test]
fn exec_keyring_and_list_failures_run_nothing() {
    let mut h = Harness::new();
    h.st().open_fail = true;
    let (code, _, err) = h.run(&["exec", "--yes", "--", "echo"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to open keyring: injected"), "{err}");
    assert!(err.contains("nokey status"), "{err}");
    h.st().open_fail = false;

    h.provider.faults().fail_list = true;
    let (code, _, err) = h.run(&["exec", "--yes", "--", "echo"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to retrieve secrets"), "{err}");
    assert!(h.st().exec_calls.is_empty());
}

#[test]
fn exec_with_nothing_stored_runs_without_secrets_or_prompts() {
    let mut h = Harness::new();
    let (code, _, err) = h.run(&["exec", "--", "echo", "hi"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("Warning: no secrets stored"), "{err}");
    assert!(
        err.contains("Warning: no secrets will be injected"),
        "{err}"
    );
    assert!(!err.contains("Continue?"), "{err}");
    assert!(h.st().presence_calls.is_empty());
    let calls = &h.st().exec_calls;
    assert_eq!(calls.len(), 1);
    assert!(calls[0].1.is_empty());
}

#[test]
fn exec_without_policy_asks_presence_then_confirms() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "secret-v");

    // Presence approves; a stdin read error at the y/N prompt aborts.
    h.st()
        .stdin_lines
        .push_back(Err("injected stdin failure".into()));
    let (code, _, err) = h.run(&["exec", "--", "echo", "a b"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read confirmation"), "{err}");
    let reason = h.st().presence_calls.last().cloned().unwrap();
    assert_eq!(
        reason,
        "approve \"echo\"\n\nargs: \"a b\"\n\nsecrets: API_KEY"
    );
    assert!(h.st().exec_calls.is_empty());

    // Presence approves and the user answers "yes".
    h.st().stdin_lines.push_back(Ok("YES\n".into()));
    let (code, _, err) = h.run(&["exec", "--", "echo"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("Command 'echo' will have access to 1 secret(s):"));
    assert!(err.contains("  • API_KEY"));
    assert_eq!(h.st().exec_calls.len(), 1);
    assert_eq!(h.st().exec_calls[0].1["API_KEY"], "secret-v");
}

#[test]
fn exec_rule_scoped_to_args_and_dir_denies_and_audits_other_calls() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    let cwd = std::env::current_dir().unwrap();
    let policy = |dir: &std::path::Path| {
        format!(
            "rules:\n  - commands: [\"gh\"]\n    args: [[\"pr\", \"list\"]]\n    dirs: [{:?}]\n    secrets: [\"API_KEY\"]\n    approval: never\n",
            dir.display().to_string()
        )
    };

    // The rule covers the directory nokey runs in, so only the arguments decide.
    h.write_and_approve_policy(&policy(&cwd));
    let (code, _, err) = h.run(&["exec", "--yes", "--", "gh", "pr", "list", "--limit", "5"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(h.st().exec_calls.len(), 1);
    for args in [&["pr", "merge", "1"][..], &["pr list"], &[]] {
        let (code, _, err) = h.run(&[&["exec", "--yes", "--", "gh"], args].concat());
        assert_eq!(code, 1, "{args:?}");
        assert!(
            err.contains("with these arguments in this directory"),
            "{err}"
        );
    }

    // The same arguments are refused when nokey runs outside the rule's directory.
    let elsewhere = tempfile::TempDir::new().unwrap();
    h.write_and_approve_policy(&policy(elsewhere.path()));
    let (code, _, _) = h.run(&["exec", "--yes", "--", "gh", "pr", "list"]);
    assert_eq!(code, 1);

    assert_eq!(h.st().exec_calls.len(), 1);
    assert_eq!(h.audit_entries("exec:policy_deny").len(), 4);
}

#[test]
fn exec_failures_and_denials_are_audited() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    h.set_secret("OTHER", "o");
    h.write_and_approve_policy(ECHO_POLICY);

    // exec_run error -> exit 1 and a failed exec audit entry with the error.
    h.st()
        .exec_results
        .push_back(Err(ExecError::StartFailed("no such binary".into())));
    let (code, _, err) = h.run(&["exec", "--yes", "--only", "API_KEY", "--", "echo"]);
    assert_eq!(code, 1);
    assert!(err.contains("no such binary"), "{err}");
    let entries = h.audit_entries("exec");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["success"], false);
    assert_eq!(entries[0]["error"], "no such binary");

    // Policy deny is audited with the reason.
    let (code, _, _) = h.run(&["exec", "--yes", "--", "echo"]);
    assert_eq!(code, 1);
    let denied = h.audit_entries("exec:policy_deny");
    assert_eq!(denied.len(), 1);
    assert!(denied[0]["error"].as_str().unwrap().contains("OTHER"));

    // Human listing prints the error line and separates entries.
    let (code, out, _) = h.run(&["audit", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("Audit Entries (2):"), "{out}");
    assert!(out.contains("✗"), "{out}");
    assert!(out.contains("    Error:     "), "{out}");
    assert!(out.contains("\n\n[2] "), "{out}");
    assert_eq!(out.matches("    Flag:      ").count(), 1, "{out}");
    assert!(out.contains("    Flag:      denied by policy"), "{out}");

    // --flagged leaves out the command that merely failed, before the limit.
    let (code, out, _) = h.run(&["audit", "list", "--flagged", "--limit", "1", "--json"]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v[0]["operation"], "exec:policy_deny");
    assert_eq!(v[0]["flag"], "policy_denied");
    let (code, out, _) = h.run(&["audit", "export", "--flagged", "--format", "csv"]);
    assert_eq!(code, 0);
    assert_eq!(out.trim().lines().count(), 2, "{out}");
    assert!(out.trim().ends_with(",policy_denied,,"), "{out}");

    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(
        out.contains(
            "  Refused requests:    1 in the last 7 days (see 'nokey audit list --flagged"
        ),
        "{out}"
    );
}

#[test]
fn exec_isolate_fails_when_the_ca_cannot_be_loaded() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"curl\"]\n    secrets: [\"API_KEY\"]\n    approval: never\nproxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n",
    );
    // A file where the CA directory belongs.
    fs::write(h.path("ca"), "not a dir").unwrap();
    let (code, _, err) = h.run(&["exec", "--yes", "--isolate", "--", "curl"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to load CA"), "{err}");
    assert!(h.st().exec_calls.is_empty());
}

// ---------------------------------------------------------------------------
// app.rs: dispatch, parse errors and audit recording
// ---------------------------------------------------------------------------

#[test]
fn bare_invocation_prints_help_and_bad_args_exit_one() {
    let mut h = Harness::new();
    let (code, out, _) = h.run(&[]);
    assert_eq!(code, 0);
    assert!(out.contains("Usage: nokey"), "{out}");
    assert!(out.contains("exec"), "{out}");

    let (code, out, err) = h.run(&["no-such-command"]);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(err.contains("no-such-command"), "{err}");
}

#[test]
fn backend_flag_overrides_config_and_other_commands_dispatch() {
    let mut h = Harness::new();
    h.write_config("default_backend: file\n");
    h.set_secret("LISTED_KEY", "v");

    let (code, out, err) = h.run(&["--backend", "memory", "list"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("LISTED_KEY"), "{out}");
    let (code, _, _) = h.run(&["--backend", "", "list"]);
    assert_eq!(code, 0);
    assert_eq!(h.st().seen_backends, ["memory", "file"]);

    let (code, out, _) = h.run(&["version"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("nokey "), "{out}");

    let init_dir = Harness::new();
    let mut h2 = init_dir;
    let (code, out, err) = h2.run(&["init"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Created"), "{out}");
    assert!(h2.path("config.yaml").exists());

    let (code, out, err) = h.run(&["status", "--json"]);
    assert_eq!(code, 0, "{err}");
    let _: Value = serde_json::from_str(&out).unwrap();
}

#[test]
fn audit_recording_survives_floor_errors_and_reports_write_failures() {
    let mut h = Harness::new();
    let env = h.path("in.env");
    fs::write(&env, "NEW_KEY=1\n").unwrap();
    let env_s = env.to_str().unwrap().to_string();

    // Audit is off in config, but an unreadable floor records anyway.
    h.provider
        .faults()
        .fail_internal_get
        .insert(FLOOR_KEY.into());
    let (code, _, err) = h.run(&["import", &env_s]);
    assert_eq!(code, 0, "{err}");
    assert!(h.path("audit.log").exists());
    h.provider.faults().fail_internal_get.clear();

    // A failed audit write warns without failing the command.
    fs::remove_file(h.path("audit.log")).unwrap();
    fs::create_dir(h.path("audit.log")).unwrap();
    fs::write(h.path("audit.log").join("x"), "x").unwrap();
    h.write_config("audit:\n  enabled: true\n");
    fs::write(&env, "NEW_KEY2=2\n").unwrap();
    let (code, _, err) = h.run(&["import", &env_s]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("Warning: failed to record audit entry"),
        "{err}"
    );
    assert_eq!(h.get_secret("NEW_KEY2").as_deref(), Some("2"));

    // Clearing cannot remove a directory: error, not success.
    let (code, out, err) = h.run(&["audit", "clear"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to clear audit log"), "{err}");
    assert!(!out.contains("cleared successfully"));
}

// ---------------------------------------------------------------------------
// audit command
// ---------------------------------------------------------------------------

#[test]
fn audit_commands_when_disabled() {
    let mut h = Harness::new();
    let (code, out, err) = h.run(&["audit", "list", "--json"]);
    assert_eq!(code, 0);
    assert!(err.contains("Audit logging is not enabled"));
    assert_eq!(out.trim(), "[]");

    for args in [&["audit", "export"][..], &["audit", "clear"][..]] {
        let (code, _, err) = h.run(args);
        assert_eq!(code, 1, "{args:?}");
        assert!(err.contains("audit logging is not enabled"), "{err}");
    }
    assert_eq!(h.st().auth_calls, 0);
}

#[test]
fn audit_list_and_export_filters_formats_and_errors() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");

    let (code, out, _) = h.run(&["audit", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("No audit entries found"));

    // policy approve records an entry without secret names.
    fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
    assert_eq!(h.run(&["policy", "approve"]).0, 0);
    let (code, out, _) = h.run(&["audit", "list", "--since", "1h"]);
    assert_eq!(code, 0);
    assert!(out.contains("Operation: policy:approve"), "{out}");
    assert!(out.contains("✓"), "{out}");
    assert!(!out.contains("Secrets:"), "{out}");

    // Negative month offsets are a future cut-off: nothing matches.
    let (code, out, _) = h.run(&["audit", "list", "--since=-1m"]);
    assert_eq!(code, 0);
    assert!(out.contains("No audit entries found"), "{out}");

    let (code, _, err) = h.run(&["audit", "list", "--since", "xh"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid time value: xh"), "{err}");
    let (code, _, err) = h.run(&["audit", "list", "--since", "5y"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid time unit: y"), "{err}");

    let (code, out, _) = h.run(&["audit", "export", "--since", "1d", "--format", "JSON"]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (code, _, err) = h.run(&["audit", "export", "--since", "1q"]);
    assert_eq!(code, 1);
    assert!(err.contains("invalid time unit"), "{err}");

    let (code, _, err) = h.run(&["audit", "export", "--format", "xml"]);
    assert_eq!(code, 1);
    assert!(err.contains("unsupported format: xml"), "{err}");

    let bad_out = h.path("missing-dir").join("out.json");
    let (code, _, err) = h.run(&["audit", "export", "--output", bad_out.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to write output file"), "{err}");

    // Clear without a PIN needs no authentication.
    let (code, out, _) = h.run(&["audit", "clear"]);
    assert_eq!(code, 0);
    assert!(out.contains("cleared successfully"));
    assert_eq!(h.st().auth_calls, 0);
}

#[test]
fn audit_reports_tampered_lines_and_key_read_failures() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
    assert_eq!(h.run(&["policy", "approve"]).0, 0);

    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(h.path("audit.log"))
        .unwrap();
    f.write_all(b"!!!not-base64!!!\n").unwrap();
    drop(f);

    let (code, _, err) = h.run(&["audit", "list"]);
    assert_eq!(code, 0);
    assert!(err.contains("WARNING: "), "{err}");
    let (code, _, err) = h.run(&["audit", "export"]);
    assert_eq!(code, 0);
    assert!(err.contains("WARNING: "), "{err}");
    // Status says that its count may be too low, without failing.
    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("  Refused requests:    0 in"), "{out}");
    assert!(out.contains("[WARN] audit log      damaged"), "{out}");

    // With an approved floor in place, the floor no longer needs the audit
    // key, so an unreadable key fails the audit load itself.
    let (code, _, err) = h.run(&["config", "approve"]);
    assert_eq!(code, 0, "{err}");
    h.provider
        .faults()
        .fail_internal_get
        .insert(nokey_core::audit::AUDIT_ENCRYPTION_KEY_KEY.into());
    for args in [&["audit", "list"][..], &["audit", "export"][..]] {
        let (code, _, err) = h.run(args);
        assert_eq!(code, 1, "{args:?}");
        assert!(err.contains("failed to load audit log"), "{err}");
    }
    let (code, out, _) = h.run(&["status", "--json"]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(v.get("audit_flagged_7d").is_none(), "{v}");
    let (_, out, _) = h.run(&["status"]);
    assert!(
        out.contains("[WARN] audit log      cannot be read"),
        "{out}"
    );
}

// ---------------------------------------------------------------------------
// import
// ---------------------------------------------------------------------------

fn write_env(h: &Harness, name: &str, body: &[u8]) -> String {
    let p = h.path(name);
    fs::write(&p, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    p.to_str().unwrap().to_string()
}

#[test]
fn import_parses_comments_quotes_and_skips_bad_lines() {
    let mut h = Harness::new();
    let p = write_env(
        &h,
        "mixed.env",
        b"# comment\n\n   \nexport\tTAB_KEY=\"tabbed\"\nnot a pair\n=no-key\nexportX=raw\nQ='single'\n",
    );
    let (code, out, err) = h.run(&["import", &p]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Successfully imported 3 secret(s)"), "{out}");
    assert!(
        err.contains("Warning: skipping invalid line 5: not a pair"),
        "{err}"
    );
    assert!(
        err.contains("Warning: skipping line 6 with empty key"),
        "{err}"
    );
    assert!(err.contains("Security tip"), "{err}");
    assert_eq!(h.get_secret("TAB_KEY").as_deref(), Some("tabbed"));
    assert_eq!(h.get_secret("exportX").as_deref(), Some("raw"));
    assert_eq!(h.get_secret("Q").as_deref(), Some("single"));
}

#[test]
fn import_errors_on_empty_unreadable_or_missing_files() {
    let mut h = Harness::new();
    let p = write_env(&h, "empty.env", b"# only comments\n\nnope\n");
    let (code, _, err) = h.run(&["import", &p]);
    assert_eq!(code, 1);
    assert!(err.contains("no valid secrets found"), "{err}");

    let p = write_env(&h, "binary.env", b"KEY=\xff\xfe\n");
    let (code, _, err) = h.run(&["import", &p]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read file"), "{err}");

    let missing = h.path("missing.env");
    let (code, _, err) = h.run(&["import", missing.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to stat file"), "{err}");
}

#[cfg(unix)]
#[test]
fn import_warns_about_world_readable_files() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut h = Harness::new();
    let p = h.path("open.env");
    fs::write(&p, "K=v\n").unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    let ps = p.to_str().unwrap();
    let (code, _, err) = h.run(&["import", "--dry-run", ps]);
    assert_eq!(code, 0);
    assert!(err.contains("overly permissive permissions (644)"), "{err}");
    assert!(err.contains(&format!("chmod 600 {ps}")), "{err}");
}

#[test]
fn import_dry_run_flags_invalid_names_and_partial_failures_are_reported() {
    let mut h = Harness::new();
    let p = write_env(&h, "names.env", b"GOOD=1\nPATH=/x\nBAD=2\n");
    let (code, out, _) = h.run(&["import", "--dry-run", &p]);
    assert_eq!(code, 0);
    assert!(out.contains("Would import 3 secret(s)"), "{out}");
    assert!(out.contains("  PATH (would fail:"), "{out}");
    assert!(out.contains("  GOOD\n"), "{out}");

    h.write_config("audit:\n  enabled: true\n");
    h.provider.faults().fail_set.insert("BAD".into());
    let (code, out, err) = h.run(&["import", &p]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("Successfully imported 1 secret(s)"), "{out}");
    assert!(err.contains("Warning: failed to import BAD"), "{err}");
    assert!(err.contains("Warning: failed to import PATH"), "{err}");
    assert_eq!(h.get_secret("GOOD").as_deref(), Some("1"));
    let entries = h.audit_entries("import");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["success"], false);
    let msg = entries[0]["error"].as_str().unwrap();
    assert!(msg.starts_with("failed to import 2 secret(s)"), "{msg}");
    assert!(msg.contains("\"BAD\"") && msg.contains("\"PATH\""), "{msg}");
}

#[test]
fn refused_secret_changes_are_flagged_and_other_failures_are_not() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("KEEP", "old");
    h.st().stdin_lines.push_back(Ok("new\n".into()));
    for args in [
        &["set", "KEEP"][..],
        &["delete", "KEEP"][..],
        &["rename", "KEEP", "MOVED"][..],
    ] {
        h.st()
            .presence_results
            .push_back(Err(PresenceError::Cancelled));
        assert_eq!(h.run(args).0, 1, "{args:?}");
        let refused = h.audit_entries(&format!("{}:approval_denied", args[0]));
        assert_eq!(refused.len(), 1, "{args:?}");
        assert_eq!(refused[0]["flag"], "approval_refused");
        assert!(h.audit_entries(args[0]).is_empty(), "{args:?}");
    }
    assert_eq!(h.get_secret("KEEP").as_deref(), Some("old"));

    // Nothing to ask about: the secret is missing, so this is a failure.
    assert_eq!(h.run(&["delete", "MISSING"]).0, 1);
    let failed = h.audit_entries("delete");
    assert_eq!(failed.len(), 1);
    assert!(failed[0].get("flag").is_none(), "{failed:?}");
}

/// The operations of the flagged audit entries, newest first. Every one must
/// be a refused approval that says why.
fn refusals(h: &mut Harness) -> Vec<String> {
    let (code, out, err) = h.run(&["audit", "list", "--flagged", "--json"]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| {
            assert_eq!(e["flag"], "approval_refused", "{e}");
            assert_ne!(e["error"], "", "{e}");
            e["operation"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn a_refused_dialog_is_audited_by_every_command_that_asks() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    let proxy_policy = "proxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n";
    let backup = h.path("backup.nkb").to_str().unwrap().to_string();
    let refuse = |h: &mut Harness, args: &[&str], op: &str| {
        h.st()
            .presence_results
            .push_back(Err(PresenceError::Cancelled));
        let (code, out, err) = h.run(args);
        assert_eq!(code, 1, "{args:?}: {out}{err}");
        assert_eq!(refusals(h)[0], format!("{op}:approval_denied"));
    };

    refuse(&mut h, &["export", "--shell", "bash"], "export");
    refuse(&mut h, &["config", "approve"], "config:approve");
    refuse(&mut h, &["auth", "setup"], "auth:setup");
    refuse(
        &mut h,
        &["keychain", "backup", "--out", &backup],
        "keychain:backup",
    );
    h.write_and_approve_policy(proxy_policy);
    refuse(&mut h, &["proxy", "start"], "proxy:start");
    fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
    refuse(&mut h, &["policy", "approve"], "policy:approve");
    fs::remove_file(h.path("policies.yaml")).unwrap();
    refuse(&mut h, &["policy", "approve"], "policy:approve");

    assert_eq!(refusals(&mut h).len(), 7);
    assert!(!h.path("backup.nkb").exists());
}

#[test]
fn a_wrong_pin_is_audited_and_a_failed_read_is_not_a_refusal() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    h.set_pin();
    let backup = h.path("backup.nkb").to_str().unwrap().to_string();
    for (args, op) in [
        (&["exec", "--yes", "--", "echo"][..], "exec"),
        (&["export", "--shell", "bash"][..], "export"),
        (
            &["keychain", "backup", "--out", &backup][..],
            "keychain:backup",
        ),
        (&["auth", "change"][..], "auth:change"),
        (&["auth", "disable"][..], "auth:disable"),
        (&["audit", "clear"][..], "audit:clear"),
    ] {
        h.st().auth_results.push_back(Err(AuthError::IncorrectPin));
        let (code, _, err) = h.run(args);
        assert_eq!(code, 1, "{args:?}");
        assert!(err.contains("incorrect PIN"), "{args:?}: {err}");
        assert_eq!(refusals(&mut h)[0], format!("{op}:approval_denied"));
    }
    assert!(h.st().exec_calls.is_empty());
    assert!(h.store().has_pin().unwrap());

    // The current PIN was right, and only the new one was no good.
    h.st().auth_results.push_back(Err(AuthError::PinMismatch));
    assert_eq!(h.run(&["auth", "change"]).0, 1);
    assert_eq!(refusals(&mut h).len(), 6);
}

#[test]
fn answering_no_to_exec_is_audited() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy(ECHO_POLICY);
    h.st().stdin_lines.push_back(Ok("n\n".into()));
    assert_eq!(h.run(&["exec", "--", "echo"]).0, 1);
    assert_eq!(refusals(&mut h), ["exec:approval_denied"]);
    assert!(h.st().exec_calls.is_empty());
}

#[test]
fn import_declined_overwrite_is_audited_and_open_failure_is_reported() {
    let mut h = Harness::new();
    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("KEEP", "old");
    let p = write_env(&h, "over.env", b"KEEP=new\n");
    h.st()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, _, _) = h.run(&["import", &p]);
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("KEEP").as_deref(), Some("old"));
    let reason = h.st().presence_calls.last().cloned().unwrap();
    assert!(
        reason.starts_with("replace 1 secret(s) from over.env:"),
        "{reason}"
    );
    let entries = h.audit_entries("import:approval_denied");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["flag"], "approval_refused");
    assert_eq!(entries[0]["success"], false);

    h.st().open_fail = true;
    let (code, _, err) = h.run(&["import", &p]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to open keyring: injected"), "{err}");
}

// ---------------------------------------------------------------------------
// export
// ---------------------------------------------------------------------------

#[test]
fn export_empty_selection_and_store_failures() {
    let mut h = Harness::new();
    let (code, out, err) = h.run(&["export", "--shell", "bash"]);
    assert_eq!(code, 0);
    assert!(out.is_empty());
    assert!(err.contains("Warning: no secrets stored"), "{err}");

    h.set_secret("ONLY_ONE", "v");
    let (code, out, err) = h.run(&["export", "--shell", "zsh", "--except", "ONLY_ONE"]);
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
    assert!(err.contains("Warning: no secrets to export"), "{err}");

    // A declined presence prints nothing.
    h.st()
        .presence_results
        .push_back(Err(PresenceError::Cancelled));
    let (code, out, _) = h.run(&["export", "--shell", "bash"]);
    assert_eq!(code, 1);
    assert!(!out.contains("ONLY_ONE"));

    h.provider.faults().fail_list = true;
    let (code, _, err) = h.run(&["export", "--shell", "fish"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to retrieve secrets"), "{err}");

    h.st().open_fail = true;
    let (code, _, err) = h.run(&["export", "--shell", "fish"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to open keyring"), "{err}");
}

// ---------------------------------------------------------------------------
// policy approve
// ---------------------------------------------------------------------------

#[test]
fn policy_approve_shows_unterminated_file_and_handles_store_errors() {
    let mut h = Harness::new();
    let yaml = "rules:\n  - commands: [\"echo\"]\n    secrets: [\"A\"]\n    approval: never";
    fs::write(h.path("policies.yaml"), yaml).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(err.contains("approval: never\n--- sha256 "), "{err}");
    let reason = h.st().presence_calls.last().cloned().unwrap();
    let digest = policy::digest(yaml.as_bytes());
    assert_eq!(
        reason,
        format!(
            "approve policies.yaml with 1 command rule (1 never asking you) and 0 proxy rules (sha256 {})",
            &digest[..12]
        )
    );

    // Removing an approved policy when the digest has vanished concurrently.
    fs::remove_file(h.path("policies.yaml")).unwrap();
    h.provider
        .faults()
        .internal_delete_not_found
        .insert(RECORD_KEY.into());
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("Approved running without"), "{out}");
    h.provider.faults().internal_delete_not_found.clear();

    // A delete that fails is an error: the old approval is still in force.
    h.provider
        .faults()
        .fail_internal_delete
        .insert(RECORD_KEY.into());
    let (code, out, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("injected delete failure"), "{err}");
    assert!(!out.contains("Approved"));
    assert_eq!(approval::load(&h.store()).unwrap().digest(), digest);
    h.provider.faults().fail_internal_delete.clear();

    // policies.yaml that cannot be read (a directory).
    fs::create_dir(h.path("policies.yaml")).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to read"), "{err}");

    h.st().open_fail = true;
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(err.contains("failed to open keyring"), "{err}");
}

#[test]
fn an_older_releases_approval_has_to_be_given_again() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    let digest = policy::digest(ECHO_POLICY.as_bytes());
    let legacy = |h: &Harness| h.store().get_internal(approval::LEGACY_DIGEST_KEY).unwrap();
    fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
    h.store()
        .set_internal(approval::LEGACY_DIGEST_KEY, &digest)
        .unwrap();

    let exec = ["exec", "--yes", "--only", "API_KEY", "--", "echo", "hi"];
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(err.contains("has not been approved"), "{err}");

    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("approve the policy once more"), "{err}");
    assert!(err.contains(ECHO_POLICY), "{err}");
    assert_eq!(legacy(&h), approval::RETIRED);
    assert!(gate::policy_approved(&h.store(), h.dir.path()));

    // An older release approves again: the next run here retires that too.
    h.store()
        .set_internal(approval::LEGACY_DIGEST_KEY, &digest)
        .unwrap();
    let prompts = h.st().presence_calls.len();
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(out.contains("already approved"), "{out}");
    assert_eq!(h.st().presence_calls.len(), prompts);
    assert_eq!(legacy(&h), approval::RETIRED);

    // Deleting a policy only an older release approved does not lift its rules.
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    h.store()
        .set_internal(approval::LEGACY_DIGEST_KEY, &digest)
        .unwrap();
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    assert!(err.contains("was removed after it was approved"), "{err}");
}

#[test]
fn policy_approve_shows_what_changed() {
    let mut h = Harness::new();
    let before = "rules:\n  - commands: [\"echo\"]\n    secrets: [\"A\"]\n";
    fs::write(h.path("policies.yaml"), before).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(err.contains("no earlier approved version"), "{err}");

    let after = format!("{before}    approval: never\n");
    fs::write(h.path("policies.yaml"), &after).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(
        err.contains("Changes since you last approved it:\n")
            && err.contains("\n+     approval: never\n"),
        "{err}"
    );
    assert!(
        err.contains("This policy has 1 command rule (1 never asking you) and 0 proxy rules."),
        "{err}"
    );

    // A copy someone edited to match the new file is not used to hide the change.
    let wider = after.replace("echo", "*");
    fs::write(h.path("policies.yaml"), &wider).unwrap();
    fs::write(h.path("policies.approved.yaml"), &wider).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    assert!(err.contains("no earlier approved version"), "{err}");

    // A file that would not be shown as it is applied never reaches the prompt.
    let prompts = h.st().presence_calls.len();
    fs::write(h.path("policies.yaml"), format!("{wider}# \u{1b}[2K\n")).unwrap();
    let (code, _, err) = h.run(&["policy", "approve"]);
    assert_eq!(code, 1);
    assert!(!err.contains('\u{1b}'), "{err:?}");
    assert_eq!(h.st().presence_calls.len(), prompts);
}

// ---------------------------------------------------------------------------
// Output failures: a closed stdout or stderr fails the command
// ---------------------------------------------------------------------------

#[test]
fn audit_output_write_failures_fail_the_command() {
    let mut h = Harness::new();
    let (code, _, err) = h.run(&["audit", "list"]);
    assert_eq!(code, 0);
    let (code, _) = h.run_cut_before(&["audit", "list"], false, &err, "\nTo enable");
    assert_eq!(code, 1);

    h.write_config("audit:\n  enabled: true\n");
    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy(ECHO_POLICY);
    h.st()
        .exec_results
        .push_back(Err(ExecError::StartFailed("boom".into())));
    assert_eq!(h.run(&["exec", "--yes", "--", "echo"]).0, 1);

    let list = ["audit", "list"];
    let (code, out, _) = h.run(&list);
    assert_eq!(code, 0);
    for marker in ["[1] ", "    Secrets:", "    User:"] {
        let (code, got) = h.run_cut_before(&list, true, &out, marker);
        assert_eq!(code, 1, "{marker}");
        assert!(!got.contains(marker), "{marker}: {got}");
    }

    let dest = h.path("export.json");
    let export = ["audit", "export", "--output", dest.to_str().unwrap()];
    let (code, out, _) = h.run(&export);
    assert_eq!(code, 0);
    let (code, _) = h.run_cut_before(&export, true, &out, "Exported");
    assert_eq!(code, 1);
}

#[test]
fn import_output_write_failures_fail_the_command() {
    let mut h = Harness::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let p = h.path("loose.env");
        fs::write(&p, "K=v\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        let args = ["import", "--dry-run", p.to_str().unwrap()];
        let (code, _, err) = h.run(&args);
        assert_eq!(code, 0);
        let (code, _) = h.run_cut_before(&args, false, &err, "Warning: ");
        assert_eq!(code, 1);
    }

    let p = write_env(&h, "warn.env", b"bad line\n=v\nK=v\n");
    let dry = ["import", "--dry-run", p.as_str()];
    let (code, out, err) = h.run(&dry);
    assert_eq!(code, 0);
    for marker in ["Warning: skipping invalid", "Warning: skipping line 2"] {
        let (code, _) = h.run_cut_before(&dry, false, &err, marker);
        assert_eq!(code, 1, "{marker}");
    }
    let (code, _) = h.run_cut_before(&dry, true, &out, "Would import");
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("K"), None);

    let real = ["import", p.as_str()];
    let (code, out, err) = h.run(&real);
    assert_eq!(code, 0);
    let (code, _) = h.run_cut_before(&real, true, &out, "Successfully");
    assert_eq!(code, 1);
    let (code, _) = h.run_cut_before(&real, false, &err, "\nSecurity tip");
    assert_eq!(code, 1);
    assert_eq!(h.get_secret("K").as_deref(), Some("v"));
}

#[test]
fn exec_prompt_and_policy_output_write_failures_fail_closed() {
    let mut h = Harness::new();
    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy(ECHO_POLICY);
    let exec = ["exec", "--only", "API_KEY", "--", "echo"];
    h.st().stdin_lines.push_back(Ok("n\n".into()));
    let (code, _, err) = h.run(&exec);
    assert_eq!(code, 1);
    for marker in ["Command 'echo'", "⚠️"] {
        let (code, _) = h.run_cut_before(&exec, false, &err, marker);
        assert_eq!(code, 1, "{marker}");
    }
    assert!(h.st().exec_calls.is_empty());

    let mut h = Harness::new();
    let (code, out, _) = h.run(&["policy", "approve"]);
    assert_eq!(code, 0);
    let (code, _) = h.run_cut_before(&["policy", "approve"], true, &out, "No ");
    assert_eq!(code, 1);

    // The policy preview cannot be shown: nothing is approved.
    fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
    let (code, _) = h.run_cut_before(&["policy", "approve"], false, "---", "---");
    assert_eq!(code, 1);
    assert!(h.st().presence_calls.is_empty());
    assert!(
        h.store()
            .get_internal(RECORD_KEY)
            .unwrap_err()
            .is_not_found()
    );
}

// ---------------------------------------------------------------------------
// audit copy to syslog
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod audit_copy {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    const COPY_ON: &str = "audit:\n  enabled: true\n  copy: syslog\n";

    /// A harness with the copy on, and the socket its copies arrive at.
    fn harness() -> (Harness, UnixDatagram) {
        let mut h = Harness::new();
        h.write_config(COPY_ON);
        let socket = h.path("log.sock");
        let logger = UnixDatagram::bind(&socket).unwrap();
        logger.set_nonblocking(true).unwrap();
        h.syslog_socket = Some(socket);
        (h, logger)
    }

    /// The copies received since the last call.
    fn received(logger: &UnixDatagram) -> Vec<Value> {
        let mut buf = vec![0u8; 16 * 1024];
        let mut copies = Vec::new();
        while let Ok(n) = logger.recv(&mut buf) {
            let line = std::str::from_utf8(&buf[..n]).unwrap();
            let (_, json) = line.split_once(": ").unwrap();
            copies.push(serde_json::from_str(json).unwrap());
        }
        copies
    }

    fn status(h: &mut Harness) -> Value {
        let (code, out, err) = h.run(&["status", "--json"]);
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(&out).unwrap()
    }

    fn copy_check(v: &Value) -> &Value {
        v["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "audit copy")
            .unwrap_or_else(|| panic!("no audit copy check in {v}"))
    }

    #[test]
    fn entries_are_copied_and_only_an_approval_turns_the_copy_off() {
        let (mut h, logger) = harness();
        fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
        assert_eq!(h.run(&["policy", "approve"]).0, 0);
        let copies = received(&logger);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(copies[0]["operation"], "policy:approve");
        assert_eq!(copies[0]["seq"], 1);

        // On in the file alone, an edit can still turn it off.
        let v = status(&mut h);
        assert_eq!(v["audit_copy"], "syslog");
        assert_eq!(copy_check(&v)["level"], "WARN", "{v}");
        assert!(
            copy_check(&v)["detail"]
                .as_str()
                .unwrap()
                .contains("not approved"),
            "{v}"
        );

        let (code, _, err) = h.run(&["config", "approve"]);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("audit.copy: syslog"), "{err}");
        assert_eq!(received(&logger)[0]["operation"], "config:approve");
        let v = status(&mut h);
        assert_eq!(copy_check(&v)["level"], "OK", "{v}");

        // The edit is ignored, and entries keep arriving.
        h.write_config("audit:\n  enabled: true\n");
        let (code, out, err) = h.run(&["status", "--json"]);
        assert_eq!(code, 0);
        assert!(
            err.contains("looser than the approved config for audit.copy"),
            "{err}"
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["audit_copy"], "syslog");
        fs::write(h.path("policies.yaml"), format!("{ECHO_POLICY}# edit\n")).unwrap();
        assert_eq!(h.run(&["policy", "approve"]).0, 0);
        assert_eq!(received(&logger)[0]["operation"], "policy:approve");

        // Approving the edit is the last entry that is copied.
        let (code, _, err) = h.run(&["config", "approve"]);
        assert_eq!(code, 0, "{err}");
        assert!(err.contains("audit.copy: none  (looser than now)"), "{err}");
        let copies = received(&logger);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(copies[0]["operation"], "config:approve");

        let v = status(&mut h);
        assert!(v.get("audit_copy").is_none(), "{v}");
        fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
        assert_eq!(h.run(&["policy", "approve"]).0, 0);
        assert!(received(&logger).is_empty());
    }

    #[test]
    fn logger_that_is_gone_warns_and_keeps_the_log_from_being_cleared() {
        let (mut h, logger) = harness();
        drop(logger);
        fs::remove_file(h.path("log.sock")).unwrap();

        // The command goes ahead, and its entry is in the log.
        fs::write(h.path("policies.yaml"), ECHO_POLICY).unwrap();
        let (code, _, err) = h.run(&["policy", "approve"]);
        assert_eq!(code, 0, "{err}");
        assert!(
            err.contains(
                "Warning: audit entry recorded without its copy: failed to send to syslog"
            ),
            "{err}"
        );
        let (_, out, _) = h.run(&["audit", "list"]);
        assert!(out.contains("Operation: policy:approve"), "{out}");

        let v = status(&mut h);
        assert_eq!(copy_check(&v)["level"], "WARN", "{v}");
        assert!(
            copy_check(&v)["detail"]
                .as_str()
                .unwrap()
                .contains("syslog is not taking entries"),
            "{v}"
        );

        let (code, out, err) = h.run(&["audit", "clear"]);
        assert_eq!(code, 1);
        assert!(err.contains("audit log not cleared"), "{err}");
        assert!(!out.contains("cleared successfully"));
        assert!(h.path("audit.log").exists());

        // With the logger back, the clearing is copied and then done.
        let logger = UnixDatagram::bind(h.path("log.sock")).unwrap();
        logger.set_nonblocking(true).unwrap();
        let (code, out, err) = h.run(&["audit", "clear"]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("cleared successfully"));
        assert!(!h.path("audit.log").exists());
        let copies = received(&logger);
        assert_eq!(copies.len(), 1, "{copies:?}");
        assert_eq!(copies[0]["operation"], "audit:clear");
        assert_eq!(copies[0]["seq"], 0);
    }
}
