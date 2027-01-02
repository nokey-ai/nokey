//! The `remote:` block of `config.yaml`, driven through the real commands.
//!
//! In-process runs replace only the local backend, with a shared in-memory
//! one: `keyring::select_secrets` then does what `open_keyring` does with it.
//! The tests at the end run the `nokey` binary and its whole `open_keyring`.

#[path = "../../nokey-provider/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use nokey_cli::keyring::select_secrets;
use nokey_cli::{KeyringHandle, RuntimeDeps, run_cli_args};
use nokey_core::approval::{self, RECORD_KEY};
use nokey_core::error::StoreError;
use nokey_core::policy;
use nokey_core::remote::APPROVED_KEY;
use nokey_core::trust::InternalKvStore;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::LocalTrustStore;
use support::FakeVault;
use wiremock::MockServer;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn take(&self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut *self.0.lock().unwrap())).into_owned()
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

const POLICY: &str = "rules:\n  - commands: [\"printenv\"]\n    secrets: [\"GITHUB_TOKEN\"]\n    approval: never\nproxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        x-api-key: \"$GITHUB_TOKEN\"\n";
const EXEC: &[&str] = &["exec", "--yes", "--only", "GITHUB_TOKEN", "--", "printenv"];

/// One command run: exit code, stdout, stderr and the secrets the command got.
struct Run {
    code: i32,
    out: String,
    err: String,
    injected: Vec<BTreeMap<String, String>>,
}

/// The part of the config that picks a keyring: service name, dedicated.
type Keyrings = BTreeMap<(String, bool), Arc<MemoryProvider>>;

struct Harness {
    dir: tempfile::TempDir,
    /// The default keyring.
    trust: Arc<MemoryProvider>,
    /// Every other keyring a config has named.
    keyrings: Arc<Mutex<Keyrings>>,
    presence: Arc<Mutex<VecDeque<Result<(), PresenceError>>>>,
    /// Reasons shown in the presence dialog.
    asked: Arc<Mutex<Vec<String>>>,
    /// Answers to hidden prompts; empty means stdin is not a terminal.
    typed: Arc<Mutex<VecDeque<String>>>,
    /// Everything any run printed.
    printed: Mutex<String>,
}

impl Harness {
    fn new() -> Self {
        let trust = Arc::new(MemoryProvider::new());
        let h = Self {
            dir: tempfile::tempdir().unwrap(),
            trust: trust.clone(),
            keyrings: Arc::new(Mutex::new(BTreeMap::from([(
                ("nokey".to_string(), false),
                trust,
            )]))),
            presence: Arc::default(),
            asked: Arc::default(),
            typed: Arc::default(),
            printed: Mutex::default(),
        };
        fs::write(h.dir.path().join("policies.yaml"), POLICY).unwrap();
        approval::store(
            &*h.trust,
            &policy::digest(POLICY.as_bytes()),
            chrono::Utc::now(),
        )
        .unwrap();
        h
    }

    fn config(&self, remote: &str) {
        let yaml = format!("audit:\n  enabled: true\n{remote}");
        fs::write(self.dir.path().join("config.yaml"), yaml).unwrap();
    }

    fn deps(&self, stdout: &SharedBuf, stderr: &SharedBuf) -> RuntimeDeps {
        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(self.dir.path().to_path_buf());
        deps.env_backend = Some(None);
        deps.is_macos = false;
        deps.stdout = Box::new(stdout.clone());
        deps.stderr = Box::new(stderr.clone());
        let keyrings = self.keyrings.clone();
        deps.open_keyring = Box::new(move |cfg, keychain| {
            let name = (
                cfg.service_name.clone(),
                keychain.unwrap_or(cfg.keyring.dedicated == Some(true)),
            );
            let provider = keyrings.lock().unwrap().entry(name).or_default().clone();
            let local = KeyringStore::with_shared(provider);
            Ok((select_secrets(cfg, keychain, local), KeyringHandle::noop()))
        });
        let (presence, asked) = (self.presence.clone(), self.asked.clone());
        deps.presence_confirm = Box::new(move |reason| {
            asked.lock().unwrap().push(reason.to_string());
            presence.lock().unwrap().pop_front().unwrap_or(Ok(()))
        });
        let tty = !self.typed.lock().unwrap().is_empty();
        deps.is_stdin_tty = Box::new(move || tty);
        let typed = self.typed.clone();
        deps.prompt_secret = Box::new(move |_| {
            Ok(Zeroizing::new(
                typed.lock().unwrap().pop_front().expect("a typed answer"),
            ))
        });
        deps.read_stdin_line = Box::new(|| Ok("fake-backup-password\n".to_string()));
        deps.auth_authenticate = Box::new(|_, _| Ok(()));
        deps
    }

    fn run(&self, args: &[&str]) -> Run {
        let injected: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::default();
        let (stdout, stderr) = (SharedBuf::default(), SharedBuf::default());
        let mut deps = self.deps(&stdout, &stderr);
        deps.is_macos = args.first() == Some(&"keychain");
        let captured = injected.clone();
        deps.exec_run = Box::new(move |_cmd, _args, secrets, _extra, _redact| {
            captured.lock().unwrap().push(
                secrets
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                    .collect(),
            );
            Ok(0)
        });
        let mut argv = vec!["nokey"];
        argv.extend_from_slice(args);
        let code = run_cli_args(argv, &mut deps);
        let run = Run {
            code,
            out: stdout.take(),
            err: stderr.take(),
            injected: injected.lock().unwrap().clone(),
        };
        let mut printed = self.printed.lock().unwrap();
        printed.push_str(&run.out);
        printed.push_str(&run.err);
        run
    }

    fn ok(&self, args: &[&str]) -> Run {
        let run = self.run(args);
        assert_eq!(run.code, 0, "{args:?}: {}", run.err);
        run
    }

    /// Runs a command that must fail and returns what it printed.
    fn fails(&self, args: &[&str]) -> String {
        let run = self.run(args);
        assert_ne!(run.code, 0, "{args:?} succeeded: {}", run.out);
        assert!(run.injected.is_empty(), "{args:?} ran the command");
        run.err
    }

    #[cfg(any(feature = "remote-vault", feature = "remote-aws-sm"))]
    fn login(&self, typed: &[&str]) {
        *self.typed.lock().unwrap() = typed.iter().map(ToString::to_string).collect();
        self.ok(&["remote", "login"]);
        assert!(self.typed.lock().unwrap().is_empty());
    }
}

/// A fake server and the runtime that serves it.
struct Fake {
    #[cfg_attr(not(feature = "remote-vault"), allow(dead_code))]
    rt: tokio::runtime::Runtime,
    server: MockServer,
    vault: FakeVault,
    #[cfg_attr(not(feature = "remote-vault"), allow(dead_code))]
    token: String,
}

impl Fake {
    fn start() -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (server, vault, token) = rt.block_on(support::fake_vault());
        for (name, value) in [
            ("GITHUB_TOKEN", "remote-gh-value"),
            ("AWS_KEY", "remote-aws-value"),
        ] {
            vault.state.lock().unwrap().kv.insert(
                format!("nokey/{name}"),
                vec![Some(serde_json::json!({ "value": value }))],
            );
        }
        Self {
            rt,
            server,
            vault,
            token,
        }
    }

    fn block(&self) -> String {
        format!("remote:\n  type: vault\n  address: {}\n", self.server.uri())
    }

    fn requests(&self) -> Vec<String> {
        self.vault.state.lock().unwrap().log.clone()
    }

    /// The current value of a secret on the server.
    #[cfg(feature = "remote-vault")]
    fn value(&self, name: &str) -> Option<String> {
        let state = self.vault.state.lock().unwrap();
        let data = state.kv.get(&format!("nokey/{name}"))?.last()?.clone()?;
        Some(data["value"].as_str()?.to_string())
    }

    /// Path and body of every request the server got, as lossy text.
    #[cfg(feature = "remote-vault")]
    fn sent(&self) -> String {
        let requests = self.rt.block_on(self.server.received_requests());
        requests
            .unwrap()
            .iter()
            .map(|r| format!("{} {}\n", r.url, String::from_utf8_lossy(&r.body)))
            .collect()
    }
}

/// Every command that reads or writes a user secret.
fn secret_commands(dir: &Path) -> Vec<Vec<String>> {
    let env = dir.join("import.env");
    fs::write(&env, "IMPORTED=fake-imported-value\n").unwrap();
    let env = env.display().to_string();
    let backup = dir.join("backup.enc").display().to_string();
    [
        EXEC,
        &["list"],
        &["set", "NEW_KEY"],
        &["rename", "AWS_KEY", "AWS_KEY_2"],
        &["delete", "AWS_KEY"],
        &["import", &env],
        &["export", "--shell", "bash"],
        &["keychain", "backup", "--password-stdin", "--out", &backup],
        &["proxy", "start", "--addr", "127.0.0.1:0"],
        &["status", "--strict"],
    ]
    .iter()
    .map(|args| args.iter().map(ToString::to_string).collect())
    .collect()
}

fn assert_all_refused(h: &Harness, fake: &Fake, want: &str) {
    let before = fake.requests();
    for args in secret_commands(h.dir.path()) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = h.run(&args);
        assert_ne!(run.code, 0, "{args:?} succeeded: {}", run.out);
        assert!(run.injected.is_empty(), "{args:?}");
        let shown = format!("{}{}", run.out, run.err);
        assert!(shown.contains(want), "{args:?}: {shown}");
    }
    assert_eq!(fake.requests(), before, "a refused command sent a request");
}

// ------------------------------------------------- with or without the feature

#[test]
fn removing_an_approved_block_is_refused_until_approved() {
    let h = Harness::new();
    let fake = Fake::start();
    h.trust.set_internal(APPROVED_KEY, "{}").unwrap();
    h.config("");
    assert_all_refused(&h, &fake, "nokey config approve");

    h.config("");
    h.ok(&["config", "approve"]);
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert!(
        asked.contains("keep secrets in the local keyring"),
        "{asked}"
    );
    assert!(!h.trust.has_item(APPROVED_KEY).unwrap());
    assert!(h.ok(&["list"]).out.contains("No secrets stored"));
    assert!(
        h.ok(&["config", "approve"])
            .out
            .contains("already approved")
    );
}

#[test]
fn invalid_and_unsupported_blocks_never_reach_the_local_keyring() {
    let h = Harness::new();
    for (block, want) in [
        ("remote:\n  type: aws-sm\n", "remote.region is required"),
        ("remote: true\n", "remote must be a block"),
        ("remote: {}\n", "remote.type is required"),
        (
            "remote:\n  type: vault\n  address: http://v.example.com\n",
            "must use https",
        ),
    ] {
        h.config(block);
        for args in [&["list"][..], EXEC, &["config", "approve"]] {
            let err = h.fails(args);
            assert!(err.contains(want), "{args:?}: {err}");
        }
    }
    assert!(!h.trust.has_item(APPROVED_KEY).unwrap());
}

/// The commands that repair the setup need only the trust store.
#[test]
fn trust_only_commands_work_while_secrets_are_refused() {
    let h = Harness::new();
    h.config("remote:\n  type: vault\n  address: https://v.example.com\n");
    h.fails(&["list"]);
    h.ok(&["auth", "status"]);
    h.ok(&["policy", "approve"]);
    h.ok(&["audit", "list"]);
    h.ok(&["remote", "logout"]);
    let status = h.ok(&["status"]).out;
    assert!(
        status.contains("vault at https://v.example.com"),
        "{status}"
    );
}

/// `keychain migrate` is about the items in the keychain, so with a remote
/// server it lists nokey's own items and not the server's secrets.
#[test]
fn keychain_migrate_stays_on_the_keychain() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    let out = h.ok(&["keychain", "migrate", "--dry-run"]).out;
    assert!(out.contains(RECORD_KEY), "{out}");
    assert!(!out.contains("GITHUB_TOKEN"), "{out}");
    assert!(fake.requests().is_empty());
}

#[cfg(not(feature = "remote-vault"))]
#[test]
fn a_build_without_remote_support_says_so() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    assert_all_refused(&h, &fake, "not built with remote servers");
    for args in [
        &["config", "approve"][..],
        &["remote", "login"],
        &["remote", "push"],
    ] {
        let err = h.fails(args);
        assert!(err.contains("not built with remote servers"), "{err}");
    }
    assert!(
        h.asked
            .lock()
            .unwrap()
            .iter()
            .all(|r| !r.contains("config.yaml"))
    );
}

#[cfg(not(feature = "remote-aws-sm"))]
#[test]
fn a_build_without_aws_support_says_so() {
    let h = Harness::new();
    h.config("remote:\n  type: aws-sm\n  region: eu-west-1\n");
    for args in [
        &["list"][..],
        EXEC,
        &["config", "approve"],
        &["remote", "login"],
    ] {
        let err = h.fails(args);
        assert!(
            err.contains("cargo feature remote-aws-sm"),
            "{args:?}: {err}"
        );
    }
    assert!(!h.trust.has_item(APPROVED_KEY).unwrap());
}

// ----------------------------------------------------------- with the feature

/// The fake checks every request's signature against its own key, so a
/// command succeeds only if nokey signed with the key typed at the login.
#[cfg(feature = "remote-aws-sm")]
#[test]
fn aws_secrets_manager_needs_approval_and_a_key_that_signs() {
    use support::{AWS_KEY_ID, AWS_SECRET_KEY};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let (server, aws) = rt.block_on(support::fake_aws());
    aws.secrets.lock().unwrap().insert(
        "nokey/GITHUB_TOKEN".to_string(),
        serde_json::json!({ "SecretString": "remote-gh-value" }),
    );
    let sent = || aws.log.lock().unwrap().len();
    let block = |region: &str| {
        let uri = server.uri();
        format!("remote:\n  type: aws-sm\n  region: {region}\n  address: {uri}\n")
    };
    let h = Harness::new();
    h.config(&block("us-east-1"));

    let err = h.fails(&["list"]);
    assert!(err.contains("nokey config approve"), "{err}");
    let screen = h.ok(&["config", "approve"]).err;
    for line in [
        "remote.type: aws-sm".to_string(),
        "remote.region: us-east-1".into(),
        format!("remote.address: {}", server.uri()),
        "remote.prefix: nokey".into(),
    ] {
        assert!(screen.contains(&line), "{line}: {screen}");
    }
    let err = h.fails(&["list"]);
    assert!(err.contains("nokey remote login"), "{err}");
    assert_eq!(sent(), 0, "a request went out before the login");

    // A long-term key, then a temporary one with its session token.
    for token in ["", "fake-session-token"] {
        h.login(&[AWS_KEY_ID, AWS_SECRET_KEY, token]);
        let run = h.ok(EXEC);
        let want = BTreeMap::from([("GITHUB_TOKEN".to_string(), "remote-gh-value".to_string())]);
        assert_eq!(run.injected, [want]);
    }
    *h.typed.lock().unwrap() = VecDeque::from(["fake-new-value".to_string()]);
    h.ok(&["set", "NEW_KEY"]);
    let listed = h.ok(&["list"]).out;
    assert!(
        listed.contains("GITHUB_TOKEN") && listed.contains("NEW_KEY"),
        "{listed}"
    );
    let status = h.ok(&["status"]).out;
    assert!(status.contains("aws-sm at"), "{status}");

    // The region is part of the approval and of the signature.
    h.config(&block("eu-west-1"));
    let before = sent();
    let err = h.fails(EXEC);
    assert!(err.contains("nokey config approve"), "{err}");
    assert_eq!(sent(), before);
    h.ok(&["config", "approve"]);
    let err = h.fails(EXEC);
    assert!(err.contains("nokey remote login"), "{err}");
    assert_eq!(
        sent(),
        before,
        "the key went to a block it was not stored for"
    );
    h.login(&[AWS_KEY_ID, AWS_SECRET_KEY, ""]);
    let err = h.fails(EXEC);
    assert!(err.contains("InvalidSignatureException"), "{err}");

    // A key the service refuses. Nothing printed so far shows a key.
    h.config(&block("us-east-1"));
    h.ok(&["config", "approve"]);
    h.login(&[AWS_KEY_ID, "fake-wrong-secret-key", "fake-session-token"]);
    let err = h.fails(&["list"]);
    assert!(err.contains("InvalidSignatureException"), "{err}");
    let printed = h.printed.lock().unwrap();
    for hidden in [
        AWS_SECRET_KEY,
        "fake-wrong-secret-key",
        "fake-session-token",
        "Signature=",
    ] {
        assert!(!printed.contains(hidden), "a command printed {hidden}");
    }
}

#[cfg(feature = "remote-vault")]
#[test]
fn login_refuses_an_undecodable_credential() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    *h.typed.lock().unwrap() = VecDeque::from(["caf\u{FFFD}".to_string()]);
    let err = h.fails(&["remote", "login"]);
    assert!(err.contains("UTF-8"), "{err}");
    assert!(
        !h.trust
            .has_item(nokey_core::remote::CREDENTIAL_KEY)
            .unwrap()
    );
}

#[cfg(feature = "remote-vault")]
#[test]
fn unapproved_then_approved_then_changed() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    assert_all_refused(&h, &fake, "nokey config approve");

    // A declined approval approves nothing.
    h.presence
        .lock()
        .unwrap()
        .push_back(Err(PresenceError::Cancelled));
    h.fails(&["config", "approve"]);
    assert_all_refused(&h, &fake, "nokey config approve");

    // The screen and the dialog both show the destination.
    let screen = h.ok(&["config", "approve"]).err;
    for line in [
        "remote.type: vault".to_string(),
        format!("remote.address: {}", fake.server.uri()),
        "remote.mount: secret".into(),
        "remote.prefix: nokey".into(),
        "remote.auth: token".into(),
        "approved until now: the local keyring".into(),
        "any program on this machine can take that port".into(),
    ] {
        assert!(screen.contains(&line), "{line}: {screen}");
    }
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert!(asked.contains(&fake.server.uri()), "{asked}");

    // Approved, but nothing to log in with yet.
    assert_all_refused(&h, &fake, "nokey remote login");
    let err = h.fails(&["remote", "login"]);
    assert!(err.contains("in a terminal"), "{err}");

    h.login(&[&fake.token]);
    let run = h.ok(EXEC);
    let want = BTreeMap::from([("GITHUB_TOKEN".to_string(), "remote-gh-value".to_string())]);
    assert_eq!(run.injected, [want]);
    assert!(
        h.ok(&["config", "approve"])
            .out
            .contains("already approved")
    );

    // Any changed field is refused, and the approved block still works after.
    let base = fake.block();
    let port = fake.server.address().port();
    for changed in [
        base.replace("vault\n", "openbao\n"),
        base.replace("127.0.0.1", "127.0.0.2"),
        base.replace(&port.to_string(), "1"),
        format!("{base}  namespace: team\n"),
        format!("{base}  mount: other\n"),
        format!("{base}  kv_version: 1\n"),
        format!("{base}  prefix: other\n"),
        format!("{base}  auth: approle\n"),
    ] {
        h.config(&changed);
        assert_all_refused(&h, &fake, "nokey config approve");
    }
    h.config("");
    assert_all_refused(&h, &fake, "nokey config approve");
    h.config(&format!("{base}  mount: secret\n"));
    h.ok(EXEC);

    // Approving the local keyring ends the remote approval as well.
    h.config("");
    h.ok(&["config", "approve"]);
    assert!(h.ok(&["list"]).out.contains("No secrets stored"));
    h.config(&base);
    assert_all_refused(&h, &fake, "nokey config approve");
}

#[cfg(feature = "remote-vault")]
#[test]
fn every_secret_command_works_on_the_server_and_leaks_no_credential() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    h.login(&[&fake.token]);

    assert!(h.ok(&["list"]).out.contains("GITHUB_TOKEN"));
    *h.typed.lock().unwrap() = VecDeque::from(["fake-new-value".to_string()]);
    h.ok(&["set", "NEW_KEY"]);
    h.ok(&["rename", "AWS_KEY", "AWS_KEY_2"]);
    h.ok(&["delete", "AWS_KEY_2"]);
    let env = h.dir.path().join("import.env");
    fs::write(&env, "IMPORTED=fake-imported-value\n").unwrap();
    h.ok(&["import", env.to_str().unwrap()]);
    let exported = h.ok(&["export", "--shell", "bash"]).out;
    assert!(exported.contains("fake-imported-value"), "{exported}");
    let backup = h.dir.path().join("b.enc");
    let backup = backup.to_str().unwrap();
    let out = h
        .ok(&["keychain", "backup", "--password-stdin", "--out", backup])
        .out;
    assert!(out.contains("Wrote 3 secret(s)"), "{out}");
    h.ok(&["delete", "NEW_KEY"]);
    h.ok(&["keychain", "restore", "--password-stdin", "--in", backup]);
    let status = h.ok(&["status", "--json"]).out;
    let status: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(status["secrets"], 3);
    assert!(status["remote"].as_str().unwrap().starts_with("vault at"));

    let names: Vec<String> = fake
        .vault
        .state
        .lock()
        .unwrap()
        .kv
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        names,
        ["nokey/GITHUB_TOKEN", "nokey/IMPORTED", "nokey/NEW_KEY"]
    );
    assert!(fake.requests().iter().all(|r| !r.contains("__nokey")));

    // A rejected credential: the server's answer is shown, the token is not.
    fake.vault.state.lock().unwrap().tokens.clear();
    let err = h.fails(EXEC);
    assert!(err.contains("token expired or revoked"), "{err}");
    let audit = h.ok(&["audit", "list", "--json"]).out;
    assert!(audit.contains("remote:login"), "{audit}");
    let cfg = nokey_core::config::load_from_dir(h.dir.path()).unwrap();
    let store = select_secrets(&cfg, None, KeyringStore::with_shared(h.trust.clone()));
    let debug = format!("{cfg:?} {store:?}");
    // The messages leave the text out: on a failure it holds the token.
    let printed = h.printed.lock().unwrap().contains(&fake.token);
    assert!(!printed, "a command printed the token");
    assert!(!debug.contains(&fake.token), "Debug shows the token");

    // Without the credential nothing is sent; replacing or removing asks.
    let asked = h.asked.lock().unwrap().len();
    h.login(&["fake-other-token"]);
    h.ok(&["remote", "logout"]);
    assert_eq!(h.asked.lock().unwrap().len(), asked + 2);
    assert_all_refused(&h, &fake, "nokey remote login");
}

#[cfg(feature = "remote-vault")]
#[test]
fn approle_credentials_log_in_at_the_approved_mount() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&format!("{}  auth: approle\n", fake.block()));
    h.login(&["fake-role-id", "fake-secret-id"]);
    assert!(fake.requests().is_empty());
    h.ok(&["config", "approve"]);
    assert_eq!(h.ok(EXEC).injected.len(), 1);
    assert_eq!(fake.requests()[0], "POST auth/approle/login");
    h.ok(&["audit", "list"]);
    let printed = h.printed.lock().unwrap();
    assert!(!printed.contains("fake-role-id") && !printed.contains("fake-secret-id"));
}

/// The defaults the approval records are the ones the provider has.
#[cfg(feature = "remote-vault")]
#[test]
fn approved_defaults_are_the_provider_defaults() {
    use nokey_provider::remote::vault::{Flavour, KvVersion, VaultKvConfig};

    let cfg =
        nokey_core::config::parse(b"remote:\n  type: vault\n  address: https://v.example.com\n")
            .unwrap();
    let dest = cfg.remote.unwrap().resolve().unwrap();
    let provider = VaultKvConfig::new(&dest.address, Flavour::Vault);
    assert_eq!(dest.mount, Some(provider.mount));
    assert_eq!(dest.prefix, provider.prefix);
    assert_eq!(dest.namespace, provider.server_namespace);
    assert_eq!((dest.kv_version, provider.kv), (Some(2), KvVersion::V2));
}

// ------------------------------------------------------------ review findings

/// A config that does not load also loses the name of the keyring that holds
/// the approval, so no keyring can be trusted to say there is none.
#[test]
fn a_config_that_does_not_load_never_uses_another_keyring() {
    for keyring in [
        "service_name: work\n",
        "keyring:\n  dedicated: true\n",
        "service_name: work\nkeyring:\n  dedicated: true\n",
    ] {
        let h = Harness::new();
        let fake = Fake::start();
        h.config(&format!("{keyring}not yaml: [\n"));
        assert_all_refused(&h, &fake, "nokey config validate");
        let err = h.fails(&["list"]);
        assert!(err.contains("failed to parse config file"), "{err}");
        for args in [
            &["keychain", "migrate", "--dry-run"][..],
            &["keychain", "prune-orphan"],
            &["remote", "logout"],
        ] {
            let err = h.fails(args);
            assert!(err.contains("nokey config validate"), "{args:?}: {err}");
        }
        for (name, provider) in &*h.keyrings.lock().unwrap() {
            let stored = provider.has_item("NEW_KEY").unwrap();
            assert!(!stored, "{keyring}: a secret went to {name:?}");
        }

        // What repairs the file works, and then so do secrets.
        let shown = h.fails(&["config", "validate"]);
        assert!(shown.contains("config.yaml"), "{shown}");
        h.ok(&["status"]);
        h.ok(&["auth", "status"]);
        h.config(keyring);
        h.ok(&["config", "validate"]);
        h.ok(&["list"]);
    }
}

/// Twenty-odd labels: a host whose real domain is far from its start.
#[cfg(feature = "remote-vault")]
fn long_host(labels: usize) -> String {
    format!("{}evil.example", "vault-corp.".repeat(labels))
}

#[cfg(feature = "remote-vault")]
#[test]
fn the_presence_dialog_shows_the_destination_whole_or_nothing_is_approved() {
    use nokey_provider::presence::cap_reason;

    let h = Harness::new();
    let loose = "auth:\n  session_ttl: 8h\n  auto_mint_token: true\n";
    let block = |host: &str, extra: &str| {
        format!("{loose}remote:\n  type: vault\n  address: https://{host}\n{extra}")
    };
    h.config(&block(
        &long_host(10),
        "  namespace: team\n  auth: approle\n",
    ));
    h.ok(&["config", "approve"]);
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert_eq!(cap_reason(&asked), asked, "the dialog cut its text");
    let start = format!(
        "keep secrets in vault at https://{}, namespace team",
        long_host(10)
    );
    assert!(asked.starts_with(&start), "{asked}");
    for part in ["approle auth at approle", "auth.session_ttl"] {
        assert!(asked.contains(part), "{part}: {asked}");
    }

    let approved = h.trust.get_internal(APPROVED_KEY).unwrap();
    let calls = h.asked.lock().unwrap().len();
    for (host, extra) in [
        (long_host(21), format!("  prefix: {}\n", "p".repeat(120))),
        (
            "v.example.com".into(),
            format!("  mount: {0}/{0}/{0}\n", "m".repeat(80)),
        ),
        (
            "v.example.com".into(),
            format!("  prefix: {0}/{0}/{0}\n", "p".repeat(80)),
        ),
        (
            "v.example.com".into(),
            format!("  namespace: {0}/{0}/{0}\n", "n".repeat(80)),
        ),
        (
            "v.example.com".into(),
            format!(
                "  auth: approle\n  auth_mount: {0}/{0}/{0}\n",
                "a".repeat(80)
            ),
        ),
    ] {
        // Longer than the dialog whatever else it says.
        let extra = format!(
            "{extra}{}",
            if extra.contains("  prefix") {
                format!("  mount: {}\n", "x".repeat(120))
            } else {
                format!("  prefix: {}\n", "x".repeat(120))
            }
        );
        h.config(&block(&host, &extra));
        let err = h.fails(&["config", "approve"]);
        assert!(err.contains("too long"), "{extra}: {err}");
    }
    assert_eq!(h.asked.lock().unwrap().len(), calls);
    assert_eq!(h.trust.get_internal(APPROVED_KEY).unwrap(), approved);
}

#[cfg(feature = "remote-vault")]
#[test]
fn a_credential_goes_only_to_the_server_it_was_stored_for() {
    let h = Harness::new();
    let (a, b) = (Fake::start(), Fake::start());
    h.config(&a.block());
    h.ok(&["config", "approve"]);
    h.login(&[&a.token]);
    h.ok(EXEC);

    h.config(&b.block());
    h.ok(&["config", "approve"]);
    assert_all_refused(&h, &b, "nokey remote login");
    h.login(&[&b.token]);
    h.ok(EXEC);
    assert!(!b.requests().is_empty());

    h.config(&a.block());
    h.ok(&["config", "approve"]);
    assert_all_refused(&h, &a, "nokey remote login");
}

/// A new private certificate authority.
#[cfg(feature = "remote-vault")]
struct TestCa {
    pem: String,
    sha256: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

#[cfg(feature = "remote-vault")]
impl TestCa {
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        Self {
            pem: cert.pem(),
            sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(cert.der())),
            issuer: rcgen::Issuer::new(params, key),
        }
    }

    /// Serves `fake` over TLS at the returned address, with a certificate
    /// from this authority.
    #[allow(deprecated)]
    fn serve(&self, fake: &Fake) -> String {
        use tokio_rustls::rustls::{self, pki_types::PrivateKeyDer};

        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("https://{}", listener.local_addr().unwrap());
        let upstream = *fake.server.address();
        fake.rt.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if let Ok(mut plain) = tokio::net::TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut tls, &mut plain).await;
                    }
                });
            }
        });
        address
    }
}

#[cfg(feature = "remote-vault")]
#[test]
fn a_server_with_a_private_ca_is_read_only_while_that_ca_is_approved() {
    let h = Harness::new();
    let fake = Fake::start();
    let (ca, other) = (TestCa::new(), TestCa::new());
    let address = ca.serve(&fake);
    let file = h.dir.path().join("ca.pem");
    let plain = format!("remote:\n  type: vault\n  address: {address}\n");
    let block = format!("{plain}  ca_cert: {file:?}\n");
    let approve_and_login = || {
        h.ok(&["config", "approve"]);
        h.login(&[&fake.token]);
    };

    // Without the setting the certificate chains to no public authority.
    h.config(&plain);
    approve_and_login();
    assert_all_refused(&h, &fake, "error sending request");

    fs::write(&file, &ca.pem).unwrap();
    h.config(&block);
    assert_all_refused(&h, &fake, "nokey config approve");
    let screen = h.ok(&["config", "approve"]).err;
    let line = format!("remote.ca_cert: SHA-256 {}", ca.sha256);
    assert!(screen.contains(&line), "{line}: {screen}");
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert!(asked.contains(&ca.sha256), "{asked}");
    h.login(&[&fake.token]);
    let want = BTreeMap::from([("GITHUB_TOKEN".to_string(), "remote-gh-value".to_string())]);
    assert_eq!(h.ok(EXEC).injected, [want]);

    // Another certificate in the approved file is refused before the server
    // is contacted, and approving it does not make the server's own chain.
    let before = fake.requests();
    fs::write(&file, &other.pem).unwrap();
    assert_all_refused(&h, &fake, "nokey config approve");
    approve_and_login();
    assert_all_refused(&h, &fake, "error sending request");
    assert_eq!(fake.requests(), before);

    // Nor does a server that another authority vouches for.
    let block = block.replace(&address, &other.serve(&fake));
    fs::write(&file, &ca.pem).unwrap();
    h.config(&block);
    approve_and_login();
    assert_all_refused(&h, &fake, "error sending request");
    assert_eq!(fake.requests(), before);
}

#[cfg(feature = "remote-vault")]
#[test]
fn audit_records_how_a_login_was_confirmed() {
    let h = Harness::new();
    h.config("remote:\n  type: vault\n  address: https://v.example.com\n");
    h.login(&["fake-first"]);
    h.login(&["fake-second"]);
    h.trust
        .set_internal(nokey_provider::store::PIN_HASH_KEY, "fake-hash")
        .unwrap();
    let no_dialog = || Err(PresenceError::Unavailable("headless".into()));
    h.presence.lock().unwrap().push_back(no_dialog());
    h.login(&["fake-third"]);
    h.presence.lock().unwrap().push_back(no_dialog());
    h.ok(&["remote", "logout"]);

    let audit = h.ok(&["audit", "list", "--json"]).out;
    let audit: serde_json::Value = serde_json::from_str(&audit).unwrap();
    let methods: Vec<(&str, &str)> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["operation"].as_str().unwrap(),
                e["auth_method"].as_str().unwrap(),
            )
        })
        .filter(|(op, _)| op.starts_with("remote:"))
        .collect();
    assert_eq!(
        methods,
        [
            ("remote:logout", "pin"),
            ("remote:login", "pin"),
            ("remote:login", "presence"),
            ("remote:login", "none"),
        ]
    );
}

/// Runs `f` on the local keyring, as it is without a `remote:` block.
#[cfg(feature = "remote-vault")]
fn local<T>(h: &Harness, f: impl AsyncFnOnce(&KeyringStore) -> T) -> T {
    let store = KeyringStore::with_shared(h.trust.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt.block_on(f(&store))
}

/// An approved, logged-in server, and three secrets in the local keyring:
/// `GITHUB_TOKEN` is on the server too, with another value.
#[cfg(feature = "remote-vault")]
fn push_setup() -> (Harness, Fake) {
    let h = Harness::new();
    let fake = Fake::start();
    local(&h, async |store| {
        for (name, value) in [
            ("GITHUB_TOKEN", "local-gh-value"),
            ("LOCAL_A", "local-a-value"),
            ("LOCAL_B", "local-b-value"),
        ] {
            store.set(name, value).await.unwrap();
        }
    });
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    h.login(&[&fake.token]);
    (h, fake)
}

#[cfg(feature = "remote-vault")]
fn writes(fake: &Fake) -> usize {
    let wrote = |r: &&String| r.starts_with("POST") || r.starts_with("PUT");
    fake.requests().iter().filter(wrote).count()
}

#[cfg(feature = "remote-vault")]
#[test]
fn push_copies_new_names_keeps_local_copies_and_sends_no_trust_item() {
    let (h, fake) = push_setup();
    h.trust
        .set_internal(nokey_provider::store::PIN_HASH_KEY, "fake-pin-hash-value")
        .unwrap();

    let dry = h.ok(&["remote", "push", "--dry-run"]);
    assert!(dry.out.contains("Would copy 2 secret(s)"), "{}", dry.out);
    assert_eq!(writes(&fake), 0);
    let asked = h.asked.lock().unwrap().len();

    let run = h.ok(&["remote", "push"]);
    assert!(run.out.contains("Copied 2 secret(s)"), "{}", run.out);
    assert!(run.out.contains("left as they are"), "{}", run.out);
    assert!(
        run.out.contains("still in the local keyring"),
        "{}",
        run.out
    );
    assert_eq!(fake.value("LOCAL_A").as_deref(), Some("local-a-value"));
    assert_eq!(fake.value("LOCAL_B").as_deref(), Some("local-b-value"));
    assert_eq!(
        fake.value("GITHUB_TOKEN").as_deref(),
        Some("remote-gh-value")
    );
    assert_eq!(writes(&fake), 2);

    // One confirmation, naming the server, the count and the names.
    let reasons = h.asked.lock().unwrap()[asked..].to_vec();
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    for want in [
        fake.server.uri().as_str(),
        "copy 2 secret(s)",
        "LOCAL_A, LOCAL_B",
    ] {
        assert!(reasons[0].contains(want), "{want}: {}", reasons[0]);
    }

    let kept = local(&h, async |store| store.list().await.unwrap());
    assert_eq!(kept, ["GITHUB_TOKEN", "LOCAL_A", "LOCAL_B"]);

    // Every trust item is still local, and none of them reached the server:
    // not its name, and not its value. The token goes in a header only.
    let sent = fake.sent();
    assert!(sent.contains("local-a-value"), "{sent}");
    assert!(!sent.contains("__nokey"), "{sent}");
    assert!(!sent.contains(&fake.token), "{sent}");
    let items = local(&h, async |store| store.all_keys().await.unwrap());
    let items: Vec<&String> = items.iter().filter(|k| k.starts_with("__nokey")).collect();
    for key in [
        nokey_provider::store::PIN_HASH_KEY,
        RECORD_KEY,
        APPROVED_KEY,
        nokey_core::remote::CREDENTIAL_KEY,
        nokey_core::audit::AUDIT_ENCRYPTION_KEY_KEY,
    ] {
        assert!(items.iter().any(|k| *k == key), "{key}: {items:?}");
    }
    for key in items {
        let value = h.trust.get_internal_bytes(key).unwrap();
        let value = String::from_utf8_lossy(&value);
        // A one-byte marker would match by chance.
        assert!(value.len() < 8 || !sent.contains(&*value), "{key} was sent");
    }

    let audit = h.ok(&["audit", "list", "--json"]).out;
    let audit: serde_json::Value = serde_json::from_str(&audit).unwrap();
    let entry = &audit.as_array().unwrap()[0];
    assert_eq!(entry["operation"], "remote:push");
    assert_eq!(entry["auth_method"], "presence");
    assert_eq!(entry["success"], true);
    assert_eq!(
        entry["secret_names"],
        serde_json::json!(["LOCAL_A", "LOCAL_B"])
    );

    // A second run has nothing left to copy and asks for nothing.
    let asked = h.asked.lock().unwrap().len();
    h.ok(&["remote", "push"]);
    assert_eq!(h.asked.lock().unwrap().len(), asked);
    assert_eq!(writes(&fake), 2);
}

#[cfg(feature = "remote-vault")]
#[test]
fn push_replaces_a_name_on_the_server_only_when_told_to() {
    let (h, fake) = push_setup();
    let run = h.ok(&["remote", "push", "GITHUB_TOKEN"]);
    assert!(run.out.contains("Nothing to copy"), "{}", run.out);
    assert_eq!(writes(&fake), 0);
    assert_eq!(
        fake.value("GITHUB_TOKEN").as_deref(),
        Some("remote-gh-value")
    );

    h.ok(&["remote", "push", "GITHUB_TOKEN", "--replace"]);
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert!(
        asked.contains("replacing 1 that the server already has"),
        "{asked}"
    );
    assert_eq!(
        fake.value("GITHUB_TOKEN").as_deref(),
        Some("local-gh-value")
    );
    assert_eq!(fake.value("LOCAL_A"), None);

    let err = h.fails(&["remote", "push", "NO_SUCH"]);
    assert!(err.contains("in the local keyring"), "{err}");
}

#[cfg(feature = "remote-vault")]
#[test]
fn a_refused_push_sends_no_secret_and_is_logged_as_denied() {
    let (h, fake) = push_setup();
    h.presence
        .lock()
        .unwrap()
        .push_back(Err(PresenceError::Cancelled));
    h.fails(&["remote", "push", "--replace", "--remove-local"]);
    assert_eq!(writes(&fake), 0);
    assert!(!fake.sent().contains("local-"));
    assert_eq!(
        local(&h, async |store| store.list().await.unwrap()).len(),
        3
    );

    let audit = h.ok(&["audit", "list", "--json"]).out;
    let audit: serde_json::Value = serde_json::from_str(&audit).unwrap();
    let entry = &audit.as_array().unwrap()[0];
    assert_eq!(entry["operation"], "remote:push:approval_denied");
    assert_eq!(entry["success"], false);
    assert_eq!(entry["flag"], "approval_refused");
}

#[cfg(feature = "remote-vault")]
#[test]
fn push_removes_a_local_copy_only_after_the_server_has_it() {
    let (h, fake) = push_setup();

    // The server fails every write: nothing is removed.
    fake.vault.state.lock().unwrap().fault =
        support::Fault::Status(500, r#"{"errors":["fake outage"]}"#.to_string());
    let run = h.run(&["remote", "push", "LOCAL_A", "--remove-local"]);
    assert_ne!(run.code, 0, "{}", run.out);
    assert_eq!(
        local(&h, async |store| store.list().await.unwrap()).len(),
        3
    );

    fake.vault.state.lock().unwrap().fault = support::Fault::None;
    let run = h.ok(&["remote", "push", "--remove-local"]);
    assert!(run.out.contains("Removed 2 local copies"), "{}", run.out);
    let asked = h.asked.lock().unwrap().last().unwrap().clone();
    assert!(asked.contains("remove the local copies"), "{asked}");
    assert_eq!(fake.value("LOCAL_A").as_deref(), Some("local-a-value"));
    // The skipped name keeps its local copy: the server has another value.
    let kept = local(&h, async |store| store.list().await.unwrap());
    assert_eq!(kept, ["GITHUB_TOKEN"]);
}

/// Makes the server answer matching `GET` requests with `body`, ahead of the
/// fake.
#[cfg(feature = "remote-vault")]
fn answer(fake: &Fake, matcher: impl wiremock::Match + 'static, body: serde_json::Value) {
    let mock = wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(matcher)
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(body))
        .with_priority(1);
    fake.rt.block_on(mock.mount(&fake.server));
}

/// The listing does not show `LOCAL_A`, but the server has it by the time of
/// the write: someone created it in between.
#[cfg(feature = "remote-vault")]
#[test]
fn push_does_not_overwrite_a_name_created_after_the_listing() {
    let (h, fake) = push_setup();
    fake.vault.state.lock().unwrap().kv.insert(
        "nokey/LOCAL_A".to_string(),
        vec![Some(serde_json::json!({ "value": "racer-value" }))],
    );
    answer(
        &fake,
        wiremock::matchers::query_param("list", "true"),
        serde_json::json!({"data": {"keys": ["GITHUB_TOKEN"]}}),
    );

    let run = h.ok(&["remote", "push", "LOCAL_A", "--remove-local"]);
    assert!(run.err.contains("appeared on the server"), "{}", run.err);
    assert!(run.out.contains("Copied 0 secret(s)"), "{}", run.out);
    assert_eq!(fake.value("LOCAL_A").as_deref(), Some("racer-value"));
    assert_eq!(
        local(&h, async |store| store.list().await.unwrap()).len(),
        3
    );
}

#[cfg(feature = "remote-vault")]
#[test]
fn push_keeps_the_local_copy_when_the_server_returns_another_value() {
    let (h, fake) = push_setup();
    answer(
        &fake,
        wiremock::matchers::path("/v1/secret/data/nokey/LOCAL_A"),
        serde_json::json!({"data": {"data": {"value": "other"}, "metadata": {"version": 1}}}),
    );

    let run = h.run(&["remote", "push", "LOCAL_A", "--remove-local"]);
    assert_ne!(run.code, 0, "{}", run.out);
    assert!(run.err.contains("the local copy was kept"), "{}", run.err);
    assert!(run.out.contains("Removed 0 local copies"), "{}", run.out);
    assert_eq!(
        local(&h, async |store| store.list().await.unwrap()).len(),
        3
    );
}

#[cfg(feature = "remote-vault")]
#[test]
fn push_goes_only_to_an_approved_server() {
    let (h, fake) = push_setup();
    let before = fake.requests();
    h.config(&format!("{}  prefix: other\n", fake.block()));
    for args in [&["remote", "push"][..], &["remote", "push", "--dry-run"]] {
        let err = h.fails(args);
        assert!(err.contains("nokey config approve"), "{err}");
    }
    h.config("");
    let err = h.fails(&["remote", "push"]);
    assert!(err.contains("no remote: block"), "{err}");
    assert_eq!(fake.requests(), before);
}

#[cfg(feature = "remote-vault")]
#[test]
fn a_refused_login_or_logout_is_audited() {
    let h = Harness::new();
    h.config("remote:\n  type: vault\n  address: https://v.example.com\n");
    h.login(&["fake-first"]);
    // Typed input is what makes the harness a terminal.
    h.typed.lock().unwrap().push_back("fake-second".into());
    for verb in ["login", "logout"] {
        h.presence
            .lock()
            .unwrap()
            .push_back(Err(PresenceError::Cancelled));
        assert_ne!(h.run(&["remote", verb]).code, 0, "{verb}");
    }
    assert_eq!(
        h.typed.lock().unwrap().len(),
        1,
        "refused before the prompt"
    );
    let audit = h.ok(&["audit", "list", "--flagged", "--json"]).out;
    let audit: serde_json::Value = serde_json::from_str(&audit).unwrap();
    let ops: Vec<&str> = audit
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["operation"].as_str().unwrap())
        .collect();
    assert_eq!(
        ops,
        [
            "remote:logout:approval_denied",
            "remote:login:approval_denied"
        ]
    );
}

#[cfg(feature = "remote-vault")]
#[test]
fn the_approve_screen_shows_the_previous_server_like_the_new_one() {
    let h = Harness::new();
    h.config("remote:\n  type: vault\n  address: https://old.example.com\n");
    h.ok(&["config", "approve"]);
    h.config("remote:\n  type: openbao\n  address: https://new.example.com\n");
    let screen = h.ok(&["config", "approve"]).err;
    let old = "approved until now: vault at https://old.example.com, mount secret (KV v2), prefix nokey, token auth\n";
    assert!(screen.contains(old), "{screen}");

    // A record this version cannot read is said to be one, never printed.
    for record in [
        "not json \u{1b}[2K",
        r#"{"type":"vault","address":"https://a\u001b[2K","namespace":null,"mount":"m","kv_version":2,"prefix":"p","auth":"token"}"#,
    ] {
        h.trust.set_internal(APPROVED_KEY, record).unwrap();
        let screen = h.ok(&["config", "approve"]).err;
        assert!(screen.contains("approved until now: a server"), "{screen}");
        assert!(!screen.contains('\u{1b}'), "{screen}");
    }
}

/// A trust store that cannot answer for one key.
struct Unreadable {
    inner: Arc<MemoryProvider>,
    key: &'static str,
}

impl InternalKvStore for Unreadable {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.inner.delete_internal(key)
    }
    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        if key == self.key {
            return Err(StoreError::Backend("keyring is locked".into()));
        }
        self.inner.get_internal_bytes(key)
    }
    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.inner.set_internal_bytes(key, value)
    }
}

impl LocalTrustStore for Unreadable {
    fn backend_name(&self) -> &'static str {
        "unreadable"
    }
}

/// The names `list` returns when the approval record cannot be read.
fn list_with_unreadable_approval(h: &Harness) -> Result<Vec<String>, String> {
    let trust = Unreadable {
        inner: h.trust.clone(),
        key: APPROVED_KEY,
    };
    let cfg = nokey_core::config::load_from_dir(h.dir.path()).unwrap();
    let local = KeyringStore::new(h.trust.clone(), Arc::new(trust));
    let store = select_secrets(&cfg, None, local);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(store.list())
        .map_err(|e| e.to_string())
}

/// "Cannot tell whether a server is approved" is not "none is".
#[test]
fn an_approval_that_cannot_be_checked_refuses_the_local_keyring() {
    let h = Harness::new();
    h.config("");
    h.ok(&["list"]);
    let err = list_with_unreadable_approval(&h).unwrap_err();
    assert!(err.contains("cannot check whether"), "{err}");
    assert!(err.contains("keyring is locked"), "{err}");
}

/// Everything else is in place, so only the check stops the request.
#[cfg(feature = "remote-vault")]
#[test]
fn an_approval_that_cannot_be_read_does_not_approve() {
    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    h.login(&[&fake.token]);
    h.ok(&["list"]);
    let before = fake.requests();
    let err = list_with_unreadable_approval(&h).unwrap_err();
    assert!(
        err.contains("cannot read the approved remote server"),
        "{err}"
    );
    assert_eq!(fake.requests(), before);
}

#[cfg(feature = "remote-vault")]
#[test]
fn proxy_start_reads_its_secrets_from_the_approved_server() {
    use nokey_cli::app::AppContext;
    use nokey_cli::commands::proxy::{ProxyStartArgs, run_start_with_shutdown};

    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    h.login(&[&fake.token]);

    let (stdout, stderr) = (SharedBuf::default(), SharedBuf::default());
    let mut deps = h.deps(&stdout, &stderr);
    let app = AppContext::load(None, &mut deps).unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    stop.send(()).unwrap();
    let args = ProxyStartArgs {
        addr: "127.0.0.1:0".to_string(),
    };
    run_start_with_shutdown(&app, &args, &mut deps, Some(stopped)).unwrap();
    let out = stdout.take();
    assert!(out.contains("1 rule(s) covering 1 secret(s)"), "{out}");
    assert!(!out.contains("remote-gh-value"), "{out}");
    let reads: Vec<String> = fake
        .requests()
        .into_iter()
        .filter(|r| r.contains("/data/"))
        .collect();
    assert_eq!(reads, ["GET secret/data/nokey/GITHUB_TOKEN"]);
}

#[cfg(feature = "remote-vault")]
#[test]
fn mcp_tools_use_the_approved_server() {
    use nokey_cli::commands::mcp::{KeyringOpenerFn, build_handler};

    let h = Harness::new();
    let fake = Fake::start();
    h.config(&fake.block());
    h.ok(&["config", "approve"]);
    h.login(&[&fake.token]);

    let cfg = nokey_core::config::load_from_dir(h.dir.path()).unwrap();
    let (trust, opened) = (h.trust.clone(), cfg.clone());
    let opener: KeyringOpenerFn = Arc::new(move || {
        let local = KeyringStore::with_shared(trust.clone());
        Ok(select_secrets(&opened, None, local))
    });
    let handler = build_handler(
        cfg,
        h.dir.path().to_path_buf(),
        Arc::default(),
        opener,
        Arc::new(|_| Box::pin(async { Ok(()) })),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let shown = |result| serde_json::to_string(&result).unwrap();
    let listed = shown(rt.block_on(handler.handle_list_secrets()));
    assert!(listed.contains("GITHUB_TOKEN"), "{listed}");

    #[cfg(unix)]
    {
        let args = serde_json::json!({
            "command": "printenv",
            "args": ["GITHUB_TOKEN"],
            "only": "GITHUB_TOKEN",
        });
        let ran = shown(rt.block_on(handler.handle_exec(
            tokio_util::sync::CancellationToken::new(),
            Arc::new(nokey_mcp::approval::NoSessionRequester),
            args.as_object().unwrap(),
        )));
        assert!(ran.contains("[REDACTED:GITHUB_TOKEN]"), "{ran}");
        assert!(!ran.contains("remote-gh-value"), "{ran}");
    }

    // Each call reads the approval again, so revoking it takes effect.
    h.trust.delete_internal(APPROVED_KEY).unwrap();
    let before = fake.requests();
    let refused = shown(rt.block_on(handler.handle_list_secrets()));
    assert!(refused.contains("nokey config approve"), "{refused}");
    assert_eq!(fake.requests(), before);
}

// --------------------------------------------------------------- live servers

#[cfg(feature = "remote-vault")]
mod live {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::*;

    const READ_NOKEY: &str = r#"
path "secret/data/nokey/*"     { capabilities = ["read"] }
path "secret/metadata/nokey/*" { capabilities = ["list"] }
path "secret/metadata/nokey"   { capabilities = ["list"] }
"#;

    fn post(server: &support::DevServer, path: &str, body: &Value) -> Value {
        let (status, reply) = server.root("POST", path, Some(&body.to_string()));
        assert!(status == 200 || status == 204, "{path}: {status} {reply}");
        serde_json::from_str(&reply).unwrap_or_default()
    }

    #[test]
    fn exec_reads_remote_secrets_and_keeps_trust_anchors_local() {
        for (binary, kind) in [("bao", "openbao"), ("vault", "vault")] {
            let Some(server) = support::dev_server(binary, true) else {
                continue;
            };
            for (name, value) in [
                ("GITHUB_TOKEN", "remote-gh-value"),
                ("AWS_KEY", "remote-aws-value"),
                ("UNUSED", "remote-unused"),
            ] {
                let path = format!("/v1/secret/data/nokey/{name}");
                post(&server, &path, &json!({ "data": { "value": value } }));
            }
            // A credential that can read and list under `secret/*/nokey` only.
            post(
                &server,
                "/v1/sys/policies/acl/nokey-read",
                &json!({ "policy": READ_NOKEY }),
            );
            let made = post(
                &server,
                "/v1/auth/token/create",
                &json!({ "policies": ["nokey-read"], "ttl": "1h" }),
            );
            let token = made["auth"]["client_token"].as_str().unwrap().to_string();
            post(
                &server,
                "/v1/sys/auth/approle",
                &json!({ "type": "approle" }),
            );
            post(
                &server,
                "/v1/auth/approle/role/nokey",
                &json!({ "token_policies": ["nokey-read"] }),
            );
            let (_, role) = server.root("GET", "/v1/auth/approle/role/nokey/role-id", None);
            let role: Value = serde_json::from_str(&role).unwrap();
            let role_id = role["data"]["role_id"].as_str().unwrap().to_string();
            let secret = post(&server, "/v1/auth/approle/role/nokey/secret-id", &json!({}));
            let secret_id = secret["data"]["secret_id"].as_str().unwrap().to_string();

            let h = Harness::new();
            let block = format!("remote:\n  type: {kind}\n  address: {}\n", server.addr);
            h.config(&block);
            let before = server.audited_paths().len();
            let err = h.fails(EXEC);
            assert!(err.contains("nokey config approve"), "{binary}: {err}");
            assert_eq!(server.audited_paths().len(), before, "{binary}");

            h.ok(&["config", "approve"]);
            h.login(&[&token]);
            // Allowed: the one referenced secret reaches the command.
            let want = [BTreeMap::from([(
                "GITHUB_TOKEN".to_string(),
                "remote-gh-value".to_string(),
            )])];
            assert_eq!(h.ok(EXEC).injected, want, "{binary}");

            // Denied by policies.yaml exactly as with a local backend.
            let err = h.fails(&["exec", "--yes", "--only", "AWS_KEY", "--", "printenv"]);
            assert!(!err.contains("remote-aws-value"), "{binary}: {err}");

            // The trust anchors were written during this test. None of them
            // went to the server.
            let seen = server.audited_paths()[before..].to_vec();
            assert!(h.trust.has_item(RECORD_KEY).unwrap(), "{binary}");
            assert!(
                seen.iter().all(|p| !p.contains("__nokey")),
                "{binary}: a trust anchor reached the server: {seen:?}"
            );
            let log = fs::read_to_string(server.audit_log.as_ref().unwrap()).unwrap_or_default();
            assert!(!log.contains("__nokey"), "{binary}");
            // The server saw the two referenced secrets and never the third.
            let secret_reads: BTreeSet<&str> = seen
                .iter()
                .filter(|p| p.starts_with("secret/data/"))
                .map(String::as_str)
                .collect();
            assert_eq!(
                secret_reads,
                BTreeSet::from([
                    "secret/data/nokey/GITHUB_TOKEN",
                    "secret/data/nokey/AWS_KEY"
                ]),
                "{binary}"
            );

            // AppRole is another destination: approve it, then it works.
            h.config(&format!("{block}  auth: approle\n"));
            assert!(h.fails(EXEC).contains("nokey config approve"), "{binary}");
            h.login(&[&role_id, &secret_id]);
            h.ok(&["config", "approve"]);
            assert_eq!(h.ok(EXEC).injected, want, "{binary}");

            h.ok(&["audit", "list"]);
            let printed = h.printed.lock().unwrap();
            for credential in [&token, &role_id, &secret_id] {
                assert!(!printed.contains(credential), "{binary}");
            }
        }
    }
}

// ---------------------------------------- the binary and its `open_keyring`

fn config_home(home: &Path) -> PathBuf {
    let dir = if cfg!(windows) {
        home.join("AppData").join("nokey")
    } else {
        home.join(".config").join("nokey")
    };
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn binary(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nokey"));
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("APPDATA", home.join("AppData"))
        .env_remove("NOKEY_BACKEND")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

/// What this build says about a remote block nobody approved.
const REFUSED: &str = if cfg!(feature = "remote-vault") {
    "nokey config approve"
} else {
    "not built with remote servers"
};

/// `--backend` and `NOKEY_BACKEND` pick another local keyring. It holds no
/// approval, so neither gets past the check.
#[test]
fn choosing_another_backend_does_not_skip_the_approval() {
    let home = tempfile::tempdir().unwrap();
    let fake = Fake::start();
    fs::write(config_home(home.path()).join("config.yaml"), fake.block()).unwrap();
    for args in [&["list"][..], EXEC] {
        let by_env = binary(home.path())
            .env("NOKEY_BACKEND", "memory")
            .args(args)
            .output()
            .unwrap();
        let by_flag = binary(home.path())
            .args(["--backend", "memory"])
            .args(args)
            .output()
            .unwrap();
        for out in [by_env, by_flag] {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{err}");
            assert!(err.contains(REFUSED), "{err}");
        }
    }
    assert!(fake.requests().is_empty());
}

/// `keyring.dedicated` names a local keychain like any other config does; only
/// the `keychain` commands may ask for one and skip the server.
#[test]
fn a_dedicated_keychain_does_not_skip_the_approval() {
    let home = tempfile::tempdir().unwrap();
    let fake = Fake::start();
    let config = format!("keyring:\n  dedicated: true\n{}", fake.block());
    fs::write(config_home(home.path()).join("config.yaml"), config).unwrap();
    let out = binary(home.path())
        .args(["--backend", "memory", "list"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(REFUSED), "{err}");
    assert!(fake.requests().is_empty());
}

#[test]
fn mcp_tools_refuse_an_unapproved_server() {
    let home = tempfile::tempdir().unwrap();
    let fake = Fake::start();
    fs::write(config_home(home.path()).join("config.yaml"), fake.block()).unwrap();
    let mut child = binary(home.path())
        .args(["--backend", "memory", "mcp", "serve"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = io::BufRead::lines(io::BufReader::new(child.stdout.take().unwrap()));
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","clientInfo":{{"name":"t","version":"0"}},"capabilities":{{}}}}}}"#).unwrap();
    lines.next().unwrap().unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .unwrap();
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"list_secrets","arguments":{{}}}}}}"#).unwrap();
    let reply = lines.next().unwrap().unwrap();
    assert!(reply.contains(REFUSED), "{reply}");
    drop(stdin);
    child.wait().unwrap();
    assert!(fake.requests().is_empty());
}

/// The success path of the real `open_keyring`: the `file` keyring holds the
/// approval and the credential, and its password is typed at a terminal.
#[cfg(all(unix, feature = "remote-vault"))]
#[test]
fn binary_reads_the_approved_server_with_a_file_keyring() {
    use std::io::Read as _;

    use nokey_core::remote;
    use nokey_provider::file::{FileProvider, StaticPasswordPrompt};
    use portable_pty::{CommandBuilder, PtySize, native_pty_system};

    let home = tempfile::tempdir().unwrap();
    let fake = Fake::start();
    let dir = config_home(home.path());
    fs::write(dir.join("config.yaml"), fake.block()).unwrap();
    fs::write(dir.join("policies.yaml"), POLICY).unwrap();
    let password = format!(
        "keyring-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let keyring = FileProvider::new(
        dir.join("keyring"),
        Arc::new(StaticPasswordPrompt::new(password.as_str())),
    );
    let dest = nokey_core::config::load_from_dir(&dir)
        .unwrap()
        .remote
        .unwrap()
        .resolve()
        .unwrap();
    remote::approve(&keyring, Some(&dest)).unwrap();
    let token = remote::Credential::Token(Zeroizing::new(fake.token.clone()));
    remote::store_credential(&keyring, &dest, &token).unwrap();
    approval::store(
        &keyring,
        &policy::digest(POLICY.as_bytes()),
        chrono::Utc::now(),
    )
    .unwrap();

    let pty = native_pty_system().openpty(PtySize::default()).unwrap();
    let mut cmd = CommandBuilder::new(env!("CARGO_BIN_EXE_nokey"));
    cmd.args(["--backend", "file"]);
    cmd.args(EXEC);
    cmd.arg("GITHUB_TOKEN");
    cmd.env("HOME", home.path());
    let mut child = pty.slave.spawn_command(cmd).unwrap();
    drop(pty.slave);
    let mut reader = pty.master.try_clone_reader().unwrap();
    // The terminal keeps the line until the password prompt reads it.
    let mut writer = pty.master.take_writer().unwrap();
    let mut shown = String::new();
    let mut buf = [0u8; 1024];
    let mut answered = false;
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        shown.push_str(&String::from_utf8_lossy(&buf[..n]));
        if !answered && shown.contains("password") && shown.ends_with(": ") {
            writer
                .write_all(format!("{password}\n").as_bytes())
                .unwrap();
            answered = true;
        }
    }
    let status = child.wait().unwrap();
    let leaked = shown.contains(&fake.token);
    assert!(!leaked, "the terminal shows the token");
    assert!(status.success(), "{shown}");
    assert!(shown.contains("remote-gh-value"), "{shown}");
}
