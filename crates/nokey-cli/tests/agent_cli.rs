//! Enrolling, approving, serving and stopping agents, driven in-process with a
//! keyring in memory.
#![cfg(target_os = "linux")]

use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::Parser as _;
use nokey_agent::auth::Proof;
use nokey_agent::key::AgentKey;
use nokey_agent::shim::Shim;
use nokey_cli::app::AppContext;
use nokey_cli::commands::broker::{BrokerArgs, run_with_shutdown};
use nokey_cli::{Cli, KeyringHandle, RuntimeDeps, run_cli_args};
use nokey_core::agent::{KeyAlg, deny};
use nokey_core::approval::{self, Approval};
use nokey_core::auth::hash_pin_argon2id;
use nokey_core::policy;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use tempfile::TempDir;

const SECRET: &str = "ghp_0123456789abcdefABCDEF";

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Buf {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

impl Write for Buf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct World {
    dir: TempDir,
    provider: Arc<MemoryProvider>,
    rt: tokio::runtime::Runtime,
    /// What the person was asked.
    asked: Arc<Mutex<Vec<String>>>,
    /// How many more questions the person says yes to.
    yes: Arc<Mutex<usize>>,
    out: Buf,
    err: Buf,
}

impl World {
    fn new() -> Self {
        let w = Self {
            dir: TempDir::new().unwrap(),
            provider: Arc::default(),
            rt: tokio::runtime::Runtime::new().unwrap(),
            asked: Arc::default(),
            yes: Arc::new(Mutex::new(usize::MAX)),
            out: Buf::default(),
            err: Buf::default(),
        };
        std::fs::write(w.path("config.yaml"), "audit:\n  enabled: true\n").unwrap();
        w.store()
            .set_pin_hash(&hash_pin_argon2id("1234").unwrap())
            .unwrap();
        w.secret("TOKEN", SECRET);
        w
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn store(&self) -> KeyringStore {
        KeyringStore::new(self.provider.clone(), self.provider.clone())
    }

    fn secret(&self, name: &str, value: &str) {
        self.rt.block_on(self.store().set(name, value)).unwrap();
    }

    fn deps(&self) -> RuntimeDeps {
        let mut deps = RuntimeDeps::production();
        let provider = self.provider.clone();
        deps.config_dir = Some(self.dir.path().to_path_buf());
        deps.env_backend = Some(None);
        deps.open_keyring = Box::new(move |_, _| {
            let store = KeyringStore::new(provider.clone(), provider.clone());
            Ok((store, KeyringHandle::noop()))
        });
        let (asked, yes) = (self.asked.clone(), self.yes.clone());
        deps.presence_confirm = Box::new(move |reason| {
            asked.lock().unwrap().push(reason.to_string());
            let mut yes = yes.lock().unwrap();
            if *yes == 0 {
                return Err(PresenceError::Cancelled);
            }
            *yes -= 1;
            Ok(())
        });
        deps.read_stdin_all = Box::new(|| Ok(SECRET.to_string().into()));
        deps.is_stdin_tty = Box::new(|| false);
        deps.read_stdin_line = Box::new(|| Ok("backup-password\n".into()));
        deps.stdout = Box::new(self.out.clone());
        deps.stderr = Box::new(self.err.clone());
        deps
    }

    /// Runs nokey and returns its exit code, output and the questions asked.
    fn run(&self, args: &[&str]) -> (i32, String, Vec<String>) {
        self.asked.lock().unwrap().clear();
        let args = std::iter::once("nokey").chain(args.iter().copied());
        let code = run_cli_args(args, &mut self.deps());
        let text = self.out.take() + &self.err.take();
        (code, text, self.asked.lock().unwrap().clone())
    }

    fn keygen(&self, id: &str) -> String {
        let key = AgentKey::generate(KeyAlg::ES256, &self.path(&format!("{id}.pem"))).unwrap();
        format!("ES256:{}", key.thumbprint())
    }

    fn enroll(&self, id: &str, more: &[&str]) -> (i32, String, Vec<String>) {
        let key = self.keygen(id);
        let mut args = vec![
            "agent",
            "enroll",
            id,
            "--key",
            &key,
            "--host",
            "localhost",
            "--header",
            "Authorization: Bearer $TOKEN",
            "--sponsor",
            "alice",
        ];
        args.extend(more);
        self.run(&args)
    }

    fn policy(&self) -> String {
        std::fs::read_to_string(self.path("policies.yaml")).unwrap_or_default()
    }

    fn approved(&self) -> bool {
        let digest = policy::digest(self.policy().as_bytes());
        matches!(approval::load(&self.store()).unwrap(), Approval::Approved(rec) if rec.digest == digest)
    }
}

#[test]
fn enrolling_shows_asks_writes_and_approves() {
    let w = World::new();
    let (code, text, asked) = w.enroll("one", &["--method", "GET", "--path", "/api/"]);
    assert_eq!(code, 0, "{text}");
    assert!(w.approved());
    // The policy is new, so the agent and the rest of it are confirmed.
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(asked[0].contains("the agent one use TOKEN at localhost"));
    assert!(asked[1].contains("and 1 agent (one)"), "{asked:?}");
    for part in [
        "may USE TOKEN at localhost, GET under /api/",
        "sponsor \"alice\"",
        "Every program running as you",
        "/agents/one:/run/nokey:ro",
    ] {
        assert!(text.contains(part), "no {part:?} in {text}");
    }

    // A second one is all that changes, so only it is confirmed.
    let (code, text, asked) = w.enroll("two", &[]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(w.approved());

    // A change to another rule is confirmed too.
    let more = w.policy().replace("approval: always", "approval: never");
    std::fs::write(w.path("policies.yaml"), more + "# x\n").unwrap();
    let (code, _, asked) = w.run(&["policy", "approve"]);
    assert_eq!((code, asked.len()), (0, 1), "{asked:?}");
    assert!(asked[0].contains("(1 never asking you)"), "{asked:?}");

    let (code, text, _) = w.run(&["agent", "list"]);
    assert_eq!(code, 0);
    assert!(text.contains("two   key ES256") && text.contains("Last use: never"));
    let (_, text, _) = w.run(&["agent", "list", "--json"]);
    let listed: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2);
    assert_eq!(listed[0]["revoked"], false);
}

#[test]
fn a_refusal_changes_nothing() {
    let w = World::new();
    *w.yes.lock().unwrap() = 1;
    let (code, _, asked) = w.enroll("one", &[]);
    assert_eq!((code, asked.len()), (1, 2));
    assert!(!w.path("policies.yaml").exists());
    assert_eq!(approval::load(&w.store()).unwrap(), Approval::None);
}

#[test]
fn a_changed_agent_is_confirmed_even_while_revoked() {
    let w = World::new();
    w.enroll("one", &["--path", "/api/"]);
    w.run(&["agent", "revoke", "one"]);
    let wider = w.policy().replace("\"/api/\"", "\"/\"");
    std::fs::write(w.path("policies.yaml"), wider).unwrap();
    let (code, text, _) = w.run(&["agent", "unrevoke", "one"]);
    assert_eq!(code, 1, "{text}");
    let (code, text, asked) = w.run(&["policy", "approve"]);
    assert_eq!((code, asked.len()), (0, 1), "{text}");
    assert!(
        text.contains("REVOKED") && text.contains("under /"),
        "{text}"
    );

    let (_, text, _) = w.run(&["agent", "list"]);
    assert!(text.contains("REVOKED"), "{text}");
    *w.yes.lock().unwrap() = 0;
    assert_eq!(w.run(&["agent", "unrevoke", "one"]).0, 1);
    *w.yes.lock().unwrap() = 1;
    let (code, text, asked) = w.run(&["agent", "unrevoke", "one"]);
    assert_eq!((code, asked.len()), (0, 1), "{text}");
    assert!(deny::load_revoked(w.dir.path()).unwrap().is_empty());
}

#[test]
fn what_must_not_be_granted_is_refused() {
    let w = World::new();
    w.secret("SHORT", "tooshort");
    w.secret("SPACE", &format!("{SECRET} "));
    for (more, why) in [
        (
            vec!["--header", "X-A: $MISSING"],
            "MISSING, which is not stored",
        ),
        (vec!["--header", "X-A: $SHORT"], "shorter than 16"),
        (
            vec!["--header", "X-A: $SPACE"],
            "begins or ends with a space",
        ),
        (vec!["--header", "X-A: fixed"], "must refer to a secret"),
        (vec!["--header", "Host: $TOKEN"], "set by nokey"),
        (vec!["--days", "91"], "--days must be 1 to 90"),
        (vec!["--method", "TRACE"], "never allowed"),
        (vec!["--path", "/a/../b"], "must start with /"),
        (vec!["--requests-per-hour", "0"], "requests_per_hour"),
    ] {
        let (code, text, _) = w.enroll("one", &more);
        let _ = std::fs::remove_file(w.path("one.pem"));
        assert_eq!(code, 1, "{more:?}");
        assert!(text.contains(why), "{more:?}: {text}");
        assert!(!w.path("policies.yaml").exists(), "{more:?}");
    }

    w.enroll("one", &[]);
    let later = regex_expiry(&w.policy(), "2999-01-01");
    std::fs::write(w.path("policies.yaml"), later).unwrap();
    let (code, text, _) = w.run(&["policy", "approve"]);
    assert!(code == 1 && text.contains("more than 90 days"), "{text}");
}

fn regex_expiry(text: &str, date: &str) -> String {
    text.lines()
        .map(|line| match line.find("expires: ") {
            Some(at) => format!("{}expires: {date}\n", &line[..at]),
            None => format!("{line}\n"),
        })
        .collect()
}

#[test]
fn without_a_pin_no_agent_is_enrolled_or_served() {
    let w = World::new();
    w.enroll("one", &[]);
    w.store().delete_pin_hash().unwrap();
    for args in [vec!["broker"], vec!["agent", "unrevoke", "one"]] {
        if args[0] == "agent" {
            w.run(&["agent", "revoke", "one"]);
        }
        let (code, text, asked) = w.run(&args);
        assert!(code == 1 && text.contains("nokey auth setup"), "{text}");
        assert!(asked.is_empty());
    }
    assert!(w.enroll("two", &[]).1.contains("nokey auth setup"));
}

#[test]
fn changing_a_granted_secret_tells_the_broker_and_creating_one_asks() {
    let w = World::new();
    w.enroll("one", &[]);
    let stale = w.path("agents.stale");
    // No broker ever ran, so there is nobody to tell.
    assert_eq!(w.run(&["set", "TOKEN", "--stdin"]).0, 0);
    assert!(!stale.exists());

    std::fs::create_dir(w.path("agents")).unwrap();
    for (args, expected) in [
        (vec!["set", "TOKEN", "--stdin"], "TOKEN\nTOKEN\n"),
        (
            vec!["rename", "TOKEN", "OTHER"],
            "TOKEN\nOTHER\nTOKEN\nOTHER\n",
        ),
        (vec!["delete", "OTHER"], "OTHER\nOTHER\n"),
    ] {
        let _ = std::fs::remove_file(&stale);
        assert_eq!(w.run(&args).0, 0, "{args:?}");
        assert_eq!(std::fs::read_to_string(&stale).unwrap(), expected);
    }

    // TOKEN is gone, but the agent is still allowed to use it.
    *w.yes.lock().unwrap() = 0;
    let (code, _, asked) = w.run(&["set", "TOKEN", "--stdin"]);
    assert_eq!(code, 1);
    assert!(
        asked[0].contains("the agents one may then use"),
        "{asked:?}"
    );
    std::fs::write(w.path("env"), format!("FREE={SECRET}\nTOKEN={SECRET}\n")).unwrap();
    let env = w.path("env").display().to_string();
    let (code, _, asked) = w.run(&["import", &env]);
    assert_eq!(code, 1);
    assert!(asked[0].contains("store \"TOKEN\""), "{asked:?}");
    assert_eq!(w.run(&["set", "FREE", "--stdin"]).0, 0);

    *w.yes.lock().unwrap() = 1;
    let (code, _, asked) = w.run(&["rename", "FREE", "TOKEN"]);
    assert_eq!(code, 0);
    assert!(
        asked[0].contains("the agents one may then use"),
        "{asked:?}"
    );

    // If the broker can't be told, nothing changes.
    std::fs::remove_file(&stale).unwrap();
    std::fs::create_dir(&stale).unwrap();
    *w.yes.lock().unwrap() = 1;
    let (code, text, _) = w.run(&["delete", "TOKEN"]);
    assert!(code == 1 && text.contains("nothing was changed"), "{text}");
    assert!(w.rt.block_on(w.store().get("TOKEN")).is_ok());
}

#[test]
fn the_broker_serves_what_was_enrolled() {
    let w = World::new();
    let (code, text, _) = w.enroll("one", &["--port", "1", "--private-address"]);
    assert_eq!(code, 0, "{text}");

    let (stop, stopped) = tokio::sync::oneshot::channel();
    let mut deps = w.deps();
    let broker = std::thread::spawn(move || {
        let app = AppContext::load(None, &mut deps).unwrap();
        let args = BrokerArgs {
            unix_dir: "/nonexistent".into(),
        };
        run_with_shutdown(&app, &args, &mut deps, Some(stopped)).map_err(|e| e.to_string())
    });
    let socket = w.path("agents/one/broker.sock");
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let asked = w.asked.lock().unwrap().pop().unwrap();
    assert!(asked.contains("lets the agents one use TOKEN"), "{asked}");

    let key = AgentKey::load(&w.path("one.pem")).unwrap();
    w.rt.block_on(async {
        let shim = Shim::bind(socket.clone(), Proof::Key(Box::new(key)), 0).await;
        shim.unwrap().check().await.unwrap();
        let shim = Shim::bind(socket.clone(), Proof::Unix, 0).await.unwrap();
        shim.check().await.unwrap_err();
    });

    let (code, text, _) = w.run(&["broker"]);
    assert!(code == 1 && text.contains("running already"), "{text}");

    stop.send(()).unwrap();
    broker.join().unwrap().unwrap();
    let (code, text, _) = w.run(&["audit", "list", "--agent", "one"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("agent denied"), "{text}");
    assert!(text.contains(".nokey.internal/agent/one"), "{text}");
    let (_, text, _) = w.run(&["audit", "export", "--agent", "one", "--format", "csv"]);
    assert!(text.contains(",agent_denied,spiffe://"), "{text}");
    let (_, text, _) = w.run(&["audit", "list"]);
    assert!(
        text.contains("broker:start") && text.contains("broker:stop"),
        "{text}"
    );
    assert_eq!(w.run(&["audit", "list", "--agent", "../x"]).0, 1);

    let (code, text, _) = w.run(&["agent", "archive-log", "one"]);
    assert_eq!(code, 0, "{text}");
    let (_, text, _) = w.run(&["audit", "list", "--agent", "one"]);
    assert!(text.contains("No audit entries"), "{text}");
}

#[test]
fn the_broker_needs_an_approved_policy_and_the_audit_log() {
    let w = World::new();
    assert!(w.run(&["broker"]).1.contains("enrols no agents"));
    w.enroll("one", &[]);
    std::fs::write(w.path("policies.yaml"), w.policy() + "\n").unwrap();
    let (code, text, asked) = w.run(&["broker"]);
    assert!(code == 1 && asked.is_empty(), "{text}");
    assert_eq!(w.run(&["policy", "approve"]).0, 0);

    // Once it was on, an edit can't switch it off, so this needs a new keyring.
    let w = World::new();
    std::fs::write(w.path("config.yaml"), "audit:\n  enabled: false\n").unwrap();
    w.enroll("one", &[]);
    let (code, text, _) = w.run(&["broker"]);
    assert!(code == 1 && text.contains("audit.enabled: true"), "{text}");
}

#[test]
fn revoking_works_for_an_agent_nobody_knows() {
    let w = World::new();
    let (code, text, asked) = w.run(&["agent", "revoke", "ghost"]);
    assert!(code == 0 && asked.is_empty(), "{text}");
    assert!(text.contains("Warning: no agent ghost"), "{text}");
    assert!(text.contains("rotate the secret"), "{text}");
    assert_eq!(w.run(&["agent", "revoke", "../x"]).0, 1);
    assert!(Cli::try_parse_from(["nokey", "agent", "enroll", "x", "--host", "h"]).is_err());
}

#[test]
fn restoring_a_granted_secret_asks_and_tells_the_broker() {
    let w = World::new();
    w.enroll("one", &[]);
    let file = w.path("backup").display().to_string();
    let args = ["--password-stdin"];
    let backup = [&["keychain", "backup", "--out", &file], &args[..]].concat();
    let restore = [&["keychain", "restore", "--in", &file], &args[..]].concat();
    // A backup asks for the PIN at a terminal, which this isn't.
    w.store().delete_pin_hash().unwrap();
    let (code, text, _) = w.run(&backup);
    assert_eq!(code, 0, "{text}");
    std::fs::create_dir(w.path("agents")).unwrap();
    assert_eq!(w.run(&["delete", "TOKEN"]).0, 0);
    std::fs::remove_file(w.path("agents.stale")).unwrap();

    *w.yes.lock().unwrap() = 0;
    let (code, _, asked) = w.run(&restore);
    assert_eq!((code, asked.len()), (1, 1), "{asked:?}");
    assert!(w.rt.block_on(w.store().get("TOKEN")).is_err());

    *w.yes.lock().unwrap() = 1;
    let (code, text, _) = w.run(&restore);
    assert_eq!(code, 0, "{text}");
    let stale = std::fs::read_to_string(w.path("agents.stale")).unwrap();
    assert_eq!(stale, "TOKEN\nTOKEN\n");
}
