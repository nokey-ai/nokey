//! Refusal and failure paths of the MCP handler, approval helpers, process
//! runner and server wiring.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::policy::{ApprovalMode, Policy, Rule};
use nokey_core::sensitive::Zeroizing;
use nokey_mcp::{
    ApprovalFn, AuditFn, Deps, Handler, McpError, NokeyMcpServer, RememberApprovalFn, SecretStore,
    TRUNCATION_NOTICE, format_args, format_env, go_quote, no_session_requester, quote,
    quote_capped, serve_transport, truncate_output, with_truncation_notice,
};
// Only the process-spawning tests use these, and they are unix-only.
#[cfg(unix)]
use nokey_mcp::{ExecOptions, RunSpec, run_redacted_process};
use rmcp::handler::server::ServerHandler as _;
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------- helpers

const VAL_A: &str = "value-aaaa-1234-xyz";

/// Store whose `list` succeeds `list_ok` times before failing (None: never
/// fails) and whose `get` fails when `get_fails` is set.
struct ScriptedStore {
    secrets: HashMap<String, String>,
    list_ok: Option<usize>,
    list_calls: AtomicUsize,
    get_fails: bool,
    /// After this many calls, `list` returns no names.
    list_empty_after: Option<usize>,
}

impl ScriptedStore {
    fn new(pairs: &[(&str, &str)]) -> Self {
        Self {
            secrets: pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            list_ok: None,
            list_calls: AtomicUsize::new(0),
            get_fails: false,
            list_empty_after: None,
        }
    }
}

#[async_trait]
impl SecretStore for ScriptedStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        if self.get_fails {
            return Err(McpError::Store("keyring read failed".into()));
        }
        self.secrets
            .get(name)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| McpError::Store(format!("secret not found: {name}")))
    }
    async fn list(&self) -> Result<Vec<String>, McpError> {
        let n = self.list_calls.fetch_add(1, Ordering::SeqCst);
        if self.list_ok.is_some_and(|ok| n >= ok) {
            return Err(McpError::Store("keyring list failed".into()));
        }
        if self.list_empty_after.is_some_and(|after| n >= after) {
            return Ok(Vec::new());
        }
        let mut keys: Vec<String> = self.secrets.keys().cloned().collect();
        keys.sort();
        Ok(keys)
    }
    async fn rename(&self, _old: &str, _new: &str) -> Result<(), McpError> {
        Ok(())
    }
}

type Audits = Arc<Mutex<Vec<(String, String, String, bool, String)>>>;

fn audit_sink() -> (AuditFn, Audits) {
    let log: Audits = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&log);
    let f: AuditFn = Arc::new(move |op, cmd, target, ok, err| {
        let sink = Arc::clone(&sink);
        Box::pin(async move {
            sink.lock().unwrap().push((op, cmd, target, ok, err));
        })
    });
    (f, log)
}

fn approve_all() -> ApprovalFn {
    Arc::new(|_, _, _, _, _| Box::pin(async { Ok(()) }))
}

struct Built {
    handler: Handler,
    audits: Audits,
}

fn build(store: ScriptedStore, pol: Option<Policy>, approval: Option<ApprovalFn>) -> Built {
    build_with(store, pol, approval, Config::default())
}

fn build_with(
    store: ScriptedStore,
    pol: Option<Policy>,
    approval: Option<ApprovalFn>,
    config: Config,
) -> Built {
    let store: Arc<dyn SecretStore> = Arc::new(store);
    let pol = pol.map(Arc::new);
    let (audit_fn, audits) = audit_sink();
    let handler = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || pol.clone()),
        config,
        approval_fn: Some(approval.unwrap_or_else(approve_all)),
        remember_approval_fn: None,
        audit_fn: Some(audit_fn),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(30),
    });
    Built { handler, audits }
}

fn text(res: &CallToolResult) -> String {
    res.content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
        .collect::<Vec<_>>()
        .join("")
}

fn is_error(res: &CallToolResult) -> bool {
    res.is_error.unwrap_or(false)
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn ctx() -> CancellationToken {
    CancellationToken::new()
}

fn placeholder_args() -> Value {
    json!(["${{NOKEY:A}}"])
}

// ------------------------------------------------------------ dispatch

#[tokio::test]
async fn dispatch_routes_token_tools_and_returns_none_for_unknown() {
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), None, None);
    let h = &b.handler;

    let r = h
        .dispatch_tool(ctx(), no_session_requester(), "list_tokens", Map::new())
        .await
        .unwrap();
    assert_eq!(text(&r), "No active tokens.");

    let m1 = h
        .handle_mint_token(
            ctx(),
            no_session_requester(),
            &obj(json!({"secrets": ["A"], "ttl_seconds": 60, "max_uses": 3})),
        )
        .await;
    assert!(!is_error(&m1), "{}", text(&m1));
    let m2 = h
        .handle_mint_token(
            ctx(),
            no_session_requester(),
            &obj(json!({"secrets": ["A"], "ttl_seconds": 60})),
        )
        .await;
    assert!(!is_error(&m2), "{}", text(&m2));

    let listed = h
        .dispatch_tool(ctx(), no_session_requester(), "list_tokens", Map::new())
        .await
        .unwrap();
    let t = text(&listed);
    assert_eq!(t.matches("ID: ").count(), 2, "{t}");
    assert!(t.contains("\n---\n"), "{t}");
    assert!(t.contains("Uses: 3/3"), "{t}");
    assert!(t.contains("Uses: unlimited"), "{t}");

    let id = h.token_store().list()[0].id.clone();
    let r = h
        .dispatch_tool(
            ctx(),
            no_session_requester(),
            "revoke_token",
            obj(json!({"token_id": id})),
        )
        .await
        .unwrap();
    assert_eq!(text(&r), "Token revoked.");
    assert_eq!(h.token_store().list().len(), 1);

    let r = h
        .dispatch_tool(ctx(), no_session_requester(), "revoke_token", Map::new())
        .await
        .unwrap();
    assert!(is_error(&r));
    assert_eq!(text(&r), "parameter 'token_id' is required");

    assert!(
        h.dispatch_tool(ctx(), no_session_requester(), "nope", Map::new())
            .await
            .is_none()
    );
}

// ------------------------------------------------------ store failures

#[tokio::test]
async fn every_tool_reports_a_keyring_that_will_not_open() {
    let h = Handler::new(Deps {
        get_store: Arc::new(|| Box::pin(async { Err(McpError::Store("locked".into())) })),
        get_policy: Arc::new(|| None),
        config: Config::default(),
        approval_fn: Some(approve_all()),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::ZERO,
    });
    let calls = [
        ("rename_secret", json!({"old_name": "A", "new_name": "B"})),
        ("exec", json!({"command": "echo"})),
        (
            "exec_with_secrets",
            json!({"command": "echo", "args": placeholder_args()}),
        ),
        ("mint_token", json!({"secrets": ["A"], "ttl_seconds": 60})),
        ("list_secrets", json!({})),
    ];
    for (tool, args) in calls {
        let r = h
            .dispatch_tool(ctx(), no_session_requester(), tool, obj(args))
            .await
            .unwrap();
        assert!(is_error(&r), "{tool}");
        assert_eq!(text(&r), "failed to open keyring: locked", "{tool}");
    }
}

#[tokio::test]
async fn exec_reports_list_and_get_failures_with_audit() {
    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    store.list_ok = Some(0);
    let b = build(store, None, None);
    let r = b
        .handler
        .handle_exec(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo"})),
        )
        .await;
    assert_eq!(text(&r), "failed to list secrets: keyring list failed");
    let a = b.audits.lock().unwrap().clone();
    assert_eq!(
        a,
        [(
            "mcp:exec".into(),
            "echo".into(),
            "all".into(),
            false,
            "keyring list failed".into()
        )]
    );

    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    store.get_fails = true;
    let b = build(store, None, None);
    let r = b
        .handler
        .handle_exec(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo"})),
        )
        .await;
    assert_eq!(text(&r), "failed to get secret \"A\": keyring read failed");
    let last = b.audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.2.as_str(), last.3),
        ("mcp:exec", "A", false)
    );
}

#[tokio::test]
async fn exec_rejects_an_invalid_filter_name() {
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), None, None);
    let r = b
        .handler
        .handle_exec(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "except": "A,bad name"})),
        )
        .await;
    assert!(is_error(&r));
    assert!(
        text(&r).starts_with("invalid filter name \"bad name\":"),
        "{}",
        text(&r)
    );
}

#[tokio::test]
async fn exec_with_secrets_rejects_bad_parameters() {
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), None, None);
    let cases = [
        (json!({"command": "  "}), "parameter 'command' is required"),
        (
            json!({"command": "../bin/x", "args": placeholder_args()}),
            "command must not contain '..' (path traversal)",
        ),
        (
            json!({"command": "echo", "args": 42}),
            "parameter 'args' must be a JSON array of strings",
        ),
        (
            json!({"command": "echo", "args": ["ok", 1]}),
            "parameter 'args' must be a JSON array of strings",
        ),
        (
            json!({"command": "echo", "args": placeholder_args(), "cwd": "relative/dir"}),
            "parameter 'cwd' must be an absolute path",
        ),
        (
            json!({"command": "echo", "args": placeholder_args(), "env": ["X=1"]}),
            "parameter 'env' must be an object of string values",
        ),
    ];
    for (args, want) in cases {
        let r = b
            .handler
            .handle_exec_with_secrets(ctx(), no_session_requester(), &obj(args.clone()))
            .await;
        assert!(is_error(&r), "{args}");
        assert_eq!(text(&r), want, "{args}");
    }
    // Null and blank args carry no placeholders, so there is nothing to inject.
    for args in [Value::Null, json!("   ")] {
        let r = b
            .handler
            .handle_exec_with_secrets(
                ctx(),
                no_session_requester(),
                &obj(json!({"command": "echo", "args": args})),
            )
            .await;
        assert!(text(&r).starts_with("no secrets to inject"), "{}", text(&r));
    }
    assert!(b.audits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn exec_with_secrets_is_denied_by_policy_and_audited() {
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["curl".into()],
            secrets: vec!["A".into()],
            approval: ApprovalMode::Never,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), Some(pol), None);
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert!(is_error(&r));
    assert!(text(&r).contains("policy denied"), "{}", text(&r));
    let a = b.audits.lock().unwrap().clone();
    assert_eq!(a.len(), 1);
    assert_eq!(
        (a[0].0.as_str(), a[0].2.as_str(), a[0].3),
        ("mcp:exec_with_secrets:policy_deny", "A", false)
    );
}

#[tokio::test]
async fn exec_policy_denial_is_audited_apart_from_a_failed_command() {
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["false".into()],
            secrets: vec!["A".into()],
            approval: ApprovalMode::Never,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), Some(pol), None);
    for command in ["echo", "false"] {
        b.handler
            .handle_exec(
                ctx(),
                no_session_requester(),
                &obj(json!({"command": command})),
            )
            .await;
    }
    let a = b.audits.lock().unwrap().clone();
    let got: Vec<_> = a
        .iter()
        .map(|e| (e.0.as_str(), e.1.as_str(), e.3))
        .collect();
    assert_eq!(
        got,
        [
            ("mcp:exec:policy_deny", "echo", false),
            ("mcp:exec", "false", false)
        ]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn exec_rule_scoped_to_args_and_dir_denies_and_audits_other_calls() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    std::fs::create_dir_all(dir("repo/sub")).unwrap();
    std::fs::create_dir_all(dir("other")).unwrap();
    std::os::unix::fs::symlink(dir("other"), dir("repo/escape")).unwrap();
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["true".into()],
            secrets: vec!["A".into()],
            args: Some(vec![vec!["pr".into(), "list".into()]]),
            dirs: Some(vec![dir("repo").into()]),
            approval: ApprovalMode::Never,
            ..Default::default()
        }],
        ..Default::default()
    };
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), Some(pol), None);

    let denied = [
        json!({"command": "true", "args": ["pr", "merge"], "cwd": dir("repo")}),
        json!({"command": "true", "args": ["pr list"], "cwd": dir("repo")}),
        json!({"command": "true", "cwd": dir("repo")}),
        json!({"command": "true", "args": ["pr", "list"], "cwd": dir("other")}),
        json!({"command": "true", "args": ["pr", "list"], "cwd": dir("repo/escape")}),
        // Without cwd the command runs in the server's own directory.
        json!({"command": "true", "args": ["pr", "list"]}),
    ];
    for call in &denied {
        let r = b
            .handler
            .handle_exec(ctx(), no_session_requester(), &obj(call.clone()))
            .await;
        assert!(is_error(&r), "{call}");
        assert!(
            text(&r).contains("with these arguments in this directory"),
            "{call}: {}",
            text(&r)
        );
    }
    for cwd in [dir("repo"), dir("repo/sub")] {
        let call = json!({"command": "true", "args": ["pr", "list", "--web"], "cwd": cwd});
        let r = b
            .handler
            .handle_exec(ctx(), no_session_requester(), &obj(call.clone()))
            .await;
        assert!(!is_error(&r), "{call}: {}", text(&r));
    }

    let a = b.audits.lock().unwrap().clone();
    let got: Vec<_> = a.iter().map(|e| (e.0.as_str(), e.3)).collect();
    let mut want = vec![("mcp:exec:policy_deny", false); denied.len()];
    want.extend([("mcp:exec", true); 2]);
    assert_eq!(got, want);
}

#[tokio::test]
async fn exec_with_secrets_matches_args_before_placeholders_are_filled() {
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["echo".into()],
            secrets: vec!["A".into()],
            // The value of A, which a placeholder must never be matched as.
            args: Some(vec![vec![VAL_A.into()]]),
            approval: ApprovalMode::Never,
            ..Default::default()
        }],
        ..Default::default()
    };
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), Some(pol), None);
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert!(is_error(&r));
    let a = b.audits.lock().unwrap().clone();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].0, "mcp:exec_with_secrets:policy_deny");
}

#[tokio::test]
async fn exec_with_secrets_checks_env_against_stored_names() {
    // Second list (for the env check) fails.
    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    store.list_ok = Some(1);
    let b = build(store, None, None);
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args(), "env": {"X": "1"}})),
        )
        .await;
    assert_eq!(text(&r), "failed to list secrets: keyring list failed");

    // An env var named after a stored secret is refused.
    let b = build(
        ScriptedStore::new(&[("A", VAL_A), ("OTHER", VAL_A)]),
        None,
        None,
    );
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args(), "env": {"OTHER": "x"}})),
        )
        .await;
    assert!(is_error(&r));
    assert!(
        text(&r).contains("must not set \"OTHER\": that is the name of a stored secret"),
        "{}",
        text(&r)
    );
}

#[tokio::test]
async fn exec_with_secrets_reports_a_get_failure() {
    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    store.get_fails = true;
    let b = build(store, None, None);
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert_eq!(text(&r), "failed to get secret \"A\": keyring read failed");
    let last = b.audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.3, last.4.as_str()),
        ("mcp:exec_with_secrets", false, "keyring read failed")
    );
}

#[tokio::test]
async fn rename_reports_a_list_failure_while_checking_the_new_name() {
    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    store.list_ok = Some(1);
    let b = build(store, None, None);
    let r = b
        .handler
        .handle_rename_secret(
            ctx(),
            no_session_requester(),
            &obj(json!({"old_name": "A", "new_name": "B"})),
        )
        .await;
    assert_eq!(
        text(&r),
        "failed to rename secret: failed to list secrets: keyring list failed"
    );
    let last = b.audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.2.as_str()),
        ("mcp:rename_secret", "A -> B")
    );
}

// --------------------------------------------------------- token paths

#[cfg(unix)]
#[tokio::test]
async fn explicit_and_session_tokens_skip_the_prompt() {
    let prompts = Arc::new(AtomicUsize::new(0));
    let p = Arc::clone(&prompts);
    let counting: ApprovalFn = Arc::new(move |_, _, _, _, _| {
        p.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    });
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), None, Some(counting));
    let h = &b.handler;
    h.handle_mint_token(
        ctx(),
        no_session_requester(),
        &obj(json!({"secrets": ["A"], "ttl_seconds": 60, "for": "echo"})),
    )
    .await;
    assert_eq!(prompts.load(Ordering::SeqCst), 1, "mint prompts once");
    let id = h.token_store().list()[0].id.clone();

    // An explicit token.
    let r = h
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": ["x${{NOKEY:A}}"], "token": id})),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(text(&r).trim(), "x[REDACTED:A]");
    assert_eq!(prompts.load(Ordering::SeqCst), 1);

    // A bogus token is refused with its reason.
    let r = h
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args(), "token": "tok_nope"})),
        )
        .await;
    assert!(is_error(&r));
    assert!(text(&r).starts_with("token invalid: "), "{}", text(&r));
    assert!(!text(&r).contains("wrong_command"), "{}", text(&r));

    // A cached session token.
    h.set_session_token_id_for_test(Some(id.clone()));
    let r = h
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(prompts.load(Ordering::SeqCst), 1);
    let uses = b
        .audits
        .lock()
        .unwrap()
        .iter()
        .filter(|a| a.0 == "mcp:token_use" && a.3)
        .count();
    assert_eq!(uses, 2);

    // A stale session token is dropped and the call prompts instead.
    h.set_session_token_id_for_test(Some("tok_gone".into()));
    let r = h
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(h.session_token_id(), None);
    assert_eq!(prompts.load(Ordering::SeqCst), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn approval_detail_lists_extra_env_and_fractional_timeout_uses_default() {
    let details = Arc::new(Mutex::new(Vec::new()));
    let d = Arc::clone(&details);
    let capture: ApprovalFn = Arc::new(move |_, _, _, _, detail| {
        d.lock().unwrap().push(detail);
        Box::pin(async { Ok(()) })
    });
    let b = build(ScriptedStore::new(&[("A", VAL_A)]), None, Some(capture));
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "printf '%s' \"$FOO\"", "${{NOKEY:A}}"],
                "env": {"FOO": "bar"},
                "timeout_seconds": 0.5,
            })),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(text(&r), "bar");
    let details = details.lock().unwrap().clone();
    assert_eq!(details.len(), 1);
    assert!(details[0].contains("env: FOO=\"bar\""), "{}", details[0]);
    // The secret value never reaches the prompt.
    assert!(!details[0].contains(VAL_A), "{}", details[0]);
}

#[cfg(unix)]
fn auto_mint_config() -> Config {
    let mut cfg = Config::default();
    cfg.auth.auto_mint_token = true;
    cfg
}

#[cfg(unix)]
#[tokio::test]
async fn cancelled_auto_mint_falls_back_and_cancelled_exec_is_killed() {
    let commands = Arc::new(Mutex::new(Vec::new()));
    let c = Arc::clone(&commands);
    let approval: ApprovalFn = Arc::new(move |_, _, cmd, _, _| {
        c.lock().unwrap().push(cmd.clone());
        Box::pin(async move {
            if cmd == "session_token" {
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    });
    let b = build_with(
        ScriptedStore::new(&[("A", VAL_A)]),
        None,
        Some(approval),
        auto_mint_config(),
    );
    let token = CancellationToken::new();
    let cancel = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();
    });
    let started = std::time::Instant::now();
    let r = b
        .handler
        .handle_exec_with_secrets(
            token,
            no_session_requester(),
            &obj(json!({"command": "sh", "args": ["-c", "sleep 5", "${{NOKEY:A}}"]})),
        )
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "must not wait for sleep"
    );
    assert_eq!(
        commands.lock().unwrap().as_slice(),
        ["session_token", "sh"],
        "auto-mint prompt, then the per-call prompt"
    );
    assert!(b.handler.session_token_id().is_none());
    assert!(text(&r).starts_with("[exit code: -1]"), "{}", text(&r));
    let last = b.audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.3, last.4.as_str()),
        ("mcp:exec_with_secrets", false, "signal: killed")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn auto_mint_waiter_shares_the_leaders_refusal() {
    let session_prompts = Arc::new(AtomicUsize::new(0));
    let s = Arc::clone(&session_prompts);
    let approval: ApprovalFn = Arc::new(move |_, _, cmd, _, _| {
        let s = Arc::clone(&s);
        Box::pin(async move {
            if cmd == "session_token" {
                s.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(200)).await;
                return Err("user said no".to_string());
            }
            Ok(())
        })
    });
    let b = build_with(
        ScriptedStore::new(&[("A", VAL_A)]),
        None,
        Some(approval),
        auto_mint_config(),
    );
    let args = obj(json!({"command": "echo", "args": placeholder_args()}));
    let (r1, r2) = tokio::join!(
        b.handler
            .handle_exec_with_secrets(ctx(), no_session_requester(), &args),
        b.handler
            .handle_exec_with_secrets(ctx(), no_session_requester(), &args),
    );
    assert!(!is_error(&r1), "{}", text(&r1));
    assert!(!is_error(&r2), "{}", text(&r2));
    assert_eq!(session_prompts.load(Ordering::SeqCst), 1, "single flight");
    assert!(b.handler.session_token_id().is_none());
}

#[tokio::test]
async fn default_approval_without_a_session_refuses() {
    let remember: RememberApprovalFn = Arc::new(|_, _, _, _, _| Box::pin(async { Ok(false) }));
    let store: Arc<dyn SecretStore> = Arc::new(ScriptedStore::new(&[("A", VAL_A)]));
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(|| None),
        config: Config::default(),
        approval_fn: None,
        remember_approval_fn: Some(remember),
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::ZERO,
    });
    // mint_token uses the (default) approval prompt, which needs a session.
    let r = h
        .handle_mint_token(
            ctx(),
            no_session_requester(),
            &obj(json!({"secrets": ["A"], "ttl_seconds": 60})),
        )
        .await;
    assert!(is_error(&r));
    assert!(text(&r).contains("no active MCP session"), "{}", text(&r));
    assert!(h.token_store().list().is_empty());
}

// ------------------------------------------------------ approval text

#[test]
fn go_quote_escapes_every_control_class() {
    assert_eq!(go_quote("\x07\x08\x0c\r\t\x0b\n"), r#""\a\b\f\r\t\v\n""#);
    assert_eq!(go_quote("\x01\x7f"), r#""\x01\x7f""#);
    assert_eq!(go_quote("\u{85}"), r#""\x85""#);
    assert_eq!(go_quote("a\u{2028}b"), r#""a\u2028b""#);
    assert_eq!(go_quote("é😀"), "\"é😀\"");
}

#[test]
fn caps_cut_on_char_boundaries() {
    // 1 ASCII byte then 2-byte chars: byte 256 falls inside a char.
    let s = format!("a{}", "é".repeat(200));
    let q = quote(&s);
    assert!(q.ends_with(" …(truncated)"), "{q}");
    let inner = q.strip_prefix('"').unwrap().split('"').next().unwrap();
    assert_eq!(inner.len(), 255);
    assert_eq!(quote_capped("ab", 1), "\"a\" …(truncated)");

    // format_args caps at 512 bytes on a boundary too.
    let args = vec![format!("a{}", "é".repeat(400))];
    let line = format_args(&args);
    assert!(line.contains("more bytes; 1 args in all)"), "{line}");
}

#[test]
fn format_env_reports_hidden_bytes_when_long() {
    let env: BTreeMap<String, String> = (0..5)
        .map(|i| (format!("VAR{i}"), "v".repeat(200)))
        .collect();
    let line = format_env(&env);
    assert!(line.starts_with("env: VAR0=\""), "{line}");
    assert!(line.ends_with("; 5 variables in all)"), "{line}");
    assert!(line.contains(" … (+"), "{line}");
}

// -------------------------------------------------------------- proc

#[test]
fn truncation_notice_is_cut_when_the_cap_is_tiny() {
    assert_eq!(
        with_truncation_notice(b"abcdef", 3),
        &TRUNCATION_NOTICE.as_bytes()[..3]
    );
    let out = truncate_output(vec![b'x'; 100], 30);
    assert_eq!(out.len(), 30);
    assert!(out.ends_with(TRUNCATION_NOTICE.as_bytes()));
    assert_eq!(truncate_output(b"short".to_vec(), 30), b"short");
}

#[cfg(unix)]
#[tokio::test]
async fn env_entries_without_a_value_are_set_empty() {
    let path = std::env::var("PATH").unwrap_or_default();
    let res = run_redacted_process(
        ctx(),
        RunSpec {
            command: "sh".into(),
            args: vec![
                "-c".into(),
                "printf '[%s|%s]' \"${BARE+set}\" \"$BARE\"".into(),
            ],
            files: Vec::new(),
            env: vec![format!("PATH={path}"), "BARE".into(), String::new()],
            secrets: BTreeMap::new(),
            timeout: Duration::from_secs(10),
            opts: ExecOptions::default(),
        },
    )
    .await;
    assert_eq!(res.exit_code, Some(0), "{:?}", res.spawn_or_wait_err);
    assert_eq!(res.output, b"[set|]");
}

// ------------------------------------------------------------- server

#[tokio::test]
async fn server_exposes_handler_and_tool_lookup() {
    let b = build(ScriptedStore::new(&[]), None, None);
    let handler = Arc::new(b.handler);
    let srv = NokeyMcpServer::new(Arc::clone(&handler), "1.2.3");
    assert!(Arc::ptr_eq(srv.handler(), &handler));
    let tool = srv.get_tool("exec_with_secrets").unwrap();
    assert_eq!(tool.name, "exec_with_secrets");
    assert!(srv.get_tool("nope").is_none());
}

#[tokio::test]
async fn serve_transport_fails_when_the_client_hangs_up_before_initialize() {
    let b = build(ScriptedStore::new(&[]), None, None);
    let (client, server) = tokio::io::duplex(1024);
    drop(client);
    let (r, w) = tokio::io::split(server);
    let err = tokio::time::timeout(
        Duration::from_secs(5),
        serve_transport(Arc::new(b.handler), "1.2.3", (r, w)),
    )
    .await
    .expect("serve must not hang")
    .unwrap_err();
    assert!(matches!(err, McpError::Serve(_)), "{err:?}");
    assert!(err.to_string().starts_with("MCP server error:"), "{err}");
}

#[tokio::test]
async fn elicitation_error_reply_fails_the_tool_call_closed() {
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec!["*".into()],
            approval: ApprovalMode::Always,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let store: Arc<dyn SecretStore> = Arc::new(ScriptedStore::new(&[("A", VAL_A)]));
    let pol = Arc::new(pol);
    let (audit_fn, audits) = audit_sink();
    let handler = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || Some(Arc::clone(&pol))),
        config: Config::default(),
        approval_fn: None,
        remember_approval_fn: None,
        audit_fn: Some(audit_fn),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(30),
    }));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (sr, sw) = tokio::io::split(server);
    let (cr, mut cw) = tokio::io::split(client);
    let task = tokio::spawn(serve_transport(handler, "1.2.3", (sr, sw)));
    let mut lines = BufReader::new(cr).lines();

    async fn send(w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>, v: Value) {
        let line = format!("{}\n", serde_json::to_string(&v).unwrap());
        w.write_all(line.as_bytes()).await.unwrap();
        w.flush().await.unwrap();
    }
    async fn recv(
        l: &mut tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    ) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(5), l.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        serde_json::from_str(&line).unwrap()
    }

    send(
        &mut cw,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"elicitation": {}},
            "clientInfo": {"name": "t", "version": "1"}
        }}),
    )
    .await;
    let _ = recv(&mut lines).await;
    send(
        &mut cw,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    send(
        &mut cw,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "exec_with_secrets",
            "arguments": {"command": "echo", "args": ["${{NOKEY:A}}"]}
        }}),
    )
    .await;
    let elicit = recv(&mut lines).await;
    assert_eq!(elicit["method"], "elicitation/create");
    send(
        &mut cw,
        json!({"jsonrpc": "2.0", "id": elicit["id"].clone(),
               "error": {"code": -32603, "message": "client broke"}}),
    )
    .await;
    let resp = recv(&mut lines).await;
    assert_eq!(resp["id"], 2);
    assert_eq!(resp["result"]["isError"], true, "{resp}");
    let msg = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(msg.starts_with("approval denied:"), "{msg}");
    assert!(!msg.contains(VAL_A));
    let last = audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.3),
        ("mcp:exec_with_secrets:approval", false)
    );

    drop(cw);
    drop(lines);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[cfg(unix)]
#[tokio::test]
async fn auto_mint_covers_the_requested_names_when_the_store_lists_none() {
    let mut store = ScriptedStore::new(&[("A", VAL_A)]);
    // The existence check sees A; the auto-mint listing sees nothing.
    store.list_empty_after = Some(1);
    let names = Arc::new(Mutex::new(Vec::new()));
    let n = Arc::clone(&names);
    let approval: ApprovalFn = Arc::new(move |_, _, cmd, secrets, _| {
        n.lock().unwrap().push((cmd, secrets));
        Box::pin(async { Ok(()) })
    });
    let b = build_with(store, None, Some(approval), auto_mint_config());
    let r = b
        .handler
        .handle_exec_with_secrets(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": placeholder_args()})),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(
        names.lock().unwrap().as_slice(),
        [("session_token".to_string(), vec!["A".to_string()])]
    );
    let id = b.handler.session_token_id().expect("session token cached");
    let tok = b
        .handler
        .token_store()
        .list()
        .into_iter()
        .find(|t| t.id == id)
        .unwrap();
    assert_eq!(tok.secrets, ["A"]);
}

#[cfg(unix)]
#[tokio::test]
async fn auto_mint_waiter_gives_up_when_its_own_call_is_cancelled() {
    let prompts = Arc::new(Mutex::new(Vec::new()));
    let p = Arc::clone(&prompts);
    let approval: ApprovalFn = Arc::new(move |prompt_ctx, _, cmd, _, _| {
        p.lock().unwrap().push(cmd.clone());
        Box::pin(async move {
            if cmd == "session_token" {
                prompt_ctx.cancelled().await;
                return Err("leader cancelled".to_string());
            }
            Ok(())
        })
    });
    let b = build_with(
        ScriptedStore::new(&[("A", VAL_A)]),
        None,
        Some(approval),
        auto_mint_config(),
    );
    let leader_ctx = CancellationToken::new();
    let waiter_ctx = CancellationToken::new();
    let (lc, wc) = (leader_ctx.clone(), waiter_ctx.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        wc.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        lc.cancel();
    });
    let args = obj(json!({"command": "echo", "args": placeholder_args()}));
    let (leader, waiter) = tokio::join!(
        b.handler
            .handle_exec_with_secrets(leader_ctx, no_session_requester(), &args),
        b.handler
            .handle_exec_with_secrets(waiter_ctx, no_session_requester(), &args),
    );
    let prompts = prompts.lock().unwrap().clone();
    // One auto-mint prompt (the leader's), then each call's own prompt.
    assert_eq!(
        prompts.iter().filter(|c| *c == "session_token").count(),
        1,
        "{prompts:?}"
    );
    assert_eq!(
        prompts.iter().filter(|c| *c == "echo").count(),
        2,
        "{prompts:?}"
    );
    assert!(b.handler.session_token_id().is_none());
    // Both commands were started with cancelled contexts and killed or run;
    // neither may carry the secret value.
    for r in [&leader, &waiter] {
        assert!(!text(r).contains(VAL_A), "{}", text(r));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_injected_secret_replaces_an_inherited_variable_of_the_same_name() {
    // Cargo sets CARGO for the test process; a secret of that name wins.
    let b = build(ScriptedStore::new(&[("CARGO", VAL_A)]), None, None);
    let r = b
        .handler
        .handle_exec(
            ctx(),
            no_session_requester(),
            &obj(json!({"command": "sh", "args": ["-c", "printf '%s' \"$CARGO\""]})),
        )
        .await;
    assert!(!is_error(&r), "{}", text(&r));
    assert_eq!(text(&r), "[REDACTED:CARGO]");
}

#[tokio::test]
async fn client_hang_up_during_elicitation_fails_closed() {
    let pol = Arc::new(Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec!["*".into()],
            approval: ApprovalMode::Always,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    });
    let store: Arc<dyn SecretStore> = Arc::new(ScriptedStore::new(&[("A", VAL_A)]));
    let (audit_fn, audits) = audit_sink();
    let handler = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || Some(Arc::clone(&pol))),
        config: Config::default(),
        approval_fn: None,
        remember_approval_fn: None,
        audit_fn: Some(audit_fn),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(30),
    }));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (sr, sw) = tokio::io::split(server);
    let (cr, mut cw) = tokio::io::split(client);
    let task = tokio::spawn(serve_transport(handler, "1.2.3", (sr, sw)));
    let mut lines = BufReader::new(cr).lines();
    let mut send = async |v: Value| {
        let line = format!("{}\n", serde_json::to_string(&v).unwrap());
        cw.write_all(line.as_bytes()).await.unwrap();
        cw.flush().await.unwrap();
    };
    send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"elicitation": {}},
            "clientInfo": {"name": "t", "version": "1"}
        }}),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(5), lines.next_line()).await;
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).await;
    send(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "exec_with_secrets",
            "arguments": {"command": "echo", "args": ["${{NOKEY:A}}"]}
        }}),
    )
    .await;
    let elicit = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(elicit.contains("elicitation/create"), "{elicit}");
    drop(send);
    drop(cw);
    drop(lines);

    // The pending call is refused and audited; nothing ran.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let denied = audits
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.0 == "mcp:exec_with_secrets:approval" && !a.3);
        if denied {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no approval audit");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !audits
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.0 == "mcp:exec_with_secrets" && a.3)
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

const STDIO_CHILD_ENV: &str = "NOKEY_MCP_COV_STDIO_CHILD";

#[tokio::test]
async fn serve_stdio_ends_with_an_error_when_stdin_closes_before_initialize() {
    if std::env::var_os(STDIO_CHILD_ENV).is_some() {
        // Child: stdin is /dev/null, so the client "hangs up" at once.
        let b = build(ScriptedStore::new(&[]), None, None);
        let err = tokio::time::timeout(
            Duration::from_secs(5),
            nokey_mcp::serve_stdio(Arc::new(b.handler), "1.2.3"),
        )
        .await
        .expect("serve_stdio must not hang on EOF")
        .unwrap_err();
        assert!(matches!(err, McpError::Serve(_)), "{err:?}");
        return;
    }
    // Parent: rerun just this test in a child with stdin closed.
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "serve_stdio_ends_with_an_error_when_stdin_closes_before_initialize",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(STDIO_CHILD_ENV, "1")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "child failed: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("1 passed"), "{stdout}");
}
