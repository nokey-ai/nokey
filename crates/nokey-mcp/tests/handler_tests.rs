use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::policy::{ApprovalMode, Invocation, Policy, PolicyStore, Rule};
use nokey_core::sensitive::Zeroizing;
use nokey_exec::redact_bytes;
use nokey_mcp::approval::{ElicitationAction, ElicitationError};
use nokey_mcp::proc::{CappedBuffer, MAX_OUTPUT_BYTES, cap_output, redact_slack, truncate_output};
use nokey_mcp::server::NokeyMcpServer;
use nokey_mcp::{
    ApprovalFn, Deps, ExecOutput, Handler, MAX_TIMEOUT_SECS, MCP_INSTRUCTIONS, McpError,
    SecretStore, no_session_requester,
};
use rmcp::handler::server::ServerHandler;
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct MapStore {
    secrets: Mutex<HashMap<String, String>>,
    err: Option<String>,
}

impl MapStore {
    fn with_secrets(pairs: &[(&str, &str)]) -> Arc<Self> {
        let mut map = HashMap::new();
        for (k, v) in pairs {
            map.insert((*k).to_string(), (*v).to_string());
        }
        Arc::new(Self {
            secrets: Mutex::new(map),
            err: None,
        })
    }

    fn failing(err: &str) -> Arc<Self> {
        Arc::new(Self {
            secrets: Mutex::new(HashMap::new()),
            err: Some(err.to_string()),
        })
    }
}

#[async_trait]
impl SecretStore for MapStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        if let Some(err) = &self.err {
            return Err(McpError::Store(err.clone()));
        }
        let guard = self.secrets.lock().unwrap();
        guard
            .get(name)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| McpError::Store(format!("secret not found: {name}")))
    }

    async fn list(&self) -> Result<Vec<String>, McpError> {
        if let Some(err) = &self.err {
            return Err(McpError::Store(err.clone()));
        }
        let mut keys: Vec<String> = self.secrets.lock().unwrap().keys().cloned().collect();
        keys.sort();
        Ok(keys)
    }

    async fn rename(&self, old_name: &str, new_name: &str) -> Result<(), McpError> {
        if let Some(err) = &self.err {
            return Err(McpError::Store(err.clone()));
        }
        let mut guard = self.secrets.lock().unwrap();
        let val = guard
            .remove(old_name)
            .ok_or_else(|| McpError::Store(format!("secret not found: {old_name}")))?;
        if guard.contains_key(new_name) {
            guard.insert(old_name.to_string(), val);
            return Err(McpError::Store(format!(
                "secret already exists: {new_name}"
            )));
        }
        guard.insert(new_name.to_string(), val);
        Ok(())
    }
}

struct FailingRenameStore {
    inner: Arc<MapStore>,
}

#[async_trait]
impl SecretStore for FailingRenameStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        self.inner.get(name).await
    }
    async fn list(&self) -> Result<Vec<String>, McpError> {
        self.inner.list().await
    }
    async fn rename(&self, _old: &str, _new: &str) -> Result<(), McpError> {
        Err(McpError::Store("write failed".to_string()))
    }
}

const TEST_SECRET_NAME: &str = "NK_TEST";
const TEST_SECRET_VALUE: &str = "nk-test-value-6f1c";

fn test_store() -> Arc<MapStore> {
    MapStore::with_secrets(&[(TEST_SECRET_NAME, TEST_SECRET_VALUE)])
}

fn auto_approve() -> ApprovalFn {
    Arc::new(|_, _, _, _, _| Box::pin(async { Ok(()) }))
}

fn new_test_handler(
    store: Arc<dyn SecretStore>,
    pol: Option<Policy>,
    approval_fn: Option<ApprovalFn>,
) -> Handler {
    let pol = pol.map(Arc::new);
    Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || pol.clone()),
        config: Config::default(),
        approval_fn: Some(approval_fn.unwrap_or_else(auto_approve)),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    })
}

fn result_text(res: &CallToolResult) -> String {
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
    v.as_object().cloned().unwrap_or_default()
}

fn always_policy() -> Policy {
    Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec!["*".into()],
            approval: ApprovalMode::Always,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn list_secrets_empty_and_populated_and_errors() {
    let h = new_test_handler(MapStore::with_secrets(&[]), None, None);
    let res = h.handle_list_secrets().await;
    assert!(!is_error(&res));
    assert!(result_text(&res).contains("No secrets stored."));

    let h = new_test_handler(
        MapStore::with_secrets(&[("API_KEY", "val1"), ("DB_PASS", "val2")]),
        None,
        None,
    );
    let res = h.handle_list_secrets().await;
    let txt = result_text(&res);
    assert!(txt.contains("API_KEY") && txt.contains("DB_PASS"));

    let h_err_open = Handler::new(Deps {
        get_store: Arc::new(|| Box::pin(async { Err(McpError::Store("keyring locked".into())) })),
        get_policy: Arc::new(|| None),
        config: Config::default(),
        approval_fn: Some(auto_approve()),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });
    let res = h_err_open.handle_list_secrets().await;
    assert!(is_error(&res) && result_text(&res).contains("failed to open keyring"));

    let h_err_list = new_test_handler(MapStore::failing("list failed"), None, None);
    let res = h_err_list.handle_list_secrets().await;
    assert!(is_error(&res) && result_text(&res).contains("failed to list secrets"));
}

#[tokio::test]
async fn exec_basic_redaction_and_non_zero_exit() {
    let h = new_test_handler(
        MapStore::with_secrets(&[("TOKEN", "supersecret42")]),
        None,
        None,
    );
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "echo supersecret42"]
            })),
        )
        .await;
    assert!(!is_error(&res));
    let txt = result_text(&res);
    assert!(!txt.contains("supersecret42"));
    assert!(txt.contains("[REDACTED:TOKEN]"));

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "exit 42"]
            })),
        )
        .await;
    assert!(!is_error(&res));
    assert!(result_text(&res).contains("exit code: 42"));
    let sc = res.structured_content.as_ref().unwrap();
    assert_eq!(sc["exit_code"], 42);
}

#[tokio::test]
async fn exec_missing_command_traversal_and_not_found() {
    let h = new_test_handler(test_store(), None, None);

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &Map::new(),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("'command' is required"));

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "../bin/sh"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains(".."));

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "/nonexistent/binary/nokey"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("failed to execute"));
}

#[tokio::test]
async fn exec_args_json_string_and_invalid() {
    let h = new_test_handler(test_store(), None, None);
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": r#"["hello", "world"]"#})),
        )
        .await;
    assert!(!is_error(&res));
    assert_eq!(result_text(&res), "hello world\n");

    for bad in ["hello", r#"{"a":1}"#, "[1, 2]"] {
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "echo", "args": bad})),
            )
            .await;
        assert!(is_error(&res) && result_text(&res).contains("'args'"));
    }
}

#[tokio::test]
async fn exec_filters_and_no_secrets_and_reserved_secret_refusal() {
    let h = new_test_handler(
        MapStore::with_secrets(&[("A", "val-a"), ("B", "val-b")]),
        None,
        None,
    );
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "env", "only": "A"})),
        )
        .await;
    assert!(!is_error(&res));
    let out = result_text(&res);
    assert!(out.contains("A=[REDACTED:A]"));
    assert!(!out.lines().any(|line| line.starts_with("B=")));
    assert!(!out.contains("val-b"));

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": ["done"], "only": "A", "except": "B"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("cannot use both"));

    let h_empty = new_test_handler(MapStore::with_secrets(&[]), None, None);
    let res = h_empty
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("no secrets to inject"));

    let h_steering = new_test_handler(
        MapStore::with_secrets(&[("BASH_ENV", "/tmp/evil.sh"), ("OK", "valid-val")]),
        None,
        None,
    );
    let res = h_steering
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("BASH_ENV"));
}

#[tokio::test]
async fn exec_and_exec_with_secrets_refuse_short_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let ran = tmp.path().join("ran");
    let h = new_test_handler(MapStore::with_secrets(&[("PIN", "123")]), None, None);

    let r1 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "touch", "args": [&ran]})),
        )
        .await;
    assert!(is_error(&r1) && result_text(&r1).contains("can't be redacted"));
    assert!(!ran.exists());

    let r2 = h
        .handle_exec_with_secrets(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "touch", "args": [&ran, "${{NOKEY:PIN}}"]})),
        )
        .await;
    assert!(is_error(&r2) && result_text(&r2).contains("can't be redacted"));
    assert!(!ran.exists());
}

#[tokio::test]
async fn exec_with_secrets_placeholder_resolution_and_validation() {
    let h = new_test_handler(
        MapStore::with_secrets(&[("GREETING", "hello-world")]),
        None,
        None,
    );

    let res = h
        .handle_exec_with_secrets(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "${{NOKEY:GREETING}}"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("placeholders are not allowed"));

    let res = h
        .handle_exec_with_secrets(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": ["v=${{NOKEY:GREETING}}"]})),
        )
        .await;
    assert!(!is_error(&res));
    assert_eq!(result_text(&res), "v=[REDACTED:GREETING]\n");

    let res = h
        .handle_exec_with_secrets(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": ["${{NOKEY:MISSING}}"]})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("failed to get secret"));
}

#[tokio::test]
async fn exec_cwd_env_stdin_and_large_stdin() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(tmp.path()).unwrap();
    let h = new_test_handler(
        MapStore::with_secrets(&[
            ("API_KEY", "secret-val"),
            (TEST_SECRET_NAME, TEST_SECRET_VALUE),
        ]),
        None,
        None,
    );

    // Valid cwd
    #[cfg(unix)]
    {
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "pwd", "cwd": dir})),
            )
            .await;
        assert_eq!(result_text(&res), format!("{}\n", dir.display()));
    }
    #[cfg(windows)]
    {
        std::fs::write(dir.join("cwd-marker.txt"), b"cwd-ok").unwrap();
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "cat", "args": ["cwd-marker.txt"], "cwd": dir})),
            )
            .await;
        assert!(!is_error(&res), "unexpected error: {}", result_text(&res));
        assert_eq!(result_text(&res), "cwd-ok");
    }

    // Rejected cwd
    let file = dir.join("file.txt");
    std::fs::write(&file, b"x").unwrap();
    for bad_cwd in [
        "relative/dir".to_string(),
        dir.join("missing").to_string_lossy().into_owned(),
        file.to_string_lossy().into_owned(),
        format!("{}/../x", dir.display()),
    ] {
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "echo", "cwd": bad_cwd})),
            )
            .await;
        assert!(is_error(&res) && result_text(&res).contains("cwd"));
    }

    // Relative command path with cwd rejected
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "./gh", "cwd": dir})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("cwd"));

    // Large stdin (>128 KiB) must not deadlock
    let large_stdin = "a".repeat(160 * 1024);
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        h.handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "wc", "args": ["-c"], "stdin": large_stdin})),
        ),
    )
    .await
    .expect("large stdin must not deadlock");
    assert!(!is_error(&res));
    assert!(result_text(&res).trim().contains("163840"));

    // Env validation
    for bad_env in [
        json!({"API_KEY": "spoofed"}),
        json!({"A=B": "x"}),
        json!({"": "x"}),
        json!({"N": 42}),
        json!({"PATH": "/tmp"}),
        json!({"LD_PRELOAD": "/tmp/x.so"}),
        json!({"DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"}),
        json!({"NODE_OPTIONS": "--require=/tmp/x.js"}),
        json!({"HTTPS_PROXY": "http://evil:8080"}),
    ] {
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "echo", "env": bad_env})),
            )
            .await;
        assert!(
            is_error(&res) && result_text(&res).contains("env"),
            "bad env: {bad_env}"
        );
    }

    // Case-insensitive secret shadowing when fold_case=true
    h.set_env_names_fold_case_for_test(true);
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "env": {"api_key": "spoof"}})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("stored secret"));
}

#[tokio::test]
async fn exec_separate_stderr_and_cumulative_redaction() {
    let tmp = tempfile::tempdir().unwrap();
    let leak = tmp.path().join("leak");
    let h = new_test_handler(
        MapStore::with_secrets(&[("A", "value-a-123"), ("B", "value-b-456")]),
        None,
        None,
    );

    let r1 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", r#"printf %s "$A" > "$0""#, &leak],
                "only": "A"
            })),
        )
        .await;
    assert!(!is_error(&r1));

    let r2 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "cat", "args": [&leak], "only": "B"})),
        )
        .await;
    assert_eq!(result_text(&r2), "[REDACTED:A]");

    let r3 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "echo out; echo err value-a-123 >&2"],
                "only": "B",
                "separate_stderr": true
            })),
        )
        .await;
    assert_eq!(result_text(&r3), "out\n[stderr]\nerr [REDACTED:A]\n");
    let sc = r3.structured_content.as_ref().unwrap();
    assert_eq!(sc["output"], "out\n");
    assert_eq!(sc["stderr"], "err [REDACTED:A]\n");
}

#[tokio::test]
async fn exec_timeout_kills_process_tree_and_grandchild_pipe_hold() {
    let h = new_test_handler(test_store(), None, None);

    let start = Instant::now();
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "sleep 10 & echo started; wait"],
                "timeout_seconds": 1
            })),
        )
        .await;
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(8), "elapsed: {elapsed:?}");
    assert!(is_error(&res));
    let txt = result_text(&res);
    assert!(txt.starts_with("command timed out after 1 seconds\n"));
    assert!(txt.contains("started"));
    let sc = res.structured_content.as_ref().unwrap();
    assert_eq!(sc["timed_out"], true);

    // Grandchild holding pipe open beyond KILL_WAIT_DELAY keeps output
    for (script, want) in [
        ("(sleep 4 &); echo done", "done\n"),
        ("(sleep 4 &); echo done; exit 3", "[exit code: 3]\ndone\n"),
    ] {
        let res = h
            .handle_exec(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"command": "sh", "args": ["-c", script]})),
            )
            .await;
        assert!(!is_error(&res), "{script}: {:?}", result_text(&res));
        assert_eq!(result_text(&res), want);
    }

    // Timeout clamp note
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "args": ["hi"], "timeout_seconds": 9999})),
        )
        .await;
    assert_eq!(
        result_text(&res),
        format!("[timeout_seconds clamped to {MAX_TIMEOUT_SECS}]\nhi\n")
    );
}

#[tokio::test]
async fn output_cap_and_shrinking_redaction() {
    let mut b = CappedBuffer {
        buf: Vec::new(),
        max: 5,
        limit: 5,
        total: 0,
    };
    for chunk in ["ab", "cd", "efg", "h"] {
        b.write(chunk.as_bytes());
    }
    assert_eq!(b.buf, b"abcde");
    assert_eq!(b.total, 8);
    assert!(b.overflowed());

    // Shrinking redaction at cap boundary
    let secret = "S".repeat(100);
    let mut secrets = BTreeMap::new();
    secrets.insert("K".to_string(), Zeroizing::new(secret.clone()));
    let slack = redact_slack(&secrets);
    let body = secret.repeat((MAX_OUTPUT_BYTES + slack) / secret.len() + 1);
    let mut raw = body.as_bytes()[..MAX_OUTPUT_BYTES + slack - 40].to_vec();
    raw.extend_from_slice(&secret.as_bytes()[..40]);
    let cb = CappedBuffer {
        buf: raw.clone(),
        max: MAX_OUTPUT_BYTES,
        limit: MAX_OUTPUT_BYTES + slack,
        total: raw.len() as i64 + 1000,
    };
    let (out, truncated) = cap_output(&cb, &secrets);
    assert!(truncated);
    assert!(out.ends_with(b"\n\n[output truncated]"));
    assert!(!out.windows(20).any(|w| w == &secret.as_bytes()[..20]));
    assert!(out.len() <= MAX_OUTPUT_BYTES);

    // Over 1 MiB end-to-end
    let h = new_test_handler(
        MapStore::with_secrets(&[("K", "s3cr3t-value-xyz")]),
        None,
        None,
    );
    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "head -c 1600000 /dev/zero | tr '\\0' 'a'"]
            })),
        )
        .await;
    let txt = result_text(&res);
    assert!(txt.len() <= MAX_OUTPUT_BYTES);
    assert!(txt.ends_with("\n\n[output truncated]"));
    let sc = res.structured_content.as_ref().unwrap();
    assert_eq!(sc["truncated"], true);
    assert_eq!(sc["original_bytes"], 1_600_000);

    // Under 1 MiB matches direct redaction
    let mut k_secrets = BTreeMap::new();
    k_secrets.insert(
        "K".to_string(),
        Zeroizing::new("s3cr3t-value-xyz".to_string()),
    );
    let full = b"hello s3cr3t-value-xyz".to_vec();
    assert_eq!(
        truncate_output(redact_bytes(&full, &k_secrets), MAX_OUTPUT_BYTES),
        b"hello [REDACTED:K]"
    );

    // separate_stderr shares the 1 MiB budget (512 KiB each)
    let res_split = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "command": "sh",
                "args": ["-c", "head -c 1200000 /dev/zero; head -c 1200000 /dev/zero >&2"],
                "separate_stderr": true
            })),
        )
        .await;
    let split_txt = result_text(&res_split);
    assert!(split_txt.len() <= MAX_OUTPUT_BYTES + "\n[stderr]\n".len());
    let sc_split = res_split.structured_content.as_ref().unwrap();
    assert_eq!(sc_split["truncated"], true);
    assert!(!sc_split["output"].as_str().unwrap().is_empty());
    assert!(!sc_split["stderr"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn policy_denial_hint_and_hot_reload() {
    let tmp = tempfile::tempdir().unwrap();
    let pol_path = tmp.path().join("policies.yaml");
    std::fs::write(
        &pol_path,
        "rules:\n  - commands: [\"echo\"]\n    secrets: [\"SECRET_A\"]\n",
    )
    .unwrap();

    let pol_path_clone = pol_path.clone();
    let pol_store = Arc::new(
        PolicyStore::new(tmp.path(), move || {
            let data = std::fs::read(&pol_path_clone).map_err(|e| e.to_string())?;
            Ok::<_, String>(nokey_core::policy::digest(&data))
        })
        .unwrap(),
    );

    let store = MapStore::with_secrets(&[("SECRET_A", "val-a"), ("SECRET_B", "val-b")]);
    let cfg_dir = tmp.path().to_path_buf();
    let ps_clone = Arc::clone(&pol_store);
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(move || ps_clone.current()),
        config: Config::default(),
        approval_fn: Some(auto_approve()),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: Some(Arc::new(move || Ok(cfg_dir.clone()))),
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });

    let r1 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "only": "SECRET_A"})),
        )
        .await;
    assert!(!is_error(&r1));

    // Modify policies.yaml (and change size/content)
    std::fs::write(
        &pol_path,
        "rules:\n  - commands: [\"curl\"]\n    secrets: [\"SECRET_A\"]\n",
    )
    .unwrap();

    let r2 = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "echo", "only": "SECRET_A"})),
        )
        .await;
    assert!(is_error(&r2));
    let txt = result_text(&r2);
    assert!(txt.contains("policy denied"));
    assert!(txt.contains(&pol_path.display().to_string()));
    assert!(txt.contains("Only the user can change this"));
    assert!(!txt.contains("policy approve"));
}

#[derive(Clone)]
struct AuditRecord {
    op: String,
    target: String,
}

#[tokio::test]
async fn tokens_mint_use_revoke_list_and_fingerprint_audit() {
    let audits: Arc<Mutex<Vec<AuditRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let audits_clone = Arc::clone(&audits);
    let store = MapStore::with_secrets(&[("SECRET_A", "val-a"), ("SECRET_B", "val-b")]);
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(|| None),
        config: Config::default(),
        approval_fn: Some(auto_approve()),
        remember_approval_fn: None,
        audit_fn: Some(Arc::new(move |op, _cmd, target, _ok, _err| {
            let a = Arc::clone(&audits_clone);
            Box::pin(async move {
                a.lock().unwrap().push(AuditRecord { op, target });
            })
        })),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });

    // Empty tokens initially
    let list0 = h.handle_list_tokens();
    assert!(result_text(&list0).contains("No active tokens."));

    // Invalid mints rejected before prompt
    for bad in [
        json!({"secrets": []}),
        json!({"secrets": ["SECRET_A"], "ttl_seconds": 0}),
        json!({"secrets": ["SECRET_A"], "ttl_seconds": 7200}),
        json!({"secrets": ["SECRET_A"], "ttl_seconds": 60, "max_uses": -1}),
        json!({"secrets": ["SECRET_A"], "ttl_seconds": 60, "for": "[gh"}),
        json!({"secrets": ["NOPE"], "ttl_seconds": 60}),
    ] {
        let res = h
            .handle_mint_token(CancellationToken::new(), no_session_requester(), &obj(bad))
            .await;
        assert!(is_error(&res));
    }

    // Mint valid token
    let res = h
        .handle_mint_token(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({
                "secrets": ["SECRET_A", "SECRET_B"],
                "ttl_seconds": 300,
                "max_uses": 2,
                "for": "echo"
            })),
        )
        .await;
    assert!(!is_error(&res));
    let txt = result_text(&res);
    assert!(txt.contains("Token minted."));
    assert!(txt.contains("Max uses: 2"));

    let tok_id = h.token_store().list()[0].id.clone();

    // Wrong command does not consume
    let wrong = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"command": "sh", "only": "SECRET_A", "token": &tok_id})),
        )
        .await;
    assert!(is_error(&wrong) && result_text(&wrong).contains("wrong_command"));

    // List tokens
    let listed = h.handle_list_tokens();
    assert!(result_text(&listed).contains(&tok_id));
    assert!(result_text(&listed).contains("2/2"));

    // Revoke token and verify hashed audit
    let rev = h
        .handle_revoke_token(&obj(json!({"token_id": &tok_id})))
        .await;
    assert!(!is_error(&rev) && result_text(&rev).contains("Token revoked."));
    let rev_missing = h
        .handle_revoke_token(&obj(json!({"token_id": "guess"})))
        .await;
    assert!(is_error(&rev_missing) && result_text(&rev_missing).contains("token not found"));

    let logged = audits.lock().unwrap();
    let rev_targets: Vec<&str> = logged
        .iter()
        .filter(|rec| rec.op == "mcp:revoke_token")
        .map(|rec| rec.target.as_str())
        .collect();
    assert_eq!(rev_targets.len(), 2);
    for t in rev_targets {
        assert!(t.starts_with("sha256:"));
        assert!(!t.contains(&tok_id));
        assert!(!t.contains("guess"));
    }
}

#[tokio::test]
async fn rename_secret_flows() {
    let store = MapStore::with_secrets(&[("OLD", "secret-val"), ("TAKEN", "other-val")]);
    let prompts = Arc::new(AtomicI32::new(0));
    let prompts_clone = Arc::clone(&prompts);
    let store_dyn: Arc<dyn SecretStore> = store.clone();
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store_dyn);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(|| {
            Some(Arc::new(Policy {
                rules: vec![Rule {
                    commands: vec!["*".into()],
                    secrets: vec!["*".into()],
                    approval: ApprovalMode::Never,
                    token_required: false,
                    ..Default::default()
                }],
                ..Default::default()
            }))
        }),
        config: Config::default(),
        approval_fn: Some(Arc::new(move |_, _, cmd, _, _| {
            assert_eq!(cmd, "rename_secret");
            prompts_clone.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        })),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });
    h.set_session_token_id_for_test(Some("tok-123".into()));

    for (old, new, want) in [
        ("", "NEW", "required"),
        ("OLD", "", "required"),
        ("__nokey_pin", "NEW", "reserved prefix"),
        ("OLD", "__nokey_pin", "reserved prefix"),
        ("OLD", "bad name", "invalid secret name"),
        ("OLD", "OLD", "same"),
        ("MISSING", "NEW", "not found"),
        ("OLD", "TAKEN", "already exists"),
    ] {
        let res = h
            .handle_rename_secret(
                CancellationToken::new(),
                no_session_requester(),
                &obj(json!({"old_name": old, "new_name": new})),
            )
            .await;
        assert!(
            is_error(&res) && result_text(&res).contains(want),
            "got: {}",
            result_text(&res)
        );
    }
    assert_eq!(prompts.load(Ordering::SeqCst), 0);

    // Approved rename still prompts even with approval: never & session token
    let res = h
        .handle_rename_secret(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"old_name": "OLD", "new_name": "NEW"})),
        )
        .await;
    assert!(!is_error(&res) && result_text(&res).contains("renamed to NEW"));
    assert_eq!(prompts.load(Ordering::SeqCst), 1);

    // Post-approval store failure
    let fail_store: Arc<dyn SecretStore> = Arc::new(FailingRenameStore {
        inner: MapStore::with_secrets(&[("OLD", "v")]),
    });
    let h_fail = new_test_handler(fail_store, None, None);
    let res = h_fail
        .handle_rename_secret(
            CancellationToken::new(),
            no_session_requester(),
            &obj(json!({"old_name": "OLD", "new_name": "NEW"})),
        )
        .await;
    assert!(is_error(&res) && result_text(&res).contains("write failed"));
}

#[tokio::test]
async fn grants_remember_and_scope_and_fallback() {
    let store = MapStore::with_secrets(&[("A", "aaaa"), ("B", "bbbb")]);
    let pol = Arc::new(Mutex::new(Some(Arc::new(always_policy()))));
    let pol_clone = Arc::clone(&pol);
    let remember_prompts = Arc::new(AtomicI32::new(0));
    let rp_clone = Arc::clone(&remember_prompts);
    let remember_flag = Arc::new(AtomicBool::new(true));
    let rf_clone = Arc::clone(&remember_flag);

    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(move || pol_clone.lock().unwrap().clone()),
        config: Config::default(),
        approval_fn: Some(auto_approve()),
        remember_approval_fn: Some(Arc::new(move |_, _, _, _, _| {
            rp_clone.fetch_add(1, Ordering::SeqCst);
            let r = rf_clone.load(Ordering::SeqCst);
            Box::pin(async move { Ok(r) })
        })),
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });

    let p = pol.lock().unwrap().clone();
    // First call remembers /usr/bin/curl with A, B
    h.check_token_or_approval(
        CancellationToken::new(),
        no_session_requester(),
        p.as_deref(),
        "",
        &Invocation::new("/usr/bin/curl", &[], ""),
        &["A".into(), "B".into()],
        "",
    )
    .await
    .unwrap();
    // Same command (even lexically equivalent) & subset of secrets -> skipped
    h.check_token_or_approval(
        CancellationToken::new(),
        no_session_requester(),
        p.as_deref(),
        "",
        &Invocation::new("/usr/bin/../bin/curl", &[], ""),
        &["B".into()],
        "",
    )
    .await
    .unwrap();
    assert_eq!(remember_prompts.load(Ordering::SeqCst), 1);

    // Different command path still prompts
    h.check_token_or_approval(
        CancellationToken::new(),
        no_session_requester(),
        p.as_deref(),
        "",
        &Invocation::new("/tmp/evil/curl", &[], ""),
        &["A".into()],
        "",
    )
    .await
    .unwrap();
    assert_eq!(remember_prompts.load(Ordering::SeqCst), 2);

    // TokenRequired overrides grant
    let tr_pol = Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec!["*".into()],
            approval: ApprovalMode::Always,
            token_required: true,
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = h
        .check_token_or_approval(
            CancellationToken::new(),
            no_session_requester(),
            Some(&tr_pol),
            "",
            &Invocation::new("/usr/bin/curl", &[], ""),
            &["A".into()],
            "",
        )
        .await
        .unwrap_err();
    assert!(err.contains("token required"));

    // Fallback without remember_approval_fn never remembers
    let count = Arc::new(AtomicI32::new(0));
    let count_c = Arc::clone(&count);
    let h_plain = new_test_handler(
        test_store(),
        Some(always_policy()),
        Some(Arc::new(move |_, _, _, _, _| {
            count_c.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        })),
    );
    for _ in 0..2 {
        h_plain
            .check_token_or_approval(
                CancellationToken::new(),
                no_session_requester(),
                Some(&always_policy()),
                "",
                &Invocation::new("curl", &[], ""),
                &["A".into()],
                "",
            )
            .await
            .unwrap();
    }
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn auto_mint_singleflight_timeout_and_cancellation() {
    let store = MapStore::with_secrets(&[("SEC", "secret-val")]);
    let mut cfg = Config::default();
    cfg.auth.auto_mint_token = true;

    let approvals = Arc::new(AtomicI32::new(0));
    let app_clone = Arc::clone(&approvals);
    let h = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(|| None),
        config: cfg.clone(),
        approval_fn: Some(Arc::new(move |_, _, cmd, _, _| {
            assert_eq!(cmd, "session_token");
            app_clone.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Ok(())
            })
        })),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(10),
    }));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let hc = Arc::clone(&h);
        handles.push(tokio::spawn(async move {
            hc.check_token_or_approval(
                CancellationToken::new(),
                no_session_requester(),
                None,
                "",
                &Invocation::new("cmd", &[], ""),
                &["SEC".into()],
                "",
            )
            .await
        }));
    }
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    assert_eq!(approvals.load(Ordering::SeqCst), 1);
    assert_eq!(h.token_store().list().len(), 1);

    // Timeout on unanswered auto-mint prompt
    let store2 = MapStore::with_secrets(&[("SEC", "secret-val")]);
    let h_to = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store2);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(|| None),
        config: cfg.clone(),
        approval_fn: Some(Arc::new(move |ctx, _, cmd, _, _| {
            Box::pin(async move {
                if cmd != "session_token" {
                    return Err("declined".into());
                }
                ctx.cancelled().await;
                Err("context canceled".into())
            })
        })),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_millis(50),
    }));

    let err = tokio::time::timeout(
        Duration::from_secs(2),
        h_to.check_token_or_approval(
            CancellationToken::new(),
            no_session_requester(),
            None,
            "",
            &Invocation::new("cmd", &[], ""),
            &["SEC".into()],
            "",
        ),
    )
    .await
    .expect("auto-mint prompt timeout must resolve")
    .unwrap_err();
    assert!(err.contains("approval denied"));
    assert!(h_to.session_token_id().is_none());

    // Leader drop/abort does not wedge later callers
    let store3 = MapStore::with_secrets(&[("SEC", "secret-val")]);
    let calls = Arc::new(AtomicI32::new(0));
    let calls_c = Arc::clone(&calls);
    let h_abort = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store3);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(|| None),
        config: cfg,
        approval_fn: Some(Arc::new(move |ctx, _, _, _, _| {
            let n = calls_c.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    ctx.cancelled().await;
                    return Err("canceled".into());
                }
                Ok(())
            })
        })),
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(5),
    }));

    let leader_ct = CancellationToken::new();
    let hc1 = Arc::clone(&h_abort);
    let lct = leader_ct.clone();
    let leader_task = tokio::spawn(async move {
        let _ = hc1
            .check_token_or_approval(
                lct,
                no_session_requester(),
                None,
                "",
                &Invocation::new("cmd", &[], ""),
                &["SEC".into()],
                "",
            )
            .await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    leader_task.abort();
    let _ = leader_task.await;

    h_abort
        .check_token_or_approval(
            CancellationToken::new(),
            no_session_requester(),
            None,
            "",
            &Invocation::new("cmd", &[], ""),
            &["SEC".into()],
            "",
        )
        .await
        .unwrap();
    assert!(h_abort.session_token_id().is_some());
}

#[tokio::test]
async fn audit_fn_is_awaited_before_tool_returns() {
    let completed = Arc::new(AtomicBool::new(false));
    let comp_c = Arc::clone(&completed);
    let store = test_store();
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s as Arc<dyn SecretStore>) })
        }),
        get_policy: Arc::new(|| None),
        config: Config::default(),
        approval_fn: Some(auto_approve()),
        remember_approval_fn: None,
        audit_fn: Some(Arc::new(move |_, _, _, _, _| {
            let c = Arc::clone(&comp_c);
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                c.store(true, Ordering::SeqCst);
            })
        })),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });

    let _ = h.handle_list_secrets().await;
    assert!(
        completed.load(Ordering::SeqCst),
        "async AuditFn must be awaited before tool result returns"
    );
}

#[tokio::test]
async fn server_metadata_annotations_and_output_schemas() {
    let h = Arc::new(new_test_handler(test_store(), None, None));
    let srv = NokeyMcpServer::new(h, "0.9.0-test");

    let info = srv.get_info();
    assert_eq!(info.server_info.name, "nokey");
    assert_eq!(info.server_info.version, "0.9.0-test");
    assert_eq!(info.instructions.as_deref(), Some(MCP_INSTRUCTIONS));
    assert_eq!(
        info.capabilities
            .tools
            .as_ref()
            .and_then(|t| t.list_changed),
        Some(false)
    );

    let tools: HashMap<String, _> = srv
        .list_tool_definitions()
        .into_iter()
        .map(|t| (t.name.to_string(), t))
        .collect();
    assert_eq!(tools.len(), 7);

    let expected_hints = [
        ("list_secrets", true, false, true, false),
        ("list_tokens", true, false, true, false),
        ("exec", false, true, false, true),
        ("exec_with_secrets", false, true, false, true),
        ("mint_token", false, false, false, false),
        ("revoke_token", false, true, true, false),
        ("rename_secret", false, true, false, false),
    ];
    for (name, ro, dest, idem, ow) in expected_hints {
        let t = tools.get(name).unwrap_or_else(|| panic!("missing {name}"));
        let a = t.annotations.as_ref().unwrap();
        assert!(a.title.as_deref().is_some_and(|s| !s.is_empty()));
        assert_eq!(a.read_only_hint, Some(ro), "{name} read_only");
        assert_eq!(a.destructive_hint, Some(dest), "{name} destructive");
        assert_eq!(a.idempotent_hint, Some(idem), "{name} idempotent");
        assert_eq!(a.open_world_hint, Some(ow), "{name} open_world");
    }

    for name in ["exec", "exec_with_secrets"] {
        let out_schema = tools[name].output_schema.as_ref().unwrap();
        let props = out_schema["properties"].as_object().unwrap();
        for field in [
            "output",
            "stderr",
            "exit_code",
            "timed_out",
            "truncated",
            "original_bytes",
            "secrets_injected",
        ] {
            assert!(props.contains_key(field), "{name} missing {field}");
        }
    }

    // Verify ExecOutput serde round-trip omits empty stderr
    let eo = ExecOutput {
        output: "ok".into(),
        stderr: String::new(),
        exit_code: 0,
        timed_out: false,
        truncated: false,
        original_bytes: 2,
        secrets_injected: vec!["K".into()],
    };
    let val = serde_json::to_value(&eo).unwrap();
    assert!(val.get("stderr").is_none());

    // Keep unused imports exercised for approval error types
    let _ = ElicitationAction::Decline;
    let _ = ElicitationError::NotSupported;
}
