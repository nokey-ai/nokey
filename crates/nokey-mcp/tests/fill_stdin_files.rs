//! `exec_with_secrets` filling placeholders in stdin and in template files.
#![cfg(unix)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::policy::{ApprovalMode, Policy, Rule};
use nokey_core::sensitive::Zeroizing;
use nokey_mcp::{Deps, Handler, McpError, SecretStore, no_session_requester};
use rmcp::model::CallToolResult;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

const TOKEN: &str = "nk-token-3b9d71";
const PASS: &str = "nk-pass-e02c55";

struct MapStore(HashMap<String, String>);

#[async_trait]
impl SecretStore for MapStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        self.0
            .get(name)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| McpError::Store(format!("secret not found: {name}")))
    }
    async fn list(&self) -> Result<Vec<String>, McpError> {
        Ok(self.0.keys().cloned().collect())
    }
    async fn rename(&self, _old: &str, _new: &str) -> Result<(), McpError> {
        Err(McpError::Store("not supported".into()))
    }
}

/// What the handler showed the user and wrote to the audit log.
#[derive(Default)]
struct Seen {
    approvals: Mutex<Vec<(Vec<String>, String)>>,
    audits: Mutex<Vec<(String, String, bool)>>,
}

fn handler(pol: Option<Policy>) -> (Handler, Arc<Seen>) {
    let store: Arc<dyn SecretStore> = Arc::new(MapStore(HashMap::from([
        ("TOKEN".to_string(), TOKEN.to_string()),
        ("PASS".to_string(), PASS.to_string()),
    ])));
    let pol = pol.map(Arc::new);
    let seen = Arc::new(Seen::default());
    let (for_approval, for_audit) = (Arc::clone(&seen), Arc::clone(&seen));
    let h = Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || pol.clone()),
        config: Config::default(),
        approval_fn: Some(Arc::new(move |_, _, _, names, detail| {
            for_approval.approvals.lock().unwrap().push((names, detail));
            Box::pin(async { Ok(()) })
        })),
        remember_approval_fn: None,
        audit_fn: Some(Arc::new(move |op, _cmd, target, ok, _err| {
            for_audit.audits.lock().unwrap().push((op, target, ok));
            Box::pin(async {})
        })),
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    });
    (h, seen)
}

async fn run(h: &Handler, params: Value) -> CallToolResult {
    h.handle_exec_with_secrets(
        CancellationToken::new(),
        no_session_requester(),
        params.as_object().unwrap(),
    )
    .await
}

fn text(res: &CallToolResult) -> String {
    res.content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.as_str()))
        .collect()
}

fn is_error(res: &CallToolResult) -> bool {
    res.is_error.unwrap_or(false)
}

fn file_arg(path: &Path) -> String {
    format!("${{{{NOKEY_FILE:{}}}}}", path.display())
}

/// Allows only `secret`, without asking.
fn only_policy(secret: &str) -> Policy {
    Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec![secret.into()],
            approval: ApprovalMode::Never,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[tokio::test]
async fn stdin_is_filled_only_when_asked() {
    let (h, seen) = handler(None);
    let script = "read -r line; [ \"$line\" = \"login:$1\" ] && echo filled; echo \"$line\"";

    let res = run(
        &h,
        json!({
            "command": "sh",
            "args": ["-c", "cat", "sh", "${{NOKEY:TOKEN}}"],
            "stdin": "login:${{NOKEY:PASS}}\n",
        }),
    )
    .await;
    assert_eq!(text(&res), "login:${{NOKEY:PASS}}\n");
    assert_eq!(seen.approvals.lock().unwrap()[0].0, ["TOKEN"]);

    let res = run(
        &h,
        json!({
            "command": "sh",
            "args": ["-c", script, "sh", "${{NOKEY:PASS}}"],
            "stdin": "login:${{NOKEY:PASS}}\n",
            "fill_stdin": true,
        }),
    )
    .await;
    assert!(!is_error(&res), "{}", text(&res));
    assert_eq!(text(&res), "filled\nlogin:[REDACTED:PASS]\n");
    assert_eq!(
        res.structured_content.as_ref().unwrap()["secrets_injected"],
        json!(["PASS"])
    );

    let approvals = seen.approvals.lock().unwrap();
    assert_eq!(approvals[1].0, ["PASS"]);
    assert!(
        approvals[1]
            .1
            .contains("stdin: its ${{NOKEY:NAME}} placeholders are filled")
    );
    assert!(!approvals[1].1.contains(PASS));
    let audits = seen.audits.lock().unwrap();
    assert_eq!(
        audits.last().unwrap(),
        &(
            "mcp:exec_with_secrets".to_string(),
            "PASS".to_string(),
            true
        )
    );
}

#[tokio::test]
async fn large_stdin_is_filled_across_pipe_chunk_boundaries() {
    let (h, _) = handler(None);
    // Placeholders straddle the 8 KiB read size and the 64 KiB pipe buffer.
    let placeholder = "${{NOKEY:PASS}}";
    let mut stdin = String::new();
    for boundary in [8192, 65536, 131_072] {
        stdin.push_str(&"x".repeat(boundary - 7 - stdin.len()));
        stdin.push_str(placeholder);
    }
    stdin.push_str(&"y".repeat(50_000));
    let expected_len = stdin.len() - 3 * placeholder.len() + 3 * PASS.len();

    let res = run(
        &h,
        json!({
            "command": "sh",
            "args": ["-c", "tee /dev/stderr | wc -c >&2; true"],
            "stdin": stdin,
            "fill_stdin": true,
            "separate_stderr": true,
        }),
    )
    .await;
    let out = res.structured_content.as_ref().unwrap();
    let stderr = out["stderr"].as_str().unwrap();
    assert_eq!(stderr.matches("[REDACTED:PASS]").count(), 3);
    assert!(!stderr.contains(PASS) && !stderr.contains(placeholder));
    assert!(
        stderr.trim_end().ends_with(&expected_len.to_string()),
        "{expected_len}"
    );
}

#[tokio::test]
async fn file_is_filled_in_memory_and_left_alone_on_disk() {
    let (h, seen) = handler(None);
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let template = dir.join("app.conf");
    let expected = dir.join("expected");
    // Not UTF-8, and larger than a pipe buffer.
    let filler = vec![0xfe_u8; 200_000];
    let content = |token: &str, pass: &str| {
        let parts: [&[u8]; 7] = [
            b"\xff\x00token=",
            token.as_bytes(),
            b"\n",
            &filler,
            b"pass=",
            pass.as_bytes(),
            b"\x80",
        ];
        parts.concat()
    };
    let original = content("${{NOKEY:TOKEN}}", "${{NOKEY:PASS}}");
    std::fs::write(&template, &original).unwrap();
    std::fs::write(&expected, content(TOKEN, PASS)).unwrap();

    let res = run(
        &h,
        json!({
            "command": "sh",
            "args": ["-c", "cmp \"${1#--config=}\" \"$2\" && echo same; echo \"$1\"; [ \"${1#--config=}\" != \"$3\" ] && head -c 23 \"$3\"",
                     "sh", format!("--config={}", file_arg(&template)), expected, file_arg(&template)],
        }),
    )
    .await;
    assert!(!is_error(&res), "{}", text(&res));
    let out = text(&res);
    assert!(out.starts_with("same\n--config=/dev/fd/"), "{out}");
    assert!(out.contains("token=[REDACTED:TOKEN]") && !out.contains(TOKEN));

    assert_eq!(std::fs::read(&template).unwrap(), original);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

    let approvals = seen.approvals.lock().unwrap();
    assert_eq!(approvals[0].0, ["PASS", "TOKEN"]);
    assert!(approvals[0].1.contains(&file_arg(&template)));
    let audits = seen.audits.lock().unwrap();
    assert_eq!(
        audits.last().unwrap(),
        &(
            "mcp:exec_with_secrets".to_string(),
            "PASS,TOKEN".to_string(),
            true
        )
    );
}

#[tokio::test]
async fn policy_and_unknown_names_stop_the_command_before_it_starts() {
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    let marker = dir.join("ran");
    let template = dir.join("t.conf");
    let touch = json!(["-c", "touch \"$1\"", "sh", marker, "${{NOKEY:TOKEN}}"]);

    // TOKEN is allowed; PASS, named only in stdin or only in the file, is not.
    let (h, seen) = handler(Some(only_policy("TOKEN")));
    std::fs::write(&template, "pass=${{NOKEY:PASS}}").unwrap();
    let mut with_file = touch.as_array().unwrap().clone();
    with_file.push(json!(file_arg(&template)));
    for params in [
        json!({"command": "sh", "args": touch, "stdin": "${{NOKEY:PASS}}", "fill_stdin": true}),
        json!({"command": "sh", "args": with_file}),
    ] {
        let res = run(&h, params).await;
        assert!(
            is_error(&res) && text(&res).contains("PASS"),
            "{}",
            text(&res)
        );
        let audits = seen.audits.lock().unwrap();
        let (op, target, ok) = audits.last().unwrap();
        assert_eq!(op, "mcp:exec_with_secrets:policy_deny");
        assert!(target.contains("PASS") && !ok);
    }

    // A name that is not stored.
    let (h, _) = handler(None);
    std::fs::write(&template, "x=${{NOKEY:NOPE}}").unwrap();
    let mut with_file = touch.as_array().unwrap().clone();
    with_file.push(json!(file_arg(&template)));
    for params in [
        json!({"command": "sh", "args": touch, "stdin": "${{NOKEY:NOPE}}", "fill_stdin": true}),
        json!({"command": "sh", "args": with_file}),
    ] {
        let res = run(&h, params).await;
        assert!(
            is_error(&res) && text(&res).contains("NOPE"),
            "{}",
            text(&res)
        );
    }

    assert!(!marker.exists());
}

#[tokio::test]
async fn bad_file_placeholders_and_misplaced_fill_stdin_are_refused() {
    let (h, _) = handler(None);
    let dir = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();

    let res = run(
        &h,
        json!({"command": "cat", "args": ["${{NOKEY_FILE:relative.conf}}"]}),
    )
    .await;
    assert!(
        is_error(&res) && text(&res).contains("must be absolute"),
        "{}",
        text(&res)
    );

    let res = run(
        &h,
        json!({"command": "cat", "args": [file_arg(&dir.join("missing"))]}),
    )
    .await;
    assert!(
        is_error(&res) && text(&res).contains("regular file"),
        "{}",
        text(&res)
    );

    // A file without placeholders asks for no secret, like args without any.
    let plain = dir.join("plain");
    std::fs::write(&plain, "nothing here").unwrap();
    let res = run(&h, json!({"command": "cat", "args": [file_arg(&plain)]})).await;
    assert!(is_error(&res) && text(&res).contains("no secrets to inject"));

    let many: Vec<String> = (0..17)
        .map(|i| file_arg(&dir.join(i.to_string())))
        .collect();
    let res = run(&h, json!({"command": "cat", "args": many})).await;
    assert!(
        is_error(&res) && text(&res).contains("at most 16"),
        "{}",
        text(&res)
    );

    let res = h
        .handle_exec(
            CancellationToken::new(),
            no_session_requester(),
            json!({"command": "cat", "stdin": "${{NOKEY:PASS}}", "fill_stdin": true})
                .as_object()
                .unwrap(),
        )
        .await;
    assert!(is_error(&res) && text(&res).contains("only for exec_with_secrets"));
}
