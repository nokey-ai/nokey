use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::policy::{ApprovalMode, Policy, Rule};
use nokey_core::sensitive::Zeroizing;
use nokey_mcp::{Deps, Handler, MCP_INSTRUCTIONS, McpError, SecretStore, serve_transport};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

struct MemStore {
    secrets: Mutex<HashMap<String, String>>,
}

impl MemStore {
    fn new(pairs: &[(&str, &str)]) -> Arc<Self> {
        let mut map = HashMap::new();
        for (k, v) in pairs {
            map.insert((*k).to_string(), (*v).to_string());
        }
        Arc::new(Self {
            secrets: Mutex::new(map),
        })
    }
}

#[async_trait]
impl SecretStore for MemStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        self.secrets
            .lock()
            .unwrap()
            .get(name)
            .map(|v| Zeroizing::new(v.clone()))
            .ok_or_else(|| McpError::Store(format!("secret not found: {name}")))
    }

    async fn list(&self) -> Result<Vec<String>, McpError> {
        let mut keys: Vec<String> = self.secrets.lock().unwrap().keys().cloned().collect();
        keys.sort();
        Ok(keys)
    }

    async fn rename(&self, old_name: &str, new_name: &str) -> Result<(), McpError> {
        let mut guard = self.secrets.lock().unwrap();
        let val = guard
            .remove(old_name)
            .ok_or_else(|| McpError::Store(format!("secret not found: {old_name}")))?;
        guard.insert(new_name.to_string(), val);
        Ok(())
    }
}

struct JsonRpcClient {
    reader: tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
}

impl JsonRpcClient {
    async fn send(&mut self, msg: &Value) {
        let line = format!("{}\n", serde_json::to_string(msg).unwrap());
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn recv(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(5), self.reader.next_line())
            .await
            .expect("timed out waiting for MCP server message")
            .unwrap()
            .expect("EOF from MCP server");
        serde_json::from_str(&line).unwrap()
    }

    async fn initialize(&mut self, capabilities: Value) -> Value {
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": capabilities,
                "clientInfo": { "name": "test-client", "version": "1.0.0" }
            }
        }))
        .await;
        let resp = self.recv().await;
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await;
        resp
    }
}

fn spawn_test_server(
    store: Arc<dyn SecretStore>,
    pol: Option<Policy>,
) -> (JsonRpcClient, tokio::task::JoinHandle<Result<(), McpError>>) {
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (srv_read, srv_write) = tokio::io::split(server_stream);
    let (cli_read, cli_write) = tokio::io::split(client_stream);

    let pol = pol.map(Arc::new);
    let handler = Arc::new(Handler::new(Deps {
        get_store: Arc::new(move || {
            let s = Arc::clone(&store);
            Box::pin(async move { Ok(s) })
        }),
        get_policy: Arc::new(move || pol.clone()),
        config: Config::default(),
        approval_fn: None, // default RmcpRequester elicitation!
        remember_approval_fn: None,
        audit_fn: None,
        get_config_dir: None,
        auto_mint_prompt_timeout: Duration::from_secs(180),
    }));

    let task = tokio::spawn(serve_transport(handler, "0.9.0", (srv_read, srv_write)));
    let client = JsonRpcClient {
        reader: BufReader::new(cli_read).lines(),
        writer: cli_write,
    };
    (client, task)
}

#[tokio::test]
async fn mcp_roundtrip_tools_and_elicitation_accept_remember_decline_cancel() {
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
    let (mut client, srv_task) =
        spawn_test_server(MemStore::new(&[("API_KEY", "super-secret-xyz")]), Some(pol));

    let init = client.initialize(json!({ "elicitation": {} })).await;
    assert_eq!(init["result"]["serverInfo"]["name"], "nokey");
    assert_eq!(init["result"]["instructions"], MCP_INSTRUCTIONS);

    // tools/list returns all 7 tools
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .await;
    let list_resp = client.recv().await;
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);

    // list_secrets works
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }))
        .await;
    let ls_resp = client.recv().await;
    assert_eq!(ls_resp["result"]["isError"], false);
    assert_eq!(ls_resp["result"]["content"][0]["text"], "API_KEY");

    // Invalid params return isError: true rather than -32602
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "exec", "arguments": {} }
        }))
        .await;
    let bad_resp = client.recv().await;
    assert_eq!(bad_resp["result"]["isError"], true);
    assert!(
        bad_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("'command' is required")
    );

    // exec_with_secrets triggers elicitation/create; client accepts with remember: true
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "exec_with_secrets",
                "arguments": {
                    "command": "echo",
                    "args": ["val=${{NOKEY:API_KEY}}"]
                }
            }
        }))
        .await;

    let elicit_req = client.recv().await;
    assert_eq!(elicit_req["method"], "elicitation/create");
    assert!(
        elicit_req["params"]["message"]
            .as_str()
            .unwrap()
            .contains("API_KEY")
    );
    let schema = &elicit_req["params"]["requestedSchema"];
    assert_eq!(schema["properties"]["remember"]["type"], "boolean");
    assert!(schema.get("required").is_none());

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": elicit_req["id"],
            "result": {
                "action": "accept",
                "content": { "remember": true }
            }
        }))
        .await;

    let exec_resp = client.recv().await;
    assert_eq!(exec_resp["id"], 5);
    assert_eq!(exec_resp["result"]["isError"], false);
    assert_eq!(
        exec_resp["result"]["content"][0]["text"],
        "val=[REDACTED:API_KEY]\n"
    );
    assert_eq!(
        exec_resp["result"]["structuredContent"]["secrets_injected"],
        json!(["API_KEY"])
    );

    // Second call to same command with same secret skips elicitation!
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "exec_with_secrets",
                "arguments": {
                    "command": "echo",
                    "args": ["again=${{NOKEY:API_KEY}}"]
                }
            }
        }))
        .await;
    let exec_resp2 = client.recv().await;
    assert_eq!(exec_resp2["id"], 6);
    assert_eq!(
        exec_resp2["result"]["content"][0]["text"],
        "again=[REDACTED:API_KEY]\n"
    );

    // rename_secret always prompts; client declines
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "rename_secret",
                "arguments": { "old_name": "API_KEY", "new_name": "API_KEY_2" }
            }
        }))
        .await;
    let elicit_rename = client.recv().await;
    assert_eq!(elicit_rename["method"], "elicitation/create");
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": elicit_rename["id"],
            "result": { "action": "decline" }
        }))
        .await;
    let decline_resp = client.recv().await;
    assert_eq!(decline_resp["id"], 7);
    assert_eq!(decline_resp["result"]["isError"], true);
    assert!(
        decline_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("user declined secret access")
    );

    // Cancel elicitation
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "mint_token",
                "arguments": { "secrets": ["API_KEY"], "ttl_seconds": 60 }
            }
        }))
        .await;
    let elicit_mint = client.recv().await;
    assert_eq!(elicit_mint["method"], "elicitation/create");
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": elicit_mint["id"],
            "result": { "action": "cancel" }
        }))
        .await;
    let cancel_resp = client.recv().await;
    assert_eq!(cancel_resp["id"], 8);
    assert_eq!(cancel_resp["result"]["isError"], true);
    assert!(
        cancel_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("user cancelled secret access")
    );

    drop(client);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn mcp_fails_closed_when_client_lacks_elicitation_capability() {
    let (mut client, srv_task) =
        spawn_test_server(MemStore::new(&[("API_KEY", "super-secret-xyz")]), None);

    // Client does NOT advertise elicitation capability
    let _init = client.initialize(json!({})).await;

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": { "command": "echo", "args": "[\"hi\"]" }
            }
        }))
        .await;

    let resp = client.recv().await;
    assert_eq!(resp["id"], 2);
    assert_eq!(resp["result"]["isError"], true);
    assert!(
        resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("client does not support elicitation prompts")
    );

    drop(client);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn mcp_timeout_returns_is_error_and_structured_content() {
    let pol = Policy {
        rules: vec![Rule {
            commands: vec!["*".into()],
            secrets: vec!["*".into()],
            approval: ApprovalMode::Never,
            token_required: false,
            ..Default::default()
        }],
        ..Default::default()
    };
    let (mut client, srv_task) =
        spawn_test_server(MemStore::new(&[("K", "secret-1234")]), Some(pol));

    let _init = client.initialize(json!({})).await;

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "exec",
                "arguments": {
                    "command": "sh",
                    "args": ["-c", "echo hi $K; sleep 3"],
                    "timeout_seconds": 1
                }
            }
        }))
        .await;

    let resp = client.recv().await;
    assert_eq!(resp["id"], 2);
    assert_eq!(resp["result"]["isError"], true);
    assert_eq!(resp["result"]["structuredContent"]["timed_out"], true);
    assert!(
        resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hi [REDACTED:K]")
    );

    drop(client);
    srv_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn mcp_cancelled_notification_unblocks_pending_elicitation() {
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
    let (mut client, srv_task) =
        spawn_test_server(MemStore::new(&[("API_KEY", "super-secret-xyz")]), Some(pol));

    let _init = client.initialize(json!({ "elicitation": {} })).await;

    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "exec_with_secrets",
                "arguments": {
                    "command": "echo",
                    "args": ["${{NOKEY:API_KEY}}"]
                }
            }
        }))
        .await;

    let elicit_req = client.recv().await;
    assert_eq!(elicit_req["method"], "elicitation/create");

    // Client cancels request 10 without answering elicitation/create
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": {
                "requestId": 10,
                "reason": "user aborted"
            }
        }))
        .await;

    // Server must still remain healthy and answer a subsequent tools/call
    client
        .send(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "list_secrets", "arguments": {} }
        }))
        .await;

    // Drain messages until we see id 11 response (id 10 may or may not emit an error response after cancel)
    let mut got_11 = false;
    for _ in 0..3 {
        let msg = client.recv().await;
        if msg.get("id") == Some(&json!(11)) {
            assert_eq!(msg["result"]["content"][0]["text"], "API_KEY");
            got_11 = true;
            break;
        }
    }
    assert!(got_11, "server must stay responsive after cancellation");

    drop(client);
    srv_task.await.unwrap().unwrap();
}
