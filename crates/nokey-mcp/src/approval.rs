use std::collections::BTreeMap;
use std::fmt::Write as _;

use async_trait::async_trait;
use rmcp::model::{ElicitRequestParams, ElicitationSchema};
use rmcp::service::{Peer, RoleServer, ServiceError};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

/// Maximum bytes of an argument or env list shown in an approval prompt.
pub const MAX_DETAIL_ARGS_BYTES: usize = 512;

/// Maximum bytes of one model-supplied value shown by [`quote`].
pub const MAX_DETAIL_VALUE_BYTES: usize = 256;

/// Maximum bytes of `stdin` preview shown by [`format_stdin`].
pub const STDIN_PREVIEW_BYTES: usize = 64;

/// User response to an MCP elicitation prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitationAction {
    Accept(Option<serde_json::Value>),
    Decline,
    Cancel,
}

/// Errors produced when sending an MCP elicitation request.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ElicitationError {
    #[error("client does not support elicitation")]
    NotSupported,

    #[error("no active MCP session")]
    NoActiveSession,

    #[error("{0}")]
    Failed(String),
}

/// Abstracts MCP elicitation so handlers can be tested with a mock requester.
#[async_trait]
pub trait ApprovalRequester: Send + Sync {
    async fn request_elicitation(
        &self,
        ctx: &CancellationToken,
        message: &str,
        requested_schema: serde_json::Value,
    ) -> Result<ElicitationAction, ElicitationError>;
}

/// [`ApprovalRequester`] backed by a live `rmcp` server peer.
#[derive(Debug, Clone)]
pub struct RmcpRequester(pub Peer<RoleServer>);

impl RmcpRequester {
    /// Wraps an `rmcp` server peer.
    #[must_use]
    pub fn new(peer: Peer<RoleServer>) -> Self {
        Self(peer)
    }
}

#[async_trait]
impl ApprovalRequester for RmcpRequester {
    async fn request_elicitation(
        &self,
        ctx: &CancellationToken,
        message: &str,
        requested_schema: serde_json::Value,
    ) -> Result<ElicitationAction, ElicitationError> {
        if ctx.is_cancelled() {
            return Err(ElicitationError::Failed("context canceled".to_string()));
        }
        if self.0.is_transport_closed() {
            return Err(ElicitationError::NoActiveSession);
        }
        let Some(client_info) = self.0.peer_info() else {
            return Err(ElicitationError::NoActiveSession);
        };
        let Some(elicit_cap) = &client_info.capabilities.elicitation else {
            return Err(ElicitationError::NotSupported);
        };
        // Backward compatibility: if neither form nor url is specified, form is supported.
        let supports_form = elicit_cap.form.is_some() || elicit_cap.url.is_none();
        if !supports_form {
            return Err(ElicitationError::NotSupported);
        }

        let schema: ElicitationSchema = serde_json::from_value(requested_schema)
            .map_err(|e| ElicitationError::Failed(format!("invalid elicitation schema: {e}")))?;

        let params = ElicitRequestParams::FormElicitationParams {
            meta: None,
            message: message.to_string(),
            requested_schema: schema,
        };

        let res = tokio::select! {
            biased;
            _ = ctx.cancelled() => {
                return Err(ElicitationError::Failed("context canceled".to_string()));
            }
            res = self.0.create_elicitation(params) => res,
        };

        let result = res.map_err(|err| match err {
            ServiceError::TransportClosed => ElicitationError::NoActiveSession,
            ServiceError::Cancelled { reason } => {
                ElicitationError::Failed(reason.unwrap_or_else(|| "context canceled".to_string()))
            }
            other => ElicitationError::Failed(other.to_string()),
        })?;

        match result.action {
            rmcp::model::ElicitationAction::Accept => Ok(ElicitationAction::Accept(result.content)),
            rmcp::model::ElicitationAction::Decline => Ok(ElicitationAction::Decline),
            rmcp::model::ElicitationAction::Cancel => Ok(ElicitationAction::Cancel),
            _ => Err(ElicitationError::Failed(
                "unexpected elicitation response".to_string(),
            )),
        }
    }
}

/// [`ApprovalRequester`] used outside an active MCP session (always returns [`ElicitationError::NoActiveSession`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSessionRequester;

#[async_trait]
impl ApprovalRequester for NoSessionRequester {
    async fn request_elicitation(
        &self,
        _ctx: &CancellationToken,
        _message: &str,
        _requested_schema: serde_json::Value,
    ) -> Result<ElicitationAction, ElicitationError> {
        Err(ElicitationError::NoActiveSession)
    }
}

/// Sends an MCP elicitation prompt asking the user to approve secret access for `command`.
///
/// Fail-closed: if the client does not support elicitation or there is no active session,
/// returns an error.
pub async fn request_with_detail(
    ctx: &CancellationToken,
    requester: &dyn ApprovalRequester,
    command: &str,
    secret_names: &[String],
    detail: &str,
) -> Result<(), String> {
    request(ctx, requester, command, secret_names, detail, false).await?;
    Ok(())
}

/// [`request_with_detail`] with an optional `"Don't ask again this session"` checkbox.
///
/// Returns `Ok(true)` only when the user accepted with `"remember": true`.
pub async fn request_rememberable(
    ctx: &CancellationToken,
    requester: &dyn ApprovalRequester,
    command: &str,
    secret_names: &[String],
    detail: &str,
) -> Result<bool, String> {
    request(ctx, requester, command, secret_names, detail, true).await
}

async fn request(
    ctx: &CancellationToken,
    requester: &dyn ApprovalRequester,
    command: &str,
    secret_names: &[String],
    detail: &str,
    offer_remember: bool,
) -> Result<bool, String> {
    let mut msg = format!(
        "nokey: {} wants to access secret(s): {}\n\n",
        go_quote(command),
        secret_names.join(", ")
    );
    if !detail.is_empty() {
        msg.push_str(detail);
        msg.push_str("\n\n");
    }
    msg.push_str("Accept to approve, Decline to deny.");

    let properties = if offer_remember {
        serde_json::json!({
            "remember": {
                "type": "boolean",
                "title": "Don't ask again this session",
                "description": format!(
                    "Approve {} with these secrets (or fewer) without prompting until this MCP session ends",
                    quote(command)
                ),
                "default": false
            }
        })
    } else {
        serde_json::json!({})
    };

    let schema = serde_json::json!({
        "type": "object",
        "properties": properties
    });

    let result = requester
        .request_elicitation(ctx, &msg, schema)
        .await
        .map_err(|err| match err {
            ElicitationError::NotSupported => {
                "approval required but client does not support elicitation prompts".to_string()
            }
            ElicitationError::NoActiveSession => {
                "approval required but no active MCP session".to_string()
            }
            ElicitationError::Failed(msg) => format!("approval request failed: {msg}"),
        })?;

    match result {
        ElicitationAction::Accept(content) => Ok(offer_remember && remembered(content.as_ref())),
        ElicitationAction::Decline => Err(format!(
            "user declined secret access for {}",
            go_quote(command)
        )),
        ElicitationAction::Cancel => Err(format!(
            "user cancelled secret access for {}",
            go_quote(command)
        )),
    }
}

/// Reports whether elicitation content carries `"remember": true` (boolean).
#[must_use]
pub fn remembered(content: Option<&serde_json::Value>) -> bool {
    matches!(
        content,
        Some(serde_json::Value::Object(map))
            if matches!(map.get("remember"), Some(serde_json::Value::Bool(true)))
    )
}

/// Renders a value using Go `strconv.Quote` (`%q`) semantics so newlines or control
/// characters cannot forge prompt lines.
#[must_use]
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if is_go_printable(c) => out.push(c),
            c => {
                let code = u32::from(c);
                if code < 0x100 {
                    let _ = write!(out, "\\x{code:02x}");
                } else if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
        }
    }
    out.push('"');
    out
}

fn is_go_printable(c: char) -> bool {
    if c.is_ascii() {
        ('\x20'..='\x7e').contains(&c)
    } else {
        // Unicode non-control non-whitespace characters (matches Go strconv.IsPrint closely).
        !c.is_control() && !c.is_whitespace()
    }
}

/// Renders a model-supplied value for an approval prompt: `%q`-quoted and capped at [`MAX_DETAIL_VALUE_BYTES`].
#[must_use]
pub fn quote(s: &str) -> String {
    quote_capped(s, MAX_DETAIL_VALUE_BYTES)
}

/// Quotes `s` with [`go_quote`], capping the unquoted prefix at `max_bytes` on a UTF-8 boundary.
#[must_use]
pub fn quote_capped(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return go_quote(s);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{} …(truncated)", go_quote(&s[..cut]))
}

/// Renders extra environment variables for an approval prompt, sorted by name with each value quoted.
#[must_use]
pub fn format_env(env: &BTreeMap<String, String>) -> String {
    if env.is_empty() {
        return String::new();
    }
    let vars: Vec<String> = env
        .iter()
        .map(|(name, val)| format!("{name}={}", quote(val)))
        .collect();
    let full = format!("env: {}", vars.join(" "));
    let (line, hidden) = cap_detail(&full);
    if hidden > 0 {
        format!(
            "{line} … (+{hidden} more bytes; {} variables in all)",
            env.len()
        )
    } else {
        line.to_string()
    }
}

/// Describes `stdin` for an approval prompt: its byte size and a short quoted preview.
#[must_use]
pub fn format_stdin(stdin: &str) -> String {
    if stdin.is_empty() {
        return String::new();
    }
    format!(
        "stdin: {} bytes, starting {}",
        stdin.len(),
        quote_capped(stdin, STDIN_PREVIEW_BYTES)
    )
}

/// Renders `args` for an approval prompt, capped at [`MAX_DETAIL_ARGS_BYTES`].
#[must_use]
pub fn format_args(args: &[String]) -> String {
    if args.is_empty() {
        return String::new();
    }
    let quoted: Vec<String> = args.iter().map(|a| quote_arg(a)).collect();
    let full = format!("args: {}", quoted.join(" "));
    let (line, hidden) = cap_detail(&full);
    if hidden > 0 {
        format!(
            "{line} … (+{hidden} more bytes; {} args in all)",
            args.len()
        )
    } else {
        line.to_string()
    }
}

fn quote_arg(a: &str) -> String {
    if a.is_empty()
        || a.chars()
            .any(|c| c.is_whitespace() || !is_go_printable(c) || c == '"' || c == '\\')
    {
        go_quote(a)
    } else {
        a.to_string()
    }
}

fn cap_detail(s: &str) -> (&str, usize) {
    if s.len() <= MAX_DETAIL_ARGS_BYTES {
        return (s, 0);
    }
    let mut cut = MAX_DETAIL_ARGS_BYTES;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (&s[..cut], s.len() - cut)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct MockRequester {
        result: Result<ElicitationAction, ElicitationError>,
    }

    #[async_trait]
    impl ApprovalRequester for MockRequester {
        async fn request_elicitation(
            &self,
            _ctx: &CancellationToken,
            _message: &str,
            _requested_schema: serde_json::Value,
        ) -> Result<ElicitationAction, ElicitationError> {
            self.result.clone()
        }
    }

    struct CapturingRequester {
        msg: Mutex<String>,
        schema: Mutex<serde_json::Value>,
        content: Option<serde_json::Value>,
    }

    impl CapturingRequester {
        fn new(content: Option<serde_json::Value>) -> Self {
            Self {
                msg: Mutex::new(String::new()),
                schema: Mutex::new(serde_json::Value::Null),
                content,
            }
        }
    }

    #[async_trait]
    impl ApprovalRequester for CapturingRequester {
        async fn request_elicitation(
            &self,
            _ctx: &CancellationToken,
            message: &str,
            requested_schema: serde_json::Value,
        ) -> Result<ElicitationAction, ElicitationError> {
            *self.msg.lock().unwrap() = message.to_string();
            *self.schema.lock().unwrap() = requested_schema;
            Ok(ElicitationAction::Accept(self.content.clone()))
        }
    }

    #[tokio::test]
    async fn request_with_detail_outcomes() {
        let cases = [
            ("user accepts", Ok(ElicitationAction::Accept(None)), None),
            (
                "user accepts with unrelated content",
                Ok(ElicitationAction::Accept(Some(
                    serde_json::json!({"other": true}),
                ))),
                None,
            ),
            (
                "user declines",
                Ok(ElicitationAction::Decline),
                Some("user declined secret access"),
            ),
            (
                "user cancels",
                Ok(ElicitationAction::Cancel),
                Some("user cancelled secret access"),
            ),
            (
                "elicitation not supported",
                Err(ElicitationError::NotSupported),
                Some("client does not support elicitation"),
            ),
            (
                "no active session",
                Err(ElicitationError::NoActiveSession),
                Some("no active MCP session"),
            ),
            (
                "other error",
                Err(ElicitationError::Failed("transport broken".to_string())),
                Some("approval request failed: transport broken"),
            ),
        ];

        for (name, res, want_err) in cases {
            let mock = MockRequester { result: res };
            let ct = CancellationToken::new();
            let got = request_with_detail(&ct, &mock, "gh", &["GITHUB_TOKEN".into()], "").await;
            match want_err {
                None => assert!(got.is_ok(), "{name}: unexpected err: {got:?}"),
                Some(substr) => {
                    let err = got.expect_err(name);
                    assert!(
                        err.contains(substr),
                        "{name}: err {err:?} missing {substr:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn request_with_detail_prompt_and_schema() {
        let cap = CapturingRequester::new(None);
        let ct = CancellationToken::new();
        request_with_detail(
            &ct,
            &cap,
            "curl",
            &["K".into()],
            "args: \"https://example.com\"",
        )
        .await
        .unwrap();
        let msg = cap.msg.lock().unwrap().clone();
        assert!(msg.contains("args: \"https://example.com\""));
        assert!(msg.ends_with("Accept to approve, Decline to deny."));

        let cap2 = CapturingRequester::new(Some(serde_json::json!({"remember": true})));
        request_with_detail(&ct, &cap2, "gh", &["A".into(), "B".into()], "")
            .await
            .unwrap();
        assert_eq!(
            *cap2.msg.lock().unwrap(),
            "nokey: \"gh\" wants to access secret(s): A, B\n\nAccept to approve, Decline to deny."
        );
        let schema = cap2.schema.lock().unwrap().clone();
        assert_eq!(schema["properties"], serde_json::json!({}));
        assert!(schema.get("required").is_none());
        // Ensure schema deserializes cleanly into rmcp::model::ElicitationSchema.
        let parsed: ElicitationSchema = serde_json::from_value(schema).unwrap();
        assert!(parsed.properties.is_empty());
        assert!(parsed.required.is_none());
    }

    #[tokio::test]
    async fn request_rememberable_schema_and_answers() {
        let cap = CapturingRequester::new(None);
        let ct = CancellationToken::new();
        request_rememberable(&ct, &cap, "curl", &["A".into()], "")
            .await
            .unwrap();
        let schema = cap.schema.lock().unwrap().clone();
        assert_eq!(schema["properties"]["remember"]["type"], "boolean");
        assert_eq!(schema["properties"]["remember"]["default"], false);
        assert!(
            schema["properties"]["remember"]["description"]
                .as_str()
                .unwrap()
                .contains("\"curl\"")
        );
        assert!(schema.get("required").is_none());
        // Verify rmcp ElicitationSchema round-trip preserves remember & no required.
        let parsed: ElicitationSchema = serde_json::from_value(schema).unwrap();
        assert!(parsed.properties.contains_key("remember"));
        assert!(parsed.required.is_none());

        for (content, want) in [
            (None, false),
            (Some(serde_json::json!({"remember": false})), false),
            (Some(serde_json::json!({"remember": true})), true),
            (Some(serde_json::json!({"remember": "true"})), false),
            (Some(serde_json::json!(true)), false),
        ] {
            let cap = CapturingRequester::new(content);
            let got = request_rememberable(&ct, &cap, "curl", &["A".into()], "")
                .await
                .unwrap();
            assert_eq!(got, want);
        }

        let decline = MockRequester {
            result: Ok(ElicitationAction::Decline),
        };
        assert!(
            request_rememberable(&ct, &decline, "curl", &["A".into()], "")
                .await
                .is_err()
        );
    }

    #[test]
    fn format_args_matches_go() {
        assert_eq!(format_args(&[]), "");
        let got = format_args(&[
            "-H".into(),
            "X: ${{NOKEY:K}}".into(),
            "line\nbreak".into(),
            String::new(),
            "say \"hi\"".into(),
            "a\\b".into(),
            "/BloxDC/vm/k8s-1".into(),
        ]);
        let want =
            r#"args: -H "X: ${{NOKEY:K}}" "line\nbreak" "" "say \"hi\"" "a\\b" /BloxDC/vm/k8s-1"#;
        assert_eq!(got, want);

        let long = format_args(&["a".repeat(600), "--hidden".into(), "x".into()]);
        assert!(long.len() <= MAX_DETAIL_ARGS_BYTES + 64);
        assert!(
            long.ends_with("… (+105 more bytes; 3 args in all)"),
            "got tail {:?}",
            &long[long.len().saturating_sub(50)..]
        );
    }

    #[test]
    fn quote_and_format_env_stdin_match_go() {
        assert_eq!(quote("a\nb"), r#""a\nb""#);
        let long = quote(&"é".repeat(500));
        assert!(long.ends_with("…(truncated)"));
        assert!(long.len() <= MAX_DETAIL_VALUE_BYTES + " \"…(truncated)".len() + 2);

        assert_eq!(format_env(&BTreeMap::new()), "");
        assert_eq!(format_stdin(""), "");

        let mut env = BTreeMap::new();
        env.insert("B".into(), "2".into());
        env.insert("A".into(), "x\ny".into());
        assert_eq!(format_env(&env), r#"env: A="x\ny" B="2""#);

        let stdin_res = format_stdin(&format!("echo hi\n{}", "z".repeat(200)));
        assert!(stdin_res.starts_with("stdin: 208 bytes, starting \"echo hi\\n"));
        assert!(!stdin_res.contains(&"z".repeat(100)));
    }
}
