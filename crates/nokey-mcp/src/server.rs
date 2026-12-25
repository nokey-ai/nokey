use std::borrow::Cow;
use std::sync::Arc;

use rmcp::handler::server::ServerHandler;
use rmcp::handler::server::common::reject_cursor;
use rmcp::handler::server::router::tool::{ToolRoute, ToolRouter};
use rmcp::handler::server::tool::{ToolCallContext, schema_for_output};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, Implementation, JsonObject, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations, ToolsCapability,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::IntoTransport;
use rmcp::{ErrorData, ServiceExt};
use serde_json::json;

use crate::approval::{ApprovalRequester, RmcpRequester};
use crate::error::McpError;
use crate::handler::{DEFAULT_TIMEOUT_SECS, ExecOutput, Handler, MAX_TIMEOUT_SECS};

/// Instructions sent to MCP clients during `initialize`.
pub const MCP_INSTRUCTIONS: &str = "nokey runs commands with secrets from the OS keyring without revealing their values. All output is redacted: secret values appear as [REDACTED:NAME].

Call list_secrets first to see which secret names exist.

Prefer exec_with_secrets: put ${{NOKEY:NAME}} placeholders in args (for example a header value). Only the referenced secrets are read, and they never enter the environment. For a program that reads a secret from standard input, put the placeholder in stdin and set fill_stdin. For one that reads it from a config file, write the file with placeholders and pass ${{NOKEY_FILE:/absolute/path}} in args where the program expects the file's path. Use exec when a program reads its credentials from environment variables; narrow what it receives with only/except.

The user may be asked to approve access through an elicitation prompt. policies.yaml can deny a command or require a token: mint_token creates a short-lived lease (it needs approval once) that you pass as the token parameter.

rename_secret renames a secret. It always asks the user, even with a token, because policies match secret names.";

/// `rmcp` [`ServerHandler`] implementation wrapping [`Handler`] and exposing the 7 `nokey` MCP tools.
#[derive(Clone)]
pub struct NokeyMcpServer {
    handler: Arc<Handler>,
    version: String,
    tool_router: ToolRouter<Self>,
}

impl NokeyMcpServer {
    /// Builds a [`NokeyMcpServer`] exposing all 7 `nokey` MCP tools.
    #[must_use]
    pub fn new(handler: Arc<Handler>, version: impl Into<String>) -> Self {
        Self {
            handler,
            version: version.into(),
            tool_router: build_tool_router(),
        }
    }

    /// Returns a reference to the underlying [`Handler`].
    #[must_use]
    pub fn handler(&self) -> &Arc<Handler> {
        &self.handler
    }

    /// Returns all registered MCP tool definitions (sorted by name).
    #[must_use]
    pub fn list_tool_definitions(&self) -> Vec<Tool> {
        self.tool_router.list_all()
    }
}

impl ServerHandler for NokeyMcpServer {
    fn get_info(&self) -> ServerConfig {
        let mut tools_cap = ToolsCapability::default();
        tools_cap.list_changed = Some(false);

        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools_with(tools_cap)
                .build(),
        )
        .with_server_info(Implementation::new("nokey", self.version.clone()))
        .with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE)
        .with_instructions(MCP_INSTRUCTIONS)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(ProtocolVersion::known_up_to(
            &ProtocolVersion::LATEST_WITH_INITIALIZE,
        ))
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        reject_cursor(request.as_ref())?;
        Ok(ListToolsResult {
            tools: self.tool_router.list_all(),
            ..Default::default()
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tool_router.get(name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tcc = ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }
}

/// Runs the `nokey` MCP server over standard input/output.
pub async fn serve_stdio(
    handler: Arc<Handler>,
    version: impl Into<String>,
) -> Result<(), McpError> {
    serve_transport(handler, version, rmcp::transport::stdio()).await
}

/// Runs the `nokey` MCP server over any `rmcp` transport.
pub async fn serve_transport<T, E, A>(
    handler: Arc<Handler>,
    version: impl Into<String>,
    transport: T,
) -> Result<(), McpError>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let server = NokeyMcpServer::new(handler, version);
    let running = server
        .serve(transport)
        .await
        .map_err(|e| McpError::Serve(e.to_string()))?;
    running
        .waiting()
        .await
        .map_err(|e| McpError::Serve(e.to_string()))?;
    Ok(())
}

fn json_object(v: serde_json::Value) -> Arc<JsonObject> {
    Arc::new(rmcp::model::object(v))
}

fn build_route(tool: Tool) -> ToolRoute<NokeyMcpServer> {
    let tool_name = tool.name.clone();
    ToolRoute::new_dyn(tool, move |mut tcc: ToolCallContext<'_, NokeyMcpServer>| {
        let name = tool_name.clone();
        Box::pin(async move {
            let args = tcc.arguments.take().unwrap_or_default();
            let requester: Arc<dyn ApprovalRequester> =
                Arc::new(RmcpRequester::new(tcc.request_context.peer.clone()));
            let ct = tcc.request_context.ct.clone();
            match tcc
                .service
                .handler
                .dispatch_tool(ct, requester, &name, args)
                .await
            {
                Some(res) => Ok(res.into()),
                None => Err(ErrorData::invalid_params("tool not found", None)),
            }
        })
    })
}

fn build_tool_router() -> ToolRouter<NokeyMcpServer> {
    let exec_output_schema = schema_for_output::<ExecOutput>();

    let mut router = ToolRouter::new();

    // 1. list_secrets
    router.add_route(build_route(
        Tool::new(
            "list_secrets",
            "List all stored secret key names (not values)",
            json_object(json!({
                "type": "object",
                "properties": {}
            })),
        )
        .with_annotations(
            ToolAnnotations::with_title("List secret names")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
    ));

    // 2. rename_secret
    router.add_route(build_route(
        Tool::new(
            "rename_secret",
            "Rename a stored secret, keeping its value. Refuses to overwrite an existing secret. Always requires user approval: policy rules match secret names, so a rename can change which commands may read the secret. Session tokens do not skip this approval.",
            json_object(json!({
                "type": "object",
                "properties": {
                    "old_name": {
                        "type": "string",
                        "description": "Current secret name"
                    },
                    "new_name": {
                        "type": "string",
                        "description": "New secret name; must not already exist"
                    }
                },
                "required": ["old_name", "new_name"]
            })),
        )
        .with_annotations(
            ToolAnnotations::with_title("Rename secret")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(false),
        ),
    ));

    // 3. exec
    router.add_route(build_route(
        Tool::new(
            "exec",
            "Execute a command with secrets injected as environment variables. Output is automatically redacted — secret values are replaced with [REDACTED:KEY_NAME].",
            json_object(json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Command to run"
                    },
                    "args": {
                        "type": "string",
                        "description": "Command arguments as a JSON array of strings"
                    },
                    "only": {
                        "type": "string",
                        "description": "Comma-separated secret names to inject (default: all)"
                    },
                    "except": {
                        "type": "string",
                        "description": "Comma-separated secret names to exclude"
                    },
                    "timeout_seconds": {
                        "type": "number",
                        "description": format!("Command timeout in seconds (default: {DEFAULT_TIMEOUT_SECS}, max: {MAX_TIMEOUT_SECS})")
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Absolute path of an existing directory to run in (default: the server's working directory). The command must then be a bare name or an absolute path."
                    },
                    "stdin": {
                        "type": "string",
                        "description": "Text written to the command's standard input (default: none)"
                    },
                    "env": {
                        "type": "object",
                        "description": "Extra non-secret environment variables, as {\"NAME\": \"value\"}. Rejected: names of stored secrets, and variables that change what code runs or where it connects (PATH, LD_*, DYLD_*, BASH_ENV, NODE_OPTIONS, PYTHON*, GIT_SSH*, HTTPS_PROXY, SSL_CERT_FILE, ...).",
                        "additionalProperties": { "type": "string" }
                    },
                    "separate_stderr": {
                        "type": "boolean",
                        "description": "Return stderr after stdout, under a [stderr] line, instead of interleaved (default: false)"
                    },
                    "token": {
                        "type": "string",
                        "description": "Access lease token ID. If valid, skips the approval prompt."
                    }
                },
                "required": ["command"]
            })),
        )
        .with_raw_output_schema(Arc::clone(&exec_output_schema))
        .with_annotations(
            ToolAnnotations::with_title("Run command with secrets in env")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(true),
        ),
    ));

    // 4. exec_with_secrets
    router.add_route(build_route(
        Tool::new(
            "exec_with_secrets",
            "Execute a command with secret values resolved from placeholders. Use ${{NOKEY:SECRET_NAME}} in args to reference secrets by name; with fill_stdin also in stdin, and with ${{NOKEY_FILE:PATH}} also in a file. Only referenced secrets are fetched. Secrets are never placed in environment variables. Output is automatically redacted.",
            json_object(json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "Command to run (must not contain placeholders)"
                    },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Command arguments. Use ${{NOKEY:SECRET_NAME}} to inject a secret value at that position. ${{NOKEY_FILE:/absolute/path}} becomes the path of an in-memory copy of that file with its ${{NOKEY:SECRET_NAME}} placeholders filled; the file on disk is not changed. The copy is at most 1 MiB, only the command itself can open it, and on macOS it can be read only once. Not on Windows."
                    },
                    "timeout_seconds": {
                        "type": "number",
                        "description": format!("Command timeout in seconds (default: {DEFAULT_TIMEOUT_SECS}, max: {MAX_TIMEOUT_SECS})")
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Absolute path of an existing directory to run in (default: the server's working directory). The command must then be a bare name or an absolute path."
                    },
                    "stdin": {
                        "type": "string",
                        "description": "Text written to the command's standard input (default: none)"
                    },
                    "fill_stdin": {
                        "type": "boolean",
                        "description": "Replace ${{NOKEY:SECRET_NAME}} placeholders in stdin with the secret values (default: false, stdin is passed as written)"
                    },
                    "env": {
                        "type": "object",
                        "description": "Extra non-secret environment variables, as {\"NAME\": \"value\"}. Rejected: names of stored secrets, and variables that change what code runs or where it connects (PATH, LD_*, DYLD_*, BASH_ENV, NODE_OPTIONS, PYTHON*, GIT_SSH*, HTTPS_PROXY, SSL_CERT_FILE, ...).",
                        "additionalProperties": { "type": "string" }
                    },
                    "separate_stderr": {
                        "type": "boolean",
                        "description": "Return stderr after stdout, under a [stderr] line, instead of interleaved (default: false)"
                    },
                    "token": {
                        "type": "string",
                        "description": "Access lease token ID. If valid, skips the approval prompt."
                    }
                },
                "required": ["command"]
            })),
        )
        .with_raw_output_schema(exec_output_schema)
        .with_annotations(
            ToolAnnotations::with_title("Run command with secret placeholders")
                .read_only(false)
                .destructive(true)
                .idempotent(false)
                .open_world(true),
        ),
    ));

    // 5. mint_token
    router.add_route(build_route(
        Tool::new(
            "mint_token",
            "Mint a short-lived access lease token for one or more secrets. The token can be passed to exec or exec_with_secrets to skip per-call approval. Always requires user approval at mint time. Max TTL: 3600 seconds.",
            json_object(json!({
                "type": "object",
                "properties": {
                    "secrets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Secret names this token authorizes"
                    },
                    "ttl_seconds": {
                        "type": "number",
                        "description": "Token lifetime in seconds (max 3600)"
                    },
                    "max_uses": {
                        "type": "number",
                        "description": "Maximum number of uses (0 or omit for unlimited, TTL-only)"
                    },
                    "for": {
                        "type": "string",
                        "description": "Command pattern this token is for (default: * for any)"
                    }
                },
                "required": ["secrets", "ttl_seconds"]
            })),
        )
        .with_annotations(
            ToolAnnotations::with_title("Mint access token")
                .read_only(false)
                .destructive(false)
                .idempotent(false)
                .open_world(false),
        ),
    ));

    // 6. revoke_token
    router.add_route(build_route(
        Tool::new(
            "revoke_token",
            "Revoke an access lease token by ID.",
            json_object(json!({
                "type": "object",
                "properties": {
                    "token_id": {
                        "type": "string",
                        "description": "The token ID to revoke"
                    }
                },
                "required": ["token_id"]
            })),
        )
        .with_annotations(
            ToolAnnotations::with_title("Revoke access token")
                .read_only(false)
                .destructive(true)
                .idempotent(true)
                .open_world(false),
        ),
    ));

    // 7. list_tokens
    router.add_route(build_route(
        Tool::new(
            "list_tokens",
            "List all active access lease tokens.",
            json_object(json!({
                "type": "object",
                "properties": {}
            })),
        )
        .with_annotations(
            ToolAnnotations::with_title("List access tokens")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        ),
    ));

    router
}
