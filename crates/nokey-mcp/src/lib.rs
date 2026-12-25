//! Stdio MCP server and approval elicitation for `nokey`.

pub mod approval;
pub mod error;
pub mod fillfile;
pub mod handler;
pub mod proc;
pub mod server;

pub use approval::{
    ApprovalRequester, ElicitationAction, ElicitationError, NoSessionRequester, RmcpRequester,
    format_args, format_env, format_stdin, go_quote, quote, quote_capped, remembered,
    request_rememberable, request_with_detail,
};
pub use error::McpError;
pub use fillfile::{FilledFile, MAX_TEMPLATE_BYTES, MAX_TEMPLATE_FILES};
pub use handler::{
    AUTO_MINT_TTL_SECS, ApprovalFn, AuditFn, BoxFuture, ConfigDirProvider,
    DEFAULT_AUTO_MINT_PROMPT_TIMEOUT, DEFAULT_TIMEOUT_SECS, Deps, ExecOutput, Handler,
    MAX_TIMEOUT_SECS, PolicyProvider, RememberApprovalFn, SecretStore, StoreFactory,
    check_env_not_secret, check_redactable, no_session_requester,
};
pub use proc::{
    CappedBuffer, ExecOptions, KILL_WAIT_DELAY, MAX_OUTPUT_BYTES, RunResult, RunSpec,
    TRUNCATION_NOTICE, cap_output, redact_slack, run_redacted_process, truncate_output,
    with_truncation_notice,
};
pub use server::{MCP_INSTRUCTIONS, NokeyMcpServer, serve_stdio, serve_transport};
