use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use nokey_core::config::Config;
use nokey_core::env;
use nokey_core::placeholder;
use nokey_core::policy::{self, Invocation, Policy, PolicyError};
use nokey_core::sensitive::{Zeroizing, clear_btree_map, clear_vec_strings};
use nokey_core::token::{MintRequest, Reason, TokenStore, ValidationResult};
use nokey_core::trust;
use nokey_exec::MIN_REDACTABLE_LEN;
use rmcp::model::{CallToolResult, ContentBlock};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::approval::{
    self, ApprovalRequester, NoSessionRequester, format_args, format_env, format_stdin, quote,
};
use crate::error::McpError;
use crate::fillfile::{FilledFile, MAX_TEMPLATE_FILES, read_template};
use crate::proc::{ExecOptions, RunResult, RunSpec, run_redacted_process};

/// Default command timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Maximum command timeout in seconds.
pub const MAX_TIMEOUT_SECS: u64 = 300;

/// Lifetime in seconds of an auto-minted session token (1 hour).
pub const AUTO_MINT_TTL_SECS: i64 = 3600;

/// Default timeout for an unanswered auto-mint approval prompt (3 minutes).
pub const DEFAULT_AUTO_MINT_PROMPT_TIMEOUT: Duration = Duration::from_secs(180);

const ERR_NO_SECRETS: &str = "no secrets to inject: exec needs at least one secret (exec_with_secrets: a ${{NOKEY:NAME}} placeholder in args, in stdin with fill_stdin, or in a ${{NOKEY_FILE:PATH}} file); run commands that need no secrets directly";

/// Subset of keyring functionality needed by MCP tool handlers.
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError>;
    async fn list(&self) -> Result<Vec<String>, McpError>;
    async fn rename(&self, old_name: &str, new_name: &str) -> Result<(), McpError>;
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type StoreFactory =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<dyn SecretStore>, McpError>> + Send + Sync>;
pub type PolicyProvider = Arc<dyn Fn() -> Option<Arc<Policy>> + Send + Sync>;
pub type ApprovalFn = Arc<
    dyn Fn(
            CancellationToken,
            Arc<dyn ApprovalRequester>,
            String,
            Vec<String>,
            String,
        ) -> BoxFuture<'static, Result<(), String>>
        + Send
        + Sync,
>;
pub type RememberApprovalFn = Arc<
    dyn Fn(
            CancellationToken,
            Arc<dyn ApprovalRequester>,
            String,
            Vec<String>,
            String,
        ) -> BoxFuture<'static, Result<bool, String>>
        + Send
        + Sync,
>;
pub type AuditFn =
    Arc<dyn Fn(String, String, String, bool, String) -> BoxFuture<'static, ()> + Send + Sync>;
pub type ConfigDirProvider = Arc<dyn Fn() -> Result<PathBuf, McpError> + Send + Sync>;

/// Injected dependencies for [`Handler`].
#[derive(Clone)]
pub struct Deps {
    pub get_store: StoreFactory,
    pub get_policy: PolicyProvider,
    pub config: Config,
    pub approval_fn: Option<ApprovalFn>,
    pub remember_approval_fn: Option<RememberApprovalFn>,
    pub audit_fn: Option<AuditFn>,
    pub get_config_dir: Option<ConfigDirProvider>,
    pub auto_mint_prompt_timeout: Duration,
}

/// Structured output returned alongside text content for `exec` and `exec_with_secrets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct ExecOutput {
    #[schemars(description = "Redacted output; stdout only when separate_stderr is set")]
    pub output: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[schemars(description = "Redacted stderr, when separate_stderr is set")]
    pub stderr: String,
    pub exit_code: i32,
    pub timed_out: bool,
    #[schemars(description = "Output was cut to fit the size limit")]
    pub truncated: bool,
    #[schemars(description = "Bytes the command wrote before redaction and truncation")]
    pub original_bytes: i64,
    #[schemars(description = "Names of the secrets the command was given")]
    pub secrets_injected: Vec<String>,
}

struct MintFlight {
    tx: watch::Sender<Option<Result<(), String>>>,
}

#[derive(Default)]
struct SessionMintState {
    session_token_id: Option<String>,
    minting: Option<Arc<MintFlight>>,
}

struct FlightGuard<'a> {
    state: &'a Mutex<SessionMintState>,
    flight: Arc<MintFlight>,
    result: Option<Result<(), String>>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        {
            let mut guard = self.state.lock().expect("session state lock poisoned");
            if guard
                .minting
                .as_ref()
                .is_some_and(|m| Arc::ptr_eq(m, &self.flight))
            {
                guard.minting = None;
            }
        }
        let outcome = self
            .result
            .take()
            .unwrap_or_else(|| Err("auto-mint did not complete".to_string()));
        let _ = self.flight.tx.send(Some(outcome));
    }
}

/// Session-scoped state and tool handlers for the `nokey` MCP server.
pub struct Handler {
    get_store: StoreFactory,
    get_policy: PolicyProvider,
    cfg: Config,
    approval_fn: ApprovalFn,
    remember_approval_fn: RememberApprovalFn,
    audit_fn: AuditFn,
    get_config_dir: Option<ConfigDirProvider>,
    auto_mint_prompt_timeout: Duration,

    pub(crate) token_store: TokenStore,
    session_state: Mutex<SessionMintState>,
    grants: Mutex<HashMap<String, HashSet<String>>>,
    read_secrets: Mutex<BTreeMap<String, Zeroizing<String>>>,
    env_names_fold_case: AtomicBool,
}

fn default_approval_fn() -> ApprovalFn {
    Arc::new(|ctx, requester, command, secret_names, detail| {
        Box::pin(async move {
            approval::request_with_detail(&ctx, &*requester, &command, &secret_names, &detail).await
        })
    })
}

fn default_remember_approval_fn() -> RememberApprovalFn {
    Arc::new(|ctx, requester, command, secret_names, detail| {
        Box::pin(async move {
            approval::request_rememberable(&ctx, &*requester, &command, &secret_names, &detail)
                .await
        })
    })
}

impl Handler {
    /// Creates a new [`Handler`] from `deps`.
    #[must_use]
    pub fn new(deps: Deps) -> Self {
        let audit_fn: AuditFn = deps
            .audit_fn
            .unwrap_or_else(|| Arc::new(|_, _, _, _, _| Box::pin(async {})));

        let (approval_fn, remember_approval_fn) =
            match (deps.approval_fn, deps.remember_approval_fn) {
                (Some(app), Some(rem)) => (app, rem),
                (Some(app), None) => {
                    let app_clone = Arc::clone(&app);
                    let rem: RememberApprovalFn = Arc::new(move |ctx, req, cmd, names, detail| {
                        let app_inner = Arc::clone(&app_clone);
                        Box::pin(async move {
                            app_inner(ctx, req, cmd, names, detail).await?;
                            Ok(false)
                        })
                    });
                    (app, rem)
                }
                (None, Some(rem)) => (default_approval_fn(), rem),
                (None, None) => (default_approval_fn(), default_remember_approval_fn()),
            };

        let auto_mint_prompt_timeout = if deps.auto_mint_prompt_timeout.is_zero() {
            DEFAULT_AUTO_MINT_PROMPT_TIMEOUT
        } else {
            deps.auto_mint_prompt_timeout
        };

        Self {
            get_store: deps.get_store,
            get_policy: deps.get_policy,
            cfg: deps.config,
            approval_fn,
            remember_approval_fn,
            audit_fn,
            get_config_dir: deps.get_config_dir,
            auto_mint_prompt_timeout,
            token_store: TokenStore::new(),
            session_state: Mutex::new(SessionMintState::default()),
            grants: Mutex::new(HashMap::new()),
            read_secrets: Mutex::new(BTreeMap::new()),
            env_names_fold_case: AtomicBool::new(cfg!(windows)),
        }
    }

    /// Returns a reference to the handler's session-scoped [`TokenStore`].
    #[must_use]
    pub fn token_store(&self) -> &TokenStore {
        &self.token_store
    }

    /// Returns the currently cached auto-mint session token ID, if any.
    #[must_use]
    pub fn session_token_id(&self) -> Option<String> {
        self.session_state
            .lock()
            .expect("session state lock poisoned")
            .session_token_id
            .clone()
    }

    /// Sets the cached auto-mint session token ID (for testing).
    pub fn set_session_token_id_for_test(&self, id: Option<String>) {
        self.session_state
            .lock()
            .expect("session state lock poisoned")
            .session_token_id = id;
    }

    /// Overrides case-folding for environment variable vs secret name checks (for testing).
    pub fn set_env_names_fold_case_for_test(&self, fold: bool) {
        self.env_names_fold_case.store(fold, Ordering::Relaxed);
    }

    /// Dispatches a tool call by name with raw JSON arguments.
    pub async fn dispatch_tool(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        name: &str,
        args: Map<String, Value>,
    ) -> Option<CallToolResult> {
        match name {
            "list_secrets" => Some(self.handle_list_secrets().await),
            "rename_secret" => Some(self.handle_rename_secret(ctx, requester, &args).await),
            "exec" => Some(self.handle_exec(ctx, requester, &args).await),
            "exec_with_secrets" => Some(self.handle_exec_with_secrets(ctx, requester, &args).await),
            "mint_token" => Some(self.handle_mint_token(ctx, requester, &args).await),
            "revoke_token" => Some(self.handle_revoke_token(&args).await),
            "list_tokens" => Some(self.handle_list_tokens()),
            _ => None,
        }
    }

    pub async fn handle_list_secrets(&self) -> CallToolResult {
        let store = match (self.get_store)().await {
            Ok(s) => s,
            Err(e) => return text_error(format!("failed to open keyring: {e}")),
        };
        let keys = match store.list().await {
            Ok(k) => k,
            Err(e) => {
                self.record_audit(
                    "mcp:list_secrets",
                    "list_secrets",
                    "all",
                    false,
                    &e.to_string(),
                )
                .await;
                return text_error(format!("failed to list secrets: {e}"));
            }
        };

        self.record_audit("mcp:list_secrets", "list_secrets", "all", true, "")
            .await;

        if keys.is_empty() {
            text_success("No secrets stored.")
        } else {
            text_success(keys.join("\n"))
        }
    }

    pub async fn handle_rename_secret(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        args: &Map<String, Value>,
    ) -> CallToolResult {
        let old_name = get_string(args, "old_name").unwrap_or("").to_string();
        let new_name = get_string(args, "new_name").unwrap_or("").to_string();
        if old_name.is_empty() || new_name.is_empty() {
            return text_error("parameters 'old_name' and 'new_name' are required");
        }
        let target = format!("{old_name} -> {new_name}");

        if old_name.starts_with(trust::RESERVED_PREFIX) {
            let err = "secret name cannot use reserved prefix '__nokey_'";
            self.record_audit("mcp:rename_secret", "rename_secret", &target, false, err)
                .await;
            return text_error(format!("failed to rename secret: {err}"));
        }
        if let Err(err) = trust::validate_secret_name(&new_name) {
            let msg = err.to_string();
            self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &msg)
                .await;
            return text_error(format!("failed to rename secret: {msg}"));
        }
        if old_name == new_name {
            let msg = format!("old and new names are the same: {old_name}");
            self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &msg)
                .await;
            return text_error(format!("failed to rename secret: {msg}"));
        }

        let store = match (self.get_store)().await {
            Ok(s) => s,
            Err(e) => return text_error(format!("failed to open keyring: {e}")),
        };
        if let Err(err) = require_secrets_exist(&*store, std::slice::from_ref(&old_name)).await {
            self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &err)
                .await;
            return text_error(format!("failed to rename secret: {err}"));
        }
        match require_secrets_exist(&*store, std::slice::from_ref(&new_name)).await {
            Ok(()) => {
                let msg = format!("secret already exists: {new_name}");
                self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &msg)
                    .await;
                return text_error(format!("failed to rename secret: {msg}"));
            }
            Err(err) if err.starts_with("failed to list secrets:") => {
                self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &err)
                    .await;
                return text_error(format!("failed to rename secret: {err}"));
            }
            Err(_) => {}
        }

        let detail = format!(
            "rename {} to {}. Policy rules match secret names, so this can change which commands may read it, and an enrolled agent may use it unattended if it was granted the new name.",
            quote(&old_name),
            quote(&new_name)
        );
        if let Err(err) = (self.approval_fn)(
            ctx,
            requester,
            "rename_secret".to_string(),
            vec![old_name.clone()],
            detail,
        )
        .await
        {
            self.record_audit(
                "mcp:rename_secret:approval",
                "rename_secret",
                &target,
                false,
                &err,
            )
            .await;
            return text_error(err);
        }
        self.record_audit(
            "mcp:rename_secret:approval",
            "rename_secret",
            &target,
            true,
            "",
        )
        .await;

        if let Err(err) = store.rename(&old_name, &new_name).await {
            let msg = err.to_string();
            self.record_audit("mcp:rename_secret", "rename_secret", &target, false, &msg)
                .await;
            return text_error(format!("failed to rename secret: {msg}"));
        }
        self.record_audit("mcp:rename_secret", "rename_secret", &target, true, "")
            .await;
        text_success(format!("Secret {old_name} renamed to {new_name}."))
    }

    pub async fn handle_exec(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        args_map: &Map<String, Value>,
    ) -> CallToolResult {
        let command = get_string(args_map, "command")
            .unwrap_or("")
            .trim()
            .to_string();
        if command.is_empty() {
            return text_error("parameter 'command' is required");
        }
        if command.contains("..") {
            return text_error("command must not contain '..' (path traversal)");
        }

        let args = match args_param(args_map) {
            Ok(a) => a,
            Err(e) => return text_error(e),
        };
        let opts = match exec_options_param(args_map, &command) {
            Ok(o) => o,
            Err(e) => return text_error(e),
        };
        if opts.fill_stdin {
            return text_error("parameter 'fill_stdin' is only for exec_with_secrets");
        }
        let only = get_string(args_map, "only").unwrap_or("").to_string();
        let except = get_string(args_map, "except").unwrap_or("").to_string();

        if let Err(e) = validate_filter_names(&only, &except) {
            return text_error(e);
        }

        let (timeout_secs, clamped) = timeout_param(args_map);

        let store = match (self.get_store)().await {
            Ok(s) => s,
            Err(e) => return text_error(format!("failed to open keyring: {e}")),
        };

        let all_names = match store.list().await {
            Ok(n) => n,
            Err(e) => {
                let msg = e.to_string();
                self.record_audit("mcp:exec", &command, "all", false, &msg)
                    .await;
                return text_error(format!("failed to list secrets: {msg}"));
            }
        };
        if let Err(e) = check_env_not_secret(
            &opts.env,
            &all_names,
            self.env_names_fold_case.load(Ordering::Relaxed),
        ) {
            return text_error(e);
        }

        let secret_names = match env::filter_names(&all_names, &only, &except) {
            Ok(n) => n,
            Err(e) => {
                let msg = e.to_string();
                self.record_audit("mcp:exec", &command, "all", false, &msg)
                    .await;
                return text_error(format!("failed to filter secrets: {msg}"));
            }
        };

        if secret_names.is_empty() {
            return text_error(ERR_NO_SECRETS);
        }
        for name in &secret_names {
            if env::reserved_secret_name(name) {
                return text_error(trust::reserved_name_error(name).to_string());
            }
        }

        let pol = (self.get_policy)();
        let call = Invocation::new(&command, &args, &opts.dir);
        if let Some(p) = pol.as_deref()
            && let Err(err) = p.check(&call, &secret_names)
        {
            self.record_audit(
                "mcp:exec:policy_deny",
                &command,
                &secret_names.join(","),
                false,
                &err.to_string(),
            )
            .await;
            return text_error(self.policy_denial_text(&err));
        }

        let token_id = get_string(args_map, "token").unwrap_or("").to_string();
        if let Err(err) = self
            .check_token_or_approval(
                ctx.clone(),
                requester,
                pol.as_deref(),
                &token_id,
                &call,
                &secret_names,
                &exec_detail(&args, &opts),
            )
            .await
        {
            self.record_audit(
                "mcp:exec:approval",
                &command,
                &secret_names.join(","),
                false,
                &err,
            )
            .await;
            return text_error(err);
        }

        let mut secrets = BTreeMap::new();
        for name in &secret_names {
            match store.get(name).await {
                Ok(val) => {
                    secrets.insert(name.clone(), val);
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.record_audit("mcp:exec", &command, &secret_names.join(","), false, &msg)
                        .await;
                    return text_error(format!("failed to get secret {name:?}: {msg}"));
                }
            }
        }
        if let Err(err) = check_redactable(&secrets) {
            self.record_audit("mcp:exec", &command, &secret_names.join(","), false, &err)
                .await;
            return text_error(err);
        }

        let redaction = self.redaction_set(&secrets);
        let base_env = current_os_env();
        let with_opts = env::merge_environment(&base_env, &opts.env);
        let merged_env = merge_zeroizing_secrets(with_opts, &secrets);
        drop(secrets);

        let res = run_redacted_process(
            ctx,
            RunSpec {
                command: command.clone(),
                args,
                files: Vec::new(),
                env: merged_env,
                secrets: redaction,
                timeout: Duration::from_secs(timeout_secs),
                opts,
            },
        )
        .await;

        self.exec_outcome(
            "mcp:exec",
            &command,
            &secret_names,
            timeout_secs,
            clamped,
            res,
        )
        .await
    }

    pub async fn handle_exec_with_secrets(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        args_map: &Map<String, Value>,
    ) -> CallToolResult {
        let command = get_string(args_map, "command")
            .unwrap_or("")
            .trim()
            .to_string();
        if command.is_empty() {
            return text_error("parameter 'command' is required");
        }
        if command.contains("..") {
            return text_error("command must not contain '..' (path traversal)");
        }
        if placeholder::contains_placeholder(&command) {
            return text_error(
                "placeholders are not allowed in 'command' — use them only in 'args'",
            );
        }

        let args = match args_param(args_map) {
            Ok(a) => a,
            Err(e) => return text_error(e),
        };
        let mut opts = match exec_options_param(args_map, &command) {
            Ok(o) => o,
            Err(e) => return text_error(e),
        };
        let (timeout_secs, clamped) = timeout_param(args_map);
        // Read once: the names checked below and the content filled later
        // come from the same bytes, whatever happens to the file in between.
        let templates = tokio::select! {
            biased;
            _ = ctx.cancelled() => return text_error("request cancelled"),
            result = tokio::time::timeout(Duration::from_secs(timeout_secs), read_templates(&args)) => {
                match result {
                    Ok(Ok(templates)) => templates,
                    Ok(Err(err)) => return text_error(err),
                    Err(_) => return text_error("timed out reading template files"),
                }
            }
        };

        let secret_names = placeholder_names(&args, &opts, &templates);
        if secret_names.is_empty() {
            return text_error(ERR_NO_SECRETS);
        }

        let pol = (self.get_policy)();
        let call = Invocation::new(&command, &args, &opts.dir);
        if let Some(p) = pol.as_deref()
            && let Err(err) = p.check(&call, &secret_names)
        {
            self.record_audit(
                "mcp:exec_with_secrets:policy_deny",
                &command,
                &secret_names.join(","),
                false,
                &err.to_string(),
            )
            .await;
            return text_error(self.policy_denial_text(&err));
        }

        let store = match (self.get_store)().await {
            Ok(s) => s,
            Err(e) => return text_error(format!("failed to open keyring: {e}")),
        };

        if let Err(err) = require_secrets_exist(&*store, &secret_names).await {
            self.record_audit(
                "mcp:exec_with_secrets",
                &command,
                &secret_names.join(","),
                false,
                &err,
            )
            .await;
            return text_error(err);
        }
        if !opts.env.is_empty() {
            let stored = match store.list().await {
                Ok(s) => s,
                Err(e) => return text_error(format!("failed to list secrets: {e}")),
            };
            if let Err(e) = check_env_not_secret(
                &opts.env,
                &stored,
                self.env_names_fold_case.load(Ordering::Relaxed),
            ) {
                return text_error(e);
            }
        }

        let token_id = get_string(args_map, "token").unwrap_or("").to_string();
        if let Err(err) = self
            .check_token_or_approval(
                ctx.clone(),
                requester,
                pol.as_deref(),
                &token_id,
                &call,
                &secret_names,
                &exec_detail(&args, &opts),
            )
            .await
        {
            self.record_audit(
                "mcp:exec_with_secrets:approval",
                &command,
                &secret_names.join(","),
                false,
                &err,
            )
            .await;
            return text_error(err);
        }

        let mut secrets = BTreeMap::new();
        for name in &secret_names {
            match store.get(name).await {
                Ok(val) => {
                    secrets.insert(name.clone(), val);
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.record_audit(
                        "mcp:exec_with_secrets",
                        &command,
                        &secret_names.join(","),
                        false,
                        &msg,
                    )
                    .await;
                    return text_error(format!("failed to get secret {name:?}: {msg}"));
                }
            }
        }
        if let Err(err) = check_redactable(&secrets) {
            self.record_audit(
                "mcp:exec_with_secrets",
                &command,
                &secret_names.join(","),
                false,
                &err,
            )
            .await;
            return text_error(err);
        }

        let mut plain_secrets: BTreeMap<String, String> = secrets
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect();
        let resolved_res = fill_inputs(&args, &opts, &templates, &plain_secrets);
        clear_btree_map(&mut plain_secrets);

        let (mut resolved_args, files) = match resolved_res {
            Ok(filled) => {
                if let Some(stdin) = filled.stdin {
                    opts.stdin = stdin;
                }
                (filled.args, filled.files)
            }
            Err(msg) => {
                self.record_audit(
                    "mcp:exec_with_secrets",
                    &command,
                    &secret_names.join(","),
                    false,
                    &msg,
                )
                .await;
                return text_error(format!("failed to resolve placeholders: {msg}"));
            }
        };

        let redaction = self.redaction_set(&secrets);
        drop(secrets);

        let base_env = current_os_env();
        let merged_env = env::merge_environment(&base_env, &opts.env);

        let res = run_redacted_process(
            ctx,
            RunSpec {
                command: command.clone(),
                args: resolved_args.clone(),
                files,
                env: merged_env,
                secrets: redaction,
                timeout: Duration::from_secs(timeout_secs),
                opts,
            },
        )
        .await;
        clear_vec_strings(&mut resolved_args);

        self.exec_outcome(
            "mcp:exec_with_secrets",
            &command,
            &secret_names,
            timeout_secs,
            clamped,
            res,
        )
        .await
    }

    pub async fn handle_mint_token(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        args_map: &Map<String, Value>,
    ) -> CallToolResult {
        let secrets = get_string_slice(args_map, "secrets").unwrap_or_default();
        if secrets.is_empty() {
            return text_error("parameter 'secrets' is required and must be non-empty");
        }

        let ttl_secs = get_int(args_map, "ttl_seconds").unwrap_or(0);
        let max_uses = get_int(args_map, "max_uses").unwrap_or(0);
        let minted_for = get_string(args_map, "for").unwrap_or("*").to_string();

        let mint_req = MintRequest {
            secrets: secrets.clone(),
            ttl_seconds: ttl_secs,
            max_uses,
            minted_for: minted_for.clone(),
        };

        if let Err(err) = mint_req.validate() {
            return text_error(format!("failed to mint token: {err}"));
        }

        let store = match (self.get_store)().await {
            Ok(s) => s,
            Err(e) => return text_error(format!("failed to open keyring: {e}")),
        };

        let target = secrets.join(",");
        if let Err(err) = require_secrets_exist(&*store, &secrets).await {
            self.record_audit("mcp:mint_token", "mint_token", &target, false, &err)
                .await;
            return text_error(format!("failed to mint token: {err}"));
        }

        let uses_str = if max_uses > 0 {
            max_uses.to_string()
        } else {
            "unlimited".to_string()
        };

        let detail = format!(
            "token for={}, ttl={}s, max_uses={}",
            quote(&minted_for),
            ttl_secs,
            uses_str
        );
        if let Err(err) = (self.approval_fn)(
            ctx,
            requester,
            "mint_token".to_string(),
            secrets.clone(),
            detail,
        )
        .await
        {
            self.record_audit(
                "mcp:mint_token:approval",
                "mint_token",
                &target,
                false,
                &err,
            )
            .await;
            return text_error(err);
        }
        self.record_audit("mcp:mint_token:approval", "mint_token", &target, true, "")
            .await;

        let tok = match self.token_store.mint(mint_req) {
            Ok(t) => t,
            Err(err) => {
                let msg = err.to_string();
                self.record_audit("mcp:mint_token", "mint_token", &target, false, &msg)
                    .await;
                return text_error(format!("failed to mint token: {msg}"));
            }
        };

        self.record_audit("mcp:mint_token", "mint_token", &target, true, "")
            .await;

        text_success(format!(
            "Token minted.\n  ID: {}\n  Secrets: {}\n  TTL: {}s (expires {})\n  Max uses: {}\n  For: {}",
            tok.id,
            tok.secrets.join(", "),
            ttl_secs,
            tok.expires_at.to_rfc3339(),
            uses_str,
            tok.minted_for
        ))
    }

    pub async fn handle_revoke_token(&self, args_map: &Map<String, Value>) -> CallToolResult {
        let token_id = get_string(args_map, "token_id").unwrap_or("");
        if token_id.is_empty() {
            return text_error("parameter 'token_id' is required");
        }
        let fp = token_fingerprint(token_id);
        if self.token_store.revoke(token_id) {
            self.record_audit("mcp:revoke_token", "revoke_token", &fp, true, "")
                .await;
            text_success("Token revoked.")
        } else {
            self.record_audit("mcp:revoke_token", "revoke_token", &fp, false, "not found")
                .await;
            text_error("token not found")
        }
    }

    pub fn handle_list_tokens(&self) -> CallToolResult {
        let mut tokens = self.token_store.list();
        if tokens.is_empty() {
            return text_success("No active tokens.");
        }
        tokens.sort_by(|a, b| a.id.cmp(&b.id));
        let mut out = String::new();
        for (i, tok) in tokens.iter().enumerate() {
            if i > 0 {
                out.push_str("\n---\n");
            }
            let uses_str = if tok.max_uses > 0 {
                format!("{}/{}", tok.uses_left, tok.max_uses)
            } else {
                "unlimited".to_string()
            };
            out.push_str(&format!(
                "ID: {}\nSecrets: {}\nUses: {}\nExpires: {}\nFor: {}",
                tok.id,
                tok.secrets.join(", "),
                uses_str,
                tok.expires_at.to_rfc3339(),
                tok.minted_for
            ));
        }
        text_success(out)
    }

    /// Validates an explicit token, cached session token, `token_required` policy,
    /// `requires_approval`, session grants, `auto_mint_token` singleflight, or per-call prompt.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_token_or_approval(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        pol: Option<&Policy>,
        token_id: &str,
        call: &Invocation<'_>,
        secret_names: &[String],
        detail: &str,
    ) -> Result<(), String> {
        let command = call.command();
        let target = secret_names.join(",");
        if !token_id.is_empty() {
            let result = self.token_store.use_for(token_id, command, secret_names);
            if result.valid {
                self.record_audit("mcp:token_use", command, &target, true, "")
                    .await;
                return Ok(());
            }
            return Err(token_invalid(&result, command));
        }

        if self.use_session_token(secret_names) {
            self.record_audit("mcp:token_use", command, &target, true, "")
                .await;
            return Ok(());
        }

        if pol.is_some_and(|p| p.requires_token(call, secret_names)) {
            let names_json =
                serde_json::to_string(secret_names).unwrap_or_else(|_| "[]".to_string());
            let key = policy::command_key(command);
            return Err(format!(
                "token required by policy for {key:?}: call mint_token with secrets {names_json} and for {key:?}, then pass the returned ID as the token parameter"
            ));
        }

        let mut needs_approval = match pol {
            None => !secret_names.is_empty(),
            Some(p) => p.requires_approval(call, secret_names),
        };
        if !needs_approval {
            return Ok(());
        }

        if self.granted(command, secret_names) {
            self.record_audit("mcp:grant_use", command, &target, true, "")
                .await;
            return Ok(());
        }

        if self.cfg.auth.auto_mint_token {
            if self
                .try_auto_mint(ctx.clone(), Arc::clone(&requester), secret_names)
                .await
                .is_ok()
            {
                return Ok(());
            }
            needs_approval = true;
        }

        if needs_approval {
            let remember = (self.remember_approval_fn)(
                ctx,
                requester,
                command.to_string(),
                secret_names.to_vec(),
                detail.to_string(),
            )
            .await
            .map_err(|e| format!("approval denied: {e}"))?;

            if remember {
                self.grant(command, secret_names);
                self.record_audit("mcp:grant", command, &target, true, "")
                    .await;
            }
        }

        Ok(())
    }

    pub fn use_session_token(&self, secret_names: &[String]) -> bool {
        let mut state = self
            .session_state
            .lock()
            .expect("session state lock poisoned");
        self.valid_session_token_locked(&mut state, secret_names)
    }

    fn valid_session_token_locked(
        &self,
        state: &mut SessionMintState,
        secret_names: &[String],
    ) -> bool {
        let Some(id) = state.session_token_id.as_deref() else {
            return false;
        };
        if self.token_store.validate(id, secret_names).valid {
            return true;
        }
        state.session_token_id = None;
        false
    }

    async fn try_auto_mint(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        secret_names: &[String],
    ) -> Result<(), String> {
        loop {
            enum Action {
                Ready,
                Wait(watch::Receiver<Option<Result<(), String>>>),
                Lead(Arc<MintFlight>),
            }

            let action = {
                let mut state = self
                    .session_state
                    .lock()
                    .expect("session state lock poisoned");
                if self.valid_session_token_locked(&mut state, secret_names) {
                    Action::Ready
                } else if let Some(flight) = state.minting.as_ref() {
                    Action::Wait(flight.tx.subscribe())
                } else {
                    let (tx, _rx) = watch::channel(None);
                    let flight = Arc::new(MintFlight { tx });
                    state.minting = Some(Arc::clone(&flight));
                    Action::Lead(flight)
                }
            };

            match action {
                Action::Ready => return Ok(()),
                Action::Wait(mut rx) => {
                    tokio::select! {
                        biased;
                        _ = ctx.cancelled() => {
                            return Err("context canceled".to_string());
                        }
                        res = rx.wait_for(|v| v.is_some()) => {
                            match res {
                                Ok(guard) => match guard.as_ref().expect("checked is_some") {
                                    Ok(()) => continue,
                                    Err(err) => return Err(err.clone()),
                                },
                                Err(_) => return Err("auto-mint did not complete".to_string()),
                            }
                        }
                    }
                }
                Action::Lead(flight) => {
                    return self.lead_mint(ctx, requester, flight, secret_names).await;
                }
            }
        }
    }

    async fn lead_mint(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        flight: Arc<MintFlight>,
        secret_names: &[String],
    ) -> Result<(), String> {
        let mut guard = FlightGuard {
            state: &self.session_state,
            flight,
            result: None,
        };
        let res = self.mint_session_token(ctx, requester, secret_names).await;
        guard.result = Some(res.clone());
        res
    }

    async fn mint_session_token(
        &self,
        ctx: CancellationToken,
        requester: Arc<dyn ApprovalRequester>,
        secret_names: &[String],
    ) -> Result<(), String> {
        let store = (self.get_store)().await.map_err(|e| e.to_string())?;
        let mut all_names = store.list().await.map_err(|e| e.to_string())?;
        if all_names.is_empty() {
            all_names = secret_names.to_vec();
        }

        let prompt_ctx = ctx.child_token();
        let prompt_fut = (self.approval_fn)(
            prompt_ctx.clone(),
            requester,
            "session_token".to_string(),
            all_names.clone(),
            "session token: unlimited uses, 1h, any command".to_string(),
        );
        tokio::select! {
            res = prompt_fut => {
                res?;
            }
            _ = tokio::time::sleep(self.auto_mint_prompt_timeout) => {
                prompt_ctx.cancel();
                return Err("context deadline exceeded".to_string());
            }
            _ = prompt_ctx.cancelled() => {
                return Err("context canceled".to_string());
            }
        }

        let tok = self
            .token_store
            .mint(MintRequest {
                secrets: all_names.clone(),
                ttl_seconds: AUTO_MINT_TTL_SECS,
                max_uses: 0,
                minted_for: "*".to_string(),
            })
            .map_err(|e| e.to_string())?;

        {
            let mut state = self
                .session_state
                .lock()
                .expect("session state lock poisoned");
            state.session_token_id = Some(tok.id);
        }
        self.record_audit(
            "mcp:auto_mint",
            "session_token",
            &all_names.join(","),
            true,
            "",
        )
        .await;
        Ok(())
    }

    fn granted(&self, command: &str, secret_names: &[String]) -> bool {
        let grants = self.grants.lock().expect("grants lock poisoned");
        let Some(approved) = grants.get(&policy::command_key(command)) else {
            return false;
        };
        secret_names.iter().all(|name| approved.contains(name))
    }

    fn grant(&self, command: &str, secret_names: &[String]) {
        let mut grants = self.grants.lock().expect("grants lock poisoned");
        let entry = grants.entry(policy::command_key(command)).or_default();
        for name in secret_names {
            entry.insert(name.clone());
        }
    }

    fn redaction_set(
        &self,
        secrets: &BTreeMap<String, Zeroizing<String>>,
    ) -> BTreeMap<String, Zeroizing<String>> {
        let mut read = self
            .read_secrets
            .lock()
            .expect("read secrets lock poisoned");
        for (name, value) in secrets {
            read.insert(name.clone(), value.clone());
        }
        read.clone()
    }

    async fn exec_outcome(
        &self,
        op: &str,
        command: &str,
        secret_names: &[String],
        timeout_secs: u64,
        clamped: bool,
        res: RunResult,
    ) -> CallToolResult {
        let target = secret_names.join(",");
        let note = if clamped {
            format!("[timeout_seconds clamped to {MAX_TIMEOUT_SECS}]\n")
        } else {
            String::new()
        };
        let code = res.exit_code.unwrap_or(0);
        let exited = res.exit_code.is_some();

        let structured = ExecOutput {
            output: String::from_utf8_lossy(&res.output).into_owned(),
            stderr: String::from_utf8_lossy(&res.stderr).into_owned(),
            exit_code: code,
            timed_out: res.timed_out,
            truncated: res.truncated,
            original_bytes: res.original_bytes,
            secrets_injected: secret_names.to_vec(),
        };
        let structured_value =
            serde_json::to_value(&structured).expect("ExecOutput serializes to JSON");

        if res.timed_out {
            self.record_audit(op, command, &target, false, "timeout")
                .await;
            let mut result = CallToolResult::structured_error(structured_value);
            result.content = vec![ContentBlock::text(format!(
                "command timed out after {timeout_secs} seconds\n{note}{}",
                res.text()
            ))];
            return result;
        }

        if !exited {
            let err_msg = res
                .spawn_or_wait_err
                .as_deref()
                .unwrap_or("unknown execution error");
            self.record_audit(op, command, &target, false, err_msg)
                .await;
            return text_error(format!("failed to execute command: {err_msg}"));
        }

        let err_msg = res.spawn_or_wait_err.clone().unwrap_or_default();
        self.record_audit(op, command, &target, code == 0, &err_msg)
            .await;

        let mut result_text = res.text();
        if code != 0 {
            result_text = format!("[exit code: {code}]\n{result_text}");
        }
        let mut result = CallToolResult::structured(structured_value);
        result.content = vec![ContentBlock::text(format!("{note}{result_text}"))];
        result
    }

    fn policy_denial_text(&self, err: &PolicyError) -> String {
        let PolicyError::Denied(denial) = err else {
            return err.to_string();
        };
        let path = self
            .get_config_dir
            .as_ref()
            .and_then(|f| f().ok())
            .map(|dir| dir.join("policies.yaml").to_string_lossy().into_owned())
            .unwrap_or_default();
        format!("{err}\n\n{}", denial.hint(&path))
    }

    async fn record_audit(
        &self,
        operation: &str,
        command: &str,
        target: &str,
        success: bool,
        err_msg: &str,
    ) {
        (self.audit_fn)(
            operation.to_string(),
            command.to_string(),
            target.to_string(),
            success,
            err_msg.to_string(),
        )
        .await;
    }
}

/// Convenience helper returning a [`NoSessionRequester`] for unit tests outside `rmcp`.
#[must_use]
pub fn no_session_requester() -> Arc<dyn ApprovalRequester> {
    Arc::new(NoSessionRequester)
}

/// Refuses secret values shorter than [`MIN_REDACTABLE_LEN`].
pub fn check_redactable(secrets: &BTreeMap<String, Zeroizing<String>>) -> Result<(), String> {
    for (name, val) in secrets {
        if val.len() < MIN_REDACTABLE_LEN {
            return Err(format!(
                "secret {name:?} is {} bytes; values under {MIN_REDACTABLE_LEN} bytes can't be redacted from output reliably, so nokey won't inject it",
                val.len()
            ));
        }
    }
    Ok(())
}

/// Rejects extra env entries named after a stored secret.
pub fn check_env_not_secret(
    extra: &BTreeMap<String, String>,
    stored: &[String],
    fold_case: bool,
) -> Result<(), String> {
    for name in stored {
        for key in extra.keys() {
            if key == name || (fold_case && key.eq_ignore_ascii_case(name)) {
                return Err(format!(
                    "parameter 'env' must not set {key:?}: that is the name of a stored secret"
                ));
            }
        }
    }
    Ok(())
}

async fn require_secrets_exist(store: &dyn SecretStore, names: &[String]) -> Result<(), String> {
    let stored = store
        .list()
        .await
        .map_err(|e| format!("failed to list secrets: {e}"))?;
    let have: HashSet<&str> = stored.iter().map(String::as_str).collect();
    for name in names {
        if !have.contains(name.as_str()) {
            return Err(format!("failed to get secret {name:?}: not found"));
        }
    }
    Ok(())
}

fn token_invalid(result: &ValidationResult, command: &str) -> String {
    if result.reason == Reason::WrongCommand {
        format!(
            "token invalid: wrong_command: it was minted for {:?}, which does not match {:?}",
            result.minted_for.as_deref().unwrap_or(""),
            policy::command_key(command)
        )
    } else {
        format!("token invalid: {}", result.reason)
    }
}

fn token_fingerprint(id: &str) -> String {
    let sum = Sha256::digest(id.as_bytes());
    format!("sha256:{}", hex::encode(&sum[..6]))
}

fn validate_filter_names(only: &str, except: &str) -> Result<(), String> {
    for raw in [only, except] {
        if raw.is_empty() {
            continue;
        }
        for name in env::parse_comma_separated(raw) {
            if let Err(err) = trust::validate_secret_name(&name) {
                return Err(format!("invalid filter name {name:?}: {err}"));
            }
        }
    }
    Ok(())
}

fn args_param(args_map: &Map<String, Value>) -> Result<Vec<String>, String> {
    let Some(raw) = args_map.get("args") else {
        return Ok(Vec::new());
    };
    match raw {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => {
            if s.trim().is_empty() {
                return Ok(Vec::new());
            }
            serde_json::from_str::<Vec<String>>(s)
                .map_err(|e| format!("parameter 'args' must be a JSON array of strings: {e}"))
        }
        Value::Array(arr) => arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| "parameter 'args' must be a JSON array of strings".to_string())
            })
            .collect(),
        _ => Err("parameter 'args' must be a JSON array of strings".to_string()),
    }
}

/// Reads the file of every `${{NOKEY_FILE:PATH}}` placeholder in `args`.
async fn read_templates(args: &[String]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let paths = placeholder::extract_files(args);
    if paths.is_empty() {
        return Ok(BTreeMap::new());
    }
    if !cfg!(unix) {
        return Err("${{NOKEY_FILE:PATH}} is not supported on Windows".to_string());
    }
    if paths.len() > MAX_TEMPLATE_FILES {
        return Err(format!(
            "at most {MAX_TEMPLATE_FILES} ${{{{NOKEY_FILE:PATH}}}} placeholders are allowed"
        ));
    }
    let unique: BTreeSet<String> = paths.into_iter().collect();
    tokio::task::spawn_blocking(move || {
        unique
            .into_iter()
            .map(|path| match read_template(&path) {
                Ok(data) => Ok((path, data)),
                Err(e) => Err(format!("cannot use ${{{{NOKEY_FILE:{path}}}}}: {e}")),
            })
            .collect()
    })
    .await
    .map_err(|err| format!("failed to read template files: {err}"))?
}

/// Names of every secret the call asks for: placeholders in `args`, in the
/// template files, and in `stdin` when `fill_stdin` is set. Policy, approval
/// and the audit log all see this one list.
fn placeholder_names(
    args: &[String],
    opts: &ExecOptions,
    templates: &BTreeMap<String, Vec<u8>>,
) -> Vec<String> {
    let mut names: BTreeSet<String> = placeholder::extract(args).into_iter().collect();
    if opts.fill_stdin {
        names.extend(placeholder::extract(std::slice::from_ref(&opts.stdin)));
    }
    for data in templates.values() {
        names.extend(placeholder::extract_bytes(data));
    }
    names.into_iter().collect()
}

/// What a command receives once its placeholders are filled.
struct FilledInputs {
    args: Vec<String>,
    /// Set when `fill_stdin` asked for it.
    stdin: Option<String>,
    files: Vec<FilledFile>,
}

/// Fills the placeholders in `args`, the template files and, when asked, `stdin`.
/// The error text names secrets and paths, never content.
fn fill_inputs(
    args: &[String],
    opts: &ExecOptions,
    templates: &BTreeMap<String, Vec<u8>>,
    secrets: &BTreeMap<String, String>,
) -> Result<FilledInputs, String> {
    let stdin = if opts.fill_stdin {
        placeholder::resolve(std::slice::from_ref(&opts.stdin), secrets)
            .map_err(|e| e.to_string())?
            .pop()
    } else {
        None
    };
    // File placeholders first, so a secret value that looks like one stays text.
    // Each gets its own copy, because a pipe can be read only once.
    let mut files = Vec::new();
    let args = placeholder::resolve_files(args, |path| {
        let data = templates
            .get(path)
            .ok_or_else(|| format!("file not found: {path}"))?;
        let content = placeholder::resolve_bytes(data, secrets).map_err(|e| e.to_string())?;
        let file = FilledFile::new(Zeroizing::new(content))
            .map_err(|e| format!("cannot pass the filled file to the command: {e}"))?;
        let fd_path = file.path();
        files.push(file);
        Ok::<_, String>(fd_path)
    })?;
    let args = placeholder::resolve(&args, secrets).map_err(|e| e.to_string())?;
    Ok(FilledInputs { args, stdin, files })
}

fn timeout_param(args_map: &Map<String, Value>) -> (u64, bool) {
    let secs = get_int(args_map, "timeout_seconds").unwrap_or(DEFAULT_TIMEOUT_SECS as i64);
    let secs = if secs <= 0 {
        DEFAULT_TIMEOUT_SECS as i64
    } else {
        secs
    };
    if secs > MAX_TIMEOUT_SECS as i64 {
        (MAX_TIMEOUT_SECS, true)
    } else {
        (secs as u64, false)
    }
}

fn exec_options_param(args_map: &Map<String, Value>, command: &str) -> Result<ExecOptions, String> {
    let mut opts = ExecOptions {
        dir: get_string(args_map, "cwd").unwrap_or("").to_string(),
        stdin: get_string(args_map, "stdin").unwrap_or("").to_string(),
        env: BTreeMap::new(),
        separate_stderr: get_bool(args_map, "separate_stderr").unwrap_or(false),
        fill_stdin: get_bool(args_map, "fill_stdin").unwrap_or(false),
    };

    if !opts.dir.is_empty() {
        if !Path::new(&opts.dir).is_absolute() {
            return Err("parameter 'cwd' must be an absolute path".to_string());
        }
        if opts.dir.replace('\\', "/").split('/').any(|s| s == "..") {
            return Err("parameter 'cwd' must not contain '..' (path traversal)".to_string());
        }
        let is_dir = std::fs::metadata(&opts.dir)
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if !is_dir {
            return Err("parameter 'cwd' must be an existing directory".to_string());
        }
        if !Path::new(command).is_absolute() && (command.contains('/') || command.contains('\\')) {
            return Err(
                "parameter 'cwd' cannot be used with a relative command path; use a bare name or an absolute path"
                    .to_string(),
            );
        }
    }

    if let Some(raw_env) = args_map.get("env")
        && !raw_env.is_null()
    {
        let Some(vars) = raw_env.as_object() else {
            return Err("parameter 'env' must be an object of string values".to_string());
        };
        for (name, val) in vars {
            if !is_valid_env_name(name) {
                return Err(format!(
                    "parameter 'env' has an invalid variable name {name:?}"
                ));
            }
            if env::reserved(name) {
                return Err(format!(
                    "parameter 'env' must not set {name:?}: it changes which code, configuration or hosts the command uses"
                ));
            }
            let Some(s) = val.as_str() else {
                return Err(format!(
                    "parameter 'env' value for {name:?} must be a string"
                ));
            };
            opts.env.insert(name.clone(), s.to_string());
        }
    }

    Ok(opts)
}

fn is_valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn exec_detail(args: &[String], opts: &ExecOptions) -> String {
    let mut lines = Vec::new();
    let a = format_args(args);
    if !a.is_empty() {
        lines.push(a);
    }
    if !opts.dir.is_empty() {
        lines.push(format!("cwd: {}", quote(&opts.dir)));
    }
    let e = format_env(&opts.env);
    if !e.is_empty() {
        lines.push(e);
    }
    let s = format_stdin(&opts.stdin);
    if !s.is_empty() {
        lines.push(s);
    }
    if opts.fill_stdin {
        lines.push(
            "stdin: its ${{NOKEY:NAME}} placeholders are filled with the secrets".to_string(),
        );
    }
    lines.join("\n")
}

fn current_os_env() -> Vec<String> {
    std::env::vars_os()
        .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy()))
        .collect()
}

fn merge_zeroizing_secrets(
    current_env: Vec<String>,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(current_env.len() + secrets.len());
    for entry in current_env {
        let key = env::get_env_key(&entry);
        if !secrets.contains_key(key) {
            out.push(entry);
        }
    }
    for (k, v) in secrets {
        out.push(format!("{k}={}", v.as_str()));
    }
    out
}

fn get_string<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn get_bool(map: &Map<String, Value>, key: &str) -> Option<bool> {
    map.get(key).and_then(Value::as_bool)
}

fn get_int(map: &Map<String, Value>, key: &str) -> Option<i64> {
    let v = map.get(key)?;
    if let Some(n) = v.as_i64() {
        Some(n)
    } else {
        v.as_f64().map(|f| f as i64)
    }
}

fn get_string_slice(map: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    let arr = map.get(key)?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_string());
    }
    Some(out)
}

fn text_success(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(msg.into())])
}

fn text_error(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(msg.into())])
}
