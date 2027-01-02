use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use clap::{Args, Subcommand};
use nokey_core::agent::deny;
use nokey_core::audit::{AuditContext, AuditEntry};
use nokey_core::config::Config;
use nokey_core::policy::PolicyStore;
use nokey_mcp::{
    ApprovalFn, AuditFn, BoxFuture, ConfigDirProvider, DEFAULT_AUTO_MINT_PROMPT_TIMEOUT, Deps,
    Handler, McpError, PolicyProvider, RememberApprovalFn, SecretStore, StoreFactory,
    approval::{request_rememberable, request_with_detail},
    serve_stdio,
};
#[cfg(not(target_os = "linux"))]
use nokey_provider::presence;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use zeroize::Zeroizing;

use crate::app::{AppContext, secure_config};
use crate::commands::version::VERSION;
use crate::gate::{approved_policy_digest, presence_reason};
use crate::{CliError, RuntimeDeps, default_keychain_unlocked};

#[derive(Debug, Args)]
#[command(
    about = "Model Context Protocol (MCP) server for AI tool integration",
    long_about = "Run nokey as an MCP server so AI tools (Claude Code, Cursor, etc.)\ncan execute commands with secrets injected as environment variables.\n\nSecrets never appear in tool output — all output is redacted.\nEach secret access is checked against policies.yaml, may ask the user to\napprove it through an MCP elicitation prompt or require an access token\nfrom mint_token, and is still subject to the OS keyring ACL (on macOS,\nKeychain can prompt the user to approve a read).\n\nSubcommands:\n  serve  - Start the MCP stdio server"
)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: McpCommands,
}

#[derive(Debug, Subcommand)]
pub enum McpCommands {
    /// Start the MCP stdio server
    #[command(
        long_about = "Start a JSON-RPC stdio server implementing the Model Context Protocol.\n\nAI tools connect by launching this process and communicating over stdin/stdout.\n\nAdd it to Claude Code:\n  claude mcp add nokey -- nokey mcp serve\n\nor share it with a project through .mcp.json:\n  {\n    \"mcpServers\": {\n      \"nokey\": {\n        \"command\": \"nokey\",\n        \"args\": [\"mcp\", \"serve\"]\n      }\n    }\n  }"
    )]
    Serve,
}

pub type KeyringOpenerFn = Arc<dyn Fn() -> Result<KeyringStore, CliError> + Send + Sync>;
pub type AsyncPresenceConfirmFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, Result<(), PresenceError>> + Send + Sync>;

/// Adapts [`KeyringStore`] to [`nokey_mcp::SecretStore`].
pub struct KeyringSecretStore {
    pub store: Arc<KeyringStore>,
    pub config_dir: PathBuf,
}

#[async_trait]
impl SecretStore for KeyringSecretStore {
    async fn get(&self, name: &str) -> Result<Zeroizing<String>, McpError> {
        self.store
            .get(name)
            .await
            .map_err(|e| McpError::Store(e.to_string()))
    }

    async fn list(&self) -> Result<Vec<String>, McpError> {
        self.store
            .list()
            .await
            .map_err(|e| McpError::Store(e.to_string()))
    }

    async fn rename(&self, old_name: &str, new_name: &str) -> Result<(), McpError> {
        // Before and after the change, as in `gate::change_secrets`.
        let names = [old_name.to_string(), new_name.to_string()];
        let tell_broker = || {
            deny::mark_stale(&self.config_dir, &names).map_err(|e| McpError::Store(e.to_string()))
        };
        tell_broker()?;
        let renamed = self.store.rename(old_name, new_name).await;
        let told = tell_broker();
        renamed.map_err(|e| McpError::Store(e.to_string()))?;
        told
    }
}

/// The confirmation at the machine that follows an accepted elicitation: the
/// OS authentication dialog on macOS, a PIN dialog on Linux. Other platforms
/// have none and refuse.
#[cfg(not(target_os = "linux"))]
fn default_async_presence(_opener: KeyringOpenerFn) -> AsyncPresenceConfirmFn {
    Arc::new(|reason| Box::pin(async move { presence::confirm(&reason, None).await }))
}

#[cfg(target_os = "linux")]
fn default_async_presence(opener: KeyringOpenerFn) -> AsyncPresenceConfirmFn {
    crate::pin_dialog::presence(opener, crate::pin_dialog::system_dialog())
}

/// Builds the MCP single-call approval gate: MCP elicitation followed by
/// human presence confirmation (fail-closed, no PIN fallback).
pub fn mcp_approval_fn(presence: AsyncPresenceConfirmFn) -> ApprovalFn {
    Arc::new(move |ctx, requester, command, secret_names, detail| {
        let presence = Arc::clone(&presence);
        Box::pin(async move {
            request_with_detail(&ctx, &*requester, &command, &secret_names, &detail).await?;
            let reason = presence_reason(&command, &secret_names, &detail, false);
            presence(reason).await.map_err(|e| e.to_string())
        })
    })
}

/// Builds the MCP rememberable approval gate: elicitation with optional
/// "Don't ask again this session", followed by human presence confirmation
/// stating the session-grant scope when `remember` is selected.
pub fn mcp_remember_approval_fn(presence: AsyncPresenceConfirmFn) -> RememberApprovalFn {
    Arc::new(move |ctx, requester, command, secret_names, detail| {
        let presence = Arc::clone(&presence);
        Box::pin(async move {
            let remember =
                request_rememberable(&ctx, &*requester, &command, &secret_names, &detail).await?;
            let reason = presence_reason(&command, &secret_names, &detail, remember);
            presence(reason).await.map_err(|e| e.to_string())?;
            Ok(remember)
        })
    })
}

pub fn make_mcp_audit_fn(
    cfg: &Config,
    config_dir: PathBuf,
    audit_ctx: Arc<AuditContext>,
    opener: KeyringOpenerFn,
) -> Option<AuditFn> {
    if !cfg.audit.enabled {
        return None;
    }
    let audit = cfg.audit.clone();
    Some(Arc::new(move |op, cmd, target, success, err_msg| {
        let config_dir = config_dir.clone();
        let audit_ctx = Arc::clone(&audit_ctx);
        let opener = Arc::clone(&opener);
        let audit = audit.clone();
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let Ok(store) = opener() else {
                    return;
                };
                let secret_names = if target.is_empty() {
                    Vec::new()
                } else {
                    vec![target]
                };
                let entry = AuditEntry::new(op, cmd, "keyring_acl", secret_names, success, err_msg);
                let _ = audit_ctx.record_with(&store, &config_dir, &entry, &audit);
            })
            .await;
        })
    }))
}

/// Constructs an [`nokey_mcp::Handler`] wired with hot-reloading [`PolicyStore`],
/// [`KeyringSecretStore`], elicitation + presence approval gates, and audit logging.
pub fn build_handler(
    cfg: Config,
    config_dir: PathBuf,
    audit_ctx: Arc<AuditContext>,
    opener: KeyringOpenerFn,
    presence: AsyncPresenceConfirmFn,
) -> Result<Arc<Handler>, CliError> {
    // Read the approved digest from a fresh keyring Store each reload so an
    // approval made in another terminal is seen. Run on a fresh OS thread when
    // already inside a Tokio runtime (because Linux SecretService open_keyring
    // uses its own current_thread Runtime::block_on).
    let approved_opener = Arc::clone(&opener);
    let pol_store = Arc::new(
        PolicyStore::new(config_dir.clone(), move || {
            let open_fn = Arc::clone(&approved_opener);
            let res: Result<String, CliError> = if tokio::runtime::Handle::try_current().is_ok() {
                match std::thread::spawn(move || {
                    let store = open_fn()?;
                    approved_policy_digest(&store)
                })
                .join()
                {
                    Ok(r) => r,
                    Err(_) => Err(CliError::Message(
                        "policy check thread panicked".to_string(),
                    )),
                }
            } else {
                open_fn().and_then(|store| approved_policy_digest(&store))
            };
            res.map_err(|e| e.to_string())
        })
        .map_err(|e| CliError::context("failed to load policy", e))?,
    );

    let pol_store_ref = Arc::clone(&pol_store);
    let get_policy: PolicyProvider = Arc::new(move || pol_store_ref.current());

    let store_opener = Arc::clone(&opener);
    let store_dir = config_dir.clone();
    let get_store: StoreFactory = Arc::new(move || {
        let open_fn = Arc::clone(&store_opener);
        let config_dir = store_dir.clone();
        Box::pin(async move {
            let store = tokio::task::spawn_blocking(move || open_fn())
                .await
                .map_err(|e| McpError::Store(format!("keyring task failed: {e}")))?
                .map_err(|e| McpError::Store(e.to_string()))?;
            Ok(Arc::new(KeyringSecretStore {
                store: Arc::new(store),
                config_dir,
            }) as Arc<dyn SecretStore>)
        })
    });

    let audit_fn = make_mcp_audit_fn(&cfg, config_dir.clone(), audit_ctx, opener);
    let dir_for_cb = config_dir;
    let get_config_dir: ConfigDirProvider = Arc::new(move || Ok(dir_for_cb.clone()));

    let handler = Handler::new(Deps {
        get_store,
        get_policy,
        config: cfg,
        approval_fn: Some(mcp_approval_fn(Arc::clone(&presence))),
        remember_approval_fn: Some(mcp_remember_approval_fn(presence)),
        audit_fn,
        get_config_dir: Some(get_config_dir),
        auto_mint_prompt_timeout: DEFAULT_AUTO_MINT_PROMPT_TIMEOUT,
    });

    Ok(Arc::new(handler))
}

pub fn run(app: &AppContext, args: &McpArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match args.command {
        McpCommands::Serve => run_serve(app, deps),
    }
}

fn run_serve(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to get config directory", e))?;
    let cfg_for_opener = app.config.clone();
    let opener: KeyringOpenerFn = Arc::new(move || {
        let (store, _) =
            crate::keyring::open_keyring(&cfg_for_opener, None, &default_keychain_unlocked)?;
        Ok(store)
    });
    // The handler keeps this config for the whole session, so apply the
    // approved floor once here: auto_mint_token and audit come from it.
    let cfg = secure_config(&app.config, &opener()?, &mut *deps.stderr)?;

    let handler = build_handler(
        cfg,
        config_dir,
        Arc::clone(&deps.audit_ctx),
        Arc::clone(&opener),
        default_async_presence(opener),
    )?;

    app.runtime
        .block_on(serve_stdio(handler, VERSION))
        .map_err(CliError::Mcp)
}
