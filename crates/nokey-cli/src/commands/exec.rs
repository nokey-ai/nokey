use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use clap::Args;
use nokey_core::audit::AuditContext;
use nokey_core::config::Config;
use nokey_core::policy::{Invocation, Policy};
use nokey_core::{env, policy, session, trust};
use nokey_provider::store::KeyringStore;
use nokey_proxy::{ProxyServer, load_or_create_ca, rule_hosts};
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::commands::proxy::{StoreCaKeyStore, make_proxy_audit_fn};
use crate::gate::{
    confirm_human, format_args, get_secrets_for_method, go_quote, load_approved_policy,
    presence_reason, resolve_auth_method,
};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    override_usage = "nokey exec [FLAGS] [--] <COMMAND> [ARGS...]",
    long_about = "Execute a command with stored secrets injected as environment variables.\n\nBy default, you will be prompted to confirm which secrets to inject (security feature).\nUse --yes to skip confirmation, or --only/--except to selectively filter secrets.\n\nSecurity Options:\n  --only          Only inject specific secrets (comma-separated)\n  --except        Exclude specific secrets (comma-separated)\n  --yes           Skip confirmation prompt (use with caution)\n  --auth-method   Authentication method (pin, none); it can require a PIN\n                  the config doesn't, but never skip one it does\n  --isolate       Route HTTP(S) through the nokey proxy, which refuses hosts\n                  without a proxy rule (needs the client to honour proxy env vars)\n\nExamples:\n  # Confirm before injecting (default - shows what will be injected)\n  nokey exec -- claude \"do the thing\"\n\n  # Only inject specific secrets (most secure)\n  nokey exec --only OPENAI_API_KEY -- claude \"do the thing\"\n\n  # Inject all except certain secrets\n  nokey exec --except DATABASE_URL,AWS_SECRET -- python script.py\n\n  # Skip confirmation (original behavior)\n  nokey exec --yes -- cursor .\n\n  # Combine with redaction for extra safety\n  nokey exec --only GITHUB_TOKEN --redact -- gh api /user\n\n  # Require the PIN for this run even if the config doesn't\n  nokey exec --auth-method pin -- command\n\n  # Block egress to hosts without a proxy rule\n  nokey exec --isolate -- curl https://api.openai.com/v1/models"
)]
pub struct ExecArgs {
    /// Enable output redaction (replaces secret values with [REDACTED:KEY_NAME])
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub redact: Option<bool>,

    /// Route HTTP(S) through the nokey proxy, which refuses hosts without a proxy rule (clients must honour proxy env vars)
    #[arg(long)]
    pub isolate: bool,

    /// Only inject these secrets (comma-separated, e.g., API_KEY,TOKEN)
    #[arg(long, value_name = "LIST")]
    pub only: Option<String>,

    /// Exclude these secrets (comma-separated)
    #[arg(long, value_name = "LIST")]
    pub except: Option<String>,

    /// Skip confirmation prompt (inject all secrets without asking)
    #[arg(long)]
    pub yes: bool,

    /// Authentication method (pin, none); can require a PIN the config does not, never skip one it does
    #[arg(long = "auth-method", value_name = "METHOD")]
    pub auth_method: Option<String>,

    /// Command and arguments to execute
    #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND")]
    pub command_and_args: Vec<String>,
}

fn confirm_secrets(
    secrets: &BTreeMap<String, Zeroizing<String>>,
    command: &str,
    deps: &mut RuntimeDeps,
) -> Result<bool, CliError> {
    if secrets.is_empty() {
        return Ok(true);
    }

    writeln!(deps.stderr)?;
    writeln!(
        deps.stderr,
        "Command '{command}' will have access to {} secret(s):",
        secrets.len()
    )?;
    for name in secrets.keys() {
        writeln!(deps.stderr, "  • {name}")?;
    }
    writeln!(deps.stderr)?;
    writeln!(
        deps.stderr,
        "⚠️  The subprocess will be able to read these secrets from its environment."
    )?;
    writeln!(deps.stderr, "   Only proceed if you trust this command.")?;
    writeln!(deps.stderr)?;
    write!(deps.stderr, "Continue? [y/N]: ")?;
    deps.stderr.flush()?;

    let response = (deps.read_stdin_line)()
        .map_err(|e| CliError::context("failed to read confirmation", e))?;
    let trimmed = response.trim().to_ascii_lowercase();
    Ok(trimmed == "y" || trimmed == "yes")
}

pub fn run(app: &AppContext, args: &ExecArgs, deps: &mut RuntimeDeps) -> Result<i32, CliError> {
    let Some((cmd, cmd_args)) = args.command_and_args.split_first() else {
        return Err(CliError::Message("command cannot be empty".to_string()));
    };

    let (store, _) = (deps.open_keyring)(&app.config, None).map_err(|e| {
        CliError::Message(format!(
            "failed to open keyring: {e}\n\nRun 'nokey status' to check your setup"
        ))
    })?;
    let cfg = app.secured_config(&store, deps)?;
    let store = Arc::new(store);

    let auth_method_used =
        resolve_auth_method(&cfg, &store, args.auth_method.as_deref().unwrap_or(""))?;

    let session_ttl = session::parse_ttl(&cfg.auth.session_ttl)
        .map_err(|e| CliError::context("config error", e))?;

    let names = app
        .runtime
        .block_on(store.list())
        .map_err(|e| CliError::context("failed to retrieve secrets", e))?;
    if names.is_empty() {
        writeln!(deps.stderr, "Warning: no secrets stored")?;
    }

    let only = args.only.as_deref().unwrap_or("");
    let except = args.except.as_deref().unwrap_or("");
    if !only.is_empty() && !except.is_empty() {
        return Err(CliError::Message(
            "cannot use both --only and --except flags".to_string(),
        ));
    }
    let names = env::filter_names(&names, only, except)?;

    let secrets = get_secrets_for_method(
        &app.runtime,
        &store,
        &auth_method_used,
        session_ttl,
        true,
        Some(&names),
        deps,
    )
    .map_err(|e| match e {
        CliError::PinRefused(_) => app.refused(&store, "exec", cmd, &names, e, deps),
        e => e,
    })?;

    for name in secrets.keys() {
        if env::reserved_secret_name(name) {
            return Err(CliError::Store(trust::reserved_name_error(name)));
        }
    }

    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to resolve config dir for policy check", e))?;
    let pol = load_approved_policy(&store, &config_dir)
        .map_err(|e| CliError::context("failed to load policy", e))?;

    let secret_names: Vec<String> = secrets.keys().cloned().collect();

    // The command inherits this process's directory, so that is the one checked.
    let call = Invocation::new(cmd, cmd_args, "");
    if let Some(ref p) = pol {
        if let Err(check_err) = p.check(&call, &secret_names) {
            app.record_audit(
                &store,
                AuditEvent {
                    op: "exec:policy_deny",
                    command: cmd,
                    auth_method: &auth_method_used,
                    secret_names,
                    success: false,
                    err_msg: &check_err.to_string(),
                },
                deps,
            );
            return Err(CliError::Message(format!(
                "{check_err}\n\nOnly the user can change this, in {}/policies.yaml",
                config_dir.display()
            )));
        }

        if p.requires_token(&call, &secret_names) {
            let msg = format!(
                "policy requires a session token for {} with these secrets; session tokens exist only in the MCP server, so run this through nokey's MCP tools",
                go_quote(&policy::command_key(cmd))
            );
            app.record_audit(
                &store,
                AuditEvent {
                    op: "exec:policy_deny",
                    command: cmd,
                    auth_method: &auth_method_used,
                    secret_names,
                    success: false,
                    err_msg: &msg,
                },
                deps,
            );
            return Err(CliError::Message(format!(
                "{msg}\n\nOnly the user can change this, in {}/policies.yaml",
                config_dir.display()
            )));
        }
    }

    let needs_approval = (pol.is_none() && !secret_names.is_empty())
        || pol
            .as_ref()
            .is_some_and(|p| p.requires_approval(&call, &secret_names));
    if needs_approval {
        let reason = presence_reason(cmd, &secret_names, &format_args(cmd_args), false);
        if let Err(err) = confirm_human(&store, &reason, false, deps) {
            app.record_audit(
                &store,
                AuditEvent {
                    op: "exec:approval_denied",
                    command: cmd,
                    auth_method: &auth_method_used,
                    secret_names,
                    success: false,
                    err_msg: &err.to_string(),
                },
                deps,
            );
            return Err(CliError::context("approval denied", err));
        }
    }

    if !args.yes && !cfg.auth.skip_confirm && !confirm_secrets(&secrets, cmd, deps)? {
        let err = CliError::Message("aborted".to_string());
        return Err(app.refused(&store, "exec", cmd, &secret_names, err, deps));
    }

    if secrets.is_empty() {
        writeln!(deps.stderr, "Warning: no secrets will be injected")?;
    }

    let effective_redact = args.redact.unwrap_or(cfg.redact_by_default);

    let mut isolation_guard = if args.isolate {
        Some(setup_isolation_proxy(
            &cfg,
            &config_dir,
            Arc::clone(&store),
            Arc::clone(&deps.audit_ctx),
            pol.as_ref(),
            &secrets,
        )?)
    } else {
        None
    };
    let proxy_env: Vec<String> = isolation_guard
        .as_ref()
        .map(|g| g.env_vars.clone())
        .unwrap_or_default();

    let exec_res = (deps.exec_run)(cmd, cmd_args, &secrets, &proxy_env, effective_redact);

    let (success, err_msg) = match &exec_res {
        Ok(0) => (true, String::new()),
        Ok(_) => (false, String::new()),
        Err(e) => (false, e.to_string()),
    };
    app.record_audit(
        &store,
        AuditEvent {
            op: "exec",
            command: cmd,
            auth_method: &auth_method_used,
            secret_names,
            success,
            err_msg: &err_msg,
        },
        deps,
    );

    if let Some(guard) = isolation_guard.take() {
        guard.stop();
    }
    drop(secrets);
    Ok(exec_res?)
}

struct IsolationGuard {
    env_vars: Vec<String>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IsolationGuard {
    fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for IsolationGuard {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn setup_isolation_proxy(
    cfg: &Config,
    config_dir: &Path,
    store: Arc<KeyringStore>,
    audit_ctx: Arc<AuditContext>,
    pol: Option<&Policy>,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<IsolationGuard, CliError> {
    let rules = pol.map_or(&[][..], |p| p.proxy_rules());
    if rules.is_empty() {
        return Err(CliError::Message(format!(
            "--isolate requires at least one proxy rule in {}/policies.yaml",
            config_dir.display()
        )));
    }

    let ca = load_or_create_ca(config_dir, &StoreCaKeyStore(&store), &rule_hosts(rules))
        .map_err(|e| CliError::context("failed to load CA", e))?;

    let audit_fn = make_proxy_audit_fn(cfg, config_dir.to_path_buf(), store, audit_ctx);
    let rules_owned = rules.to_vec();
    let secrets_owned = secrets.clone();

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<String, CliError>>(1);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let thread = std::thread::Builder::new()
        .name("nokey-exec-proxy".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(CliError::Io(e)));
                    return;
                }
            };
            rt.block_on(async move {
                let mut srv = ProxyServer::new(ca, rules_owned, secrets_owned, audit_fn);
                srv.set_block_unmatched(true);
                if let Err(e) = srv.start("127.0.0.1:0").await {
                    let _ =
                        ready_tx.send(Err(CliError::context("failed to start isolation proxy", e)));
                    return;
                }
                let proxy_url = srv.url();
                let _ = ready_tx.send(Ok(proxy_url));
                let _ = stop_rx.await;
                srv.stop().await;
            });
        })
        .map_err(|e| CliError::context("failed to start isolation proxy thread", e))?;

    let proxy_url = match ready_rx.recv() {
        Ok(Ok(url)) => url,
        Ok(Err(err)) => {
            let _ = thread.join();
            return Err(err);
        }
        Err(_) => {
            let _ = thread.join();
            return Err(CliError::Message(
                "isolation proxy thread exited unexpectedly".to_string(),
            ));
        }
    };

    let cert_file = config_dir.join("ca").join("ca-cert.pem");
    let cert_str = cert_file.to_string_lossy();

    let env_vars = vec![
        format!("http_proxy={proxy_url}"),
        format!("https_proxy={proxy_url}"),
        format!("HTTP_PROXY={proxy_url}"),
        format!("HTTPS_PROXY={proxy_url}"),
        format!("all_proxy={proxy_url}"),
        format!("ALL_PROXY={proxy_url}"),
        // Clear any inherited bypass list, which would let the child
        // reach hosts directly and skip the egress filter.
        "no_proxy=".to_string(),
        "NO_PROXY=".to_string(),
        format!("SSL_CERT_FILE={cert_str}"),
        format!("NODE_EXTRA_CA_CERTS={cert_str}"),
        format!("REQUESTS_CA_BUNDLE={cert_str}"),
    ];

    Ok(IsolationGuard {
        env_vars,
        stop_tx: Some(stop_tx),
        thread: Some(thread),
    })
}
