use std::collections::BTreeMap;

use clap::Args;
use nokey_core::{env, policy, session, trust};
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{
    confirm_human, format_args, get_secrets_for_method, go_quote, load_approved_policy,
    presence_reason, resolve_auth_method,
};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    override_usage = "nokey exec [FLAGS] [--] <COMMAND> [ARGS...]",
    long_about = "Execute a command with stored secrets injected as environment variables.\n\nBy default, you will be prompted to confirm which secrets to inject (security feature).\nUse --yes to skip confirmation, or --only/--except to selectively filter secrets.\n\nSecurity Options:\n  --only          Only inject specific secrets (comma-separated)\n  --except        Exclude specific secrets (comma-separated)\n  --yes           Skip confirmation prompt (use with caution)\n  --auth-method   Authentication method (pin, none); it can require a PIN\n                  the config doesn't, but never skip one it does\n\nExamples:\n  # Confirm before injecting (default - shows what will be injected)\n  nokey exec -- claude \"do the thing\"\n\n  # Only inject specific secrets (most secure)\n  nokey exec --only OPENAI_API_KEY -- claude \"do the thing\"\n\n  # Inject all except certain secrets\n  nokey exec --except DATABASE_URL,AWS_SECRET -- python script.py\n\n  # Skip confirmation (original behavior)\n  nokey exec --yes -- cursor .\n\n  # Combine with redaction for extra safety\n  nokey exec --only GITHUB_TOKEN --redact -- gh api /user\n\n  # Require the PIN for this run even if the config doesn't\n  nokey exec --auth-method pin -- command"
)]
pub struct ExecArgs {
    /// Enable output redaction (replaces secret values with [REDACTED:KEY_NAME])
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub redact: Option<bool>,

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

    let auth_method_used = resolve_auth_method(
        &app.config,
        &store,
        args.auth_method.as_deref().unwrap_or(""),
    )?;

    let session_ttl = session::parse_ttl(&app.config.auth.session_ttl)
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
    )?;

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

    if let Some(ref p) = pol {
        if let Err(check_err) = p.check(cmd, &secret_names) {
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
                "{check_err}\n\nEdit {}/policies.yaml to allow this, then run 'nokey policy approve'",
                config_dir.display()
            )));
        }

        if p.requires_token(cmd, &secret_names) {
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
                "{msg}\n\nEdit {}/policies.yaml to drop token_required for this command, then run 'nokey policy approve'",
                config_dir.display()
            )));
        }
    }

    let needs_approval = (pol.is_none() && !secret_names.is_empty())
        || pol
            .as_ref()
            .is_some_and(|p| p.requires_approval(cmd, &secret_names));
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

    if !args.yes && !app.config.auth.skip_confirm && !confirm_secrets(&secrets, cmd, deps)? {
        return Err(CliError::Message("aborted".to_string()));
    }

    if secrets.is_empty() {
        writeln!(deps.stderr, "Warning: no secrets will be injected")?;
    }

    let effective_redact = args.redact.unwrap_or(app.config.redact_by_default);
    let exec_res = (deps.exec_run)(cmd, cmd_args, &secrets, &[], effective_redact);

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

    drop(secrets);
    Ok(exec_res?)
}
