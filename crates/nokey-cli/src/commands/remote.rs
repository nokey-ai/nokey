use clap::{Args, Subcommand};
use nokey_core::agent::deny;
use nokey_core::remote::{self, Credential, RemoteAuth};
use nokey_core::trust::validate_secret_name;
use nokey_provider::error::ProviderError;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::SecretProvider;
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{confirm_human_by, quote, stored_among};
use crate::keyring::{check_config_loaded, check_remote_built};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "The remote block in config.yaml names a Vault or OpenBao server, or an AWS\nSecrets Manager region, that holds your secrets. The credential for it is never\nin config.yaml: these commands keep it in the local keyring, where 'nokey list'\nand 'nokey exec' cannot reach it."
)]
pub struct RemoteArgs {
    #[command(subcommand)]
    pub command: RemoteCommands,
}

#[derive(Debug, Subcommand)]
pub enum RemoteCommands {
    /// Store the credential for the remote server
    #[command(
        long_about = "Read the credential from a hidden prompt and store it in the local keyring: a\ntoken, a role ID and secret ID with auth: approle, or an AWS access key (and\nits session token, if it is a temporary key) with type: aws-sm. Replacing a\nstored one asks for Touch ID, the login password or your PIN.\n\nNothing is sent to the server. nokey sends the credential when a later command\nneeds a secret, and only to the server in the remote block as it is now, once\n'nokey config approve' has approved it. After a change to the block, log in\nagain."
    )]
    Login,
    /// Remove the stored credential for the remote server
    #[command(
        long_about = "Remove the stored credential from the local keyring after you confirm with\nTouch ID, the login password or your PIN. The server is not contacted: revoke\nthe token, secret ID or access key there if it must stop working."
    )]
    Logout,
    /// Copy secrets from the local keyring to the remote server
    #[command(
        long_about = "Copy secrets from the local keyring to the approved server in the remote block:\nevery secret, or only the ones you name. It always asks for Touch ID, the login\npassword or your PIN first, and shows where the secrets go.\n\nA name that already exists on the server is skipped and reported, unless you\npass --replace. The local copies stay where they are, unless you pass\n--remove-local: each one is then removed only after the server has returned the\nsame value.\n\nOnly secrets are sent. Your PIN, the approvals, the audit key and the server\ncredential stay in the local keyring.\n\nExamples:\n  nokey remote push --dry-run\n  nokey remote push\n  nokey remote push GITHUB_TOKEN --replace"
    )]
    Push(PushArgs),
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// Secrets to copy (default: every secret in the local keyring)
    #[arg(value_name = "NAME")]
    pub names: Vec<String>,

    /// Replace secrets that already exist on the server
    #[arg(long)]
    pub replace: bool,

    /// Remove each local copy once the server has returned the same value
    #[arg(long)]
    pub remove_local: bool,

    /// Show what would be copied without sending or changing any secret
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(app: &AppContext, args: &RemoteArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    check_config_loaded(&app.config).map_err(CliError::Message)?;
    match &args.command {
        RemoteCommands::Login => run_login(app, deps),
        RemoteCommands::Logout => run_logout(app, deps),
        RemoteCommands::Push(push) => run_push(app, push, deps),
    }
}

fn credential_stored(store: &KeyringStore) -> Result<bool, CliError> {
    Ok(store.trust_store().has_item(remote::CREDENTIAL_KEY)?)
}

/// Reads one value from a hidden prompt. It may be empty.
fn prompt_optional(label: &str, deps: &mut RuntimeDeps) -> Result<Zeroizing<String>, CliError> {
    let prompt = format!("{label}: ");
    write!(deps.stderr, "{prompt}")?;
    deps.stderr.flush()?;
    let raw = deps
        .prompt_new_secret(&prompt)
        .map_err(|e| CliError::context("failed to read the credential", e))?;
    writeln!(deps.stderr)?;
    Ok(Zeroizing::new(raw.trim().to_string()))
}

/// Reads one value from a hidden prompt.
fn prompt_hidden(label: &str, deps: &mut RuntimeDeps) -> Result<Zeroizing<String>, CliError> {
    let value = prompt_optional(label, deps)?;
    if value.is_empty() {
        return Err(CliError::Message(format!("{label} cannot be empty")));
    }
    Ok(value)
}

fn run_login(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let Some(block) = &app.config.remote else {
        return Err(CliError::Message(
            "config.yaml has no remote: block to log in to".to_string(),
        ));
    };
    let dest = block.resolve().map_err(CliError::Message)?;
    check_remote_built(dest.kind).map_err(CliError::Message)?;
    if !(deps.is_stdin_tty)() {
        return Err(CliError::Message(
            "the credential is read from a hidden prompt: run 'nokey remote login' in a terminal"
                .to_string(),
        ));
    }
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let auth_method = if credential_stored(&store)? {
        let reason = "replace the stored remote server credential";
        confirm_human_by(&store, reason, false, deps)
            .map_err(|e| app.refused(&store, "remote:login", &dest.to_string(), &[], e, deps))?
    } else {
        "none"
    };

    writeln!(deps.stderr, "Credential for {dest}")?;
    let credential = match dest.auth {
        RemoteAuth::Token => Credential::Token(prompt_hidden("Token", deps)?),
        RemoteAuth::AppRole { .. } => Credential::AppRole {
            role_id: prompt_hidden("Role ID", deps)?,
            secret_id: prompt_hidden("Secret ID", deps)?,
        },
        RemoteAuth::SigV4 => Credential::Aws {
            access_key_id: prompt_hidden("Access key ID", deps)?,
            secret_access_key: prompt_hidden("Secret access key", deps)?,
            session_token: Some(prompt_optional(
                "Session token (leave empty for a long-term key)",
                deps,
            )?)
            .filter(|token| !token.is_empty()),
        },
    };
    let stored = remote::store_credential(&store, &dest, &credential);
    let err_msg = stored.as_ref().err().map(ToString::to_string);
    app.record_audit(
        &store,
        AuditEvent {
            op: "remote:login",
            command: &dest.to_string(),
            auth_method,
            secret_names: Vec::new(),
            success: stored.is_ok(),
            err_msg: err_msg.as_deref().unwrap_or_default(),
        },
        deps,
    );
    stored.map_err(|e| CliError::context("failed to store the credential", e))?;

    writeln!(deps.stdout, "Stored the credential in the local keyring.")?;
    if !remote::matches_record(Some(&dest), remote::approved(&store)?.as_deref())? {
        writeln!(
            deps.stdout,
            "Run 'nokey config approve' to let nokey send it to that server."
        )?;
    }
    Ok(())
}

fn run_logout(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    if !credential_stored(&store)? {
        writeln!(deps.stdout, "No remote server credential is stored.")?;
        return Ok(());
    }
    let reason = "remove the stored remote server credential";
    let auth_method = confirm_human_by(&store, reason, false, deps)
        .map_err(|e| app.refused(&store, "remote:logout", "remote logout", &[], e, deps))?;
    let removed = store.delete_internal(remote::CREDENTIAL_KEY);
    let err_msg = removed.as_ref().err().map(ToString::to_string);
    app.record_audit(
        &store,
        AuditEvent {
            op: "remote:logout",
            command: "remote logout",
            auth_method,
            secret_names: Vec::new(),
            success: removed.is_ok(),
            err_msg: err_msg.as_deref().unwrap_or_default(),
        },
        deps,
    );
    removed.map_err(|e| CliError::context("failed to remove the credential", e))?;
    writeln!(
        deps.stdout,
        "Removed the credential from the local keyring. It is still valid on the server."
    )?;
    Ok(())
}

fn run_push(app: &AppContext, args: &PushArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let Some(block) = &app.config.remote else {
        return Err(CliError::Message(
            "config.yaml has no remote: block to copy secrets to".to_string(),
        ));
    };
    let dest = block.resolve().map_err(CliError::Message)?;
    check_remote_built(dest.kind).map_err(CliError::Message)?;
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let Some(local) = store.before_with_secrets() else {
        return Err(CliError::Message(
            "secrets are not served from the remote server, so there is nothing to copy to"
                .to_string(),
        ));
    };
    let rt = &app.runtime;

    let local_names = rt
        .block_on(local.list())
        .map_err(|e| CliError::context("local keyring", e))?;
    let names = if args.names.is_empty() {
        local_names
    } else {
        let mut names = args.names.clone();
        names.sort();
        names.dedup();
        if let Some(missing) = names.iter().find(|n| !local_names.contains(n)) {
            return Err(CliError::Message(format!(
                "no secret named {} in the local keyring",
                quote(missing)
            )));
        }
        names
    };
    if names.is_empty() {
        writeln!(deps.stdout, "No secrets in the local keyring.")?;
        return Ok(());
    }

    // An unapproved or unreachable server fails here, before a value is read.
    let on_server = stored_among(rt, &store, &names)?;
    let (send, skip): (Vec<String>, Vec<String>) = if args.replace {
        (names, Vec::new())
    } else {
        names.into_iter().partition(|n| !on_server.contains(n))
    };
    let replace: Vec<&String> = send.iter().filter(|n| on_server.contains(n)).collect();

    let verb = if args.dry_run {
        "Would copy"
    } else {
        "Copying"
    };
    if send.is_empty() {
        writeln!(deps.stdout, "Nothing to copy to {dest}.")?;
    } else {
        writeln!(deps.stdout, "{verb} {} secret(s) to {dest}:", send.len())?;
    }
    for name in &send {
        let note = if replace.contains(&name) {
            " (replaces the one on the server)"
        } else {
            ""
        };
        writeln!(deps.stdout, "  {name}{note}")?;
    }
    if !skip.is_empty() {
        writeln!(
            deps.stdout,
            "Already on the server, left as they are (--replace overwrites them):"
        )?;
        for name in &skip {
            writeln!(deps.stdout, "  {name}")?;
        }
    }
    if args.dry_run || send.is_empty() {
        return Ok(());
    }

    let mut reason = format!(
        "copy {} secret(s) from the local keyring to {dest}: {}",
        send.len(),
        quote(&send.join(", "))
    );
    if !replace.is_empty() {
        reason.push_str(&format!(
            "\n\nreplacing {} that the server already has",
            replace.len()
        ));
    }
    if args.remove_local {
        reason.push_str("\n\nand remove the local copies");
    }
    let destination = dest.to_string();
    let auth_method = match confirm_human_by(&store, &reason, false, deps) {
        Ok(method) => method,
        Err(err) => {
            app.record_audit(
                &store,
                AuditEvent {
                    op: "remote:push:approval_denied",
                    command: &destination,
                    auth_method: "none",
                    secret_names: Vec::new(),
                    success: false,
                    err_msg: &err.to_string(),
                },
                deps,
            );
            return Err(err);
        }
    };

    // Before and after the change, as in `gate::change_secrets`.
    let config_dir = deps.resolve_config_dir()?;
    deny::mark_stale(&config_dir, &send).map_err(|e| {
        CliError::context("nothing was copied, because the broker can't be told", e)
    })?;
    let (mut copied, mut removed, mut failed) = (Vec::new(), 0usize, Vec::new());
    for name in &send {
        let pushed = rt.block_on(push_one(&local, &store, name, args));
        match pushed {
            Ok(true) => {
                copied.push(name.clone());
                removed += usize::from(args.remove_local);
            }
            Ok(false) => writeln!(
                deps.stderr,
                "Warning: {name} appeared on the server meanwhile; left as it is"
            )?,
            Err(err) => {
                writeln!(deps.stderr, "Warning: failed to copy {name}: {err}")?;
                failed.push(name.clone());
            }
        }
    }

    if let Err(e) = deny::mark_stale(&config_dir, &send) {
        writeln!(
            deps.stderr,
            "Warning: restart 'nokey broker' if it runs, because it can't be told of the change: {e}"
        )?;
    }

    let err_msg = if failed.is_empty() {
        String::new()
    } else {
        format!("failed to copy {} secret(s): {failed:?}", failed.len())
    };
    let copied_count = copied.len();
    app.record_audit(
        &store,
        AuditEvent {
            op: "remote:push",
            command: &destination,
            auth_method,
            secret_names: copied,
            success: failed.is_empty(),
            err_msg: &err_msg,
        },
        deps,
    );

    writeln!(deps.stdout, "Copied {copied_count} secret(s) to {dest}.")?;
    if args.remove_local {
        writeln!(deps.stdout, "Removed {removed} local copies.")?;
    } else if copied_count > 0 {
        writeln!(
            deps.stdout,
            "The local copies are still in the local keyring."
        )?;
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(CliError::Message(err_msg))
    }
}

/// Copies one secret from `local` to the server behind `remote`, and returns
/// whether it was written. With `--remove-local` the local copy goes only
/// after the server has returned the same bytes; any failure before that
/// leaves it in place.
async fn push_one(
    local: &KeyringStore,
    remote: &KeyringStore,
    name: &str,
    args: &PushArgs,
) -> Result<bool, ProviderError> {
    validate_secret_name(name)?;
    let value = local.get_bytes(name).await?;
    let (server, namespace) = (remote.secrets_provider().as_ref(), remote.namespace());
    if args.replace {
        server.set_raw(namespace, name, &value, None).await?;
    } else if !create(server, namespace, name, &value).await? {
        return Ok(false);
    }
    if args.remove_local {
        if *server.get_raw(namespace, name).await? != *value {
            return Err(ProviderError::Backend(
                "the server returned another value than the one sent; the local copy was kept"
                    .to_string(),
            ));
        }
        local.delete(name).await?;
    }
    Ok(true)
}

/// Writes a secret that the listing did not show on the server. Where the
/// server can check it, the write is create-only: a name that appeared since
/// the listing is left alone, and the result is `false`.
async fn create(
    server: &dyn SecretProvider,
    namespace: Option<&str>,
    name: &str,
    value: &[u8],
) -> Result<bool, ProviderError> {
    #[cfg(feature = "remote-vault")]
    if let Some(versioned) = server.versioned() {
        return match versioned.set_cas(namespace, name, value, 0).await {
            Ok(_) => Ok(true),
            Err(ProviderError::Conflict(_)) => Ok(false),
            Err(err) => Err(err),
        };
    }
    server.set_raw(namespace, name, value, None).await?;
    Ok(true)
}
