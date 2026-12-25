use clap::{Args, Subcommand};
use nokey_core::remote::{self, Credential, RemoteAuth};
use nokey_provider::store::KeyringStore;
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::confirm_human_by;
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
}

pub fn run(app: &AppContext, args: &RemoteArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    check_config_loaded(&app.config).map_err(CliError::Message)?;
    match args.command {
        RemoteCommands::Login => run_login(app, deps),
        RemoteCommands::Logout => run_logout(app, deps),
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
    let raw = (deps.prompt_secret)(&prompt)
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
        confirm_human_by(&store, reason, false, deps)?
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
    let auth_method = confirm_human_by(&store, reason, false, deps)?;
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
