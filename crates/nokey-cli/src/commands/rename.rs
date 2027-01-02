use clap::Args;
use nokey_core::agent;
use nokey_core::approval;
use nokey_core::trust::validate_secret_name;
use nokey_provider::store::KeyringStore;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{change_secrets, confirm_human, go_quote, quote, stored_among};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Rename a stored secret in the OS keyring, keeping its value.\n\nThe value is copied to the new name, checked, and then removed from the\nold name. Renaming onto a name that already exists is refused; delete\nthat secret first if you mean to replace it.\n\nPolicy rules match secret names, so a rename can change which commands\nmay read the secret. It therefore asks for Touch ID, the login password\nor your PIN.\n\nExample:\n  nokey rename OPENAI_KEY OPENAI_API_KEY"
)]
pub struct RenameArgs {
    /// Existing secret name
    #[arg(value_name = "OLD")]
    pub old_key: String,

    /// New secret name
    #[arg(value_name = "NEW")]
    pub new_key: String,
}

fn confirm_rename(
    app: &AppContext,
    store: &KeyringStore,
    old_key: &str,
    new_key: &str,
    op: &mut &'static str,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if validate_secret_name(new_key).is_err() || old_key == new_key {
        return Ok(());
    }
    let names = [old_key.to_string(), new_key.to_string()];
    let existing = stored_among(&app.runtime, store, &names)?;
    if existing.len() != 1 || existing[0] != old_key {
        return Ok(());
    }
    let mut reason = format!("rename the secret {} to {}", quote(old_key), quote(new_key));
    let agents = approval::agents(&deps.resolve_config_dir()?, &approval::load(store)?)?;
    let users = agent::using(&agents, &names[1..]);
    if !users.is_empty() {
        reason.push_str(&format!(
            ", which the agents {} may then use without asking",
            users.join(", ")
        ));
    }
    confirm_human(store, &reason, false, deps).inspect_err(|_| *op = "rename:approval_denied")
}

pub fn run(app: &AppContext, args: &RenameArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;

    let mut op = "rename";
    let mut op_res = confirm_rename(app, &store, &args.old_key, &args.new_key, &mut op, deps);
    if op_res.is_ok() {
        let names = [args.old_key.clone(), args.new_key.clone()];
        op_res = change_secrets(&deps.resolve_config_dir()?, &names, || {
            Ok(app
                .runtime
                .block_on(store.rename(&args.old_key, &args.new_key))?)
        });
    }

    let err_msg = match &op_res {
        Ok(()) => String::new(),
        Err(e) => e.to_string(),
    };
    app.record_audit(
        &store,
        AuditEvent {
            op,
            command: &args.old_key,
            auth_method: "none",
            secret_names: vec![args.old_key.clone(), args.new_key.clone()],
            success: op_res.is_ok(),
            err_msg: &err_msg,
        },
        deps,
    );

    if let Err(err) = op_res {
        return Err(CliError::Message(format!(
            "failed to rename secret {}: {err}",
            go_quote(&args.old_key)
        )));
    }

    writeln!(
        deps.stdout,
        "Secret '{}' renamed to '{}'",
        args.old_key, args.new_key
    )?;
    Ok(())
}
