use clap::Args;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{change_secrets, confirm_secret_change, go_quote, stored_among};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Remove a stored secret from the OS keyring. Asks for Touch ID, the login\npassword or your PIN.\n\nExample:\n  nokey delete OPENAI_API_KEY"
)]
pub struct DeleteArgs {
    /// Secret key name
    #[arg(value_name = "KEY")]
    pub key: String,
}

pub fn run(app: &AppContext, args: &DeleteArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;

    let config_dir = deps.resolve_config_dir()?;
    let keys = [args.key.clone()];
    let mut op = "delete";
    let mut op_res = stored_among(&app.runtime, &store, &keys).and_then(|existing| {
        confirm_secret_change(&store, "delete the secret", &existing, deps)
            .inspect_err(|_| op = "delete:approval_denied")
    });
    if op_res.is_ok() {
        op_res = change_secrets(&config_dir, &keys, || {
            Ok(app.runtime.block_on(store.delete(&args.key))?)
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
            command: &args.key,
            auth_method: "none",
            secret_names: vec![args.key.clone()],
            success: op_res.is_ok(),
            err_msg: &err_msg,
        },
        deps,
    );

    if let Err(err) = op_res {
        return Err(CliError::Message(format!(
            "failed to delete secret {}: {err}",
            go_quote(&args.key)
        )));
    }

    writeln!(deps.stdout, "Secret '{}' deleted successfully", args.key)?;
    Ok(())
}
