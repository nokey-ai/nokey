use clap::Args;
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{
    change_secrets, confirm_agent_secrets, confirm_secret_change, go_quote, stored_among,
};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Store a secret in the OS keyring.\n\nBy default, you will be prompted to enter the secret value securely.\nUse --stdin to read the value from stdin instead (useful for piping).\n\nReplacing a secret that already exists asks for Touch ID, the login\npassword or your PIN. So does storing one that an enrolled agent may use.\n\nExamples:\n  nokey set OPENAI_API_KEY\n  echo \"sk-...\" | nokey set OPENAI_API_KEY --stdin"
)]
pub struct SetArgs {
    /// Secret key name
    #[arg(value_name = "KEY")]
    pub key: String,

    /// Read secret value from stdin
    #[arg(long)]
    pub stdin: bool,
}

pub fn run(app: &AppContext, args: &SetArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let value: Zeroizing<String> = if args.stdin {
        let raw = (deps.read_stdin_all)()?;
        Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_string())
    } else {
        write!(deps.stderr, "Enter value for {}: ", args.key)?;
        deps.stderr.flush()?;

        let raw = if (deps.is_stdin_tty)() {
            let pw = deps
                .prompt_new_secret(&format!("Enter value for {}: ", args.key))
                .map_err(|e| CliError::context("failed to read password", e))?;
            writeln!(deps.stderr)?;
            pw
        } else {
            Zeroizing::new(
                (deps.read_stdin_line)()
                    .map_err(|e| CliError::context("failed to read value", e))?,
            )
        };
        Zeroizing::new(raw.trim().to_string())
    };

    if value.is_empty() {
        return Err(CliError::Message("value cannot be empty".to_string()));
    }

    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;

    let config_dir = deps.resolve_config_dir()?;
    let keys = [args.key.clone()];
    let mut op = "set";
    let mut op_res = stored_among(&app.runtime, &store, &keys).and_then(|existing| {
        confirm_secret_change(&store, "replace the secret", &existing, deps)
            .and_then(|()| confirm_agent_secrets(&app.runtime, &store, &config_dir, &keys, deps))
            .inspect_err(|_| op = "set:approval_denied")
    });
    if op_res.is_ok() {
        op_res = change_secrets(&config_dir, &keys, || {
            Ok(app.runtime.block_on(store.set(&args.key, &value))?)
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
            "failed to store secret {}: {err}",
            go_quote(&args.key)
        )));
    }

    writeln!(deps.stdout, "Secret '{}' stored successfully", args.key)?;
    Ok(())
}
