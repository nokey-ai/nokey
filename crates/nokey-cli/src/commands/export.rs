use std::time::Duration;

use clap::Args;
use nokey_core::env;
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{confirm_human, get_secrets_for_method, resolve_auth_method};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Export shell snippet to set environment variables for the current session.\n\nThis is a \"careful mode\" feature that exposes secrets to the current shell session.\nUse with caution as the secrets will be visible in the shell's memory.\n\nAuthentication follows the configured method (auth.default_method), as for\nexec, with two differences because the secrets end up in your shell: a\nstored PIN is always required, whatever default_method says, and every\nexport prompts for it (the PIN session cache is neither used nor started).\nAll exports are recorded in the audit log (if enabled).\n\nUsage:\n  eval \"$(nokey export --shell bash)\"\n  eval \"$(nokey export --shell zsh)\"\n  # PowerShell: Invoke-Expression (nokey export --shell powershell)\n  eval \"$(nokey export --shell bash --only API_KEY,TOKEN)\"\n\nSupported shells: bash, zsh, fish, powershell"
)]
pub struct ExportArgs {
    /// Shell type (bash, zsh, fish, powershell)
    #[arg(long, required = true, value_name = "SHELL")]
    pub shell: String,

    /// Only export these secrets (comma-separated, e.g., API_KEY,TOKEN)
    #[arg(long, value_name = "LIST")]
    pub only: Option<String>,

    /// Exclude these secrets (comma-separated)
    #[arg(long, value_name = "LIST")]
    pub except: Option<String>,
}

pub fn run(app: &AppContext, args: &ExportArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let shell_lower = args.shell.to_lowercase();
    if !matches!(
        shell_lower.as_str(),
        "bash" | "zsh" | "fish" | "powershell" | "pwsh"
    ) {
        return Err(CliError::Message(format!(
            "unsupported shell type: {} (supported: bash, zsh, fish, powershell)",
            args.shell
        )));
    }

    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;

    let names = app
        .runtime
        .block_on(store.list())
        .map_err(|e| CliError::context("failed to retrieve secrets", e))?;
    let stored = names.len();

    let names = env::filter_names(
        &names,
        args.only.as_deref().unwrap_or(""),
        args.except.as_deref().unwrap_or(""),
    )?;

    let auth_method = resolve_auth_method(&app.secured_config(&store, deps)?, &store, "")?;
    confirm_human(
        &store,
        "print secrets for the shell",
        auth_method == "pin",
        deps,
    )
    .map_err(|e| app.refused(&store, "export", &args.shell, &names, e, deps))?;

    let secrets = get_secrets_for_method(
        &app.runtime,
        &store,
        &auth_method,
        Duration::ZERO,
        false,
        Some(&names),
        deps,
    )
    .map_err(|e| match e {
        CliError::PinRefused(_) => app.refused(&store, "export", &args.shell, &names, e, deps),
        e => e,
    })?;

    if secrets.is_empty() {
        if stored > 0 {
            writeln!(deps.stderr, "Warning: no secrets to export")?;
        } else {
            writeln!(deps.stderr, "Warning: no secrets stored")?;
        }
        return Ok(());
    }

    let secret_names: Vec<String> = secrets.keys().cloned().collect();
    match shell_lower.as_str() {
        "bash" | "zsh" => {
            for (key, value) in &secrets {
                let escaped = Zeroizing::new(value.replace('\'', "'\\''"));
                let line = Zeroizing::new(format!("export {key}='{}'\n", escaped.as_str()));
                deps.stdout.write_all(line.as_bytes())?;
            }
        }
        "fish" => {
            for (key, value) in &secrets {
                let escaped = Zeroizing::new(value.replace('\\', "\\\\").replace('\'', "\\'"));
                let line = Zeroizing::new(format!("set -gx {key} '{}'\n", escaped.as_str()));
                deps.stdout.write_all(line.as_bytes())?;
            }
        }
        "powershell" | "pwsh" => {
            for (key, value) in &secrets {
                let escaped = Zeroizing::new(value.replace('\'', "''"));
                let line = Zeroizing::new(format!("$env:{key}='{}'\n", escaped.as_str()));
                deps.stdout.write_all(line.as_bytes())?;
            }
        }
        _ => {
            return Err(CliError::Message(format!(
                "unsupported shell type: {} (supported: bash, zsh, fish, powershell)",
                args.shell
            )));
        }
    }

    drop(secrets);
    app.record_audit(
        &store,
        AuditEvent {
            op: "export",
            command: &args.shell,
            auth_method: &auth_method,
            secret_names,
            success: true,
            err_msg: "",
        },
        deps,
    );
    Ok(())
}
