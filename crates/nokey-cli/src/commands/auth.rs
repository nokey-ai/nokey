use clap::{Args, Subcommand};
use nokey_core::auth::AuthError;
use nokey_provider::presence::PresenceError;

use crate::app::AppContext;
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Manage PIN-based authentication for zero-trust secret access.\n\nWhen authentication is enabled, you must enter your PIN every time\nyou access secrets. This prevents AI assistants or automated tools\nfrom accessing your secrets without your explicit approval.\n\nSubcommands:\n  setup    - Create a new PIN\n  change   - Change your existing PIN\n  disable  - Remove PIN requirement\n  status   - Check if PIN is configured"
)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommands,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommands {
    /// Set up PIN-based authentication
    #[command(
        long_about = "Create a PIN that must be entered before accessing secrets.\n\nThis enables zero-trust security: even if an AI assistant runs\n'nokey exec', it cannot access secrets without you entering the PIN.\n\nThe PIN is hashed and stored securely in your OS keyring."
    )]
    Setup,

    /// Change your existing PIN
    #[command(long_about = "Change your PIN by entering the old PIN followed by a new one.")]
    Change,

    /// Disable PIN authentication
    #[command(
        long_about = "Remove the PIN requirement and return to the previous security model.\n\nYou will need to enter your current PIN to confirm."
    )]
    Disable,

    /// Check authentication status
    #[command(long_about = "Check if PIN authentication is currently configured.")]
    Status,
}

pub fn run(app: &AppContext, args: &AuthArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match args.command {
        AuthCommands::Setup => run_setup(app, deps),
        AuthCommands::Change => run_change(app, deps),
        AuthCommands::Disable => run_disable(app, deps),
        AuthCommands::Status => run_status(app, deps),
    }
}

fn run_setup(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;

    if !store.pin_is_untrusted() && store.has_pin()? {
        return Err(CliError::Message(
            "PIN already configured\nUse 'nokey auth change' to change it or 'nokey auth disable' to remove it".to_string(),
        ));
    }

    match (deps.presence_confirm)("set a PIN for nokey") {
        // Where no dialog exists at all, the PIN is the only check there is.
        Ok(()) | Err(PresenceError::Unsupported(_)) => {}
        // A PIN can approve things later, so a program must not be able to
        // choose one by running where the dialog can't appear.
        Err(err @ PresenceError::Unavailable(_)) => {
            let err = app.refused(&store, "auth:setup", "auth setup", &[], err, deps);
            return Err(CliError::Message(format!(
                "setting a PIN needs Touch ID or your login password ({err}); run 'nokey auth setup' in a terminal on this Mac's own screen, not over SSH, and make sure your account has a password"
            )));
        }
        Err(err) => {
            let err = app.refused(&store, "auth:setup", "auth setup", &[], err, deps);
            return Err(CliError::Presence(err));
        }
    }

    let hash = (deps.auth_setup_pin)()?;
    store.set_pin_hash(&hash)?;

    writeln!(deps.stdout, "✅ PIN authentication enabled")?;
    writeln!(deps.stdout, "\nTo use PIN authentication with exec:")?;
    writeln!(deps.stdout, "  nokey exec -- command")?;
    writeln!(
        deps.stdout,
        "\nOr enable it by default in ~/.config/nokey/config.yaml:"
    )?;
    writeln!(deps.stdout, "  auth:")?;
    writeln!(deps.stdout, "    default_method: pin")?;
    Ok(())
}

fn run_change(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    let old_hash = store.get_pin_hash()?;
    let new_hash = (deps.auth_change_pin)(&old_hash, Some(&store)).map_err(|e| match e {
        // The current PIN was not given. The others are about the new one.
        AuthError::IncorrectPin | AuthError::Backoff(_) | AuthError::NotTerminal(_) => {
            app.refused(&store, "auth:change", "auth change", &[], e, deps)
        }
        e => e,
    })?;
    store.set_pin_hash(&new_hash)?;
    let _ = deps.session_clear();
    writeln!(deps.stdout, "\n✅ PIN changed successfully")?;
    Ok(())
}

fn run_disable(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    let stored_hash = store.get_pin_hash()?;

    writeln!(
        deps.stdout,
        "To disable PIN authentication, verify your current PIN:"
    )?;
    (deps.auth_authenticate)(&stored_hash, Some(&store))
        .map_err(|e| app.refused(&store, "auth:disable", "auth disable", &[], e, deps))?;
    store.delete_pin_hash()?;
    let _ = deps.session_clear();

    writeln!(deps.stdout, "\n✅ PIN authentication disabled")?;
    writeln!(
        deps.stdout,
        "⚠️  Secrets can now be accessed without PIN verification"
    )?;
    Ok(())
}

fn run_status(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    if store.has_pin()? {
        writeln!(deps.stdout, "🔐 PIN authentication: ENABLED")?;
        writeln!(deps.stdout, "\nSecrets require PIN entry before access.")?;
        writeln!(deps.stdout, "\nCommands:")?;
        writeln!(deps.stdout, "  nokey auth change   - Change your PIN")?;
        writeln!(
            deps.stdout,
            "  nokey auth disable  - Disable PIN authentication"
        )?;
    } else {
        writeln!(deps.stdout, "🔓 PIN authentication: DISABLED")?;
        writeln!(
            deps.stdout,
            "\nSecrets can be accessed without PIN verification."
        )?;
        writeln!(deps.stdout, "\nTo enable:")?;
        writeln!(deps.stdout, "  nokey auth setup")?;
    }
    Ok(())
}
