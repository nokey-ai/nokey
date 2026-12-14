use std::path::Path;

use clap::{Args, Subcommand};
use nokey_core::policy;
use nokey_provider::store::KeyringStore;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{approved_policy_digest, confirm_human};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "policies.yaml is a file any program running as you can edit, so nokey\nonly applies a version you have approved. After editing it, run\n'nokey policy approve' in a terminal."
)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommands,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommands {
    /// Approve policies.yaml as it is now
    #[command(
        long_about = "Show policies.yaml, ask you to confirm with Touch ID, the login password or\nyour PIN, and record its SHA-256 in the keyring. nokey exec, the proxy and the\nMCP server then apply it. A later edit is not applied until you approve again.\n\nIf policies.yaml has been removed, this approves running without one."
    )]
    Approve,
}

pub fn run(app: &AppContext, args: &PolicyArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match args.command {
        PolicyCommands::Approve => run_approve(app, deps),
    }
}

fn run_approve(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let config_dir = deps.resolve_config_dir()?;
    approve_policy(app, &store, &config_dir, deps)
}

fn approve_policy(
    app: &AppContext,
    store: &KeyringStore,
    config_dir: &Path,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let path = policy::path(config_dir);
    let path_str = path.display().to_string();

    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let current = approved_policy_digest(store)?;
            if current.is_empty() {
                writeln!(
                    deps.stdout,
                    "No {path_str} and none approved: nothing to approve."
                )?;
                return Ok(());
            }
            confirm_human(store, "approve running with no policies.yaml", false, deps)?;
            match store.delete_internal(policy::DIGEST_KEY) {
                Ok(()) => {}
                Err(err) if err.is_not_found() => {}
                Err(err) => return Err(CliError::Store(err)),
            }
            app.record_audit(
                store,
                AuditEvent {
                    op: "policy:approve",
                    command: &path_str,
                    auth_method: "presence",
                    secret_names: Vec::new(),
                    success: true,
                    err_msg: "no policy",
                },
                deps,
            );
            writeln!(deps.stdout, "Approved running without {path_str}.")?;
            return Ok(());
        }
        Err(e) => {
            return Err(CliError::Message(format!("failed to read {path_str}: {e}")));
        }
    };

    policy::parse_strict(&data)?;
    let digest = policy::digest(&data);
    let current = approved_policy_digest(store)?;
    if current == digest {
        writeln!(deps.stdout, "{path_str} is already approved.")?;
        return Ok(());
    }

    write!(
        deps.stderr,
        "--- {path_str} ---\n{}",
        String::from_utf8_lossy(&data)
    )?;
    if !data.is_empty() && !data.ends_with(b"\n") {
        writeln!(deps.stderr)?;
    }
    writeln!(deps.stderr, "--- sha256 {digest} ---")?;

    let prefix: String = digest.chars().take(12).collect();
    confirm_human(
        store,
        &format!("approve policies.yaml (sha256 {prefix})"),
        false,
        deps,
    )?;
    store.set_internal(policy::DIGEST_KEY, &digest)?;
    app.record_audit(
        store,
        AuditEvent {
            op: "policy:approve",
            command: &path_str,
            auth_method: "presence",
            secret_names: Vec::new(),
            success: true,
            err_msg: &digest,
        },
        deps,
    );
    writeln!(deps.stdout, "Approved {path_str}.")?;
    Ok(())
}
