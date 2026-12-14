use clap::Args;
use serde::Serialize;

use crate::app::AppContext;
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "List all stored secret keys (names only, never values).\n\nExample:\n  nokey list\n  nokey list --json"
)]
pub struct ListArgs {
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
struct ListOutput<'a> {
    secrets: &'a [String],
    count: usize,
}

pub fn run(app: &AppContext, args: &ListArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None).map_err(|e| {
        CliError::Message(format!(
            "failed to open keyring: {e}\n\nRun 'nokey status' to check your setup"
        ))
    })?;

    let keys = app
        .runtime
        .block_on(store.list())
        .map_err(|e| CliError::context("failed to list secrets", e))?;

    if args.json {
        let out = ListOutput {
            secrets: &keys,
            count: keys.len(),
        };
        let json = serde_json::to_string_pretty(&out)?;
        writeln!(deps.stdout, "{json}")?;
        return Ok(());
    }

    if keys.is_empty() {
        writeln!(deps.stdout, "No secrets stored")?;
        return Ok(());
    }

    writeln!(deps.stdout, "Stored secrets ({}):", keys.len())?;
    for key in &keys {
        writeln!(deps.stdout, "  {key}")?;
    }
    Ok(())
}
