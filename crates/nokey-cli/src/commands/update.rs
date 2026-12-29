use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use clap::Args;
use nokey_update::{UpdateClient, UpdateError, homebrew_managed, is_release, newer, replace_self};

use crate::app::AppContext;
use crate::commands::version::{VERSION, go_arch, go_os};
use crate::{CliError, RuntimeDeps};

const UPDATE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Args)]
#[command(
    about = "Update nokey to the latest release",
    long_about = "Download the latest nokey release from GitHub, verify it against the\nrelease's checksums.txt, then verify the publisher before replacing the\nrunning binary. On macOS this checks nokey's Developer ID signature. On Linux\nand Windows this checks the archive's build provenance using the GitHub CLI\n(gh), which must be installed and authenticated with github.com.\n\nA Homebrew install is upgraded with 'brew upgrade --cask nokey-ai/tap/nokey'\ninstead, so brew keeps track of the installed version. Development builds\nare not replaced unless --force is given."
)]
pub struct UpdateArgs {
    /// Only report whether a newer release exists
    #[arg(long)]
    pub check: bool,

    /// Replace a development build, or reinstall the current release
    #[arg(long)]
    pub force: bool,
}

pub type ClientFactoryFn = Box<dyn FnOnce() -> Result<UpdateClient, UpdateError>>;
pub type ExecutableFn = Box<dyn FnOnce() -> io::Result<PathBuf>>;
pub type BrewUpgradeFn = Box<dyn FnOnce() -> Result<(), CliError>>;
pub type ReplaceBinaryFn = Box<dyn FnOnce(&Path, &[u8], &str) -> Result<(), UpdateError>>;
pub type VerifyBinaryFn = Box<dyn FnOnce(&[u8], &str) -> Result<(), UpdateError>>;

/// Injectable hooks for testing [`run`] without touching GitHub or the test binary.
pub struct UpdateHooks {
    pub client_fn: ClientFactoryFn,
    pub executable_fn: ExecutableFn,
    pub current_version: String,
    pub os: &'static str,
    pub arch: &'static str,
    pub brew_fn: BrewUpgradeFn,
    pub replace_fn: ReplaceBinaryFn,
    /// Checks the downloaded binary before it replaces the installed one.
    pub verify_fn: VerifyBinaryFn,
}

impl UpdateHooks {
    /// Production hooks wired to GitHub releases, `std::env::current_exe`,
    /// `brew upgrade --cask nokey-ai/tap/nokey`, and [`nokey_update::replace_self`].
    #[must_use]
    pub fn production() -> Self {
        Self {
            client_fn: Box::new(UpdateClient::new),
            executable_fn: Box::new(std::env::current_exe),
            current_version: VERSION.to_string(),
            os: go_os(),
            arch: go_arch(),
            brew_fn: Box::new(run_brew_upgrade),
            replace_fn: Box::new(|_exe, bin, _os| replace_self(bin)),
            verify_fn: Box::new(verify_release_signature),
        }
    }
}

/// On macOS, requires a darwin binary to be signed with nokey's Developer ID.
/// The update client checks Linux and Windows build provenance before extraction.
fn verify_release_signature(bin: &[u8], os: &str) -> Result<(), UpdateError> {
    #[cfg(target_os = "macos")]
    if os == "darwin" {
        return nokey_update::verify_code_signature(
            bin,
            nokey_provider::macos::handover::DEVELOPER_ID_REQUIREMENT,
        );
    }
    let _ = (bin, os);
    Ok(())
}

fn run_brew_upgrade() -> Result<(), CliError> {
    let status = Command::new("brew")
        .args(["upgrade", "--cask", "nokey-ai/tap/nokey"])
        .status()
        .map_err(|e| CliError::context("brew upgrade", e))?;
    if !status.success() {
        return Err(CliError::Message(format!(
            "brew upgrade: exited with status {status}"
        )));
    }
    Ok(())
}

pub fn run(app: &AppContext, args: &UpdateArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    run_with_hooks(app, args, deps, UpdateHooks::production())
}

pub fn run_with_hooks(
    app: &AppContext,
    args: &UpdateArgs,
    deps: &mut RuntimeDeps,
    hooks: UpdateHooks,
) -> Result<(), CliError> {
    let client = (hooks.client_fn)()?;
    let rel = app.runtime.block_on(async {
        tokio::time::timeout(UPDATE_TIMEOUT, client.latest())
            .await
            .map_err(|_| UpdateError::Http("update check timed out".to_string()))?
    })?;

    let latest = rel.version();
    let current = &hooks.current_version;

    let dev = !is_release(current);
    let is_newer = if dev { true } else { newer(latest, current)? };

    if dev {
        writeln!(
            deps.stdout,
            "nokey {current} is a development build; the latest release is {latest}."
        )?;
    } else if is_newer {
        writeln!(
            deps.stdout,
            "nokey {latest} is available (installed: {current})."
        )?;
    } else {
        writeln!(deps.stdout, "nokey {current} is the latest release.")?;
    }

    if args.check {
        return Ok(());
    }
    if !args.force && (dev || !is_newer) {
        if dev {
            writeln!(
                deps.stdout,
                "Run 'nokey update --force' to replace it with the release build."
            )?;
        }
        return Ok(());
    }

    let mut exe =
        (hooks.executable_fn)().map_err(|e| CliError::context("locate nokey binary", e))?;
    if let Ok(resolved) = std::fs::canonicalize(&exe) {
        exe = resolved;
    }

    if homebrew_managed(&exe) {
        writeln!(
            deps.stdout,
            "Installed with Homebrew; running 'brew upgrade --cask nokey-ai/tap/nokey'."
        )?;
        (hooks.brew_fn)()?;
        return Ok(());
    }

    writeln!(
        deps.stdout,
        "Downloading nokey {latest} for {}/{}...",
        hooks.os, hooks.arch
    )?;
    let bin = app.runtime.block_on(async {
        tokio::time::timeout(UPDATE_TIMEOUT, client.download(&rel, hooks.os, hooks.arch))
            .await
            .map_err(|_| UpdateError::Http("update download timed out".to_string()))?
    })?;
    (hooks.verify_fn)(&bin, hooks.os)?;

    if let Err(err) = (hooks.replace_fn)(&exe, &bin, hooks.os) {
        let dir = exe.parent().unwrap_or_else(|| Path::new("."));
        return Err(CliError::Message(format!(
            "{err} (if {} is not writable, re-run with sudo)",
            dir.display()
        )));
    }

    writeln!(deps.stdout, "Updated {} to nokey {latest}.", exe.display())?;
    Ok(())
}
