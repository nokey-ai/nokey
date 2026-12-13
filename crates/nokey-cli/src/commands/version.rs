use clap::Args;

use crate::{CliError, RuntimeDeps};

pub const VERSION: &str = env!("NOKEY_VERSION");
pub const COMMIT: &str = env!("NOKEY_COMMIT");
pub const DATE: &str = env!("NOKEY_DATE");
pub const RUSTC_VERSION: &str = env!("NOKEY_RUSTC_VERSION");

#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Show commit, build date, Rust version, and platform
    #[arg(long)]
    pub long: bool,
}

#[must_use]
pub fn go_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        "windows" => "windows",
        other => other,
    }
}

#[must_use]
pub fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    }
}

pub fn run(args: &VersionArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    if args.long {
        writeln!(deps.stdout, "nokey {VERSION}")?;
        writeln!(deps.stdout, "  commit: {COMMIT}")?;
        writeln!(deps.stdout, "  built:  {DATE}")?;
        writeln!(deps.stdout, "  rust:   {RUSTC_VERSION}")?;
        writeln!(deps.stdout, "  os:     {}/{}", go_os(), go_arch())?;
    } else {
        writeln!(deps.stdout, "nokey {VERSION}")?;
    }
    Ok(())
}
