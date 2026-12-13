use clap::{Args, ValueEnum};
use clap_complete::{Shell, generate};

use crate::app::build_clap_command;
use crate::{CliError, RuntimeDeps};

/// Strict 4-shell enum matching Go `nokey completion [bash|zsh|fish|powershell]`
/// (deliberately omits `elvish`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl From<CompletionShell> for Shell {
    fn from(value: CompletionShell) -> Self {
        match value {
            CompletionShell::Bash => Shell::Bash,
            CompletionShell::Zsh => Shell::Zsh,
            CompletionShell::Fish => Shell::Fish,
            CompletionShell::Powershell => Shell::PowerShell,
        }
    }
}

#[derive(Debug, Args)]
#[command(
    long_about = "Generate a shell completion script for the specified shell.\n\nTo load completions:\n\n  bash:\n    source <(nokey completion bash)\n    # or add to ~/.bashrc:\n    echo 'source <(nokey completion bash)' >> ~/.bashrc\n\n  zsh:\n    source <(nokey completion zsh)\n    # or install to fpath:\n    nokey completion zsh > \"${fpath[1]}/_nokey\"\n\n  fish:\n    nokey completion fish | source\n    # or install persistently:\n    nokey completion fish > ~/.config/fish/completions/nokey.fish\n\n  powershell:\n    nokey completion powershell | Out-String | Invoke-Expression"
)]
pub struct CompletionArgs {
    /// Target shell (bash, zsh, fish, powershell)
    #[arg(value_enum, value_name = "SHELL")]
    pub shell: CompletionShell,
}

pub fn run(args: &CompletionArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let mut cmd = build_clap_command();
    let shell: Shell = args.shell.into();
    generate(shell, &mut cmd, "nokey", &mut deps.stdout);
    Ok(())
}
