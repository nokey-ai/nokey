use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;

use clap::Args;

use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Create starter config.yaml and policies.yaml in the nokey config directory\nwith explanatory comments. Existing files are not overwritten unless --force is used.\n\nRun 'nokey auth setup' afterwards to require a PIN."
)]
pub struct InitArgs {
    /// Overwrite existing configuration files
    #[arg(long)]
    pub force: bool,
}

const STARTER_CONFIG: &str = r#"# nokey configuration
# See: https://github.com/nokey-ai/nokey

# Keyring backend (leave empty for OS default)
# Options: keychain (macOS), wincred (Windows), secret-service (Linux)
# default_backend: ""

# Redact secret values from subprocess output by default
# redact_by_default: false

# Custom service name for keyring entries
# service_name: nokey

# Authentication settings
auth:
  # Default method: pin or none (auto-detect if empty)
  # default_method: ""

  # Session TTL — how long a PIN entry remains valid (max 8h)
  # session_ttl: 15m

  # Skip the y/N confirmation prompt in exec
  # skip_confirm: false

# Audit logging
# audit:
#   enabled: false
#   max_entries: 1000
#   retention_days: 90

# Keep secrets on a Vault or OpenBao server (needs a build with the
# remote-vault feature, 'nokey remote login' and 'nokey config approve')
# remote:
#   type: vault
#   address: https://vault.example.com:8200
"#;

const STARTER_POLICIES: &str = r#"# nokey policies — controls which commands can access which secrets.
#
# Without this file, any command can have any secret, but every access
# asks for approval. Adding rules switches to deny-by-default: only matched
# commands can access matched secrets.

# Global approval mode: "always" or "never"
# approval: always

rules:
  # Allow Claude Code to read AI provider keys
  - commands:
      - "claude"
    secrets:
      - "ANTHROPIC_API_KEY"
      - "OPENAI_API_KEY"

  # Allow the GitHub CLI to use your GitHub token
  - commands:
      - "gh"
    secrets:
      - "GITHUB_TOKEN"
    approval: never

# Proxy rules — inject secrets into HTTP headers via nokey proxy
# proxy:
#   rules:
#     - hosts:
#         - "api.anthropic.com"
#       headers:
#         x-api-key: "$ANTHROPIC_API_KEY"
#     - hosts:
#         - "api.openai.com"
#       headers:
#         Authorization: "Bearer $OPENAI_API_KEY"
"#;

fn write_init_file(path: &Path, content: &[u8], force: bool) -> Result<bool, CliError> {
    if !force && path.exists() {
        return Ok(false);
    }

    if let Some(parent) = path.parent() {
        let mut dir_builder = std::fs::DirBuilder::new();
        dir_builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            dir_builder.mode(0o700);
        }
        dir_builder.create(parent).map_err(|e| {
            CliError::Message(format!(
                "failed to create directory {}: {e}",
                parent.display()
            ))
        })?;
    }

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| CliError::Message(format!("failed to write {}: {e}", path.display())))?;
    file.write_all(content)
        .map_err(|e| CliError::Message(format!("failed to write {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| CliError::Message(format!("failed to write {}: {e}", path.display())))?;
    }

    Ok(true)
}

pub fn run(args: &InitArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to determine config directory", e))?;

    let config_path = config_dir.join("config.yaml");
    let policies_path = config_dir.join("policies.yaml");

    if write_init_file(&config_path, STARTER_CONFIG.as_bytes(), args.force)? {
        writeln!(deps.stdout, "Created {}", config_path.display())?;
    } else {
        writeln!(
            deps.stdout,
            "Skipped {} (already exists, use --force to overwrite)",
            config_path.display()
        )?;
    }

    if write_init_file(&policies_path, STARTER_POLICIES.as_bytes(), args.force)? {
        writeln!(deps.stdout, "Created {}", policies_path.display())?;
        writeln!(
            deps.stdout,
            "  nokey applies it once you approve it: run 'nokey policy approve'"
        )?;
    } else {
        writeln!(
            deps.stdout,
            "Skipped {} (already exists, use --force to overwrite)",
            policies_path.display()
        )?;
    }

    writeln!(
        deps.stdout,
        "\nConfiguration directory: {}",
        config_dir.display()
    )?;
    writeln!(
        deps.stdout,
        "Edit the files above to customize nokey for your workflow, and run"
    )?;
    writeln!(
        deps.stdout,
        "'nokey policy approve' after each edit to policies.yaml."
    )?;
    writeln!(
        deps.stdout,
        "Run 'nokey auth setup' to require a PIN before secrets are read."
    )?;
    Ok(())
}
