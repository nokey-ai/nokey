use std::ffi::OsString;
use std::io::Write as _;

use clap::error::ErrorKind;
use clap::{Command, CommandFactory, Parser, Subcommand};
use nokey_core::audit::{AuditEntry, AuditError};
use nokey_core::config::{self, AuditConfig, Config};
use nokey_core::floor::{self, ConfigFloor};
use nokey_core::trust::InternalKvStore;
use nokey_provider::store::KeyringStore;
use tokio::runtime::Runtime;

use crate::commands;
use crate::{CliError, RuntimeDeps};

/// Top-level CLI parser for `nokey`.
#[derive(Debug, Parser)]
#[command(
    name = "nokey",
    about = "Securely manage secrets for AI coding assistants",
    long_about = "nokey stores credentials in OS-native secure storage and injects them\nas environment variables when running subprocesses, so AI assistants can use\nsecrets without ever seeing the actual values.",
    subcommand_required = false,
    arg_required_else_help = false
)]
pub struct Cli {
    /// Keyring backend (default: system default)
    #[arg(long, global = true, value_name = "BACKEND")]
    pub backend: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Print the version of nokey
    Version(commands::version::VersionArgs),

    /// Initialize nokey configuration
    Init(commands::init::InitArgs),

    /// Store a secret
    Set(commands::set::SetArgs),

    /// List all stored secret keys
    #[command(visible_alias = "ls")]
    List(commands::list::ListArgs),

    /// Rename a stored secret
    #[command(visible_alias = "mv")]
    Rename(commands::rename::RenameArgs),

    /// Remove a stored secret
    #[command(visible_aliases = ["rm", "remove"])]
    Delete(commands::delete::DeleteArgs),

    /// Import secrets from a .env file
    Import(commands::import::ImportArgs),

    /// Export shell snippet for current session
    Export(commands::export::ExportArgs),

    /// Manage authentication (PIN setup/change/disable)
    Auth(commands::auth::AuthArgs),

    /// Manage audit logs
    Audit(commands::audit::AuditArgs),

    /// Configuration management commands
    Config(commands::config::ConfigArgs),

    /// Approve changes to policies.yaml
    Policy(commands::policy::PolicyArgs),

    /// Manage the credential for the remote server in config.yaml
    Remote(commands::remote::RemoteArgs),

    /// Show nokey health check and configuration status
    Status(commands::status::StatusArgs),

    /// macOS Keychain management commands
    Keychain(commands::keychain::KeychainArgs),

    /// Generate shell completion script
    Completion(commands::completion::CompletionArgs),

    /// Execute a command with secrets injected as environment variables
    Exec(commands::exec::ExecArgs),

    /// HTTP/HTTPS intercept proxy for secret injection into API requests
    Proxy(commands::proxy::ProxyArgs),

    /// Enrol agents that use secrets unattended, and stop them
    #[cfg(target_os = "linux")]
    Agent(commands::agent::AgentArgs),

    /// Serve enrolled agents, which use secrets without seeing them
    #[cfg(target_os = "linux")]
    Broker(commands::broker::BrokerArgs),

    /// Model Context Protocol (MCP) server for AI tool integration
    Mcp(commands::mcp::McpArgs),

    /// Update nokey to the latest release
    Update(commands::update::UpdateArgs),
}

/// Returns the `clap::Command` definition for `nokey`.
#[must_use]
pub fn build_clap_command() -> Command {
    Cli::command()
}

/// Shared runtime context passed to all command handlers.
pub struct AppContext {
    pub config: Config,
    pub runtime: Runtime,
}

/// Parameters for recording a CLI audit log event.
pub struct AuditEvent<'a> {
    pub op: &'a str,
    pub command: &'a str,
    pub auth_method: &'a str,
    pub secret_names: Vec<String>,
    pub success: bool,
    pub err_msg: &'a str,
}

impl AppContext {
    /// Loads configuration, applies `NOKEY_BACKEND` and `--backend` overrides,
    /// and builds the Tokio runtime used for keyring operations. On an error
    /// it warns and uses the defaults; a file that exists but does not load
    /// also sets [`Config::load_error`], which refuses user secrets.
    pub fn load(backend_flag: Option<&str>, deps: &mut RuntimeDeps) -> Result<Self, CliError> {
        let mut cfg = match deps.resolve_config_dir() {
            Ok(dir) => config::load_from_dir(&dir).unwrap_or_else(|err| {
                let _ = writeln!(deps.stderr, "Warning: failed to load config: {err}");
                Config {
                    load_error: Some(err.to_string()),
                    ..Config::default()
                }
            }),
            Err(err) => {
                let _ = writeln!(deps.stderr, "Warning: failed to load config: {err}");
                Config::default()
            }
        };

        if let Some(env_backend) = deps.resolve_env_backend() {
            cfg.default_backend = env_backend;
        }

        if let Some(flag_backend) = backend_flag
            && !flag_backend.is_empty()
        {
            cfg.default_backend = flag_backend.to_string();
        }

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        Ok(Self {
            config: cfg,
            runtime,
        })
    }

    /// Returns `self.config` with the approved floor applied: see
    /// [`secure_config`].
    pub fn secured_config(
        &self,
        store: &dyn InternalKvStore,
        deps: &mut RuntimeDeps,
    ) -> Result<Config, CliError> {
        secure_config(&self.config, store, &mut *deps.stderr)
    }

    /// Records that the approval `op` needs was not given, as
    /// `<op>:approval_denied`, and passes `err` through.
    pub fn refused<E: std::fmt::Display>(
        &self,
        store: &KeyringStore,
        op: &str,
        command: &str,
        secret_names: &[String],
        err: E,
        deps: &mut RuntimeDeps,
    ) -> E {
        self.record_audit(
            store,
            AuditEvent {
                op: &format!("{op}:approval_denied"),
                command,
                auth_method: "none",
                secret_names: secret_names.to_vec(),
                success: false,
                err_msg: &err.to_string(),
            },
            deps,
        );
        err
    }

    /// Records an audit entry if `audit.enabled` is true, matching Go `App.RecordAudit`.
    pub fn record_audit(
        &self,
        store: &KeyringStore,
        event: AuditEvent<'_>,
        deps: &mut RuntimeDeps,
    ) {
        // The floor keeps a config.yaml edit from switching audit off or
        // shortening retention. If it cannot be read, record anyway.
        let mut cfg = self.config.clone();
        if floor::secure(&mut cfg, store).is_err() {
            ConfigFloor::unapproved(true).apply(&mut cfg);
        }
        self.record_audit_under(&cfg.audit, store, event, deps);
    }

    /// Records an audit entry under `audit` instead of the settings in force.
    pub fn record_audit_under(
        &self,
        audit: &AuditConfig,
        store: &KeyringStore,
        event: AuditEvent<'_>,
        deps: &mut RuntimeDeps,
    ) {
        if !audit.enabled {
            return;
        }
        let dir = match deps.resolve_config_dir() {
            Ok(d) => d,
            Err(err) => {
                let _ = writeln!(deps.stderr, "Warning: failed to record audit entry: {err}");
                return;
            }
        };
        let entry = AuditEntry::new(
            event.op,
            event.command,
            event.auth_method,
            event.secret_names,
            event.success,
            event.err_msg,
        );
        match deps.audit_ctx.record_with(store, &dir, &entry, audit) {
            Ok(()) => {}
            Err(err @ AuditError::Copy { .. }) => {
                let _ = writeln!(
                    deps.stderr,
                    "Warning: audit entry recorded without its copy: {err}"
                );
            }
            Err(err) => {
                let _ = writeln!(deps.stderr, "Warning: failed to record audit entry: {err}");
            }
        }
    }
}

/// Returns `cfg` with the approved floor for its security settings applied
/// (see [`nokey_core::floor`]), and warns on `stderr` about each `config.yaml`
/// setting the floor overrode. A floor that cannot be read is an error, so an
/// unreadable keyring never lets the file's looser values through.
pub fn secure_config(
    cfg: &Config,
    store: &dyn InternalKvStore,
    stderr: &mut dyn std::io::Write,
) -> Result<Config, CliError> {
    let mut secured = cfg.clone();
    let raised = floor::secure(&mut secured, store)
        .map_err(|e| CliError::context("failed to read the approved config", e))?;
    if !raised.is_empty() {
        let _ = writeln!(
            stderr,
            "Warning: config.yaml is looser than the approved config for {}; using the approved values. Run 'nokey config approve' in a terminal to approve the change.",
            raised.join(", ")
        );
    }
    Ok(secured)
}

/// Parses and runs the `nokey` CLI, returning the process exit code.
pub fn run_cli(args: impl IntoIterator<Item = OsString>, deps: &mut RuntimeDeps) -> i32 {
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                let _ = write!(deps.stdout, "{err}");
                let _ = deps.stdout.flush();
                return 0;
            }
            _ => {
                let _ = write!(deps.stderr, "{err}");
                let _ = deps.stderr.flush();
                return 1;
            }
        },
    };

    let Some(command) = cli.command else {
        let mut cmd = build_clap_command();
        let _ = cmd.write_help(&mut deps.stdout);
        let _ = writeln!(deps.stdout);
        let _ = deps.stdout.flush();
        return 0;
    };

    let app = match AppContext::load(cli.backend.as_deref(), deps) {
        Ok(app) => app,
        Err(err) => {
            let _ = writeln!(deps.stderr, "Error: {err}");
            let _ = deps.stderr.flush();
            return 1;
        }
    };

    let result = match command {
        Commands::Version(args) => commands::version::run(&args, deps).map(|()| 0),
        Commands::Init(args) => commands::init::run(&args, deps).map(|()| 0),
        Commands::Set(args) => commands::set::run(&app, &args, deps).map(|()| 0),
        Commands::List(args) => commands::list::run(&app, &args, deps).map(|()| 0),
        Commands::Rename(args) => commands::rename::run(&app, &args, deps).map(|()| 0),
        Commands::Delete(args) => commands::delete::run(&app, &args, deps).map(|()| 0),
        Commands::Import(args) => commands::import::run(&app, &args, deps).map(|()| 0),
        Commands::Export(args) => commands::export::run(&app, &args, deps).map(|()| 0),
        Commands::Auth(args) => commands::auth::run(&app, &args, deps).map(|()| 0),
        Commands::Audit(args) => commands::audit::run(&app, &args, deps).map(|()| 0),
        Commands::Config(args) => commands::config::run(&app, &args, deps).map(|()| 0),
        Commands::Policy(args) => commands::policy::run(&app, &args, deps).map(|()| 0),
        Commands::Remote(args) => commands::remote::run(&app, &args, deps).map(|()| 0),
        Commands::Status(args) => commands::status::run(&app, &args, deps).map(|()| 0),
        Commands::Keychain(args) => commands::keychain::run(&app, &args, deps).map(|()| 0),
        Commands::Completion(args) => commands::completion::run(&args, deps).map(|()| 0),
        Commands::Exec(args) => commands::exec::run(&app, &args, deps),
        Commands::Proxy(args) => commands::proxy::run(&app, &args, deps).map(|()| 0),
        #[cfg(target_os = "linux")]
        Commands::Agent(args) => commands::agent::run(&app, &args, deps),
        #[cfg(target_os = "linux")]
        Commands::Broker(args) => commands::broker::run(&app, &args, deps).map(|()| 0),
        Commands::Mcp(args) => commands::mcp::run(&app, &args, deps).map(|()| 0),
        Commands::Update(args) => commands::update::run(&app, &args, deps).map(|()| 0),
    };

    match result {
        Ok(code) => {
            let _ = deps.stdout.flush();
            let _ = deps.stderr.flush();
            code
        }
        Err(err) => {
            let _ = writeln!(deps.stderr, "Error: {err}");
            let _ = deps.stdout.flush();
            let _ = deps.stderr.flush();
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_and_help_and_omitted_phase4() {
        let bare = Cli::try_parse_from(["nokey"]).unwrap();
        assert!(bare.command.is_none());

        let help_err = Cli::try_parse_from(["nokey", "--help"]).unwrap_err();
        assert_eq!(help_err.kind(), ErrorKind::DisplayHelp);

        for parent in [vec!["nokey", "proxy"], vec!["nokey", "mcp"]] {
            let err = Cli::try_parse_from(parent).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            );
        }

        assert!(matches!(
            Cli::try_parse_from(["nokey", "proxy", "start"])
                .unwrap()
                .command,
            Some(Commands::Proxy(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["nokey", "proxy", "init-ca"])
                .unwrap()
                .command,
            Some(Commands::Proxy(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["nokey", "proxy", "trust-ca", "--system"])
                .unwrap()
                .command,
            Some(Commands::Proxy(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["nokey", "mcp", "serve"])
                .unwrap()
                .command,
            Some(Commands::Mcp(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["nokey", "update", "--check", "--force"])
                .unwrap()
                .command,
            Some(Commands::Update(_))
        ));
        match Cli::try_parse_from(["nokey", "exec", "--isolate", "--", "echo"])
            .unwrap()
            .command
        {
            Some(Commands::Exec(args)) => {
                assert!(args.isolate);
                assert_eq!(args.command_and_args, vec!["echo"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        for rejected in [
            vec!["nokey", "completion", "elvish"],
            vec!["nokey", "completion"],
        ] {
            let err = Cli::try_parse_from(rejected).unwrap_err();
            assert_ne!(err.kind(), ErrorKind::DisplayHelp);
            assert_ne!(err.kind(), ErrorKind::DisplayVersion);
        }
    }

    #[test]
    fn parse_exec_trailing_args_and_help_passthrough() {
        let cli = Cli::try_parse_from(["nokey", "exec", "--yes", "echo", "-n", "hi"]).unwrap();
        match cli.command {
            Some(Commands::Exec(args)) => {
                assert!(args.yes);
                assert_eq!(args.redact, None);
                assert_eq!(args.command_and_args, vec!["echo", "-n", "hi"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_help_child = Cli::try_parse_from(["nokey", "exec", "cmd", "--help"]).unwrap();
        match cli_help_child.command {
            Some(Commands::Exec(args)) => {
                assert_eq!(args.command_and_args, vec!["cmd", "--help"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let exec_help = Cli::try_parse_from(["nokey", "exec", "--help"]).unwrap_err();
        assert_eq!(exec_help.kind(), ErrorKind::DisplayHelp);

        let cli_redact_false =
            Cli::try_parse_from(["nokey", "exec", "--redact=false", "--", "echo", "hi"]).unwrap();
        match cli_redact_false.command {
            Some(Commands::Exec(args)) => {
                assert_eq!(args.redact, Some(false));
                assert_eq!(args.command_and_args, vec!["echo", "hi"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_redact_bare =
            Cli::try_parse_from(["nokey", "exec", "--redact", "echo", "hi"]).unwrap();
        match cli_redact_bare.command {
            Some(Commands::Exec(args)) => {
                assert_eq!(args.redact, Some(true));
                assert_eq!(args.command_and_args, vec!["echo", "hi"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli_dashdash_hyphen =
            Cli::try_parse_from(["nokey", "exec", "--yes", "--", "--help"]).unwrap();
        match cli_dashdash_hyphen.command {
            Some(Commands::Exec(args)) => {
                assert!(args.yes);
                assert_eq!(args.command_and_args, vec!["--help"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let unknown_flag = Cli::try_parse_from(["nokey", "exec", "--unknown", "echo"]).unwrap_err();
        assert_ne!(unknown_flag.kind(), ErrorKind::DisplayHelp);
    }
}
