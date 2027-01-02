use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Months, TimeDelta, Utc};
use clap::{Args, Subcommand};
use nokey_core::agent::check_id;
use nokey_core::audit::{
    AgentLog, AuditEntry, AuditLog, ChainHead, FilterOptions, MAX_AGENT_ENTRIES, agent_log_dir,
};
use nokey_core::config::AuditConfig;
use nokey_core::policy;
use nokey_provider::store::KeyringStore;

use crate::app::AppContext;
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "View and export audit logs of secret access and operations.\n\nAudit logs track when secrets are accessed, by whom, and with what authentication method.\nEntries are encrypted and written to the audit.log file in the nokey config\ndirectory; the encryption key is kept in your OS keyring.\n\nExamples:\n  nokey audit list\n  nokey audit list --since 1d\n  nokey audit list --secret API_KEY\n  nokey audit list --flagged\n  nokey audit export --format json --output audit.json"
)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCommands,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommands {
    /// List audit log entries
    #[command(
        long_about = "List audit log entries with optional filtering.\n\nTime filters:\n  --since 1h    Last hour\n  --since 1d    Last day\n  --since 1w    Last week\n  --since 1m    Last month\n\nExamples:\n  nokey audit list\n  nokey audit list --since 1d --limit 50\n  nokey audit list --secret OPENAI_API_KEY\n  nokey audit list --command claude\n  nokey audit list --operation exec\n  nokey audit list --flagged\n  nokey audit list --agent sandbox-claude\n  nokey audit list --json"
    )]
    List(AuditListArgs),

    /// Export audit log to file
    #[command(
        long_about = "Export audit log entries to JSON or CSV format.\n\nExamples:\n  nokey audit export --format json\n  nokey audit export --format csv --output audit.csv\n  nokey audit export --format json --since 7d --output last-week.json"
    )]
    Export(AuditExportArgs),

    /// Clear all audit log entries
    #[command(
        long_about = "Clear all audit log entries. Requires PIN authentication when a PIN is configured."
    )]
    Clear,
}

#[derive(Debug, Args)]
pub struct AuditListArgs {
    /// Show entries since time (1h, 1d, 1w, 1m)
    #[arg(long)]
    pub since: Option<String>,

    /// Read the log of an enrolled agent instead of the main one
    #[arg(long, value_name = "ID")]
    pub agent: Option<String>,

    /// Filter by secret name
    #[arg(long)]
    pub secret: Option<String>,

    /// Filter by command
    #[arg(long)]
    pub command: Option<String>,

    /// Filter by exact operation, e.g. exec, set, rename, mcp:exec
    #[arg(long)]
    pub operation: Option<String>,

    /// Show only what nokey refused: denied by policy, blocked by the proxy,
    /// or not approved
    #[arg(long)]
    pub flagged: bool,

    /// Maximum number of entries to show
    #[arg(long, default_value_t = 20)]
    pub limit: usize,

    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct AuditExportArgs {
    /// Export format (json or csv)
    #[arg(long, default_value = "json")]
    pub format: String,

    /// Output file (default: stdout)
    #[arg(long)]
    pub output: Option<PathBuf>,

    /// Export entries since time (1h, 1d, 1w, 1m)
    #[arg(long)]
    pub since: Option<String>,

    /// Read the log of an enrolled agent instead of the main one
    #[arg(long, value_name = "ID")]
    pub agent: Option<String>,

    /// Filter by secret name
    #[arg(long)]
    pub secret: Option<String>,

    /// Filter by command
    #[arg(long)]
    pub command: Option<String>,

    /// Filter by operation
    #[arg(long)]
    pub operation: Option<String>,

    /// Export only what nokey refused: denied by policy, blocked by the proxy,
    /// or not approved
    #[arg(long)]
    pub flagged: bool,
}

pub fn run(app: &AppContext, args: &AuditArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match &args.command {
        AuditCommands::List(list_args) => run_list(app, list_args, deps),
        AuditCommands::Export(export_args) => run_export(app, export_args, deps),
        AuditCommands::Clear => run_clear(app, deps),
    }
}

/// Loads the main log, or the one of an agent.
fn load_log(
    store: &KeyringStore,
    config_dir: &Path,
    agent: Option<&str>,
    audit: &AuditConfig,
    deps: &RuntimeDeps,
) -> Result<AuditLog, CliError> {
    let failed = |e| CliError::context("failed to load audit log", e);
    let Some(id) = agent else {
        return deps.audit_ctx.load_in(store, config_dir).map_err(failed);
    };
    check_id(id).map_err(CliError::Message)?;
    let dir = agent_log_dir(config_dir, id);
    if !dir.is_dir() {
        return Err(CliError::Message(format!(
            "there is no log of an agent {id}"
        )));
    }
    AgentLog::open(store, &dir, audit, MAX_AGENT_ENTRIES)
        .and_then(|log| log.load())
        .map_err(failed)
}

fn run_list(
    app: &AppContext,
    args: &AuditListArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    let audit = app.secured_config(&store, deps)?.audit;
    if !audit.enabled {
        writeln!(deps.stderr, "Audit logging is not enabled")?;
        writeln!(
            deps.stderr,
            "\nTo enable audit logging, add to ~/.config/nokey/config.yaml:"
        )?;
        writeln!(deps.stderr, "  audit:")?;
        writeln!(deps.stderr, "    enabled: true")?;
        if args.json {
            writeln!(deps.stdout, "[]")?;
        }
        return Ok(());
    }

    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to load audit log", e))?;
    let log = load_log(&store, &config_dir, args.agent.as_deref(), &audit, deps)?;

    for warning in &log.warnings {
        writeln!(deps.stderr, "WARNING: {warning}")?;
    }

    let since = match &args.since {
        Some(s) if !s.is_empty() => Some(parse_since(s)?),
        _ => None,
    };

    let opts = FilterOptions {
        since,
        secret_name: args.secret.clone().unwrap_or_default(),
        command: args.command.clone().unwrap_or_default(),
        operation: args.operation.clone().unwrap_or_default(),
        flagged: args.flagged,
        limit: args.limit,
    };

    let entries = log.filter(&opts);
    if args.json {
        let data = log
            .export_json(&entries)
            .map_err(|e| CliError::context("failed to list audit entries", e))?;
        writeln!(deps.stdout, "{}", String::from_utf8_lossy(&data))?;
        return Ok(());
    }

    if entries.is_empty() {
        writeln!(deps.stdout, "No audit entries found")?;
        return Ok(());
    }

    writeln!(deps.stdout, "Audit Entries ({}):\n", entries.len())?;
    for (i, entry) in entries.iter().enumerate() {
        print_audit_entry(entry, i + 1, deps)?;
        if i + 1 < entries.len() {
            writeln!(deps.stdout)?;
        }
    }
    Ok(())
}

fn run_export(
    app: &AppContext,
    args: &AuditExportArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    let audit = app.secured_config(&store, deps)?.audit;
    if !audit.enabled {
        return Err(CliError::Message(
            "audit logging is not enabled".to_string(),
        ));
    }
    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to load audit log", e))?;
    let log = load_log(&store, &config_dir, args.agent.as_deref(), &audit, deps)?;

    for warning in &log.warnings {
        writeln!(deps.stderr, "WARNING: {warning}")?;
    }

    let since = match &args.since {
        Some(s) if !s.is_empty() => Some(parse_since(s)?),
        _ => None,
    };

    let opts = FilterOptions {
        since,
        secret_name: args.secret.clone().unwrap_or_default(),
        command: args.command.clone().unwrap_or_default(),
        operation: args.operation.clone().unwrap_or_default(),
        flagged: args.flagged,
        limit: 0,
    };

    let entries = log.filter(&opts);
    let data = match args.format.to_lowercase().as_str() {
        "json" => log.export_json(&entries),
        "csv" => log.export_csv(&entries),
        _ => {
            return Err(CliError::Message(format!(
                "unsupported format: {} (use 'json' or 'csv')",
                args.format
            )));
        }
    }
    .map_err(|e| CliError::context("failed to export", e))?;

    match &args.output {
        None => {
            let text = String::from_utf8_lossy(&data);
            writeln!(deps.stdout, "{text}")?;
        }
        Some(path) => {
            let mut opts = OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(path)
                .map_err(|e| CliError::context("failed to write output file", e))?;
            file.write_all(&data)
                .map_err(|e| CliError::context("failed to write output file", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| CliError::context("failed to write output file", e))?;
            }
            writeln!(
                deps.stdout,
                "Exported {} entries to {}",
                entries.len(),
                path.display()
            )?;
        }
    }
    Ok(())
}

fn run_clear(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;
    let cfg = app.secured_config(&store, deps)?;
    if !cfg.audit.enabled {
        return Err(CliError::Message(
            "audit logging is not enabled".to_string(),
        ));
    }

    let has_pin = store.has_pin()?;
    if cfg.require_auth || has_pin {
        let stored_hash = store.get_pin_hash()?;
        writeln!(deps.stderr, "Clearing audit log requires authentication")?;
        (deps.auth_authenticate)(&stored_hash, Some(&store))
            .map_err(|e| app.refused(&store, "audit:clear", "audit clear", &[], e, deps))?;
    }

    // The copy exists to show entries that went missing, so the clearing
    // goes there first, and the log stays if that cannot be done.
    let cleared = AuditEntry::new("audit:clear", "nokey audit clear", "", Vec::new(), true, "");
    deps.audit_ctx
        .send_copy(cfg.audit.copy, &cleared, &ChainHead::default())
        .map_err(|e| {
            CliError::context("audit log not cleared, because that could not be copied", e)
        })?;

    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to clear audit log", e))?;
    deps.audit_ctx
        .clear_in(&store, &config_dir)
        .map_err(|e| CliError::context("failed to clear audit log", e))?;
    writeln!(deps.stdout, "Audit log cleared successfully")?;
    Ok(())
}

fn print_audit_entry(
    entry: &AuditEntry,
    index: usize,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let status = if entry.success { "✓" } else { "✗" };
    writeln!(
        deps.stdout,
        "[{index}] {status} {}",
        entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
    )?;
    if let Some(flag) = entry.flag() {
        writeln!(deps.stdout, "    Flag:      {}", flag.describe())?;
    }
    writeln!(deps.stdout, "    Operation: {}", entry.operation)?;
    writeln!(
        deps.stdout,
        "    Command:   {}",
        policy::printable(&entry.command).replace('\n', "\\n")
    )?;
    if !entry.secret_names.is_empty() {
        writeln!(
            deps.stdout,
            "    Secrets:   {}",
            entry.secret_names.join(", ")
        )?;
    }
    writeln!(deps.stdout, "    Auth:      {}", entry.auth_method)?;
    if let Some(agent) = &entry.agent {
        writeln!(deps.stdout, "    Agent:     {}", agent.principal)?;
        writeln!(deps.stdout, "    Proved by: {}", agent.attestation)?;
        writeln!(deps.stdout, "    Sponsor:   {}", agent.delegated_by)?;
        writeln!(deps.stdout, "    Request:   {}", agent.request_id)?;
    }
    writeln!(
        deps.stdout,
        "    User:      {}@{} (PID: {})",
        entry.user, entry.hostname, entry.pid
    )?;
    if !entry.error_message.is_empty() {
        writeln!(
            deps.stdout,
            "    Error:     {}",
            policy::printable(&entry.error_message)
        )?;
    }
    Ok(())
}

fn parse_since(since: &str) -> Result<DateTime<Utc>, CliError> {
    let mut chars = since.char_indices();
    let Some((unit_idx, unit_char)) = chars.next_back() else {
        return Err(CliError::Message(format!(
            "invalid time format: {since} (use: 1h, 1d, 1w, 1m)"
        )));
    };
    if unit_idx == 0 {
        return Err(CliError::Message(format!(
            "invalid time format: {since} (use: 1h, 1d, 1w, 1m)"
        )));
    }

    let value_str = &since[..unit_idx];
    let value: i64 = value_str
        .parse()
        .map_err(|_| CliError::Message(format!("invalid time value: {since}")))?;

    let invalid_val = || CliError::Message(format!("invalid time value: {since}"));
    let now = Utc::now();
    match unit_char {
        'h' => {
            let delta = TimeDelta::try_hours(value).ok_or_else(invalid_val)?;
            now.checked_sub_signed(delta).ok_or_else(invalid_val)
        }
        'd' => {
            let delta = TimeDelta::try_days(value).ok_or_else(invalid_val)?;
            now.checked_sub_signed(delta).ok_or_else(invalid_val)
        }
        'w' => {
            let days = value.checked_mul(7).ok_or_else(invalid_val)?;
            let delta = TimeDelta::try_days(days).ok_or_else(invalid_val)?;
            now.checked_sub_signed(delta).ok_or_else(invalid_val)
        }
        'm' => {
            if value >= 0 {
                let months = u32::try_from(value).map_err(|_| invalid_val())?;
                now.checked_sub_months(Months::new(months))
                    .ok_or_else(invalid_val)
            } else {
                let months = value
                    .checked_neg()
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(invalid_val)?;
                now.checked_add_months(Months::new(months))
                    .ok_or_else(invalid_val)
            }
        }
        _ => Err(CliError::Message(format!(
            "invalid time unit: {unit_char} (use: h, d, w, m)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_since_handles_valid_multibyte_and_overflow_without_panicking() {
        assert!(parse_since("1h").is_ok());
        assert!(parse_since("2d").is_ok());
        assert!(parse_since("3w").is_ok());
        assert!(parse_since("1m").is_ok());

        for bad in [
            "",
            "h",
            "é",
            "1é",
            "9223372036854775807h",
            "9223372036854775807d",
            "9223372036854775807w",
            "-9223372036854775808m",
            "1000000000m",
        ] {
            assert!(parse_since(bad).is_err(), "expected error for {bad:?}");
        }
    }
}
