use std::collections::BTreeMap;

use clap::{Args, Subcommand};
use nokey_core::floor::{self, ConfigFloor};
use nokey_core::{config, policy};
use serde::Serialize;

use crate::app::{AppContext, AuditEvent};
use crate::gate::confirm_human;
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommands,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommands {
    /// Validate config and policy files
    #[command(
        long_about = "Load and validate config.yaml and policies.yaml, reporting any errors.\nExits with code 1 if either file is invalid.\n\nWith --json, both files are always checked and the result is printed as\n{\"config\": {...}, \"policy\": {...}}."
    )]
    Validate(ConfigValidateArgs),
    /// Approve the security settings in config.yaml as they are now
    #[command(
        long_about = "config.yaml is a file any program running as you can edit, so an edit can\nonly tighten its security settings: audit.enabled, audit.max_entries,\naudit.retention_days, auth.session_ttl, auth.auto_mint_token,\nredact_by_default and require_auth. A looser value is ignored, with a\nwarning, until you approve it here.\n\nShows those settings, asks you to confirm with Touch ID, the login password\nor your PIN, and records them in the keyring."
    )]
    Approve,
}

#[derive(Debug, Args)]
pub struct ConfigValidateArgs {
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Default, Serialize)]
struct FileValidation {
    #[serde(skip_serializing_if = "String::is_empty")]
    path: String,
    found: bool,
    valid: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

pub fn run(app: &AppContext, args: &ConfigArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match &args.command {
        ConfigCommands::Validate(vargs) => run_validate(vargs, deps),
        ConfigCommands::Approve => run_approve(app, deps),
    }
}

fn run_approve(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to determine config directory", e))?;
    let path = config::config_path_in(&config_dir).display().to_string();
    // Approve exactly what the file says: a file that does not parse must not
    // be approved as the defaults the lenient loader would fall back to.
    let file_cfg =
        config::load_strict_from_dir(&config_dir).map_err(|e| CliError::context(&path, e))?;
    let proposed = ConfigFloor::from_config(&file_cfg);

    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let approved = floor::load(&store)
        .map_err(|e| CliError::context("failed to read the approved config", e))?;
    if approved.as_ref() == Some(&proposed) {
        writeln!(deps.stdout, "{path} is already approved.")?;
        return Ok(());
    }
    let current = match approved {
        Some(floor) => floor,
        None => floor::effective(&store)
            .map_err(|e| CliError::context("failed to read the approved config", e))?,
    };
    let loosened = current.loosened_by(&proposed);

    writeln!(deps.stderr, "--- security settings in {path} ---")?;
    for (name, value) in describe(&proposed) {
        let mark = if loosened.contains(&name) {
            "  (looser than now)"
        } else {
            ""
        };
        writeln!(deps.stderr, "{name}: {value}{mark}")?;
    }
    writeln!(deps.stderr, "---")?;

    let reason = if loosened.is_empty() {
        "approve the security settings in config.yaml".to_string()
    } else {
        format!("approve config.yaml loosening {}", loosened.join(", "))
    };
    confirm_human(&store, &reason, false, deps)?;
    floor::store(&store, &proposed)?;
    app.record_audit(
        &store,
        AuditEvent {
            op: "config:approve",
            command: &path,
            auth_method: "presence",
            secret_names: Vec::new(),
            success: true,
            err_msg: &loosened.join(","),
        },
        deps,
    );
    writeln!(deps.stdout, "Approved {path}.")?;
    Ok(())
}

fn describe(floor: &ConfigFloor) -> [(&'static str, String); 7] {
    let ttl = if floor.session_ttl.is_empty() {
        "15m (default)".to_string()
    } else {
        floor.session_ttl.clone()
    };
    [
        ("audit.enabled", floor.audit_enabled.to_string()),
        ("audit.max_entries", floor.audit_max_entries.to_string()),
        (
            "audit.retention_days",
            floor.audit_retention_days.to_string(),
        ),
        ("auth.session_ttl", ttl),
        ("auth.auto_mint_token", floor.auto_mint_token.to_string()),
        ("redact_by_default", floor.redact_by_default.to_string()),
        ("require_auth", floor.require_auth.to_string()),
    ]
}

fn run_validate(args: &ConfigValidateArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    if args.json {
        return run_validate_json(deps);
    }

    let config_dir = deps
        .resolve_config_dir()
        .map_err(|e| CliError::context("failed to determine config directory", e))?;

    config::load_strict_from_dir(&config_dir).map_err(|e| CliError::context("config.yaml", e))?;
    writeln!(deps.stdout, "config.yaml: OK")?;

    let pol =
        policy::load_strict(&config_dir).map_err(|e| CliError::context("policies.yaml", e))?;
    if pol.is_none() {
        writeln!(
            deps.stdout,
            "policies.yaml: not found (every secret access asks for approval)"
        )?;
    } else {
        writeln!(deps.stdout, "policies.yaml: OK")?;
    }

    Ok(())
}

fn run_validate_json(deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let mut cfg_res = FileValidation::default();
    let mut pol_res = FileValidation::default();

    match deps.resolve_config_dir() {
        Ok(config_dir) => {
            let cfg_path = config::config_path_in(&config_dir);
            cfg_res.found = cfg_path.exists();
            cfg_res.path = cfg_path.display().to_string();
            match config::load_strict_from_dir(&config_dir) {
                Ok(_) => cfg_res.valid = true,
                Err(err) => cfg_res.error = err.to_string(),
            }

            pol_res.path = policy::path(&config_dir).display().to_string();
            match policy::load_strict(&config_dir) {
                Ok(pol) => {
                    pol_res.found = pol.is_some();
                    pol_res.valid = true;
                }
                Err(err) => {
                    pol_res.found = true;
                    pol_res.error = err.to_string();
                }
            }
        }
        Err(err) => {
            cfg_res.error = err.to_string();
            pol_res.error = format!("failed to determine config directory: {err}");
        }
    }

    let mut out = BTreeMap::new();
    out.insert("config", cfg_res);
    out.insert("policy", pol_res);

    let json = serde_json::to_string_pretty(&out)?;
    writeln!(deps.stdout, "{json}")?;

    if !out["config"].valid || !out["policy"].valid {
        return Err(CliError::Message("validation failed".to_string()));
    }
    Ok(())
}
