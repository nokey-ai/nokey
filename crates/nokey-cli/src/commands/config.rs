use std::collections::BTreeMap;

use clap::{Args, Subcommand};
use nokey_core::{config, policy};
use serde::Serialize;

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

pub fn run(args: &ConfigArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match &args.command {
        ConfigCommands::Validate(vargs) => run_validate(vargs, deps),
    }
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
