use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead as _, BufReader};
use std::path::PathBuf;

use clap::Args;
use nokey_core::trust::validate_secret_name;
use zeroize::{Zeroize as _, Zeroizing};

use crate::app::{AppContext, AuditEvent};
use crate::gate::{change_secrets, confirm_agent_secrets, confirm_secret_change, stored_among};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Import secrets from a .env file into the OS keyring.\n\nThe file should contain KEY=VALUE pairs, one per line.\nLines starting with # are treated as comments, and a leading \"export \"\n(as written by shell scripts) is ignored.\nAfter importing, consider deleting the .env file for security.\n\nImporting over secrets that already exist asks for Touch ID, the login\npassword or your PIN.\n\nUse --dry-run to see which secrets would be imported without touching\nthe keyring.\n\nExample:\n  nokey import .env\n  nokey import --dry-run .env"
)]
pub struct ImportArgs {
    /// Path to the .env file
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Show which secrets would be imported without storing them
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(app: &AppContext, args: &ImportArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let file_str = args.file.display().to_string();
    let meta =
        std::fs::metadata(&args.file).map_err(|e| CliError::context("failed to stat file", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if (mode & 0o044) != 0 {
            writeln!(
                deps.stderr,
                "Warning: {file_str} has overly permissive permissions ({:o})",
                mode & 0o777
            )?;
            writeln!(deps.stderr, "Consider running: chmod 600 {file_str}")?;
        }
    }
    #[cfg(not(unix))]
    let _ = meta;

    let file = File::open(&args.file).map_err(|e| CliError::context("failed to open file", e))?;
    let mut reader = BufReader::new(file);

    let mut secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    let mut raw_line = Zeroizing::new(String::new());
    let mut line_num = 0usize;
    loop {
        raw_line.zeroize();
        let n = reader
            .read_line(&mut raw_line)
            .map_err(|e| CliError::context("failed to read file", e))?;
        if n == 0 {
            break;
        }
        line_num += 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let line = if let Some(rest) = trimmed.strip_prefix("export")
            && !rest.is_empty()
            && (rest.starts_with(' ') || rest.starts_with('\t'))
        {
            rest.trim()
        } else {
            trimmed
        };

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            writeln!(
                deps.stderr,
                "Warning: skipping invalid line {line_num}: {line}"
            )?;
            continue;
        };

        let key = raw_key.trim();
        let mut value = raw_val.trim();

        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            value = &value[1..value.len() - 1];
        }

        if key.is_empty() {
            writeln!(
                deps.stderr,
                "Warning: skipping line {line_num} with empty key"
            )?;
            continue;
        }

        secrets.insert(key.to_string(), Zeroizing::new(value.to_string()));
    }
    raw_line.zeroize();

    if secrets.is_empty() {
        return Err(CliError::Message(format!(
            "no valid secrets found in {file_str}\n\nExpected format (one per line):\n  KEY=VALUE\n  # comments are ignored"
        )));
    }

    let keys: Vec<String> = secrets.keys().cloned().collect();

    if args.dry_run {
        writeln!(
            deps.stdout,
            "Would import {} secret(s) from {file_str}:",
            keys.len()
        )?;
        for key in &keys {
            if let Err(err) = validate_secret_name(key) {
                writeln!(deps.stdout, "  {key} (would fail: {err})")?;
                continue;
            }
            writeln!(deps.stdout, "  {key}")?;
        }
        return Ok(());
    }

    let (store, _) = (deps.open_keyring)(&app.config, None).map_err(|e| {
        CliError::Message(format!(
            "failed to open keyring: {e}\n\nRun 'nokey status' to check your setup"
        ))
    })?;

    let existing = stored_among(&app.runtime, &store, &keys)?;
    let base_name = args
        .file
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_str.clone());
    let action = format!("replace {} secret(s) from {base_name}:", existing.len());
    let config_dir = deps.resolve_config_dir()?;
    let confirmed = confirm_secret_change(&store, &action, &existing, deps)
        .and_then(|()| confirm_agent_secrets(&app.runtime, &store, &config_dir, &keys, deps));
    if let Err(err) = confirmed {
        app.record_audit(
            &store,
            AuditEvent {
                op: "import:approval_denied",
                command: &file_str,
                auth_method: "none",
                secret_names: Vec::new(),
                success: false,
                err_msg: &err.to_string(),
            },
            deps,
        );
        return Err(err);
    }

    let mut imported = 0usize;
    let mut imported_keys = Vec::with_capacity(secrets.len());
    let mut failed_keys = Vec::new();

    for (key, value) in &secrets {
        let stored = change_secrets(&config_dir, std::slice::from_ref(key), || {
            Ok(app.runtime.block_on(store.set(key, value))?)
        });
        if let Err(err) = stored {
            writeln!(deps.stderr, "Warning: failed to import {key}: {err}")?;
            failed_keys.push(key.clone());
            continue;
        }
        imported += 1;
        imported_keys.push(key.clone());
    }

    let err_msg = if failed_keys.is_empty() {
        String::new()
    } else {
        format!(
            "failed to import {} secret(s): {:?}",
            failed_keys.len(),
            failed_keys
        )
    };
    app.record_audit(
        &store,
        AuditEvent {
            op: "import",
            command: &file_str,
            auth_method: "none",
            secret_names: imported_keys,
            success: failed_keys.is_empty(),
            err_msg: &err_msg,
        },
        deps,
    );

    writeln!(
        deps.stdout,
        "Successfully imported {imported} secret(s) from {file_str}"
    )?;
    writeln!(
        deps.stderr,
        "\nSecurity tip: Consider deleting {file_str} now that secrets are stored securely:"
    )?;
    writeln!(deps.stderr, "  rm {file_str}")?;
    Ok(())
}
