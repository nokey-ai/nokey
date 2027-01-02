use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::Utc;
use clap::{Args, Subcommand};
use nokey_core::backup::{self, CURRENT_VERSION, Payload};
use nokey_core::config::Config;
use nokey_provider::store::KeyringStore;
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::gate::{change_secrets, confirm_agent_secrets, confirm_human};
use crate::{CliError, RuntimeDeps};

const DEDICATED_CONFIG_SNIPPET: &str =
    "keyring:\n  dedicated: true\n  # name: nokey   # optional; defaults to \"nokey\"";

#[derive(Debug, Args)]
pub struct KeychainArgs {
    #[command(subcommand)]
    pub command: KeychainCommands,
}

#[derive(Debug, Subcommand)]
pub enum KeychainCommands {
    /// Re-create keychain items to enable Touch ID and eliminate password prompts
    #[command(
        long_about = "On macOS, existing keychain items may prompt for a password on every access.\nThis command re-creates all nokey items with updated access controls so that:\n  - Touch ID can be used instead of typing a password\n  - The nokey binary is added to each item's trusted-app ACL\n\nThis is only needed on macOS and only for items created before biometric\nsupport was enabled. New items are automatically created with Touch ID access."
    )]
    Migrate(MigrateArgs),

    /// Write an encrypted snapshot of every secret to FILE
    #[command(
        long_about = "Loads every secret (PIN-gated when a PIN is configured) and writes them\nto FILE as an Argon2id + NaCl-secretbox sealed blob. You are prompted for a\npassphrase on the terminal; pass --password-stdin to read it from stdin\ninstead (for scripting). The passphrase is never accepted as a CLI argument\nbecause argv is visible to every other process on macOS via 'ps aux'.\n\nThe resulting file can be re-imported with 'nokey keychain restore'."
    )]
    Backup(BackupArgs),

    /// Restore secrets from an encrypted backup file
    #[command(
        long_about = "Decrypts FILE and writes any missing secrets into the current keyring.\nSecrets that already exist with the same value are skipped. Secrets that\nexist with a different value cause the entire restore to abort without\nwriting anything, so an in-place value is never silently clobbered.\n\nYou are prompted for the passphrase on the terminal; pass --password-stdin\nto read it from stdin instead. The passphrase is never accepted as a CLI\nargument because argv leaks to the process table on macOS.\n\nUse --dry-run to preview the plan without modifying the keyring."
    )]
    Restore(RestoreArgs),

    /// Migrate secrets from the login keychain into the configured dedicated keychain
    #[command(
        name = "to-dedicated",
        long_about = "Copies every secret from the macOS login keychain into the dedicated\nkeychain configured via keyring.dedicated/keyring.name. Requires PIN auth\n(when configured) and writes an encrypted backup of every secret before\ntouching the destination. Migration aborts if any secret already exists in\nthe destination with a different value — manually resolve the conflict\n(security delete-generic-password ...) and re-run. Login-keychain entries\nare left in place."
    )]
    ToDedicated(ToDedicatedArgs),

    /// Roll back a to-dedicated migration: copy secrets from dedicated back to login keychain
    #[command(
        name = "from-dedicated",
        long_about = "Reverses 'nokey keychain to-dedicated'. Requires the migration sentinel\nto be present on the dedicated keychain — refuses to run otherwise so the\ncommand cannot quietly do nothing on a never-migrated install. Same conflict\nsemantics as to-dedicated: aborts atomically if any login-keychain value\ndiffers from what is being restored.\n\nThe dedicated keychain file itself is left on disk; this command prints\nthe exact 'security delete-keychain' invocation if you want to remove it."
    )]
    FromDedicated(FromDedicatedArgs),

    /// Remove a stranded Touch ID stash from the login keychain
    #[command(
        name = "prune-orphan",
        long_about = "byteness/keyring stashes a passphrase under nokey/com.nokey.biometrics\nin the login keychain to back the dedicated keychain's Touch ID prompt.\nIf the dedicated keychain file is deleted manually, that stash becomes\nan orphan — this command detects and removes it.\n\nUse --dry-run to see what would be removed without modifying anything."
    )]
    PruneOrphan(PruneOrphanArgs),
}

#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Show what would be migrated without modifying
    #[arg(long)]
    pub dry_run: bool,

    /// Skip confirmation prompt
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct BackupArgs {
    /// Destination file path (required)
    #[arg(long, required = true, value_name = "FILE")]
    pub out: PathBuf,

    /// Read encryption password from stdin (one line) instead of prompting
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Source backup file path (required)
    #[arg(long = "in", required = true, value_name = "FILE")]
    pub in_file: PathBuf,

    /// Read decryption password from stdin (one line) instead of prompting
    #[arg(long)]
    pub password_stdin: bool,

    /// Show what would happen without modifying
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ToDedicatedArgs {
    /// Skip the pre-migration encrypted backup (not recommended)
    #[arg(long)]
    pub no_backup: bool,

    /// Skip confirmation prompt
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct FromDedicatedArgs {
    /// Skip confirmation prompt
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct PruneOrphanArgs {
    /// Show what would be removed without modifying
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(app: &AppContext, args: &KeychainArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match &args.command {
        KeychainCommands::Migrate(a) => run_migrate(app, a, deps),
        KeychainCommands::Backup(a) => run_backup(app, a, deps),
        KeychainCommands::Restore(a) => run_restore(app, a, deps),
        KeychainCommands::ToDedicated(a) => run_to_dedicated(app, a, deps),
        KeychainCommands::FromDedicated(a) => run_from_dedicated(app, a, deps),
        KeychainCommands::PruneOrphan(a) => run_prune_orphan(app, a, deps),
    }
}

#[must_use]
pub fn dedicated_config_enabled(cfg: &Config) -> bool {
    cfg.keyring.dedicated == Some(true)
}

#[must_use]
pub fn effective_keychain_name(cfg: &Config) -> String {
    if cfg.keyring.name.is_empty() {
        "nokey".to_string()
    } else {
        cfg.keyring.name.clone()
    }
}

/// Reports how many secrets the legacy `keychain migrate` command would still help
/// with, matching Go `keychainMigrationPending`.
#[must_use]
pub fn keychain_migration_pending(app: &AppContext, store: &KeyringStore, is_macos: bool) -> usize {
    if !is_macos {
        return 0;
    }
    if app.config.auth.use_biometrics == Some(false) {
        return 0;
    }
    if dedicated_config_enabled(&app.config) {
        return 0;
    }
    // The store lists the server's secrets, not the keychain's.
    if app.config.remote.is_some() {
        return 0;
    }
    if store.is_keychain_migrated() || store.is_migrated_to_dedicated() {
        return 0;
    }
    app.runtime
        .block_on(store.list())
        .map(|keys| keys.len())
        .unwrap_or(0)
}

fn load_all_secrets(
    app: &AppContext,
    store: &KeyringStore,
    has_pin: bool,
    deps: &mut RuntimeDeps,
) -> Result<BTreeMap<String, Zeroizing<String>>, CliError> {
    if has_pin {
        let pin_hash = store.get_pin_hash()?;
        (deps.auth_authenticate)(&pin_hash, Some(store))?;
    }
    Ok(app.runtime.block_on(store.get_all())?)
}

/// Whether a backup password is being chosen or has to match an old backup.
#[derive(Clone, Copy)]
enum BackupPassword {
    New,
    Existing,
}

fn resolve_backup_password(
    purpose: BackupPassword,
    password_stdin: bool,
    prompt_text: &str,
    deps: &mut RuntimeDeps,
) -> Result<Zeroizing<String>, CliError> {
    let pw = if password_stdin {
        if (deps.is_stdin_tty)() {
            return Err(CliError::Message(
                "--password-stdin requires a non-terminal stdin (pipe the password in)".to_string(),
            ));
        }
        let line = Zeroizing::new(
            (deps.read_stdin_line)()
                .map_err(|e| CliError::context("read password from stdin", e))?,
        );
        Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string())
    } else {
        write!(deps.stderr, "{prompt_text}")?;
        deps.stderr.flush()?;
        if !(deps.is_stdin_tty)() {
            return Err(CliError::Message(
                "cannot read password: stdin is not a terminal".to_string(),
            ));
        }
        let pw = match purpose {
            BackupPassword::New => deps.prompt_new_secret(prompt_text)?,
            BackupPassword::Existing => (deps.prompt_secret)(prompt_text)?,
        };
        writeln!(deps.stderr)?;
        pw
    };

    if pw.is_empty() {
        return Err(CliError::Message("password cannot be empty".to_string()));
    }
    Ok(pw)
}

fn strip_internal_secrets(
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> BTreeMap<String, Zeroizing<String>> {
    let mut filtered = BTreeMap::new();
    for (k, v) in secrets {
        if k.starts_with("__nokey_") {
            continue;
        }
        filtered.insert(k.clone(), v.clone());
    }
    filtered
}

fn encrypt_backup_payload(
    secrets: &BTreeMap<String, Zeroizing<String>>,
    password: &str,
) -> Result<Vec<u8>, CliError> {
    let payload = Payload {
        version: CURRENT_VERSION,
        timestamp: Utc::now(),
        secrets: secrets
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().to_string()))
            .collect(),
    };
    let blob =
        backup::encrypt(&payload, password).map_err(|e| CliError::context("encrypt backup", e))?;
    drop(payload);
    Ok(blob)
}

fn print_dedicated_setup_banner_if_fresh(path: Option<&Path>, deps: &mut RuntimeDeps) {
    let Some(path) = path else {
        return;
    };
    if path.as_os_str().is_empty() || (deps.file_exists)(path) {
        return;
    }
    let _ = writeln!(
        deps.stderr,
        "\nNote: the next prompt asks for a passphrase to protect the new\nnokey keychain. One-time setup."
    );
}

fn run_migrate(
    app: &AppContext,
    args: &MigrateArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if !deps.is_macos {
        writeln!(deps.stdout, "Keychain migration is only needed on macOS.")?;
        return Ok(());
    }

    // With a remote server, the keychain still holds nokey's own items. Name
    // the keychain, so that the store lists those and not the server's.
    let keychain = app
        .config
        .remote
        .is_some()
        .then(|| dedicated_config_enabled(&app.config));
    let (store, handle) = (deps.open_keyring)(&app.config, keychain)?;
    let keys = app.runtime.block_on(store.all_keys())?;

    if keys.is_empty() {
        writeln!(deps.stdout, "No keychain items to migrate.")?;
        return Ok(());
    }

    if args.dry_run {
        writeln!(
            deps.stdout,
            "Would migrate {} keychain item(s):",
            keys.len()
        )?;
        for k in &keys {
            writeln!(deps.stdout, "  - {k}")?;
        }
        return Ok(());
    }

    if !args.yes {
        writeln!(
            deps.stdout,
            "This will re-create {} keychain item(s) with Touch ID and trusted-app ACL.",
            keys.len()
        )?;
        write!(deps.stdout, "Continue? [y/N] ")?;
        deps.stdout.flush()?;
        let answer = (deps.read_stdin_line)()?;
        if !answer.trim().to_ascii_lowercase().starts_with('y') {
            writeln!(deps.stdout, "Aborted.")?;
            return Ok(());
        }
    }

    let count = handle
        .migrate_all_items()
        .map_err(|e| CliError::context("migration failed", e))?;

    if let Err(err) = store.set_keychain_migrated() {
        writeln!(
            deps.stderr,
            "Warning: migration succeeded but failed to write sentinel: {err}"
        )?;
    }

    writeln!(
        deps.stdout,
        "Migrated {count} keychain item(s). Touch ID is now enabled for keychain access."
    )?;
    Ok(())
}

fn run_backup(app: &AppContext, args: &BackupArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;

    let has_pin = store.has_pin()?;
    let abs = std::path::absolute(&args.out).unwrap_or_else(|_| args.out.clone());
    let abs_str = abs.display().to_string();
    confirm_human(&store, "write every secret to a backup file", has_pin, deps)
        .map_err(|e| app.refused(&store, "keychain:backup", &abs_str, &[], e, deps))?;

    let secrets = load_all_secrets(app, &store, has_pin, deps)
        .map_err(|e| match e {
            CliError::Auth(_) => app.refused(&store, "keychain:backup", &abs_str, &[], e, deps),
            e => e,
        })
        .map_err(|e| CliError::context("load secrets", e))?;
    let filtered = strip_internal_secrets(&secrets);
    drop(secrets);

    let pw = resolve_backup_password(
        BackupPassword::New,
        args.password_stdin,
        "Backup password: ",
        deps,
    )?;
    let names: Vec<String> = filtered.keys().cloned().collect();
    let count = filtered.len();

    let blob = encrypt_backup_payload(&filtered, &pw)?;
    drop(filtered);
    drop(pw);

    let method = if has_pin { "pin" } else { "presence" };

    if let Err(err) = backup::write(&abs, &blob) {
        app.record_audit(
            &store,
            AuditEvent {
                op: "keychain:backup",
                command: &abs_str,
                auth_method: method,
                secret_names: names,
                success: false,
                err_msg: &err.to_string(),
            },
            deps,
        );
        return Err(CliError::Backup(err));
    }

    app.record_audit(
        &store,
        AuditEvent {
            op: "keychain:backup",
            command: &abs_str,
            auth_method: method,
            secret_names: names,
            success: true,
            err_msg: "",
        },
        deps,
    );
    writeln!(deps.stdout, "Wrote {count} secret(s) to {abs_str}")?;
    Ok(())
}

fn run_restore(
    app: &AppContext,
    args: &RestoreArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)?;

    let blob = backup::read(&args.in_file)?;
    let pw = resolve_backup_password(
        BackupPassword::Existing,
        args.password_stdin,
        "Restore password: ",
        deps,
    )?;
    let payload = backup::decrypt(&blob, &pw)?;
    drop(pw);

    if payload.version != CURRENT_VERSION {
        return Err(CliError::Message(format!(
            "backup version {} not supported (this build expects {})",
            payload.version, CURRENT_VERSION
        )));
    }

    let mut to_write = Vec::new();
    let mut already_present = Vec::new();
    let mut conflicts = Vec::new();

    for (k, v) in &payload.secrets {
        if k.starts_with("__nokey_") {
            continue;
        }
        match app.runtime.block_on(store.get(k)) {
            Ok(existing) => {
                if existing.as_str() == v.as_str() {
                    already_present.push(k.clone());
                } else {
                    conflicts.push(k.clone());
                }
            }
            Err(err) if err.is_not_found() => {
                to_write.push(k.clone());
            }
            Err(err) => {
                return Err(CliError::Message(format!("inspect {k}: {err}")));
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(CliError::Message(format!(
            "refusing to overwrite {} secret(s) with conflicting values: {}\n(delete the conflicting entries manually and re-run, or restore into a fresh keyring)",
            conflicts.len(),
            conflicts.join(", ")
        )));
    }

    if args.dry_run {
        writeln!(
            deps.stdout,
            "Dry-run: would write {}, already-present {}, conflicts {}",
            to_write.len(),
            already_present.len(),
            conflicts.len()
        )?;
        for k in &to_write {
            writeln!(deps.stdout, "  + {k}")?;
        }
        return Ok(());
    }

    let config_dir = deps.resolve_config_dir()?;
    let names: Vec<String> = to_write.iter().map(ToString::to_string).collect();
    confirm_agent_secrets(&app.runtime, &store, &config_dir, &names, deps)?;
    change_secrets(&config_dir, &names, || {
        for k in &to_write {
            app.runtime
                .block_on(store.set(k, &payload.secrets[k]))
                .map_err(|e| CliError::Message(format!("write {k}: {e}")))?;
        }
        Ok(())
    })?;

    writeln!(
        deps.stdout,
        "Restored {} secret(s) (skipped {} already present)",
        to_write.len(),
        already_present.len()
    )?;
    Ok(())
}

fn run_to_dedicated(
    app: &AppContext,
    args: &ToDedicatedArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if !dedicated_config_enabled(&app.config) {
        let path_str = deps
            .resolve_config_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        return Err(CliError::Message(format!(
            "dedicated keychain is not enabled in config.\n\nAdd this to {path_str} and re-run:\n\n{DEDICATED_CONFIG_SNIPPET}"
        )));
    }

    if !args.yes {
        write!(
            deps.stdout,
            "This will copy every secret from your login keychain into the dedicated keychain.\nContinue? [y/N] "
        )?;
        deps.stdout.flush()?;
        let answer = (deps.read_stdin_line)()?;
        if !answer.trim().to_ascii_lowercase().starts_with('y') {
            writeln!(deps.stdout, "Aborted.")?;
            return Ok(());
        }
    }

    let keychain_name = effective_keychain_name(&app.config);
    if app.config.auth.use_biometrics.unwrap_or(true)
        && let Some(stale) =
            (deps.find_stale_touchid_item)(&app.config.service_name, &keychain_name)
                .map_err(|e| CliError::context("check login keychain for Touch ID item", e))?
    {
        return Err(CliError::Message(format!(
            "your login keychain already has a Touch ID item for another dedicated keychain (label {:?}).\nTouch ID setup can't replace it, so the migration would fail.\n\nIf you no longer use that keychain, delete the item and re-run:\n  {}",
            stale.label, stale.delete_command
        )));
    }

    let (src_store, _) = (deps.open_keyring)(&app.config, Some(false))
        .map_err(|e| CliError::context("open login keychain", e))?;

    let dst_path = (deps.dedicated_keychain_path)(&keychain_name);
    print_dedicated_setup_banner_if_fresh(dst_path.as_deref(), deps);

    let (dst_store, _) = (deps.open_keyring)(&app.config, Some(true))
        .map_err(|e| CliError::context("open dedicated keychain", e))?;

    let has_pin = src_store.has_pin()?;
    let secrets = load_all_secrets(app, &src_store, has_pin, deps)
        .map_err(|e| CliError::context("load login secrets", e))?;
    let filtered = strip_internal_secrets(&secrets);
    drop(secrets);

    let backup_path = if args.no_backup {
        "skipped".to_string()
    } else {
        let pw = resolve_backup_password(BackupPassword::New, false, "Backup password: ", deps)?;
        let config_dir = deps
            .resolve_config_dir()
            .map_err(|e| CliError::context("resolve config dir", e))?;
        let path = backup::default_path(&config_dir, Utc::now());
        let blob = encrypt_backup_payload(&filtered, &pw)?;
        drop(pw);
        backup::write(&path, &blob)?;
        path.display().to_string()
    };

    let mut to_write = Vec::new();
    let mut already_present = Vec::new();
    let mut conflicts = Vec::new();

    for (k, v) in &filtered {
        match app.runtime.block_on(dst_store.get(k)) {
            Ok(existing) => {
                if existing.as_str() == v.as_str() {
                    already_present.push(k.clone());
                } else {
                    conflicts.push(k.clone());
                }
            }
            Err(err) if err.is_not_found() => {
                to_write.push(k.clone());
            }
            Err(err) => {
                return Err(CliError::Message(format!("inspect destination {k}: {err}")));
            }
        }
    }

    if !conflicts.is_empty() {
        let dst_display = dst_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let lines: Vec<String> = conflicts
            .iter()
            .map(|k| {
                format!(
                    "  security delete-generic-password -s {} -a {k} {dst_display}",
                    app.config.service_name
                )
            })
            .collect();
        return Err(CliError::Message(format!(
            "destination keychain already contains conflicting values for {} secret(s): {}\n\nDelete the conflicting entries and re-run:\n{}",
            conflicts.len(),
            conflicts.join(", "),
            lines.join("\n")
        )));
    }

    for k in &to_write {
        app.runtime
            .block_on(dst_store.set(k, &filtered[k]))
            .map_err(|e| CliError::Message(format!("write {k} to dedicated keychain: {e}")))?;
    }

    // Read back from the backend itself: `set` caches what it wrote, so
    // `dst_store.get` would return that copy and never see a bad write.
    for k in &to_write {
        let got = app
            .runtime
            .block_on(
                dst_store
                    .secrets_provider()
                    .get_raw(dst_store.namespace(), k),
            )
            .map_err(|e| CliError::Message(format!("verify {k}: {e}")))?;
        if got.as_slice() != filtered[k].as_bytes() {
            return Err(CliError::Message(format!(
                "verify {k}: destination value differs from source"
            )));
        }
    }

    if let Some(ref p) = dst_path
        && !p.as_os_str().is_empty()
    {
        (deps.apply_keychain_settings)(p)
            .map_err(|e| CliError::context("apply keychain settings", e))?;
    }

    dst_store
        .set_migrated_to_dedicated()
        .map_err(|e| CliError::context("write migration sentinel", e))?;

    writeln!(
        deps.stdout,
        "Migrated {} secret(s) to the dedicated keychain ({} already present).",
        to_write.len(),
        already_present.len()
    )?;
    writeln!(deps.stdout, "Backup: {backup_path}")?;
    writeln!(deps.stdout, "Login-keychain entries left in place.")?;
    Ok(())
}

fn run_from_dedicated(
    app: &AppContext,
    args: &FromDedicatedArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if !dedicated_config_enabled(&app.config) {
        let path_str = deps
            .resolve_config_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        return Err(CliError::Message(format!(
            "dedicated keychain is not enabled in config — nothing to roll back from.\n\nIf you previously migrated and want to roll back, add this to {path_str}\nand re-run:\n\n{DEDICATED_CONFIG_SNIPPET}"
        )));
    }

    let (src_store, _) = (deps.open_keyring)(&app.config, Some(true))
        .map_err(|e| CliError::context("open dedicated keychain", e))?;

    if !src_store.is_migrated_to_dedicated() {
        return Err(CliError::Message(
            "no migration sentinel found on the dedicated keychain — nothing to roll back. Run 'nokey keychain to-dedicated' first".to_string(),
        ));
    }

    let (dst_store, _) = (deps.open_keyring)(&app.config, Some(false))
        .map_err(|e| CliError::context("open login keychain", e))?;

    if !args.yes {
        write!(
            deps.stdout,
            "This will copy every secret from the dedicated keychain back into the login keychain.\nContinue? [y/N] "
        )?;
        deps.stdout.flush()?;
        let answer = (deps.read_stdin_line)()?;
        if !answer.trim().to_ascii_lowercase().starts_with('y') {
            writeln!(deps.stdout, "Aborted.")?;
            return Ok(());
        }
    }

    let has_pin = src_store.has_pin()?;
    let secrets = load_all_secrets(app, &src_store, has_pin, deps)
        .map_err(|e| CliError::context("load dedicated secrets", e))?;
    let filtered = strip_internal_secrets(&secrets);
    drop(secrets);

    let mut to_write = Vec::new();
    let mut already_present = Vec::new();
    let mut conflicts = Vec::new();

    for (k, v) in &filtered {
        match app.runtime.block_on(dst_store.get(k)) {
            Ok(existing) => {
                if existing.as_str() == v.as_str() {
                    already_present.push(k.clone());
                } else {
                    conflicts.push(k.clone());
                }
            }
            Err(err) if err.is_not_found() => {
                to_write.push(k.clone());
            }
            Err(err) => {
                return Err(CliError::Message(format!("inspect login {k}: {err}")));
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(CliError::Message(format!(
            "login keychain already contains conflicting values for {} secret(s): {}\n\nDelete the conflicting login-keychain entries (security delete-generic-password -s {} -a <name>) and re-run",
            conflicts.len(),
            conflicts.join(", "),
            app.config.service_name
        )));
    }

    for k in &to_write {
        app.runtime
            .block_on(dst_store.set(k, &filtered[k]))
            .map_err(|e| CliError::Message(format!("write {k} to login keychain: {e}")))?;
    }

    // Read back from the backend itself: `set` caches what it wrote, so
    // `dst_store.get` would return that copy and never see a bad write.
    for k in &to_write {
        let got = app
            .runtime
            .block_on(
                dst_store
                    .secrets_provider()
                    .get_raw(dst_store.namespace(), k),
            )
            .map_err(|e| CliError::Message(format!("verify {k}: {e}")))?;
        if got.as_slice() != filtered[k].as_bytes() {
            return Err(CliError::Message(format!(
                "verify {k}: login value differs from dedicated source"
            )));
        }
    }

    src_store
        .delete_migrated_to_dedicated()
        .map_err(|e| CliError::context("clear migration sentinel", e))?;

    let _ = (deps.delete_orphan_stash)();

    writeln!(
        deps.stdout,
        "Rolled back {} secret(s) to the login keychain ({} already present).",
        to_write.len(),
        already_present.len()
    )?;
    if let Some(dst_path) = (deps.dedicated_keychain_path)(&effective_keychain_name(&app.config))
        && !dst_path.as_os_str().is_empty()
    {
        writeln!(
            deps.stdout,
            "Dedicated keychain file left at {}",
            dst_path.display()
        )?;
        writeln!(
            deps.stdout,
            "Delete it manually with: security delete-keychain {}",
            dst_path.display()
        )?;
    }
    Ok(())
}

fn run_prune_orphan(
    app: &AppContext,
    args: &PruneOrphanArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if !deps.is_macos {
        writeln!(deps.stdout, "prune-orphan is only meaningful on macOS.")?;
        return Ok(());
    }

    let (login_store, _) = (deps.open_keyring)(&app.config, Some(false))
        .map_err(|e| CliError::context("open login keychain", e))?;

    let all_keys = app
        .runtime
        .block_on(login_store.all_keys())
        .map_err(|e| CliError::context("list login keychain", e))?;

    let stash_present = all_keys.iter().any(|k| k == "com.nokey.biometrics");
    if !stash_present {
        writeln!(deps.stdout, "No orphan Touch ID stash detected.")?;
        return Ok(());
    }

    if let Some(keychain_file) =
        (deps.dedicated_keychain_path)(&effective_keychain_name(&app.config))
        && (deps.file_exists)(&keychain_file)
    {
        writeln!(
            deps.stdout,
            "Touch ID stash present and dedicated keychain ({}) still exists — no action needed.",
            keychain_file.display()
        )?;
        return Ok(());
    }

    if args.dry_run {
        writeln!(
            deps.stdout,
            "Dry-run: would delete orphan stash (nokey:com.nokey.biometrics) from login keychain."
        )?;
        return Ok(());
    }

    (deps.delete_orphan_stash)().map_err(|e| CliError::context("delete orphan stash", e))?;
    writeln!(
        deps.stdout,
        "Deleted orphan Touch ID stash from login keychain."
    )?;
    Ok(())
}
