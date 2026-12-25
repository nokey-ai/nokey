use std::path::Path;

use chrono::{TimeDelta, Utc};
use clap::Args;
use nokey_core::audit::FilterOptions;
use nokey_core::config::AuditCopy;
use nokey_core::{config, floor, policy};
use nokey_provider::store::KeyringStore;
use serde::Serialize;

use crate::app::AppContext;
use crate::commands::keychain::keychain_migration_pending;
use crate::commands::version::VERSION;
use crate::gate::policy_approved;
use crate::{CliError, RuntimeDeps};

const CHECK_OK: &str = "OK";
const CHECK_WARN: &str = "WARN";
const CHECK_FAIL: &str = "FAIL";

/// How many days of refused requests `status` counts.
const FLAGGED_DAYS: i64 = 7;

#[derive(Debug, Args)]
#[command(
    long_about = "Display the current state of nokey: PIN authentication, keyring access,\nconfiguration validity, policy rules, and stored secrets count. Problems are\nlisted with a hint for fixing each one.\n\nstatus exits 0 unless --strict is given, in which case it exits non-zero if\nany check fails. Warnings (such as no PIN configured) never fail."
)]
pub struct StatusArgs {
    /// Output as JSON
    #[arg(long)]
    pub json: bool,

    /// Exit non-zero if any check fails
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Serialize)]
struct StatusCheck {
    level: &'static str,
    name: &'static str,
    detail: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hint: String,
}

#[derive(Debug, Default, Serialize)]
struct StatusOutput {
    keyring: String,
    pin: String,
    config: String,
    policy: String,
    policy_rules: usize,
    proxy_rules: usize,
    secrets: isize,
    #[serde(skip_serializing_if = "String::is_empty")]
    remote: String,
    audit_enabled: bool,
    /// Flagged audit entries of the last [`FLAGGED_DAYS`] days. Left out when
    /// auditing is off or the log cannot be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_flagged_7d: Option<usize>,
    /// Where the second copy of each audit entry goes. Left out when there
    /// is none.
    #[serde(skip_serializing_if = "String::is_empty")]
    audit_copy: String,
    auth_method: String,
    config_dir: String,
    ca_present: bool,
    version: String,
    checks: Vec<StatusCheck>,
}

#[derive(Default)]
struct StatusReport {
    out: StatusOutput,
    keyring_err: Option<String>,
    config_err: Option<String>,
    dir_err: Option<String>,
    policy_err: Option<String>,
    strict_err: Option<String>,
    policy_unapproved: bool,
    list_err: Option<String>,
    pin_set: bool,
    pin_err: Option<String>,
    migrate_pending: usize,
    /// Why the flagged count is missing or may be too low.
    audit_problem: Option<String>,
    /// Why the audit copy is not arriving.
    audit_copy_err: Option<String>,
    /// The copy is on in `config.yaml` only, so an edit can turn it off.
    audit_copy_unapproved: bool,
}

fn collect_status(app: &AppContext, deps: &mut RuntimeDeps) -> StatusReport {
    let mut r = StatusReport {
        out: StatusOutput {
            version: VERSION.to_string(),
            ..StatusOutput::default()
        },
        ..StatusReport::default()
    };

    let store_opt: Option<KeyringStore> = match (deps.open_keyring)(&app.config, None) {
        Ok((store, _)) => {
            r.out.keyring = "accessible".to_string();
            r.migrate_pending = keychain_migration_pending(app, &store, deps.is_macos);
            match store.has_pin() {
                Ok(true) => {
                    r.pin_set = true;
                    r.out.pin = "configured".to_string();
                }
                Ok(false) => {
                    r.out.pin = "not configured".to_string();
                }
                Err(err) => {
                    r.out.pin = format!("unknown: {err}");
                    r.pin_err = Some(err.to_string());
                }
            }
            Some(store)
        }
        Err(err) => {
            r.out.keyring = format!("error: {err}");
            r.out.pin = "unknown".to_string();
            r.keyring_err = Some(err.to_string());
            None
        }
    };

    // Report what is in force: config.yaml raised to the approved floor. If
    // the floor cannot be read, report the file and say so.
    let cfg = match &store_opt {
        Some(store) => match app.secured_config(store, deps) {
            Ok(cfg) => cfg,
            Err(err) => {
                let _ = writeln!(deps.stderr, "Warning: {err}");
                app.config.clone()
            }
        },
        None => app.config.clone(),
    };
    r.out.remote = match cfg.remote.as_ref().map(|block| block.resolve()) {
        None => String::new(),
        Some(Ok(dest)) => dest.to_string(),
        Some(Err(err)) => format!("error: {err}"),
    };
    r.out.audit_enabled = cfg.audit.enabled;
    if cfg.audit.enabled && cfg.audit.copy != AuditCopy::None {
        r.out.audit_copy = cfg.audit.copy.as_str().to_string();
        r.audit_copy_err = deps
            .audit_ctx
            .check_copy(cfg.audit.copy)
            .err()
            .map(|e| e.to_string());
        // A floor that cannot be read was warned about above.
        r.audit_copy_unapproved = store_opt
            .as_ref()
            .and_then(|store| floor::effective(store).ok())
            .is_some_and(|floor| floor.audit_copy != cfg.audit.copy);
    }
    r.out.auth_method = if !cfg.auth.default_method.is_empty() {
        cfg.auth.default_method.clone()
    } else if cfg.require_auth || r.pin_set {
        "pin".to_string()
    } else {
        "none".to_string()
    };

    match deps.resolve_config_dir() {
        Ok(config_dir) => {
            match config::load_strict_from_dir(&config_dir) {
                Ok(_) => r.out.config = "valid".to_string(),
                Err(err) => {
                    r.out.config = format!("error: {err}");
                    r.config_err = Some(err.to_string());
                }
            }

            r.out.config_dir = config_dir.display().to_string();
            if cfg.audit.enabled
                && let Some(store) = &store_opt
            {
                count_flagged(&mut r, store, &config_dir, deps);
            }
            r.out.ca_present = config_dir.join("ca").join("ca-cert.pem").exists();

            match policy::load(&config_dir) {
                Err(err) => {
                    r.out.policy = format!("error: {err}");
                    r.policy_err = Some(err.to_string());
                }
                Ok(None) => {
                    r.out.policy =
                        "no policies.yaml (every secret access asks for approval)".to_string();
                }
                Ok(Some(pol)) => {
                    if let Some(store) = &store_opt
                        && !policy_approved(store, &config_dir)
                    {
                        r.policy_unapproved = true;
                        r.out.policy = "not approved".to_string();
                    } else {
                        r.out.policy = "valid".to_string();
                        r.out.policy_rules = pol.rules.len();
                        if pol.proxy.is_some() {
                            r.out.proxy_rules = pol.proxy_rules().len();
                        }
                        if let Err(err) = policy::load_strict(&config_dir) {
                            r.strict_err = Some(err.to_string());
                        }
                    }
                }
            }
        }
        Err(err) => {
            r.out.config = format!("error: {err}");
            r.config_err = Some(err.to_string());
            r.dir_err = Some(err.to_string());
        }
    }

    if let Some(store) = &store_opt {
        match app.runtime.block_on(store.list()) {
            Ok(keys) => r.out.secrets = keys.len() as isize,
            Err(err) => {
                r.list_err = Some(err.to_string());
                r.out.secrets = -1;
            }
        }
    }

    r
}

/// Counts the recent audit entries that nokey refused.
fn count_flagged(
    r: &mut StatusReport,
    store: &KeyringStore,
    config_dir: &Path,
    deps: &mut RuntimeDeps,
) {
    // Loading creates the audit key when there is none, and status should
    // not write to the keyring just to count an empty log.
    if !config_dir.join("audit.log").exists() {
        r.out.audit_flagged_7d = Some(0);
        return;
    }
    match deps.audit_ctx.load_in(store, config_dir) {
        Ok(log) => {
            let flagged = log.filter(&FilterOptions {
                since: Some(Utc::now() - TimeDelta::days(FLAGGED_DAYS)),
                flagged: true,
                ..FilterOptions::default()
            });
            r.out.audit_flagged_7d = Some(flagged.len());
            if !log.warnings.is_empty() {
                r.audit_problem = Some(format!(
                    "damaged or changed outside nokey, so entries may be missing: {}",
                    log.warnings.join("; ")
                ));
            }
        }
        Err(err) => r.audit_problem = Some(format!("cannot be read: {err}")),
    }
}

fn status_checks(r: &StatusReport) -> Vec<StatusCheck> {
    let mut checks = Vec::new();
    let mut add = |level: &'static str, name: &'static str, detail: String, hint: String| {
        checks.push(StatusCheck {
            level,
            name,
            detail,
            hint,
        });
    };

    let config_path = if r.out.config_dir.is_empty() {
        "config.yaml".to_string()
    } else {
        Path::new(&r.out.config_dir)
            .join("config.yaml")
            .display()
            .to_string()
    };

    if let Some(dir_err) = &r.dir_err {
        add(
            CHECK_FAIL,
            "config dir",
            dir_err.clone(),
            "Make sure $HOME (or %APPDATA% on Windows) is set".to_string(),
        );
    } else if !Path::new(&r.out.config_dir).exists() {
        add(
            CHECK_WARN,
            "config dir",
            format!("{} does not exist", r.out.config_dir),
            "Run 'nokey init' to create a starter config".to_string(),
        );
    } else {
        add(
            CHECK_OK,
            "config dir",
            r.out.config_dir.clone(),
            String::new(),
        );
    }

    if let Some(config_err) = &r.config_err {
        add(
            CHECK_FAIL,
            "config",
            config_err.clone(),
            format!("Fix {config_path}, then run 'nokey config validate'"),
        );
    } else {
        add(CHECK_OK, "config", "valid".to_string(), String::new());
    }

    if let Some(policy_err) = &r.policy_err {
        add(
            CHECK_FAIL,
            "policies.yaml",
            policy_err.clone(),
            "Fix policies.yaml, then run 'nokey config validate'".to_string(),
        );
    } else if let Some(strict_err) = &r.strict_err {
        add(
            CHECK_FAIL,
            "policies.yaml",
            strict_err.clone(),
            "Unknown keys are ignored at runtime; fix the typo, then run 'nokey config validate'"
                .to_string(),
        );
    } else if r.policy_unapproved {
        add(
            CHECK_FAIL,
            "policies.yaml",
            "changed since it was last approved, or never approved, so it is not applied"
                .to_string(),
            "Review it, then run 'nokey policy approve'".to_string(),
        );
    } else if r.dir_err.is_none() {
        add(
            CHECK_OK,
            "policies.yaml",
            r.out.policy.clone(),
            String::new(),
        );
    }

    if let Some(keyring_err) = &r.keyring_err {
        add(
            CHECK_FAIL,
            "keyring",
            keyring_err.clone(),
            "Check --backend / NOKEY_BACKEND and default_backend in config.yaml".to_string(),
        );
    } else if let Some(list_err) = &r.list_err {
        add(
            CHECK_FAIL,
            "keyring",
            format!("cannot list secrets: {list_err}"),
            if r.out.remote.is_empty() {
                "Unlock the keyring or check its access settings".to_string()
            } else {
                "Check the server and the remote: block in config.yaml".to_string()
            },
        );
    } else {
        add(
            CHECK_OK,
            "keyring",
            format!("accessible ({} secrets)", r.out.secrets),
            String::new(),
        );
    }

    if r.keyring_err.is_none() {
        if let Some(pin_err) = &r.pin_err {
            add(
                CHECK_FAIL,
                "PIN",
                pin_err.clone(),
                "Commands that ask for a stored PIN fail until nokey can read it".to_string(),
            );
        } else if r.pin_set {
            add(CHECK_OK, "PIN", "configured".to_string(), String::new());
        } else {
            add(
                CHECK_WARN,
                "PIN",
                "not configured; anything that can run nokey can read secrets".to_string(),
                "Run 'nokey auth setup' to require a PIN".to_string(),
            );
        }
    }

    if r.migrate_pending > 0 {
        add(
            CHECK_WARN,
            "keychain",
            format!(
                "{} secret(s) not yet trusted for this build; macOS may prompt for each",
                r.migrate_pending
            ),
            "Run 'nokey keychain migrate', or 'nokey keychain to-dedicated' to move to a dedicated keychain".to_string(),
        );
    }

    if let Some(problem) = &r.audit_problem {
        add(
            CHECK_WARN,
            "audit log",
            problem.clone(),
            "Run 'nokey audit list' to see what can still be read".to_string(),
        );
    } else if r.out.audit_enabled {
        add(CHECK_OK, "audit log", "enabled".to_string(), String::new());
    } else {
        add(
            CHECK_WARN,
            "audit log",
            "disabled".to_string(),
            format!("Set audit.enabled: true in {config_path}"),
        );
    }

    if let Some(err) = &r.audit_copy_err {
        add(
            CHECK_WARN,
            "audit copy",
            format!("{} is not taking entries: {err}", r.out.audit_copy),
            "Check that journald or syslogd is running; entries still go to the audit log"
                .to_string(),
        );
    } else if r.audit_copy_unapproved {
        add(
            CHECK_WARN,
            "audit copy",
            format!(
                "{}, but not approved: an edit to config.yaml can turn it off",
                r.out.audit_copy
            ),
            "Run 'nokey config approve' in a terminal".to_string(),
        );
    } else if !r.out.audit_copy.is_empty() {
        add(
            CHECK_OK,
            "audit copy",
            r.out.audit_copy.clone(),
            String::new(),
        );
    }

    checks
}

pub fn run(app: &AppContext, args: &StatusArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let mut r = collect_status(app, deps);
    let checks = status_checks(&r);
    r.out.checks = checks;
    let out = r.out;

    let failed = out.checks.iter().filter(|c| c.level == CHECK_FAIL).count();
    let strict_err = || -> Result<(), CliError> {
        if args.strict && failed > 0 {
            Err(CliError::Message(format!("{failed} check(s) failed")))
        } else {
            Ok(())
        }
    };

    if args.json {
        let data = serde_json::to_string_pretty(&out)?;
        writeln!(deps.stdout, "{data}")?;
        return strict_err();
    }

    writeln!(deps.stdout, "nokey status:")?;
    writeln!(deps.stdout, "  Version:             {}", out.version)?;
    writeln!(deps.stdout, "  Keyring backend:     {}", out.keyring)?;
    if !out.remote.is_empty() {
        writeln!(deps.stdout, "  Remote server:       {}", out.remote)?;
    }
    writeln!(deps.stdout, "  PIN authentication:  {}", out.pin)?;
    writeln!(deps.stdout, "  Auth method:         {}", out.auth_method)?;
    writeln!(deps.stdout, "  Config:              {}", out.config)?;
    writeln!(deps.stdout, "  Config dir:          {}", out.config_dir)?;
    if out.policy == "valid" {
        writeln!(
            deps.stdout,
            "  Policy:              valid ({} rules, {} proxy rules)",
            out.policy_rules, out.proxy_rules
        )?;
    } else {
        writeln!(deps.stdout, "  Policy:              {}", out.policy)?;
    }
    writeln!(
        deps.stdout,
        "  Audit logging:       {}",
        if out.audit_enabled {
            "enabled"
        } else {
            "disabled"
        }
    )?;
    if let Some(flagged) = out.audit_flagged_7d {
        writeln!(
            deps.stdout,
            "  Refused requests:    {flagged} in the last {FLAGGED_DAYS} days{}",
            if flagged > 0 {
                " (see 'nokey audit list --flagged --since 7d')"
            } else {
                ""
            }
        )?;
    }
    if !out.audit_copy.is_empty() {
        writeln!(deps.stdout, "  Audit copy:          {}", out.audit_copy)?;
    }
    writeln!(
        deps.stdout,
        "  Proxy CA:            {}",
        if out.ca_present {
            "present"
        } else {
            "not created yet (created on first 'nokey proxy start')"
        }
    )?;
    if out.secrets >= 0 {
        writeln!(deps.stdout, "  Secrets stored:      {}", out.secrets)?;
    } else {
        writeln!(deps.stderr, "  Secrets stored:      error")?;
    }

    let mut problems = false;
    for c in &out.checks {
        if c.level == CHECK_OK {
            continue;
        }
        if !problems {
            writeln!(deps.stdout, "\nProblems:")?;
            problems = true;
        }
        writeln!(
            deps.stdout,
            "  [{:<4}] {:<14} {}",
            c.level, c.name, c.detail
        )?;
        if !c.hint.is_empty() {
            writeln!(deps.stdout, "         {:<14} -> {}", "", c.hint)?;
        }
    }

    strict_err()
}
