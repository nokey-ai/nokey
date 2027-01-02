use std::path::Path;

use chrono::Utc;
use clap::{Args, Subcommand};
use nokey_core::agent::{self, Agent, deny};
use nokey_core::approval::{self, Approval};
use nokey_core::policy::{self, ApprovalMode, Policy};
use nokey_provider::store::KeyringStore;

use crate::app::{AppContext, AuditEvent};
use crate::gate::confirm_human;
use crate::{CliError, RuntimeDeps, diff};

#[derive(Debug, Args)]
#[command(
    long_about = "policies.yaml is a file any program running as you can edit, so nokey\nonly applies a version you have approved. After editing it, run\n'nokey policy approve' in a terminal."
)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommands,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommands {
    /// Approve policies.yaml as it is now
    #[command(
        long_about = "Show policies.yaml and what changed since you last approved it, ask you to\nconfirm with Touch ID, the login password or your PIN, and record its SHA-256\nin the keyring. nokey exec, the proxy and the MCP server then apply it.\nA later edit is not applied until you approve again. Each new or changed\nagent is shown and confirmed separately.\n\nIf policies.yaml has been removed, this approves running without one."
    )]
    Approve,
}

pub fn run(app: &AppContext, args: &PolicyArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match args.command {
        PolicyCommands::Approve => run_approve(app, deps),
    }
}

fn run_approve(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let config_dir = deps.resolve_config_dir()?;
    approve_policy(app, &store, &config_dir, deps)
}

fn approve_policy(
    app: &AppContext,
    store: &KeyringStore,
    config_dir: &Path,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let path = policy::path(config_dir);
    let path_str = path.display().to_string();

    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if approval::load(store)? == Approval::None {
                writeln!(
                    deps.stdout,
                    "No {path_str} and none approved: nothing to approve."
                )?;
                return Ok(());
            }
            confirm_human(store, "approve running with no policies.yaml", false, deps)
                .map_err(|e| app.refused(store, "policy:approve", &path_str, &[], e, deps))?;
            approval::clear(store)?;
            // Only used to show changes, so a leftover copy is harmless.
            let _ = std::fs::remove_file(approval::copy_path(config_dir));
            app.record_audit(
                store,
                AuditEvent {
                    op: "policy:approve",
                    command: &path_str,
                    auth_method: "presence",
                    secret_names: Vec::new(),
                    success: true,
                    err_msg: "no policy",
                },
                deps,
            );
            writeln!(deps.stdout, "Approved running without {path_str}.")?;
            return Ok(());
        }
        Err(e) => {
            return Err(CliError::Message(format!("failed to read {path_str}: {e}")));
        }
    };

    approve_data(app, store, config_dir, &data, || Ok(()), deps)
}

/// Asks the person at the machine to approve `data` as the policy. `save` runs
/// after they agreed and before the approval is recorded.
pub(crate) fn approve_data(
    app: &AppContext,
    store: &KeyringStore,
    config_dir: &Path,
    data: &[u8],
    save: impl FnOnce() -> Result<(), CliError>,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let path_str = policy::path(config_dir).display().to_string();
    let pol = policy::parse_strict(data)?;
    let agents = pol.agents()?;
    let now = Utc::now();
    for agent in &agents {
        agent.check_expiry(now).map_err(CliError::Message)?;
    }
    let digest = policy::digest(data);
    let current = approval::load(store)?;
    if current.digest() == digest {
        // An older release may have approved something since.
        approval::retire_legacy(store)?;
        if approval::load_copy(config_dir, &current).is_none() {
            save_copy(config_dir, data, deps)?;
        }
        writeln!(deps.stdout, "{path_str} is already approved.")?;
        return Ok(());
    }

    check_stored(app, store, &agents)?;

    // parse_strict has refused anything a terminal would hide or reinterpret.
    let text = String::from_utf8_lossy(data);
    write!(deps.stderr, "--- {path_str} ---\n{text}")?;
    if !data.is_empty() && !data.ends_with(b"\n") {
        writeln!(deps.stderr)?;
    }
    writeln!(deps.stderr, "--- sha256 {digest} ---")?;
    write_changes(config_dir, &current, &text, deps)?;

    let old = approval::load_copy(config_dir, &current)
        .and_then(|text| policy::parse_strict(text.as_bytes()).ok());
    // Without a trusted earlier version, every agent counts as new.
    let old_agents = match &old {
        Some(old) => old.agents()?,
        None => Vec::new(),
    };
    let changed = agent::changed(&old_agents, &agents);
    confirm_agents(store, config_dir, &changed, deps)
        .map_err(|e| app.refused(store, "policy:approve", &path_str, &[], e, deps))?;

    // Nothing is left to ask if the agents just confirmed are all that changed.
    let only_agents = old.is_some_and(|mut old| {
        old.agents_section = pol.agents_section.clone();
        old == pol
    });
    if changed.is_empty() || !only_agents {
        // The dialog shows the summary too. The PIN prompt shows only what is above it.
        let summary = summary(&pol, &agents);
        writeln!(deps.stderr, "This policy has {summary}.")?;
        let prefix: String = digest.chars().take(12).collect();
        confirm_human(
            store,
            &format!("approve policies.yaml with {summary} (sha256 {prefix})"),
            false,
            deps,
        )
        .map_err(|e| app.refused(store, "policy:approve", &path_str, &[], e, deps))?;
    }
    check_values(app, store, &changed)?;
    save()?;
    approval::store(store, &digest, Utc::now())?;
    save_copy(config_dir, data, deps)?;
    app.record_audit(
        store,
        AuditEvent {
            op: "policy:approve",
            command: &path_str,
            auth_method: "presence",
            secret_names: Vec::new(),
            success: true,
            err_msg: &digest,
        },
        deps,
    );
    writeln!(deps.stdout, "Approved {path_str}.")?;
    Ok(())
}

/// Asks about each new or changed agent on its own, with what it may do.
fn confirm_agents(
    store: &KeyringStore,
    config_dir: &Path,
    changed: &[&Agent],
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if changed.is_empty() {
        return Ok(());
    }
    let revoked = deny::load_revoked(config_dir)
        .map_err(|e| CliError::context("failed to read the revoked agents", e))?;
    for (i, agent) in changed.iter().enumerate() {
        let revoked = deny::is_revoked(&revoked, agent);
        writeln!(
            deps.stderr,
            "\nNew or changed agent {} of {}:\n\n{}",
            i + 1,
            changed.len(),
            agent.summary(revoked, Utc::now())
        )?;
        let secrets: Vec<String> = agent.secrets().into_iter().collect();
        let hosts: Vec<String> = agent.hosts().into_iter().collect();
        let reason = format!(
            "let the agent {} use {} at {} without asking, until {}",
            agent.id,
            secrets.join(", "),
            hosts.join(", "),
            agent.expires
        );
        confirm_human(store, &reason, false, deps)?;
    }
    Ok(())
}

/// Refuses grants of secrets that are not stored: whoever stored one later
/// would hand it to the agent without knowing.
fn check_stored(app: &AppContext, store: &KeyringStore, agents: &[Agent]) -> Result<(), CliError> {
    if agents.is_empty() {
        return Ok(());
    }
    let stored = app.runtime.block_on(store.list())?;
    for agent in agents {
        if let Some(name) = agent.secrets().iter().find(|name| !stored.contains(name)) {
            return Err(CliError::Message(format!(
                "agent {} may use {name}, which is not stored; store it first with: nokey set {name}",
                agent.id
            )));
        }
    }
    Ok(())
}

/// Refuses grants of secrets so short that an agent could guess them from what
/// gets redacted.
fn check_values(
    app: &AppContext,
    store: &KeyringStore,
    changed: &[&Agent],
) -> Result<(), CliError> {
    for agent in changed {
        for name in agent.secrets() {
            let value = app.runtime.block_on(store.get(&name))?;
            agent::check_secret(&value).map_err(|why| {
                CliError::Message(format!("agent {} may not use {name}: it {why}", agent.id))
            })?;
        }
    }
    Ok(())
}

/// Keeps a copy to compare the next version with. Approval stands without it.
fn save_copy(config_dir: &Path, data: &[u8], deps: &mut RuntimeDeps) -> Result<(), CliError> {
    if let Err(err) = approval::save_copy(config_dir, data) {
        writeln!(
            deps.stderr,
            "Warning: could not save a copy of the approved policy, so the next approval can't show what changed: {err}"
        )?;
    }
    Ok(())
}

/// Shows how the file differs from the last approved one, right above the prompt.
fn write_changes(
    config_dir: &Path,
    current: &Approval,
    text: &str,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    match approval::load_copy(config_dir, current) {
        Some(old) => {
            let changes = diff::render(&old, text);
            if changes.is_empty() {
                writeln!(
                    deps.stderr,
                    "Only line endings changed since you last approved it."
                )?;
            } else {
                write!(
                    deps.stderr,
                    "Changes since you last approved it:\n{changes}"
                )?;
            }
        }
        None if *current == Approval::Superseded => writeln!(
            deps.stderr,
            "This nokey version needs you to approve the policy once more. It can't tell\nwhether the file changed since an older version approved it, so read all of it.\nThen restart any nokey proxy or MCP server that is still running."
        )?,
        None => writeln!(
            deps.stderr,
            "There is no earlier approved version to compare it with."
        )?,
    }
    Ok(())
}

/// Says what a policy allows, in numbers, for the confirmation dialog.
fn summary(pol: &Policy, agents: &[Agent]) -> String {
    let silent = pol
        .rules
        .iter()
        .filter(|r| match r.approval {
            ApprovalMode::Unset => pol.approval == ApprovalMode::Never,
            mode => mode == ApprovalMode::Never,
        })
        .count();
    let count = |n: usize, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    let rules = format!(
        "{} ({silent} never asking you)",
        count(pol.rules.len(), "command rule")
    );
    let proxy = count(pol.proxy_rules().len(), "proxy rule");
    if agents.is_empty() {
        return format!("{rules} and {proxy}");
    }
    let ids: Vec<&str> = agents.iter().map(|a| a.id.as_str()).collect();
    format!(
        "{rules}, {proxy} and {} ({})",
        count(agents.len(), "agent"),
        ids.join(", ")
    )
}
