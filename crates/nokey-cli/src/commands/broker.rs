//! `nokey broker`: gathers what the broker needs while a person is present.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::Utc;
use clap::Args;
use nokey_agent::broker::{self, AgentSetup, Broker, Setup};
use nokey_agent::socket;
use nokey_core::agent::deny;
use nokey_core::agent::{Agent, Attestation, check_secret};
use nokey_core::approval::{self, Approval};
use nokey_core::audit::{AgentLog, MAX_AGENT_ENTRIES};
use nokey_core::config::AuditConfig;
use nokey_core::policy;
use nokey_provider::store::KeyringStore;
use nokey_proxy::{CaKeyStore, ProxyError, load_or_create_ca};
use zeroize::Zeroizing;

use crate::app::{AppContext, AuditEvent};
use crate::commands::agent::require_pin;
use crate::gate::confirm_human;
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    long_about = "Serve the agents enrolled in the approved policies.yaml. The broker holds their\nsecrets in memory and puts them into the requests each agent may make.\n\nIt needs your PIN to start and stops after 7 days. After you approve another\npolicy or change a secret an agent uses, start it again: until then it denies\nthe agents concerned.\n\nLinux only. See 'nokey agent --help' for how to set up an agent."
)]
pub struct BrokerArgs {
    /// Parent of the directories of agents with an account of their own
    #[arg(long, value_name = "DIR", default_value = socket::DEFAULT_UNIX_DIR)]
    pub unix_dir: PathBuf,
}

pub fn run(app: &AppContext, args: &BrokerArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    run_with_shutdown(app, args, deps, None)
}

/// Keeps the key of an agent's CA in the keyring.
struct AgentCaKey<'a> {
    store: &'a KeyringStore,
    key: String,
}

impl CaKeyStore for AgentCaKey<'_> {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        match self.store.get_internal(&self.key) {
            Ok(key) => Ok(Some(Zeroizing::new(key))),
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(ProxyError::KeyStore(err.to_string())),
        }
    }

    fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError> {
        self.store
            .set_internal(&self.key, key_pem)
            .map_err(|err| ProxyError::KeyStore(err.to_string()))
    }
}

pub fn run_with_shutdown(
    app: &AppContext,
    args: &BrokerArgs,
    deps: &mut RuntimeDeps,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), CliError> {
    let config_dir = deps.resolve_config_dir()?;
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    require_pin(&store)?;
    let audit = app.secured_config(&store, deps)?.audit;
    if !audit.enabled {
        return Err(CliError::Message(
            "the broker records every access of an agent, so it needs 'audit.enabled: true' in config.yaml".to_string(),
        ));
    }

    let Approval::Approved(approved) = approval::load(&store)? else {
        return Err(no_agents());
    };
    let agents = match policy::load_approved(&config_dir, &approved.digest)? {
        Some(policy) => policy.agents()?,
        None => Vec::new(),
    };
    if agents.is_empty() {
        return Err(no_agents());
    }

    let agents_dir = deny::agents_dir(&config_dir);
    let state_dir = config_dir.join("agent-state");
    socket::private_dir(&agents_dir)?;
    socket::private_dir(&state_dir)?;
    let _lock = lock(&state_dir)?;
    // Before any secret is read: from here on a change to one is noticed.
    let stale_from = deny::stale_len(&config_dir)
        .map_err(|e| CliError::context("failed to read the changed secrets", e))?;
    let mut dirs = Vec::new();
    for agent in &agents {
        dirs.push(match agent.attest {
            Attestation::Key { .. } => socket::mount_dir(&agents_dir, &agent.id)?,
            Attestation::Unix { uid } => {
                socket::check_uid(uid)?;
                socket::account_dir(&args.unix_dir, &agent.id)?
            }
        });
    }

    let revoked = deny::load_revoked(&config_dir)
        .map_err(|e| CliError::context("failed to read the revoked agents", e))?;
    writeln!(
        deps.stderr,
        "Policy approved at {}.\n",
        approved.approved_at
    )?;
    for agent in &agents {
        let summary = agent.summary(deny::is_revoked(&revoked, agent), Utc::now());
        writeln!(deps.stderr, "{summary}")?;
    }
    let stored = app.runtime.block_on(store.list())?;
    let names: BTreeSet<String> = agents.iter().flat_map(Agent::secrets).collect();
    for name in names.iter().filter(|name| !stored.contains(name)) {
        writeln!(
            deps.stderr,
            "Warning: {name} is not stored, so the agents that use it are denied"
        )?;
    }

    let ids: Vec<&str> = agents.iter().map(|a| a.id.as_str()).collect();
    let names: Vec<String> = names.into_iter().collect();
    let reason = format!(
        "start the broker, which lets the agents {} use {} without asking",
        ids.join(", "),
        names.join(", ")
    );
    confirm_human(&store, &reason, false, deps)
        .map_err(|e| app.refused(&store, "broker:start", "broker", &names, e, deps))?;
    broker::harden()?;

    let mut setups = Vec::new();
    for (agent, dir) in agents.into_iter().zip(dirs) {
        let setup = prepare(app, &store, &state_dir, &audit, agent, dir)?;
        if let Some(why) = &setup.unavailable {
            writeln!(deps.stderr, "Warning: {} is denied: {why}", setup.agent.id)?;
        }
        setups.push(setup);
    }
    let setup = Setup {
        install_id: install_id(&state_dir)?,
        digest: approved.digest,
        stale_from,
        tls: None,
        config_dir,
    };
    event(app, &store, "broker:start", &names, deps);

    app.runtime.block_on(async {
        let sockets: Vec<(String, PathBuf)> = setups
            .iter()
            .map(|s| (s.agent.id.clone(), s.dir.clone()))
            .collect();
        let broker = Broker::bind(setup, setups)?;
        writeln!(deps.stdout, "nokey broker serving:")?;
        for (id, dir) in sockets {
            writeln!(deps.stdout, "  {id}: {}", dir.display())?;
        }
        writeln!(
            deps.stdout,
            "It stops after 7 days. Press Ctrl+C to stop it now."
        )?;
        deps.stdout.flush()?;
        broker
            .run(async {
                match shutdown {
                    Some(rx) => {
                        let _ = rx.await;
                    }
                    None => super::proxy::wait_for_shutdown_signal().await,
                }
            })
            .await;
        Ok::<_, CliError>(())
    })?;
    event(app, &store, "broker:stop", &names, deps);
    // The terminal may be gone by now.
    let _ = writeln!(deps.stdout, "nokey broker stopped.");
    Ok(())
}

fn no_agents() -> CliError {
    CliError::Message(
        "the approved policy enrols no agents; see 'nokey agent enroll --help'".to_string(),
    )
}

/// Makes sure that one broker runs at a time: a second one would take over the
/// sockets of the first.
fn lock(state_dir: &Path) -> Result<std::fs::File, CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(state_dir.join("broker.lock"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(CliError::Message(
            "a broker is running already; stop it first".to_string(),
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Reads everything of an agent that is in the keyring. After this the broker
/// never uses the keyring again.
fn prepare(
    app: &AppContext,
    store: &KeyringStore,
    state_dir: &Path,
    audit: &AuditConfig,
    agent: Agent,
    dir: PathBuf,
) -> Result<AgentSetup, CliError> {
    let id = &agent.id;
    let state = state_dir.join(id);
    socket::private_dir(&state)?;

    let mut secrets = BTreeMap::new();
    let mut unavailable = None;
    for name in agent.secrets() {
        match app.runtime.block_on(store.get(&name)) {
            Ok(value) => match check_secret(&value) {
                Ok(()) => {
                    secrets.insert(name, value);
                }
                Err(why) => unavailable = Some(format!("the secret {name} {why}")),
            },
            Err(e) if e.is_not_found() => {
                unavailable = Some(format!("the secret {name} is not stored"));
            }
            Err(e) => {
                return Err(CliError::Message(format!(
                    "failed to get secret {name:?}: {e}"
                )));
            }
        }
    }

    let hosts: Vec<String> = agent.hosts().into_iter().collect();
    let key = AgentCaKey {
        store,
        key: format!("__nokey_agent_ca_{id}__"),
    };
    let ca = load_or_create_ca(&state, &key, &hosts)
        .map_err(|e| CliError::context(&format!("failed to load/create the CA of {id}"), e))?;
    let log = AgentLog::open(store, &state, audit, MAX_AGENT_ENTRIES)
        .map_err(|e| CliError::context(&format!("failed to open the log of {id}"), e))?;
    if let Err(e) = log.prepare() {
        unavailable = Some(format!(
            "its log can't be used ({e}); look into it, then run: nokey agent archive-log {id}"
        ));
    }
    Ok(AgentSetup {
        agent,
        secrets,
        unavailable,
        ca,
        log,
        dir,
    })
}

/// Returns this installation's random ID, and makes it up the first time. It
/// tells the agents of two installations apart in logs and proofs.
fn install_id(state_dir: &Path) -> Result<String, CliError> {
    // Beside the agents' directories, so it must not be a possible agent ID.
    let path = state_dir.join("install.id");
    match std::fs::read_to_string(&path) {
        Ok(id) => {
            let id = id.trim().to_string();
            if id.len() != 32 || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(CliError::Message(format!("{} is damaged", path.display())));
            }
            Ok(id)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = nokey_agent::auth::random_hex::<16>();
            std::fs::write(&path, format!("{id}\n"))?;
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

fn event(
    app: &AppContext,
    store: &KeyringStore,
    op: &str,
    names: &[String],
    deps: &mut RuntimeDeps,
) {
    app.record_audit(
        store,
        AuditEvent {
            op,
            command: "broker",
            auth_method: "presence",
            secret_names: names.to_vec(),
            success: true,
            err_msg: "",
        },
        deps,
    );
}
