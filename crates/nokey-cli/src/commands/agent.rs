//! `nokey agent`: enrol agents, stop them, and the part that runs in a sandbox.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Days, Utc};
use clap::{Args, Subcommand};
use nokey_agent::auth::Proof;
use nokey_agent::key::AgentKey;
use nokey_agent::shim::{self, Shim};
use nokey_agent::socket::{self, CA_NAME, SOCKET_NAME};
use nokey_core::agent::deny::{self, Revoked};
use nokey_core::agent::{Agent, Attestation, KeyAlg, MAX_ENROLMENT_DAYS, check_id};
use nokey_core::approval;
use nokey_core::audit::{AgentLog, MAX_AGENT_ENTRIES, agent_log_dir};
use nokey_core::policy;
use nokey_provider::store::KeyringStore;
use serde::Serialize;

use crate::app::{AppContext, AuditEvent};
use crate::commands::policy::approve_data;
use crate::gate::{confirm_human, load_approved_policy};
use crate::{CliError, RuntimeDeps};

/// Where a sandbox is expected to mount its agent's directory.
const MOUNT_POINT: &str = "/run/nokey";

/// Rules for a `policies.yaml` that enrolment creates. Without them, a policy
/// that only lists agents would deny every command its secrets.
const KEEP_ASKING: &str = "# As without a policy: any command may use any secret, and nokey asks you each time.\nrules:\n  - commands: [\"*\"]\n    secrets: [\"*\"]\n    approval: always\n\n";

#[derive(Debug, Args)]
#[command(
    long_about = "An agent is a program in a sandbox of its own, such as a Linux container,\nthat proves who it is and then uses secrets without asking you each time.\nIt never sees their values: 'nokey broker' puts them into its requests to the\nhosts you granted, and records each one in the agent's own log.\n\n  1. In the sandbox:  nokey agent keygen /keys/agent.pem\n  2. On this machine: nokey agent enroll sandbox-claude --key ES256:<thumbprint> \\\n                        --host api.github.com --header 'Authorization: Bearer $GITHUB_TOKEN'\n  3. On this machine: nokey broker\n  4. In the sandbox:  nokey agent proxy --key /keys/agent.pem -- claude"
)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub command: AgentCommands,
}

#[derive(Debug, Subcommand)]
pub enum AgentCommands {
    /// Enrol an agent: add it to policies.yaml and approve that
    Enroll(Box<EnrollArgs>),

    /// List enrolled agents
    List(AgentListArgs),

    /// Stop an agent at once
    #[command(
        long_about = "Stop an agent. A running broker denies it within about 2 seconds and ends its\nrequests in progress. The agent stays revoked, whatever is approved later,\nuntil 'nokey agent unrevoke'."
    )]
    Revoke(AgentIdArgs),

    /// Let a revoked agent work again
    Unrevoke(AgentIdArgs),

    /// Move an agent's log aside, for example because it is full
    ArchiveLog(AgentIdArgs),

    /// In the sandbox: make the agent's key
    #[command(
        long_about = "Make a key for an agent and print what to enrol it with. Run this in the\nsandbox, on a volume that only this sandbox mounts. The key never leaves it."
    )]
    Keygen(KeygenArgs),

    /// In the sandbox: a local proxy that connects to the broker
    #[command(
        long_about = "Run a proxy on this machine's loopback that proves the agent's identity to the\nbroker. Given a command, it runs that with the proxy settings in its\nenvironment and exits with it. Otherwise it prints the settings.\n\nThe proxy URL holds a password made up at each start. In an environment\nvariable it is private to this account; on a command line other accounts can\nread it.\n\nExamples:\n  nokey agent proxy --key /keys/agent.pem -- claude\n  nokey agent proxy --dir /var/lib/nokey/agents/builder -- make release"
    )]
    Proxy(AgentProxyArgs),
}

#[derive(Debug, Args)]
pub struct AgentIdArgs {
    /// Agent ID
    #[arg(value_name = "ID")]
    pub id: String,
}

#[derive(Debug, Args)]
pub struct AgentListArgs {
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
#[command(
    long_about = "Add an agent to policies.yaml and approve the file. Nothing changes unless you\nconfirm. For more than one host, edit policies.yaml and run\n'nokey policy approve'.\n\nExample:\n  nokey agent enroll sandbox-claude --key ES256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs \\\n    --host api.github.com --header 'Authorization: Bearer $GITHUB_TOKEN' \\\n    --method GET --path /repos/acme/app/"
)]
pub struct EnrollArgs {
    /// Agent ID: 1 to 32 characters from a-z, 0-9 and -
    #[arg(value_name = "ID")]
    pub id: String,

    /// Key of an agent in a container, as 'nokey agent keygen' prints it
    #[arg(
        long,
        value_name = "ALG:THUMBPRINT",
        required_unless_present = "unix_user"
    )]
    pub key: Option<String>,

    /// Account of an agent that has one of its own on this machine
    #[arg(long, value_name = "USER", conflicts_with = "key")]
    pub unix_user: Option<String>,

    /// Host the agent may use secrets at
    #[arg(long)]
    pub host: String,

    /// Port of the host
    #[arg(long, default_value_t = 443)]
    pub port: u16,

    /// Header to add, with $NAME for a secret (can be repeated)
    #[arg(long, value_name = "NAME: VALUE", required = true)]
    pub header: Vec<String>,

    /// Method to allow (can be repeated; default: any)
    #[arg(long)]
    pub method: Vec<String>,

    /// Path to allow; one that ends in / allows all below it (can be repeated; default: any)
    #[arg(long)]
    pub path: Vec<String>,

    /// Header of the agent's to pass on, besides Accept, Content-Type and User-Agent
    #[arg(long, value_name = "NAME")]
    pub forward_header: Vec<String>,

    /// Allow the host to be on this machine or a private network
    #[arg(long)]
    pub private_address: bool,

    /// Serve requests that come from a web page
    #[arg(long)]
    pub browser: bool,

    /// Most requests an hour
    #[arg(long, default_value_t = 120)]
    pub requests_per_hour: u32,

    /// Days until the access ends, at most 90
    #[arg(long, default_value_t = 30)]
    pub days: u64,

    /// Who answers for the agent (default: you)
    #[arg(long)]
    pub sponsor: Option<String>,

    /// What the agent is for
    #[arg(long)]
    pub purpose: Option<String>,
}

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// File to write, which must not exist
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Kind of key: ES256 or Ed25519
    #[arg(long, default_value = "ES256")]
    pub alg: String,
}

#[derive(Debug, Args)]
pub struct AgentProxyArgs {
    /// Directory with the broker's socket and CA certificate
    #[arg(long, default_value = MOUNT_POINT)]
    pub dir: PathBuf,

    /// The agent's key; leave it out for an agent with an account of its own
    #[arg(long, value_name = "FILE")]
    pub key: Option<PathBuf>,

    /// Loopback port (default: a free one)
    #[arg(long, default_value_t = 0)]
    pub port: u16,

    /// Command to run with the proxy settings
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub command_and_args: Vec<String>,
}

pub fn run(app: &AppContext, args: &AgentArgs, deps: &mut RuntimeDeps) -> Result<i32, CliError> {
    match &args.command {
        AgentCommands::Enroll(args) => run_enroll(app, args, deps).map(|()| 0),
        AgentCommands::List(args) => run_list(app, args, deps).map(|()| 0),
        AgentCommands::Revoke(args) => run_revoke(app, &args.id, deps).map(|()| 0),
        AgentCommands::Unrevoke(args) => run_unrevoke(app, &args.id, deps).map(|()| 0),
        AgentCommands::ArchiveLog(args) => run_archive(app, &args.id, deps).map(|()| 0),
        AgentCommands::Keygen(args) => run_keygen(args, deps).map(|()| 0),
        AgentCommands::Proxy(args) => run_proxy(app, args, deps),
    }
}

fn open(app: &AppContext, deps: &mut RuntimeDeps) -> Result<KeyringStore, CliError> {
    (deps.open_keyring)(&app.config, None)
        .map(|(store, _)| store)
        .map_err(|e| CliError::context("failed to open keyring", e))
}

/// Enrolled agents act without a person, so the person who allows it must be
/// told from a program that merely runs as them.
pub(crate) fn require_pin(store: &KeyringStore) -> Result<(), CliError> {
    if store.has_pin()? {
        return Ok(());
    }
    Err(CliError::Message(
        "agents need a PIN, so that only you can enrol them; set one with: nokey auth setup"
            .to_string(),
    ))
}

fn run_enroll(app: &AppContext, args: &EnrollArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let attest = attestation(args)?;
    let entry = entry(args, &attest, Utc::now())?;

    let store = open(app, deps)?;
    require_pin(&store)?;
    let config_dir = deps.resolve_config_dir()?;
    let path = policy::path(&config_dir);
    let old = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(CliError::context("failed to read policies.yaml", e)),
    };
    let text = insert(old.as_deref(), &args.id, &entry)?;
    if app.config.default_backend == "file" {
        writeln!(
            deps.stderr,
            "While the broker runs, every program running as you can use this grant without the\npassphrase of your keyring file.\n"
        )?;
    }
    let save = || {
        write_policy(&path, old.as_deref(), &text)
            .map_err(|e| CliError::context("failed to write policies.yaml", e))
    };
    approve_data(app, &store, &config_dir, text.as_bytes(), save, deps)?;

    let id = &args.id;
    writeln!(
        deps.stdout,
        "Enrolled {id}. Start or restart 'nokey broker' to serve it."
    )?;
    match attest {
        Attestation::Key { .. } => {
            let dir = deny::agents_dir(&config_dir).join(id);
            writeln!(
                deps.stdout,
                "\nMount its directory into its container, and into no other:\n  -v {}:{MOUNT_POINT}:ro\n\nThe container must not\n  - share the host's process, network or user session\n  - be privileged\n  - mount your home directory, the container engine's socket or the session bus\nor what runs in it can act as you. nokey can't check this.",
                dir.display()
            )?;
        }
        Attestation::Unix { .. } => {
            let dir = Path::new(socket::DEFAULT_UNIX_DIR).join(id);
            writeln!(
                deps.stdout,
                "\nMake its directory, once:\n  sudo install -d -m 0750 -o \"$USER\" -g <group of the account> {}\n\nThe account must not be able to become you, for example with sudo. nokey can't\ncheck this.",
                dir.display()
            )?;
        }
    }
    Ok(())
}

fn attestation(args: &EnrollArgs) -> Result<Attestation, CliError> {
    if let Some(key) = &args.key {
        return format!("key:{key}").parse().map_err(CliError::Message);
    }
    let user = args.unix_user.as_deref().unwrap_or_default();
    let uid = match user.parse() {
        Ok(uid) => uid,
        Err(_) => {
            let out = std::process::Command::new("id")
                .args(["-u", "--", user])
                .output()
                .map_err(|e| CliError::context("failed to look up the account", e))?;
            let text = String::from_utf8_lossy(&out.stdout);
            match text.trim().parse() {
                Ok(uid) if out.status.success() => uid,
                _ => return Err(CliError::Message(format!("there is no account {user:?}"))),
            }
        }
    };
    socket::check_uid(uid)?;
    Ok(Attestation::Unix { uid })
}

/// A JSON string is also a YAML one.
fn yaml(text: &str) -> String {
    serde_json::to_string(text).expect("a string can be written as JSON")
}

fn yaml_list(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|i| yaml(i)).collect();
    format!("[{}]", items.join(", "))
}

/// Writes the lines of an entry of `agents:`, without indentation.
fn entry(args: &EnrollArgs, attest: &Attestation, now: DateTime<Utc>) -> Result<String, CliError> {
    check_id(&args.id).map_err(CliError::Message)?;
    if args.days == 0 || args.days > MAX_ENROLMENT_DAYS.unsigned_abs() {
        return Err(CliError::Message(format!(
            "--days must be 1 to {MAX_ENROLMENT_DAYS}"
        )));
    }
    let expires = now.date_naive() + Days::new(args.days);
    let user = || std::env::var("USER").unwrap_or_default();
    let sponsor = args.sponsor.clone().unwrap_or_else(user);

    let mut out = format!("- id: {}\n  sponsor: {}\n", args.id, yaml(&sponsor));
    if let Some(purpose) = &args.purpose {
        let _ = writeln!(out, "  purpose: {}", yaml(purpose));
    }
    let _ = match attest {
        Attestation::Key { alg, jkt } => writeln!(
            out,
            "  attest:\n    key: {{ alg: {}, jkt: {} }}",
            alg.as_str(),
            yaml(jkt)
        ),
        Attestation::Unix { uid } => writeln!(out, "  attest:\n    unix: {{ uid: {uid} }}"),
    };
    let _ = writeln!(out, "  expires: {expires}");
    let _ = writeln!(out, "  use:\n    - host: {}", yaml(&args.host));
    if args.port != 443 {
        let _ = writeln!(out, "      port: {}", args.port);
    }
    out.push_str("      headers:\n");
    for header in &args.header {
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| CliError::Message("--header takes 'Name: value'".to_string()))?;
        let _ = writeln!(out, "        {}: {}", yaml(name.trim()), yaml(value.trim()));
    }
    for (key, items) in [
        ("methods", &args.method),
        ("paths", &args.path),
        ("forward_headers", &args.forward_header),
    ] {
        if !items.is_empty() {
            let _ = writeln!(out, "      {key}: {}", yaml_list(items));
        }
    }
    for (key, on) in [
        ("private_address", args.private_address),
        ("browser", args.browser),
    ] {
        if on {
            let _ = writeln!(out, "      {key}: true");
        }
    }
    let _ = writeln!(
        out,
        "  limits:\n    requests_per_hour: {}",
        args.requests_per_hour
    );
    Ok(out)
}

/// Adds `entry` to the text of a policy, keeping everything else as written.
fn insert(old: Option<&str>, id: &str, entry: &str) -> Result<String, CliError> {
    let Some(old) = old else {
        return Ok(format!("{KEEP_ASKING}agents:\n{}", indent(entry, 2)));
    };
    let before = policy::parse_strict(old.as_bytes())?;
    let agents = before.agents()?;
    if agents.iter().any(|a| a.id == id) {
        return Err(CliError::Message(format!(
            "there is an agent {id} already; change it in policies.yaml, then run 'nokey policy approve'"
        )));
    }

    let mut lines: Vec<String> = old.lines().map(ToString::to_string).collect();
    let is_section = |line: &String| {
        line.split('#').next().is_some_and(|code| {
            matches!(code.trim_end(), "agents:" | "agents: []" | "agents: null")
        })
    };
    match lines.iter().position(is_section) {
        Some(at) => {
            let width = lines[at + 1..]
                .iter()
                .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .filter(|l| l.trim_start().starts_with("- ") && !agents.is_empty())
                .map_or(2, |l| l.len() - l.trim_start().len());
            if agents.is_empty() {
                lines[at] = "agents:".to_string();
            }
            lines.insert(at + 1, indent(entry, width).trim_end().to_string());
        }
        None => {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            lines.push("agents:".to_string());
            lines.push(indent(entry, 2).trim_end().to_string());
        }
    }
    let text = lines.join("\n") + "\n";

    // Whatever the file looks like, only this agent may have been added.
    let mut after = policy::parse_strict(text.as_bytes())?;
    let mut others = after.agents()?;
    others.retain(|a| a.id != id);
    after.agents_section = before.agents_section.clone();
    if others != agents || after != before {
        return Err(CliError::Message(format!(
            "can't tell where agents go in policies.yaml; add this under 'agents:' by hand, then run 'nokey policy approve':\n\n{}",
            indent(entry, 2)
        )));
    }
    Ok(text)
}

fn indent(text: &str, width: usize) -> String {
    text.lines()
        .map(|line| format!("{:width$}{line}\n", ""))
        .collect()
}

/// Replaces `policies.yaml` in one step, unless it changed in the meantime.
fn write_policy(path: &Path, old: Option<&str>, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    // Keep a link, for example into a repository of settings.
    let path = match old {
        Some(_) => path.canonicalize()?,
        None => path.to_path_buf(),
    };
    let now = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if now.as_deref() != old {
        return Err(std::io::Error::other("it was changed in the meantime"));
    }
    let tmp = path.with_extension(format!("yaml.{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        if let Ok(meta) = std::fs::metadata(&path) {
            file.set_permissions(std::fs::Permissions::from_mode(
                meta.permissions().mode() & 0o777,
            ))?;
        }
        file.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// An agent as `nokey agent list --json` shows it.
#[derive(Serialize)]
struct Listed<'a> {
    #[serde(flatten)]
    agent: &'a Agent,
    revoked: bool,
    expired: bool,
    last_use: Option<DateTime<Utc>>,
}

fn run_list(
    app: &AppContext,
    args: &AgentListArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let store = open(app, deps)?;
    let config_dir = deps.resolve_config_dir()?;
    let agents = approval::agents(&config_dir, &approval::load(&store)?)?;
    if let Err(e) = load_approved_policy(&store, &config_dir) {
        writeln!(
            deps.stderr,
            "Warning: these are the agents last approved, and none is served: {e}"
        )?;
    }
    let revoked = deny::load_revoked(&config_dir)
        .map_err(|e| CliError::context("failed to read the revoked agents", e))?;
    let now = Utc::now();
    let mut listed = Vec::new();
    for agent in &agents {
        listed.push(Listed {
            revoked: deny::is_revoked(&revoked, agent),
            expired: agent.expired(now),
            last_use: last_use(app, &store, &config_dir, &agent.id, deps)?,
            agent,
        });
    }
    if args.json {
        writeln!(deps.stdout, "{}", serde_json::to_string_pretty(&listed)?)?;
        return Ok(());
    }
    if listed.is_empty() {
        writeln!(deps.stdout, "No agents enrolled")?;
        return Ok(());
    }
    for item in &listed {
        write!(deps.stdout, "{}", item.agent.summary(item.revoked, now))?;
        let used = item.last_use.map_or("never".to_string(), |at| {
            at.format("%Y-%m-%d %H:%M UTC").to_string()
        });
        writeln!(deps.stdout, "  Last use: {used}\n")?;
    }
    Ok(())
}

/// Returns when the agent was last served, as far as its log tells.
fn last_use(
    app: &AppContext,
    store: &KeyringStore,
    config_dir: &Path,
    id: &str,
    deps: &mut RuntimeDeps,
) -> Result<Option<DateTime<Utc>>, CliError> {
    let dir = agent_log_dir(config_dir, id);
    if !dir.is_dir() {
        return Ok(None);
    }
    let log = AgentLog::open(store, &dir, &app.config.audit, MAX_AGENT_ENTRIES)?;
    let log = match log.load() {
        Ok(log) => log,
        Err(e) => {
            writeln!(deps.stderr, "WARNING: log of {id}: {e}")?;
            return Ok(None);
        }
    };
    for warning in &log.warnings {
        writeln!(deps.stderr, "WARNING: log of {id}: {warning}")?;
    }
    Ok(log
        .entries
        .iter()
        .rev()
        .find(|e| e.success)
        .map(|e| e.timestamp))
}

fn run_revoke(app: &AppContext, id: &str, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    check_id(id).map_err(CliError::Message)?;
    let config_dir = deps.resolve_config_dir()?;
    // This needs no keyring, so that it works even when that is locked. The
    // files may have been edited, but a wrong identity here only denies more.
    let attest = [approval::copy_path(&config_dir), policy::path(&config_dir)]
        .iter()
        .filter_map(|path| std::fs::read(path).ok())
        .filter_map(|data| policy::parse(&data).ok()?.agents().ok())
        .flatten()
        .find(|agent| agent.id == id)
        .map(|agent| agent.attest);
    if attest.is_none() {
        writeln!(
            deps.stderr,
            "Warning: no agent {id} is enrolled; the ID is revoked all the same"
        )?;
    }
    let entry = Revoked {
        id: id.to_string(),
        attest,
    };
    deny::revoke(&config_dir, entry)
        .map_err(|e| CliError::context(&format!("failed to revoke {id}"), e))?;
    writeln!(
        deps.stdout,
        "Revoked {id}. A running broker stops serving it within about 2 seconds.\nTo end this access for certain, rotate the secret at the service that issued it."
    )?;
    deps.stdout.flush()?;
    match open(app, deps) {
        Ok(store) => record(app, &store, "agent:revoke", id, deps),
        Err(e) => writeln!(deps.stderr, "Warning: failed to record audit entry: {e}")?,
    }
    Ok(())
}

fn record(app: &AppContext, store: &KeyringStore, op: &str, id: &str, deps: &mut RuntimeDeps) {
    app.record_audit(
        store,
        AuditEvent {
            op,
            command: id,
            auth_method: if op == "agent:revoke" {
                "none"
            } else {
                "presence"
            },
            secret_names: Vec::new(),
            success: true,
            err_msg: "",
        },
        deps,
    );
}

fn run_unrevoke(app: &AppContext, id: &str, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let store = open(app, deps)?;
    let config_dir = deps.resolve_config_dir()?;
    let agents = match load_approved_policy(&store, &config_dir)? {
        Some(policy) => policy.agents()?,
        None => Vec::new(),
    };
    let agent = agents
        .iter()
        .find(|a| a.id == id)
        .ok_or_else(|| CliError::Message(format!("no agent {id} is enrolled")))?;
    let revoked = deny::load_revoked(&config_dir)
        .map_err(|e| CliError::context("failed to read the revoked agents", e))?;
    if !deny::is_revoked(&revoked, agent) {
        writeln!(deps.stdout, "{id} is not revoked.")?;
        return Ok(());
    }
    require_pin(&store)?;
    writeln!(deps.stderr, "{}", agent.summary(true, Utc::now()))?;
    let secrets: Vec<String> = agent.secrets().into_iter().collect();
    let reason = format!(
        "let the agent {id} use {} again without asking",
        secrets.join(", ")
    );
    confirm_human(&store, &reason, false, deps)
        .map_err(|e| app.refused(&store, "agent:unrevoke", id, &secrets, e, deps))?;
    deny::unrevoke(&config_dir, agent)
        .map_err(|e| CliError::context(&format!("failed to unrevoke {id}"), e))?;
    record(app, &store, "agent:unrevoke", id, deps);
    writeln!(deps.stdout, "{id} is no longer revoked.")?;
    Ok(())
}

fn run_archive(app: &AppContext, id: &str, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    check_id(id).map_err(CliError::Message)?;
    let store = open(app, deps)?;
    let dir = agent_log_dir(&deps.resolve_config_dir()?, id);
    if !dir.is_dir() {
        return Err(CliError::Message(format!(
            "there is no log of an agent {id}"
        )));
    }
    let reason = format!("archive the log of the agent {id}, which starts an empty one");
    confirm_human(&store, &reason, false, deps)
        .map_err(|e| app.refused(&store, "agent:archive_log", id, &[], e, deps))?;
    let log = AgentLog::open(&store, &dir, &app.config.audit, MAX_AGENT_ENTRIES)?;
    let dest = log.archive()?;
    record(app, &store, "agent:archive_log", id, deps);
    writeln!(deps.stdout, "Moved the log of {id} to {}", dest.display())?;
    Ok(())
}

fn run_keygen(args: &KeygenArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let alg: KeyAlg = args.alg.parse().map_err(CliError::Message)?;
    let key = AgentKey::generate(alg, &args.file)?;
    writeln!(
        deps.stderr,
        "Wrote {}. Enrol the agent on your machine with:\n  nokey agent enroll <id> --host <host> --header <header> --key",
        args.file.display()
    )?;
    writeln!(deps.stdout, "{}:{}", alg.as_str(), key.thumbprint())?;
    Ok(())
}

fn run_proxy(
    app: &AppContext,
    args: &AgentProxyArgs,
    deps: &mut RuntimeDeps,
) -> Result<i32, CliError> {
    let proof = match &args.key {
        Some(path) => Proof::Key(Box::new(AgentKey::load(path)?)),
        None => Proof::Unix,
    };
    let ca = args.dir.join(CA_NAME);
    app.runtime.block_on(async {
        let shim = Shim::bind(args.dir.join(SOCKET_NAME), proof, args.port).await?;
        shim.check().await?;
        let env = environment(&shim.url(), &ca.display().to_string());
        if let Some((program, rest)) = args.command_and_args.split_first() {
            let mut command = std::process::Command::new(program);
            command.args(rest).envs(env);
            return Ok(shim::run_with(shim, command).await?);
        }
        writeln!(
            deps.stdout,
            "# This holds the proxy's password for this run. Keep it out of command lines."
        )?;
        for (name, value) in env {
            writeln!(deps.stdout, "export {name}='{value}'")?;
        }
        deps.stdout.flush()?;
        tokio::select! {
            () = shim.run() => {}
            () = super::proxy::wait_for_shutdown_signal() => {}
        }
        Ok(0)
    })
}

/// Settings that make common clients use the proxy and trust the agent's CA.
fn environment(url: &str, ca: &str) -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("https_proxy", url.to_string()),
        ("HTTPS_PROXY", url.to_string()),
        ("no_proxy", String::new()),
        ("NO_PROXY", String::new()),
        ("NODE_USE_ENV_PROXY", "1".to_string()),
    ];
    for name in [
        "NODE_EXTRA_CA_CERTS",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
    ] {
        env.push((name, ca.to_string()));
    }
    env
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;
    use nokey_core::policy::Invocation;

    use super::*;
    use crate::app::{Cli, Commands};

    const KEY: &str = "ES256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    fn args(more: &[&str]) -> EnrollArgs {
        let base = [
            "nokey",
            "agent",
            "enroll",
            "one",
            "--key",
            KEY,
            "--host",
            "a.example",
            "--header",
            "X-Key: $K",
            "--sponsor",
            "alice \"al\"",
        ];
        let cli = Cli::try_parse_from(base.iter().chain(more)).unwrap();
        match cli.command {
            Some(Commands::Agent(AgentArgs {
                command: AgentCommands::Enroll(args),
            })) => *args,
            other => panic!("{other:?}"),
        }
    }

    fn lines(more: &[&str]) -> String {
        let args = args(more);
        entry(&args, &attestation(&args).unwrap(), Utc::now()).unwrap()
    }

    fn agents(text: &str) -> Vec<Agent> {
        policy::parse_strict(text.as_bytes())
            .unwrap()
            .agents()
            .unwrap()
    }

    #[test]
    fn an_entry_says_what_the_flags_say() {
        let more = [
            "--port",
            "8443",
            "--method",
            "GET",
            "--path",
            "/x/",
            "--purpose",
            "a: #b",
            "--private-address",
            "--forward-header",
            "X-Api-Version",
            "--days",
            "90",
        ];
        let text = insert(None, "one", &lines(&more)).unwrap();
        let agent = &agents(&text)[0];
        assert_eq!(agent.sponsor, "alice \"al\"");
        assert_eq!(agent.purpose, "a: #b");
        let grant = &agent.grants[0];
        assert_eq!(
            (grant.port, grant.private_address, grant.browser),
            (8443, true, false)
        );
        assert_eq!(grant.methods.as_deref(), Some(&["GET".to_string()][..]));
        assert_eq!(grant.forward_headers, ["X-Api-Version"]);
        agent.check_expiry(Utc::now()).unwrap();
    }

    #[test]
    fn a_new_policy_keeps_asking_for_every_command() {
        let pol =
            policy::parse_strict(insert(None, "one", &lines(&[])).unwrap().as_bytes()).unwrap();
        for command in ["gh", "/opt/tools/x", "./run me"] {
            let call = Invocation::new(command, &[], "/");
            pol.check(&call, &["ANY_SECRET".into()]).unwrap();
            assert!(
                pol.requires_approval(&call, &["ANY_SECRET".into()]),
                "{command}"
            );
        }
    }

    #[test]
    fn the_rest_of_the_file_stays_as_it_was() {
        let other = lines(&[])
            .replace("id: one", "id: two")
            .replace("NzbL", "NzbM");
        let rules = "# mine\nrules:\n  - commands: [gh]\n    secrets: [A]";
        for (old, count) in [
            (rules.to_string(), 1),
            (format!("agents: []  # none\n{rules}\n"), 1),
            (format!("agents:\n{rules}\n"), 1),
            (format!("agents:\n{}{rules}\n", indent(&other, 0)), 2),
            (
                format!("{rules}\nagents:\n\n  # two\n{}", indent(&other, 4)),
                2,
            ),
        ] {
            let text = insert(Some(&old), "one", &lines(&[])).unwrap();
            assert!(text.contains(rules), "{text}");
            let agents = agents(&text);
            assert_eq!(agents.len(), count, "{text}");
            assert!(agents.iter().any(|a| a.id == "one"));
        }
        let old = format!("agents: [{{ {} }}]\n", "id: x");
        assert!(insert(Some(&old), "one", &lines(&[])).is_err());
    }

    #[test]
    fn an_id_is_enrolled_once_and_days_are_limited() {
        let text = insert(None, "one", &lines(&[])).unwrap();
        let err = insert(Some(&text), "one", &lines(&[]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("already"), "{err}");
        let args = args(&["--days", "91"]);
        assert!(entry(&args, &attestation(&args).unwrap(), Utc::now()).is_err());
    }

    #[test]
    fn a_policy_changed_in_the_meantime_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policies.yaml");
        write_policy(&path, None, "a").unwrap();
        assert!(write_policy(&path, None, "b").is_err());
        assert!(write_policy(&path, Some("x"), "b").is_err());
        write_policy(&path, Some("a"), "b").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "b");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
