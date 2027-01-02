use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use nokey_core::audit::{AuditContext, AuditEntry};
use nokey_core::config::Config;
use nokey_core::policy::{self, ProxyRule};
use nokey_provider::store::KeyringStore;
use nokey_proxy::{
    CaKeyStore, PROXY_CA_KEY, ProxyCa, ProxyError, ProxyServer, collect_secret_names,
    load_or_create_ca, rule_hosts, validate_listen_addr,
};
use zeroize::Zeroizing;

use crate::app::AppContext;
use crate::commands::version::go_os;
use crate::gate::{approved_policy_digest, confirm_human, load_approved_policy};
use crate::{CliError, RuntimeDeps};

#[derive(Debug, Args)]
#[command(
    about = "HTTP/HTTPS intercept proxy for secret injection into API requests",
    long_about = "Run a local proxy that intercepts outbound HTTP/HTTPS requests and\ninjects secrets into request headers based on rules in policies.yaml.\n\nAI agents point their HTTP client at the proxy and never handle\ncredentials directly. HTTPS interception uses a local CA certificate.\n\nSubcommands:\n  start    - Start the proxy (foreground)\n  init-ca  - Generate the CA certificate\n  trust-ca - Print CA trust instructions"
)]
pub struct ProxyArgs {
    #[command(subcommand)]
    pub command: ProxyCommands,
}

#[derive(Debug, Subcommand)]
pub enum ProxyCommands {
    /// Start the proxy server (foreground)
    #[command(
        long_about = "Start the local HTTP/HTTPS proxy server. The proxy injects secrets into\nrequest headers based on proxy rules defined in ~/.config/nokey/policies.yaml.\n\nSecrets are held in memory. While it runs, the proxy picks up a newly approved\npolicies.yaml within seconds and reads the secrets again every minute. A\npolicies.yaml that is not approved or cannot be read changes nothing. While\nthe keyring is locked, the proxy keeps what it has and does not prompt. It\nlistens on localhost only.\n\nExample policies.yaml proxy section:\n  proxy:\n    rules:\n      - hosts: [\"api.openai.com\"]\n        headers:\n          Authorization: \"Bearer $OPENAI_API_KEY\"\n      - hosts: [\"*.example.com\"]\n        headers:\n          x-api-key: \"$EXAMPLE_API_KEY\"\n        approval: never\n      - hosts: [\"api.github.com\"]\n        headers:\n          Authorization: \"token $GITHUB_TOKEN\"\n        methods: [GET]\n        paths: [\"/repos/**\"]\n\nA rule with methods or paths injects only for those requests. Any other\nrequest to its hosts is refused."
    )]
    Start(ProxyStartArgs),

    /// Generate the local proxy CA certificate
    #[command(
        name = "init-ca",
        long_about = "Create a local CA certificate used for HTTPS interception (MITM).\nThe certificate is stored in ~/.config/nokey/ca/ and its key in the keyring.\n\nThe CA can sign only for the hosts of the proxy rules in the approved\npolicies.yaml, so add those first. If a CA that covers them already exists,\nthis command prints its path without regenerating."
    )]
    InitCa,

    /// Print instructions to trust the proxy CA
    #[command(
        name = "trust-ca",
        long_about = "Print how to make the commands that use the proxy trust its CA, through\ntheir environment. --system adds the commands for the system trust store,\nwhich is not recommended: every program on the machine would then accept\nthe CA, and nokey replaces it when the proxy hosts change and every 90 days."
    )]
    TrustCa(ProxyTrustCaArgs),
}

#[derive(Debug, Args)]
pub struct ProxyStartArgs {
    /// Loopback address to listen on (default: random port on localhost)
    #[arg(long, default_value = "127.0.0.1:0", value_name = "ADDR")]
    pub addr: String,
}

#[derive(Debug, Args)]
pub struct ProxyTrustCaArgs {
    /// Also print the commands for the system trust store (not recommended)
    #[arg(long)]
    pub system: bool,
}

/// How often a running proxy looks for changes.
#[derive(Debug, Clone, Copy)]
pub struct ReloadEvery {
    /// How often it checks whether `policies.yaml` changed.
    pub policy: Duration,
    /// How often it reads the secrets again, whether or not the policy changed.
    pub secrets: Duration,
}

impl Default for ReloadEvery {
    fn default() -> Self {
        Self {
            policy: Duration::from_secs(2),
            secrets: Duration::from_secs(60),
        }
    }
}

/// Warning of a running proxy whose keyring got locked.
const KEYRING_LOCKED: &str = "the keyring is locked; still using the last approved rules and the secrets read before, until it is unlocked";

/// Adapts [`KeyringStore`] internal entries for [`CaKeyStore`], keeping the proxy
/// CA private key in `__nokey_proxy_ca_key__` (invisible to `nokey list`).
pub struct StoreCaKeyStore<'a>(pub &'a KeyringStore);

impl CaKeyStore for StoreCaKeyStore<'_> {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        match self.0.get_internal(PROXY_CA_KEY) {
            Ok(key) => Ok(Some(Zeroizing::new(key))),
            Err(err) if err.is_not_found() => Ok(None),
            Err(err) => Err(ProxyError::KeyStore(err.to_string())),
        }
    }

    fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError> {
        self.0
            .set_internal(PROXY_CA_KEY, key_pem)
            .map_err(|err| ProxyError::KeyStore(err.to_string()))
    }
}

pub fn err_no_proxy_rules(config_dir: &Path) -> CliError {
    CliError::Message(format!(
        "no proxy rules found in {}/policies.yaml\n\nAdd a proxy section to your policies.yaml:\n  proxy:\n    rules:\n      - hosts: [\"api.example.com\"]\n        headers:\n          Authorization: \"Bearer $SECRET_NAME\"",
        config_dir.display()
    ))
}

pub(crate) fn make_proxy_audit_fn(
    cfg: &Config,
    config_dir: PathBuf,
    store: Arc<KeyringStore>,
    audit_ctx: Arc<AuditContext>,
) -> Option<nokey_proxy::AuditFn> {
    if !cfg.audit.enabled {
        return None;
    }
    let audit = cfg.audit.clone();
    Some(Arc::new(move |op, host, target, success, err_msg| {
        let config_dir = config_dir.clone();
        let store = Arc::clone(&store);
        let audit_ctx = Arc::clone(&audit_ctx);
        let audit = audit.clone();
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || {
                let secret_names = if target.is_empty() {
                    Vec::new()
                } else {
                    vec![target]
                };
                let entry =
                    AuditEntry::new(op, host, "keyring_acl", secret_names, success, err_msg);
                let _ = audit_ctx.record_with(&*store, &config_dir, &entry, &audit);
            })
            .await;
        })
    }))
}

pub fn run(app: &AppContext, args: &ProxyArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    match &args.command {
        ProxyCommands::Start(start_args) => run_start(app, start_args, deps),
        ProxyCommands::InitCa => run_init_ca(app, deps),
        ProxyCommands::TrustCa(trust_args) => run_trust_ca(trust_args, deps),
    }
}

fn run_start(
    app: &AppContext,
    args: &ProxyStartArgs,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    run_start_with_shutdown(app, args, deps, None)
}

pub fn run_start_with_shutdown(
    app: &AppContext,
    args: &ProxyStartArgs,
    deps: &mut RuntimeDeps,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), CliError> {
    run_start_reloading(app, args, deps, shutdown, ReloadEvery::default())
}

/// Returns the proxy rules of the approved `policies.yaml`, which may be none,
/// and its [`policy_digest`]. A file that loads has the approved digest.
fn approved_proxy_rules(
    store: &KeyringStore,
    config_dir: &Path,
) -> Result<(Vec<ProxyRule>, String), CliError> {
    let digest = approved_policy_digest(store)
        .map_err(|e| CliError::context("failed to read the approved policy digest", e))?;
    let pol = policy::load_approved(config_dir, &digest)
        .map_err(|e| CliError::context("failed to load policy", e))?;
    let rules = pol.map(|p| p.proxy_rules().to_vec()).unwrap_or_default();
    Ok((rules, digest))
}

/// Returns the SHA-256 of `policies.yaml` as it is on disk, or `""` if it
/// cannot be read.
fn policy_digest(config_dir: &Path) -> String {
    std::fs::read(policy::path(config_dir))
        .map(|data| policy::digest(&data))
        .unwrap_or_default()
}

/// What a reload put into effect.
struct Reloaded {
    /// Digest of the `policies.yaml` that was read.
    digest: String,
    rules: usize,
    secrets: Vec<String>,
    /// Secrets the rules name that are no longer stored.
    missing: Vec<String>,
}

/// Reads the approved proxy rules and their secrets again and hands them to
/// the running proxy. Unless all of it can be read, the proxy keeps what it has.
async fn reload(
    srv: &ProxyServer,
    store: &Arc<KeyringStore>,
    config_dir: &Path,
) -> Result<Reloaded, CliError> {
    let read_rules = {
        let store = Arc::clone(store);
        let config_dir = config_dir.to_path_buf();
        move || -> Result<(Vec<ProxyRule>, String, Option<ProxyCa>), String> {
            let (rules, digest) =
                approved_proxy_rules(&store, &config_dir).map_err(|e| e.to_string())?;
            // With no rules there is nothing to sign for, so the CA stays.
            let ca = if rules.is_empty() {
                None
            } else {
                let hosts = rule_hosts(&rules);
                let ca = load_or_create_ca(&config_dir, &StoreCaKeyStore(&store), &hosts)
                    .map_err(|e| format!("failed to load/create CA: {e}"))?;
                Some(ca)
            };
            Ok((rules, digest, ca))
        }
    };
    let (rules, digest, ca) = tokio::task::spawn_blocking(read_rules)
        .await
        .map_err(|e| CliError::Message(format!("failed to read the proxy rules: {e}")))?
        .map_err(CliError::Message)?;

    store.clear_cache()?;
    let names = collect_secret_names(&rules);
    let mut secrets = BTreeMap::new();
    let mut missing = Vec::new();
    for name in &names {
        match store.get(name).await {
            Ok(val) => {
                secrets.insert(name.clone(), val);
            }
            // A deleted secret has to stop being injected. Without it the
            // proxy refuses the requests that need it.
            Err(e) if e.is_not_found() => missing.push(name.clone()),
            Err(e) => {
                return Err(CliError::Message(format!(
                    "failed to get secret {name:?}: {e}"
                )));
            }
        }
    }

    let reloaded = Reloaded {
        digest,
        rules: rules.len(),
        secrets: names,
        missing,
    };
    srv.reload(ca, rules, secrets);
    Ok(reloaded)
}

/// Like [`run_start_with_shutdown`], with the intervals at which the running
/// proxy looks for a changed policy and reads the secrets again.
pub fn run_start_reloading(
    app: &AppContext,
    args: &ProxyStartArgs,
    deps: &mut RuntimeDeps,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
    every: ReloadEvery,
) -> Result<(), CliError> {
    // Validate before anything touches the keyring: an address we are going to
    // refuse should not cost the user a Touch ID prompt or pull secrets into
    // memory first.
    validate_listen_addr(&args.addr)?;

    let config_dir = deps.resolve_config_dir()?;

    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;
    let store = Arc::new(store);

    let (rules, mut active_digest) = approved_proxy_rules(&store, &config_dir)?;
    if rules.is_empty() {
        return Err(err_no_proxy_rules(&config_dir));
    }

    let ca = load_or_create_ca(&config_dir, &StoreCaKeyStore(&store), &rule_hosts(&rules))
        .map_err(|e| CliError::context("failed to load/create CA", e))?;

    let secret_names = collect_secret_names(&rules);

    confirm_human(
        &store,
        &format!("start the proxy with secrets {}", secret_names.join(", ")),
        false,
        deps,
    )
    .map_err(|e| app.refused(&store, "proxy:start", "proxy start", &secret_names, e, deps))?;

    let mut secrets = BTreeMap::new();
    for name in &secret_names {
        let val = app
            .runtime
            .block_on(store.get(name))
            .map_err(|e| CliError::Message(format!("failed to get secret {name:?}: {e}")))?;
        secrets.insert(name.clone(), val);
    }

    let cfg = app.secured_config(&*store, deps)?;
    let audit_fn = make_proxy_audit_fn(
        &cfg,
        config_dir.clone(),
        Arc::clone(&store),
        Arc::clone(&deps.audit_ctx),
    );
    let rule_count = rules.len();
    let cert_path = config_dir.join("ca").join("ca-cert.pem");
    let policy_path = policy::path(&config_dir).display().to_string();

    app.runtime.block_on(async {
        let srv = ProxyServer::new(ca, rules, secrets, audit_fn.clone());
        let addr = srv
            .start(&args.addr)
            .await
            .map_err(|e| CliError::context("failed to start proxy", e))?;

        writeln!(deps.stdout, "nokey proxy listening on {addr}")?;
        writeln!(
            deps.stdout,
            "\nTo use (the URL holds this run's proxy password; clients without it are refused):"
        )?;
        writeln!(deps.stdout, "  export http_proxy={}", srv.url())?;
        writeln!(deps.stdout, "  export https_proxy={}", srv.url())?;
        writeln!(
            deps.stdout,
            "\nHeaders are injected only into HTTPS requests, on port 443 unless a rule lists ports."
        )?;
        writeln!(
            deps.stdout,
            "\nInjecting headers for {} rule(s) covering {} secret(s)",
            rule_count,
            secret_names.len()
        )?;
        writeln!(deps.stdout, "CA cert: {}", cert_path.display())?;
        writeln!(
            deps.stdout,
            "\nChanges to policies.yaml apply once approved, and changed secrets within a minute."
        )?;
        writeln!(deps.stdout, "Press Ctrl+C to stop")?;
        deps.stdout.flush()?;

        let stop = async {
            match shutdown {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => wait_for_shutdown_signal().await,
            }
        };
        tokio::pin!(stop);

        let mut secrets_due = Instant::now() + every.secrets;
        let mut last_warning = String::new();
        loop {
            tokio::select! {
                biased;
                () = &mut stop => break,
                () = tokio::time::sleep(every.policy) => {}
            }
            let mut policy_changed = policy_digest(&config_dir) != active_digest;
            if !policy_changed && Instant::now() < secrets_due {
                continue;
            }
            // Nobody asked for this read, so it must not prompt. The reload
            // stays due and runs soon after the keyring is unlocked.
            let locked = {
                let store = Arc::clone(&store);
                tokio::task::spawn_blocking(move || store.is_locked())
                    .await
                    .unwrap_or(false)
            };
            if locked {
                secrets_due = Instant::now();
                if last_warning != KEYRING_LOCKED {
                    let _ = writeln!(deps.stderr, "Warning: proxy: {KEYRING_LOCKED}");
                    last_warning = KEYRING_LOCKED.to_string();
                }
                continue;
            }
            secrets_due = Instant::now() + every.secrets;

            let (op, names, warning) = match reload(&srv, &store, &config_dir).await {
                Ok(done) => {
                    // The file may have changed again since the check above.
                    policy_changed = done.digest != active_digest;
                    active_digest = done.digest;
                    if policy_changed {
                        // The proxy outlives a terminal that went away.
                        let _ = writeln!(
                            deps.stdout,
                            "Reloaded policies.yaml: injecting headers for {} rule(s) covering {} secret(s)",
                            done.rules,
                            done.secrets.len()
                        );
                        let _ = deps.stdout.flush();
                    }
                    let warning = if done.missing.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "secret(s) {} not found; requests that need them are refused",
                            done.missing.join(", ")
                        )
                    };
                    ("proxy:reload", done.secrets.join(","), warning)
                }
                Err(err) => (
                    "proxy:reload:blocked",
                    String::new(),
                    format!("not reloaded, still using the last approved rules: {err}"),
                ),
            };

            // A problem that persists is reported once, not on every check.
            if !warning.is_empty() && warning != last_warning {
                let _ = writeln!(deps.stderr, "Warning: proxy: {warning}");
            }
            let failed = op != "proxy:reload";
            if let Some(audit) = &audit_fn
                && (policy_changed || failed)
                && (warning.is_empty() || warning != last_warning)
            {
                audit(op.to_string(), policy_path.clone(), names, !failed, warning.clone()).await;
            }
            last_warning = warning;
        }

        writeln!(deps.stdout, "\nShutting down proxy...")?;
        deps.stdout.flush()?;
        srv.stop().await;
        writeln!(deps.stdout, "Proxy stopped.")?;
        deps.stdout.flush()?;
        Ok::<(), CliError>(())
    })
}

pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn run_init_ca(app: &AppContext, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let config_dir = deps.resolve_config_dir()?;
    let (store, _) = (deps.open_keyring)(&app.config, None)
        .map_err(|e| CliError::context("failed to open keyring", e))?;

    let pol = load_approved_policy(&store, &config_dir)
        .map_err(|e| CliError::context("failed to load policy", e))?;
    let rules = pol.as_ref().map_or(&[][..], |p| p.proxy_rules());
    if rules.is_empty() {
        return Err(err_no_proxy_rules(&config_dir));
    }

    let ca = load_or_create_ca(&config_dir, &StoreCaKeyStore(&store), &rule_hosts(rules))
        .map_err(|e| CliError::context("failed to create CA", e))?;

    let cert_path = config_dir.join("ca").join("ca-cert.pem");
    writeln!(deps.stdout, "CA certificate: {}", cert_path.display())?;
    writeln!(
        deps.stdout,
        "\nIt can sign only for your proxy rule hosts, and its key is in the keyring."
    )?;
    writeln!(
        deps.stdout,
        "nokey replaces it when those hosts change and before it expires ({}).",
        ca.not_after_date()
    )?;
    writeln!(deps.stdout, "\nTo trust this CA, run:")?;
    writeln!(deps.stdout, "  nokey proxy trust-ca")?;
    Ok(())
}

fn run_trust_ca(args: &ProxyTrustCaArgs, deps: &mut RuntimeDeps) -> Result<(), CliError> {
    let config_dir = deps.resolve_config_dir()?;
    let cert_path = config_dir.join("ca").join("ca-cert.pem");

    if !(deps.file_exists)(&cert_path) {
        return Err(CliError::Message(
            "CA certificate not found — run 'nokey proxy init-ca' first".to_string(),
        ));
    }

    let cert_display = cert_path.display();
    writeln!(deps.stdout, "CA certificate: {cert_display}\n")?;

    writeln!(
        deps.stdout,
        "Trust it per process, in the environment of the commands that use the proxy:"
    )?;
    writeln!(
        deps.stdout,
        "  export NODE_EXTRA_CA_CERTS={cert_display}   # Node.js: added to its own roots"
    )?;
    writeln!(
        deps.stdout,
        "  export SSL_CERT_FILE={cert_display}         # OpenSSL, Go, curl"
    )?;
    writeln!(
        deps.stdout,
        "  export REQUESTS_CA_BUNDLE={cert_display}    # Python requests"
    )?;
    writeln!(
        deps.stdout,
        "  curl --cacert {cert_display} https://api.example.com"
    )?;
    writeln!(
        deps.stdout,
        "\nSSL_CERT_FILE, REQUESTS_CA_BUNDLE and --cacert replace the default roots. Hosts with no"
    )?;
    writeln!(
        deps.stdout,
        "proxy rule pass through the proxy with their own certificates, so to reach those as well"
    )?;
    writeln!(
        deps.stdout,
        "point the variable at a file holding your system roots followed by this certificate."
    )?;
    writeln!(
        deps.stdout,
        "`nokey exec --isolate` sets these variables for the command it runs."
    )?;

    if args.system {
        writeln!(deps.stdout, "\nSystem trust store (not recommended):")?;
        match go_os() {
            "darwin" => {
                writeln!(
                    deps.stdout,
                    "  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {cert_display}"
                )?;
            }
            "linux" => {
                writeln!(
                    deps.stdout,
                    "  sudo cp {cert_display} /usr/local/share/ca-certificates/nokey-proxy.crt"
                )?;
                writeln!(deps.stdout, "  sudo update-ca-certificates")?;
            }
            _ => {
                writeln!(
                    deps.stdout,
                    "  certutil -addstore -f \"ROOT\" {cert_display}"
                )?;
            }
        }
        writeln!(
            deps.stdout,
            "Every program on the machine then accepts this CA for your proxy rule hosts, and you"
        )?;
        writeln!(
            deps.stdout,
            "have to repeat this, and remove the old certificate, each time nokey replaces the CA."
        )?;
    } else {
        writeln!(
            deps.stdout,
            "\nSystem-wide trust is not recommended: every program on the machine would accept this CA,"
        )?;
        writeln!(
            deps.stdout,
            "and nokey replaces it when your proxy hosts change and every 90 days. Pass --system to"
        )?;
        writeln!(deps.stdout, "print those commands anyway.")?;
    }

    if let Ok(Some(pol)) = policy::load(&config_dir) {
        let rules = pol.proxy_rules();
        if !rules.is_empty() {
            writeln!(
                deps.stdout,
                "\nConfigured proxy hosts: {}",
                rule_hosts(rules).join(", ")
            )?;
        }
    }

    Ok(())
}
