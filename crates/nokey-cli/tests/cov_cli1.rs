//! In-process coverage for `status`, `init`, `list`, `version` and the
//! `RuntimeDeps` plumbing in `lib.rs`. Every command runs through
//! `run_cli_args` with injected deps, so no real keyring or `$HOME` is used.

use std::fs;
use std::io::{self, IsTerminal as _, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use nokey_cli::{CliError, KeyringHandle, RuntimeDeps, run_cli_args};
use nokey_core::approval::{self, RECORD_KEY};
use nokey_core::audit::AuditContext;
use nokey_core::auth::hash_pin_argon2id;
use nokey_core::config;
use nokey_core::error::StoreError;
use nokey_core::floor::{self, ConfigFloor};
use nokey_core::policy;
use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Accepts `limit` bytes, then fails every write like a closed pipe.
struct LimitedBuf {
    written: usize,
    limit: usize,
}

impl Write for LimitedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.written >= self.limit {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdout closed"));
        }
        let n = buf.len().min(self.limit - self.written);
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A secret provider whose `list_keys` always fails.
struct ListFails;

#[async_trait]
impl SecretProvider for ListFails {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "list-fails",
            ..ProviderCapabilities::default()
        }
    }

    async fn get_raw(
        &self,
        _namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        Err(ProviderError::NotFound(key.to_string()))
    }

    async fn set_raw(
        &self,
        _namespace: Option<&str>,
        _key: &str,
        _value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        Err(ProviderError::Backend("read-only".to_string()))
    }

    async fn delete_raw(&self, _namespace: Option<&str>, _key: &str) -> Result<(), ProviderError> {
        Err(ProviderError::Backend("read-only".to_string()))
    }

    async fn list_keys(&self, _namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        Err(ProviderError::Backend("vault sealed".to_string()))
    }
}

/// A local trust store where every read and write fails with a backend error.
struct TrustFails;

impl InternalKvStore for TrustFails {
    fn delete_internal(&self, _key: &str) -> Result<(), StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }

    fn get_internal_bytes(&self, _key: &str) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }

    fn set_internal_bytes(&self, _key: &str, _value: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Backend("trust store locked".to_string()))
    }
}

impl LocalTrustStore for TrustFails {
    fn backend_name(&self) -> &'static str {
        "trust-fails"
    }
}

#[derive(Clone)]
enum Backend {
    Memory(Arc<MemoryProvider>),
    Split(Arc<dyn SecretProvider>, Arc<dyn LocalTrustStore>),
    OpenFails(String),
}

struct Harness {
    _tmp: TempDir,
    config_dir: PathBuf,
    provider: Arc<MemoryProvider>,
    backend: Backend,
    is_macos: bool,
    stdout_limit: Option<usize>,
    stdout: SharedBuf,
    stderr: SharedBuf,
    rt: tokio::runtime::Runtime,
}

impl Harness {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let config_dir = tmp.path().to_path_buf();
        let provider = Arc::new(MemoryProvider::new());
        Self {
            _tmp: tmp,
            config_dir,
            backend: Backend::Memory(provider.clone()),
            provider,
            is_macos: false,
            stdout_limit: None,
            stdout: SharedBuf::default(),
            stderr: SharedBuf::default(),
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        }
    }

    fn store(&self) -> KeyringStore {
        KeyringStore::with_shared(self.provider.clone())
    }

    fn set_secret(&self, key: &str, val: &str) {
        self.rt.block_on(self.store().set(key, val)).unwrap();
    }

    fn write(&self, name: &str, body: &str) {
        fs::write(self.config_dir.join(name), body).unwrap();
    }

    fn write_and_approve_policy(&self, yaml: &str) {
        self.write("policies.yaml", yaml);
        approval::store(
            &self.store(),
            &policy::digest(yaml.as_bytes()),
            chrono::Utc::now(),
        )
        .unwrap();
    }

    fn deps(&self) -> RuntimeDeps {
        let backend = self.backend.clone();
        let mut deps = RuntimeDeps::production();
        deps.config_dir = Some(self.config_dir.clone());
        deps.audit_ctx = Arc::new(AuditContext::new());
        deps.env_backend = Some(None);
        deps.stdout = match self.stdout_limit {
            Some(limit) => Box::new(LimitedBuf { written: 0, limit }),
            None => Box::new(self.stdout.clone()),
        };
        deps.stderr = Box::new(self.stderr.clone());
        deps.is_macos = self.is_macos;
        deps.keychain_unlocked = Box::new(|_| false);
        // Nothing here may reach a real prompt, terminal or stdin.
        deps.presence_confirm =
            Box::new(|_| Err(PresenceError::Unavailable("test harness".to_string())));
        deps.auth_authenticate = Box::new(|_, _| Ok(()));
        deps.prompt_secret = Box::new(|_| Err(CliError::Message("no prompt in tests".into())));
        deps.read_stdin_line = Box::new(|| Ok(String::new()));
        deps.read_stdin_all = Box::new(|| Ok(Zeroizing::new(String::new())));
        deps.is_stdin_tty = Box::new(|| false);
        deps.open_keyring = Box::new(move |_cfg, _dedicated| match &backend {
            Backend::Memory(p) => Ok((KeyringStore::with_shared(p.clone()), KeyringHandle::noop())),
            Backend::Split(s, t) => Ok((
                KeyringStore::new(s.clone(), t.clone()),
                KeyringHandle::noop(),
            )),
            Backend::OpenFails(msg) => Err(CliError::Message(msg.clone())),
        });
        deps
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        self.stdout.0.lock().unwrap().clear();
        self.stderr.0.lock().unwrap().clear();
        let mut deps = self.deps();
        let code = run_cli_args(
            std::iter::once("nokey").chain(args.iter().copied()),
            &mut deps,
        );
        (code, self.stdout.text(), self.stderr.text())
    }

    fn status_json(&self, extra: &[&str]) -> (i32, Value, String) {
        let mut args = vec!["status", "--json"];
        args.extend_from_slice(extra);
        let (code, out, err) = self.run(&args);
        let v: Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("status --json is not JSON ({e}): {out}"));
        (code, v, err)
    }
}

fn check<'a>(v: &'a Value, name: &str) -> &'a Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no {name:?} check in {v}"))
}

fn has_check(v: &Value, name: &str) -> bool {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == name)
}

// ---------------------------------------------------------------- version

#[test]
fn version_short_and_long() {
    let h = Harness::new();
    let (code, out, err) = h.run(&["version"]);
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(
        out,
        format!("nokey {}\n", nokey_cli::commands::version::VERSION)
    );

    let (code, out, _) = h.run(&["version", "--long"]);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert!(lines[0].starts_with("nokey "));
    assert!(lines[1].starts_with("  commit: "));
    assert!(lines[2].starts_with("  built:  "));
    assert!(lines[3].starts_with("  rust:   "));
    let os = format!(
        "  os:     {}/{}",
        nokey_cli::commands::version::go_os(),
        nokey_cli::commands::version::go_arch()
    );
    assert_eq!(lines[4], os);
}

#[test]
fn version_go_os_and_arch_use_go_names() {
    let os = nokey_cli::commands::version::go_os();
    let arch = nokey_cli::commands::version::go_arch();
    assert_ne!(os, "macos");
    assert_ne!(arch, "x86_64");
    assert_ne!(arch, "aarch64");
    #[cfg(target_os = "linux")]
    assert_eq!(os, "linux");
    #[cfg(target_os = "macos")]
    assert_eq!(os, "darwin");
    #[cfg(windows)]
    assert_eq!(os, "windows");
    #[cfg(target_arch = "x86_64")]
    assert_eq!(arch, "amd64");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(arch, "arm64");
}

// ---------------------------------------------------------------- init

#[test]
fn init_creates_then_skips_then_force_overwrites() {
    let mut h = Harness::new();
    h.config_dir = h.config_dir.join("nested").join("nokey");

    let (code, out, err) = h.run(&["init"]);
    assert_eq!(code, 0, "stderr={err}");
    let cfg = h.config_dir.join("config.yaml");
    let pol = h.config_dir.join("policies.yaml");
    assert!(out.contains(&format!("Created {}", cfg.display())), "{out}");
    assert!(out.contains(&format!("Created {}", pol.display())), "{out}");
    assert!(out.contains("nokey applies it once you approve it"));
    assert!(out.contains(&format!(
        "Configuration directory: {}",
        h.config_dir.display()
    )));
    assert!(out.contains("Run 'nokey auth setup' to require a PIN"));
    let cfg_body = fs::read_to_string(&cfg).unwrap();
    assert!(cfg_body.starts_with("# nokey configuration"));
    let pol_body = fs::read_to_string(&pol).unwrap();
    assert!(pol_body.contains("ANTHROPIC_API_KEY"));
    // The starter policy parses and has the two documented rules.
    let parsed = policy::parse(pol_body.as_bytes()).unwrap();
    assert_eq!(parsed.rules.len(), 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in [&cfg, &pol] {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let dir_mode = fs::metadata(&h.config_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
    }

    // Second run: both files are kept.
    fs::write(&cfg, "custom: true\n").unwrap();
    let (code, out, _) = h.run(&["init"]);
    assert_eq!(code, 0);
    assert!(out.contains(&format!(
        "Skipped {} (already exists, use --force to overwrite)",
        cfg.display()
    )));
    assert!(out.contains(&format!(
        "Skipped {} (already exists, use --force to overwrite)",
        pol.display()
    )));
    assert!(!out.contains("nokey applies it once you approve it"));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), "custom: true\n");

    // --force rewrites both.
    let (code, out, _) = h.run(&["init", "--force"]);
    assert_eq!(code, 0);
    assert!(out.contains(&format!("Created {}", cfg.display())));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), cfg_body);
}

#[test]
fn init_reports_a_config_dir_that_cannot_be_created() {
    let mut h = Harness::new();
    let blocker = h.config_dir.join("file");
    fs::write(&blocker, "x").unwrap();
    h.config_dir = blocker.join("nokey");
    let (code, out, err) = h.run(&["init"]);
    assert_eq!(code, 1);
    assert!(out.is_empty(), "{out}");
    assert!(
        err.contains("Error: failed to create directory") && err.contains("file"),
        "{err}"
    );
}

#[test]
fn init_reports_a_config_file_that_cannot_be_written() {
    let h = Harness::new();
    // config.yaml is a directory, so with --force the open fails.
    fs::create_dir(h.config_dir.join("config.yaml")).unwrap();
    let (code, _, err) = h.run(&["init", "--force"]);
    assert_eq!(code, 1);
    assert!(err.contains("Error: failed to write"), "{err}");
    assert!(err.contains("config.yaml"), "{err}");
    assert!(!h.config_dir.join("policies.yaml").exists());
}

// ---------------------------------------------------------------- list

#[test]
fn list_empty_text_and_json() {
    let h = Harness::new();
    let (code, out, err) = h.run(&["list"]);
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(out, "No secrets stored\n");

    let (code, out, _) = h.run(&["list", "--json"]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["count"], 0);
    assert_eq!(v["secrets"], Value::Array(vec![]));
}

#[test]
fn list_names_sorted_never_values() {
    let h = Harness::new();
    h.set_secret("ZED", "zed-value-1");
    h.set_secret("ALPHA", "alpha-value-2");
    h.store().set_internal(RECORD_KEY, "abc").unwrap();

    let (code, out, _) = h.run(&["list"]);
    assert_eq!(code, 0);
    assert_eq!(out, "Stored secrets (2):\n  ALPHA\n  ZED\n");
    assert!(!out.contains("value"));

    let (code, out, _) = h.run(&["list", "--json"]);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["count"], 2);
    assert_eq!(v["secrets"], serde_json::json!(["ALPHA", "ZED"]));
    assert!(!out.contains("value"));
}

#[test]
fn list_open_and_list_errors() {
    let mut h = Harness::new();
    h.backend = Backend::OpenFails("no backend here".to_string());
    let (code, out, err) = h.run(&["list"]);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert!(
        err.contains("Error: failed to open keyring: no backend here"),
        "{err}"
    );
    assert!(err.contains("Run 'nokey status' to check your setup"));

    h.backend = Backend::Split(Arc::new(ListFails), Arc::new(MemoryProvider::new()));
    let (code, _, err) = h.run(&["list", "--json"]);
    assert_eq!(code, 1);
    assert!(err.contains("Error: failed to list secrets:"), "{err}");
    assert!(err.contains("vault sealed"), "{err}");
}

// ---------------------------------------------------------------- status

#[test]
fn status_fresh_dir_text_lists_warnings_and_exits_zero_even_strict() {
    let h = Harness::new();
    let (code, out, err) = h.run(&["status", "--strict"]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.starts_with("nokey status:\n"), "{out}");
    assert!(out.contains(&format!(
        "  Version:             {}",
        nokey_cli::commands::version::VERSION
    )));
    assert!(out.contains("  Keyring backend:     accessible"));
    assert!(out.contains("  PIN authentication:  not configured"));
    assert!(out.contains("  Auth method:         none"));
    assert!(out.contains("  Config:              valid"));
    assert!(out.contains(&format!(
        "  Config dir:          {}",
        h.config_dir.display()
    )));
    assert!(out.contains(
        "  Policy:              no policies.yaml (every secret access asks for approval)"
    ));
    assert!(out.contains("  Audit logging:       disabled"));
    assert!(
        out.contains(
            "  Proxy CA:            not created yet (created on first 'nokey proxy start')"
        )
    );
    assert!(out.contains("  Secrets stored:      0"));
    assert!(out.contains("\nProblems:\n"));
    assert!(out.contains("  [WARN] PIN            not configured"));
    assert!(out.contains("-> Run 'nokey auth setup' to require a PIN"));
    assert!(out.contains("  [WARN] audit log      disabled"));
    let cfg_path = h.config_dir.join("config.yaml");
    assert!(out.contains(&format!(
        "-> Set audit.enabled: true in {}",
        cfg_path.display()
    )));
    assert!(!out.contains("[FAIL]"));
}

#[test]
fn status_healthy_setup_has_no_problems_section() {
    let h = Harness::new();
    h.write(
        "config.yaml",
        "audit:\n  enabled: true\nauth:\n  default_method: pin\n",
    );
    h.store()
        .set_pin_hash(&hash_pin_argon2id("123456").unwrap())
        .unwrap();
    h.set_secret("API_KEY", "super-secret-value");
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"gh\"]\n    secrets: [\"API_KEY\"]\n  - commands: [\"curl\"]\n    secrets: [\"API_KEY\"]\nproxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n",
    );
    fs::create_dir_all(h.config_dir.join("ca")).unwrap();
    fs::write(h.config_dir.join("ca").join("ca-cert.pem"), "pem").unwrap();

    let (code, out, err) = h.run(&["status", "--strict"]);
    assert_eq!(code, 0, "stderr={err} out={out}");
    assert!(out.contains("  PIN authentication:  configured"));
    assert!(out.contains("  Auth method:         pin"));
    assert!(out.contains("  Policy:              valid (2 rules, 1 proxy rules)"));
    assert!(out.contains("  Audit logging:       enabled"));
    assert!(out.contains("  Refused requests:    0 in the last 7 days\n"));
    assert!(out.contains("  Proxy CA:            present"));
    assert!(out.contains("  Secrets stored:      1"));
    assert!(!out.contains("Problems:"), "{out}");
    assert!(!out.contains("super-secret-value"));

    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 0);
    assert_eq!(v["policy"], "valid");
    assert_eq!(v["policy_rules"], 2);
    assert_eq!(v["proxy_rules"], 1);
    assert_eq!(v["secrets"], 1);
    assert_eq!(v["pin"], "configured");
    assert_eq!(v["auth_method"], "pin");
    assert_eq!(v["audit_enabled"], true);
    assert_eq!(v["audit_flagged_7d"], 0);
    assert_eq!(v["ca_present"], true);
    assert_eq!(v["keyring"], "accessible");
    for c in v["checks"].as_array().unwrap() {
        assert_eq!(c["level"], "OK", "{c}");
        // An empty hint is left out of the JSON.
        assert!(c.get("hint").is_none(), "{c}");
    }
    assert_eq!(check(&v, "keyring")["detail"], "accessible (1 secrets)");
    assert_eq!(check(&v, "PIN")["detail"], "configured");
    assert_eq!(check(&v, "audit log")["detail"], "enabled");
}

#[test]
fn status_pin_set_without_default_method_reports_pin_auth() {
    let h = Harness::new();
    h.store()
        .set_pin_hash(&hash_pin_argon2id("123456").unwrap())
        .unwrap();
    let (code, v, _) = h.status_json(&[]);
    assert_eq!(code, 0);
    assert_eq!(v["auth_method"], "pin");

    let h = Harness::new();
    h.write("config.yaml", "require_auth: true\n");
    let (_, v, _) = h.status_json(&[]);
    assert_eq!(v["auth_method"], "pin");
    assert_eq!(v["pin"], "not configured");
}

#[test]
fn status_missing_config_dir_warns_and_suggests_init() {
    let mut h = Harness::new();
    h.config_dir = h.config_dir.join("absent");
    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 0);
    let c = check(&v, "config dir");
    assert_eq!(c["level"], "WARN");
    assert_eq!(
        c["detail"],
        format!("{} does not exist", h.config_dir.display())
    );
    assert_eq!(c["hint"], "Run 'nokey init' to create a starter config");
}

#[test]
fn status_invalid_config_fails_only_with_strict() {
    let h = Harness::new();
    // Unknown key: the lenient loader accepts it, the strict check does not.
    h.write("config.yaml", "audit:\n  enabled: true\nnot_a_key: 1\n");

    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("  Config:              error: "), "{out}");
    assert!(out.contains("[FAIL] config"), "{out}");
    assert!(out.contains("then run 'nokey config validate'"));

    let (code, out, err) = h.run(&["status", "--strict"]);
    assert_eq!(code, 1);
    assert!(out.contains("[FAIL] config"));
    assert!(err.contains("Error: 1 check(s) failed"), "{err}");

    let (code, v, err) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    assert!(err.contains("Error: 1 check(s) failed"), "{err}");
    let c = check(&v, "config");
    assert_eq!(c["level"], "FAIL");
    assert_eq!(
        c["hint"],
        format!(
            "Fix {}, then run 'nokey config validate'",
            h.config_dir.join("config.yaml").display()
        )
    );
    assert!(v["config"].as_str().unwrap().starts_with("error: "));
}

#[test]
fn status_policy_parse_error() {
    let h = Harness::new();
    h.write("policies.yaml", "rules: [this is: not valid\n");
    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("  Policy:              error: "), "{out}");

    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    let c = check(&v, "policies.yaml");
    assert_eq!(c["level"], "FAIL");
    assert_eq!(
        c["hint"],
        "Fix policies.yaml, then run 'nokey config validate'"
    );
    assert_eq!(v["policy_rules"], 0);
}

#[test]
fn status_unapproved_policy_is_not_applied() {
    let h = Harness::new();
    h.write(
        "policies.yaml",
        "rules:\n  - commands: [\"gh\"]\n    secrets: [\"GITHUB_TOKEN\"]\n",
    );
    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("  Policy:              not approved"), "{out}");
    assert!(out.contains("-> Review it, then run 'nokey policy approve'"));

    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    assert_eq!(v["policy"], "not approved");
    assert_eq!(
        v["policy_rules"], 0,
        "an unapproved policy reports no rules"
    );
    let c = check(&v, "policies.yaml");
    assert_eq!(c["level"], "FAIL");
    assert!(c["detail"].as_str().unwrap().contains("not applied"));
}

#[test]
fn status_approved_policy_with_unknown_key_fails_strict_check() {
    let h = Harness::new();
    h.write_and_approve_policy(
        "rules:\n  - commands: [\"gh\"]\n    secrets: [\"GITHUB_TOKEN\"]\n    aproval: never\n",
    );
    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 1, "{v}");
    assert_eq!(v["policy"], "valid");
    assert_eq!(v["policy_rules"], 1);
    assert_eq!(v["proxy_rules"], 0);
    let c = check(&v, "policies.yaml");
    assert_eq!(c["level"], "FAIL");
    assert!(
        c["hint"]
            .as_str()
            .unwrap()
            .starts_with("Unknown keys are ignored at runtime"),
        "{c}"
    );
}

#[test]
fn status_keyring_open_failure() {
    let mut h = Harness::new();
    h.backend = Backend::OpenFails("backend exploded".to_string());
    let (code, out, _) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("  Keyring backend:     error: backend exploded"));
    assert!(out.contains("  PIN authentication:  unknown"));
    assert!(
        out.contains("[FAIL] keyring        backend exploded"),
        "{out}"
    );
    assert!(out.contains("-> Check --backend / NOKEY_BACKEND"));
    // The secret count is not known, so it is neither printed nor faked.
    assert!(out.contains("  Secrets stored:      0"));

    // A policy file without a keyring cannot be checked for approval: it is
    // reported as valid from the file alone.
    h.write(
        "policies.yaml",
        "rules:\n  - commands: [\"gh\"]\n    secrets: [\"GITHUB_TOKEN\"]\n",
    );
    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    assert_eq!(v["policy"], "valid");
    assert_eq!(check(&v, "keyring")["level"], "FAIL");
    assert!(!has_check(&v, "PIN"), "no PIN check without a keyring: {v}");
}

#[test]
fn status_list_failure_reports_error_count() {
    let mut h = Harness::new();
    h.backend = Backend::Split(Arc::new(ListFails), Arc::new(MemoryProvider::new()));
    let (code, out, err) = h.run(&["status"]);
    assert_eq!(code, 0);
    assert!(!out.contains("Secrets stored"), "{out}");
    assert!(err.contains("  Secrets stored:      error"), "{err}");
    assert!(
        out.contains("[FAIL] keyring        cannot list secrets:"),
        "{out}"
    );
    assert!(out.contains("-> Unlock the keyring or check its access settings"));

    let (code, v, _) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    assert_eq!(v["secrets"], -1);
}

#[test]
fn status_trust_store_failure_reports_pin_error_and_falls_back_to_file_config() {
    let mut h = Harness::new();
    h.write("config.yaml", "audit:\n  enabled: true\n");
    h.backend = Backend::Split(Arc::new(MemoryProvider::new()), Arc::new(TrustFails));
    let (code, v, err) = h.status_json(&["--strict"]);
    assert_eq!(code, 1);
    // The floor cannot be read: status warns and reports config.yaml as is.
    assert!(
        err.contains("Warning: failed to read the approved config"),
        "{err}"
    );
    assert_eq!(v["audit_enabled"], true);
    assert!(v["pin"].as_str().unwrap().starts_with("unknown: "), "{v}");
    let c = check(&v, "PIN");
    assert_eq!(c["level"], "FAIL");
    assert_eq!(
        c["hint"],
        "Commands that ask for a stored PIN fail until nokey can read it"
    );
}

#[test]
fn status_on_macos_warns_about_untrusted_keychain_items() {
    let mut h = Harness::new();
    h.is_macos = true;
    h.set_secret("A", "1");
    h.set_secret("B", "2");
    let (code, out, _) = h.run(&["status", "--strict"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("[WARN] keychain       2 secret(s) not yet trusted for this build"),
        "{out}"
    );
    assert!(out.contains("-> Run 'nokey keychain migrate'"));

    h.store().set_keychain_migrated().unwrap();
    let (_, v, _) = h.status_json(&[]);
    assert!(!has_check(&v, "keychain"), "{v}");
}

#[test]
fn status_uses_the_approved_floor_over_a_looser_config() {
    let h = Harness::new();
    let approved = config::parse_strict(b"audit:\n  enabled: true\n").unwrap();
    floor::store(&h.store(), &ConfigFloor::from_config(&approved)).unwrap();
    h.write("config.yaml", "audit:\n  enabled: false\n");

    let (code, v, err) = h.status_json(&[]);
    assert_eq!(code, 0);
    assert_eq!(v["audit_enabled"], true, "the floor keeps audit on: {v}");
    assert!(err.contains("looser than the approved config"), "{err}");
}

// ------------------------------------------------- stdout write failures

/// Runs `args` once with a working stdout, then once for every shorter
/// stdout cut-off: each run must fail with exit 1 and name the write error,
/// whichever line the write fails on.
fn assert_every_stdout_failure_is_reported(
    h: &mut Harness,
    args: &[&str],
    fresh: impl Fn(&Harness),
) {
    h.stdout_limit = None;
    fresh(h);
    let (code, full, err) = h.run(args);
    assert_eq!(code, 0, "args={args:?} stderr={err}");
    assert!(!full.is_empty());
    for limit in 0..full.len() {
        fresh(h);
        h.stdout_limit = Some(limit);
        let (code, _, err) = h.run(args);
        h.stdout_limit = None;
        assert_eq!(code, 1, "args={args:?} limit={limit}");
        assert!(
            err.contains("Error: stdout closed"),
            "args={args:?} limit={limit} stderr={err}"
        );
    }
}

#[test]
fn version_list_and_status_fail_cleanly_when_stdout_closes() {
    let mut h = Harness::new();
    let noop = |_: &Harness| {};
    assert_every_stdout_failure_is_reported(&mut h, &["version"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["version", "--long"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["list"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["list", "--json"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["status"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["status", "--json"], noop);

    h.set_secret("API_KEY", "v");
    h.write_and_approve_policy("rules:\n  - commands: [\"gh\"]\n    secrets: [\"API_KEY\"]\n");
    assert_every_stdout_failure_is_reported(&mut h, &["list"], noop);
    assert_every_stdout_failure_is_reported(&mut h, &["status"], noop);
}

#[test]
fn init_fails_cleanly_when_stdout_closes() {
    let mut h = Harness::new();
    // A fresh directory each run, so every line of the "Created" path is hit.
    let wipe = |h: &Harness| {
        let _ = fs::remove_file(h.config_dir.join("config.yaml"));
        let _ = fs::remove_file(h.config_dir.join("policies.yaml"));
    };
    assert_every_stdout_failure_is_reported(&mut h, &["init"], wipe);
    // Files already present: the "Skipped" path.
    assert_every_stdout_failure_is_reported(&mut h, &["init"], |_| {});
}

#[test]
fn production_prompt_secret_refuses_a_non_terminal_stdin() {
    // Only meaningful (and only safe: it would wait for a password) when the
    // test's stdin is not a terminal, as in CI.
    if io::stdin().is_terminal() {
        return;
    }
    let mut deps = RuntimeDeps::production();
    let err = (deps.prompt_secret)("Password: ").unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot read password: stdin is not a terminal"
    );
}

// ---------------------------------------------------------------- lib.rs

#[test]
fn cli_error_context_and_display() {
    let e = CliError::context("failed to frob", "disk full");
    assert_eq!(e.to_string(), "failed to frob: disk full");
    let io_err: CliError = io::Error::other("boom").into();
    assert_eq!(io_err.to_string(), "boom");
    let json_err: CliError = serde_json::from_str::<Value>("{").unwrap_err().into();
    assert!(json_err.to_string().starts_with("failed to marshal JSON: "));
}

#[test]
fn runtime_deps_resolvers_honor_overrides() {
    let tmp = TempDir::new().unwrap();
    let mut deps = RuntimeDeps::production();
    deps.config_dir = Some(tmp.path().to_path_buf());
    assert_eq!(deps.resolve_config_dir().unwrap(), tmp.path());
    assert_eq!(
        deps.resolve_config_path().unwrap(),
        tmp.path().join("config.yaml")
    );

    deps.env_backend = Some(None);
    assert_eq!(deps.resolve_env_backend(), None);
    deps.env_backend = Some(Some(String::new()));
    assert_eq!(deps.resolve_env_backend(), None);
    deps.env_backend = Some(Some("file".to_string()));
    assert_eq!(deps.resolve_env_backend().as_deref(), Some("file"));
    // With no override the process environment decides; it must agree.
    deps.env_backend = None;
    let from_env = std::env::var("NOKEY_BACKEND")
        .ok()
        .filter(|s| !s.is_empty());
    assert_eq!(deps.resolve_env_backend(), from_env);

    // Without an override the default directory is used: computing it only
    // reads the environment and never creates anything.
    deps.config_dir = None;
    if let Ok(dir) = deps.resolve_config_dir() {
        assert_eq!(deps.resolve_config_path().unwrap(), dir.join("config.yaml"));
    }
}

#[test]
fn runtime_deps_session_ticket_lifecycle_in_override_dir() {
    let tmp = TempDir::new().unwrap();
    let mut deps = RuntimeDeps::production();
    deps.config_dir = Some(tmp.path().to_path_buf());
    let ttl = std::time::Duration::from_secs(60);
    assert!(!deps.session_valid("hash-a", ttl));
    deps.session_create("hash-a").unwrap();
    assert!(deps.session_valid("hash-a", ttl));
    assert!(
        !deps.session_valid("hash-b", ttl),
        "ticket is bound to the hash"
    );
    deps.session_clear().unwrap();
    assert!(!deps.session_valid("hash-a", ttl));
}

#[test]
fn production_deps_defaults_are_inert_off_macos() {
    // `mut` is needed only for the FnMut defaults checked off macOS.
    #[cfg_attr(target_os = "macos", allow(unused_mut))]
    let mut deps = RuntimeDeps::production();
    assert_eq!(deps.is_macos, cfg!(target_os = "macos"));
    assert!(deps.config_dir.is_none());
    assert!(deps.env_backend.is_none());

    let tmp = TempDir::new().unwrap();
    let file = tmp.path().join("present");
    fs::write(&file, "x").unwrap();
    assert!((deps.file_exists)(&file));
    assert!(!(deps.file_exists)(&tmp.path().join("missing")));
    assert!(!(deps.file_exists)(Path::new("")));

    // The macOS defaults call the real keychain, so only check them elsewhere.
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!((deps.dedicated_keychain_path)("nokey"), None);
        assert!(!(deps.keychain_unlocked)(tmp.path()));
        (deps.apply_keychain_settings)(tmp.path()).unwrap();
        assert_eq!(
            (deps.find_stale_touchid_item)("nokey", "login").unwrap(),
            None
        );
        (deps.delete_orphan_stash)().unwrap();
    }
}

#[cfg(unix)]
#[test]
fn production_exec_run_runs_the_command_and_returns_its_exit_code() {
    use std::collections::BTreeMap;

    let mut deps = RuntimeDeps::production();
    let mut secrets = BTreeMap::new();
    secrets.insert(
        "COV_SECRET".to_string(),
        Zeroizing::new("s3cr3t".to_string()),
    );
    let code = (deps.exec_run)(
        "sh",
        &[
            "-c".to_string(),
            "test \"$COV_SECRET\" = s3cr3t && exit 7".to_string(),
        ],
        &secrets,
        &[],
        false,
    )
    .unwrap();
    assert_eq!(code, 7);
}
