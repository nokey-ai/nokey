use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::remote::RemoteBlock;

/// Errors returned when locating, reading, parsing, or validating `config.yaml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to determine the user's home/config directory.
    #[error("{0}")]
    HomeDir(String),

    /// Failed to read the config file.
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse the YAML config file.
    #[error("failed to parse config file: {0}")]
    Parse(String),

    /// Strict config loading encountered one or more unknown YAML keys.
    #[error("failed to parse config file: unknown field(s): {0}")]
    UnknownField(String),

    /// Config semantic validation failed (e.g., invalid `auth.default_method`).
    #[error("{0}")]
    Validation(String),
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_null_service_name<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_service_name))
}

fn deserialize_null_max_entries<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or_else(default_max_entries))
}

fn deserialize_null_retention_days<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or_else(default_retention_days))
}

fn default_service_name() -> String {
    "nokey".to_string()
}

fn default_max_entries() -> i64 {
    1000
}

fn default_retention_days() -> i64 {
    90
}

/// Where a second copy of each audit entry is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditCopy {
    /// No second copy.
    #[default]
    None,
    /// The system log: journald or syslogd, or the unified log on macOS.
    Syslog,
}

impl AuditCopy {
    /// The name used in `config.yaml`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Syslog => "syslog",
        }
    }
}

/// Audit logging configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub enabled: bool,
    #[serde(
        default = "default_max_entries",
        deserialize_with = "deserialize_null_max_entries"
    )]
    pub max_entries: i64,
    #[serde(
        default = "default_retention_days",
        deserialize_with = "deserialize_null_retention_days"
    )]
    pub retention_days: i64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub copy: AuditCopy,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: default_max_entries(),
            retention_days: default_retention_days(),
            copy: AuditCopy::None,
        }
    }
}

/// Keyring backend configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyringConfig {
    pub dedicated: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
}

/// Authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_method: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub session_ttl: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub skip_confirm: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub auto_mint_token: bool,
    pub use_biometrics: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub biometrics_only_when_locked: bool,
    pub cli_enforce_policy: Option<bool>,
}

/// Top-level `nokey` configuration (`config.yaml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_backend: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub redact_by_default: bool,
    #[serde(
        default = "default_service_name",
        deserialize_with = "deserialize_null_service_name"
    )]
    pub service_name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub require_auth: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub audit: AuditConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub auth: AuthConfig,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub keyring: KeyringConfig,
    /// Reads user secrets from a remote server instead of the local keyring.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteBlock>,
    /// Why `config.yaml` exists but could not be loaded. The other fields are
    /// then the defaults, and may name another keyring than the file does.
    #[serde(skip)]
    pub load_error: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_backend: String::new(),
            redact_by_default: false,
            service_name: default_service_name(),
            require_auth: false,
            audit: AuditConfig::default(),
            auth: AuthConfig::default(),
            keyring: KeyringConfig::default(),
            remote: None,
            load_error: None,
        }
    }
}

fn home_dir() -> Result<PathBuf, ConfigError> {
    #[cfg(target_os = "windows")]
    let var = "USERPROFILE";
    #[cfg(not(target_os = "windows"))]
    let var = "HOME";

    if let Some(val) = std::env::var_os(var)
        && !val.is_empty()
    {
        return Ok(PathBuf::from(val));
    }

    std::env::home_dir()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| ConfigError::HomeDir("failed to get user home directory".to_string()))
}

/// Returns the nokey configuration directory.
///
/// On Windows it uses `%APPDATA%\nokey` when `APPDATA` is non-empty, otherwise
/// `<home>\.config\nokey`. On all other platforms it uses `~/.config/nokey`.
pub fn config_dir() -> Result<PathBuf, ConfigError> {
    #[cfg(target_os = "windows")]
    if let Some(app_data) = std::env::var_os("APPDATA")
        && !app_data.is_empty()
    {
        return Ok(PathBuf::from(app_data).join("nokey"));
    }

    Ok(home_dir()?.join(".config").join("nokey"))
}

/// Returns the `config.yaml` path inside `dir`.
#[must_use]
pub fn config_path_in(dir: &Path) -> PathBuf {
    dir.join("config.yaml")
}

/// Returns the default path to `config.yaml`.
pub fn config_path() -> Result<PathBuf, ConfigError> {
    Ok(config_path_in(&config_dir()?))
}

/// Loads `config.yaml` from the default config directory, returning `Config::default()`
/// if the file does not exist or is empty/whitespace-only.
pub fn load() -> Result<Config, ConfigError> {
    let dir = config_dir()?;
    load_from_dir(&dir)
}

/// Loads `config.yaml` from `dir`, returning `Config::default()` if missing or empty.
pub fn load_from_dir(dir: &Path) -> Result<Config, ConfigError> {
    let path = config_path_in(dir);
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(ConfigError::Io(e)),
    };
    parse(&data)
}

/// Parses YAML config bytes, treating empty/whitespace/null documents as `Config::default()`.
pub fn parse(data: &[u8]) -> Result<Config, ConfigError> {
    let text =
        std::str::from_utf8(data).map_err(|e| ConfigError::Parse(format!("invalid UTF-8: {e}")))?;
    let cfg: Option<Config> =
        serde_yaml_ng::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    Ok(cfg.unwrap_or_default())
}

/// Loads `config.yaml` from the default config directory with strict validation:
/// rejects unknown YAML keys and validates `auth.default_method` and `remote`.
pub fn load_strict() -> Result<Config, ConfigError> {
    let dir = config_dir()?;
    load_strict_from_dir(&dir)
}

/// Loads `config.yaml` from `dir` with strict validation.
pub fn load_strict_from_dir(dir: &Path) -> Result<Config, ConfigError> {
    let path = config_path_in(dir);
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(ConfigError::Io(e)),
    };
    parse_strict(&data)
}

fn has_yaml_content(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#')
    })
}

/// Parses and strictly validates YAML config bytes, rejecting empty input, unknown keys,
/// and invalid `auth.default_method` or `remote` values.
pub fn parse_strict(data: &[u8]) -> Result<Config, ConfigError> {
    let text =
        std::str::from_utf8(data).map_err(|e| ConfigError::Parse(format!("invalid UTF-8: {e}")))?;
    if !has_yaml_content(text) {
        return Err(ConfigError::Parse("EOF".to_string()));
    }
    let deserializer = serde_yaml_ng::Deserializer::from_str(text);
    let mut unknown_fields = Vec::new();
    let cfg_opt: Option<Config> = serde_ignored::deserialize(deserializer, |path| {
        unknown_fields.push(path.to_string());
    })
    .map_err(|e| ConfigError::Parse(e.to_string()))?;
    let cfg = cfg_opt.unwrap_or_default();

    if !unknown_fields.is_empty() {
        return Err(ConfigError::UnknownField(unknown_fields.join(", ")));
    }

    match cfg.auth.default_method.as_str() {
        "" | "pin" | "none" => {}
        "oauth" | "both" => {
            return Err(ConfigError::Validation(format!(
                "auth.default_method {:?} was removed in nokey v0.9.0 (OAuth is no longer supported); use pin or none",
                cfg.auth.default_method
            )));
        }
        other => {
            return Err(ConfigError::Validation(format!(
                "auth.default_method {other:?} is invalid (supported: pin, none)"
            )));
        }
    }

    if cfg!(not(unix)) && cfg.audit.copy == AuditCopy::Syslog {
        return Err(ConfigError::Validation(
            "audit.copy: syslog is not supported on this platform".to_string(),
        ));
    }

    if let Some(remote) = &cfg.remote {
        remote.resolve().map_err(ConfigError::Validation)?;
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn defaults_match_go() {
        let cfg = Config::default();
        assert_eq!(cfg.default_backend, "");
        assert!(!cfg.redact_by_default);
        assert_eq!(cfg.service_name, "nokey");
        assert!(!cfg.require_auth);
        assert!(!cfg.audit.enabled);
        assert_eq!(cfg.audit.max_entries, 1000);
        assert_eq!(cfg.audit.retention_days, 90);
        assert_eq!(cfg.audit.copy, AuditCopy::None);
        assert_eq!(cfg.auth.default_method, "");
        assert_eq!(cfg.auth.session_ttl, "");
        assert!(!cfg.auth.skip_confirm);
        assert!(!cfg.auth.auto_mint_token);
        assert_eq!(cfg.auth.use_biometrics, None);
        assert!(!cfg.auth.biometrics_only_when_locked);
        assert_eq!(cfg.auth.cli_enforce_policy, None);
        assert_eq!(cfg.keyring.dedicated, None);
        assert_eq!(cfg.keyring.name, "");
    }

    #[test]
    fn load_missing_and_empty_returns_default() {
        let dir = TempDir::new().unwrap();
        assert_eq!(load_from_dir(dir.path()).unwrap(), Config::default());
        assert_eq!(load_strict_from_dir(dir.path()).unwrap(), Config::default());

        std::fs::write(config_path_in(dir.path()), "   \n# comment\n").unwrap();
        assert_eq!(load_from_dir(dir.path()).unwrap(), Config::default());
    }

    #[test]
    fn partial_yaml_preserves_defaults() {
        let dir = TempDir::new().unwrap();
        std::fs::write(
            config_path_in(dir.path()),
            "audit:\n  enabled: true\nauth:\n  use_biometrics: false\n",
        )
        .unwrap();

        let cfg = load_strict_from_dir(dir.path()).unwrap();
        assert_eq!(cfg.service_name, "nokey");
        assert!(cfg.audit.enabled);
        assert_eq!(cfg.audit.max_entries, 1000);
        assert_eq!(cfg.audit.retention_days, 90);
        assert_eq!(cfg.auth.use_biometrics, Some(false));
    }

    #[test]
    fn strict_rejects_unknown_fields_and_bad_default_method() {
        let err = parse_strict(b"service_name: test\nunknown_field: true\n").unwrap_err();
        assert!(err.to_string().contains("unknown_field"), "err = {err}");

        let err = parse_strict(b"auth:\n  unknown_nested: 1\n").unwrap_err();
        assert!(err.to_string().contains("unknown_nested"), "err = {err}");

        for method in ["oauth", "both"] {
            let yaml = format!("auth:\n  default_method: {method}\n");
            let err = parse_strict(yaml.as_bytes()).unwrap_err();
            assert!(
                err.to_string().contains("was removed in nokey v0.9.0"),
                "err = {err}"
            );
        }

        let err = parse_strict(b"auth:\n  default_method: bogus\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("is invalid (supported: pin, none)"),
            "err = {err}"
        );

        for ok_method in ["pin", "none", ""] {
            let yaml = format!("auth:\n  default_method: {ok_method:?}\n");
            assert!(parse_strict(yaml.as_bytes()).is_ok());
        }
    }

    #[test]
    fn audit_copy_takes_syslog_or_none_and_nothing_else() {
        for (yaml, want) in [
            ("audit:\n  copy: syslog\n", AuditCopy::Syslog),
            ("audit:\n  copy: none\n", AuditCopy::None),
            ("audit:\n  enabled: true\n", AuditCopy::None),
        ] {
            assert_eq!(parse(yaml.as_bytes()).unwrap().audit.copy, want, "{yaml}");
        }
        // A destination nokey does not know fails the load: it is never
        // read as "no copy".
        for bad in ["file", "Syslog", "/var/log/nokey.log", "true"] {
            let yaml = format!("audit:\n  copy: {bad}\n");
            assert!(parse(yaml.as_bytes()).is_err(), "{bad}");
            assert!(parse_strict(yaml.as_bytes()).is_err(), "{bad}");
        }
        assert_eq!(
            parse_strict(b"audit:\n  copy: syslog\n").is_ok(),
            cfg!(unix)
        );
    }

    #[test]
    fn invalid_yaml_returns_parse_error() {
        let err = parse(b"{{invalid yaml").unwrap_err();
        assert!(err.to_string().contains("parse config"), "err = {err}");
    }

    #[test]
    fn null_fields_preserve_all_defaults() {
        let yaml = br#"
default_backend: null
redact_by_default: null
service_name: null
require_auth: null
audit:
  enabled: null
  max_entries: null
  retention_days: null
  copy: null
auth:
  default_method: null
  session_ttl: null
  skip_confirm: null
  auto_mint_token: null
  use_biometrics: null
  biometrics_only_when_locked: null
  cli_enforce_policy: null
keyring:
  dedicated: null
  name: null
"#;
        assert_eq!(parse(yaml).unwrap(), Config::default());
        assert_eq!(parse_strict(yaml).unwrap(), Config::default());
    }
}
