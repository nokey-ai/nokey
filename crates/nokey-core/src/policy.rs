use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::SystemTime;

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::agent::{self, Agent};

/// Characters that a terminal does not show, or that change how the text around
/// them is shown. Emoji variation selectors (U+FE00 to U+FE0F) are harmless.
static HIDDEN_CHAR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"[[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]--[\n\t\x{FE00}-\x{FE0F}]]",
    )
    .expect("valid hidden character regex")
});

static SECRET_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\$|\$([A-Za-z_][A-Za-z0-9_]*)").expect("valid secret ref regex")
});

/// Syntax error in a `path_match` glob pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("syntax error in pattern")]
pub struct BadPatternError;

/// Denial returned when a command is not permitted to access a secret.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "policy denied: command {command:?} is not allowed to access secret {secret:?}{}",
    if *.scoped { " with these arguments in this directory" } else { "" }
)]
pub struct Denial {
    pub command: String,
    pub secret: String,
    /// A rule covers the command and secret, but not the arguments or directory.
    pub scoped: bool,
}

impl Denial {
    /// Returns a hint for the agent that was denied: who decides, and where.
    ///
    /// It deliberately gives no rule to add and no command to run. An agent
    /// relays what it reads, and should not talk its user through widening
    /// its own access.
    #[must_use]
    pub fn hint(&self, policy_path: &str) -> String {
        let path_display = if policy_path.is_empty() {
            "policies.yaml in the nokey config directory"
        } else {
            policy_path
        };
        format!(
            "Only the user can change this, in {path_display}. Tell them what was denied and why you need it; do not edit the file yourself."
        )
    }
}

/// Errors returned when loading, validating, or enforcing `policies.yaml`.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to read or stat the policy file.
    #[error("failed to read policy file: {0}")]
    Io(#[from] std::io::Error),

    /// Failed to parse the YAML policy file.
    #[error("failed to parse policy file: {0}")]
    Parse(String),

    /// Strict policy parsing encountered unknown YAML keys.
    #[error("failed to parse policy file: unknown field(s): {0}")]
    UnknownField(String),

    /// Semantic validation failed on policy rules or proxy rules.
    #[error("{0}")]
    Validation(String),

    /// Policy digest does not match the approved digest in the trust store.
    #[error("{}", not_approved_message(.path, *.removed))]
    NotApproved { path: PathBuf, removed: bool },

    /// Command is denied access to a requested secret.
    #[error(transparent)]
    Denied(#[from] Denial),

    /// Failed to obtain the approved digest from the trust store.
    #[error("failed to read the approved policy digest: {0}")]
    ApprovedDigest(String),
}

fn not_approved_message(path: &Path, removed: bool) -> String {
    if removed {
        format!(
            "{} was removed after it was approved; restore it, or run 'nokey policy approve' in a terminal to approve running without one",
            path.display()
        )
    } else {
        format!(
            "{} has not been approved in its current form; review it and run 'nokey policy approve' in a terminal",
            path.display()
        )
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Reads a key that narrows a rule. Unlike an omitted key, an empty one is an
/// error, so that commenting out its values can't widen the rule.
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Controls whether user approval is required before secret injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalMode {
    #[default]
    Unset,
    Always,
    Never,
}

impl ApprovalMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unset => "",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

impl fmt::Display for ApprovalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for ApprovalMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ApprovalMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt.as_deref() {
            None | Some("") => Ok(Self::Unset),
            Some("always") => Ok(Self::Always),
            Some("never") => Ok(Self::Never),
            Some(other) => Err(serde::de::Error::custom(format!(
                "invalid approval mode {other:?} (must be \"always\", \"never\", or omitted)"
            ))),
        }
    }
}

/// Maps a set of command patterns to the secret patterns they may access.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Rule {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub commands: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secrets: Vec<String>,
    /// Argument prefixes the rule is limited to; `None` allows any arguments.
    #[serde(
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub args: Option<Vec<Vec<String>>>,
    /// Directories the command must run in or under; `None` allows any.
    #[serde(
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub dirs: Option<Vec<PathBuf>>,
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub token_required: bool,
}

impl Rule {
    fn covers(&self, call: &Invocation<'_>, secret: &str) -> bool {
        matches_command_list(&call.key, &self.commands) && matches_any(secret, &self.secrets)
    }

    /// Reports whether the rule lets `call` use `secret`.
    ///
    /// Arguments are compared one by one with the argument vector, never with
    /// a joined string. A rule directory that can't be resolved matches nothing.
    fn matches(&self, call: &Invocation<'_>, secret: &str) -> bool {
        self.covers(call, secret)
            && self.args.as_ref().is_none_or(|prefixes| {
                prefixes
                    .iter()
                    .any(|prefix| call.args.starts_with(prefix.as_slice()))
            })
            && self.dirs.as_ref().is_none_or(|dirs| {
                call.dir.as_deref().is_some_and(|cwd| {
                    dirs.iter()
                        .any(|dir| std::fs::canonicalize(dir).is_ok_and(|dir| cwd.starts_with(dir)))
                })
            })
    }
}

/// A command as it is about to run, which policy rules are matched against.
#[derive(Debug, Clone)]
pub struct Invocation<'a> {
    command: &'a str,
    key: String,
    args: &'a [String],
    dir: Option<PathBuf>,
}

impl<'a> Invocation<'a> {
    /// Describes running `command` with `args` in `dir`, where an empty `dir`
    /// is the directory of the nokey process itself.
    ///
    /// The directory is resolved to its real path, so a symlink or `..` can't
    /// place it under a directory it is not in. One that can't be resolved
    /// matches no rule that has `dirs`.
    #[must_use]
    pub fn new(command: &'a str, args: &'a [String], dir: &str) -> Self {
        let dir = if dir.is_empty() {
            std::env::current_dir()
        } else {
            Ok(PathBuf::from(dir))
        };
        Self {
            command,
            key: command_key(command),
            args,
            dir: dir.and_then(std::fs::canonicalize).ok(),
        }
    }

    /// The command as it was given.
    #[must_use]
    pub fn command(&self) -> &'a str {
        self.command
    }
}

/// Configures the HTTP/HTTPS intercept proxy rules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyPolicy {
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<ProxyRule>,
}

/// Maps host patterns to headers injected by the intercept proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyRule {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub hosts: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub ports: Vec<i32>,
    /// HTTP methods the rule injects for; empty means every method.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub methods: Vec<String>,
    /// Path patterns the rule injects for; empty means every path.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub paths: Vec<String>,
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(skip)]
    pub secrets: Vec<String>,
}

impl ProxyRule {
    /// Reports whether `host` matches any of the rule's host patterns.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        matches_any(host, &self.hosts)
    }

    /// Reports whether the rule injects headers on `port` (`443` if `ports` is empty).
    #[must_use]
    pub fn allows_port(&self, port: i32) -> bool {
        if self.ports.is_empty() {
            return port == 443;
        }
        self.ports.contains(&port)
    }

    /// Reports whether the rule injects headers for `method` (any method if
    /// `methods` is empty). Methods are case-sensitive, as in HTTP.
    #[must_use]
    pub fn allows_method(&self, method: &str) -> bool {
        self.methods.is_empty() || self.methods.iter().any(|m| m == method)
    }

    /// Reports whether the rule injects headers for `path` (any path if
    /// `paths` is empty). `path` must be the decoded path without its query
    /// string. Matching is case-sensitive.
    #[must_use]
    pub fn allows_path(&self, path: &str) -> bool {
        self.paths.is_empty() || self.paths.iter().any(|p| match_request_path(p, path))
    }
}

/// Matches `path` against a proxy rule path pattern: `*` matches within one
/// path segment, and a final `/**` matches the path before it and everything
/// below.
fn match_request_path(pattern: &str, path: &str) -> bool {
    let Some(prefix) = pattern.strip_suffix("/**") else {
        return path_match(pattern, path).unwrap_or(false);
    };
    let depth = prefix.matches('/').count();
    let head = path
        .match_indices('/')
        .nth(depth)
        .map_or(path, |(end, _)| &path[..end]);
    prefix.is_empty() || path_match(prefix, head).unwrap_or(false)
}

/// Checks a proxy rule path pattern. Patterns are plain paths in which only
/// `*` is special, so that what a pattern covers can be read off it.
fn validate_path_pattern(pattern: &str) -> Result<(), &'static str> {
    let Some(rest) = pattern.strip_prefix('/') else {
        return Err("must start with /");
    };
    if pattern.contains(['?', '#', '%', '\\', '[', ']']) {
        return Err(
            "must be a plain path: no query string, percent-encoding, backslash or brackets",
        );
    }
    let segments: Vec<&str> = rest.split('/').collect();
    for (i, segment) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        if matches!(*segment, "." | "..") || (segment.is_empty() && !last) {
            return Err("must not contain empty, . or .. segments");
        }
        if segment.contains("**") && !(last && *segment == "**") {
            return Err("may use ** only as its last segment");
        }
    }
    Ok(())
}

/// Access-control policy loaded from `policies.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    #[serde(default)]
    pub approval: ApprovalMode,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub proxy: Option<ProxyPolicy>,
    /// The `agents:` section as written. Only [`Policy::agents`] gives it a
    /// meaning, so a section this version can't read stops agents and nothing else.
    #[serde(
        default,
        rename = "agents",
        skip_serializing_if = "serde_yaml_ng::Value::is_null"
    )]
    pub agents_section: serde_yaml_ng::Value,
}

impl Policy {
    /// Returns `true` if any of `secret_names` requires user approval for `call`.
    ///
    /// Fail-closed: if a secret has no matching rule, returns `true`. A matched
    /// rule without `approval` takes the top-level value; if both are unset it
    /// prompts, so only an explicit `never` skips approval.
    #[must_use]
    pub fn requires_approval(&self, call: &Invocation<'_>, secret_names: &[String]) -> bool {
        secret_names
            .iter()
            .any(|secret| self.secret_requires_approval(call, secret))
    }

    fn secret_requires_approval(&self, call: &Invocation<'_>, secret: &str) -> bool {
        self.first_match(call, secret).is_none_or(|rule| {
            let mode = if rule.approval == ApprovalMode::Unset {
                self.approval
            } else {
                rule.approval
            };
            mode != ApprovalMode::Never
        })
    }

    fn first_match(&self, call: &Invocation<'_>, secret: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.matches(call, secret))
    }

    /// Returns `true` if any of `secret_names` requires a valid access token for `call`.
    #[must_use]
    pub fn requires_token(&self, call: &Invocation<'_>, secret_names: &[String]) -> bool {
        secret_names.iter().any(|secret| {
            self.first_match(call, secret)
                .is_some_and(|rule| rule.token_required)
        })
    }

    /// Verifies that `call` is allowed to access all requested `secret_names`.
    /// Empty `secret_names` are always allowed.
    pub fn check(&self, call: &Invocation<'_>, secret_names: &[String]) -> Result<(), PolicyError> {
        for secret in secret_names {
            if self.first_match(call, secret).is_none() {
                return Err(PolicyError::Denied(Denial {
                    command: call.key.clone(),
                    secret: secret.clone(),
                    scoped: self.rules.iter().any(|rule| rule.covers(call, secret)),
                }));
            }
        }
        Ok(())
    }

    /// Returns the enrolled agents. No other rule applies to them, and their
    /// grants apply to nobody else.
    pub fn agents(&self) -> Result<Vec<Agent>, PolicyError> {
        agent::parse_agents(&self.agents_section)
    }

    /// Returns the proxy rules slice if configured.
    #[must_use]
    pub fn proxy_rules(&self) -> &[ProxyRule] {
        self.proxy.as_ref().map_or(&[], |p| p.rules.as_slice())
    }
}

/// Computes the lowercase hex SHA-256 digest of policy file contents.
#[must_use]
pub fn digest(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Returns the `policies.yaml` path inside `config_dir`.
#[must_use]
pub fn path(config_dir: &Path) -> PathBuf {
    config_dir.join("policies.yaml")
}

/// Reads `config_dir/policies.yaml` without checking approval.
///
/// Returns `Ok(None)` if the file does not exist (allow-all).
/// Returns `Ok(Some(Policy::default()))` if the file exists and is empty/whitespace.
pub fn load(config_dir: &Path) -> Result<Option<Policy>, PolicyError> {
    let p = path(config_dir);
    let data = match std::fs::read(&p) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PolicyError::Io(e)),
    };
    parse(&data).map(Some)
}

/// Reads `config_dir/policies.yaml` only if its SHA-256 digest matches `approved_digest`.
///
/// If the file does not exist and `approved_digest` is empty, returns `Ok(None)`.
/// If the file does not exist and `approved_digest` is non-empty, returns
/// `Err(PolicyError::NotApproved { path, removed: true })`.
pub fn load_approved(
    config_dir: &Path,
    approved_digest: &str,
) -> Result<Option<Policy>, PolicyError> {
    let p = path(config_dir);
    let data = match std::fs::read(&p) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !approved_digest.is_empty() {
                return Err(PolicyError::NotApproved {
                    path: p,
                    removed: true,
                });
            }
            return Ok(None);
        }
        Err(e) => return Err(PolicyError::Io(e)),
    };
    if digest(&data) != approved_digest {
        return Err(PolicyError::NotApproved {
            path: p,
            removed: false,
        });
    }
    parse(&data).map(Some)
}

/// Parses and validates policy file bytes. Empty/whitespace/null YAML yields `Policy::default()`.
pub fn parse(data: &[u8]) -> Result<Policy, PolicyError> {
    let text =
        std::str::from_utf8(data).map_err(|e| PolicyError::Parse(format!("invalid UTF-8: {e}")))?;
    let pol: Option<Policy> =
        serde_yaml_ng::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
    let mut pol = pol.unwrap_or_default();
    validate_policy(&mut pol)?;
    Ok(pol)
}

/// Reads `config_dir/policies.yaml` with strict validation, rejecting unknown YAML keys.
///
/// Returns `Ok(None)` if the file does not exist.
pub fn load_strict(config_dir: &Path) -> Result<Option<Policy>, PolicyError> {
    let p = path(config_dir);
    let data = match std::fs::read(&p) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(PolicyError::Io(e)),
    };
    parse_strict(&data).map(Some)
}

/// Returns `text` with the characters escaped that a terminal would hide or
/// obey.
#[must_use]
pub fn printable(text: &str) -> std::borrow::Cow<'_, str> {
    HIDDEN_CHAR_RE.replace_all(text, |found: &regex::Captures<'_>| {
        found[0].escape_default().to_string()
    })
}

/// Rejects text that would not look the way it is applied.
fn check_displayable(text: &str) -> Result<(), PolicyError> {
    for m in HIDDEN_CHAR_RE.find_iter(text) {
        // Windows line endings, and the byte order mark some editors add.
        let crlf = m.as_str() == "\r" && text[m.end()..].starts_with('\n');
        let bom = m.as_str() == "\u{FEFF}" && m.start() == 0;
        if crlf || bom {
            continue;
        }
        let line = text[..m.start()].matches('\n').count() + 1;
        let code = m.as_str().chars().next().map_or(0, u32::from);
        return Err(PolicyError::Validation(format!(
            "line {line} contains a hidden or control character (U+{code:04X}); remove it"
        )));
    }
    Ok(())
}

/// Rejects YAML anchors, aliases, tags and merge keys, which make a line mean
/// something other than what it says.
fn check_plain_yaml(text: &str, val: &serde_yaml_ng::Value) -> Result<(), PolicyError> {
    use serde_yaml_ng::Value;

    fn has_merge_key(val: &Value) -> bool {
        match val {
            Value::Sequence(items) => items.iter().any(has_merge_key),
            Value::Mapping(map) => map
                .iter()
                .any(|(k, v)| k.as_str() == Some("<<") || has_merge_key(v)),
            _ => false,
        }
    }
    fn replaced(val: &Value, ch: char) -> Value {
        match val {
            Value::String(s) => Value::String(s.replace(ch, "_")),
            Value::Sequence(items) => items.iter().map(|v| replaced(v, ch)).collect(),
            Value::Mapping(map) => Value::Mapping(
                map.iter()
                    .map(|(k, v)| (replaced(k, ch), replaced(v, ch)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let refuse = |what: &str| {
        Err(PolicyError::Validation(format!(
            "YAML {what} are not allowed in policies.yaml; write the values out, and put quotes around values that contain & or !"
        )))
    };

    // The parser resolves anchors and standard tags without reporting them.
    // Replacing their marker with a letter changes the document, unless every
    // marker was ordinary text inside a value or a comment. An alias needs an
    // anchor, so this finds those too.
    for (marker, what) in [('&', "anchors and aliases"), ('!', "tags")] {
        if !text.contains(marker) {
            continue;
        }
        let plain = serde_yaml_ng::from_str::<Value>(&text.replace(marker, "_"));
        if plain.ok() != Some(replaced(val, marker)) {
            return refuse(what);
        }
    }
    if has_merge_key(val) {
        return refuse("merge keys");
    }
    Ok(())
}

/// Strictly parses and validates policy bytes, rejecting empty input, unknown
/// YAML keys and anything that would not be shown faithfully for approval.
pub fn parse_strict(data: &[u8]) -> Result<Policy, PolicyError> {
    let text =
        std::str::from_utf8(data).map_err(|e| PolicyError::Parse(format!("invalid UTF-8: {e}")))?;
    check_displayable(text)?;
    let val: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
    if val.is_null() {
        return Err(PolicyError::Parse("EOF".to_string()));
    }
    check_plain_yaml(text, &val)?;
    let deserializer = serde_yaml_ng::Deserializer::from_str(text);
    let mut unknown_fields = Vec::new();
    let mut pol: Policy = serde_ignored::deserialize(deserializer, |p| {
        unknown_fields.push(p.to_string());
    })
    .map_err(|e| PolicyError::Parse(e.to_string()))?;

    if !unknown_fields.is_empty() {
        return Err(PolicyError::UnknownField(unknown_fields.join(", ")));
    }

    validate_policy(&mut pol)?;
    pol.agents()?;
    Ok(pol)
}

/// Returns the names of the secrets a header value refers to as `$NAME`.
/// `$$` stands for a plain dollar sign.
pub(crate) fn secret_refs(value: &str) -> Vec<String> {
    SECRET_REF_RE
        .captures_iter(value)
        .filter_map(|caps| caps.get(1))
        .map(|name| name.as_str().to_string())
        .collect()
}

fn validate_policy(pol: &mut Policy) -> Result<(), PolicyError> {
    for (i, rule) in pol.rules.iter().enumerate() {
        if rule.commands.is_empty() {
            return Err(PolicyError::Validation(format!(
                "policy rule {i}: commands must not be empty"
            )));
        }
        if rule.secrets.is_empty() {
            return Err(PolicyError::Validation(format!(
                "policy rule {i}: secrets must not be empty"
            )));
        }
        if let Some(prefixes) = &rule.args
            && (prefixes.is_empty() || prefixes.iter().any(Vec::is_empty))
        {
            return Err(PolicyError::Validation(format!(
                "policy rule {i}: args must list at least one argument; omit args to allow any arguments"
            )));
        }
        if let Some(dirs) = &rule.dirs {
            if dirs.is_empty() {
                return Err(PolicyError::Validation(format!(
                    "policy rule {i}: dirs must not be empty; omit dirs to allow any directory"
                )));
            }
            if let Some(dir) = dirs.iter().find(|dir| {
                !dir.is_absolute() || dir.components().any(|c| c == Component::ParentDir)
            }) {
                return Err(PolicyError::Validation(format!(
                    "policy rule {i}: dirs entry {:?} must be an absolute path without '..'",
                    dir.display()
                )));
            }
        }
    }

    if let Some(proxy) = pol.proxy.as_mut() {
        validate_proxy_rules(proxy)?;
    }

    Ok(())
}

/// Validates all proxy rules and populates each rule's `secrets` field from `$SECRET_NAME`
/// header references (ignoring `$$` literal dollar escapes).
pub fn validate_proxy_rules(pp: &mut ProxyPolicy) -> Result<(), PolicyError> {
    if pp.approval == ApprovalMode::Always {
        return Err(PolicyError::Validation(
            "proxy global: approval: always is not supported — the proxy cannot prompt, so use approval: never or omit it".to_string(),
        ));
    }

    for (i, rule) in pp.rules.iter_mut().enumerate() {
        if rule.hosts.is_empty() {
            return Err(PolicyError::Validation(format!(
                "proxy rule {i}: hosts must not be empty"
            )));
        }
        if rule.headers.is_empty() {
            return Err(PolicyError::Validation(format!(
                "proxy rule {i}: headers must not be empty"
            )));
        }
        if rule.approval == ApprovalMode::Always {
            return Err(PolicyError::Validation(format!(
                "proxy rule {i}: approval: always is not supported — the proxy cannot prompt, so use approval: never or omit it"
            )));
        }
        for &port in &rule.ports {
            if !(1..=65535).contains(&port) {
                return Err(PolicyError::Validation(format!(
                    "proxy rule {i}: port {port} is out of range (1-65535)"
                )));
            }
        }

        for method in &mut rule.methods {
            if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(PolicyError::Validation(format!(
                    "proxy rule {i}: method {method:?} is not an HTTP method name"
                )));
            }
            method.make_ascii_uppercase();
        }
        for path in &rule.paths {
            if let Err(why) = validate_path_pattern(path) {
                return Err(PolicyError::Validation(format!(
                    "proxy rule {i}: path {path:?} {why}"
                )));
            }
        }

        rule.secrets.clear();
        let mut seen = HashSet::new();
        for val in rule.headers.values() {
            for caps in SECRET_REF_RE.captures_iter(val) {
                if let Some(m) = caps.get(1) {
                    let name = m.as_str();
                    if !name.is_empty() && seen.insert(name.to_string()) {
                        rule.secrets.push(name.to_string());
                    }
                }
            }
        }
        if rule.secrets.is_empty() {
            return Err(PolicyError::Validation(format!(
                "proxy rule {i}: headers must reference at least one secret ($SECRET_NAME)"
            )));
        }
    }

    Ok(())
}

/// Normalizes a command into its policy key: bare names stay as-is, while paths
/// (containing `/` or `std::path::MAIN_SEPARATOR`) are made lexically absolute
/// and `.` / `..` segments are collapsed without resolving symlinks or checking disk.
#[must_use]
pub fn command_key(command: &str) -> String {
    if !is_path(command) {
        return command.to_string();
    }
    let abs = std::path::absolute(command).unwrap_or_else(|_| PathBuf::from(command));
    clean_lexical_path(&abs).to_string_lossy().into_owned()
}

fn clean_lexical_path(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    let mut has_root = false;

    for comp in path.components() {
        match comp {
            Component::Prefix(_) => stack.push(comp),
            Component::RootDir => {
                has_root = true;
                stack.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(Component::Normal(_)) = stack.last() {
                    stack.pop();
                } else if !has_root {
                    stack.push(comp);
                }
            }
            Component::Normal(_) => stack.push(comp),
        }
    }

    if stack.is_empty() {
        PathBuf::from(".")
    } else {
        stack.into_iter().collect()
    }
}

fn is_path(s: &str) -> bool {
    s.contains('/') || s.contains(std::path::MAIN_SEPARATOR)
}

fn to_slash(s: &str) -> String {
    if std::path::MAIN_SEPARATOR == '/' {
        s.to_string()
    } else {
        s.replace(std::path::MAIN_SEPARATOR, "/")
    }
}

/// Reports whether `pattern` covers `key` (produced by [`command_key`]).
///
/// `"*"` matches every command. Otherwise bare patterns only match bare keys,
/// path patterns only match path keys, and glob matching uses Go `path.Match`.
#[must_use]
pub fn match_command(pattern: &str, key: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if is_path(pattern) != is_path(key) {
        return false;
    }
    let p = to_slash(pattern);
    let k = to_slash(key);
    path_match(&p, &k).unwrap_or(false)
}

fn matches_command_list(key: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| match_command(pattern, key))
}

fn matches_any(value: &str, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|pattern| path_match(pattern, value).unwrap_or(false))
}

/// Pure-Rust implementation of Go's `path.Match` glob matching.
///
/// Supports `*` (any sequence of non-`/` characters), `?` (any single non-`/` character),
/// `[...]` character classes (with optional leading `^` negation and `lo-hi` ranges),
/// and `\` character escapes. Malformed patterns return `Err(BadPatternError)`.
pub fn path_match(pattern: &str, name: &str) -> Result<bool, BadPatternError> {
    let mut pattern = pattern.as_bytes();
    let mut name = name.as_bytes();

    'outer: while !pattern.is_empty() {
        let (star, chunk, rest_pattern) = scan_chunk(pattern);
        pattern = rest_pattern;
        if star && chunk.is_empty() {
            return Ok(!name.contains(&b'/'));
        }
        if let Some(t) = match_chunk(chunk, name)?
            && (t.is_empty() || !pattern.is_empty())
        {
            name = t;
            continue;
        }
        if star {
            let mut i = 0;
            while i < name.len() && name[i] != b'/' {
                let step = decode_char(&name[i..]).map_or(1, |(_, n)| n);
                if let Some(t) = match_chunk(chunk, &name[i + step..])? {
                    if pattern.is_empty() && !t.is_empty() {
                        i += step;
                        continue;
                    }
                    name = t;
                    continue 'outer;
                }
                i += step;
            }
        }
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(pattern);
            pattern = rest;
            match_chunk(chunk, &[])?;
        }
        return Ok(false);
    }

    Ok(name.is_empty())
}

fn scan_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' => {
                if i + 1 < pattern.len() {
                    i += 1;
                }
            }
            b'[' => inrange = true,
            b']' => inrange = false,
            b'*' if !inrange => {
                return (star, &pattern[..i], &pattern[i..]);
            }
            _ => {}
        }
        i += 1;
    }
    (star, pattern, &[])
}

fn match_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> Result<Option<&'a [u8]>, BadPatternError> {
    let mut failed = false;
    while !chunk.is_empty() {
        failed = failed || s.is_empty();
        match chunk[0] {
            b'[' => {
                let mut r = '\0';
                if !failed {
                    let (ch, n) = decode_char(s).ok_or(BadPatternError)?;
                    r = ch;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let mut negated = false;
                if chunk.first() == Some(&b'^') {
                    negated = true;
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0usize;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, next_chunk) = get_esc(chunk)?;
                    chunk = next_chunk;
                    let mut hi = lo;
                    if chunk.first() == Some(&b'-') {
                        let (hi_val, next_chunk) = get_esc(&chunk[1..])?;
                        hi = hi_val;
                        chunk = next_chunk;
                    }
                    matched = matched || (lo <= r && r <= hi);
                    nrange += 1;
                }
                failed = failed || (matched == negated);
            }
            b'?' => {
                if !failed {
                    failed = s[0] == b'/';
                    let (_, n) = decode_char(s).unwrap_or(('\0', 1));
                    s = &s[n..];
                }
                chunk = &chunk[1..];
            }
            b'\\' => {
                chunk = &chunk[1..];
                if chunk.is_empty() {
                    return Err(BadPatternError);
                }
                if !failed {
                    failed = chunk[0] != s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
            c => {
                if !failed {
                    failed = c != s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    if failed { Ok(None) } else { Ok(Some(s)) }
}

fn get_esc(mut chunk: &[u8]) -> Result<(char, &[u8]), BadPatternError> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return Err(BadPatternError);
    }
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return Err(BadPatternError);
        }
    }
    let (ch, n) = decode_char(chunk).ok_or(BadPatternError)?;
    let nchunk = &chunk[n..];
    if nchunk.is_empty() {
        return Err(BadPatternError);
    }
    Ok((ch, nchunk))
}

fn decode_char(b: &[u8]) -> Option<(char, usize)> {
    let first = *b.first()?;
    if first < 0x80 {
        return Some((first as char, 1));
    }
    let width = if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let slice = b.get(..width)?;
    let s = std::str::from_utf8(slice).ok()?;
    let ch = s.chars().next()?;
    Some((ch, width))
}

type ApprovedDigestFn = Box<dyn Fn() -> Result<String, String> + Send + Sync>;

#[derive(Debug, Default)]
struct ReloadState {
    last_mod: Option<SystemTime>,
    last_size: u64,
    exists: bool,
    pending: bool,
}

/// Thread-safe hot-reloading store holding the currently approved [`Policy`].
///
/// Only applies `policies.yaml` edits whose SHA-256 digest matches the value
/// returned by `approved_fn`. On reload failure or unapproved changes, keeps the
/// previously applied policy.
pub struct PolicyStore {
    config_dir: PathBuf,
    approved: ApprovedDigestFn,
    current: RwLock<Option<Arc<Policy>>>,
    state: Mutex<ReloadState>,
}

impl PolicyStore {
    /// Constructs a `PolicyStore` for `config_dir/policies.yaml` and performs an initial load.
    ///
    /// An unapproved file is not fatal: logs a warning to stderr and starts with `None`.
    pub fn new<F, E>(config_dir: impl Into<PathBuf>, approved: F) -> Result<Self, PolicyError>
    where
        F: Fn() -> Result<String, E> + Send + Sync + 'static,
        E: fmt::Display,
    {
        let store = Self {
            config_dir: config_dir.into(),
            approved: Box::new(move || approved().map_err(|e| e.to_string())),
            current: RwLock::new(None),
            state: Mutex::new(ReloadState::default()),
        };

        {
            let mut st = store
                .state
                .lock()
                .expect("policy store state lock poisoned");
            if let Err(err) = store.load_locked(&mut st) {
                match err {
                    PolicyError::NotApproved { .. } => {
                        eprintln!(
                            "Warning: {err}. Until then no policy is applied, so every secret access asks for approval."
                        );
                    }
                    other => return Err(other),
                }
            }
        }

        Ok(store)
    }

    /// Returns the most recently applied [`Policy`] without touching the filesystem.
    #[must_use]
    pub fn get(&self) -> Option<Arc<Policy>> {
        self.current
            .read()
            .expect("policy store current lock poisoned")
            .clone()
    }

    /// Checks for policy file / approval changes and returns the currently applied [`Policy`].
    ///
    /// Reload errors are logged to stderr while preserving the previous policy.
    #[must_use]
    pub fn current(&self) -> Option<Arc<Policy>> {
        if let Err(err) = self.maybe_reload() {
            eprintln!("Warning: policy not reloaded: {err}");
        }
        self.get()
    }

    /// Stats `policies.yaml` and reloads if existence/mtime/size changed or approval was pending.
    ///
    /// Unapproved changes are reported once until the file or approval changes.
    pub fn maybe_reload(&self) -> Result<(), PolicyError> {
        let mut st = self.state.lock().expect("policy store state lock poisoned");
        let p = path(&self.config_dir);
        let (exists, mod_time, size) = match std::fs::metadata(&p) {
            Ok(meta) => (true, meta.modified().ok(), meta.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (false, None, 0),
            Err(e) => return Err(PolicyError::Io(e)),
        };

        let changed =
            exists != st.exists || (exists && (mod_time != st.last_mod || size != st.last_size));
        if !changed && !st.pending {
            return Ok(());
        }
        let was_pending = st.pending && !changed;

        match self.load_locked(&mut st) {
            Err(PolicyError::NotApproved { .. }) if was_pending => Ok(()),
            other => other,
        }
    }

    fn load_locked(&self, st: &mut ReloadState) -> Result<(), PolicyError> {
        let p = path(&self.config_dir);
        match std::fs::metadata(&p) {
            Ok(meta) => {
                st.exists = true;
                st.last_mod = meta.modified().ok();
                st.last_size = meta.len();
            }
            Err(_) => {
                st.exists = false;
                st.last_mod = None;
                st.last_size = 0;
            }
        }

        let approved_digest = match (self.approved)() {
            Ok(d) => d,
            Err(err) => {
                st.pending = true;
                return Err(PolicyError::ApprovedDigest(err));
            }
        };

        match load_approved(&self.config_dir, &approved_digest) {
            Ok(pol) => {
                st.pending = false;
                *self
                    .current
                    .write()
                    .expect("policy store current lock poisoned") = pol.map(Arc::new);
                Ok(())
            }
            Err(err) => {
                st.pending = matches!(err, PolicyError::NotApproved { .. });
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parse_strict_rejects_what_cannot_be_shown() {
        let rule = "rules:\n  - commands: [\"a&b!\", '!x & y', p&q!]\n    secrets: [\"A\"]\n";
        for ok in [
            rule.to_string(),
            rule.replace('\n', "\r\n"),
            format!("\u{FEFF}{rule}"),
            format!("# caf\u{e9} \u{26a0}\u{fe0f} R&D!\n{rule}"),
        ] {
            parse_strict(ok.as_bytes()).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        for bad in [
            "\u{1b}[2K",
            "\u{8}",
            "\r",
            "\u{7f}",
            "\u{9b}",
            "\u{202e}",
            "\u{2066}",
            "\u{200b}",
            "\u{200d}",
            "\u{2028}",
            "\u{3164}",
            "\u{e0041}",
            "\u{FEFF}",
        ] {
            let err = parse_strict(format!("{rule}# {bad} x\n").as_bytes())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("hidden or control") || err.contains("parse"),
                "{bad:?}: {err}"
            );
        }
        let err = parse_strict(format!("{rule}# \u{202e}\n").as_bytes()).unwrap_err();
        assert_eq!(
            err.to_string(),
            "line 4 contains a hidden or control character (U+202E); remove it"
        );
    }

    #[test]
    fn parse_strict_rejects_indirect_yaml() {
        for (yaml, want) in [
            (
                "rules:\n  - commands: &c [\"*\"]\n    secrets: *c\n",
                "anchors and aliases",
            ),
            (
                "rules:\n  - &r\n    commands: [\"a\"]\n    secrets: [\"A\"]\n  - *r\n",
                "anchors and aliases",
            ),
            (
                "rules:\n  - &r\n    commands: [\"a\"]\n    secrets: [\"A\"]\n  - &r\n    commands: [\"b\"]\n    secrets: [\"B\"]\n  - *r\n",
                "anchors and aliases",
            ),
            (
                "rules:\n  - <<: {commands: [\"a\"]}\n    secrets: [\"A\"]\n",
                "merge keys",
            ),
            (
                "rules:\n  - commands: !x [\"a\"]\n    secrets: [\"A\"]\n",
                "tags",
            ),
            (
                "rules:\n  - commands: [!!str a]\n    secrets: [\"A\"]\n",
                "tags",
            ),
            (
                "rules:\n  - commands: [&unused a]\n    secrets: [\"A\"]\n",
                "anchors and aliases",
            ),
        ] {
            let err = parse_strict(yaml.as_bytes()).unwrap_err().to_string();
            assert!(err.contains(want), "{yaml}: {err}");
        }
    }

    #[test]
    fn path_match_semantics_match_go() {
        let cases = [
            ("abc", "abc", Ok(true)),
            ("*", "abc", Ok(true)),
            ("*c", "abc", Ok(true)),
            ("a*", "a", Ok(true)),
            ("a*", "abc", Ok(true)),
            ("a*", "ab/c", Ok(false)),
            ("a*/b", "abc/b", Ok(true)),
            ("a*/b", "a/c/b", Ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxe/f", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/f", Ok(true)),
            ("a*b*c*d*e*/f", "axbxcxdxe/xxx/f", Ok(false)),
            ("a*b*c*d*e*/f", "axbxcxdxexxx/fff", Ok(false)),
            ("a*b?c*x", "abxbbxdbxebxczzx", Ok(true)),
            ("a*b?c*x", "abxbbxdbxebxczzy", Ok(false)),
            ("ab[c]", "abc", Ok(true)),
            ("ab[b-d]", "abc", Ok(true)),
            ("ab[e-g]", "abc", Ok(false)),
            ("ab[^c]", "abc", Ok(false)),
            ("ab[^b-d]", "abc", Ok(false)),
            ("ab[^e-g]", "abc", Ok(true)),
            ("a\\*b", "a*b", Ok(true)),
            ("a\\*b", "axb", Ok(false)),
            ("a?b", "a/b", Ok(false)),
            ("a?b", "axb", Ok(true)),
            ("a[\\]a]", "a]", Ok(true)),
            ("a[\\-]", "a-", Ok(true)),
            ("a[x\\-]", "a-", Ok(true)),
            ("a[x\\-]", "ax", Ok(true)),
            ("a[\\-x]", "a-", Ok(true)),
            ("[]a]", "]", Err(BadPatternError)),
            ("[-]", "-", Err(BadPatternError)),
            ("[x-]", "x", Err(BadPatternError)),
            ("[-x]", "x", Err(BadPatternError)),
            ("\\", "a", Err(BadPatternError)),
            ("[a-b-c]", "a", Err(BadPatternError)),
            ("[", "a", Err(BadPatternError)),
            ("[^", "a", Err(BadPatternError)),
            ("[^bc", "a", Err(BadPatternError)),
            ("a[", "b", Err(BadPatternError)),
            ("a*[", "b", Err(BadPatternError)),
            ("*[", "", Err(BadPatternError)),
            ("*\\*\\*", "***", Ok(true)),
            ("a\\*b\\?", "a*b?", Ok(true)),
            ("*.example.com", "api.example.com", Ok(true)),
            ("*.example.com", "a.b.example.com", Ok(true)),
            ("*.example.com", "example.com", Ok(false)),
            ("AWS_*", "AWS_ACCESS_KEY_ID", Ok(true)),
            ("?", "é", Ok(true)),
            ("*a", "éa", Ok(true)),
        ];

        for (pat, name, expected) in cases {
            assert_eq!(
                path_match(pat, name),
                expected,
                "path_match({pat:?}, {name:?})"
            );
        }
    }

    #[test]
    fn command_key_and_matching() {
        assert_eq!(command_key("gh"), "gh");
        #[cfg(unix)]
        {
            assert_eq!(command_key("/usr/local/bin/../bin/gh"), "/usr/local/bin/gh");
            assert_eq!(
                command_key("/nonexistent/./dir/../bin/gh"),
                "/nonexistent/bin/gh"
            );
            assert_eq!(command_key("/.."), "/");
        }
        #[cfg(windows)]
        {
            assert_eq!(
                command_key(r"C:\usr\local\bin\..\bin\gh"),
                r"C:\usr\local\bin\gh"
            );
            assert_eq!(
                command_key(r"C:\nonexistent\.\dir\..\bin\gh"),
                r"C:\nonexistent\bin\gh"
            );
            assert_eq!(command_key(r"C:\.."), r"C:\");
        }

        assert!(match_command("*", "gh"));
        assert!(match_command("*", "/usr/bin/gh"));
        assert!(match_command("gh", "gh"));
        assert!(!match_command("gh", "/tmp/evil/gh"));
        assert!(!match_command("/usr/bin/gh", "gh"));
        assert!(match_command("/usr/local/bin/*", "/usr/local/bin/gh"));
        assert!(!match_command("/usr/local/bin/*", "/usr/local/bin/sub/gh"));
    }

    #[test]
    fn load_empty_vs_missing_vs_strict() {
        let dir = TempDir::new().unwrap();
        assert!(load(dir.path()).unwrap().is_none());
        assert!(load_strict(dir.path()).unwrap().is_none());

        // Empty existing policies.yaml -> Some(Policy::default()) (deny-all), NOT None.
        std::fs::write(path(dir.path()), "").unwrap();
        let pol = load(dir.path()).unwrap().expect("empty file returns Some");
        assert!(pol.rules.is_empty());
        assert!(
            pol.check(&Invocation::new("gh", &[], ""), &["TOKEN".to_string()])
                .is_err()
        );

        // parse_strict rejects empty input.
        assert!(load_strict(dir.path()).is_err());
        assert!(parse_strict(b"").is_err());
    }

    #[test]
    fn check_approval_and_token_semantics() {
        let pol = parse(
            br#"
approval: always
rules:
  - commands: ["gh"]
    secrets: ["GITHUB_TOKEN"]
    approval: never
    token_required: true
  - commands: ["aws"]
    secrets: ["AWS_*"]
"#,
        )
        .unwrap();

        assert!(
            pol.check(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()])
                .is_ok()
        );
        assert!(pol.check(&Invocation::new("gh", &[], ""), &[]).is_ok());
        let err = pol
            .check(&Invocation::new("gh", &[], ""), &["AWS_KEY".into()])
            .unwrap_err();
        assert!(matches!(err, PolicyError::Denied(_)));
        assert!(err.to_string().contains("policy denied"));

        assert!(!pol.requires_approval(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
        assert!(pol.requires_approval(&Invocation::new("aws", &[], ""), &["AWS_KEY".into()]));
        // Unmatched -> fail-closed true
        assert!(pol.requires_approval(&Invocation::new("curl", &[], ""), &["ANY".into()]));
        assert!(!pol.requires_approval(&Invocation::new("curl", &[], ""), &[]));

        assert!(pol.requires_token(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
        assert!(!pol.requires_token(&Invocation::new("aws", &[], ""), &["AWS_KEY".into()]));
        assert!(!pol.requires_token(&Invocation::new("curl", &[], ""), &["ANY".into()]));
    }

    #[test]
    fn omitted_approval_prompts() {
        // No approval anywhere: a matched rule must still prompt.
        let pol = parse(
            br#"
rules:
  - commands: ["gh"]
    secrets: ["GITHUB_TOKEN"]
  - commands: ["aws"]
    secrets: ["AWS_*"]
    approval: never
"#,
        )
        .unwrap();
        assert!(pol.requires_approval(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
        assert!(!pol.requires_approval(&Invocation::new("aws", &[], ""), &["AWS_KEY".into()]));

        // An explicit global value still applies to rules that omit theirs.
        let pol = parse(
            br#"
approval: never
rules:
  - commands: ["gh"]
    secrets: ["GITHUB_TOKEN"]
  - commands: ["aws"]
    secrets: ["AWS_*"]
    approval: always
"#,
        )
        .unwrap();
        assert!(!pol.requires_approval(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
        assert!(pol.requires_approval(&Invocation::new("aws", &[], ""), &["AWS_KEY".into()]));
    }

    #[test]
    fn proxy_rule_methods_and_paths() {
        let pol = parse(
            br#"
proxy:
  rules:
    - hosts: ["api.example.com"]
      headers: { Authorization: "Bearer $TOKEN" }
      methods: [get, Post]
      paths: ["/v1/models/**", "/v1/repos/*/issues", "/health"]
    - hosts: ["old.example.com"]
      headers: { Authorization: "Bearer $TOKEN" }
"#,
        )
        .unwrap();
        let rule = &pol.proxy_rules()[0];
        assert_eq!(rule.methods, ["GET", "POST"]);
        assert!(rule.allows_method("GET"));
        for method in ["get", "DELETE", ""] {
            assert!(!rule.allows_method(method), "{method}");
        }
        for path in [
            "/v1/models",
            "/v1/models/",
            "/v1/models/gpt/versions",
            "/v1/repos/nokey/issues",
            "/health",
        ] {
            assert!(rule.allows_path(path), "{path}");
        }
        for path in [
            "/",
            "/v1",
            "/v1/modelsx",
            "/v1/models-old/x",
            "/V1/models",
            "/v1/repos/a/b/issues",
            "/v1/repos/nokey/issues/1",
            "/health/",
            "/x/health",
        ] {
            assert!(!rule.allows_path(path), "{path}");
        }

        // A rule that sets neither keeps covering every method and path.
        let old = &pol.proxy_rules()[1];
        assert!(old.allows_method("DELETE") && old.allows_path("/any/../thing"));
        assert!(!serde_yaml_ng::to_string(old).unwrap().contains("methods"));

        let all = ProxyRule {
            paths: vec!["/**".into()],
            ..Default::default()
        };
        assert!(all.allows_path("/") && all.allows_path("/a/b"));
    }

    #[test]
    fn proxy_rule_methods_and_paths_are_validated() {
        for (field, why) in [
            (r#"methods: ["GET POST"]"#, "not an HTTP method name"),
            (r#"methods: [""]"#, "not an HTTP method name"),
            (r#"paths: ["v1"]"#, "must start with /"),
            (r#"paths: ["/v1?x=1"]"#, "plain path"),
            (r#"paths: ["/v1/%2e%2e"]"#, "plain path"),
            (r#"paths: ["/v1/[ab]"]"#, "plain path"),
            (r#"paths: ['/v1\x']"#, "plain path"),
            (r#"paths: ["/v1//x"]"#, "empty, . or .."),
            (r#"paths: ["/v1/../x"]"#, "empty, . or .."),
            (r#"paths: ["/v1/**/x"]"#, "only as its last segment"),
            (r#"paths: ["/v1/x**"]"#, "only as its last segment"),
        ] {
            let yaml = format!(
                "proxy:\n  rules:\n    - hosts: [\"a.example.com\"]\n      headers: {{ X: \"$T\" }}\n      {field}\n"
            );
            let err = parse(yaml.as_bytes()).unwrap_err().to_string();
            assert!(err.contains(why), "{field}: {err}");
        }
    }

    #[test]
    fn proxy_validation_and_helpers() {
        let pol = parse(
            br#"
proxy:
  approval: never
  rules:
    - hosts: ["api.openai.com"]
      headers:
        Authorization: "Bearer $OPENAI_API_KEY"
        X-Price: "$$100"
      ports: [443, 8443]
"#,
        )
        .unwrap();
        let rules = pol.proxy_rules();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].secrets, vec!["OPENAI_API_KEY"]);
        assert!(rules[0].matches_host("api.openai.com"));
        assert!(!rules[0].matches_host("other.com"));
        assert!(rules[0].allows_port(443));
        assert!(rules[0].allows_port(8443));
        assert!(!rules[0].allows_port(80));

        // Reject $$ only (no secret ref)
        assert!(
            parse(
                br#"
proxy:
  rules:
    - hosts: ["api.example.com"]
      headers:
        X-Price: "$$100"
"#,
            )
            .is_err()
        );

        // Reject out-of-range port
        assert!(
            parse(
                br#"
proxy:
  rules:
    - hosts: ["api.example.com"]
      headers:
        Authorization: "Bearer $KEY"
      ports: [70000]
"#,
            )
            .is_err()
        );
    }

    #[test]
    fn policy_store_approval_and_hot_reload() {
        let dir = TempDir::new().unwrap();
        let gh_policy = "rules:\n  - commands: [\"gh\"]\n    secrets: [\"GITHUB_TOKEN\"]\n";
        let open_policy = "approval: never\nrules:\n  - commands: [\"*\"]\n    secrets: [\"*\"]\n";

        std::fs::write(path(dir.path()), gh_policy).unwrap();
        let approved = Arc::new(Mutex::new(digest(gh_policy.as_bytes())));
        let approved_clone = Arc::clone(&approved);

        let store = PolicyStore::new(dir.path(), move || {
            Ok::<_, std::io::Error>(approved_clone.lock().unwrap().clone())
        })
        .unwrap();

        assert_eq!(store.get().unwrap().rules[0].commands, vec!["gh"]);

        // Write unapproved edit with bumped mtime/size
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(path(dir.path()), open_policy).unwrap();

        // Keeps previous approved policy; second call suppresses duplicate NotApproved error
        assert!(store.maybe_reload().is_err());
        assert!(store.maybe_reload().is_ok());
        assert_eq!(store.current().unwrap().rules[0].commands, vec!["gh"]);

        // Once approved, reload picks it up without rewriting the file
        *approved.lock().unwrap() = digest(open_policy.as_bytes());
        let updated = store.current().unwrap();
        assert_eq!(updated.rules[0].commands, vec!["*"]);

        // Deleting an approved file keeps the policy until approved digest is cleared
        std::fs::remove_file(path(dir.path())).unwrap();
        assert!(store.current().is_some());
        *approved.lock().unwrap() = String::new();
        assert!(store.current().is_none());
    }

    #[test]
    fn policy_store_retries_after_digest_read_error() {
        let dir = TempDir::new().unwrap();
        let gh_policy = "rules:\n  - commands: [\"gh\"]\n    secrets: [\"GITHUB_TOKEN\"]\n";
        std::fs::write(path(dir.path()), gh_policy).unwrap();

        let failing = Arc::new(AtomicBool::new(false));
        let failing_clone = Arc::clone(&failing);
        let approved_digest = Arc::new(Mutex::new(digest(gh_policy.as_bytes())));
        let approved_clone = Arc::clone(&approved_digest);

        let store = PolicyStore::new(dir.path(), move || {
            if failing_clone.load(Ordering::SeqCst) {
                Err("keyring locked")
            } else {
                Ok(approved_clone.lock().unwrap().clone())
            }
        })
        .unwrap();

        assert_eq!(store.get().unwrap().rules[0].commands, vec!["gh"]);

        let open_policy = "approval: never\nrules:\n  - commands: [\"*\"]\n    secrets: [\"*\"]\n";
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(path(dir.path()), open_policy).unwrap();
        *approved_digest.lock().unwrap() = digest(open_policy.as_bytes());

        failing.store(true, Ordering::SeqCst);
        assert!(store.maybe_reload().is_err());

        failing.store(false, Ordering::SeqCst);
        assert_eq!(store.current().unwrap().rules[0].commands, vec!["*"]);
    }

    #[test]
    fn clean_lexical_path_collapses_relative_segments() {
        let clean = |p: &str| clean_lexical_path(Path::new(p));
        assert_eq!(clean("a/./b/../c"), PathBuf::from("a/c"));
        assert_eq!(clean("../../x"), PathBuf::from("../../x"));
        assert_eq!(clean("a/.."), PathBuf::from("."));
        assert_eq!(clean("."), PathBuf::from("."));
        #[cfg(unix)]
        assert_eq!(clean("/../etc/./passwd"), PathBuf::from("/etc/passwd"));
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    const GH_PR_READ: &[u8] = br#"
rules:
  - commands: ["gh"]
    args: [["pr", "list"], ["pr", "view"]]
    secrets: ["GH_TOKEN"]
    approval: never
"#;

    #[test]
    fn args_rule_matches_a_prefix_of_the_argument_vector() {
        let pol = parse_strict(GH_PR_READ).unwrap();
        let secrets = ["GH_TOKEN".to_string()];
        let allowed = |list: &[&str]| {
            pol.check(&Invocation::new("gh", &args(list), ""), &secrets)
                .is_ok()
        };

        assert!(allowed(&["pr", "list"]));
        assert!(allowed(&["pr", "view", "12"]));
        // A prefix says nothing about what follows it.
        assert!(allowed(&["pr", "list", "--web", "-R", "other/repo"]));

        assert!(!allowed(&[]));
        assert!(!allowed(&["pr"]));
        assert!(!allowed(&["pr", "merge"]));
        assert!(!allowed(&["pr", "lis"]));
        assert!(!allowed(&["pr", "listing"]));
        assert!(!allowed(&["PR", "list"]));
        // Elements are compared one by one, never as a joined string.
        assert!(!allowed(&["pr list"]));
        assert!(!allowed(&["pr", "list --web"]));
        assert!(!allowed(&["p", "r", "list"]));
        // Anything in front of the prefix moves it out of place.
        assert!(!allowed(&["-R", "other/repo", "pr", "list"]));
        assert!(!allowed(&["--", "pr", "list"]));
        assert!(!allowed(&["", "pr", "list"]));

        let err = pol
            .check(
                &Invocation::new("gh", &args(&["pr", "merge"]), ""),
                &secrets,
            )
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "policy denied: command \"gh\" is not allowed to access secret \"GH_TOKEN\" with these arguments in this directory"
        );
        let err = pol
            .check(
                &Invocation::new("git", &args(&["pr", "list"]), ""),
                &secrets,
            )
            .unwrap_err();
        assert!(!err.to_string().contains("arguments"), "{err}");
    }

    #[test]
    fn rule_without_args_or_dirs_allows_any() {
        let pol = parse_strict(b"rules:\n  - commands: [gh]\n    secrets: [GH_TOKEN]\n").unwrap();
        assert_eq!((&pol.rules[0].args, &pol.rules[0].dirs), (&None, &None));
        let secrets = ["GH_TOKEN".to_string()];
        for list in [&[][..], &["pr", "merge"], &["--", "x"]] {
            for dir in ["", "/nonexistent/nokey-test"] {
                let call_args = args(list);
                assert!(
                    pol.check(&Invocation::new("gh", &call_args, dir), &secrets)
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn approval_and_token_follow_the_first_rule_that_matches_the_call() {
        let pol = parse(
            br#"
rules:
  - commands: ["gh"]
    args: [["pr", "list"]]
    secrets: ["GH_TOKEN"]
    approval: never
  - commands: ["gh"]
    secrets: ["GH_TOKEN"]
    token_required: true
"#,
        )
        .unwrap();
        let secrets = ["GH_TOKEN".to_string()];
        let (list, merge) = (args(&["pr", "list"]), args(&["pr", "merge"]));
        let (list, merge) = (
            Invocation::new("gh", &list, ""),
            Invocation::new("gh", &merge, ""),
        );
        assert!(pol.check(&list, &secrets).is_ok());
        assert!(pol.check(&merge, &secrets).is_ok());
        assert!(!pol.requires_approval(&list, &secrets));
        assert!(pol.requires_approval(&merge, &secrets));
        assert!(!pol.requires_token(&list, &secrets));
        assert!(pol.requires_token(&merge, &secrets));
    }

    #[test]
    fn args_and_dirs_must_be_usable_or_omitted() {
        let rule = |extra: &str| {
            parse(format!("rules:\n  - commands: [gh]\n    secrets: [A]\n    {extra}\n").as_bytes())
        };
        for extra in [
            "args:",
            "args: []",
            "args: [[]]",
            "args: [[pr], []]",
            "args: [pr, list]",
            "args: pr list",
            "dirs:",
            "dirs: []",
            "dirs: [work/repo]",
            "dirs: [\"~/work\"]",
            "dirs: [/work/../etc]",
            "dirs: /work",
        ] {
            assert!(rule(extra).is_err(), "{extra}");
        }
        assert!(rule("args: [[pr, list]]").is_ok());
        // An empty argument is an argument like any other.
        assert!(rule("args: [[\"\"]]").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn dirs_rule_matches_the_real_directory_and_its_subtree() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        for dir in ["repo/sub", "repo2", "other"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink(root.join("other"), root.join("repo/escape")).unwrap();
        std::os::unix::fs::symlink(root.join("repo"), root.join("alias")).unwrap();

        let pol_for = |dir: &str| {
            let yaml = format!(
                "rules:\n  - commands: [gh]\n    secrets: [A]\n    dirs: [\"{}\"]\n",
                root.join(dir).display()
            );
            parse_strict(yaml.as_bytes()).unwrap()
        };
        let secrets = ["A".to_string()];
        let allowed = |pol: &Policy, dir: &str| {
            let dir = root.join(dir);
            pol.check(&Invocation::new("gh", &[], dir.to_str().unwrap()), &secrets)
                .is_ok()
        };

        let pol = pol_for("repo");
        assert!(allowed(&pol, "repo"));
        assert!(allowed(&pol, "repo/sub"));
        assert!(allowed(&pol, "alias/sub"));
        assert!(allowed(&pol, "other/../repo"));
        // A sibling whose name starts the same is not inside.
        assert!(!allowed(&pol, "repo2"));
        assert!(!allowed(&pol, "other"));
        assert!(!allowed(&pol, ""));
        // Neither a symlink nor `..` leads out of the directory unnoticed.
        assert!(!allowed(&pol, "repo/escape"));
        assert!(!allowed(&pol, "repo/sub/../../other"));
        // A directory that can't be resolved is in no directory.
        assert!(!allowed(&pol, "repo/missing"));
        assert!(!allowed(&pol, "repo/missing/.."));

        // A rule directory is resolved too, and matches nothing if it is gone.
        assert!(allowed(&pol_for("alias"), "repo/sub"));
        assert!(!allowed(&pol_for("gone"), "repo"));
        assert!(!allowed(&pol_for("gone"), "gone"));
    }

    #[test]
    fn empty_dir_is_the_directory_of_this_process() {
        let cwd = std::env::current_dir().unwrap();
        let pol = Policy {
            rules: vec![Rule {
                commands: vec!["gh".into()],
                secrets: vec!["A".into()],
                dirs: Some(vec![cwd]),
                ..Default::default()
            }],
            ..Default::default()
        };
        let secrets = ["A".to_string()];
        assert!(pol.check(&Invocation::new("gh", &[], ""), &secrets).is_ok());
        let elsewhere = TempDir::new().unwrap();
        let elsewhere = elsewhere.path().to_str().unwrap();
        assert!(
            pol.check(&Invocation::new("gh", &[], elsewhere), &secrets)
                .is_err()
        );
    }
}
