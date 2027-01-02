use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use nokey_core::agent::{self, deny};
use nokey_core::approval;
use nokey_core::config::Config;
use nokey_core::policy::{self, Policy};
use nokey_provider::store::KeyringStore;
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

use crate::{CliError, RuntimeDeps};

const MAX_DETAIL_ARGS_BYTES: usize = 512;
const MAX_DETAIL_VALUE_BYTES: usize = 256;
const MAX_REASON_DETAIL_BYTES: usize = 200;

/// Asks the person at the machine to approve `reason`, falling back to a fresh
/// PIN check when the OS presence dialog is unavailable.
pub fn confirm_human(
    store: &KeyringStore,
    reason: &str,
    pin_follows: bool,
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    confirm_human_by(store, reason, pin_follows, deps).map(|_| ())
}

/// Like [`confirm_human`], and returns the audit log's name for how the
/// person confirmed: `presence` or `pin`.
pub fn confirm_human_by(
    store: &KeyringStore,
    reason: &str,
    pin_follows: bool,
    deps: &mut RuntimeDeps,
) -> Result<&'static str, CliError> {
    match (deps.presence_confirm)(reason) {
        Ok(()) => Ok("presence"),
        Err(err) if err.is_unavailable() => {
            let has_pin = store.has_pin()?;
            if !has_pin {
                return Err(CliError::Message(format!(
                    "{reason} needs Touch ID, the login password or a PIN, and none is available ({err}); run 'nokey auth setup' to set a PIN"
                )));
            }
            if pin_follows {
                return Ok("pin");
            }
            let stored_hash = store.get_pin_hash()?;
            (deps.auth_authenticate)(&stored_hash, Some(store))?;
            Ok("pin")
        }
        Err(err) => Err(CliError::Presence(err)),
    }
}

/// Returns the names among `names` that are currently stored user secrets,
/// preserving input order without reading secret values.
pub fn stored_among(
    rt: &Runtime,
    store: &KeyringStore,
    names: &[String],
) -> Result<Vec<String>, CliError> {
    let stored = rt.block_on(store.list())?;
    let mut found = Vec::new();
    for name in names {
        if stored.iter().any(|s| s == name) {
            found.push(name.clone());
        }
    }
    Ok(found)
}

/// Prompts for human confirmation before modifying or deleting existing secrets.
/// No-ops when `existing` is empty.
pub fn confirm_secret_change(
    store: &KeyringStore,
    action: &str,
    existing: &[String],
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    if existing.is_empty() {
        return Ok(());
    }
    let reason = format!("{action} {}", quote(&existing.join(", ")));
    confirm_human(store, &reason, false, deps)
}

/// Asks before storing secrets that do not exist yet but that an approved agent
/// may use, because the agent would get to use them unattended.
pub fn confirm_agent_secrets(
    rt: &Runtime,
    store: &KeyringStore,
    config_dir: &Path,
    names: &[String],
    deps: &mut RuntimeDeps,
) -> Result<(), CliError> {
    let agents = approval::agents(config_dir, &approval::load(store)?)?;
    let existing = stored_among(rt, store, names)?;
    let new: Vec<String> = names
        .iter()
        .filter(|name| !existing.contains(name))
        .filter(|name| !agent::using(&agents, &[(*name).clone()]).is_empty())
        .cloned()
        .collect();
    if new.is_empty() {
        return Ok(());
    }
    let reason = format!(
        "store {}, which the agents {} may then use without asking",
        quote(&new.join(", ")),
        agent::using(&agents, &new).join(", ")
    );
    confirm_human(store, &reason, false, deps)
}

/// Runs `change`, which changes the secrets `names`, and tells a running broker
/// to stop serving the agents that use them.
pub fn change_secrets<T>(
    config_dir: &Path,
    names: &[String],
    change: impl FnOnce() -> Result<T, CliError>,
) -> Result<T, CliError> {
    deny::mark_stale(config_dir, names).map_err(|e| {
        CliError::context("nothing was changed, because the broker can't be told", e)
    })?;
    let changed = change();
    // Again, for a broker that read the old value during the change, which may
    // have been made in part even if it failed.
    let marked = deny::mark_stale(config_dir, names)
        .map_err(|e| CliError::context("changed, but restart 'nokey broker' if it runs", e));
    changed.and_then(|changed| marked.map(|()| changed))
}

/// Renders a string using Go `strconv.Quote` rules.
#[must_use]
pub fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x07' => out.push_str("\\a"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x0b' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c if c.is_control() => {
                use std::fmt::Write as _;
                let code = c as u32;
                if code <= 0xffff {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Quotes and caps a model/caller-supplied value at 256 bytes on a UTF-8 boundary.
#[must_use]
pub fn quote(s: &str) -> String {
    quote_capped(s, MAX_DETAIL_VALUE_BYTES)
}

#[must_use]
pub fn quote_capped(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return go_quote(s);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{} …(truncated)", go_quote(&s[..cut]))
}

/// Formats command arguments for presence/approval prompts, matching Go `approval.FormatArgs`.
#[must_use]
pub fn format_args(args: &[String]) -> String {
    if args.is_empty() {
        return String::new();
    }
    let quoted: Vec<String> = args.iter().map(|a| quote_arg(a)).collect();
    let full = format!("args: {}", quoted.join(" "));
    let (mut line, hidden) = cap_detail(&full, MAX_DETAIL_ARGS_BYTES);
    if hidden > 0 {
        line.push_str(&format!(
            " … (+{hidden} more bytes; {} args in all)",
            args.len()
        ));
    }
    line
}

fn quote_arg(a: &str) -> String {
    let hides =
        |c: char| c.is_whitespace() || c.is_control() || !is_printable(c) || c == '"' || c == '\\';
    if a.is_empty() || a.chars().any(hides) {
        go_quote(a)
    } else {
        a.to_string()
    }
}

fn is_printable(c: char) -> bool {
    !c.is_control() && c != '\u{fffd}'
}

fn cap_detail(s: &str, max_bytes: usize) -> (String, usize) {
    if s.len() <= max_bytes {
        return (s.to_string(), 0);
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    (s[..cut].to_string(), s.len() - cut)
}

/// Formats the human-facing presence dialog reason string, matching Go `presenceReason`.
#[must_use]
pub fn presence_reason(
    command: &str,
    secret_names: &[String],
    detail: &str,
    remember: bool,
) -> String {
    let mut parts = vec![format!("approve {}", quote(command))];
    if remember {
        parts.push(
            "for the rest of this session, with any arguments, directory, environment and input"
                .to_string(),
        );
    } else if !detail.is_empty() {
        let detail_str = if detail.len() > MAX_REASON_DETAIL_BYTES {
            let mut cut = MAX_REASON_DETAIL_BYTES;
            while cut > 0 && !detail.is_char_boundary(cut) {
                cut -= 1;
            }
            format!("{}…", &detail[..cut])
        } else {
            detail.to_string()
        };
        parts.push(detail_str);
    }
    parts.push(format!("secrets: {}", secret_names.join(", ")));
    parts.join("\n\n")
}

/// Resolves the effective auth method (`"pin"` or `"none"`), enforcing that
/// `--auth-method` may strengthen authentication but never weaken config/PIN.
pub fn resolve_auth_method(
    cfg: &Config,
    store: &KeyringStore,
    override_flag: &str,
) -> Result<String, CliError> {
    let mut configured = if cfg.auth.default_method.is_empty() {
        "none"
    } else {
        cfg.auth.default_method.as_str()
    };
    if !matches!(configured, "none" | "pin") {
        return Err(invalid_auth_method(configured, " in config"));
    }

    let has_pin = store.has_pin()?;
    if cfg.require_auth || has_pin {
        configured = "pin";
    }

    if override_flag.is_empty() {
        return Ok(configured.to_string());
    }

    if !matches!(override_flag, "none" | "pin") {
        return Err(invalid_auth_method(override_flag, ""));
    }

    if configured == "pin" && override_flag == "none" {
        return Err(CliError::Message(
            "--auth-method none would skip pin required by config (auth method pin); the flag can only add authentication, not remove it".to_string(),
        ));
    }

    Ok(override_flag.to_string())
}

/// Authenticates according to `method` and reads either `names` or all secrets.
pub fn get_secrets_for_method(
    rt: &Runtime,
    store: &KeyringStore,
    method: &str,
    session_ttl: Duration,
    use_session: bool,
    names: Option<&[String]>,
    deps: &mut RuntimeDeps,
) -> Result<BTreeMap<String, Zeroizing<String>>, CliError> {
    match method {
        "pin" => get_secrets_with_pin(rt, store, session_ttl, use_session, names, deps),
        "none" => read_secrets(rt, store, names),
        other => Err(invalid_auth_method(other, "")),
    }
}

fn read_secrets(
    rt: &Runtime,
    store: &KeyringStore,
    names: Option<&[String]>,
) -> Result<BTreeMap<String, Zeroizing<String>>, CliError> {
    let res = match names {
        None => rt.block_on(store.get_all()),
        Some(slice) => rt.block_on(store.get_many(slice)),
    };
    res.map_err(|e| CliError::context("failed to retrieve secrets", e))
}

fn get_secrets_with_pin(
    rt: &Runtime,
    store: &KeyringStore,
    session_ttl: Duration,
    use_session: bool,
    names: Option<&[String]>,
    deps: &mut RuntimeDeps,
) -> Result<BTreeMap<String, Zeroizing<String>>, CliError> {
    let stored_hash = store
        .get_pin_hash()
        .map_err(|e| CliError::context("PIN authentication failed", e))?;

    let secrets = if use_session && deps.session_valid(&stored_hash, session_ttl) {
        match names {
            None => rt.block_on(store.get_all()),
            Some(slice) => rt.block_on(store.get_many(slice)),
        }
        .map_err(|e| CliError::context("PIN authentication failed", e))?
    } else {
        (deps.auth_authenticate)(&stored_hash, Some(store)).map_err(CliError::PinRefused)?;

        let loaded = match names {
            None => rt.block_on(store.get_all()),
            Some(slice) => rt.block_on(store.get_many(slice)),
        }
        .map_err(|e| CliError::context("PIN authentication failed", e))?;

        if use_session {
            let _ = deps.session_create(&stored_hash);
        }
        loaded
    };

    Ok(secrets)
}

/// Returns the error matching Go's `invalidAuthMethod`.
#[must_use]
pub fn invalid_auth_method(method: &str, where_str: &str) -> CliError {
    if method == "oauth" || method == "both" {
        CliError::Message(format!(
            "auth method '{method}'{where_str} was removed in nokey v0.9.0 (OAuth is no longer supported); use pin or none"
        ))
    } else {
        CliError::Message(format!(
            "invalid auth method '{method}'{where_str} (supported: pin, none)"
        ))
    }
}

/// Returns the approved policy SHA-256 digest stored in the keyring, or `""` if none.
/// An approval made by an older release yields a value that matches no file.
pub fn approved_policy_digest(store: &KeyringStore) -> Result<String, CliError> {
    Ok(approval::load(store)?.digest().to_string())
}

/// Loads `policies.yaml` only if its SHA-256 digest matches the approved digest in `store`.
pub fn load_approved_policy(
    store: &KeyringStore,
    config_dir: &Path,
) -> Result<Option<Policy>, CliError> {
    let digest = approved_policy_digest(store)
        .map_err(|e| CliError::context("failed to read the approved policy digest", e))?;
    Ok(policy::load_approved(config_dir, &digest)?)
}

/// Reports whether `policies.yaml` in `config_dir` matches the approved digest.
#[must_use]
pub fn policy_approved(store: &KeyringStore, config_dir: &Path) -> bool {
    load_approved_policy(store, config_dir).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_and_format_args_and_presence_reason() {
        assert_eq!(go_quote("hello\nworld"), "\"hello\\nworld\"");
        assert_eq!(format_args(&[]), "");
        assert_eq!(
            format_args(&["api".into(), "/user".into(), "a b".into()]),
            "args: api /user \"a b\""
        );
        let reason = presence_reason("gh", &["GITHUB_TOKEN".into()], "args: api /user", false);
        assert_eq!(
            reason,
            "approve \"gh\"\n\nargs: api /user\n\nsecrets: GITHUB_TOKEN"
        );
        let remember_reason =
            presence_reason("gh", &["GITHUB_TOKEN".into()], "args: api /user", true);
        assert_eq!(
            remember_reason,
            "approve \"gh\"\n\nfor the rest of this session, with any arguments, directory, environment and input\n\nsecrets: GITHUB_TOKEN"
        );
    }
}
