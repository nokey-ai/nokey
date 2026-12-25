//! The `remote:` block of `config.yaml`: which Vault or OpenBao server, or
//! which AWS Secrets Manager region, holds the user secrets, and the approval
//! that lets nokey talk to it.
//!
//! `config.yaml` is a file any program running as the user can rewrite. If
//! nokey followed an edited `address`, it would hand the server credential to
//! whoever made the edit; an edited namespace, mount or prefix would swap the
//! secrets. So the whole destination, defaults filled in, must match the
//! record that `nokey config approve` stored under [`APPROVED_KEY`]. Unlike
//! the settings in [`crate::floor`], a destination has no stricter side to
//! fall back to: any difference, a removed block included, is refused.

use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml_ng::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::StoreError;
use crate::trust::InternalKvStore;

/// Keyring key holding the approved [`RemoteDestination`] as JSON. Absent
/// when no remote is approved.
pub const APPROVED_KEY: &str = "__nokey_remote_approved__";

/// Keyring key holding the [`Credential`] and the destination it is for.
pub const CREDENTIAL_KEY: &str = "__nokey_remote_credential__";

pub const DEFAULT_MOUNT: &str = "secret";
pub const DEFAULT_PREFIX: &str = "nokey";
const DEFAULT_APPROLE_MOUNT: &str = "approle";
const SUPPORTED_TYPES: &str = "vault, openbao, aws-sm";
const MAX_PATH_BYTES: usize = 256;
/// More than any one PEM certificate needs.
const MAX_CA_FILE_BYTES: u64 = 64 * 1024;

/// A `remote:` block that is present in the file, valid or not.
///
/// An invalid block must not look like no block, which would mean the local
/// keyring, so it keeps its error. The errors name settings and never repeat a
/// value: people put credentials in the wrong place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RemoteBlock {
    Valid(RemoteDestination),
    Invalid(String),
}

impl<'de> Deserialize<'de> for RemoteBlock {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let block = Value::deserialize(deserializer)?;
        Ok(match parse_block(&block) {
            Ok(dest) => Self::Valid(dest),
            Err(err) => Self::Invalid(err),
        })
    }
}

impl RemoteBlock {
    /// The destination the block names, defaults filled in.
    pub fn resolve(&self) -> Result<RemoteDestination, String> {
        match self {
            Self::Valid(dest) => Ok(dest.clone()),
            Self::Invalid(err) => Err(err.clone()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteKind {
    Vault,
    OpenBao,
    #[serde(rename = "aws-sm")]
    AwsSm,
}

impl RemoteKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::OpenBao => "openbao",
            Self::AwsSm => "aws-sm",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum RemoteAuth {
    Token,
    AppRole {
        mount: String,
    },
    /// AWS request signing with an access key.
    SigV4,
}

/// A validated destination with every default filled in. This is what gets
/// approved, and the provider is built from nothing else.
///
/// `mount` and `kv_version` are set for Vault and OpenBao only, `region` for
/// AWS only. A field that is `None` for AWS is left out of the record, and
/// `region` out of a Vault one, so a Vault record reads the same as before
/// AWS existed and stays approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteDestination {
    #[serde(rename = "type")]
    pub kind: RemoteKind,
    pub address: String,
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kv_version: Option<u8>,
    pub prefix: String,
    pub auth: RemoteAuth,
    /// Absent from the record when unset, so that records from before this
    /// setting existed still match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<CaCert>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

/// The one certificate authority the server certificate must chain to, in
/// place of the public ones.
///
/// `config.yaml` names a file, and any program running as the user can
/// rewrite that file too. So the approval covers the certificate, by its
/// fingerprint, and the client is built from the bytes that were
/// fingerprinted: the file is read once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaCert {
    /// SHA-256 of the DER certificate in lowercase hex, as
    /// `openssl x509 -fingerprint -sha256` prints it without the colons.
    pub sha256: String,
    /// The DER certificate. Empty in a value read back from a record.
    #[serde(skip)]
    pub der: Vec<u8>,
}

const FIELDS: [&str; 10] = [
    "type",
    "region",
    "address",
    "ca_cert",
    "namespace",
    "mount",
    "kv_version",
    "prefix",
    "auth",
    "auth_mount",
];

fn parse_block(block: &Value) -> Result<RemoteDestination, String> {
    let Value::Mapping(map) = block else {
        return Err("remote must be a block of settings such as type and address".to_string());
    };
    for key in map.keys() {
        let key = key.as_str().unwrap_or_default();
        if FIELDS.contains(&key) {
            continue;
        }
        // Repeat the name only if it reads like one: it may be a URL.
        let named = (1..=32).contains(&key.len())
            && key.chars().all(|c| c.is_ascii_lowercase() || c == '_');
        let name = if named {
            format!(" `{key}`")
        } else {
            String::new()
        };
        return Err(format!(
            "remote has an unknown setting{name} (known: {})",
            FIELDS.join(", ")
        ));
    }
    let text = |field: &str| match map.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("remote.{field} must be text")),
    };
    let set = |field: &str| !matches!(map.get(field), None | Some(Value::Null));

    let kind = match text("type")?.unwrap_or_default() {
        "vault" => RemoteKind::Vault,
        "openbao" => RemoteKind::OpenBao,
        "aws-sm" => {
            if let Some(field) = VAULT_ONLY.iter().find(|field| set(field)) {
                return Err(format!("remote.{field} does not apply to type: aws-sm"));
            }
            let region = check_region(text("region")?.unwrap_or_default())?;
            let address = match text("address")? {
                None => format!("https://secretsmanager.{region}.amazonaws.com"),
                Some(raw) => check_address(raw).map_err(|e| format!("remote.address {e}"))?,
            };
            return Ok(RemoteDestination {
                kind: RemoteKind::AwsSm,
                address,
                namespace: None,
                mount: None,
                kv_version: None,
                prefix: check_path("prefix", text("prefix")?.unwrap_or(DEFAULT_PREFIX))?,
                auth: RemoteAuth::SigV4,
                ca_cert: None,
                region: Some(region),
            });
        }
        "" => return Err(format!("remote.type is required ({SUPPORTED_TYPES})")),
        _ => {
            return Err(format!(
                "remote.type is not supported (supported: {SUPPORTED_TYPES})"
            ));
        }
    };
    if set("region") {
        return Err("remote.region applies only to type: aws-sm".to_string());
    }
    let address = check_address(text("address")?.unwrap_or_default())
        .map_err(|e| format!("remote.address {e}"))?;
    let ca_cert = match text("ca_cert")? {
        None | Some("") => None,
        Some(_) if address.starts_with("http://") => {
            return Err("remote.ca_cert applies only to an https address".to_string());
        }
        Some(path) => Some(read_ca_cert(Path::new(path))?),
    };
    let namespace = match text("namespace")? {
        None | Some("") => None,
        Some(ns) => Some(check_path("namespace", ns)?),
    };
    let kv_version = match map.get("kv_version") {
        None | Some(Value::Null) => 2,
        Some(v) if v.as_u64() == Some(1) => 1,
        Some(v) if v.as_u64() == Some(2) => 2,
        Some(_) => return Err("remote.kv_version must be 1 or 2".to_string()),
    };
    let auth = match (text("auth")?, text("auth_mount")?) {
        (None | Some("token"), None) => RemoteAuth::Token,
        (None | Some("token"), Some(_)) => {
            return Err("remote.auth_mount applies only to auth: approle".to_string());
        }
        (Some("approle"), mount) => RemoteAuth::AppRole {
            mount: check_path("auth_mount", mount.unwrap_or(DEFAULT_APPROLE_MOUNT))?,
        },
        (Some(_), _) => {
            return Err("remote.auth is not supported (supported: token, approle)".to_string());
        }
    };
    Ok(RemoteDestination {
        kind,
        address,
        namespace,
        mount: Some(check_path(
            "mount",
            text("mount")?.unwrap_or(DEFAULT_MOUNT),
        )?),
        kv_version: Some(kv_version),
        prefix: check_path("prefix", text("prefix")?.unwrap_or(DEFAULT_PREFIX))?,
        auth,
        ca_cert,
        region: None,
    })
}

/// Reads the certificate in the PEM file at `path`. Errors never repeat the
/// path or the file's content: people put credentials in the wrong place.
fn read_ca_cert(path: &Path) -> Result<CaCert, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    const FORM: &str = "remote.ca_cert must be a PEM file with exactly one certificate";
    // A relative path would name another file in another directory.
    if !path.is_absolute() {
        return Err("remote.ca_cert must be an absolute path".to_string());
    }
    let mut pem = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_CA_FILE_BYTES).read_to_string(&mut pem))
        .map_err(|e| format!("remote.ca_cert cannot be read: {e}"))?;
    let (_, rest) = pem.split_once(BEGIN).ok_or(FORM)?;
    let (body, rest) = rest.split_once(END).ok_or(FORM)?;
    if rest.contains(BEGIN) {
        return Err(FORM.to_string());
    }
    let body: String = body.split_whitespace().collect();
    let der = STANDARD.decode(body).map_err(|_| FORM)?;
    if der.is_empty() {
        return Err(FORM.to_string());
    }
    Ok(CaCert {
        sha256: hex::encode(Sha256::digest(&der)),
        der,
    })
}

/// Settings that mean nothing to AWS. Ignoring one would approve a block that
/// does not do what it says.
const VAULT_ONLY: [&str; 6] = [
    "ca_cert",
    "namespace",
    "mount",
    "kv_version",
    "auth",
    "auth_mount",
];

/// A region becomes one label of the default address and part of every
/// signature, so it is a single DNS label such as `eu-west-1`.
fn check_region(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(
            "remote.region is required for type: aws-sm, for example eu-west-1".to_string(),
        );
    }
    let label = raw.len() <= 32
        && raw.starts_with(|c: char| c.is_ascii_lowercase())
        && raw.ends_with(|c: char| c.is_ascii_alphanumeric())
        && raw
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !label {
        return Err(
            "remote.region is not a region name: lower-case letters, digits and hyphens, for example eu-west-1"
                .to_string(),
        );
    }
    Ok(raw.to_string())
}

impl RemoteDestination {
    /// The destination's `config.yaml` names and values, for the approval
    /// screen.
    #[must_use]
    pub fn describe(&self) -> Vec<(&'static str, String)> {
        let mut lines = vec![("remote.type", self.kind.as_str().to_string())];
        if let Some(region) = &self.region {
            lines.push(("remote.region", region.clone()));
        }
        lines.push(("remote.address", self.address.clone()));
        if self.kind != RemoteKind::AwsSm {
            let ca_cert = self.ca_cert.as_ref().map_or_else(
                || "(none: public certificate authorities)".into(),
                |ca| format!("SHA-256 {}", ca.sha256),
            );
            lines.push(("remote.ca_cert", ca_cert));
            let namespace = self.namespace.clone().unwrap_or_else(|| "(none)".into());
            lines.push(("remote.namespace", namespace));
        }
        if let Some(mount) = &self.mount {
            lines.push(("remote.mount", mount.clone()));
        }
        if let Some(kv_version) = self.kv_version {
            lines.push(("remote.kv_version", kv_version.to_string()));
        }
        lines.push(("remote.prefix", self.prefix.clone()));
        match &self.auth {
            RemoteAuth::Token => lines.push(("remote.auth", "token".into())),
            RemoteAuth::AppRole { mount } => {
                lines.push(("remote.auth", "approle".into()));
                lines.push(("remote.auth_mount", mount.clone()));
            }
            RemoteAuth::SigV4 => {}
        }
        lines
    }

    /// Whether requests go out unencrypted, to an address on this machine.
    #[must_use]
    pub fn is_cleartext(&self) -> bool {
        self.address.starts_with("http://")
    }

    fn record(&self) -> Result<String, StoreError> {
        serde_json::to_string(self)
            .map_err(|e| StoreError::Backend(format!("encode remote approval: {e}")))
    }
}

/// One line that names every field, for the presence dialog and the audit log.
impl std::fmt::Display for RemoteDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at {}", self.kind.as_str(), self.address)?;
        if let Some(region) = &self.region {
            write!(f, ", region {region}")?;
        }
        if let Some(ns) = &self.namespace {
            write!(f, ", namespace {ns}")?;
        }
        if let (Some(mount), Some(kv_version)) = (&self.mount, self.kv_version) {
            write!(f, ", mount {mount} (KV v{kv_version})")?;
        }
        write!(f, ", prefix {}", self.prefix)?;
        match &self.auth {
            RemoteAuth::Token => f.write_str(", token auth")?,
            RemoteAuth::AppRole { mount } => write!(f, ", approle auth at {mount}")?,
            RemoteAuth::SigV4 => {}
        }
        match &self.ca_cert {
            Some(ca) => write!(f, ", CA certificate SHA-256 {}", ca.sha256),
            None => Ok(()),
        }
    }
}

/// Accepts `scheme://host[:port]` and nothing else, and returns it in one
/// spelling. The accepted alphabet is small so that the HTTP client's URL
/// parser cannot see another host than the one checked here and approved by
/// the user. Errors never repeat the address: it may hold a password.
fn check_address(raw: &str) -> Result<String, &'static str> {
    const FORM: &str = "must be https://host or https://host:port, with no path";
    if raw.is_empty() {
        return Err("is required");
    }
    let (scheme, rest) = raw.split_once("://").ok_or(FORM)?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "https" | "http") {
        return Err(FORM);
    }
    if rest.contains('@') {
        return Err("must not contain a user name or password");
    }
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port, loopback) = if let Some(v6) = rest.strip_prefix('[') {
        let (ip, port) = v6.split_once(']').ok_or(FORM)?;
        let ip: Ipv6Addr = ip.parse().map_err(|_| FORM)?;
        (format!("[{ip}]"), port, ip.is_loopback())
    } else {
        let end = rest.find(':').unwrap_or(rest.len());
        let (host, port) = rest.split_at(end);
        let host = host.to_ascii_lowercase();
        let labels_ok = host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
        if !labels_ok {
            return Err(FORM);
        }
        // URL parsers read `127.1`, `0x7f.1` or `2130706433` as IPv4.
        let last = host.rsplit('.').next().unwrap_or_default();
        let numeric = last.starts_with("0x") || last.chars().all(|c| c.is_ascii_digit());
        let ip = host.parse::<Ipv4Addr>().ok();
        if numeric && ip.is_none() {
            return Err(FORM);
        }
        let loopback = ip.is_some_and(|ip| ip.is_loopback());
        (host, port, loopback)
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => String::new(),
        Some(p) if p.chars().all(|c| c.is_ascii_digit()) => {
            let p: u16 = p.parse().map_err(|_| FORM)?;
            format!(":{p}")
        }
        _ => return Err(FORM),
    };
    // `localhost` is two addresses, 127.0.0.1 and ::1. A program listening on
    // the one the server does not use would get the credential.
    if scheme == "http" && !loopback {
        return Err(
            "must use https. For a server on this machine, http works with its IP address: http://127.0.0.1:PORT or http://[::1]:PORT, whichever it listens on",
        );
    }
    Ok(format!("{scheme}://{host}{port}"))
}

/// Checks a `/`-separated server path against the charset the provider
/// accepts and returns it without outer slashes.
fn check_path(field: &str, raw: &str) -> Result<String, String> {
    let path = raw.trim_matches('/');
    let segment_ok = |seg: &str| {
        seg.len() <= 128
            && seg.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            && seg
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    };
    if path.len() > MAX_PATH_BYTES || !path.split('/').all(segment_ok) {
        return Err(format!(
            "remote.{field} is not a valid server path: each segment must match [A-Za-z0-9_][A-Za-z0-9_.-]*, at most {MAX_PATH_BYTES} bytes in all"
        ));
    }
    Ok(path.to_string())
}

/// What nokey proves its identity to the server with.
pub enum Credential {
    Token(Zeroizing<String>),
    AppRole {
        role_id: Zeroizing<String>,
        secret_id: Zeroizing<String>,
    },
    /// An AWS access key. Temporary keys come with a session token.
    Aws {
        access_key_id: Zeroizing<String>,
        secret_access_key: Zeroizing<String>,
        session_token: Option<Zeroizing<String>>,
    },
}

/// The stored form of a [`Credential`]. One item holds both the secret and
/// the destination, so a crash cannot leave one with the other's partner.
#[derive(Default, Serialize, Deserialize)]
struct StoredCredential<S> {
    /// The [`RemoteDestination`] record the credential was stored for.
    destination: String,
    token: Option<S>,
    role_id: Option<S>,
    secret_id: Option<S>,
    access_key_id: Option<S>,
    secret_access_key: Option<S>,
    session_token: Option<S>,
}

/// Stores `credential` for `dest` and no other server.
pub fn store_credential(
    store: &dyn InternalKvStore,
    dest: &RemoteDestination,
    credential: &Credential,
) -> Result<(), StoreError> {
    let mut item = StoredCredential {
        destination: dest.record()?,
        ..StoredCredential::<&str>::default()
    };
    match credential {
        Credential::Token(token) => item.token = Some(token),
        Credential::AppRole { role_id, secret_id } => {
            item.role_id = Some(role_id);
            item.secret_id = Some(secret_id);
        }
        Credential::Aws {
            access_key_id,
            secret_access_key,
            session_token,
        } => {
            item.access_key_id = Some(access_key_id);
            item.secret_access_key = Some(secret_access_key);
            item.session_token = session_token.as_ref().map(|token| token.as_str());
        }
    }
    let json = serde_json::to_string(&item)
        .map(Zeroizing::new)
        .map_err(|_| StoreError::Backend("encode the credential".to_string()))?;
    store.set_internal(CREDENTIAL_KEY, &json)
}

/// Reads the credential stored for exactly `dest`. `None` when none is stored
/// or the stored one is for another destination.
pub fn load_credential(
    store: &dyn InternalKvStore,
    dest: &RemoteDestination,
) -> Result<Option<Credential>, StoreError> {
    let json = match store.get_internal(CREDENTIAL_KEY) {
        Ok(json) => Zeroizing::new(json),
        Err(err) if err.is_not_found() => return Ok(None),
        Err(err) => return Err(err),
    };
    // The parser's own message could repeat the credential.
    let item: StoredCredential<String> = serde_json::from_str(&json)
        .map_err(|_| StoreError::Backend("the stored credential is not readable".to_string()))?;
    let [
        token,
        role_id,
        secret_id,
        access_key_id,
        secret_access_key,
        session_token,
    ] = [
        item.token,
        item.role_id,
        item.secret_id,
        item.access_key_id,
        item.secret_access_key,
        item.session_token,
    ]
    .map(|s| s.map(Zeroizing::new));
    if item.destination != dest.record()? {
        return Ok(None);
    }
    Ok(match &dest.auth {
        RemoteAuth::Token => token.map(Credential::Token),
        RemoteAuth::AppRole { .. } => role_id
            .zip(secret_id)
            .map(|(role_id, secret_id)| Credential::AppRole { role_id, secret_id }),
        RemoteAuth::SigV4 => {
            access_key_id
                .zip(secret_access_key)
                .map(|(access_key_id, secret_access_key)| Credential::Aws {
                    access_key_id,
                    secret_access_key,
                    session_token,
                })
        }
    })
}

/// Reads the approval record: JSON, or `None` when no remote is approved.
pub fn approved(store: &dyn InternalKvStore) -> Result<Option<String>, StoreError> {
    match store.get_internal(APPROVED_KEY) {
        Ok(record) => Ok(Some(record)),
        Err(err) if err.is_not_found() || err.is_untrusted() => Ok(None),
        Err(err) => Err(err),
    }
}

/// Says what `record` (from [`approved`]) approves, for the approval screen.
#[must_use]
pub fn describe_record(record: Option<&str>) -> String {
    let Some(record) = record else {
        return "the local keyring".to_string();
    };
    serde_json::from_str::<RemoteDestination>(record)
        .map(|dest| dest.to_string())
        .ok()
        // Nothing validated the record's strings: keep escapes off the screen.
        .filter(|text| text.chars().all(|c| c == ' ' || c.is_ascii_graphic()))
        .unwrap_or_else(|| "a server this nokey version cannot name".to_string())
}

/// Whether `record` (from [`approved`]) approves exactly `dest`.
///
/// The records are compared as text. A record from a nokey version with other
/// fields therefore never counts as an approval of this one's.
pub fn matches_record(
    dest: Option<&RemoteDestination>,
    record: Option<&str>,
) -> Result<bool, StoreError> {
    let want = dest.map(RemoteDestination::record).transpose()?;
    Ok(want.as_deref() == record)
}

/// Records `dest` as approved; `None` approves the local keyring.
pub fn approve(
    store: &dyn InternalKvStore,
    dest: Option<&RemoteDestination>,
) -> Result<(), StoreError> {
    match dest {
        Some(dest) => store.set_internal(APPROVED_KEY, &dest.record()?),
        None => match store.delete_internal(APPROVED_KEY) {
            Err(err) if !err.is_not_found() => Err(err),
            _ => Ok(()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn resolve(yaml: &str) -> Result<RemoteDestination, String> {
        config::parse(yaml.as_bytes())
            .unwrap()
            .remote
            .expect("a remote block")
            .resolve()
    }

    fn address(addr: &str) -> Result<String, String> {
        resolve(&format!("remote:\n  type: vault\n  address: {addr:?}\n")).map(|d| d.address)
    }

    #[test]
    fn minimal_block_gets_every_default() {
        let dest =
            resolve("remote:\n  type: openbao\n  address: https://bao.example.com:8200\n").unwrap();
        assert_eq!(
            dest,
            RemoteDestination {
                kind: RemoteKind::OpenBao,
                address: "https://bao.example.com:8200".into(),
                namespace: None,
                mount: Some("secret".into()),
                kv_version: Some(2),
                prefix: "nokey".into(),
                auth: RemoteAuth::Token,
                ca_cert: None,
                region: None,
            }
        );
    }

    #[test]
    fn full_block_round_trips_every_field() {
        let dest = resolve(
            "remote:\n  type: vault\n  address: https://v.example.com/\n  namespace: team/a/\n  mount: kv\n  kv_version: 1\n  prefix: apps/nokey\n  auth: approle\n  auth_mount: ci/approle\n",
        )
        .unwrap();
        assert_eq!(
            dest.to_string(),
            "vault at https://v.example.com, namespace team/a, mount kv (KV v1), prefix apps/nokey, approle auth at ci/approle"
        );
        let shown = format!("{:?}", dest.describe());
        for value in [
            "vault",
            "https://v.example.com",
            "team/a",
            "kv",
            "1",
            "ci/approle",
        ] {
            assert!(shown.contains(&format!("{value:?}")), "{value}: {shown}");
        }
    }

    #[test]
    fn addresses_are_https_or_loopback_and_one_spelling() {
        for (raw, want) in [
            ("https://V.Example.com:8200/", "https://v.example.com:8200"),
            ("HTTPS://v.example.com", "https://v.example.com"),
            ("http://127.0.0.1:8200", "http://127.0.0.1:8200"),
            ("http://[::1]:8200", "http://[::1]:8200"),
            ("https://10.0.0.5", "https://10.0.0.5"),
        ] {
            assert_eq!(address(raw).as_deref(), Ok(want), "{raw}");
        }
        for raw in [
            "http://v.example.com",
            "http://10.0.0.5:8200",
            "http://localhost.evil.example",
            "http://127.0.0.1.evil.example",
            "http://[2001:db8::1]",
        ] {
            assert!(
                address(raw).unwrap_err().contains("must use https"),
                "{raw}"
            );
        }
    }

    /// Spellings that a URL parser could read as another host.
    #[test]
    fn ambiguous_addresses_are_rejected() {
        for raw in [
            "",
            "v.example.com:8200",
            "ftp://v.example.com",
            "https://",
            "https:///v.example.com",
            "https://v.example.com/v1",
            "https://v.example.com?x=1",
            "https://v.example.com#x",
            "http://127.0.0.1\\.evil.example",
            "http://127.1",
            "http://2130706433",
            "http://0x7f.0.0.1",
            "http://0177.0.0.1",
            "https://v.example.com:",
            "https://v.example.com:99999",
            "https://v.example.com:+80",
            "https://v%2eexample.com",
            "https://v\u{0430}ult.example.com",
            "https://v.example.com\n.evil.example",
            "https://[::1",
            "https://[::1]x",
        ] {
            assert!(address(raw).is_err(), "{raw:?} was accepted");
        }
    }

    #[test]
    fn userinfo_is_rejected_without_repeating_it() {
        let err = address("https://user:fake-password@v.example.com").unwrap_err();
        assert!(err.contains("user name or password"), "{err}");
        assert!(!err.contains("fake-password"), "{err}");
    }

    #[test]
    fn invalid_fields_name_themselves() {
        let base = "remote:\n  type: vault\n  address: https://v.example.com\n";
        for (extra, want) in [
            ("  mount: ../sys\n", "remote.mount"),
            ("  prefix: \"a b\"\n", "remote.prefix"),
            ("  prefix: \"\"\n", "remote.prefix"),
            ("  namespace: a//b\n", "remote.namespace"),
            ("  namespace: \"a\\e[2K\"\n", "remote.namespace"),
            ("  kv_version: 3\n", "remote.kv_version"),
            ("  auth: oidc\n", "remote.auth"),
            ("  auth_mount: x\n", "auth: approle"),
            ("  auth: approle\n  auth_mount: a?b\n", "remote.auth_mount"),
            ("  token: fake-token-value\n", "unknown setting `token`"),
        ] {
            let err = resolve(&format!("{base}{extra}")).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
            assert!(!err.contains("fake-token-value"), "{err}");
        }
        for kind in ["aws", "AWS-SM", "consul"] {
            let err = resolve(&format!("remote:\n  type: {kind}\n")).unwrap_err();
            assert!(
                err.contains("not supported (supported: vault, openbao, aws-sm)"),
                "{err}"
            );
        }
    }

    #[test]
    fn aws_block_names_a_region_and_gets_its_address() {
        let dest = resolve("remote:\n  type: aws-sm\n  region: eu-west-1\n").unwrap();
        assert_eq!(
            dest,
            RemoteDestination {
                kind: RemoteKind::AwsSm,
                address: "https://secretsmanager.eu-west-1.amazonaws.com".into(),
                namespace: None,
                mount: None,
                kv_version: None,
                prefix: "nokey".into(),
                auth: RemoteAuth::SigV4,
                ca_cert: None,
                region: Some("eu-west-1".into()),
            }
        );
        assert_eq!(
            dest.to_string(),
            "aws-sm at https://secretsmanager.eu-west-1.amazonaws.com, region eu-west-1, prefix nokey"
        );
        let names: Vec<&str> = dest.describe().iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "remote.type",
                "remote.region",
                "remote.address",
                "remote.prefix"
            ]
        );

        let own = resolve(
            "remote:\n  type: aws-sm\n  region: us-gov-west-1\n  address: http://127.0.0.1:4566/\n  prefix: team/nokey\n",
        )
        .unwrap();
        assert_eq!(own.address, "http://127.0.0.1:4566");
        assert!(own.is_cleartext());
        assert_eq!(own.prefix, "team/nokey");
    }

    #[test]
    fn aws_block_refuses_bad_regions_and_vault_settings() {
        let base = "remote:\n  type: aws-sm\n";
        for region in [
            "",
            "EU-WEST-1",
            "eu-west-1.evil.example",
            "eu-west-1/x",
            "-eu",
            "eu-",
            "1eu",
            "eu west",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            let err = resolve(&format!("{base}  region: {region:?}\n")).unwrap_err();
            assert!(err.contains("remote.region"), "{region}: {err}");
        }
        for (extra, want) in [
            ("  ca_cert: /ca.pem\n", "remote.ca_cert does not apply"),
            ("  namespace: n\n", "remote.namespace does not apply"),
            ("  mount: m\n", "remote.mount does not apply"),
            ("  kv_version: 2\n", "remote.kv_version does not apply"),
            ("  auth: token\n", "remote.auth does not apply"),
            ("  auth_mount: a\n", "remote.auth_mount does not apply"),
            ("  address: http://aws.example.com\n", "must use https"),
            ("  prefix: ../x\n", "remote.prefix"),
            ("  secret_access_key: fake-token-value\n", "unknown setting"),
        ] {
            let err = resolve(&format!("{base}  region: eu-west-1\n{extra}")).unwrap_err();
            assert!(err.contains(want), "{extra}: {err}");
            assert!(!err.contains("fake-token-value"), "{err}");
        }
        let err = resolve(
            "remote:\n  type: vault\n  address: https://v.example.com\n  region: eu-west-1\n",
        )
        .unwrap_err();
        assert!(err.contains("applies only to type: aws-sm"), "{err}");
    }

    /// An approval is the record's text. A Vault block approved by a version
    /// without AWS must still match, or every user would have to re-approve.
    #[test]
    fn vault_records_read_as_they_did_before_aws() {
        let dest = resolve("remote:\n  type: vault\n  address: https://v.example.com\n").unwrap();
        assert_eq!(
            dest.record().unwrap(),
            r#"{"type":"vault","address":"https://v.example.com","namespace":null,"mount":"secret","kv_version":2,"prefix":"nokey","auth":"token"}"#
        );
        let dest = resolve("remote:\n  type: aws-sm\n  region: eu-west-1\n").unwrap();
        let record = dest.record().unwrap();
        assert_eq!(
            record,
            r#"{"type":"aws-sm","address":"https://secretsmanager.eu-west-1.amazonaws.com","namespace":null,"prefix":"nokey","auth":"sigv4","region":"eu-west-1"}"#
        );
        assert_eq!(describe_record(Some(&record)), dest.to_string());
        for changed in ["region: eu-west-2", "region: eu-west-1\n  prefix: p"] {
            let other = resolve(&format!("remote:\n  type: aws-sm\n  {changed}\n")).unwrap();
            assert!(
                !matches_record(Some(&other), Some(&record)).unwrap(),
                "{changed}"
            );
        }
        let own =
            "remote:\n  type: aws-sm\n  region: eu-west-1\n  address: https://sm.example.com\n";
        assert!(!matches_record(Some(&resolve(own).unwrap()), Some(&record)).unwrap());
    }

    /// The lenient loader must not turn an unreadable block into no block.
    #[test]
    fn unreadable_blocks_stay_present_and_fail() {
        for yaml in [
            "remote: {}\n",
            "remote: false\n",
            "remote: vault\n",
            "remote:\n  type: [vault]\n",
            "remote:\n  - type: vault\n",
        ] {
            assert!(resolve(yaml).is_err(), "{yaml}");
            assert!(config::parse_strict(yaml.as_bytes()).is_err(), "{yaml}");
        }
        assert_eq!(config::parse(b"remote:\n").unwrap().remote, None);
    }

    #[test]
    fn every_field_is_part_of_the_record() {
        let base = "remote:\n  type: vault\n  address: https://v.example.com\n  auth: approle\n";
        let record = resolve(base).unwrap().record().unwrap();
        assert!(matches_record(Some(&resolve(base).unwrap()), Some(&record)).unwrap());
        assert!(!matches_record(Some(&resolve(base).unwrap()), None).unwrap());
        assert!(!matches_record(None, Some(&record)).unwrap());
        assert!(matches_record(None, None).unwrap());
        // Spelling out a default changes nothing.
        let same = resolve(&format!("{base}  mount: secret\n  kv_version: 2\n")).unwrap();
        assert!(matches_record(Some(&same), Some(&record)).unwrap());

        for changed in [
            base.replace("vault\n", "openbao\n"),
            base.replace("https://v.", "https://w."),
            base.replace("approle", "token"),
            format!("{base}  namespace: n\n"),
            format!("{base}  mount: m\n"),
            format!("{base}  kv_version: 1\n"),
            format!("{base}  prefix: p\n"),
            format!("{base}  auth_mount: a\n"),
        ] {
            let dest = resolve(&changed).unwrap();
            assert!(
                !matches_record(Some(&dest), Some(&record)).unwrap(),
                "{changed}"
            );
        }
    }

    fn pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(der)
        )
    }

    fn with_ca(path: &Path) -> Result<RemoteDestination, String> {
        resolve(&format!(
            "remote:\n  type: vault\n  address: https://v.example.com\n  ca_cert: {path:?}\n"
        ))
    }

    #[test]
    fn the_record_covers_the_ca_certificate_and_not_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let (file, copy) = (dir.path().join("ca.pem"), dir.path().join("copy.pem"));
        std::fs::write(&file, pem(b"fake-ca-one")).unwrap();
        let dest = with_ca(&file).unwrap();
        let ca = dest.ca_cert.clone().unwrap();
        assert_eq!(ca.der, b"fake-ca-one");
        assert_eq!(ca.sha256, hex::encode(Sha256::digest(b"fake-ca-one")));
        let record = dest.record().unwrap();
        assert!(record.contains(&ca.sha256), "{record}");
        assert!(dest.to_string().contains(&ca.sha256));
        assert!(describe_record(Some(&record)).contains(&ca.sha256));

        // The same certificate, wrapped in other text and in another file.
        std::fs::write(&copy, format!("a note\r\n{}", pem(b"fake-ca-one"))).unwrap();
        assert!(matches_record(Some(&with_ca(&copy).unwrap()), Some(&record)).unwrap());

        // Another certificate in the approved file, or none at all.
        std::fs::write(&file, pem(b"fake-ca-two")).unwrap();
        assert!(!matches_record(Some(&with_ca(&file).unwrap()), Some(&record)).unwrap());
        let none = resolve("remote:\n  type: vault\n  address: https://v.example.com\n").unwrap();
        assert!(!matches_record(Some(&none), Some(&record)).unwrap());
        // A record from before the setting existed has no such field.
        assert!(!none.record().unwrap().contains("ca_cert"));
    }

    #[test]
    fn a_ca_certificate_that_cannot_be_used_is_an_invalid_block() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fake-secret-name.pem");
        let one = pem(b"fake-ca-one");
        for (content, want) in [
            (None, "cannot be read"),
            (Some(String::new()), "exactly one certificate"),
            (Some(format!("{one}{one}")), "exactly one certificate"),
            (Some(pem(b"")), "exactly one certificate"),
            (
                Some(one.replace("-----END", "fake-secret-value!\n-----END")),
                "exactly one certificate",
            ),
            (
                Some(one.replace("-----END", "-----FIN")),
                "exactly one certificate",
            ),
        ] {
            if let Some(content) = &content {
                std::fs::write(&file, content).unwrap();
            }
            let err = with_ca(&file).unwrap_err();
            assert!(err.contains(want), "{content:?}: {err}");
            assert!(!err.contains("fake-secret"), "{err}");
        }
        std::fs::write(&file, &one).unwrap();
        let err = with_ca(Path::new("fake-secret-name.pem")).unwrap_err();
        assert!(err.contains("absolute path"), "{err}");
        assert!(!err.contains("fake-secret"), "{err}");
        let err = resolve(&format!(
            "remote:\n  type: vault\n  address: http://127.0.0.1:8200\n  ca_cert: {file:?}\n"
        ))
        .unwrap_err();
        assert!(err.contains("only to an https address"), "{err}");
    }

    /// `localhost` is both 127.0.0.1 and ::1. A program that listens on the
    /// one the server does not use would get the token.
    #[test]
    fn http_needs_one_loopback_ip_address() {
        for raw in ["http://localhost", "http://LOCALHOST:8200"] {
            let err = address(raw).unwrap_err();
            for hint in ["http://127.0.0.1:PORT", "http://[::1]:PORT"] {
                assert!(err.contains(hint), "{raw}: {err}");
            }
        }
        assert!(address("http://127.9.9.9:8200").is_ok());
        assert!(address("https://localhost:8200").is_ok());
    }

    #[test]
    fn errors_name_the_field_and_never_the_value() {
        let base = "remote:\n  type: vault\n  address: https://v.example.com\n";
        for (yaml, field) in [
            (
                "remote: https://user:Hunter2@v.example.com\n".to_string(),
                "remote",
            ),
            ("remote: [Hunter2]\n".into(), "remote"),
            ("remote:\n  type: Hunter2\n".into(), "remote.type"),
            ("remote:\n  type: aws-Hunter2\n".into(), "remote.type"),
            (
                "remote:\n  type: aws-sm\n  region: Hunter2\n".into(),
                "remote.region",
            ),
            (
                "remote:\n  type: aws-sm\n  region: [Hunter2]\n".into(),
                "remote.region",
            ),
            (
                "remote:\n  type: aws-sm\n  region: eu-west-1\n  mount: Hunter2\n".into(),
                "remote.mount",
            ),
            (format!("{base}  region: Hunter2\n"), "remote.region"),
            ("remote:\n  type: [Hunter2]\n".into(), "remote.type"),
            (
                format!("{base}  kv_version: Hunter2\n"),
                "remote.kv_version",
            ),
            (format!("{base}  kv_version: 777\n"), "remote.kv_version"),
            (
                format!("{base}  namespace: {{Hunter2: x}}\n"),
                "remote.namespace",
            ),
            (format!("{base}  mount: 777\n"), "remote.mount"),
            (format!("{base}  prefix: Hunter2?\n"), "remote.prefix"),
            (format!("{base}  auth: Hunter2\n"), "remote.auth"),
            (
                format!("{base}  auth: approle\n  auth_mount: \"Hunter2 \"\n"),
                "remote.auth_mount",
            ),
            (format!("{base}  address2: Hunter2\n"), "remote"),
            (format!("{base}  https://user:Hunter2@h: x\n"), "remote"),
            (format!("{base}  token: Hunter2\n"), "token"),
        ] {
            let lenient = resolve(&yaml).unwrap_err();
            let strict = config::parse_strict(yaml.as_bytes())
                .unwrap_err()
                .to_string();
            for err in [lenient, strict] {
                assert!(err.contains(field), "{yaml}: {err}");
                assert!(!err.contains("Hunter2") && !err.contains("777"), "{err}");
            }
        }
    }

    #[derive(Default)]
    struct Kv(std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>);

    impl InternalKvStore for Kv {
        fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
        fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
            let items = self.0.lock().unwrap();
            items
                .get(key)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(key.to_string()))
        }
        fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
            self.0.lock().unwrap().insert(key.into(), value.to_vec());
            Ok(())
        }
    }

    #[test]
    fn a_credential_loads_only_for_its_own_destination() {
        let base = "remote:\n  type: vault\n  address: https://a.example.com\n";
        let token = resolve(base).unwrap();
        let approle = resolve(&format!("{base}  auth: approle\n")).unwrap();
        let other_mount =
            resolve(&format!("{base}  auth: approle\n  auth_mount: other\n")).unwrap();
        let kv = Kv::default();
        assert!(load_credential(&kv, &token).unwrap().is_none());

        let secret = |s: &str| Zeroizing::new(s.to_string());
        store_credential(&kv, &token, &Credential::Token(secret("fake-token"))).unwrap();
        let Some(Credential::Token(got)) = load_credential(&kv, &token).unwrap() else {
            panic!("no token");
        };
        assert_eq!(got.as_str(), "fake-token");
        assert!(load_credential(&kv, &approle).unwrap().is_none());

        let ids = Credential::AppRole {
            role_id: secret("fake-role"),
            secret_id: secret("fake-secret"),
        };
        store_credential(&kv, &approle, &ids).unwrap();
        assert!(matches!(
            load_credential(&kv, &approle).unwrap(),
            Some(Credential::AppRole { role_id, secret_id })
                if role_id.as_str() == "fake-role" && secret_id.as_str() == "fake-secret"
        ));
        assert!(load_credential(&kv, &other_mount).unwrap().is_none());
        assert!(load_credential(&kv, &token).unwrap().is_none());

        let aws = resolve("remote:\n  type: aws-sm\n  region: eu-west-1\n").unwrap();
        for session_token in [None, Some(secret("fake-session"))] {
            let key = Credential::Aws {
                access_key_id: secret("fake-key-id"),
                secret_access_key: secret("fake-secret-key"),
                session_token: session_token.clone(),
            };
            store_credential(&kv, &aws, &key).unwrap();
            assert!(matches!(
                load_credential(&kv, &aws).unwrap(),
                Some(Credential::Aws { access_key_id, secret_access_key, session_token: got })
                    if access_key_id.as_str() == "fake-key-id"
                        && secret_access_key.as_str() == "fake-secret-key"
                        && got == session_token
            ));
        }
        assert!(load_credential(&kv, &approle).unwrap().is_none());
        let other_region = resolve("remote:\n  type: aws-sm\n  region: eu-west-2\n").unwrap();
        assert!(load_credential(&kv, &other_region).unwrap().is_none());

        // An unreadable item is an error that does not repeat it.
        kv.set_internal(CREDENTIAL_KEY, "\"fake-secret\"").unwrap();
        let Err(err) = load_credential(&kv, &token) else {
            panic!("read a corrupt credential");
        };
        assert!(!err.to_string().contains("fake-secret"), "{err}");
    }
}
