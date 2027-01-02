//! Agents: callers that prove who they are and are served without a prompt.
//!
//! An agent is enrolled by an entry in the `agents:` section of an approved
//! `policies.yaml`. See `docs/design/agent-identity.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fmt::Write as _;

use chrono::{DateTime, NaiveDate, NaiveTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::policy::{self, PolicyError};

pub mod deny;

/// Longest time between an approval and the expiry of an agent it covers.
pub const MAX_ENROLMENT_DAYS: i64 = 90;

/// Shortest secret that may be granted. Redacting a shorter one from a
/// response is no protection, because it can be guessed.
pub const MIN_SECRET_LEN: usize = 16;

/// Checks that an agent may be granted a secret with this value. The error
/// completes a sentence that begins with the secret's name.
pub fn check_secret(value: &str) -> Result<(), &'static str> {
    if value.trim() != value {
        // A host drops the space, and what it repeats would not be recognized.
        return Err("begins or ends with a space or line break");
    }
    if value.len() < MIN_SECRET_LEN {
        return Err("is shorter than 16 characters, so an agent could guess it");
    }
    Ok(())
}

/// Most requests an hour a grant can allow.
pub const MAX_REQUESTS_PER_HOUR: u32 = 10_000;

const MAX_TEXT_CHARS: usize = 200;

/// Headers that frame a message, name its destination, or are set by the broker.
const RESERVED_HEADERS: [&str; 16] = [
    "accept-encoding",
    "connection",
    "content-length",
    "expect",
    "host",
    "keep-alive",
    "origin",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "range",
    "referer",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers that can make a server treat a request as another one.
const ROUTING_HEADERS: [&str; 8] = [
    "forwarded",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-original-uri",
    "x-rewrite-url",
    "x-host",
];

/// Signature algorithm of an agent's key, named as in the JOSE registry.
/// RFC 9864 deprecates the older, ambiguous name `EdDSA`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KeyAlg {
    ES256,
    Ed25519,
}

impl KeyAlg {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ES256 => "ES256",
            Self::Ed25519 => "Ed25519",
        }
    }
}

impl std::str::FromStr for KeyAlg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ES256" => Ok(Self::ES256),
            "Ed25519" => Ok(Self::Ed25519),
            _ => Err(format!("unknown key algorithm {s:?}; use ES256 or Ed25519")),
        }
    }
}

/// How an agent proves who it is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "RawAttest", into = "RawAttest")]
pub enum Attestation {
    /// A signature by the key with this RFC 7638 thumbprint.
    Key { alg: KeyAlg, jkt: String },
    /// The user ID the kernel reports for the other end of the socket.
    Unix { uid: u32 },
}

impl fmt::Display for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key { alg, jkt } => write!(f, "key:{}:{jkt}", alg.as_str()),
            Self::Unix { uid } => write!(f, "unix:{uid}"),
        }
    }
}

impl std::str::FromStr for Attestation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(uid) = s.strip_prefix("unix:") {
            return uid
                .parse()
                .map(|uid| Self::Unix { uid })
                .map_err(|_| format!("invalid user ID {uid:?}"));
        }
        let (alg, jkt) = s
            .strip_prefix("key:")
            .and_then(|rest| rest.split_once(':'))
            .ok_or_else(|| format!("invalid identity {s:?}"))?;
        check_jkt(jkt)?;
        Ok(Self::Key {
            alg: alg.parse()?,
            jkt: jkt.to_string(),
        })
    }
}

/// [`Attestation`] as written in `policies.yaml`: `key:` or `unix:`, one of them.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAttest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<RawKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unix: Option<RawUnix>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    alg: KeyAlg,
    jkt: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnix {
    uid: u32,
}

impl TryFrom<RawAttest> for Attestation {
    type Error = &'static str;

    fn try_from(raw: RawAttest) -> Result<Self, Self::Error> {
        match (raw.key, raw.unix) {
            (Some(RawKey { alg, jkt }), None) => Ok(Self::Key { alg, jkt }),
            (None, Some(RawUnix { uid })) => Ok(Self::Unix { uid }),
            _ => Err("attest needs exactly one of key and unix"),
        }
    }
}

impl From<Attestation> for RawAttest {
    fn from(attest: Attestation) -> Self {
        match attest {
            Attestation::Key { alg, jkt } => Self {
                key: Some(RawKey { alg, jkt }),
                unix: None,
            },
            Attestation::Unix { uid } => Self {
                key: None,
                unix: Some(RawUnix { uid }),
            },
        }
    }
}

/// An enrolled agent: one entry of `agents:`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    pub id: String,
    /// The person who answers for what the agent does.
    pub sponsor: String,
    /// What the agent is for.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    pub attest: Attestation,
    /// Access ends when this day begins, in UTC.
    pub expires: NaiveDate,
    #[serde(rename = "use")]
    pub grants: Vec<Grant>,
    pub limits: Limits,
}

/// A host at which an agent may use secrets it never sees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Headers the broker sets, with `$NAME` standing for a secret.
    pub headers: BTreeMap<String, String>,
    /// Methods allowed; `None` allows all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<String>>,
    /// Paths allowed: a whole path, or a prefix ending in `/`. `None` allows all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// Headers of the agent's that are passed on, besides the usual ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_headers: Vec<String>,
    /// Allows the host to be on this machine or a private network.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private_address: bool,
    /// Serves requests that come from a web page.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub browser: bool,
}

fn default_port() -> u16 {
    443
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub requests_per_hour: u32,
}

/// Parses and validates the `agents:` section. Unlike the rest of the policy it
/// is always strict: ignoring a key could widen what an agent may do.
pub fn parse_agents(section: &Value) -> Result<Vec<Agent>, PolicyError> {
    let entries = match section {
        Value::Null => return Ok(Vec::new()),
        Value::Sequence(entries) => entries,
        _ => {
            return Err(PolicyError::Validation("agents must be a list".to_string()));
        }
    };
    let mut agents: Vec<Agent> = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let agent: Agent = serde_yaml_ng::from_value(entry.clone())
            .map_err(|e| PolicyError::Validation(format!("agent {i}: {e}")))?;
        agent
            .validate()
            .map_err(|e| PolicyError::Validation(format!("agent {i} ({:?}): {e}", agent.id)))?;
        for other in &agents {
            if other.id == agent.id {
                return Err(PolicyError::Validation(format!(
                    "two agents have the ID {:?}",
                    agent.id
                )));
            }
            if same_identity(&other.attest, &agent.attest) {
                return Err(PolicyError::Validation(format!(
                    "agents {:?} and {:?} prove the same identity; each needs its own",
                    other.id, agent.id
                )));
            }
        }
        agents.push(agent);
    }
    Ok(agents)
}

fn same_identity(a: &Attestation, b: &Attestation) -> bool {
    match (a, b) {
        (Attestation::Key { jkt: a, .. }, Attestation::Key { jkt: b, .. }) => a == b,
        (a, b) => a == b,
    }
}

/// Checks an agent ID: `[a-z0-9-]`, 1 to 32 characters. It becomes a file name
/// and part of a SPIFFE ID.
pub fn check_id(id: &str) -> Result<(), String> {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if id.is_empty() || id.len() > 32 || !id.bytes().all(allowed) {
        return Err("an agent ID is 1 to 32 characters from a-z, 0-9 and -".to_string());
    }
    Ok(())
}

fn check_jkt(jkt: &str) -> Result<(), String> {
    use base64::Engine as _;
    match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(jkt) {
        Ok(raw) if raw.len() == 32 => Ok(()),
        _ => Err(format!("{jkt:?} is not a SHA-256 key thumbprint")),
    }
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn check_text(what: &str, s: &str) -> Result<(), String> {
    if s.chars().count() > MAX_TEXT_CHARS || s.chars().any(char::is_control) {
        return Err(format!(
            "{what} must be one line of at most {MAX_TEXT_CHARS} characters"
        ));
    }
    Ok(())
}

impl Agent {
    fn validate(&self) -> Result<(), String> {
        check_id(&self.id)?;
        if self.sponsor.trim().is_empty() {
            return Err("sponsor must name the person responsible for the agent".to_string());
        }
        check_text("sponsor", &self.sponsor)?;
        check_text("purpose", &self.purpose)?;
        match &self.attest {
            Attestation::Key { jkt, .. } => check_jkt(jkt)?,
            Attestation::Unix { uid: 0 } => {
                return Err("root can't be an agent, because it can become any user".to_string());
            }
            Attestation::Unix { .. } => {}
        }
        if self.grants.is_empty() {
            return Err("use must list at least one host".to_string());
        }
        for grant in &self.grants {
            grant
                .validate()
                .map_err(|e| format!("host {:?}: {e}", grant.host))?;
        }
        let limit = self.limits.requests_per_hour;
        if limit == 0 || limit > MAX_REQUESTS_PER_HOUR {
            return Err(format!(
                "requests_per_hour must be 1 to {MAX_REQUESTS_PER_HOUR}"
            ));
        }
        Ok(())
    }

    /// The moment access ends.
    #[must_use]
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.expires.and_time(NaiveTime::MIN).and_utc()
    }

    #[must_use]
    pub fn expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at()
    }

    /// Checks that an approval at `approved_at` may cover this expiry.
    pub fn check_expiry(&self, approved_at: DateTime<Utc>) -> Result<(), String> {
        if self.expires_at() > approved_at + TimeDelta::days(MAX_ENROLMENT_DAYS) {
            return Err(format!(
                "agent {:?} expires on {}, more than {MAX_ENROLMENT_DAYS} days after the approval",
                self.id, self.expires
            ));
        }
        Ok(())
    }

    /// Names of the secrets the agent may use.
    #[must_use]
    pub fn secrets(&self) -> BTreeSet<String> {
        self.grants.iter().flat_map(Grant::secrets).collect()
    }

    /// Hosts the agent may reach.
    #[must_use]
    pub fn hosts(&self) -> BTreeSet<String> {
        self.grants.iter().map(|g| g.host.clone()).collect()
    }

    /// Reports whether the agent may connect to `host` on `port` at all.
    #[must_use]
    pub fn reaches(&self, host: &str, port: u16) -> bool {
        self.grants.iter().any(|g| g.host == host && g.port == port)
    }

    /// Returns the first grant that covers the request. `path` is the path as
    /// sent, without the query string.
    #[must_use]
    pub fn grant_for(&self, host: &str, port: u16, method: &str, path: &str) -> Option<&Grant> {
        self.grants
            .iter()
            .find(|g| g.host == host && g.port == port && g.covers(method, path))
    }

    /// Describes the enrolment for the person approving it. It states only what
    /// the broker enforces.
    #[must_use]
    pub fn summary(&self, revoked: bool, now: DateTime<Utc>) -> String {
        let mut out = String::new();
        let proof = match &self.attest {
            Attestation::Key { alg, jkt } => format!("key {} {jkt}", alg.as_str()),
            Attestation::Unix { uid } => format!("user ID {uid}"),
        };
        let _ = write!(
            out,
            "{}   {proof}   until {} 00:00 UTC",
            self.id, self.expires
        );
        if revoked {
            out.push_str("   REVOKED");
        }
        if self.expired(now) {
            out.push_str("   EXPIRED");
        }
        let _ = write!(out, "\n  sponsor {:?}", self.sponsor);
        if !self.purpose.is_empty() {
            let _ = write!(out, ", purpose {:?}", self.purpose);
        }
        out.push('\n');
        for grant in &self.grants {
            grant.describe(&mut out);
        }
        let _ = writeln!(
            out,
            "  At most {} requests an hour.\n  Every program running as you can also use this, for as long as it lasts.",
            self.limits.requests_per_hour
        );
        out
    }
}

impl Grant {
    fn validate(&self) -> Result<(), String> {
        check_host(&self.host)?;
        if self.port == 0 {
            return Err("port must be 1 to 65535".to_string());
        }
        if self.headers.is_empty() {
            return Err("headers must not be empty".to_string());
        }
        let mut seen = BTreeSet::new();
        for (name, value) in &self.headers {
            check_header(name)?;
            if !seen.insert(name.to_ascii_lowercase()) {
                return Err(format!("header {name:?} is listed twice"));
            }
            if !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
                return Err(format!("the value of header {name:?} must be plain ASCII"));
            }
            if policy::secret_refs(value).is_empty() {
                return Err(format!("header {name:?} must refer to a secret ($NAME)"));
            }
        }
        for name in &self.forward_headers {
            check_header(name)?;
            if !seen.insert(name.to_ascii_lowercase()) {
                return Err(format!("header {name:?} is listed twice"));
            }
        }
        if let Some(methods) = &self.methods {
            if methods.is_empty() {
                return Err("methods must not be empty; omit it to allow any".to_string());
            }
            for method in methods {
                if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
                    return Err(format!("method {method:?} must be in capital letters"));
                }
                if matches!(method.as_str(), "TRACE" | "CONNECT") {
                    return Err(format!("method {method} is never allowed"));
                }
            }
        }
        if let Some(paths) = &self.paths {
            if paths.is_empty() {
                return Err("paths must not be empty; omit it to allow any".to_string());
            }
            if let Some(path) = paths.iter().find(|p| !is_plain_path(p)) {
                return Err(format!(
                    "path {path:?} must start with / and contain only letters, digits, - . _ ~ and /, with no empty, . or .. segments"
                ));
            }
        }
        Ok(())
    }

    /// Names of the secrets the grant's headers refer to.
    #[must_use]
    pub fn secrets(&self) -> Vec<String> {
        self.headers
            .values()
            .flat_map(|v| policy::secret_refs(v))
            .collect()
    }

    fn covers(&self, method: &str, path: &str) -> bool {
        self.methods
            .as_ref()
            .is_none_or(|methods| methods.iter().any(|m| m == method))
            && self.matched_path(path).is_some()
    }

    /// Returns the entry of `paths` that covers `path`, or `/` if the grant
    /// does not limit paths.
    ///
    /// A limited grant refuses a path that a server could read in more than
    /// one way.
    #[must_use]
    pub fn matched_path(&self, path: &str) -> Option<&str> {
        let Some(paths) = &self.paths else {
            return Some("/");
        };
        if !is_plain_path(path) {
            return None;
        }
        paths
            .iter()
            .find(|p| *p == path || (p.ends_with('/') && path.starts_with(p.as_str())))
            .map(String::as_str)
    }

    fn describe(&self, out: &mut String) {
        let _ = write!(
            out,
            "  may USE {} at {}",
            self.secrets().join(", "),
            self.host
        );
        if self.port != 443 {
            let _ = write!(out, ":{}", self.port);
        }
        if self.methods.is_none() && self.paths.is_none() {
            out.push_str(
                ": full API access as this credential, including creating new credentials if the service allows it\n",
            );
        } else {
            let methods = self
                .methods
                .as_ref()
                .map_or("any method".to_string(), |m| m.join(" and "));
            let paths = self.paths.as_ref().map_or("any path".to_string(), |paths| {
                let under = |p: &String| {
                    if p.ends_with('/') {
                        format!("under {p}")
                    } else {
                        format!("at {p}")
                    }
                };
                paths.iter().map(under).collect::<Vec<_>>().join(", ")
            });
            let _ = writeln!(
                out,
                ", {methods} {paths}; limits depend on how this service routes requests"
            );
        }
        let names: Vec<&str> = self.headers.keys().map(String::as_str).collect();
        let _ = writeln!(out, "    sets {}", names.join(", "));
        if !self.forward_headers.is_empty() {
            let _ = writeln!(
                out,
                "    also passes on the agent's {}",
                self.forward_headers.join(", ")
            );
        }
        if self.private_address {
            out.push_str("    the host may be on this machine or your private network\n");
        }
        if self.browser {
            out.push_str("    any web page open in a browser in the sandbox can use this too\n");
        }
    }
}

fn check_host(host: &str) -> Result<(), String> {
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    // A last label of digits would be read as an IP address by some clients.
    let numeric = host
        .rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_digit()));
    if host.len() > 253 || numeric || !host.split('.').all(label_ok) {
        return Err(
            "must be one host name in lower case: no pattern, IP address, port or scheme"
                .to_string(),
        );
    }
    Ok(())
}

fn check_header(name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    if !is_token(name) {
        return Err(format!("{name:?} is not a header name"));
    }
    if RESERVED_HEADERS.contains(&lower.as_str()) || lower.starts_with("sec-") {
        return Err(format!("header {name:?} is set by nokey or the client"));
    }
    if ROUTING_HEADERS.contains(&lower.as_str()) || lower.starts_with("x-forwarded-") {
        return Err(format!(
            "header {name:?} can change which request the server acts on"
        ));
    }
    Ok(())
}

/// Reports whether every server reads `path` the same way.
fn is_plain_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let last = rest.matches('/').count();
    rest.split('/').enumerate().all(|(i, segment)| {
        !matches!(segment, "." | "..")
            && (!segment.is_empty() || i == last)
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    })
}

/// Returns the IDs of the agents that may use any of the secrets `names`.
#[must_use]
pub fn using<'a>(agents: &'a [Agent], names: &[String]) -> Vec<&'a str> {
    let uses = |a: &&Agent| a.secrets().iter().any(|s| names.contains(s));
    agents.iter().filter(uses).map(|a| a.id.as_str()).collect()
}

/// Returns the agents in `new` that `old` does not have in the same form.
#[must_use]
pub fn changed<'a>(old: &[Agent], new: &'a [Agent]) -> Vec<&'a Agent> {
    new.iter().filter(|a| !old.contains(a)).collect()
}

/// Returns the agent's SPIFFE ID. The trust domain is this nokey installation.
///
/// It is a name for logs. nokey is no SPIFFE issuer and hands out no SVID.
#[must_use]
pub fn spiffe_id(install_id: &str, agent_id: &str) -> String {
    format!("spiffe://{install_id}.nokey.internal/agent/{agent_id}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const JKT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    fn yaml(extra_agent: &str, grant: &str) -> String {
        format!(
            "- id: sandbox\n  sponsor: alice\n  attest:\n    key: {{ alg: ES256, jkt: \"{JKT}\" }}\n  expires: 2027-03-22\n  limits: {{ requests_per_hour: 120 }}\n{extra_agent}  use:\n    - host: api.github.com\n      headers: {{ Authorization: \"Bearer $GITHUB_TOKEN\" }}\n{grant}"
        )
    }

    fn parse(text: &str) -> Result<Vec<Agent>, PolicyError> {
        parse_agents(&serde_yaml_ng::from_str(text).unwrap())
    }

    #[test]
    fn parses_an_entry_and_writes_it_back() {
        let agents = parse(&yaml(
            "  purpose: triage\n",
            "      methods: [GET]\n      paths: [/repos/acme/]\n",
        ))
        .unwrap();
        let agent = &agents[0];
        assert_eq!(agent.secrets(), BTreeSet::from(["GITHUB_TOKEN".into()]));
        assert_eq!(agent.grants[0].port, 443);
        assert_eq!(agent.attest.to_string(), format!("key:ES256:{JKT}"));
        assert_eq!(
            agent.attest.to_string().parse::<Attestation>().unwrap(),
            agent.attest
        );
        assert!(parse_agents(&Value::Null).unwrap().is_empty());
        let again = serde_yaml_ng::to_value(&agents).unwrap();
        assert_eq!(parse_agents(&again).unwrap(), agents);
    }

    #[test]
    fn refuses_what_it_does_not_know_or_allow() {
        for (agent, grant, want) in [
            ("  color: red\n", "", "unknown field"),
            ("", "      deny: [x]\n", "unknown field"),
            ("", "      methods: []\n", "methods must not be empty"),
            ("", "      methods: [get]\n", "capital letters"),
            ("", "      methods: [TRACE]\n", "never allowed"),
            ("", "      paths: [/a/../b]\n", "must start with /"),
            ("", "      paths: [\"/a%2f\"]\n", "must start with /"),
            ("", "      port: 0\n", "port must be"),
            (
                "",
                "      forward_headers: [X-Original-URL]\n",
                "can change",
            ),
            (
                "",
                "      forward_headers: [X-Forwarded-Host]\n",
                "can change",
            ),
            ("", "      forward_headers: [Host]\n", "is set by nokey"),
            (
                "",
                "      forward_headers: [authorization]\n",
                "listed twice",
            ),
        ] {
            let err = parse(&yaml(agent, grant)).unwrap_err().to_string();
            assert!(err.contains(want), "{agent}{grant}: {err}");
        }
        let good = yaml("", "");
        for (from, to, want) in [
            ("api.github.com", "\"*.github.com\"", "one host name"),
            ("api.github.com", "10.0.0.1", "one host name"),
            ("api.github.com", "API.github.com", "one host name"),
            ("$GITHUB_TOKEN", "x", "must refer to a secret"),
            ("id: sandbox", "id: ../x", "agent ID"),
            ("sponsor: alice", "sponsor: \"\"", "sponsor must name"),
            ("  sponsor: alice\n", "", "missing field `sponsor`"),
            ("  expires: 2027-03-22\n", "", "missing field `expires`"),
            ("hour: 120", "hour: 0", "requests_per_hour"),
            (JKT, "short", "thumbprint"),
            ("alg: ES256", "alg: EdDSA", "unknown variant"),
        ] {
            let err = parse(&good.replace(from, to)).unwrap_err().to_string();
            assert!(err.contains(want), "{to}: {err}");
        }
        let unix = good.replace(
            &format!("key: {{ alg: ES256, jkt: \"{JKT}\" }}"),
            "unix: { uid: 0 }",
        );
        assert!(parse(&unix).unwrap_err().to_string().contains("root"));
    }

    #[test]
    fn agents_need_their_own_id_and_identity() {
        let one = yaml("", "");
        let same_key = one.replace("id: sandbox", "id: other");
        let err = parse(&format!("{one}{same_key}")).unwrap_err().to_string();
        assert!(err.contains("same identity"), "{err}");
        let err = parse(&format!("{one}{one}")).unwrap_err().to_string();
        assert!(err.contains("two agents have the ID"), "{err}");
    }

    #[test]
    fn a_grant_covers_only_what_it_lists() {
        let agents = parse(&yaml(
            "",
            "      methods: [GET, POST]\n      paths: [/repos/acme/, /user]\n",
        ))
        .unwrap();
        let ok = |method, path| {
            agents[0]
                .grant_for("api.github.com", 443, method, path)
                .is_some()
        };
        assert!(ok("GET", "/repos/acme/app"));
        assert!(ok("POST", "/user"));
        for (method, path) in [
            ("DELETE", "/repos/acme/app"),
            ("GET", "/repos/acme"),
            ("GET", "/repos/acmeevil/app"),
            ("GET", "/user/keys"),
            ("GET", "/repos/acme/../other"),
            ("GET", "/repos/acme/%2e%2e/other"),
            ("GET", "/repos/acme//x"),
            ("GET", "/repos/acme/x;y"),
            ("get", "/user"),
        ] {
            assert!(!ok(method, path), "{method} {path}");
        }
        assert!(
            agents[0]
                .grant_for("api.github.com", 8443, "GET", "/user")
                .is_none()
        );
        assert!(
            agents[0]
                .grant_for("github.com", 443, "GET", "/user")
                .is_none()
        );
        assert!(!agents[0].reaches("github.com", 443));
    }

    #[test]
    fn expiry_is_bounded_by_the_approval() {
        let agent = &parse(&yaml("", "")).unwrap()[0];
        let at = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
        assert!(!agent.expired(at("2027-03-21T23:59:59Z")));
        assert!(agent.expired(at("2027-03-22T00:00:00Z")));
        assert!(agent.check_expiry(at("2026-12-22T00:00:00Z")).is_ok());
        assert!(agent.check_expiry(at("2026-12-21T23:59:59Z")).is_err());
    }

    #[test]
    fn the_summary_says_what_is_enforced() {
        let now = "2027-01-02T00:00:00Z".parse().unwrap();
        let wide = parse(&yaml("", "")).unwrap()[0].summary(true, now);
        assert!(wide.contains("full API access"), "{wide}");
        assert!(wide.contains("REVOKED"), "{wide}");
        assert!(wide.contains(JKT), "{wide}");
        let narrow = parse(&yaml(
            "",
            "      methods: [GET]\n      browser: true\n      private_address: true\n      forward_headers: [X-Api-Version]\n",
        ))
        .unwrap()[0]
            .summary(false, now);
        for want in [
            "GET any path; limits depend",
            "web page",
            "private network",
            "X-Api-Version",
            "Every program running as you",
        ] {
            assert!(narrow.contains(want), "{want}: {narrow}");
        }
    }
}
