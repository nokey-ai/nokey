//! One KV provider for HashiCorp Vault and OpenBao.
//!
//! The two servers answered every captured KV and token request the same
//! way. Where they differ for nokey ([`Flavour`]):
//! - OpenBao paginates KV v2 list (`limit`, `after`); Vault returns one page.
//! - Vault says `invalid token` on an expired token; OpenBao only says
//!   `permission denied`, so the provider asks `lookup-self` to tell the two
//!   apart.
//! - Vault OSS ignores `X-Vault-Namespace`; a namespace in the URL path fails
//!   with 404 there instead, so the namespace always goes in the path.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nokey_core::remote::{DEFAULT_MOUNT, DEFAULT_PREFIX};
use reqwest::{Method, StatusCode};
use tokio::sync::{Mutex, Semaphore};
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::remote::auth::{Authenticator, Login, parse_auth_block};
use crate::remote::http::{HttpClient, Op, Reply, Request, classify, vault_errors};
use crate::remote::naming::{Location, NameScheme, check_path, check_segment};
use crate::remote::{
    ENCODING_FIELD, FieldValue, VersionedSecrets, decode_field, encode_value, to_json_zeroizing,
};
use crate::traits::{ProviderCapabilities, SecretProvider};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavour {
    Vault,
    OpenBao,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvVersion {
    V1,
    V2,
}

/// When to refresh the client token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewPolicy {
    /// Renew the token once a third of its TTL is left.
    pub ahead: bool,
    /// After a request fails because the token expired, log in again and
    /// retry that request once (only for auth methods that can log in).
    pub reauth_on_expiry: bool,
}

impl Default for RenewPolicy {
    fn default() -> Self {
        Self {
            ahead: true,
            reauth_on_expiry: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VaultKvConfig {
    /// `https://host:8200`, without `/v1`.
    pub address: String,
    pub flavour: Flavour,
    /// Server namespace (Vault Enterprise, OpenBao). Sent in the URL path.
    pub server_namespace: Option<String>,
    pub mount: String,
    pub kv: KvVersion,
    /// Folder under the mount that holds nokey's secrets.
    pub prefix: String,
    pub scheme: NameScheme,
    /// Bound on concurrent reads in `get_many_raw`. `1` reads sequentially.
    pub concurrency: usize,
    pub renew: RenewPolicy,
    pub timeout: Duration,
    /// Page size for OpenBao list pagination.
    pub list_page_size: usize,
    /// DER certificate of the only authority the server certificate may
    /// chain to. `None` trusts the public ones.
    pub ca_cert: Option<Vec<u8>>,
}

impl VaultKvConfig {
    #[must_use]
    pub fn new(address: &str, flavour: Flavour) -> Self {
        Self {
            address: address.to_string(),
            flavour,
            server_namespace: None,
            mount: DEFAULT_MOUNT.into(),
            kv: KvVersion::V2,
            prefix: DEFAULT_PREFIX.into(),
            scheme: NameScheme::Flat,
            concurrency: 8,
            renew: RenewPolicy::default(),
            timeout: Duration::from_secs(10),
            list_page_size: 500,
            ca_cert: None,
        }
    }
}

struct Session {
    token: Zeroizing<String>,
    renew_at: Option<Instant>,
    renewable: bool,
}

impl Session {
    fn from_login(login: Login) -> Self {
        Self {
            renew_at: login.ttl.map(|ttl| Instant::now() + ttl * 2 / 3),
            renewable: login.renewable,
            token: login.token,
        }
    }
}

struct Inner {
    cfg: VaultKvConfig,
    http: HttpClient,
    auth: Arc<dyn Authenticator>,
    ns_prefix: String,
    session: Mutex<Option<Session>>,
}

/// Vault/OpenBao KV v1 or v2 provider.
#[derive(Clone)]
pub struct VaultKvProvider {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for VaultKvProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let c = &self.inner.cfg;
        f.debug_struct("VaultKvProvider")
            .field("address", &c.address)
            .field("flavour", &c.flavour)
            .field("mount", &c.mount)
            .field("prefix", &c.prefix)
            .field("auth", &self.inner.auth.method())
            .finish()
    }
}

impl VaultKvProvider {
    pub fn new(cfg: VaultKvConfig, auth: Arc<dyn Authenticator>) -> Result<Self, ProviderError> {
        check_path("mount", &cfg.mount)?;
        check_path("prefix", &cfg.prefix)?;
        let ns_prefix = match cfg.server_namespace.as_deref().filter(|n| !n.is_empty()) {
            Some(ns) => {
                let ns = ns.trim_matches('/');
                check_path("server namespace", ns)?;
                format!("{ns}/")
            }
            None => String::new(),
        };
        let http = HttpClient::with_ca(&cfg.address, cfg.timeout, cfg.ca_cert.as_deref())?;
        Ok(Self {
            inner: Arc::new(Inner {
                cfg,
                http,
                auth,
                ns_prefix,
                session: Mutex::new(None),
            }),
        })
    }

    fn locate(&self, namespace: Option<&str>, key: &str) -> Result<Location, ProviderError> {
        self.inner
            .cfg
            .scheme
            .locate(&self.inner.cfg.prefix, namespace, key)
    }

    fn url(&self, kind: &str, path: &str) -> String {
        let c = &self.inner.cfg;
        match c.kv {
            KvVersion::V2 => format!("/v1/{}{}/{kind}/{path}", self.inner.ns_prefix, c.mount),
            KvVersion::V1 => format!("/v1/{}{}/{path}", self.inner.ns_prefix, c.mount),
        }
    }

    /// Current token, logging in or renewing ahead of expiry as needed.
    async fn token(&self) -> Result<Zeroizing<String>, ProviderError> {
        let inner = &self.inner;
        let mut guard = inner.session.lock().await;
        let due = guard.as_ref().map(|s| {
            inner.cfg.renew.ahead && s.renewable && s.renew_at.is_some_and(|t| Instant::now() >= t)
        });
        match due {
            None => *guard = Some(Session::from_login(self.login().await?)),
            Some(true) => {
                let current = guard.as_ref().map(|s| s.token.clone()).unwrap_or_default();
                match self.renew_self(&current).await {
                    Ok(session) => *guard = Some(session),
                    Err(ProviderError::AuthExpired(_)) if inner.auth.can_relogin() => {
                        *guard = Some(Session::from_login(self.login().await?));
                    }
                    Err(e) => return Err(e),
                }
            }
            Some(false) => {}
        }
        Ok(guard.as_ref().map(|s| s.token.clone()).unwrap_or_default())
    }

    async fn login(&self) -> Result<Login, ProviderError> {
        self.inner
            .auth
            .login(&self.inner.http, &self.inner.ns_prefix)
            .await
    }

    async fn renew_self(&self, token: &str) -> Result<Session, ProviderError> {
        let path = format!("/v1/{}auth/token/renew-self", self.inner.ns_prefix);
        let reply = self
            .inner
            .http
            .send(Request::new(Method::POST, &path).header("x-vault-token", token))
            .await?;
        if reply.status.as_u16() == 403 {
            return Err(ProviderError::AuthExpired(
                "token renew-self refused".into(),
            ));
        }
        if !reply.status.is_success() {
            let op = Op {
                method: "POST",
                target: "auth/token/renew-self",
                carried_secret: false,
            };
            return Err(classify(reply.status, &vault_errors(&reply.body), op));
        }
        Ok(Session::from_login(parse_auth_block(&reply.body)?))
    }

    /// Logs in again after `stale` stopped working, unless another task
    /// already did. Returns whether a retry can help.
    async fn relogin(&self, stale: &str) -> Result<bool, ProviderError> {
        let inner = &self.inner;
        if !inner.cfg.renew.reauth_on_expiry || !inner.auth.can_relogin() {
            return Ok(false);
        }
        let mut guard = inner.session.lock().await;
        if guard.as_ref().is_some_and(|s| s.token.as_str() != stale) {
            return Ok(true);
        }
        *guard = Some(Session::from_login(self.login().await?));
        Ok(true)
    }

    /// OpenBao answers `permission denied` for both an expired token and a
    /// path the policy forbids. `lookup-self` (allowed by the `default`
    /// policy) tells them apart.
    async fn token_is_dead(&self, token: &str) -> bool {
        let path = format!("/v1/{}auth/token/lookup-self", self.inner.ns_prefix);
        matches!(
            self.inner
                .http
                .send(Request::new(Method::GET, &path).header("x-vault-token", token))
                .await,
            Ok(Reply { status, .. }) if status.as_u16() == 403
        )
    }

    /// [`Self::call_or_404`] for requests where a 404 means `target` is not
    /// there.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Zeroizing<Vec<u8>>>,
        target: &str,
    ) -> Result<Reply, ProviderError> {
        let reply = self.call_or_404(method, path, body, target).await?;
        if reply.status == StatusCode::NOT_FOUND {
            return Err(ProviderError::NotFound(target.to_string()));
        }
        Ok(reply)
    }

    /// Sends one request with the current token; on an expired token, logs
    /// in again and retries once. Returns a success or a 404.
    async fn call_or_404(
        &self,
        method: Method,
        path: &str,
        body: Option<&Zeroizing<Vec<u8>>>,
        target: &str,
    ) -> Result<Reply, ProviderError> {
        let mut retried = false;
        loop {
            let token = self.token().await?;
            let mut req = Request::new(method.clone(), path).header("x-vault-token", &token);
            if let Some(b) = body {
                req = req.body(b.clone());
            }
            let reply = self.inner.http.send(req).await?;
            if reply.status.is_success() || reply.status == StatusCode::NOT_FOUND {
                return Ok(reply);
            }
            let op = Op {
                method: method.as_str(),
                target,
                carried_secret: body.is_some(),
            };
            let mut err = classify(reply.status, &vault_errors(&reply.body), op);
            if matches!(err, ProviderError::AccessDenied(_))
                && reply.status.as_u16() == 403
                && self.token_is_dead(&token).await
            {
                err = ProviderError::AuthExpired(format!(
                    "{} {target}: token expired or revoked ({} auth)",
                    method.as_str(),
                    self.inner.auth.method()
                ));
            }
            if matches!(err, ProviderError::AuthExpired(_))
                && !retried
                && self.relogin(&token).await?
            {
                retried = true;
                continue;
            }
            return Err(err);
        }
    }

    async fn read_fields(
        &self,
        loc: &Location,
        version: Option<u64>,
        name: &str,
    ) -> Result<(BTreeMap<String, FieldValue>, u64), ProviderError> {
        let mut path = self.url("data", &loc.path);
        if let Some(v) = version {
            path.push_str(&format!("?version={v}"));
        }
        let reply = self.call(Method::GET, &path, None, name).await?;
        parse_read(self.inner.cfg.kv, &reply.body, name)
    }

    async fn write(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        cas: Option<u64>,
    ) -> Result<u64, ProviderError> {
        if self.inner.cfg.scheme != NameScheme::Flat {
            return Err(ProviderError::Unsupported(
                "writes under the path-field name scheme".into(),
            ));
        }
        let loc = self.locate(namespace, key)?;
        let (text, encoding) = encode_value(value);
        let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
        fields.insert(&loc.field, &text);
        if let Some(e) = encoding {
            fields.insert(ENCODING_FIELD, e);
        }
        #[derive(serde::Serialize)]
        struct Options {
            cas: u64,
        }
        #[derive(serde::Serialize)]
        struct V2<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            options: Option<Options>,
            data: &'a BTreeMap<&'a str, &'a str>,
        }
        let body = match self.inner.cfg.kv {
            KvVersion::V2 => to_json_zeroizing(&V2 {
                options: cas.map(|cas| Options { cas }),
                data: &fields,
            })?,
            KvVersion::V1 if cas.is_some() => {
                return Err(ProviderError::Unsupported(
                    "check-and-set on a KV v1 mount".into(),
                ));
            }
            KvVersion::V1 => to_json_zeroizing(&fields)?,
        };
        let path = self.url("data", &loc.path);
        let reply = self.call(Method::POST, &path, Some(&body), key).await?;
        Ok(match self.inner.cfg.kv {
            KvVersion::V2 => parse_write_version(&reply.body),
            KvVersion::V1 => 0,
        })
    }

    async fn list_folder(&self, folder: &str) -> Result<Vec<String>, ProviderError> {
        let base = self.url("metadata", folder);
        let page = self.inner.cfg.list_page_size.max(1);
        let paginate =
            self.inner.cfg.flavour == Flavour::OpenBao && self.inner.cfg.kv == KvVersion::V2;
        let mut out: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let mut path = format!("{base}/?list=true");
            if paginate {
                path.push_str(&format!("&limit={page}"));
                if let Some(a) = &after {
                    path.push_str(&format!("&after={}", query_value(a)));
                }
            }
            let reply = self.call_or_404(Method::GET, &path, None, folder).await?;
            let keys = if reply.status == StatusCode::NOT_FOUND {
                check_empty_folder(&reply.body, folder)?;
                Vec::new()
            } else {
                parse_list(&reply.body)?
            };
            let n = keys.len();
            if let (Some(prev), Some(first)) = (&after, keys.first())
                && first <= prev
            {
                return Err(ProviderError::Backend(format!(
                    "list {folder}: server ignored pagination (page restarted at {first:?})"
                )));
            }
            after = keys.last().cloned();
            out.extend(keys);
            if !paginate || n < page {
                break;
            }
        }
        Ok(out)
    }
}

fn parse_read(
    kv: KvVersion,
    body: &[u8],
    name: &str,
) -> Result<(BTreeMap<String, FieldValue>, u64), ProviderError> {
    let malformed = || ProviderError::Backend(format!("{name}: malformed read response"));
    match kv {
        KvVersion::V2 => {
            #[derive(serde::Deserialize)]
            struct Meta {
                version: u64,
            }
            #[derive(serde::Deserialize)]
            struct Data {
                data: Option<BTreeMap<String, FieldValue>>,
                metadata: Meta,
            }
            #[derive(serde::Deserialize)]
            struct Env {
                data: Data,
            }
            let env: Env = serde_json::from_slice(body).map_err(|_| malformed())?;
            let fields = env
                .data
                .data
                .ok_or_else(|| ProviderError::NotFound(name.to_string()))?;
            Ok((fields, env.data.metadata.version))
        }
        KvVersion::V1 => {
            #[derive(serde::Deserialize)]
            struct Env {
                data: BTreeMap<String, FieldValue>,
            }
            let env: Env = serde_json::from_slice(body).map_err(|_| malformed())?;
            Ok((env.data, 0))
        }
    }
}

fn parse_write_version(body: &[u8]) -> u64 {
    #[derive(serde::Deserialize)]
    struct Data {
        version: u64,
    }
    #[derive(serde::Deserialize)]
    struct Env {
        data: Data,
    }
    serde_json::from_slice::<Env>(body)
        .map(|e| e.data.version)
        .unwrap_or(0)
}

/// Vault ignores OpenBao's `limit`/`after` with a warning, and then answers
/// an empty folder with `200 {"data":{}}` instead of 404. Either way the
/// listing cannot be trusted, so a flavour mismatch fails.
fn parse_list(body: &[u8]) -> Result<Vec<String>, ProviderError> {
    #[derive(serde::Deserialize)]
    struct Data {
        keys: Option<Vec<String>>,
    }
    #[derive(serde::Deserialize)]
    struct Env {
        data: Option<Data>,
        #[serde(default)]
        warnings: Option<Vec<String>>,
    }
    let env = serde_json::from_slice::<Env>(body)
        .map_err(|_| ProviderError::Backend("malformed list response".into()))?;
    if env
        .warnings
        .iter()
        .flatten()
        .any(|w| w.contains("ignored these unrecognized parameters"))
    {
        return Err(ProviderError::Unsupported(
            "server ignored list pagination; it is not OpenBao (set flavour to vault)".into(),
        ));
    }
    env.data
        .and_then(|d| d.keys)
        .ok_or_else(|| ProviderError::Backend("malformed list response".into()))
}

/// Percent-encodes `s` for use as one query value.
fn query_value(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A folder with nothing in it is a 404 with the body `{"errors":[]}`. Every
/// other 404 (no such mount or namespace, a KV v1 path on a v2 mount) means
/// the listing never reached the folder.
fn check_empty_folder(body: &[u8], folder: &str) -> Result<(), ProviderError> {
    #[derive(serde::Deserialize)]
    struct Env {
        errors: Vec<String>,
    }
    let detail = match serde_json::from_slice::<Env>(body) {
        Ok(env) if env.errors.is_empty() => return Ok(()),
        Ok(env) => format!(": {}", env.errors.join("; ").replace('\n', " ")),
        Err(_) => String::new(),
    };
    Err(ProviderError::Backend(format!(
        "list {folder}: HTTP 404{detail} (check the mount, namespace and KV version)"
    )))
}

#[async_trait]
impl SecretProvider for VaultKvProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        let flat = self.inner.cfg.scheme == NameScheme::Flat;
        ProviderCapabilities {
            backend_name: match self.inner.cfg.flavour {
                Flavour::Vault => "vault",
                Flavour::OpenBao => "openbao",
            },
            supports_write: flat,
            supports_delete: flat,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: true,
            supports_namespaces: true,
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let loc = self.locate(namespace, key)?;
        let (fields, _) = self.read_fields(&loc, None, key).await?;
        decode_field(&fields, &loc.field, key)
    }

    /// Bounded concurrent reads. Fails closed: if any key fails, the call
    /// fails with the error of the first failing key in input order, and no
    /// values are returned.
    async fn get_many_raw(
        &self,
        namespace: Option<&str>,
        keys: &[String],
    ) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, ProviderError> {
        let limit = self.inner.cfg.concurrency;
        let mut out = BTreeMap::new();
        if limit <= 1 || keys.len() <= 1 {
            for key in keys {
                out.insert(key.clone(), self.get_raw(namespace, key).await?);
            }
            return Ok(out);
        }
        for key in keys {
            self.locate(namespace, key)?;
        }
        let sem = Arc::new(Semaphore::new(limit));
        let mut set = tokio::task::JoinSet::new();
        for (i, key) in keys.iter().enumerate() {
            let this = self.clone();
            let sem = sem.clone();
            let key = key.clone();
            let ns = namespace.map(str::to_owned);
            set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                (i, this.get_raw(ns.as_deref(), &key).await)
            });
        }
        let mut results: Vec<Option<Result<Zeroizing<Vec<u8>>, ProviderError>>> =
            (0..keys.len()).map(|_| None).collect();
        while let Some(joined) = set.join_next().await {
            let (i, res) =
                joined.map_err(|e| ProviderError::Backend(format!("get_many task failed: {e}")))?;
            results[i] = Some(res);
        }
        for (key, res) in keys.iter().zip(results) {
            let val =
                res.unwrap_or_else(|| Err(ProviderError::Backend("missing result".into())))?;
            out.insert(key.clone(), val);
        }
        Ok(out)
    }

    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        self.write(namespace, key, value, None).await.map(|_| ())
    }

    /// Permanent delete of every version, like a local keyring. KV answers
    /// 204 for a missing path, so the provider checks first to keep the
    /// `NotFound` contract.
    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        if self.inner.cfg.scheme != NameScheme::Flat {
            return Err(ProviderError::Unsupported(
                "deletes under the path-field name scheme".into(),
            ));
        }
        let loc = self.locate(namespace, key)?;
        let kind = match self.inner.cfg.kv {
            KvVersion::V2 => "metadata",
            KvVersion::V1 => "data",
        };
        let path = self.url(kind, &loc.path);
        self.call(Method::GET, &path, None, key).await?;
        self.call(Method::DELETE, &path, None, key).await?;
        Ok(())
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        let folder = NameScheme::folder(&self.inner.cfg.prefix, namespace)?;
        let entries = self.list_folder(&folder).await?;
        let mut names = Vec::new();
        for entry in entries.into_iter().filter(|e| !e.ends_with('/')) {
            match self.inner.cfg.scheme {
                NameScheme::Flat => {
                    if check_segment("secret name", &entry).is_ok() {
                        names.push(entry);
                    }
                }
                // Every field of every object becomes a name: one read per
                // object, and every value crosses the wire.
                NameScheme::PathField => {
                    let loc = Location {
                        path: format!("{folder}/{entry}"),
                        field: String::new(),
                    };
                    let (fields, _) = self.read_fields(&loc, None, &entry).await?;
                    for f in fields.keys().filter(|f| f.as_str() != ENCODING_FIELD) {
                        names.push(if f == "value" {
                            entry.clone()
                        } else {
                            format!("{entry}.{f}")
                        });
                    }
                }
            }
        }
        names.sort();
        Ok(names)
    }

    fn versioned(&self) -> Option<&dyn VersionedSecrets> {
        (self.inner.cfg.kv == KvVersion::V2 && self.inner.cfg.scheme == NameScheme::Flat)
            .then_some(self as &dyn VersionedSecrets)
    }
}

#[async_trait]
impl VersionedSecrets for VaultKvProvider {
    async fn get_version(
        &self,
        namespace: Option<&str>,
        key: &str,
        version: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let loc = self.locate(namespace, key)?;
        let (fields, _) = self.read_fields(&loc, Some(version), key).await?;
        decode_field(&fields, &loc.field, key)
    }

    async fn set_cas(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        expected: u64,
    ) -> Result<u64, ProviderError> {
        self.write(namespace, key, value, Some(expected)).await
    }
}
