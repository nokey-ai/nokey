//! Authentication for Vault-family servers, kept apart from storage.
//!
//! An [`Authenticator`] turns a "secret zero" held in the local keyring into a
//! client token. Storage code never sees the secret zero, and the secret zero
//! never lives in `config.yaml`. AWS-style request signing does not fit this
//! shape; see the ADR.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::Method;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::remote::http::{HttpClient, Op, Request, classify, vault_errors};
use crate::traits::LocalTrustStore;

/// A client token and what the server said about its lifetime.
pub struct Login {
    pub token: Zeroizing<String>,
    /// `None` when the server did not say (or the token never expires).
    pub ttl: Option<Duration>,
    pub renewable: bool,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("token", &"[REDACTED]")
            .field("ttl", &self.ttl)
            .field("renewable", &self.renewable)
            .finish()
    }
}

#[async_trait]
pub trait Authenticator: Send + Sync + std::fmt::Debug {
    /// Short name for errors and `Debug` (`token`, `approle`, ...).
    fn method(&self) -> &'static str;

    /// Whether [`Self::login`] can mint a new token after the current one
    /// expires. A static token cannot.
    fn can_relogin(&self) -> bool;

    /// Obtains a client token. `ns_prefix` is `""` or `"<namespace>/"`.
    async fn login(&self, http: &HttpClient, ns_prefix: &str) -> Result<Login, ProviderError>;
}

/// Reads a secret-zero item from the local trust store. Keys use the
/// reserved `__nokey_` prefix, so user-facing commands can never read them.
fn read_secret_zero(
    trust: &dyn LocalTrustStore,
    key: &str,
) -> Result<Zeroizing<String>, ProviderError> {
    let bytes = Zeroizing::new(trust.get_internal_bytes(key)?);
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| ProviderError::InvalidKey(format!("{key} is not UTF-8")))?;
    Ok(Zeroizing::new(s.to_string()))
}

/// A pre-issued token (`VAULT_TOKEN` style).
pub struct TokenAuth {
    token: Zeroizing<String>,
}

impl std::fmt::Debug for TokenAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenAuth([REDACTED])")
    }
}

impl TokenAuth {
    #[must_use]
    pub fn new(token: Zeroizing<String>) -> Self {
        Self { token }
    }

    /// Loads the token from the local keyring item `key` (`__nokey_*`).
    pub fn from_trust_store(trust: &dyn LocalTrustStore, key: &str) -> Result<Self, ProviderError> {
        Ok(Self::new(read_secret_zero(trust, key)?))
    }
}

#[async_trait]
impl Authenticator for TokenAuth {
    fn method(&self) -> &'static str {
        "token"
    }

    fn can_relogin(&self) -> bool {
        false
    }

    /// Asks the server what it knows about the token. A token without the
    /// `default` policy cannot look itself up; it still works, without
    /// renew-ahead.
    async fn login(&self, http: &HttpClient, ns_prefix: &str) -> Result<Login, ProviderError> {
        let path = format!("/v1/{ns_prefix}auth/token/lookup-self");
        let reply = http
            .send(Request::new(Method::GET, &path).header("x-vault-token", &self.token))
            .await?;
        let mut login = Login {
            token: self.token.clone(),
            ttl: None,
            renewable: false,
        };
        if reply.status.is_success() {
            #[derive(serde::Deserialize)]
            struct Data {
                ttl: u64,
                #[serde(default)]
                renewable: bool,
            }
            #[derive(serde::Deserialize)]
            struct Lookup {
                data: Data,
            }
            let lookup: Lookup = serde_json::from_slice(&reply.body).map_err(|_| {
                ProviderError::Backend("malformed token lookup-self response".into())
            })?;
            login.ttl = (lookup.data.ttl > 0).then(|| Duration::from_secs(lookup.data.ttl));
            login.renewable = lookup.data.renewable;
        } else if reply.status.as_u16() != 403 {
            let op = Op {
                method: "GET",
                target: "auth/token/lookup-self",
                carried_secret: false,
            };
            return Err(classify(reply.status, &vault_errors(&reply.body), op));
        }
        Ok(login)
    }
}

/// AppRole: `role_id` and `secret_id` both live in the local keyring.
pub struct AppRoleAuth {
    mount: String,
    role_id: Zeroizing<String>,
    secret_id: Zeroizing<String>,
}

impl std::fmt::Debug for AppRoleAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppRoleAuth")
            .field("mount", &self.mount)
            .field("role_id", &"[REDACTED]")
            .field("secret_id", &"[REDACTED]")
            .finish()
    }
}

impl AppRoleAuth {
    #[must_use]
    pub fn new(mount: &str, role_id: Zeroizing<String>, secret_id: Zeroizing<String>) -> Self {
        Self {
            mount: mount.trim_matches('/').to_string(),
            role_id,
            secret_id,
        }
    }

    /// Loads `role_id` and `secret_id` from local keyring items.
    pub fn from_trust_store(
        trust: &dyn LocalTrustStore,
        mount: &str,
        role_id_key: &str,
        secret_id_key: &str,
    ) -> Result<Self, ProviderError> {
        Ok(Self::new(
            mount,
            read_secret_zero(trust, role_id_key)?,
            read_secret_zero(trust, secret_id_key)?,
        ))
    }
}

#[async_trait]
impl Authenticator for AppRoleAuth {
    fn method(&self) -> &'static str {
        "approle"
    }

    fn can_relogin(&self) -> bool {
        true
    }

    async fn login(&self, http: &HttpClient, ns_prefix: &str) -> Result<Login, ProviderError> {
        #[derive(serde::Serialize)]
        struct Body<'a> {
            role_id: &'a str,
            secret_id: &'a str,
        }
        let mut body = Zeroizing::new(Vec::with_capacity(
            (self.role_id.len() + self.secret_id.len()) * 6 + 64,
        ));
        serde_json::to_writer(
            &mut *body,
            &Body {
                role_id: &self.role_id,
                secret_id: &self.secret_id,
            },
        )
        .map_err(|_| ProviderError::Backend("encoding approle login".into()))?;
        let path = format!("/v1/{ns_prefix}auth/{}/login", self.mount);
        let reply = http
            .send(Request::new(Method::POST, &path).body(body))
            .await?;
        let op = Op {
            method: "POST",
            target: &path,
            carried_secret: true,
        };
        if !reply.status.is_success() {
            let err = classify(reply.status, &vault_errors(&reply.body), op);
            // A rejected secret_id is not a transient expiry: report denial.
            return Err(match err {
                ProviderError::AuthExpired(m) => ProviderError::AccessDenied(m),
                other => other,
            });
        }
        parse_auth_block(&reply.body)
    }
}

/// Parses the `auth` block that login and renew-self return.
pub(crate) fn parse_auth_block(body: &[u8]) -> Result<Login, ProviderError> {
    #[derive(serde::Deserialize)]
    struct Auth {
        client_token: Zeroizing<String>,
        lease_duration: u64,
        #[serde(default)]
        renewable: bool,
    }
    #[derive(serde::Deserialize)]
    struct Envelope {
        auth: Option<Auth>,
    }
    let env: Envelope = serde_json::from_slice(body)
        .map_err(|_| ProviderError::Backend("malformed auth response".into()))?;
    let auth = env
        .auth
        .ok_or_else(|| ProviderError::Backend("auth response has no auth block".into()))?;
    Ok(Login {
        token: auth.client_token,
        ttl: (auth.lease_duration > 0).then(|| Duration::from_secs(auth.lease_duration)),
        renewable: auth.renewable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_auth_block_reads_token_ttl_and_renewable() {
        let login = parse_auth_block(
            br#"{"auth":{"client_token":"hvs.abc","lease_duration":3600,"renewable":true}}"#,
        )
        .unwrap();
        assert_eq!(login.token.as_str(), "hvs.abc");
        assert_eq!(login.ttl, Some(Duration::from_secs(3600)));
        assert!(login.renewable);
    }

    #[test]
    fn parse_auth_block_zero_lease_means_no_ttl_and_renewable_defaults_false() {
        let login =
            parse_auth_block(br#"{"auth":{"client_token":"root","lease_duration":0}}"#).unwrap();
        assert_eq!(login.ttl, None);
        assert!(!login.renewable);
    }

    #[test]
    fn parse_auth_block_rejects_missing_or_malformed_auth() {
        for (body, want) in [
            (&br#"{"auth":null}"#[..], "auth response has no auth block"),
            (&br#"{"data":{}}"#[..], "auth response has no auth block"),
            (&b"not json"[..], "malformed auth response"),
            (
                &br#"{"auth":{"lease_duration":1}}"#[..],
                "malformed auth response",
            ),
        ] {
            match parse_auth_block(body) {
                Err(ProviderError::Backend(m)) => assert_eq!(m, want),
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}
