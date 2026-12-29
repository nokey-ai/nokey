//! Thin HTTP layer shared by remote providers.
//!
//! Six rules live here so that no provider can forget them:
//! - redirects are never followed (a standby or a hostile proxy must not
//!   receive the token on another host);
//! - a cleartext request never goes through a proxy;
//! - a client given a certificate authority trusts no other;
//! - request and response bodies stay in zeroizing buffers;
//! - an error body never repeats the credential the request carried;
//! - an HTTP status becomes a [`ProviderError`] in exactly one place.

use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, StatusCode};
use zeroize::{Zeroize, Zeroizing};

use crate::error::ProviderError;

/// One HTTP request. `path` is already percent-safe and starts with `/`.
pub struct Request<'a> {
    pub method: Method,
    pub path: &'a str,
    pub headers: Vec<(&'static str, &'a str)>,
    /// Secret-bearing body. Server messages are dropped from errors for
    /// requests that carry one, in case a server echoes its input.
    pub body: Option<Zeroizing<Vec<u8>>>,
}

impl<'a> Request<'a> {
    #[must_use]
    pub fn new(method: Method, path: &'a str) -> Self {
        Self {
            method,
            path,
            headers: Vec::new(),
            body: None,
        }
    }

    #[must_use]
    pub fn header(mut self, name: &'static str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    #[must_use]
    pub fn body(mut self, body: Zeroizing<Vec<u8>>) -> Self {
        self.body = Some(body);
        self
    }
}

/// A response whose body may hold secret values.
pub struct Reply {
    pub status: StatusCode,
    pub body: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Header names whose values must never appear in `Debug` output or in an
/// error.
const SENSITIVE_HEADERS: &[&str] = &["x-vault-token", "authorization", "x-amz-security-token"];

#[derive(Debug, Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    base: String,
}

impl HttpClient {
    /// Builds a client for `base` (scheme, host and port, no trailing slash).
    pub fn new(base: &str, timeout: Duration) -> Result<Self, ProviderError> {
        Self::with_ca(base, timeout, None)
    }

    /// Like [`Self::new`]. With `ca_der`, the server certificate must chain
    /// to that DER certificate: the public authorities are not trusted.
    pub fn with_ca(
        base: &str,
        timeout: Duration,
        ca_der: Option<&[u8]>,
    ) -> Result<Self, ProviderError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout);
        // `http` is for a server on this machine. HTTP_PROXY would send the
        // token to another host in cleartext; HTTPS_PROXY only sees TLS.
        if !base.starts_with("https://") {
            builder = builder.no_proxy();
        }
        if let Some(der) = ca_der {
            if !base.starts_with("https://") {
                return Err(ProviderError::Backend(
                    "a CA certificate needs an https address".to_string(),
                ));
            }
            let ca = reqwest::Certificate::from_der(der)
                .map_err(|e| ProviderError::Backend(format!("CA certificate: {e}")))?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(ca);
        }
        let client = builder.build().map_err(|e| {
            let hint = if ca_der.is_some() {
                " (is the CA certificate a certificate?)"
            } else {
                ""
            };
            ProviderError::Backend(format!("http client: {e}{hint}"))
        })?;
        Ok(Self {
            client,
            base: base.trim_end_matches('/').to_string(),
        })
    }

    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Sends `req`. Transport failures and redirects become
    /// [`ProviderError::Unavailable`]; every other status is returned for the
    /// provider to classify with [`classify`].
    pub async fn send(&self, req: Request<'_>) -> Result<Reply, ProviderError> {
        let url = format!("{}{}", self.base, req.path);
        let mut builder = self.client.request(req.method.clone(), &url);
        for (name, value) in &req.headers {
            let mut v = HeaderValue::from_str(value)
                .map_err(|_| ProviderError::InvalidKey(format!("invalid header {name}")))?;
            if SENSITIVE_HEADERS.contains(name) {
                v.set_sensitive(true);
            }
            builder = builder.header(HeaderName::from_static(name), v);
        }
        if let Some(body) = req.body {
            // `header` appends, so a default would sit beside a caller's own
            // content type (AWS needs application/x-amz-json-1.1).
            if !req
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            {
                builder = builder.header("content-type", "application/json");
            }
            builder = builder.body(bytes::Bytes::from_owner(ZeroizingOwner(body)));
        }
        let resp = builder.send().await.map_err(|e| {
            ProviderError::Unavailable(format!("{} {}: {}", req.method, req.path, e.without_url()))
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(ProviderError::Unavailable(format!(
                "{} {}: server answered {status}; nokey does not follow redirects \
                 (point the address at the active node)",
                req.method, req.path
            )));
        }
        let mut body = read_body(resp).await?;
        if !status.is_success() {
            for (name, value) in &req.headers {
                if SENSITIVE_HEADERS.contains(name) {
                    blank(&mut body, value.as_bytes());
                }
            }
        }
        Ok(Reply { status, body })
    }
}

/// Owner that zeroizes the request body when hyper drops it.
struct ZeroizingOwner(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZeroizingOwner {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Most bytes to allocate on the word of a `Content-Length` header. A longer
/// body still arrives whole.
const MAX_PREALLOC: usize = 64 * 1024;

/// Copies the response into a zeroizing buffer, chunk by chunk. The buffer
/// never reallocates without wiping the old allocation.
///
/// A chunk is wiped only when this process owns it uniquely. hyper usually
/// hands out shared slices of its read buffer, so in practice the incoming
/// chunks are not wiped here: only nokey's own copy is.
async fn read_body(mut resp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let hint = usize::try_from(resp.content_length().unwrap_or(0)).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(hint.clamp(256, MAX_PREALLOC)));
    loop {
        let chunk = resp.chunk().await.map_err(|e| {
            ProviderError::Unavailable(format!("reading response: {}", e.without_url()))
        })?;
        let Some(chunk) = chunk else { break };
        if out.len() + chunk.len() > out.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity((out.len() + chunk.len()) * 2));
            grown.extend_from_slice(&out);
            out = grown;
        }
        out.extend_from_slice(&chunk);
        if let Ok(mut owned) = chunk.try_into_mut() {
            owned.as_mut().zeroize();
        }
    }
    Ok(out)
}

/// Overwrites every occurrence of `secret` in `body` with `*`.
fn blank(body: &mut [u8], secret: &[u8]) {
    if secret.is_empty() {
        return;
    }
    let mut at = 0;
    while let Some(found) = body.get_mut(at..at + secret.len()) {
        if found == secret {
            found.fill(b'*');
        }
        at += 1;
    }
}

/// The server's messages as text for an error: one line, and no control
/// character, which a terminal could act on.
pub(crate) fn one_line(errors: &[String]) -> String {
    errors
        .join("; ")
        .replace(char::is_control, " ")
        .trim()
        .to_string()
}

/// What a request did, for error messages. Never includes values.
#[derive(Debug, Clone, Copy)]
pub struct Op<'a> {
    pub method: &'a str,
    /// The nokey secret name or the server path the request touched.
    pub target: &'a str,
    /// The request carried a secret value; server messages are suppressed.
    pub carried_secret: bool,
}

/// Maps a non-success status to the error taxonomy. `errors` are the
/// server's own messages (`{"errors":[...]}`).
#[must_use]
pub fn classify(status: StatusCode, errors: &[String], op: Op<'_>) -> ProviderError {
    let detail = if op.carried_secret || errors.is_empty() {
        format!("{} {}: HTTP {}", op.method, op.target, status.as_u16())
    } else {
        format!(
            "{} {}: HTTP {}: {}",
            op.method,
            op.target,
            status.as_u16(),
            one_line(errors)
        )
    };
    let says = |needle: &str| errors.iter().any(|e| e.contains(needle));
    match status.as_u16() {
        400 if says("check-and-set") => ProviderError::Conflict(detail),
        401 => ProviderError::AuthExpired(detail),
        403 if says("invalid token") => ProviderError::AuthExpired(detail),
        403 => ProviderError::AccessDenied(detail),
        404 => ProviderError::NotFound(op.target.to_string()),
        405 => ProviderError::Unsupported(detail),
        412 | 429 => ProviderError::Unavailable(detail),
        503 if says("sealed") => ProviderError::Sealed(detail),
        500..=599 => ProviderError::Unavailable(detail),
        _ => ProviderError::Backend(detail),
    }
}

/// Parses `{"errors":[...]}` from a Vault-style error body. A body that is
/// not that shape yields no messages.
#[must_use]
pub fn vault_errors(body: &[u8]) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Errors {
        #[serde(default)]
        errors: Vec<String>,
    }
    serde_json::from_slice::<Errors>(body)
        .map(|e| e.errors)
        .unwrap_or_default()
}
