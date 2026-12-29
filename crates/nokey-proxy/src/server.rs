use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_TYPE, HOST, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody as HttpBoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use nokey_core::policy::ProxyRule;
use nokey_core::sensitive::Zeroizing;
use rand::TryRng as _;
use rand::rngs::SysRng;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use subtle::ConstantTimeEq;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use crate::ca::{LeafCert, ProxyCa};
use crate::error::ProxyError;
use crate::rules::{collect_secret_names, match_rules, resolve_headers_with, scope_rules};

/// Bounds how long a `CONNECT` client may take to complete the TLS handshake
/// (or upstream dial) after the tunnel is requested.
pub const CONNECT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds how long a MITM tunnel may sit idle between HTTP/1.1 requests.
pub const CONNECT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Regenerate a cached leaf certificate when it is within 1 hour of expiry.
pub const LEAF_RENEW_BEFORE: Duration = Duration::from_secs(3600);

/// Maximum number of host leaf certificates cached in memory.
pub const MAX_CACHED_CERTS: usize = 1024;

/// Username embedded in the proxy URL; only the per-run password is checked.
pub const PROXY_USER: &str = "nokey";

/// Longest request path recorded in the audit log for a refused request.
const MAX_AUDIT_PATH_CHARS: usize = 200;

/// Default HTTPS port used by proxy rules when `ports` is empty.
pub const HTTPS_PORT: i32 = 443;

/// Headers that ask a server to treat the request as another method.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

const LOOPBACK_ONLY_REASON: &str = "the proxy injects your secrets into matching requests, so it only listens on loopback (127.0.0.1, ::1, or localhost)";

/// Boxed error type for HTTP bodies and upstream transports.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Type-erased HTTP body used across [`UpstreamTransport`] and proxy handlers.
pub type BoxBody = HttpBoxBody<Bytes, BoxError>;

/// Async audit callback invoked after each proxied or rejected request.
pub type AuditFn = Arc<
    dyn Fn(String, String, String, bool, String) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Creates a [`BoxBody`] from bytes.
#[must_use]
pub fn full_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

/// Creates an empty [`BoxBody`].
#[must_use]
pub fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

/// Upstream HTTP/HTTPS transport used by [`ProxyServer`].
#[async_trait]
pub trait UpstreamTransport: Send + Sync {
    async fn send(&self, req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError>;
}

/// Default pure-Rust upstream transport using `hyper-util`'s `HttpConnector`
/// (ignoring `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` and never
/// following redirects) and `tokio-rustls` with `ring`.
pub struct DefaultUpstreamTransport {
    http_client: Client<HttpConnector, BoxBody>,
    tls_connector: TlsConnector,
}

impl DefaultUpstreamTransport {
    /// Builds the default proxy-isolated upstream transport.
    #[must_use]
    pub fn new() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        let http_client = Client::builder(TokioExecutor::new()).build(connector);

        let mut root_store = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        root_store.add_parsable_certificates(native.certs);
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let tls_config = client_config_with_ring(root_store);
        let tls_connector = TlsConnector::from(Arc::new(tls_config));

        Self {
            http_client,
            tls_connector,
        }
    }
}

impl Default for DefaultUpstreamTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[allow(deprecated)]
fn client_config_with_ring(root_store: rustls::RootCertStore) -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(root_store)
        .with_no_client_auth()
}

fn default_upstream_transport() -> Arc<dyn UpstreamTransport> {
    static DEFAULT: OnceLock<Arc<dyn UpstreamTransport>> = OnceLock::new();
    Arc::clone(DEFAULT.get_or_init(|| Arc::new(DefaultUpstreamTransport::new())))
}

#[async_trait]
impl UpstreamTransport for DefaultUpstreamTransport {
    async fn send(&self, mut req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError> {
        let scheme = req.uri().scheme_str().unwrap_or("http");
        if scheme.eq_ignore_ascii_case("http") {
            let resp = self.http_client.request(req).await?;
            return Ok(resp.map(|b| b.map_err(|e| Box::new(e) as BoxError).boxed()));
        }

        if !scheme.eq_ignore_ascii_case("https") {
            return Err(format!("unsupported upstream scheme {scheme:?}").into());
        }

        let authority = req
            .uri()
            .authority()
            .ok_or("upstream HTTPS request missing authority")?
            .clone();
        let host = unwrap_brackets(authority.host());
        let port = authority.port_u16().unwrap_or(443);
        let dial_addr = join_host_port(&host, port);

        let stream = TcpStream::connect(&dial_addr).await?;
        let _ = stream.set_nodelay(true);

        let server_name = ServerName::try_from(host)?;
        let tls_stream = self.tls_connector.connect(server_name, stream).await?;

        if !req.headers().contains_key(HOST) {
            let hv = http::HeaderValue::from_str(authority.as_str())?;
            req.headers_mut().insert(HOST, hv);
        }

        // Convert to origin-form path+query for direct HTTP/1.1 connection.
        let path_and_query = req
            .uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        *req.uri_mut() = path_and_query.parse::<Uri>()?;

        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let resp = sender.send_request(req).await?;
        Ok(resp.map(|b| b.map_err(|e| Box::new(e) as BoxError).boxed()))
    }
}

/// Splits `host:port` or `[ipv6]:port` into `(unbracketed_host, Some(port))`,
/// or `(unbracketed_host, None)` when no port is present.
#[must_use]
pub fn split_host_port(host_port: &str) -> Option<(String, Option<u16>)> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let close = rest.find(']')?;
        let inner = &rest[..close];
        if inner.contains('[') {
            return None;
        }
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Some((inner.to_string(), None));
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || port_str.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((inner.to_string(), Some(port)));
    }

    let colon_count = host_port.bytes().filter(|&b| b == b':').count();
    match colon_count {
        0 => Some((host_port.to_string(), None)),
        1 => {
            let (host, port_str) = host_port.split_once(':')?;
            if host.contains('[') || host.contains(']') || port_str.is_empty() {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_string(), Some(port)))
        }
        _ => {
            // Unbracketed IPv6 literal without port (e.g., "::1").
            if host_port.contains('[') || host_port.contains(']') {
                return None;
            }
            Some((host_port.to_string(), None))
        }
    }
}

/// Strips any `:port` suffix and `[...]` IPv6 brackets from `host_port`.
#[must_use]
pub fn strip_port(host_port: &str) -> String {
    match split_host_port(host_port) {
        Some((host, _)) => host,
        None => unwrap_brackets(host_port),
    }
}

/// Extracts the port from `host_port`, or returns `default` when absent/invalid.
#[must_use]
pub fn port_of(host_port: &str, default: i32) -> i32 {
    match split_host_port(host_port) {
        Some((_, Some(p))) => i32::from(p),
        _ => default,
    }
}

/// Joins `host` and `port`, wrapping IPv6 literals in `[...]`.
#[must_use]
pub fn join_host_port(host: &str, port: u16) -> String {
    let clean = unwrap_brackets(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

fn unwrap_brackets(host: &str) -> String {
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.to_string()
    } else {
        host.to_string()
    }
}

/// Rejects listen addresses that are not on the loopback interface: unspecified
/// addresses (`:8080`, `0.0.0.0:8080`, `[::]:8080`), routable IPs, and hostnames
/// other than `"localhost"`.
pub fn validate_listen_addr(addr: &str) -> Result<(), ProxyError> {
    let (host, port) = split_listen_addr(addr)?;
    let _ = port;

    if host.is_empty() {
        return Err(ProxyError::InvalidAddr(format!(
            "refusing to listen on {addr:?}: an empty host binds every interface — {LOOPBACK_ONLY_REASON}"
        )));
    }

    if let Some(bracketed_host) = addr.strip_prefix('[')
        && let Some((inner, _)) = bracketed_host.split_once(']')
    {
        // Bracketed literal must be IPv6 (with optional %zone).
        let ip = parse_ipv6_with_optional_zone(inner).ok_or_else(|| {
            ProxyError::InvalidAddr(format!(
                "refusing to listen on {addr:?}: {inner:?} is not a loopback address — {LOOPBACK_ONLY_REASON}"
            ))
        })?;
        return check_loopback_ip(addr, IpAddr::V6(ip));
    }

    // Check IPv4 / unbracketed IP without zone, or "localhost".
    if let Ok(ip) = host.parse::<IpAddr>() {
        return check_loopback_ip(addr, ip);
    }

    if host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }

    Err(ProxyError::InvalidAddr(format!(
        "refusing to listen on {addr:?}: {host:?} is not a loopback address — {LOOPBACK_ONLY_REASON}"
    )))
}

fn split_listen_addr(addr: &str) -> Result<(&str, u16), ProxyError> {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(ProxyError::InvalidAddr(format!(
                "invalid listen address {addr:?}: missing ']'"
            )));
        };
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(ProxyError::InvalidAddr(format!(
                "invalid listen address {addr:?}: missing port"
            )));
        };
        if host.contains('[') || port_str.contains(':') || port_str.contains(['[', ']']) {
            return Err(ProxyError::InvalidAddr(format!(
                "invalid listen address {addr:?}: malformed host/port"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            ProxyError::InvalidAddr(format!("invalid listen address {addr:?}: invalid port"))
        })?;
        return Ok((host, port));
    }

    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return Err(ProxyError::InvalidAddr(format!(
            "invalid listen address {addr:?}: missing port"
        )));
    };
    if host.contains(':') || host.contains(['[', ']']) || port_str.contains(['[', ']']) {
        return Err(ProxyError::InvalidAddr(format!(
            "invalid listen address {addr:?}: too many colons or unexpected brackets"
        )));
    }
    let port = port_str.parse::<u16>().map_err(|_| {
        ProxyError::InvalidAddr(format!("invalid listen address {addr:?}: invalid port"))
    })?;
    Ok((host, port))
}

fn parse_ipv6_with_optional_zone(s: &str) -> Option<Ipv6Addr> {
    if let Some((ip_part, zone)) = s.split_once('%') {
        if zone.is_empty()
            || zone.contains(|c: char| c.is_whitespace() || c.is_control() || c == '%' || c == '/')
        {
            return None;
        }
        ip_part.parse::<Ipv6Addr>().ok()
    } else {
        s.parse::<Ipv6Addr>().ok()
    }
}

fn check_loopback_ip(addr: &str, ip: IpAddr) -> Result<(), ProxyError> {
    let normalized = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    if !normalized.is_loopback() {
        return Err(ProxyError::InvalidAddr(format!(
            "refusing to listen on {addr:?}: {normalized} is not a loopback address — {LOOPBACK_ONLY_REASON}"
        )));
    }
    Ok(())
}

/// Confirms a bound TCP address is actually on the loopback interface.
pub fn verify_loopback_addr(addr: SocketAddr) -> Result<(), ProxyError> {
    let ip = match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    if !ip.is_loopback() {
        return Err(ProxyError::Listen(format!(
            "refusing to serve on {addr}: bound to a non-loopback address — {LOOPBACK_ONLY_REASON}"
        )));
    }
    Ok(())
}

#[derive(Debug)]
struct CachedCert {
    cert_der: CertificateDer<'static>,
    key_der: Zeroizing<Vec<u8>>,
    not_after: SystemTime,
}

impl CachedCert {
    fn from_leaf(leaf: LeafCert) -> Self {
        Self {
            cert_der: leaf.cert_der,
            key_der: leaf.key_der,
            not_after: leaf.not_after,
        }
    }

    fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.as_slice().to_vec()))
    }
}

use rustls_pki_types::PrivatePkcs8KeyDer;

#[derive(Default)]
struct InflightTracker {
    active: AtomicUsize,
    notify: Notify,
}

impl InflightTracker {
    fn enter(self: &Arc<Self>) -> InflightGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        InflightGuard(Arc::clone(self))
    }

    fn count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    async fn wait_idle(&self) {
        loop {
            let notified = self.notify.notified();
            if self.active.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct InflightGuard(Arc<InflightTracker>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.notify.notify_waiters();
        }
    }
}

struct ServerState {
    running: bool,
    addr: Option<SocketAddr>,
    cancel: Option<CancellationToken>,
    accept_handle: Option<JoinHandle<()>>,
}

/// The CA and the host certificates it has signed, replaced together.
struct CertSigner {
    ca: ProxyCa,
    cache: HashMap<String, Arc<CachedCert>>,
}

/// The rules and the secrets they refer to, replaced together so that no
/// request sees the rules of one policy with the secrets of another.
#[derive(Default)]
struct Ruleset {
    rules: Vec<ProxyRule>,
    secrets: BTreeMap<String, Zeroizing<String>>,
}

struct Inner {
    signer: Mutex<CertSigner>,
    ruleset: RwLock<Arc<Ruleset>>,
    audit_fn: Option<AuditFn>,
    block_unmatched: bool,
    transport: Arc<dyn UpstreamTransport>,
    credential: Zeroizing<String>,
    inflight: Arc<InflightTracker>,
    state: Mutex<ServerState>,
}

/// Local HTTP/HTTPS MITM forward proxy that injects secrets into matching
/// HTTPS request headers according to policy proxy rules.
pub struct ProxyServer {
    inner: Arc<Inner>,
}

impl ProxyServer {
    /// Creates a new proxy server with a fresh per-run random credential.
    #[must_use]
    pub fn new(
        ca: ProxyCa,
        rules: Vec<ProxyRule>,
        secrets: BTreeMap<String, Zeroizing<String>>,
        audit_fn: Option<AuditFn>,
    ) -> Self {
        let mut raw = [0u8; 24];
        SysRng.try_fill_bytes(&mut raw).expect("OS RNG failed");
        let credential =
            Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));

        Self {
            inner: Arc::new(Inner {
                signer: Mutex::new(CertSigner {
                    ca,
                    cache: HashMap::new(),
                }),
                ruleset: RwLock::new(Arc::new(Ruleset { rules, secrets })),
                audit_fn,
                block_unmatched: false,
                transport: default_upstream_transport(),
                credential,
                inflight: Arc::new(InflightTracker::default()),
                state: Mutex::new(ServerState {
                    running: false,
                    addr: None,
                    cancel: None,
                    accept_handle: None,
                }),
            }),
        }
    }

    /// Enables or disables egress filtering (rejecting unmatched hosts with `403`).
    pub fn set_block_unmatched(&mut self, block: bool) {
        Arc::get_mut(&mut self.inner)
            .expect("set_block_unmatched called after server started")
            .block_unmatched = block;
    }

    /// Builder-style helper to configure `block_unmatched`.
    #[must_use]
    pub fn with_block_unmatched(mut self, block: bool) -> Self {
        self.set_block_unmatched(block);
        self
    }

    /// Overrides the upstream transport (intended for tests).
    pub fn set_transport(&mut self, transport: Arc<dyn UpstreamTransport>) {
        Arc::get_mut(&mut self.inner)
            .expect("set_transport called after server started")
            .transport = transport;
    }

    /// Replaces the rules and secrets of a running proxy, and its CA if `ca` is
    /// a different one.
    ///
    /// No connection is closed. A request that is already being handled
    /// finishes with the rules it started with; every later request, also on
    /// a connection that is already open, is handled with the new ones.
    pub fn reload(
        &self,
        ca: Option<ProxyCa>,
        rules: Vec<ProxyRule>,
        secrets: BTreeMap<String, Zeroizing<String>>,
    ) {
        if let Some(ca) = ca {
            let mut signer = self.inner.signer.lock().unwrap_or_else(|e| e.into_inner());
            if signer.ca.cert_der() != ca.cert_der() {
                *signer = CertSigner {
                    ca,
                    cache: HashMap::new(),
                };
            }
        }
        // The old set is zeroized when the last request using it finishes.
        *self
            .inner
            .ruleset
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(Ruleset { rules, secrets });
    }

    /// Starts listening on `addr` (e.g., `"127.0.0.1:0"`). Validates that `addr`
    /// is loopback before binding and verifies the bound address is loopback.
    /// Idempotent if already running.
    pub async fn start(&self, addr: &str) -> Result<SocketAddr, ProxyError> {
        {
            let st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.running
                && let Some(bound) = st.addr
            {
                return Ok(bound);
            }
        }

        validate_listen_addr(addr)?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| ProxyError::Listen(format!("failed to listen: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ProxyError::Listen(format!("failed to read local addr: {e}")))?;
        verify_loopback_addr(local_addr)?;

        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.running
            && let Some(bound) = st.addr
        {
            return Ok(bound);
        }

        let cancel = CancellationToken::new();
        let loop_cancel = cancel.clone();
        let inner = Arc::clone(&self.inner);

        let accept_handle = tokio::spawn(async move {
            run_accept_loop(listener, inner, loop_cancel).await;
        });

        st.running = true;
        st.addr = Some(local_addr);
        st.cancel = Some(cancel);
        st.accept_handle = Some(accept_handle);

        Ok(local_addr)
    }

    /// Returns the bound listening address, or `None` if not running.
    #[must_use]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .addr
    }

    /// Returns the proxy URL including the per-run credential, or `""` if not running.
    #[must_use]
    pub fn url(&self) -> String {
        let Some(addr) = self.addr() else {
            return String::new();
        };
        format!(
            "http://{PROXY_USER}:{}@{addr}",
            self.inner.credential.as_str()
        )
    }

    /// Returns the `Proxy-Authorization: Basic ...` header value for tests.
    #[must_use]
    pub fn basic_auth_header(&self) -> String {
        let raw = format!("{PROXY_USER}:{}", self.inner.credential.as_str());
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
        )
    }

    /// Returns the number of active inflight connection/tunnel tasks (for tests).
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inner.inflight.count()
    }

    /// Returns whether the in-memory secrets map is empty (for tests).
    #[must_use]
    pub fn secrets_cleared(&self) -> bool {
        self.inner.ruleset().secrets.is_empty()
    }

    /// Stops the proxy server: cancels new accepts and active upstream/tunnel
    /// tasks, drains all inflight connections, and zeroizes held secrets.
    /// Idempotent if already stopped.
    pub async fn stop(&self) {
        let (cancel, accept_handle) = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.running {
                return;
            }
            st.running = false;
            st.addr = None;
            (st.cancel.take(), st.accept_handle.take())
        };

        if let Some(c) = cancel {
            c.cancel();
        }
        if let Some(h) = accept_handle {
            let _ = h.await;
        }
        self.inner.inflight.wait_idle().await;

        // Nothing else holds the set once the proxy is idle, so dropping it
        // here zeroizes the secrets.
        *self
            .inner
            .ruleset
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::default();
    }

    /// Exposes `get_or_create_cert` for unit tests.
    #[cfg(test)]
    fn get_or_create_cert(&self, host: &str) -> Result<Arc<CachedCert>, ProxyError> {
        self.inner.get_or_create_cert(host)
    }
}

async fn run_accept_loop(listener: TcpListener, inner: Arc<Inner>, cancel: CancellationToken) {
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            res = listener.accept() => {
                let (stream, _) = match res {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let _ = stream.set_nodelay(true);
                let conn_inner = Arc::clone(&inner);
                let conn_cancel = cancel.clone();
                let guard = inner.inflight.enter();
                tokio::spawn(async move {
                    let _guard = guard;
                    serve_client_connection(stream, conn_inner, conn_cancel).await;
                });
            }
        }
    }
}

async fn serve_client_connection(stream: TcpStream, inner: Arc<Inner>, cancel: CancellationToken) {
    let svc_cancel = cancel.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let req_inner = Arc::clone(&inner);
        let req_cancel = svc_cancel.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_proxy_request(req, req_inner, req_cancel).await,
            )
        }
    });

    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), svc)
        .with_upgrades();

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = conn => {}
    }
}

async fn handle_proxy_request(
    mut req: Request<Incoming>,
    inner: Arc<Inner>,
    cancel: CancellationToken,
) -> Response<BoxBody> {
    let auth_host = request_host_port(&req);

    if !inner.authorized(&req) {
        inner
            .audit(
                "proxy:unauthorized",
                &strip_port(auth_host),
                &[],
                false,
                "missing or wrong proxy credential",
            )
            .await;
        return Response::builder()
            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
            .header(PROXY_AUTHENTICATE, r#"Basic realm="nokey""#)
            .header(CONTENT_TYPE, "text/plain")
            .body(full_body(
                "nokey proxy: proxy authentication required (use the proxy URL nokey printed, credential included)\n",
            ))
            .expect("valid 407 response");
    }

    // Never forward proxy credentials upstream.
    req.headers_mut().remove(PROXY_AUTHORIZATION);

    if req.method() == Method::CONNECT {
        handle_connect(req, inner, cancel).await
    } else {
        handle_http(req, inner, cancel).await
    }
}

async fn handle_http(
    mut req: Request<Incoming>,
    inner: Arc<Inner>,
    cancel: CancellationToken,
) -> Response<BoxBody> {
    let raw_host_port = request_host_port(&req).to_string();

    let host = strip_port(&raw_host_port);

    if has_host_rule(&host, &inner.ruleset().rules) {
        inner
            .audit(
                "proxy:http:blocked",
                &host,
                &[],
                false,
                "secrets are only injected over HTTPS",
            )
            .await;
        return text_response(
            StatusCode::FORBIDDEN,
            "nokey proxy: this host has a proxy rule, and secrets are only injected over HTTPS; use an https:// URL",
        );
    }

    if inner.block_unmatched {
        inner
            .audit(
                "proxy:http:blocked",
                &host,
                &[],
                false,
                "no matching proxy rule (egress blocked)",
            )
            .await;
        return text_response(
            StatusCode::FORBIDDEN,
            "nokey proxy: egress blocked — no proxy rule matches this host",
        );
    }

    if raw_host_port.is_empty() {
        return text_response(StatusCode::BAD_REQUEST, "nokey proxy: missing Host");
    }
    let authority_str = raw_host_port;

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let full_uri = match format!("http://{authority_str}{path_and_query}").parse::<Uri>() {
        Ok(u) => u,
        Err(e) => {
            inner
                .audit("proxy:http", &host, &[], false, &e.to_string())
                .await;
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: upstream error: {e}"),
            );
        }
    };
    *req.uri_mut() = full_uri;

    let fwd_req = req.map(|b| b.map_err(|e| Box::new(e) as BoxError).boxed());

    let res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            Err("proxy shutting down".into())
        }
        r = inner.transport.send(fwd_req) => r,
    };

    match res {
        Ok(resp) => {
            inner.audit("proxy:http", &host, &[], true, "").await;
            resp
        }
        Err(err) => {
            let msg = err.to_string();
            inner.audit("proxy:http", &host, &[], false, &msg).await;
            text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: upstream error: {msg}"),
            )
        }
    }
}

async fn handle_connect(
    mut req: Request<Incoming>,
    inner: Arc<Inner>,
    cancel: CancellationToken,
) -> Response<BoxBody> {
    let host_port = request_host_port(&req).to_string();

    let host = strip_port(&host_port);
    let port = port_of(&host_port, HTTPS_PORT);
    let port_u16 = u16::try_from(port).unwrap_or(443);
    let dial_addr = join_host_port(&host, port_u16);

    let ruleset = inner.ruleset();
    if inner.block_unmatched && match_rules(&host, port, &ruleset.rules).is_empty() {
        inner
            .audit(
                "proxy:https:blocked",
                &host,
                &[],
                false,
                "no matching proxy rule (egress blocked)",
            )
            .await;
        return text_response(
            StatusCode::FORBIDDEN,
            "nokey proxy: egress blocked — no proxy rule matches this host",
        );
    }

    if !has_host_rule(&host, &ruleset.rules) {
        // Passthrough tunnel: dial upstream BEFORE returning 200.
        let dial_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err("proxy shutting down".to_string()),
            res = tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, TcpStream::connect(&dial_addr)) => {
                match res {
                    Ok(Ok(stream)) => Ok(stream),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err("connect timeout".to_string()),
                }
            }
        };

        let upstream = match dial_res {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                s
            }
            Err(err_msg) => {
                inner
                    .audit("proxy:https:tunnel", &host, &[], false, &err_msg)
                    .await;
                return text_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("nokey proxy: upstream error: {err_msg}"),
                );
            }
        };

        inner
            .audit("proxy:https:tunnel", &host, &[], true, "")
            .await;

        let upgrade = hyper::upgrade::on(&mut req);
        let guard = inner.inflight.enter();
        tokio::spawn(async move {
            let _guard = guard;
            let upgraded = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = upgrade => match res {
                    Ok(u) => u,
                    Err(_) => return,
                }
            };
            let mut client_io = TokioIo::new(upgraded);
            let mut upstream_io = upstream;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {}
                _ = copy_bidirectional(&mut client_io, &mut upstream_io) => {}
            }
        });

        return Response::builder()
            .status(StatusCode::OK)
            .body(empty_body())
            .expect("valid 200 CONNECT response");
    }

    // MITM path: acquire/generate leaf certificate first.
    let cached = match inner.get_or_create_cert(&host) {
        Ok(c) => c,
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: cert error: {e}"),
            );
        }
    };

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = match ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("ring supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cached.cert_der.clone()], cached.private_key_der())
    {
        Ok(cfg) => cfg,
        Err(e) => {
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: TLS config error: {e}"),
            );
        }
    };
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let upgrade = hyper::upgrade::on(&mut req);
    let guard = inner.inflight.enter();
    let mitm_inner = Arc::clone(&inner);
    let mitm_cancel = cancel.clone();

    tokio::spawn(async move {
        let _guard = guard;
        run_mitm_tunnel(
            upgrade,
            acceptor,
            mitm_inner,
            mitm_cancel,
            host,
            port,
            dial_addr,
        )
        .await;
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(empty_body())
        .expect("valid 200 CONNECT response")
}

async fn run_mitm_tunnel(
    upgrade: hyper::upgrade::OnUpgrade,
    acceptor: TlsAcceptor,
    inner: Arc<Inner>,
    cancel: CancellationToken,
    host: String,
    port: i32,
    dial_addr: String,
) {
    let tls_stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(CONNECT_HANDSHAKE_TIMEOUT, async {
            let upgraded = upgrade.await.map_err(|e| ProxyError::Tls(e.to_string()))?;
            acceptor
                .accept(TokioIo::new(upgraded))
                .await
                .map_err(|e| ProxyError::Tls(e.to_string()))
        }) => {
            match res {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) | Err(_) => return,
            }
        }
    };

    // Enforce SNI matching for DNS CONNECT hosts (RFC 6066 forbids SNI for literal IPs).
    if host.parse::<IpAddr>().is_err() {
        let (_, server_conn) = tls_stream.get_ref();
        let sni = server_conn.server_name();
        if !sni.is_some_and(|s| s.eq_ignore_ascii_case(&host)) {
            let sni_display = sni.unwrap_or("");
            inner
                .audit(
                    "proxy:https:blocked",
                    &host,
                    &[],
                    false,
                    &format!("SNI {sni_display:?} does not match CONNECT host {host:?}"),
                )
                .await;
            return;
        }
    }

    let svc_cancel = cancel.clone();
    let svc_inner = Arc::clone(&inner);
    let svc_host = host.clone();
    let svc_dial = dial_addr.clone();

    let svc = service_fn(move |req: Request<Incoming>| {
        let req_inner = Arc::clone(&svc_inner);
        let req_cancel = svc_cancel.clone();
        let req_host = svc_host.clone();
        let req_dial = svc_dial.clone();
        async move {
            Ok::<_, std::convert::Infallible>(
                handle_mitm_request(req, req_inner, req_cancel, &req_host, port, &req_dial).await,
            )
        }
    });

    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(CONNECT_IDLE_TIMEOUT)
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(tls_stream), svc);

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = conn => {}
    }
}

async fn handle_mitm_request(
    mut req: Request<Incoming>,
    inner: Arc<Inner>,
    cancel: CancellationToken,
    host: &str,
    port: i32,
    dial_addr: &str,
) -> Response<BoxBody> {
    let mut host_headers = req.headers().get_all(HOST).iter();
    let first_host = host_headers.next();
    if host_headers.next().is_some() {
        inner
            .audit(
                "proxy:https:blocked",
                host,
                &[],
                false,
                "multiple Host headers in MITM request",
            )
            .await;
        let mut resp = text_response(
            StatusCode::BAD_REQUEST,
            "nokey proxy: multiple Host headers",
        );
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
        return resp;
    }

    let inner_host = first_host.and_then(|v| v.to_str().ok()).unwrap_or("");

    if !strip_port(inner_host).eq_ignore_ascii_case(host) {
        inner
            .audit(
                "proxy:https:blocked",
                host,
                &[],
                false,
                &format!("inner Host {inner_host:?} does not match CONNECT host {host:?}"),
            )
            .await;
        // Signal connection close so hyper flushes the 421 response and closes the tunnel.
        let mut resp = text_response(
            StatusCode::MISDIRECTED_REQUEST,
            "nokey proxy: inner Host header does not match CONNECT host",
        );
        resp.headers_mut().insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("close"),
        );
        return resp;
    }

    let ruleset = inner.ruleset();
    let host_rules = match_rules(host, port, &ruleset.rules);
    let overridden = METHOD_OVERRIDE_HEADERS
        .iter()
        .any(|name| req.headers().contains_key(*name));
    let method = (!overridden).then(|| req.method().as_str());
    let has_host_rules = !host_rules.is_empty();
    let matched = scope_rules(host_rules, method, req.uri().path());
    if has_host_rules && matched.is_empty() {
        let path: String = req
            .uri()
            .path()
            .chars()
            .take(MAX_AUDIT_PATH_CHARS)
            .collect();
        let msg = format!(
            "no proxy rule allows {} {path:?} on this host{}",
            req.method(),
            if overridden {
                " (method override header present)"
            } else {
                ""
            }
        );
        inner
            .audit("proxy:https:blocked", host, &[], false, &msg)
            .await;
        return text_response(
            StatusCode::FORBIDDEN,
            "nokey proxy: no proxy rule allows this method and path on this host; the request was not sent",
        );
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    let full_uri = match format!("https://{dial_addr}{path_and_query}").parse::<Uri>() {
        Ok(u) => u,
        Err(e) => {
            inner
                .audit("proxy:https", host, &[], false, &e.to_string())
                .await;
            return text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: upstream error: {e}"),
            );
        }
    };
    *req.uri_mut() = full_uri;

    let secret_names = collect_secret_names(&matched);

    let mut credential_values = Vec::new();
    let resolved_headers = {
        let mut pairs = Vec::new();
        let mut err_msg = None;
        for rule in &matched {
            match resolve_headers_with(rule, &ruleset.secrets, |secret| {
                if !secret.is_empty() && !credential_values.contains(&secret) {
                    credential_values.push(secret);
                }
            }) {
                Ok(map) => pairs.extend(map),
                Err(e) => {
                    err_msg = Some(e.to_string());
                    break;
                }
            }
        }
        match err_msg {
            Some(msg) => Err(msg),
            None => Ok(pairs),
        }
    };

    let pairs = match resolved_headers {
        Ok(p) => p,
        Err(msg) => {
            inner
                .audit("proxy:https", host, &secret_names, false, &msg)
                .await;
            return text_response(StatusCode::BAD_GATEWAY, &format!("nokey proxy: {msg}"));
        }
    };

    if !credential_values.is_empty() {
        req.headers_mut()
            .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("identity"));
    }
    for (k, v) in pairs {
        let Ok(name) = http::header::HeaderName::from_bytes(k.as_bytes()) else {
            let msg = format!("invalid header name {k:?}");
            inner
                .audit("proxy:https", host, &secret_names, false, &msg)
                .await;
            return text_response(StatusCode::BAD_GATEWAY, &format!("nokey proxy: {msg}"));
        };
        let Ok(val) = http::header::HeaderValue::from_str(v.as_str()) else {
            let msg = format!("invalid header value for {k:?}");
            inner
                .audit("proxy:https", host, &secret_names, false, &msg)
                .await;
            return text_response(StatusCode::BAD_GATEWAY, &format!("nokey proxy: {msg}"));
        };
        req.headers_mut().insert(name, val);
    }

    let fwd_req = req.map(|b| b.map_err(|e| Box::new(e) as BoxError).boxed());

    let res = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            Err("proxy shutting down".into())
        }
        r = inner.transport.send(fwd_req) => r,
    };

    match res {
        Ok(resp) => {
            let credentials = credential_values
                .into_iter()
                .map(|value| Zeroizing::new(value.to_owned()))
                .collect();
            let resp = match crate::response::guard(resp, credentials) {
                Ok(resp) => resp,
                Err(msg) => {
                    inner
                        .audit("proxy:https:blocked", host, &secret_names, false, msg)
                        .await;
                    return text_response(StatusCode::BAD_GATEWAY, msg);
                }
            };
            inner
                .audit("proxy:https", host, &secret_names, true, "")
                .await;
            resp
        }
        Err(err) => {
            let msg = err.to_string();
            inner
                .audit("proxy:https", host, &secret_names, false, &msg)
                .await;
            text_response(
                StatusCode::BAD_GATEWAY,
                &format!("nokey proxy: upstream error: {msg}"),
            )
        }
    }
}

impl Inner {
    fn authorized(&self, req: &Request<Incoming>) -> bool {
        let Some(raw) = req
            .headers()
            .get(PROXY_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let Some((scheme, encoded)) = raw.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("Basic") {
            return false;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            return false;
        };
        let Ok(decoded_str) = std::str::from_utf8(&decoded) else {
            return false;
        };
        let Some((_, password)) = decoded_str.split_once(':') else {
            return false;
        };
        password.as_bytes().ct_eq(self.credential.as_bytes()).into()
    }

    async fn audit(&self, op: &str, host: &str, secret_names: &[String], ok: bool, err_msg: &str) {
        if let Some(ref f) = self.audit_fn {
            f(
                op.to_string(),
                host.to_string(),
                secret_names.join(","),
                ok,
                err_msg.to_string(),
            )
            .await;
        }
    }

    fn ruleset(&self) -> Arc<Ruleset> {
        Arc::clone(&self.ruleset.read().unwrap_or_else(|e| e.into_inner()))
    }

    fn get_or_create_cert(&self, host: &str) -> Result<Arc<CachedCert>, ProxyError> {
        let now = SystemTime::now();
        // Held while signing, so a certificate is always cached under the CA
        // that signed it.
        let mut signer = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = signer.cache.get(host)
            && cached
                .not_after
                .duration_since(now)
                .is_ok_and(|rem| rem > LEAF_RENEW_BEFORE)
        {
            return Ok(Arc::clone(cached));
        }

        let leaf = signer.ca.generate_host_cert_at(host, now)?;
        let entry = Arc::new(CachedCert::from_leaf(leaf));

        let cache = &mut signer.cache;
        if !cache.contains_key(host)
            && cache.len() >= MAX_CACHED_CERTS
            && let Some(evict_key) = cache.keys().next().cloned()
        {
            cache.remove(&evict_key);
        }
        cache.insert(host.to_string(), Arc::clone(&entry));
        Ok(entry)
    }
}

fn request_host_port(req: &Request<Incoming>) -> &str {
    req.uri()
        .authority()
        .map(|auth| {
            let s = auth.as_str();
            s.rsplit_once('@').map_or(s, |(_, host_port)| host_port)
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            req.headers()
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
}

fn has_host_rule(host: &str, rules: &[ProxyRule]) -> bool {
    rules.iter().any(|r| r.matches_host(host))
}

fn text_response(status: StatusCode, body: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain")
        .body(full_body(body.to_string()))
        .expect("valid text response")
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::ca::{CaKeyStore, load_or_create_ca};

    use super::*;

    struct MemKeys(Mutex<Option<String>>);
    impl CaKeyStore for MemKeys {
        fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
            Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
        }
        fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError> {
            *self.0.lock().unwrap() = Some(key_pem.to_string());
            Ok(())
        }
    }

    fn test_ca() -> ProxyCa {
        let dir = TempDir::new().unwrap();
        load_or_create_ca(
            dir.path(),
            &MemKeys(Mutex::new(None)),
            &[
                "127.0.0.1".into(),
                "::1".into(),
                "localhost".into(),
                "example.com".into(),
                "*.example.com".into(),
            ],
        )
        .unwrap()
    }

    #[test]
    fn test_split_strip_join_host_port() {
        assert_eq!(
            split_host_port("example.com:443"),
            Some(("example.com".into(), Some(443)))
        );
        assert_eq!(
            split_host_port("example.com"),
            Some(("example.com".into(), None))
        );
        assert_eq!(
            split_host_port("127.0.0.1:8080"),
            Some(("127.0.0.1".into(), Some(8080)))
        );
        assert_eq!(
            split_host_port("[::1]:443"),
            Some(("::1".into(), Some(443)))
        );
        assert_eq!(split_host_port("[::1]"), Some(("::1".into(), None)));

        assert_eq!(strip_port("example.com:443"), "example.com");
        assert_eq!(strip_port("example.com"), "example.com");
        assert_eq!(strip_port("127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(strip_port("[::1]:443"), "::1");
        assert_eq!(strip_port("[::1]"), "::1");

        assert_eq!(join_host_port("example.com", 443), "example.com:443");
        assert_eq!(join_host_port("::1", 443), "[::1]:443");
        assert_eq!(join_host_port("[::1]", 443), "[::1]:443");
    }

    #[test]
    fn test_validate_listen_addr() {
        let valid = [
            "127.0.0.1:0",
            "127.0.0.1:8080",
            "127.0.0.53:8080",
            "[::1]:0",
            "[::1%lo0]:0",
            "localhost:0",
            "LocalHost:8080",
            "[::ffff:127.0.0.1]:8080",
        ];
        for addr in valid {
            assert!(
                validate_listen_addr(addr).is_ok(),
                "expected valid for {addr:?}: {:?}",
                validate_listen_addr(addr)
            );
        }

        let invalid = [
            "0.0.0.0:8080",
            "[::]:8080",
            ":8080",
            "192.168.1.10:8080",
            "203.0.113.5:8080",
            "[::ffff:0.0.0.0]:80",
            "[::ffff:192.168.1.10]:80",
            "[2001:db8::1]:8080",
            "evil.example:80",
            "localhost.:0",
            "127.0.0.1",
            "[127.0.0.1]:0",
            "[::1%]:0",
            "127.1:0",
            "0x7f.0.0.1:0",
        ];
        for addr in invalid {
            assert!(
                validate_listen_addr(addr).is_err(),
                "expected error for {addr:?}"
            );
        }
    }

    #[test]
    fn test_cert_cache_bounded_and_renews_near_expiry() {
        let srv = ProxyServer::new(test_ca(), vec![], BTreeMap::new(), None);
        let c1 = srv.get_or_create_cert("example.com").unwrap();
        let c2 = srv.get_or_create_cert("example.com").unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));

        // Simulate near expiry by inserting an expiring entry.
        {
            let mut signer = srv.inner.signer.lock().unwrap();
            signer.cache.insert(
                "expiring.example.com".into(),
                Arc::new(CachedCert {
                    cert_der: c1.cert_der.clone(),
                    key_der: c1.key_der.clone(),
                    not_after: SystemTime::now() + Duration::from_secs(1800),
                }),
            );
        }
        let renewed = srv.get_or_create_cert("expiring.example.com").unwrap();
        assert!(
            renewed.not_after.duration_since(SystemTime::now()).unwrap()
                > Duration::from_secs(23 * 3600)
        );

        // Bounded cache size <= MAX_CACHED_CERTS.
        for i in 0..(MAX_CACHED_CERTS + 10) {
            srv.get_or_create_cert(&format!("h{i}.example.com"))
                .unwrap();
        }
        let len = srv.inner.signer.lock().unwrap().cache.len();
        assert!(len <= MAX_CACHED_CERTS, "cache len={len}");
    }

    #[tokio::test]
    async fn test_start_rejects_non_loopback_and_accepts_loopback() {
        for addr in ["0.0.0.0:0", "[::]:0", ":0", "[::ffff:0.0.0.0]:0"] {
            let srv = ProxyServer::new(test_ca(), vec![], BTreeMap::new(), None);
            let err = srv.start(addr).await.unwrap_err();
            assert!(err.to_string().contains("loopback"), "{addr}: {err}");
            assert!(srv.addr().is_none());
        }

        for addr in ["127.0.0.1:0", "localhost:0"] {
            let srv = ProxyServer::new(test_ca(), vec![], BTreeMap::new(), None);
            let bound = srv.start(addr).await.unwrap();
            assert!(bound.ip().is_loopback());
            let bound2 = srv.start(addr).await.unwrap();
            assert_eq!(bound, bound2);
            srv.stop().await;
            srv.stop().await; // idempotent
        }
    }

    #[tokio::test]
    async fn test_upstream_transport_ignores_env_proxy() {
        if std::env::var_os("NOKEY_TEST_UPSTREAM_CHILD").is_some() {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndirect-ok",
                    )
                    .await
                    .unwrap();
            });

            let transport = DefaultUpstreamTransport::new();
            let uri: Uri = format!("http://{addr}/ping").parse().unwrap();
            let req = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(empty_body())
                .unwrap();
            let resp = transport.send(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"direct-ok");

            server_task.await.unwrap();
            return;
        }

        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("server::tests::test_upstream_transport_ignores_env_proxy")
            .arg("--nocapture")
            .env("NOKEY_TEST_UPSTREAM_CHILD", "1")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env("http_proxy", "http://127.0.0.1:1")
            .env("https_proxy", "http://127.0.0.1:1")
            .env("all_proxy", "http://127.0.0.1:1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
