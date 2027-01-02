//! The broker: serves enrolled agents, and puts secrets into their requests.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::path::PathBuf;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST,
    HeaderName, TRANSFER_ENCODING, UPGRADE, USER_AGENT,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioIo, TokioTimer};
use nokey_core::agent::{self, Agent, Attestation, Grant};
use nokey_core::audit::{AgentAccess, AgentLog, AuditEntry, AuditError};
use nokey_proxy::{
    BoxBody, BoxError, LEAF_RENEW_BEFORE, ProxyCa, empty_body, full_body, join_host_port,
    resolve_template, split_host_port,
};
use rustls::{ClientConfig, ServerConfig};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::budget::DenialBudget;
use crate::gate::{Denied, Gate, RECHECK};
use crate::redact::StreamRedactor;
use crate::{AgentError, auth, socket, upstream};

/// How long a broker runs before a person has to start it again.
pub const MAX_RUN: Duration = Duration::from_secs(7 * 24 * 3600);

/// Response header with the ID under which a request is in the agent's log.
pub const REQUEST_ID_HEADER: &str = "x-nokey-request-id";

/// How long a proof of identity holds.
const AUTH_LIFETIME: Duration = Duration::from_secs(600);
const MAX_CONNECTIONS: usize = 64;
const MAX_STRANGERS: usize = 4;
const TLS_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_IDLE: Duration = Duration::from_secs(120);
/// Time a host has to begin its answer. Some APIs compute for minutes.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(600);
/// Time without data after which a response is given up.
const BODY_IDLE: Duration = Duration::from_secs(60);
const MAX_TARGET_CHARS: usize = 200;
const RATE_WINDOW: Duration = Duration::from_secs(3600);

/// What holds for every agent of a broker.
pub struct Setup {
    pub config_dir: PathBuf,
    pub install_id: String,
    /// Digest of the approved policy the agents come from.
    pub digest: String,
    /// Length of `agents.stale`, taken before any secret was read.
    pub stale_from: u64,
    /// How to trust hosts; `None` uses the usual certificate authorities.
    pub tls: Option<rustls::RootCertStore>,
}

/// An agent to serve.
pub struct AgentSetup {
    pub agent: Agent,
    pub secrets: BTreeMap<String, Zeroizing<String>>,
    /// Set if the agent can't be served, for example for want of a secret.
    pub unavailable: Option<String>,
    pub ca: ProxyCa,
    pub log: AgentLog,
    /// Directory for the socket.
    pub dir: PathBuf,
}

/// A broker whose sockets are open.
pub struct Broker {
    shared: Arc<Shared>,
    agents: Vec<(Arc<Served>, UnixListener)>,
}

struct Shared {
    install_id: String,
    digest: String,
    gate: Gate,
    tls: Arc<ClientConfig>,
    stop: CancellationToken,
}

struct Served {
    agent: Agent,
    principal: String,
    secrets: BTreeMap<String, Zeroizing<String>>,
    unavailable: Option<String>,
    ca: ProxyCa,
    leaves: Mutex<HashMap<String, (Arc<ServerConfig>, SystemTime)>>,
    log: AgentLog,
    budget: Mutex<DenialBudget>,
    /// When the requests of the last hour were made.
    recent: Mutex<VecDeque<Instant>>,
    connections: Arc<Semaphore>,
    /// For connections from another account than the agent's.
    strangers: Arc<Semaphore>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Keeps other programs of this account from reading the secrets out of the
/// broker's memory with a debugger, and the kernel from writing them to a dump.
/// Root, and a program that is traced from its start, are not stopped.
pub fn harden() -> Result<(), AgentError> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none)
        .and_then(|()| set_dumpable_behavior(DumpableBehavior::NotDumpable))
        .map_err(|e| AgentError::io("protect the broker's memory")(e.into()))
}

impl Broker {
    /// Opens a socket for each agent. Needs a Tokio runtime.
    pub fn bind(setup: Setup, agents: Vec<AgentSetup>) -> Result<Self, AgentError> {
        let agents = agents
            .into_iter()
            .map(|a| {
                let listener = socket::bind(&a.dir, a.ca.cert_pem())?;
                let served = Served {
                    principal: agent::spiffe_id(&setup.install_id, &a.agent.id),
                    agent: a.agent,
                    secrets: a.secrets,
                    unavailable: a.unavailable,
                    ca: a.ca,
                    leaves: Mutex::default(),
                    log: a.log,
                    budget: Mutex::default(),
                    recent: Mutex::default(),
                    connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
                    strangers: Arc::new(Semaphore::new(MAX_STRANGERS)),
                };
                Ok((Arc::new(served), listener))
            })
            .collect::<Result<_, AgentError>>()?;
        let tls = setup
            .tls
            .map_or_else(upstream::default_tls, upstream::tls_with);
        Ok(Self {
            shared: Arc::new(Shared {
                install_id: setup.install_id,
                gate: Gate::new(setup.config_dir, setup.digest.clone(), setup.stale_from),
                digest: setup.digest,
                tls: Arc::new(tls),
                stop: CancellationToken::new(),
            }),
            agents,
        })
    }

    /// Serves until `stop` completes, or for [`MAX_RUN`].
    pub async fn run(self, stop: impl Future<Output = ()>) {
        let shared = self.shared;
        let served: Vec<Arc<Served>> = self.agents.iter().map(|(s, _)| Arc::clone(s)).collect();
        for (served, listener) in self.agents {
            tokio::spawn(listen(Arc::clone(&shared), served, listener));
        }
        let mut stop = pin!(stop);
        let mut end = pin!(tokio::time::sleep(MAX_RUN));
        let mut minute = tokio::time::interval(Duration::from_secs(60));
        // The timer stands still while the machine sleeps; the clock doesn't.
        let started = SystemTime::now();
        loop {
            tokio::select! {
                () = &mut stop => break,
                () = &mut end => break,
                _ = minute.tick() => {
                    if started.elapsed().is_ok_and(|ran| ran >= MAX_RUN) {
                        break;
                    }
                    for served in &served {
                        let summary = lock(&served.budget).roll(std::time::Instant::now());
                        served.sum_up(&shared, summary).await;
                    }
                }
            }
        }
        shared.stop.cancel();
        for served in &served {
            let summary = lock(&served.budget).close();
            served.sum_up(&shared, summary).await;
        }
    }
}

async fn listen(shared: Arc<Shared>, served: Arc<Served>, listener: UnixListener) {
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = shared.stop.cancelled() => return,
        };
        let Ok((stream, _)) = accepted else {
            // Out of file descriptors, most likely: give it time.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Others who can reach the socket must not use up the agent's own slots.
        let slots = match served.agent.attest {
            Attestation::Unix { uid } if !auth::is_peer(&stream, uid) => &served.strangers,
            _ => &served.connections,
        };
        let Ok(permit) = Arc::clone(slots).try_acquire_owned() else {
            continue;
        };
        let (shared, served) = (Arc::clone(&shared), Arc::clone(&served));
        tokio::spawn(async move {
            let stop = shared.stop.clone();
            tokio::select! {
                () = connection(shared, served, stream) => {}
                () = stop.cancelled() => {}
            }
            drop(permit);
        });
    }
}

/// One proof of identity, then one tunnel to one host.
async fn connection(shared: Arc<Shared>, served: Arc<Served>, mut stream: UnixStream) {
    let proof = auth::accept(&mut stream, &shared.install_id, &served.agent);
    let failure = match tokio::time::timeout(auth::DEADLINE, proof).await {
        Ok(Ok(())) => None,
        Ok(Err(why)) => Some(why),
        Err(_) => Some("took too long to authenticate".to_string()),
    };
    if let Some(why) = failure {
        let refused = Refusal::new(StatusCode::FORBIDDEN, why);
        served
            .refuse(
                &shared,
                &Target::default(),
                &auth::random_hex::<16>(),
                refused,
            )
            .await;
        return;
    }
    let until = Instant::now() + AUTH_LIFETIME;

    let tunnel = Arc::new(Mutex::new(None));
    let service = service_fn(|req: Request<Incoming>| {
        let (shared, served) = (Arc::clone(&shared), Arc::clone(&served));
        let tunnel = Arc::clone(&tunnel);
        async move { Ok::<_, Infallible>(connect(&shared, &served, req, &tunnel).await) }
    });
    let served_conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(CLIENT_IDLE)
        .keep_alive(false)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
    let Some((upgrade, host, port)) = lock(&tunnel).take() else {
        return;
    };
    if served_conn.is_ok()
        && let Ok(upgraded) = upgrade.await
    {
        serve_tunnel(shared, served, upgraded, Arc::from(host), port, until).await;
    }
}

type Tunnel = Mutex<Option<(hyper::upgrade::OnUpgrade, String, u16)>>;

async fn connect(
    shared: &Shared,
    served: &Arc<Served>,
    mut req: Request<Incoming>,
    tunnel: &Tunnel,
) -> Response<BoxBody> {
    let id = auth::random_hex::<16>();
    let target = match req.uri().authority() {
        Some(authority) if req.method() == Method::CONNECT => split_host_port(authority.as_str()),
        _ => None,
    };
    let Some((host, Some(port))) = target else {
        let refused = Refusal::new(StatusCode::BAD_REQUEST, "only HTTPS is served");
        let named = req.uri().host().unwrap_or_default();
        let target = Target::sent(named, req.method().as_str(), req.uri().path());
        return served.refuse(shared, &target, &id, refused).await;
    };
    let host = host.to_ascii_lowercase();
    if !served.agent.reaches(&host, port) {
        let target = Target::sent(&join_host_port(&host, port), "CONNECT", "");
        let refused = Refusal::new(
            StatusCode::FORBIDDEN,
            "this agent has no access to this host",
        );
        return served.refuse(shared, &target, &id, refused).await;
    }
    *lock(tunnel) = Some((hyper::upgrade::on(&mut req), host, port));
    Response::new(empty_body())
}

async fn serve_tunnel(
    shared: Arc<Shared>,
    served: Arc<Served>,
    upgraded: Upgraded,
    host: Arc<str>,
    port: u16,
    until: Instant,
) {
    let Ok(config) = served.leaf(&host) else {
        return;
    };
    let handshake = TlsAcceptor::from(config).accept(TokioIo::new(upgraded));
    let Ok(Ok(tls)) = tokio::time::timeout(TLS_TIMEOUT, handshake).await else {
        return;
    };
    if !names(&tls, &host) {
        return;
    }
    let service = service_fn(|req: Request<Incoming>| {
        let (shared, served) = (Arc::clone(&shared), Arc::clone(&served));
        let host = Arc::clone(&host);
        async move { Ok::<_, Infallible>(serve(shared, served, &host, port, until, req).await) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(CLIENT_IDLE)
        .serve_connection(TokioIo::new(tls), service);
    let mut conn = pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        () = tokio::time::sleep_until(until) => {}
    }
    // Finish the request in progress; the next one needs a new proof.
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
}

/// Reports whether the client asked for `host` in the TLS handshake too.
fn names<T>(tls: &TlsStream<T>, host: &str) -> bool {
    tls.get_ref()
        .1
        .server_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(host))
}

/// What a request was for, as recorded.
#[derive(Default)]
struct Target {
    host: String,
    method: String,
    path: String,
    secrets: Vec<String>,
}

impl Target {
    /// A target that the agent named.
    fn sent(host: &str, method: &str, path: &str) -> Self {
        Self {
            host: shorten(host),
            method: shorten(method),
            path: shorten(path),
            secrets: Vec::new(),
        }
    }
}

struct Refusal {
    status: StatusCode,
    why: String,
    /// The agent is revoked or expired, so further attempts say nothing new.
    closed: bool,
}

impl Refusal {
    fn new(status: StatusCode, why: impl Into<String>) -> Self {
        Self {
            status,
            why: why.into(),
            closed: false,
        }
    }
}

impl From<Denied> for Refusal {
    fn from(denied: Denied) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            why: denied.text().to_string(),
            closed: matches!(denied, Denied::Closed(_)),
        }
    }
}

fn plain(status: StatusCode, text: &str, id: &str) -> Response<BoxBody> {
    let mut resp = Response::new(full_body(format!("nokey: {text}\n")));
    *resp.status_mut() = status;
    let text = HeaderValue::from_static("text/plain; charset=utf-8");
    resp.headers_mut().insert(CONTENT_TYPE, text);
    with_id(resp, id)
}

fn with_id(mut resp: Response<BoxBody>, id: &str) -> Response<BoxBody> {
    let id = HeaderValue::from_str(id).expect("the ID is hex");
    resp.headers_mut()
        .insert(HeaderName::from_static(REQUEST_ID_HEADER), id);
    resp
}

/// Makes what an agent sent fit for a log: short, and with nothing in it that
/// could change how a terminal shows the entry.
fn shorten(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().take(MAX_TARGET_CHARS) {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else {
            out.extend(c.escape_unicode());
        }
    }
    out.truncate(MAX_TARGET_CHARS);
    out
}

/// Serves one request. The order matters: every check, then the audit entry,
/// and only then the secrets.
async fn serve(
    shared: Arc<Shared>,
    served: Arc<Served>,
    host: &str,
    port: u16,
    until: Instant,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let id = auth::random_hex::<16>();
    let mut target = Target::sent(
        &join_host_port(host, port),
        req.method().as_str(),
        req.uri().path(),
    );
    let grant = match served.admit(&shared, host, port, until, &req) {
        Ok(grant) => grant,
        Err(refused) => return served.refuse(&shared, &target, &id, refused).await,
    };
    target.secrets = grant.secrets();
    target.path = grant
        .matched_path(req.uri().path())
        .unwrap_or_default()
        .to_string();
    if let Err(e) = served.record(&shared, &target, &id, None).await {
        eprintln!(
            "nokey: agent {}: denied, no audit entry: {e}",
            served.agent.id
        );
        let text = "the audit log does not take entries, so access is denied";
        return plain(StatusCode::SERVICE_UNAVAILABLE, text, &id);
    }

    let exchange = exchange(&shared, &served, host, port, grant, req);
    let result = tokio::select! {
        result = exchange => result,
        why = stopped(&shared, &served) => Err(why),
        () = tokio::time::sleep(ANSWER_TIMEOUT) => Err("the host took too long to answer".to_string()),
    };
    match result {
        Ok((head, body, conn)) => {
            let (tx, rx) = mpsc::channel(1);
            let redactor = StreamRedactor::new(&served.secrets);
            tokio::spawn(async move {
                let result = pump(&shared, &served, redactor, body, &tx).await;
                // The connection to the host ends here, even if the agent
                // doesn't read on.
                drop(conn);
                if let Err(why) = result {
                    let _ = tx.send_timeout(Err(why.into()), TLS_TIMEOUT).await;
                }
            });
            with_id(Response::from_parts(head, BodyExt::boxed(Answer(rx))), &id)
        }
        Err(why) => plain(StatusCode::BAD_GATEWAY, &why, &id),
    }
}

/// Completes when the agent may no longer be served.
async fn stopped(shared: &Shared, served: &Served) -> String {
    loop {
        tokio::select! {
            () = tokio::time::sleep(RECHECK) => {}
            () = shared.stop.cancelled() => return "the broker is stopping".to_string(),
        }
        if let Err(denied) = shared.gate.check(&served.agent) {
            return denied.text().to_string();
        }
    }
}

/// Sends the request with the secrets in it and waits for the answer to begin.
async fn exchange(
    shared: &Shared,
    served: &Served,
    host: &str,
    port: u16,
    grant: &Grant,
    req: Request<Incoming>,
) -> Result<(http::response::Parts, Incoming, upstream::Conn), String> {
    let (head, body) = req.into_parts();
    let path = head.uri.path_and_query().map_or("/", |p| p.as_str());
    let bodyless = body.is_end_stream();
    let body = if bodyless {
        empty_body()
    } else {
        BodyExt::boxed(OnlyData(body))
    };
    let mut out = Request::new(body);
    *out.method_mut() = head.method;
    *out.uri_mut() = path.parse().map_err(|_| "invalid request path")?;
    let headers = out.headers_mut();
    let authority = match port {
        443 => host.to_string(),
        _ => join_host_port(host, port),
    };
    headers.insert(HOST, value(&authority)?);
    for name in [ACCEPT, CONTENT_TYPE, USER_AGENT] {
        copy(&head.headers, &name, headers);
    }
    for name in &grant.forward_headers {
        let name = name.parse().map_err(|_| "invalid header in the grant")?;
        copy(&head.headers, &name, headers);
    }
    if bodyless && head.headers.contains_key(CONTENT_LENGTH) {
        // hyper leaves this out, and some hosts refuse a POST without it.
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    // A compressed response could not be searched for the secrets.
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));

    let (mut sender, conn) =
        upstream::connect(&shared.tls, host, port, grant.private_address).await?;
    // Again, because writing the entry and connecting can take a while.
    shared
        .gate
        .check(&served.agent)
        .map_err(|denied| denied.text().to_string())?;
    for (name, template) in &grant.headers {
        let name: HeaderName = name.parse().map_err(|_| "invalid header in the grant")?;
        let resolved = resolve_template(template, &served.secrets)
            .map_err(|_| "a secret of the grant is missing")?;
        let mut value = value(&resolved)?;
        value.set_sensitive(true);
        out.headers_mut().insert(name, value);
    }
    let resp = sender
        .send_request(out)
        .await
        .map_err(|e| format!("the exchange with {host} failed: {e}"))?;
    let (mut head, body) = resp.into_parts();
    if head.status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(format!("{host} tried to switch protocols"));
    }
    let encodings = head.headers.get_all(CONTENT_ENCODING);
    if encodings
        .iter()
        .any(|e| !e.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(format!(
            "{host} sent a compressed response, which can't be searched for secrets"
        ));
    }
    let transfers = head.headers.get_all(TRANSFER_ENCODING);
    if transfers
        .iter()
        .any(|e| !e.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Err(format!("{host} sent a response in an encoding not served"));
    }
    head.headers = clean(&head.headers, &StreamRedactor::new(&served.secrets), true);
    // The reason phrase, which could repeat a secret, is among these.
    head.extensions = http::Extensions::new();
    Ok((head, body, conn))
}

fn value(text: &str) -> Result<HeaderValue, String> {
    HeaderValue::from_str(text).map_err(|_| "a header value has characters not allowed".to_string())
}

fn copy(from: &HeaderMap, name: &HeaderName, to: &mut HeaderMap) {
    for value in from.get_all(name) {
        to.append(name.clone(), value.clone());
    }
}

/// Headers about the connection to the host, and ones that no longer hold.
const DROPPED: [&str; 13] = [
    "accept-ranges",
    "alt-svc",
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    REQUEST_ID_HEADER,
];

/// Returns the headers of a response, or its trailers, without the secrets.
fn clean(headers: &HeaderMap, redactor: &StreamRedactor, is_head: bool) -> HeaderMap {
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let dropped = DROPPED.contains(&name.as_str())
            || named.iter().any(|n| n == name.as_str())
            || redactor.whole(name.as_str().as_bytes()).is_some()
            || (!is_head && name == CONTENT_ENCODING);
        if dropped {
            continue;
        }
        let value = match redactor.whole(value.as_bytes()) {
            None => value.clone(),
            Some(redacted) => {
                HeaderValue::from_bytes(&redacted).expect("parts of a header value and a label")
            }
        };
        out.append(name.clone(), value);
    }
    out
}

type Part = Result<Frame<Bytes>, BoxError>;

/// Passes the response on, without the secrets, for as long as the agent may
/// be served. Otherwise returns why it ended.
async fn pump(
    shared: &Shared,
    served: &Served,
    mut redactor: StreamRedactor,
    mut body: Incoming,
    tx: &mpsc::Sender<Part>,
) -> Result<(), String> {
    let passing = async {
        loop {
            let frame = match tokio::time::timeout(BODY_IDLE, body.frame()).await {
                Ok(None) => break,
                Ok(Some(frame)) => frame.map_err(|e| e.to_string())?,
                Err(_) => return Err("the host stopped sending".to_string()),
            };
            let out = match frame.into_data() {
                Ok(data) => redactor.push(&data),
                Err(frame) => {
                    let rest = redactor.finish();
                    if !rest.is_empty() && tx.send(Ok(Frame::data(rest.into()))).await.is_err() {
                        return Ok(());
                    }
                    if let Ok(trailers) = frame.into_trailers() {
                        let trailers = clean(&trailers, &redactor, false);
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    }
                    return Ok(());
                }
            };
            if !out.is_empty() && tx.send(Ok(Frame::data(out.into()))).await.is_err() {
                return Ok(());
            }
        }
        let rest = redactor.finish();
        if !rest.is_empty() {
            let _ = tx.send(Ok(Frame::data(rest.into()))).await;
        }
        Ok(())
    };
    tokio::select! {
        result = passing => result,
        why = stopped(shared, served) => Err(why),
        () = tx.closed() => Ok(()),
    }
}

/// The body of a response, as [`pump`] hands it over.
struct Answer(mpsc::Receiver<Part>);

impl Body for Answer {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Part>> {
        self.0.poll_recv(cx)
    }
}

/// The body of a request without its trailers, which could carry anything.
struct OnlyData(Incoming);

impl Body for OnlyData {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Part>> {
        match Pin::new(&mut self.0).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) if frame.is_data() => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e.into()))),
            Poll::Ready(_) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }
}

/// Headers only a browser sends. `Sec-Fetch-Mode` is not among them, because
/// Node's `fetch` sends it too.
const BROWSER_HEADERS: [&str; 3] = ["origin", "sec-fetch-site", "sec-fetch-dest"];

impl Served {
    /// Runs every check that needs no writing, and returns the grant to use.
    fn admit(
        &self,
        shared: &Shared,
        host: &str,
        port: u16,
        until: Instant,
        req: &Request<Incoming>,
    ) -> Result<&Grant, Refusal> {
        let forbid = |why: &str| Err(Refusal::new(StatusCode::FORBIDDEN, why));
        if Instant::now() >= until {
            return forbid("the proof of identity is too old; connect again");
        }
        shared.gate.check(&self.agent)?;
        if let Some(why) = &self.unavailable {
            return forbid(why);
        }

        let mut hosts = req.headers().get_all(HOST).iter();
        let host_ok = match (hosts.next().map(HeaderValue::to_str), hosts.next()) {
            (Some(Ok(sent)), None) => split_host_port(sent)
                .is_some_and(|(h, p)| h.eq_ignore_ascii_case(host) && p.unwrap_or(443) == port),
            _ => false,
        };
        if !host_ok || req.uri().authority().is_some() || !req.uri().path().starts_with('/') {
            return Err(Refusal::new(
                StatusCode::BAD_REQUEST,
                "the request names another host than the connection",
            ));
        }
        if [Method::TRACE, Method::CONNECT].contains(req.method()) {
            return forbid("this method is never allowed");
        }
        if req.headers().contains_key(UPGRADE) {
            return forbid("upgraded connections are not served");
        }
        let path = req.uri().path();
        let Some(grant) = self
            .agent
            .grant_for(host, port, req.method().as_str(), path)
        else {
            return forbid("no grant of this agent covers this method and path");
        };
        if !grant.browser
            && BROWSER_HEADERS
                .iter()
                .any(|h| req.headers().contains_key(*h))
        {
            return forbid("requests from a browser are not served");
        }

        let mut recent = lock(&self.recent);
        let now = Instant::now();
        while recent.front().is_some_and(|at| now - *at >= RATE_WINDOW) {
            recent.pop_front();
        }
        if recent.len() >= self.agent.limits.requests_per_hour as usize {
            return Err(Refusal::new(
                StatusCode::TOO_MANY_REQUESTS,
                "this agent has used up its requests for this hour",
            ));
        }
        recent.push_back(now);
        Ok(grant)
    }

    /// TLS settings with a certificate for `host` from this agent's own CA.
    fn leaf(&self, host: &str) -> Result<Arc<ServerConfig>, AgentError> {
        let mut leaves = lock(&self.leaves);
        let now = SystemTime::now();
        if let Some((config, until)) = leaves.get(host)
            && *until > now + LEAF_RENEW_BEFORE
        {
            return Ok(Arc::clone(config));
        }
        let leaf = self.ca.generate_host_cert(host)?;
        let mut config = ServerConfig::builder_with_provider(upstream::crypto())
            .with_safe_default_protocol_versions()
            .expect("ring supports TLS 1.2 and 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.cert_der.clone()], leaf.private_key_der())
            .map_err(|e| AgentError::msg(format!("certificate for {host}: {e}")))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        leaves.insert(host.to_string(), (Arc::clone(&config), leaf.not_after));
        Ok(config)
    }

    /// Writes an entry to the agent's log. `why` is set if access was refused.
    async fn record(
        self: &Arc<Self>,
        shared: &Shared,
        target: &Target,
        id: &str,
        why: Option<&str>,
    ) -> Result<(), AuditError> {
        let operation = if why.is_none() {
            "agent:use"
        } else {
            "agent:agent_denied"
        };
        let mut entry = AuditEntry::new(
            operation,
            format!("{} {}{}", target.method, target.host, target.path).trim(),
            "agent",
            target.secrets.clone(),
            why.is_none(),
            why.unwrap_or_default(),
        );
        entry.agent = Some(AgentAccess {
            principal: self.principal.clone(),
            attestation: self.agent.attest.to_string(),
            delegated_by: format!("{}, policy {}", self.agent.sponsor, shared.digest),
            host: target.host.clone(),
            method: target.method.clone(),
            path: target.path.clone(),
            request_id: id.to_string(),
        });
        let served = Arc::clone(self);
        let result = tokio::task::spawn_blocking(move || served.log.record(&entry))
            .await
            .map_err(|e| AuditError::Crypto(format!("writing failed: {e}")))?;
        match result {
            // The entry is in the log; only the second copy is missing.
            Err(e @ AuditError::Copy { .. }) => {
                eprintln!("nokey: agent {}: {e}", self.agent.id);
                Ok(())
            }
            result => result,
        }
    }

    /// Records a refusal, within the budget, and returns the answer for it.
    async fn refuse(
        self: &Arc<Self>,
        shared: &Shared,
        target: &Target,
        id: &str,
        mut refused: Refusal,
    ) -> Response<BoxBody> {
        // Whatever else is wrong, a stopped agent gets the small budget.
        if let Err(denied @ Denied::Closed(_)) = shared.gate.check(&self.agent) {
            refused = denied.into();
        }
        let now = std::time::Instant::now();
        let (single, summary) = {
            let mut budget = lock(&self.budget);
            if refused.closed {
                (budget.count_closed(now), None)
            } else {
                let line = format!("{} {}{}", target.method, target.host, target.path);
                let what = match line.trim() {
                    "" => "authentication",
                    line => line,
                };
                budget.count(what, now)
            }
        };
        self.sum_up(shared, summary).await;
        if single && let Err(e) = self.record(shared, target, id, Some(&refused.why)).await {
            eprintln!("nokey: agent {}: refusal not recorded: {e}", self.agent.id);
        }
        plain(refused.status, &refused.why, id)
    }

    async fn sum_up(self: &Arc<Self>, shared: &Shared, summary: Option<String>) {
        if let Some(summary) = summary {
            let id = auth::random_hex::<16>();
            let target = Target::default();
            if let Err(e) = self.record(shared, &target, &id, Some(&summary)).await {
                eprintln!("nokey: agent {}: refusals not recorded: {e}", self.agent.id);
            }
        }
    }
}
