//! A broker, a shim and a host, end to end over real sockets and TLS.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nokey_agent::auth::Proof;
use nokey_agent::broker::{AgentSetup, Broker, Setup};
use nokey_agent::key::AgentKey;
use nokey_agent::shim::Shim;
use nokey_agent::socket;
use nokey_core::agent::deny::{self, Revoked};
use nokey_core::agent::{KeyAlg, parse_agents};
use nokey_core::audit::{AgentLog, AuditEntry, agent_log_dir};
use nokey_core::config::AuditConfig;
use nokey_core::error::StoreError;
use nokey_core::policy;
use nokey_core::sensitive::Zeroizing;
use nokey_core::trust::InternalKvStore;
use nokey_proxy::{CaKeyStore, ProxyError, load_or_create_ca};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SECRET: &str = "ghp_0123456789abcdefABCDEF";

/// Keyring that counts how often it is used.
#[derive(Default)]
struct Keyring {
    items: Mutex<BTreeMap<String, Vec<u8>>>,
    calls: AtomicUsize,
}

impl InternalKvStore for Keyring {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.items.lock().unwrap().remove(key);
        Ok(())
    }
    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let items = self.items.lock().unwrap();
        items
            .get(key)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }
    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.items.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
}

struct CaKey(Mutex<Option<String>>);

impl CaKeyStore for CaKey {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
    }
    fn set_ca_key(&self, pem: &str) -> Result<(), ProxyError> {
        *self.0.lock().unwrap() = Some(pem.to_string());
        Ok(())
    }
}

#[allow(deprecated)]
fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => break,
        }
    }
    String::from_utf8(head).unwrap()
}

/// A TLS host called `localhost` that answers by path and notes what it got.
struct Host {
    port: u16,
    cert: CertificateDer<'static>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Host {
    async fn start() -> Self {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = made.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = ServerConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), Arc::clone(&log));
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let head = read_head(&mut tls).await;
                        log.lock().unwrap().push(head.clone());
                        let _ = respond(&mut tls, &head).await;
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        Self { port, cert, seen }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

async fn respond(tls: &mut (impl AsyncWrite + Unpin), head: &str) -> std::io::Result<()> {
    let path = head.split(' ').nth(1).unwrap_or_default();
    let text = match path {
        "/api/reflect" => format!(
            "HTTP/1.1 200 {SECRET}\r\nX-Echo: a {SECRET} b\r\nAccept-Ranges: bytes\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n1a\r\n{}\r\n5\r\n tail\r\n0\r\nX-End: {SECRET}\r\n\r\n",
            SECRET
        ),
        "/api/zip" => {
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nxx".into()
        }
        "/api/transfer-zip" => {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".into()
        }
        "/api/switch" => {
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n".into()
        }
        "/api/slow" => {
            tls.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await?;
            loop {
                let chunk = "x".repeat(500);
                tls.write_all(format!("1f4\r\n{chunk}\r\n").as_bytes())
                    .await?;
                tls.flush().await?;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".into(),
    };
    tls.write_all(text.as_bytes()).await?;
    tls.flush().await
}

struct Options {
    expires: &'static str,
    limit: u32,
    max_log: usize,
    extra: &'static str,
    /// Whether the secret of the grants is stored.
    secret: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            expires: "2999-01-01",
            limit: 100,
            max_log: 1000,
            extra: "private_address: true",
            secret: true,
        }
    }
}

struct World {
    dir: TempDir,
    host: Host,
    keyring: Arc<Keyring>,
    socket: PathBuf,
    ca: CertificateDer<'static>,
    stop: Option<oneshot::Sender<()>>,
    broker: tokio::task::JoinHandle<()>,
}

const IDS: [&str; 2] = ["one", "two"];

impl World {
    async fn start(opts: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().to_path_buf();
        let host = Host::start().await;
        let keyring = Arc::new(Keyring::default());
        let entries: String = IDS
            .iter()
            .map(|id| {
                let alg = if *id == "one" { KeyAlg::ES256 } else { KeyAlg::Ed25519 };
                let key = AgentKey::generate(alg, &config_dir.join(format!("{id}.pem"))).unwrap();
                format!(
                    "  - id: {id}\n    sponsor: alice\n    attest: {{ key: {{ alg: {}, jkt: \"{}\" }} }}\n    expires: {}\n    limits: {{ requests_per_hour: {} }}\n    use:\n      - {{ host: localhost, port: {}, headers: {{ Authorization: \"Bearer $TOKEN\" }}, methods: [GET, POST], paths: [/api/], {} }}\n",
                    alg.as_str(), key.thumbprint(), opts.expires, opts.limit, host.port, opts.extra
                )
            })
            .collect();
        let text = format!("agents:\n{entries}");
        std::fs::write(policy::path(&config_dir), &text).unwrap();
        let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text).unwrap();
        let agents = parse_agents(&parsed["agents"]).unwrap();

        let agents_dir = deny::agents_dir(&config_dir);
        std::fs::create_dir(config_dir.join("agent-state")).unwrap();
        let setups = agents
            .into_iter()
            .map(|agent| {
                let state = agent_log_dir(&config_dir, &agent.id);
                let hosts: Vec<String> = agent.hosts().into_iter().collect();
                let secrets = BTreeMap::from([("TOKEN".into(), Zeroizing::new(SECRET.into()))]);
                let cfg = AuditConfig {
                    enabled: true,
                    ..AuditConfig::default()
                };
                let log = AgentLog::open(&*keyring, &state, &cfg, opts.max_log).unwrap();
                log.prepare().unwrap();
                AgentSetup {
                    dir: socket::mount_dir(&agents_dir, &agent.id).unwrap(),
                    ca: load_or_create_ca(&state, &CaKey(Mutex::default()), &hosts).unwrap(),
                    secrets: if opts.secret {
                        secrets
                    } else {
                        BTreeMap::new()
                    },
                    unavailable: (!opts.secret).then(|| "secret TOKEN is missing".to_string()),
                    agent,
                    log,
                }
            })
            .collect();

        let mut roots = RootCertStore::empty();
        roots.add(host.cert.clone()).unwrap();
        let setup = Setup {
            install_id: "0123456789abcdef0123456789abcdef".into(),
            digest: policy::digest(text.as_bytes()),
            stale_from: deny::stale_len(&config_dir).unwrap(),
            tls: Some(roots),
            config_dir,
        };
        let broker = Broker::bind(setup, setups).unwrap();
        keyring.calls.store(0, Ordering::SeqCst);
        let (stop, stopped) = oneshot::channel::<()>();
        let broker = tokio::spawn(broker.run(async {
            let _ = stopped.await;
        }));
        let one = agents_dir.join("one");
        Self {
            ca: CertificateDer::from_pem_file(one.join(socket::CA_NAME)).unwrap(),
            socket: one.join(socket::SOCKET_NAME),
            dir,
            host,
            keyring,
            stop: Some(stop),
            broker,
        }
    }

    fn key(&self, id: &str) -> Proof {
        Proof::Key(Box::new(
            AgentKey::load(&self.dir.path().join(format!("{id}.pem"))).unwrap(),
        ))
    }

    /// Starts a shim and returns its proxy URL.
    async fn shim(&self, proof: Proof) -> String {
        let shim = Shim::bind(self.socket.clone(), proof, 0).await.unwrap();
        let url = shim.url();
        tokio::spawn(shim.run());
        url
    }

    async fn tunnel(&self, url: &str, target: &str) -> Result<TcpStream, String> {
        use base64::Engine as _;
        let (login, addr) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('@')
            .unwrap();
        let login = base64::engine::general_purpose::STANDARD.encode(login);
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let head = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {login}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let answer = read_head(&mut stream).await;
        if answer.starts_with("HTTP/1.1 200") {
            return Ok(stream);
        }
        let mut body = String::new();
        let _ = stream.read_to_string(&mut body).await;
        Err(answer + &body)
    }

    async fn open(&self, url: &str) -> tokio_rustls::client::TlsStream<TcpStream> {
        let target = format!("localhost:{}", self.host.port);
        let stream = self.tunnel(url, &target).await.unwrap();
        self.tls("localhost", stream).await.unwrap()
    }

    async fn tls(
        &self,
        name: &str,
        stream: TcpStream,
    ) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        let config = ClientConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from(name.to_string()).unwrap(), stream)
            .await
    }

    /// Sends a request on a connection of its own and returns all of the answer.
    async fn send(&self, url: &str, line: &str, headers: &str) -> String {
        let mut tls = self.open(url).await;
        let port = self.host.port;
        let text = format!(
            "{line} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n{headers}\r\n"
        );
        tls.write_all(text.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer).await;
        String::from_utf8(answer).unwrap()
    }

    async fn get(&self, url: &str, path: &str) -> String {
        self.send(url, &format!("GET {path}"), "").await
    }

    fn log(&self, id: &str) -> Vec<AuditEntry> {
        let dir = agent_log_dir(self.dir.path(), id);
        let log = AgentLog::open(&*self.keyring, &dir, &AuditConfig::default(), 1000).unwrap();
        let log = log.load().unwrap();
        assert!(log.warnings.is_empty(), "{:?}", log.warnings);
        log.entries
    }
}

/// Long enough for the broker to look at its files again.
const NOTICED: Duration = Duration::from_millis(2300);

#[tokio::test]
async fn an_enrolled_agent_uses_a_secret_it_never_sees() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let headers = "Authorization: Bearer mine\r\nRange: bytes=1-\r\nCookie: a=b\r\nX-HTTP-Method-Override: DELETE\r\nAccept: text/x\r\nReferer: https://x/\r\nSec-Fetch-Mode: cors\r\n";
    let answer = w.send(&url, "GET /api/item?q=1", headers).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.contains("hello"), "{answer}");
    assert!(!answer.contains(SECRET), "{answer}");

    let seen = w.host.seen().pop().unwrap().to_lowercase();
    assert!(seen.starts_with("get /api/item?q=1 http/1.1"), "{seen}");
    assert!(seen.contains(&format!("authorization: bearer {}", SECRET.to_lowercase())));
    assert!(seen.contains("accept: text/x") && seen.contains("accept-encoding: identity"));
    for gone in [
        "mine",
        "range",
        "cookie",
        "override",
        "referer",
        "sec-fetch",
    ] {
        assert!(!seen.contains(gone), "{gone} passed on: {seen}");
    }

    assert_eq!(w.keyring.calls.load(Ordering::SeqCst), 0, "keyring used");
    let entry = w.log("one").pop().unwrap();
    let access = entry.agent.unwrap();
    assert!(entry.success);
    assert_eq!(entry.secret_names, ["TOKEN"]);
    assert_eq!(
        access.principal,
        "spiffe://0123456789abcdef0123456789abcdef.nokey.internal/agent/one"
    );
    assert_eq!(
        (access.method.as_str(), access.path.as_str()),
        ("GET", "/api/")
    );
    assert!(access.delegated_by.starts_with("alice, policy "));
    assert!(answer.contains(&access.request_id), "{answer}");
    assert!(w.log("two").is_empty());
}

#[tokio::test]
async fn a_post_body_arrives_with_its_length() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let answer = w.send(&url, "POST /api/x", "Content-Length: 0\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    let seen = w.host.seen().pop().unwrap().to_lowercase();
    assert!(seen.contains("content-length: 0"), "{seen}");

    let mut tls = w.open(&url).await;
    let port = w.host.port;
    let text = format!(
        "POST /api/x HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\nContent-Length: 3\r\n\r\nabc"
    );
    tls.write_all(text.as_bytes()).await.unwrap();
    let mut answer = String::new();
    let _ = tls.read_to_string(&mut answer).await;
    assert!(answer.contains("hello"), "{answer}");
    let seen = w.host.seen().pop().unwrap().to_lowercase();
    assert!(seen.contains("content-length: 3"), "{seen}");
}

#[tokio::test]
async fn only_the_enrolled_key_is_accepted() {
    let w = World::start(Options::default()).await;
    let stranger = w.dir.path().join("stranger.pem");
    let key = AgentKey::generate(KeyAlg::ES256, &stranger).unwrap();
    let target = format!("localhost:{}", w.host.port);
    for proof in [Proof::Key(Box::new(key)), w.key("two"), Proof::Unix] {
        let url = w.shim(proof).await;
        let err = w.tunnel(&url, &target).await.unwrap_err();
        assert!(err.contains("did not accept"), "{err}");
    }
    assert!(w.host.seen().is_empty());
    let log = w.log("one");
    assert_eq!(log.len(), 3);
    assert!(log.iter().all(|e| !e.success && e.flag().is_some()));
}

#[tokio::test]
async fn an_answer_to_another_nonce_is_refused() {
    let w = World::start(Options::default()).await;
    // Ask two connections for a nonce and answer the second with the first's.
    let mut first = UnixStream::connect(&w.socket).await.unwrap();
    let mut second = UnixStream::connect(&w.socket).await.unwrap();
    let line = |mut s: UnixStream| async move {
        let mut text = Vec::new();
        while let Ok(b) = s.read_u8().await {
            text.push(b);
            if b == b'\n' {
                break;
            }
        }
        (s, String::from_utf8(text).unwrap())
    };
    let (a, b);
    (first, a) = line(first).await;
    (second, b) = line(second).await;
    assert_ne!(a, b);
    // A man in the middle that relays the first greeting to the real agent.
    let (mut left, right) = UnixStream::pair().unwrap();
    let path = w.dir.path().join("fake.sock");
    let fake = tokio::net::UnixListener::bind(&path).unwrap();
    let shim = Shim::bind(path, w.key("one"), 0).await.unwrap();
    let agent = tokio::spawn(async move { shim.check().await.is_err() });
    let (mut conn, _) = fake.accept().await.unwrap();
    conn.write_all(a.as_bytes()).await.unwrap();
    let (conn, reply) = line(conn).await;
    drop((conn, right));
    let _ = left.shutdown().await;
    assert!(reply.starts_with("key "), "{reply}");
    assert!(agent.await.unwrap());
    second.write_all(reply.as_bytes()).await.unwrap();
    assert_eq!(
        second.read(&mut [0; 8]).await.unwrap(),
        0,
        "replay accepted"
    );
    first.write_all(reply.as_bytes()).await.unwrap();
    let mut ok = [0; 3];
    first.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"ok\n");
}

#[tokio::test]
async fn only_granted_requests_are_served() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let port = w.host.port;
    for target in [
        "example.com:443",
        "localhost:443",
        &format!("127.0.0.1:{port}"),
    ] {
        let err = w.tunnel(&url, target).await.unwrap_err();
        assert!(err.contains("no access to this host"), "{target}: {err}");
    }
    for (line, headers) in [
        ("GET /other", ""),
        ("GET /api/../other", ""),
        ("GET /api/%2e%2e/other", ""),
        ("GET /api//x", ""),
        ("DELETE /api/x", ""),
        ("TRACE /api/x", ""),
        ("GET /api/x", "Origin: https://evil.example\r\n"),
        ("GET /api/x", "Sec-Fetch-Site: none\r\n"),
        ("GET /api/x", "Sec-Fetch-Dest: image\r\n"),
        ("GET /api/x", "Upgrade: websocket\r\n"),
    ] {
        let answer = w.send(&url, line, headers).await;
        assert!(
            answer.starts_with("HTTP/1.1 403"),
            "{line} {headers}: {answer}"
        );
        assert!(!answer.contains("approve"), "{answer}");
    }
    let answer = w.send(&url, "GET https://example.com/api/x", "").await;
    assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    assert!(w.host.seen().is_empty());

    // The TLS handshake has to name the granted host as well.
    let target = format!("localhost:{port}");
    let stream = w.tunnel(&url, &target).await.unwrap();
    assert!(w.tls("other.example", stream).await.is_err());
}

#[tokio::test]
async fn a_shim_wants_its_password() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let addr = url.split('@').nth(1).unwrap();
    let wrong = format!("http://nokey:{}@{addr}", "0".repeat(64));
    let target = format!("localhost:{}", w.host.port);
    let err = w.tunnel(&wrong, &target).await.unwrap_err();
    assert!(err.starts_with("HTTP/1.1 407"), "{err}");
    assert!(w.log("one").is_empty());
}

#[tokio::test]
async fn secrets_are_removed_from_responses() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let answer = w.get(&url, "/api/reflect").await;
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(!answer.contains(SECRET), "{answer}");
    assert!(answer.contains("a [REDACTED] b"), "{answer}");
    assert!(answer.contains(" tail"), "{answer}");
    assert!(!answer.to_lowercase().contains("accept-ranges"), "{answer}");

    for path in ["/api/zip", "/api/transfer-zip", "/api/switch"] {
        let answer = w.get(&url, path).await;
        assert!(answer.starts_with("HTTP/1.1 502"), "{path}: {answer}");
    }
}

#[tokio::test]
async fn revoking_ends_a_response_in_progress() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let revoke = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let entry = Revoked {
            id: "one".into(),
            attest: None,
        };
        deny::revoke(w.dir.path(), entry).unwrap();
    };
    let limit = Duration::from_secs(8);
    let slow = tokio::time::timeout(limit, w.get(&url, "/api/slow"));
    let (slow, ()) = tokio::join!(slow, revoke);
    let slow = slow.expect("the response went on after revocation");
    assert!(slow.contains("xxxx"), "{slow}");
    assert!(!slow.ends_with("0\r\n\r\n"), "cut response looks complete");

    for _ in 0..3 {
        let answer = w.get(&url, "/api/x").await;
        assert!(answer.contains("this agent is revoked"), "{answer}");
    }
    let refused = w.log("one").iter().filter(|e| !e.success).count();
    assert_eq!(refused, 1, "one entry an hour for a revoked agent");
}

#[tokio::test]
async fn a_changed_secret_or_policy_stops_agents() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    assert!(w.get(&url, "/api/x").await.contains("hello"));
    deny::mark_stale(w.dir.path(), &["TOKEN".into()]).unwrap();
    tokio::time::sleep(NOTICED).await;
    let answer = w.get(&url, "/api/x").await;
    assert!(
        answer.contains("a secret of this agent was changed"),
        "{answer}"
    );

    let path = policy::path(w.dir.path());
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text + "\n").unwrap();
    tokio::time::sleep(NOTICED).await;
    let answer = w.get(&url, "/api/x").await;
    assert!(answer.contains("the policy was changed"), "{answer}");
    assert_eq!(w.host.seen().len(), 1);
}

#[tokio::test]
async fn expiry_limits_and_missing_secrets_deny() {
    let w = World::start(Options {
        expires: "2020-01-01",
        ..Options::default()
    })
    .await;
    let url = w.shim(w.key("one")).await;
    assert!(w.get(&url, "/api/x").await.contains("has expired"));

    let w = World::start(Options {
        secret: false,
        ..Options::default()
    })
    .await;
    let url = w.shim(w.key("one")).await;
    assert!(w.get(&url, "/api/x").await.contains("TOKEN is missing"));

    let w = World::start(Options {
        limit: 2,
        ..Options::default()
    })
    .await;
    let url = w.shim(w.key("one")).await;
    for _ in 0..2 {
        assert!(w.get(&url, "/api/x").await.contains("hello"));
    }
    let answer = w.get(&url, "/api/x").await;
    assert!(answer.starts_with("HTTP/1.1 429"), "{answer}");
    assert_eq!(w.host.seen().len(), 2);
}

#[tokio::test]
async fn a_private_address_needs_the_grant_to_allow_it() {
    let w = World::start(Options {
        extra: "private_address: false",
        ..Options::default()
    })
    .await;
    let url = w.shim(w.key("one")).await;
    let answer = w.get(&url, "/api/x").await;
    assert!(answer.contains("private address"), "{answer}");
    assert!(w.host.seen().is_empty());
}

#[tokio::test]
async fn without_an_audit_entry_nothing_is_sent() {
    let w = World::start(Options {
        max_log: 1,
        ..Options::default()
    })
    .await;
    let url = w.shim(w.key("one")).await;
    assert!(w.get(&url, "/api/x").await.contains("hello"));
    let answer = w.get(&url, "/api/x").await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert_eq!(w.host.seen().len(), 1);
}

#[tokio::test]
async fn refusals_over_the_budget_are_summed_up() {
    let mut w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    for _ in 0..33 {
        w.tunnel(&url, "example.com:443").await.unwrap_err();
    }
    assert_eq!(w.log("one").len(), 30);
    let _ = w.stop.take().unwrap().send(());
    (&mut w.broker).await.unwrap();
    let last = w.log("one").pop().unwrap();
    assert_eq!(
        last.error_message,
        "3 more refused requests: CONNECT example.com:443"
    );
}

#[tokio::test]
async fn nothing_an_agent_sends_can_spoil_its_log() {
    let mut w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    let long = "M".repeat(200_000);
    for line in [format!("{long} /x"), "GET /\u{202e}\u{9b}31mz".to_string()] {
        w.send(&url, &line, "").await;
    }
    for i in 0..40 {
        let host = format!("{i}{}.example:443", "h".repeat(6_000));
        let _ = w.tunnel(&url, &host).await;
    }
    let _ = w.stop.take().unwrap().send(());
    (&mut w.broker).await.unwrap();
    let log = w.log("one");
    assert!(log.len() >= 30, "{}", log.len());
    for entry in &log {
        let text = format!(
            "{} {} {:?}",
            entry.command, entry.error_message, entry.agent
        );
        assert!(text.is_ascii() && text.len() < 12_000, "{}", text.len());
    }
    assert!(log.iter().any(|e| e.command.contains("\\u{202e}")));
}

#[tokio::test]
async fn a_revoked_agent_gets_one_entry_an_hour_whatever_it_tries() {
    let w = World::start(Options::default()).await;
    let url = w.shim(w.key("one")).await;
    std::fs::write(w.dir.path().join("agents.revoked"), "one -\n").unwrap();
    for _ in 0..5 {
        let answer = w.tunnel(&url, "example.com:443").await.unwrap_err();
        assert!(answer.contains("is revoked"), "{answer}");
    }
    assert_eq!(w.log("one").len(), 1);
}
