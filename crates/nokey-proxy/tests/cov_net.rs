//! Refusal and error paths of the proxy server and its local CA.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use http::{Request, Response};
use nokey_core::policy::ProxyRule;
use nokey_core::sensitive::Zeroizing;
use nokey_proxy::{
    AuditFn, BoxBody, BoxError, CA_LIFETIME, CaKeyStore, DefaultUpstreamTransport, ProxyCa,
    ProxyError, ProxyServer, UpstreamTransport, empty_body, load_or_create_ca,
    load_or_create_ca_at, parse_ca, port_of, split_host_port, strip_port, unfit,
    validate_listen_addr, verify_loopback_addr,
};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, DnValue,
    GeneralSubtree, IsCa, KeyPair, NameConstraints, PKCS_ECDSA_P256_SHA256, string,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer as _, X509Certificate};

// ---------------------------------------------------------------- helpers

#[derive(Default)]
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

fn hosts(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn new_test_ca() -> ProxyCa {
    let dir = TempDir::new().unwrap();
    load_or_create_ca(
        dir.path(),
        &MemKeys::default(),
        &hosts(&["127.0.0.1", "localhost", "example.com"]),
    )
    .unwrap()
}

type Audits = Arc<Mutex<Vec<(String, String, String, bool, String)>>>;

fn record_audits() -> (AuditFn, Audits) {
    let entries: Audits = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&entries);
    let f: AuditFn = Arc::new(move |op, host, secrets, ok, err| {
        let sink = Arc::clone(&sink);
        Box::pin(async move {
            sink.lock().unwrap().push((op, host, secrets, ok, err));
        })
    });
    (f, entries)
}

/// Upstream transport that always fails, recording whether it was called.
struct FailingTransport(Arc<Mutex<Vec<String>>>);

#[async_trait]
impl UpstreamTransport for FailingTransport {
    async fn send(&self, req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError> {
        self.0.lock().unwrap().push(
            req.headers()
                .get("x-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string(),
        );
        Err("boom upstream".into())
    }
}

/// Upstream transport that returns the request's headers in its response.
struct EchoHeadersTransport;

#[async_trait]
impl UpstreamTransport for EchoHeadersTransport {
    async fn send(&self, req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError> {
        let mut resp = Response::new(empty_body());
        *resp.headers_mut() = req.headers().clone();
        Ok(resp)
    }
}

async fn raw_exchange(addr: SocketAddr, raw: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn closed_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn tls_client_for(ca_der: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

/// Sends a CONNECT for `target`, returning the status line and the stream.
async fn connect(addr: SocketAddr, target: &str, auth: &str) -> (String, TcpStream) {
    let s = TcpStream::connect(addr).await.unwrap();
    let mut r = BufReader::new(s);
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    r.get_mut().write_all(req.as_bytes()).await.unwrap();
    let mut status = String::new();
    r.read_line(&mut status).await.unwrap();
    loop {
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    (status, r.into_inner())
}

/// Runs one MITM request through a CONNECT tunnel to 127.0.0.1:443 and
/// returns the inner HTTP response text.
async fn mitm_request(srv: &ProxyServer, ca_der: &[u8], addr: SocketAddr) -> String {
    let (status, stream) = connect(addr, "127.0.0.1:443", &srv.basic_auth_header()).await;
    assert!(status.contains("200"), "status={status}");
    let mut tls = tls_client_for(ca_der)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), stream)
        .await
        .unwrap();
    tls.write_all(b"GET /p HTTP/1.1\r\nHost: 127.0.0.1:443\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tls.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

fn loopback_rule(headers: &[(&str, &str)], secrets: &[&str]) -> Vec<ProxyRule> {
    vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        secrets: secrets.iter().map(|s| (*s).to_string()).collect(),
        ..Default::default()
    }]
}

// ---------------------------------------------------------- address parsing

#[test]
fn split_host_port_rejects_malformed_forms() {
    assert_eq!(split_host_port("[a[b]:1"), None);
    assert_eq!(split_host_port("[::1]:"), None);
    assert_eq!(split_host_port("[::1]:1:2"), None);
    assert_eq!(split_host_port("[::1]x"), None);
    assert_eq!(split_host_port("a[b:1"), None);
    assert_eq!(split_host_port("host:"), None);
    assert_eq!(split_host_port("::1["), None);
    assert_eq!(split_host_port("fe80::1"), Some(("fe80::1".into(), None)));

    // strip_port falls back to returning the input when it can't split it.
    assert_eq!(strip_port("[::1]:"), "[::1]:");
    assert_eq!(port_of("example.com", 443), 443);
    assert_eq!(port_of("example.com:bad", 8443), 8443);
    assert_eq!(port_of("example.com:8080", 443), 8080);
}

#[test]
fn validate_listen_addr_reports_each_malformed_bracket_form() {
    let cases = [
        ("[::1", "missing ']'"),
        ("[::1]", "missing port"),
        ("[::1]x", "missing port"),
        ("[::1]:1:2", "malformed host/port"),
        ("[::1]:abc", "invalid port"),
        ("127.0.0.1:99999", "invalid port"),
        ("localhost", "missing port"),
    ];
    for (addr, want) in cases {
        let err = validate_listen_addr(addr).unwrap_err();
        assert!(matches!(err, ProxyError::InvalidAddr(_)), "{addr}: {err:?}");
        assert!(err.to_string().contains(want), "{addr}: {err}");
    }
}

#[test]
fn verify_loopback_addr_accepts_mapped_v4_and_refuses_routable() {
    verify_loopback_addr("[::ffff:127.0.0.1]:80".parse().unwrap()).unwrap();
    verify_loopback_addr("[::1]:80".parse().unwrap()).unwrap();
    let err = verify_loopback_addr("10.1.2.3:80".parse().unwrap()).unwrap_err();
    assert!(matches!(err, ProxyError::Listen(_)), "{err:?}");
    assert!(err.to_string().contains("non-loopback"), "{err}");
    let err = verify_loopback_addr("[::ffff:10.1.2.3]:80".parse().unwrap()).unwrap_err();
    assert!(err.to_string().contains("non-loopback"), "{err}");
}

// ------------------------------------------------------------ server paths

#[tokio::test]
async fn url_is_empty_until_started_and_carries_the_credential() {
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), None);
    assert_eq!(srv.url(), "");
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    // A second start is a no-op that returns the same address.
    assert_eq!(srv.start("127.0.0.1:0").await.unwrap(), addr);

    let url = srv.url();
    let auth = srv.basic_auth_header();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(auth.strip_prefix("Basic ").unwrap())
        .unwrap();
    let userpass = String::from_utf8(decoded).unwrap();
    assert_eq!(url, format!("http://{userpass}@{addr}"));
    assert!(userpass.starts_with("nokey:"));

    srv.stop().await;
    assert_eq!(srv.url(), "");
    // Stopping twice is harmless.
    srv.stop().await;
}

#[tokio::test]
async fn start_refuses_a_port_that_is_in_use() {
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = busy.local_addr().unwrap();
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), None);
    let err = srv.start(&addr.to_string()).await.unwrap_err();
    assert!(matches!(err, ProxyError::Listen(_)), "{err:?}");
    assert!(err.to_string().starts_with("failed to listen:"), "{err}");
    assert!(srv.addr().is_none());
}

#[tokio::test]
async fn malformed_proxy_authorization_is_refused_with_407() {
    let (audit_fn, audits) = record_audits();
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), Some(audit_fn));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);

    let bad = [
        "Basic".to_string(),
        "Bearer abc".to_string(),
        "Basic !!!not-base64!!!".to_string(),
        format!("Basic {}", b64(&[0xff, 0xfe, 0xfd])),
        format!("Basic {}", b64(b"no-colon-here")),
        format!("Basic {}", b64(b"nokey:wrong-password")),
    ];
    for value in &bad {
        let resp = raw_exchange(
            addr,
            &format!(
                "GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: {value}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 407"), "{value}: {resp}");
        assert!(resp.contains("Basic realm=\"nokey\""), "{value}: {resp}");
    }
    let entries = audits.lock().unwrap().clone();
    assert_eq!(entries.len(), bad.len());
    assert!(
        entries
            .iter()
            .all(|e| e.0 == "proxy:unauthorized" && !e.3 && e.1 == "127.0.0.1")
    );
    srv.stop().await;
}

#[tokio::test]
async fn http_request_without_any_host_is_400() {
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), None);
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let resp = raw_exchange(
        addr,
        &format!(
            "GET /x HTTP/1.1\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    assert!(resp.contains("nokey proxy: missing Host"), "{resp}");
    srv.stop().await;
}

#[tokio::test]
async fn http_request_with_unparsable_host_header_is_502() {
    let (audit_fn, audits) = record_audits();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), Some(audit_fn));
    srv.set_transport(Arc::new(FailingTransport(Arc::clone(&calls))));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let resp = raw_exchange(
        addr,
        &format!(
            "GET /x HTTP/1.1\r\nHost: bad host\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("nokey proxy: upstream error:"), "{resp}");
    assert!(calls.lock().unwrap().is_empty(), "transport must not run");
    let entries = audits.lock().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "proxy:http");
    assert!(!entries[0].3);
    srv.stop().await;
}

#[tokio::test]
async fn http_upstream_failure_is_502_and_audited() {
    let (audit_fn, audits) = record_audits();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), Some(audit_fn));
    srv.set_transport(Arc::new(FailingTransport(Arc::clone(&calls))));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let resp = raw_exchange(
        addr,
        &format!(
            "GET http://127.0.0.1:9/a?b=1 HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        ),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("upstream error: boom upstream"), "{resp}");
    assert_eq!(calls.lock().unwrap().len(), 1);
    let entries = audits.lock().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].0.as_str(), entries[0].1.as_str()),
        ("proxy:http", "127.0.0.1")
    );
    assert_eq!(entries[0].4, "boom upstream");
    srv.stop().await;
}

#[tokio::test]
async fn connect_passthrough_dial_failure_is_502() {
    let (audit_fn, audits) = record_audits();
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), Some(audit_fn));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let target = format!("127.0.0.1:{}", closed_port());
    let (status, _s) = connect(addr, &target, &srv.basic_auth_header()).await;
    assert!(status.starts_with("HTTP/1.1 502"), "{status}");
    let entries = audits.lock().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, "proxy:https:tunnel");
    assert!(!entries[0].3);
    assert!(!entries[0].4.is_empty());
    srv.stop().await;
}

#[tokio::test]
async fn connect_mitm_drops_a_client_that_fails_the_tls_handshake() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut srv = ProxyServer::new(
        new_test_ca(),
        loopback_rule(&[], &[]),
        BTreeMap::new(),
        None,
    );
    srv.set_transport(Arc::new(FailingTransport(Arc::clone(&calls))));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let (status, mut stream) = connect(addr, "127.0.0.1:443", &srv.basic_auth_header()).await;
    assert!(status.contains("200"), "{status}");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut buf)).await;
    assert!(res.is_ok(), "proxy must close the tunnel");
    assert!(
        !String::from_utf8_lossy(&buf).contains("HTTP/1.1 200"),
        "no plaintext answer expected"
    );
    assert!(calls.lock().unwrap().is_empty());
    srv.stop().await;
}

/// Starts a MITM server for 127.0.0.1 with `rules`/`secrets` and a failing
/// transport; returns the server, the CA DER the client should trust, its
/// address, the audit log and the transport's call log.
async fn mitm_server(
    rules: Vec<ProxyRule>,
    secrets: &[(&str, &str)],
) -> (
    ProxyServer,
    Vec<u8>,
    SocketAddr,
    Audits,
    Arc<Mutex<Vec<String>>>,
) {
    let ca = new_test_ca();
    let der = ca.cert_der().to_vec();
    let (audit_fn, audits) = record_audits();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let secrets = secrets
        .iter()
        .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string())))
        .collect();
    let mut srv = ProxyServer::new(ca, rules, secrets, Some(audit_fn));
    srv.set_transport(Arc::new(FailingTransport(Arc::clone(&calls))));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    (srv, der, addr, audits, calls)
}

#[tokio::test]
async fn mitm_rejects_a_rule_with_an_invalid_header_name() {
    let (srv, der, addr, audits, calls) =
        mitm_server(loopback_rule(&[("bad name", "v")], &[]), &[]).await;
    let resp = mitm_request(&srv, &der, addr).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("invalid header name \"bad name\""), "{resp}");
    assert!(calls.lock().unwrap().is_empty());
    let last = audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!((last.0.as_str(), last.3), ("proxy:https", false));
    srv.stop().await;
}

#[tokio::test]
async fn mitm_rejects_a_secret_that_is_not_a_valid_header_value() {
    let (srv, der, addr, audits, calls) = mitm_server(
        loopback_rule(&[("X-Key", "$K")], &["K"]),
        &[("K", "line1\nline2")],
    )
    .await;
    let resp = mitm_request(&srv, &der, addr).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(
        resp.contains("invalid header value for \"X-Key\""),
        "{resp}"
    );
    // The secret value never appears in the response.
    assert!(!resp.contains("line1"), "{resp}");
    assert!(calls.lock().unwrap().is_empty());
    let last = audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(last.2, "K");
    assert!(!last.3);
    srv.stop().await;
}

#[tokio::test]
async fn mitm_upstream_failure_is_502_after_injection() {
    let (srv, der, addr, audits, calls) = mitm_server(
        loopback_rule(&[("X-Key", "Bearer $K")], &["K"]),
        &[("K", "s3cr3t")],
    )
    .await;
    let resp = mitm_request(&srv, &der, addr).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("upstream error: boom upstream"), "{resp}");
    assert_eq!(calls.lock().unwrap().as_slice(), ["Bearer s3cr3t"]);
    let last = audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.2.as_str(), last.3, last.4.as_str()),
        ("proxy:https", "K", false, "boom upstream")
    );
    srv.stop().await;
}

#[tokio::test]
async fn mitm_blocks_and_audits_a_response_that_reflects_the_secret() {
    let ca = new_test_ca();
    let der = ca.cert_der().to_vec();
    let (audit_fn, audits) = record_audits();
    let mut srv = ProxyServer::new(
        ca,
        loopback_rule(&[("X-Key", "Bearer $K")], &["K"]),
        BTreeMap::from([("K".to_string(), Zeroizing::new("s3cr3t".to_string()))]),
        Some(audit_fn),
    );
    srv.set_transport(Arc::new(EchoHeadersTransport));
    let addr = srv.start("127.0.0.1:0").await.unwrap();

    let resp = mitm_request(&srv, &der, addr).await;
    assert!(resp.starts_with("HTTP/1.1 502"), "{resp}");
    assert!(resp.contains("contains an injected credential"), "{resp}");
    assert!(!resp.contains("s3cr3t"), "{resp}");
    let last = audits.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.2.as_str(), last.3),
        ("proxy:https:blocked", "K", false)
    );
    assert!(!last.4.contains("s3cr3t"), "{}", last.4);
    srv.stop().await;
}

#[tokio::test]
async fn default_transport_refuses_unsupported_schemes() {
    let t = DefaultUpstreamTransport::default();
    let req = Request::builder()
        .uri("ftp://127.0.0.1/file")
        .body(empty_body())
        .unwrap();
    let err = t.send(req).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("unsupported upstream scheme \"ftp\""),
        "{err}"
    );
}

// ------------------------------------------------------------------- CA

#[test]
fn ca_expiry_accessors_agree() {
    let now = SystemTime::now();
    let ca = new_test_ca();
    let left = ca.not_after().duration_since(now).unwrap();
    assert!(left <= CA_LIFETIME && left > CA_LIFETIME - Duration::from_secs(3600));
    let date = ca.not_after_date();
    assert_eq!(date.len(), 10, "{date}");
    let dt: chrono::DateTime<chrono::Utc> = ca.not_after().into();
    assert_eq!(date, dt.format("%Y-%m-%d").to_string());
}

#[test]
fn leaf_for_a_non_ascii_host_is_refused() {
    let ca = new_test_ca();
    let err = ca.generate_host_cert("exämple.com").unwrap_err();
    assert!(matches!(err, ProxyError::Ca(_)), "{err:?}");
    assert!(err.to_string().contains("invalid host DNS name"), "{err}");
}

#[test]
fn leaf_validity_before_the_epoch_is_encoded() {
    let ca = new_test_ca();
    let then = UNIX_EPOCH - Duration::from_secs(2 * 24 * 3600);
    let leaf = ca.generate_host_cert_at("example.com", then).unwrap();
    assert_eq!(leaf.not_after, then + Duration::from_secs(24 * 3600));
    let (_, x) = X509Certificate::from_der(&leaf.cert_der).unwrap();
    assert!(x.validity().not_after.timestamp() < 0);
    assert!(x.validity().not_before.timestamp() < x.validity().not_after.timestamp());
}

#[test]
fn ca_created_before_the_epoch_reports_its_expiry() {
    let dir = TempDir::new().unwrap();
    let then = UNIX_EPOCH - Duration::from_secs(200 * 24 * 3600);
    let ca =
        load_or_create_ca_at(dir.path(), &MemKeys::default(), &hosts(&["a.test"]), then).unwrap();
    assert!(ca.not_after() < UNIX_EPOCH);
    assert_eq!(ca.not_after_date(), "1969-09-13");
}

#[test]
fn load_fails_when_the_config_dir_is_a_file() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("cfg");
    std::fs::write(&file, b"x").unwrap();
    let err = load_or_create_ca(&file, &MemKeys::default(), &hosts(&["a.test"])).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("failed to create CA directory:"),
        "{err}"
    );
}

#[test]
fn load_fails_when_the_lock_path_is_a_directory() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("ca").join("ca.lock")).unwrap();
    let err = load_or_create_ca(dir.path(), &MemKeys::default(), &hosts(&["a.test"])).unwrap_err();
    assert!(
        err.to_string().starts_with("failed to open CA lock:"),
        "{err}"
    );
}

#[test]
fn load_fails_when_the_cert_path_is_unreadable() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("ca").join("ca-cert.pem")).unwrap();
    let err = load_or_create_ca(dir.path(), &MemKeys::default(), &hosts(&["a.test"])).unwrap_err();
    assert!(
        err.to_string().starts_with("failed to read CA cert:"),
        "{err}"
    );
}

struct RefusingKeys;

impl CaKeyStore for RefusingKeys {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        Ok(None)
    }
    fn set_ca_key(&self, _key_pem: &str) -> Result<(), ProxyError> {
        Err(ProxyError::KeyStore("keyring locked".into()))
    }
}

#[test]
fn load_reports_a_keyring_write_failure_and_writes_no_cert() {
    let dir = TempDir::new().unwrap();
    let err = load_or_create_ca(dir.path(), &RefusingKeys, &hosts(&["a.test"])).unwrap_err();
    assert!(matches!(err, ProxyError::KeyStore(_)), "{err:?}");
    assert!(err.to_string().contains("keyring locked"), "{err}");
    assert!(!dir.path().join("ca").join("ca-cert.pem").exists());
}

/// Accepts the key, then blocks the cert path with a non-empty directory so
/// the atomic rename of the new cert fails.
struct BlockCertKeys(std::path::PathBuf);

impl CaKeyStore for BlockCertKeys {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        Ok(None)
    }
    fn set_ca_key(&self, _key_pem: &str) -> Result<(), ProxyError> {
        std::fs::create_dir_all(self.0.join("blocker")).unwrap();
        Ok(())
    }
}

#[test]
fn load_reports_a_cert_write_failure_and_cleans_its_temp_file() {
    let dir = TempDir::new().unwrap();
    let cert = dir.path().join("ca").join("ca-cert.pem");
    let err = load_or_create_ca(
        dir.path(),
        &BlockCertKeys(cert.clone()),
        &hosts(&["a.test"]),
    )
    .unwrap_err();
    assert!(
        err.to_string().starts_with("failed to write CA cert:"),
        "{err}"
    );
    let tmp_left: Vec<_> = std::fs::read_dir(dir.path().join("ca"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
        .collect();
    assert!(tmp_left.is_empty(), "temp cert left behind");
}

/// Removes the CA directory when asked to store the key, so creating the
/// temp cert file fails.
#[cfg(unix)]
struct RemoveDirKeys(std::path::PathBuf);

#[cfg(unix)]
impl CaKeyStore for RemoveDirKeys {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        Ok(None)
    }
    fn set_ca_key(&self, _key_pem: &str) -> Result<(), ProxyError> {
        std::fs::remove_dir_all(&self.0).unwrap();
        Ok(())
    }
}

#[cfg(unix)]
#[test]
fn load_reports_a_missing_ca_dir_at_cert_write() {
    let dir = TempDir::new().unwrap();
    let ca_dir = dir.path().join("ca");
    let err =
        load_or_create_ca(dir.path(), &RemoveDirKeys(ca_dir), &hosts(&["a.test"])).unwrap_err();
    assert!(
        err.to_string().starts_with("failed to write CA cert:"),
        "{err}"
    );
}

#[test]
fn load_fails_when_the_legacy_key_cannot_be_removed() {
    let dir = TempDir::new().unwrap();
    // A directory where the old unencrypted key file used to live.
    let legacy = dir.path().join("ca").join("ca-key.pem");
    std::fs::create_dir_all(legacy.join("sub")).unwrap();
    let keys = MemKeys::default();
    let err = load_or_create_ca(dir.path(), &keys, &hosts(&["a.test"])).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("failed to remove the old unencrypted CA key:"),
        "{err}"
    );
    // The new key was stored before the failure.
    assert!(keys.0.lock().unwrap().is_some());
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n").into_bytes()
}

#[test]
fn parse_ca_rejects_wrong_label_bad_der_and_non_utf8_key() {
    let ca = new_test_ca();

    let err = parse_ca(&pem("PUBLIC KEY", ca.cert_der()), b"k").unwrap_err();
    assert!(
        err.to_string().contains("unexpected CA cert PEM label"),
        "{err}"
    );

    let err = parse_ca(&pem("CERTIFICATE", b"\x30\x03\x02\x01"), b"k").unwrap_err();
    assert!(
        err.to_string().starts_with("failed to parse CA cert:"),
        "{err}"
    );

    let err = parse_ca(ca.cert_pem(), &[0xff, 0xfe]).unwrap_err();
    assert_eq!(err.to_string(), "CA key PEM is not valid UTF-8");
}

#[test]
fn unfit_rejects_garbage_der() {
    let err = unfit(b"not der", &[], &[], SystemTime::now()).unwrap_err();
    assert!(
        err.to_string().starts_with("failed to parse CA cert:"),
        "{err}"
    );
}

fn self_signed_ca(
    dn: DistinguishedName,
    nc: Option<NameConstraints>,
) -> (Vec<u8>, Vec<u8>, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.name_constraints = nc;
    let cert = params.self_signed(&key).unwrap();
    (
        cert.der().to_vec(),
        cert.pem().into_bytes(),
        key.serialize_pem(),
    )
}

#[test]
fn unfit_flags_a_ca_whose_constraints_name_no_dns_domain() {
    let nc = NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix(
            [127, 0, 0, 1],
            32,
        ))],
        excluded_subtrees: Vec::new(),
    };
    let (der, _, _) = self_signed_ca(DistinguishedName::new(), Some(nc));
    let reason = unfit(&der, &[], &[], SystemTime::now()).unwrap();
    assert_eq!(
        reason.as_deref(),
        Some("the old one could sign for any host")
    );
}

/// Signs a leaf with a CA parsed from `cert_pem`/`key_pem` and checks the
/// leaf's issuer is byte-for-byte the CA's subject.
fn assert_issuer_round_trips(cert_der: &[u8], cert_pem: &[u8], key_pem: &str) {
    let ca = parse_ca(cert_pem, key_pem.as_bytes()).unwrap();
    let leaf = ca.generate_host_cert("example.com").unwrap();
    let (_, ca_x) = X509Certificate::from_der(cert_der).unwrap();
    let (_, leaf_x) = X509Certificate::from_der(&leaf.cert_der).unwrap();
    assert_eq!(leaf_x.issuer().as_raw(), ca_x.subject().as_raw());
}

#[test]
fn parse_ca_keeps_each_subject_string_type() {
    let values: Vec<(DnType, DnValue)> = vec![
        (
            DnType::CommonName,
            DnValue::BmpString(string::BmpString::try_from("bmp CA").unwrap()),
        ),
        (
            DnType::OrganizationName,
            DnValue::Ia5String(string::Ia5String::try_from("ia5 org").unwrap()),
        ),
        (
            DnType::OrganizationalUnitName,
            DnValue::PrintableString(string::PrintableString::try_from("Printable").unwrap()),
        ),
        (
            DnType::StateOrProvinceName,
            DnValue::UniversalString(string::UniversalString::try_from("universal").unwrap()),
        ),
        (DnType::CountryName, DnValue::Utf8String("utf8".to_string())),
    ];
    for (ty, val) in values {
        let mut dn = DistinguishedName::new();
        dn.push(ty.clone(), val.clone());
        let (der, pem, key) = self_signed_ca(dn, None);
        assert_issuer_round_trips(&der, &pem, &key);
    }
}

#[test]
fn parse_ca_keeps_a_teletex_subject() {
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::LocalityName,
        DnValue::TeletexString(string::TeletexString::try_from("teletex").unwrap()),
    );
    let (der, pem, key) = self_signed_ca(dn, None);
    assert_issuer_round_trips(&der, &pem, &key);
}

#[test]
fn parse_ca_names_an_empty_subject_after_the_proxy_ca() {
    let (der, pem, key) = self_signed_ca(DistinguishedName::new(), None);
    let ca = parse_ca(&pem, key.as_bytes()).unwrap();
    let leaf = ca.generate_host_cert("example.com").unwrap();
    let (_, leaf_x) = X509Certificate::from_der(&leaf.cert_der).unwrap();
    let cn: Vec<_> = leaf_x
        .issuer()
        .iter_common_name()
        .map(|a| a.as_str().unwrap().to_string())
        .collect();
    assert_eq!(cn, [nokey_proxy::CA_COMMON_NAME]);
    let (_, ca_x) = X509Certificate::from_der(&der).unwrap();
    assert!(ca_x.subject().iter().next().is_none());
}

#[tokio::test]
async fn stop_waits_out_an_open_passthrough_tunnel() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let (s, _) = upstream.accept().await.unwrap();
        // Keep the upstream side open until the proxy closes it.
        let mut s = s;
        let mut buf = [0u8; 16];
        let _ = s.read(&mut buf).await;
    });
    let srv = ProxyServer::new(new_test_ca(), Vec::new(), BTreeMap::new(), None);
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let (status, _client) = connect(addr, &up_addr.to_string(), &srv.basic_auth_header()).await;
    assert!(status.contains("200"), "{status}");
    assert!(srv.inflight_count() >= 1);

    tokio::time::timeout(Duration::from_secs(5), srv.stop())
        .await
        .expect("stop must not hang on an open tunnel");
    assert_eq!(srv.inflight_count(), 0);
    tokio::time::timeout(Duration::from_secs(5), held)
        .await
        .expect("upstream side must be closed")
        .unwrap();
}
