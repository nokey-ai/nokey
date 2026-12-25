use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use nokey_core::policy::ProxyRule;
use nokey_core::sensitive::Zeroizing;
use nokey_proxy::{
    AuditFn, BoxBody, BoxError, CaKeyStore, ProxyCa, ProxyError, ProxyServer, UpstreamTransport,
    full_body, load_or_create_ca,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

fn new_test_ca() -> ProxyCa {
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

fn make_secrets(pairs: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string())))
        .collect()
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct AuditEntry {
    op: String,
    host: String,
    secrets: String,
    ok: bool,
    err_msg: String,
}

fn record_audits() -> (AuditFn, Arc<Mutex<Vec<AuditEntry>>>) {
    let entries = Arc::new(Mutex::new(Vec::new()));
    let entries_clone = Arc::clone(&entries);
    let audit_fn: AuditFn = Arc::new(move |op, host, secrets, ok, err_msg| {
        let e = Arc::clone(&entries_clone);
        Box::pin(async move {
            e.lock().unwrap().push(AuditEntry {
                op,
                host,
                secrets,
                ok,
                err_msg,
            });
        })
    });
    (audit_fn, entries)
}

struct TestTlsUpstream {
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    shutdown: tokio::sync::oneshot::Sender<()>,
}

async fn start_tls_upstream(
    san_hosts: Vec<String>,
    received_headers: Arc<Mutex<Vec<(String, String)>>>,
    reached: Arc<AtomicBool>,
    body: &'static str,
) -> TestTlsUpstream {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(san_hosts).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::oneshot::channel();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { continue };
                    let acceptor = acceptor.clone();
                    let headers_out = Arc::clone(&received_headers);
                    let reached = Arc::clone(&reached);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else { return };
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let headers_out = Arc::clone(&headers_out);
                            let reached = Arc::clone(&reached);
                            async move {
                                reached.store(true, Ordering::SeqCst);
                                let mut lock = headers_out.lock().unwrap();
                                for (k, v) in req.headers() {
                                    lock.push((k.as_str().to_string(), v.to_str().unwrap_or("").to_string()));
                                }
                                Ok::<_, std::convert::Infallible>(Response::new(
                                    Full::new(Bytes::from_static(body.as_bytes()))
                                        .map_err(|n| match n {})
                                        .boxed(),
                                ))
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            }
        }
    });

    TestTlsUpstream {
        addr,
        cert_der,
        shutdown: tx,
    }
}

struct CustomRootHttpsTransport {
    connector: TlsConnector,
}

impl CustomRootHttpsTransport {
    fn new(root_cert: CertificateDer<'static>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.add(root_cert).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            connector: TlsConnector::from(Arc::new(cfg)),
        }
    }
}

#[async_trait]
impl UpstreamTransport for CustomRootHttpsTransport {
    async fn send(&self, mut req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError> {
        let auth = req.uri().authority().unwrap().clone();
        let host = auth.host().trim_start_matches('[').trim_end_matches(']');
        let port = auth.port_u16().unwrap_or(443);
        let dial = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let stream = TcpStream::connect(&dial).await?;
        let sni = ServerName::try_from(host.to_string())?;
        let tls = self.connector.connect(sni, stream).await?;
        let pq = req.uri().path_and_query().map_or("/", |p| p.as_str());
        *req.uri_mut() = pq.parse()?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await?;
        Ok(resp.map(|b| b.map_err(|e| Box::new(e) as BoxError).boxed()))
    }
}

async fn start_plain_upstream(
    reached: Arc<AtomicBool>,
    seen_proxy_auth: Arc<AtomicBool>,
    seen_auth: Arc<Mutex<Option<String>>>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { continue };
                    let reached = Arc::clone(&reached);
                    let seen_proxy_auth = Arc::clone(&seen_proxy_auth);
                    let seen_auth = Arc::clone(&seen_auth);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let reached = Arc::clone(&reached);
                            let seen_proxy_auth = Arc::clone(&seen_proxy_auth);
                            let seen_auth = Arc::clone(&seen_auth);
                            async move {
                                reached.store(true, Ordering::SeqCst);
                                if req.headers().contains_key("proxy-authorization") {
                                    seen_proxy_auth.store(true, Ordering::SeqCst);
                                }
                                *seen_auth.lock().unwrap() = req
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string);
                                Ok::<_, std::convert::Infallible>(Response::new(full_body("plain-ok")))
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });
    (addr, tx)
}

async fn send_raw_http_via_proxy(proxy_addr: SocketAddr, raw_req: &str) -> String {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn tls_client_for_ca(ca: &ProxyCa) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.cert_der().to_vec()))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn connect_tunnel(
    proxy_addr: SocketAddr,
    target: &str,
    auth_header: Option<&str>,
) -> (BufReader<TcpStream>, String) {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = auth_header {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await.unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
    }
    (reader, status_line)
}

#[tokio::test]
async fn http_proxy_refuses_rule_host_over_http() {
    let reached = Arc::new(AtomicBool::new(false));
    let (up_addr, _tx) = start_plain_upstream(
        Arc::clone(&reached),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
    )
    .await;

    let (audit_fn, audits) = record_audits();
    let rules = vec![ProxyRule {
        hosts: vec![up_addr.ip().to_string()],
        headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
        secrets: vec!["TOKEN".into()],
        ..Default::default()
    }];
    let srv = ProxyServer::new(
        new_test_ca(),
        rules,
        make_secrets(&[("TOKEN", "sk-test-123")]),
        Some(audit_fn),
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let raw = format!(
        "GET http://{up_addr}/test HTTP/1.1\r\nHost: {up_addr}\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
        srv.basic_auth_header()
    );
    let resp = send_raw_http_via_proxy(proxy_addr, &raw).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");
    assert!(!reached.load(Ordering::SeqCst));

    {
        let entries = audits.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].op, "proxy:http:blocked");
        assert!(!entries[0].ok);
    }

    srv.stop().await;
}

#[tokio::test]
async fn http_proxy_no_match_passes_through_and_strips_credential() {
    let reached = Arc::new(AtomicBool::new(false));
    let seen_proxy_auth = Arc::new(AtomicBool::new(false));
    let seen_auth = Arc::new(Mutex::new(None));
    let (up_addr, _tx) = start_plain_upstream(
        Arc::clone(&reached),
        Arc::clone(&seen_proxy_auth),
        Arc::clone(&seen_auth),
    )
    .await;

    let rules = vec![ProxyRule {
        hosts: vec!["other.example.com".into()],
        headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
        secrets: vec!["TOKEN".into()],
        ..Default::default()
    }];
    let srv = ProxyServer::new(
        new_test_ca(),
        rules,
        make_secrets(&[("TOKEN", "sk-test-123")]),
        None,
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let raw = format!(
        "GET http://{up_addr}/test HTTP/1.1\r\nHost: {up_addr}\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
        srv.basic_auth_header()
    );
    let resp = send_raw_http_via_proxy(proxy_addr, &raw).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.ends_with("plain-ok"), "resp={resp}");
    assert!(reached.load(Ordering::SeqCst));
    assert!(!seen_proxy_auth.load(Ordering::SeqCst));
    assert!(seen_auth.lock().unwrap().is_none());

    srv.stop().await;
}

#[tokio::test]
async fn http_proxy_uri_authority_takes_precedence_over_host_header() {
    // 1. Forwarding uses URI authority host:port even when Host header is portless or differs.
    {
        let reached = Arc::new(AtomicBool::new(false));
        let (up_addr, tx) = start_plain_upstream(
            Arc::clone(&reached),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(None)),
        )
        .await;

        let srv = ProxyServer::new(new_test_ca(), vec![], BTreeMap::new(), None);
        let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

        // Portless Host header with explicit port in URI authority.
        let raw_portless = format!(
            "GET http://{up_addr}/test HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        );
        let resp = send_raw_http_via_proxy(proxy_addr, &raw_portless).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
        assert!(resp.ends_with("plain-ok"), "resp={resp}");
        assert!(reached.load(Ordering::SeqCst));

        // Differing Host header with explicit target in URI authority.
        reached.store(false, Ordering::SeqCst);
        let raw_differing = format!(
            "GET http://{up_addr}/test HTTP/1.1\r\nHost: unrelated.example\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        );
        let resp2 = send_raw_http_via_proxy(proxy_addr, &raw_differing).await;
        assert!(resp2.starts_with("HTTP/1.1 200"), "resp2={resp2}");
        assert!(resp2.ends_with("plain-ok"), "resp2={resp2}");
        assert!(reached.load(Ordering::SeqCst));

        let _ = tx.send(());
        srv.stop().await;
    }

    // 2. Rule blocking and unauthorized audit use URI authority host over Host header.
    {
        let reached = Arc::new(AtomicBool::new(false));
        let (up_addr, tx) = start_plain_upstream(
            Arc::clone(&reached),
            Arc::new(AtomicBool::new(false)),
            Arc::new(Mutex::new(None)),
        )
        .await;

        let (audit_fn, audits) = record_audits();
        let rules = vec![ProxyRule {
            hosts: vec!["127.0.0.1".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
            secrets: vec!["TOKEN".into()],
            ..Default::default()
        }];
        let srv = ProxyServer::new(
            new_test_ca(),
            rules,
            make_secrets(&[("TOKEN", "sk-test-123")]),
            Some(audit_fn),
        );
        let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

        // Unauthorized request audits URI authority host ("127.0.0.1"), not Host header ("spoofed.example").
        let raw_unauth = format!(
            "GET http://{up_addr}/test HTTP/1.1\r\nHost: spoofed.example\r\nConnection: close\r\n\r\n"
        );
        let resp_unauth = send_raw_http_via_proxy(proxy_addr, &raw_unauth).await;
        assert!(
            resp_unauth.starts_with("HTTP/1.1 407"),
            "resp={resp_unauth}"
        );

        // Authorized request with non-rule Host header is still blocked because URI authority host has a rule.
        let raw_blocked = format!(
            "GET http://{up_addr}/test HTTP/1.1\r\nHost: unmatched.example\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
            srv.basic_auth_header()
        );
        let resp_blocked = send_raw_http_via_proxy(proxy_addr, &raw_blocked).await;
        assert!(
            resp_blocked.starts_with("HTTP/1.1 403"),
            "resp={resp_blocked}"
        );
        assert!(!reached.load(Ordering::SeqCst));

        srv.stop().await;
        let _ = tx.send(());

        let entries = audits.lock().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].op, "proxy:unauthorized");
        assert_eq!(entries[0].host, "127.0.0.1");
        assert_eq!(entries[1].op, "proxy:http:blocked");
        assert_eq!(entries[1].host, "127.0.0.1");
        assert!(!entries[1].ok);
    }
}

#[tokio::test]
async fn http_proxy_uri_userinfo_does_not_bypass_rules_or_leak_audit() {
    let reached = Arc::new(AtomicBool::new(false));
    let (up_addr, tx) = start_plain_upstream(
        Arc::clone(&reached),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(None)),
    )
    .await;

    let (audit_fn, audits) = record_audits();
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
        secrets: vec!["TOKEN".into()],
        ..Default::default()
    }];
    let srv = ProxyServer::new(
        new_test_ca(),
        rules,
        make_secrets(&[("TOKEN", "sk-test-123")]),
        Some(audit_fn),
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    // Unauthorized request with userinfo@ in URI authority must audit "127.0.0.1", not "user:pass@...".
    let raw_unauth = format!(
        "GET http://user:pass@{up_addr}/userinfo HTTP/1.1\r\nHost: spoofed.example\r\nConnection: close\r\n\r\n"
    );
    let resp_unauth = send_raw_http_via_proxy(proxy_addr, &raw_unauth).await;
    assert!(
        resp_unauth.starts_with("HTTP/1.1 407"),
        "resp={resp_unauth}"
    );

    // Authorized request with userinfo@ in URI authority must still match the 127.0.0.1 rule and return 403.
    let raw_auth = format!(
        "GET http://user:pass@{up_addr}/userinfo HTTP/1.1\r\nHost: spoofed.example\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
        srv.basic_auth_header()
    );
    let resp_auth = send_raw_http_via_proxy(proxy_addr, &raw_auth).await;
    assert!(resp_auth.starts_with("HTTP/1.1 403"), "resp={resp_auth}");
    assert!(!reached.load(Ordering::SeqCst));

    srv.stop().await;
    let _ = tx.send(());

    let entries = audits.lock().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].op, "proxy:unauthorized");
    assert_eq!(entries[0].host, "127.0.0.1");
    assert_eq!(entries[1].op, "proxy:http:blocked");
    assert_eq!(entries[1].host, "127.0.0.1");
    assert!(!entries[1].ok);
}

#[tokio::test]
async fn proxy_requires_credential_for_http_and_connect() {
    let srv = ProxyServer::new(new_test_ca(), vec![], BTreeMap::new(), None);
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    // Missing credential on HTTP
    let resp = send_raw_http_via_proxy(
        proxy_addr,
        "GET http://127.0.0.1:9999/ HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 407"), "resp={resp}");

    // Wrong credential on CONNECT
    let (_, status) = connect_tunnel(
        proxy_addr,
        "example.com:443",
        Some("Basic bm9rZXk6d3Jvbmc="),
    )
    .await;
    assert!(status.contains("407"), "status={status}");

    srv.stop().await;
}

#[tokio::test]
async fn block_unmatched_http_and_connect() {
    let srv = ProxyServer::new(
        new_test_ca(),
        vec![ProxyRule {
            hosts: vec!["allowed.example.com".into()],
            headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
            secrets: vec!["TOKEN".into()],
            ..Default::default()
        }],
        make_secrets(&[("TOKEN", "sk-123")]),
        None,
    )
    .with_block_unmatched(true);
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let raw = format!(
        "GET http://127.0.0.1:9999/ HTTP/1.1\r\nHost: 127.0.0.1:9999\r\nProxy-Authorization: {}\r\nConnection: close\r\n\r\n",
        srv.basic_auth_header()
    );
    let resp = send_raw_http_via_proxy(proxy_addr, &raw).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "resp={resp}");

    let (_, status) = connect_tunnel(
        proxy_addr,
        "evil.example.com:443",
        Some(&srv.basic_auth_header()),
    )
    .await;
    assert!(status.contains("403"), "status={status}");

    srv.stop().await;
}

#[tokio::test]
async fn https_connect_mitm_injects_secrets_and_audits() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok-tls",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();

    let mut srv = ProxyServer::new(
        ca,
        rules,
        make_secrets(&[("KEY", "secret-value")]),
        Some(audit_fn),
    );
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"), "status={status}");

    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls_stream = tls_client
        .connect(server_name, reader.into_inner())
        .await
        .unwrap();

    let inner_req = format!("GET /test HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(inner_req.as_bytes()).await.unwrap();
    let mut resp_buf = Vec::new();
    tls_stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "resp={resp_str}");
    assert!(resp_str.ends_with("ok-tls"), "resp={resp_str}");
    assert!(reached.load(Ordering::SeqCst));

    {
        let hdrs = headers.lock().unwrap();
        assert!(
            hdrs.iter()
                .any(|(k, v)| k == "x-api-key" && v == "secret-value"),
            "headers={hdrs:?}"
        );

        let entries = audits.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].op, "proxy:https");
        assert_eq!(entries[0].secrets, "KEY");
        assert!(entries[0].ok);
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn https_rule_limited_to_methods_and_paths() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok-tls",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        methods: vec!["GET".into()],
        paths: vec!["/v1/models/**".into()],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();
    let mut srv = ProxyServer::new(
        ca,
        rules,
        make_secrets(&[("KEY", "secret-value")]),
        Some(audit_fn),
    );
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();
    let target = upstream.addr.to_string();

    let send = async |request_line: &str, extra_header: &str| {
        let (reader, status) =
            connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
        assert!(status.contains("200"), "status={status}");
        let mut tls = tls_client
            .connect(
                ServerName::try_from("127.0.0.1").unwrap(),
                reader.into_inner(),
            )
            .await
            .unwrap();
        let raw = format!(
            "{request_line} HTTP/1.1\r\nHost: {target}\r\n{extra_header}Connection: close\r\n\r\n"
        );
        tls.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    };

    let resp = send("GET /v1/models/gpt?expand=/v1/admin", "").await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(
        headers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "x-api-key" && v == "secret-value")
    );

    reached.store(false, Ordering::SeqCst);
    headers.lock().unwrap().clear();
    for (request_line, extra_header) in [
        ("POST /v1/models/gpt", ""),
        ("GET /v1/admin", ""),
        ("GET /v1/admin?next=/v1/models/gpt", ""),
        ("GET /V1/Models/gpt", ""),
        ("GET /v1/models/../admin", ""),
        ("GET /v1/models/%2e%2e/admin", ""),
        ("GET /v1/models/..%2fadmin", ""),
        ("GET /v1/models//admin", ""),
        ("GET //v1/models/gpt", ""),
        ("GET /v1/models/gpt", "X-HTTP-Method-Override: DELETE\r\n"),
    ] {
        let resp = send(request_line, extra_header).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "{request_line}: resp={resp}"
        );
        assert!(!resp.contains("secret-value"), "resp={resp}");
    }
    assert!(!reached.load(Ordering::SeqCst));
    assert!(headers.lock().unwrap().is_empty());

    {
        let entries = audits.lock().unwrap();
        assert_eq!(entries.len(), 11);
        assert_eq!(entries[0].op, "proxy:https");
        assert!(entries[0].ok);
        for entry in &entries[1..] {
            assert_eq!(entry.op, "proxy:https:blocked");
            assert!(!entry.ok);
            assert_eq!(entry.secrets, "");
        }
        assert_eq!(
            entries[1].err_msg,
            "no proxy rule allows POST \"/v1/models/gpt\" on this host"
        );
        assert!(!entries[3].err_msg.contains("next="), "{:?}", entries[3]);
        assert!(entries[10].err_msg.contains("method override"));
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn reload_applies_to_open_connections_without_dropping_them() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::new(AtomicBool::new(false)),
        "ok-tls",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let mut srv = ProxyServer::new(ca, rules.clone(), make_secrets(&[("KEY", "old")]), None);
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();
    let target = upstream.addr.to_string();

    // One tunnel, kept open across both reloads.
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"), "status={status}");
    let mut tls = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();

    // Sends a request on the open tunnel and returns the key the upstream saw.
    let mut sent_key = async || {
        headers.lock().unwrap().clear();
        let raw = format!("GET /test HTTP/1.1\r\nHost: {target}\r\n\r\n");
        tls.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        while !resp.ends_with(b"ok-tls") {
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            assert!(n > 0, "the proxy closed the connection");
            resp.extend_from_slice(&buf[..n]);
        }
        let seen = headers.lock().unwrap();
        seen.iter()
            .find(|(k, _)| k == "x-api-key")
            .map(|(_, v)| v.clone())
    };

    assert_eq!(sent_key().await.as_deref(), Some("old"));

    // A changed secret is used by the next request.
    srv.reload(None, rules, make_secrets(&[("KEY", "new")]));
    assert_eq!(sent_key().await.as_deref(), Some("new"));

    // A removed rule stops injecting at once, also on the open connection.
    srv.reload(None, Vec::new(), BTreeMap::new());
    assert_eq!(sent_key().await, None);
    assert!(srv.secrets_cleared());

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn reload_with_another_ca_signs_new_connections_with_it() {
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![9],
        ..Default::default()
    }];
    let srv = ProxyServer::new(
        new_test_ca(),
        rules.clone(),
        make_secrets(&[("KEY", "v")]),
        None,
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let new_ca = new_test_ca();
    let trusts_new_ca = tls_client_for_ca(&new_ca);
    let handshake = async || {
        let (reader, status) =
            connect_tunnel(proxy_addr, "127.0.0.1:9", Some(&srv.basic_auth_header())).await;
        assert!(status.contains("200"), "status={status}");
        trusts_new_ca
            .connect(
                ServerName::try_from("127.0.0.1").unwrap(),
                reader.into_inner(),
            )
            .await
    };

    assert!(handshake().await.is_err(), "signed by the first CA");
    srv.reload(Some(new_ca), rules, make_secrets(&[("KEY", "v")]));
    assert!(handshake().await.is_ok(), "signed by the new CA");

    srv.stop().await;
}

#[tokio::test]
async fn https_connect_no_inject_on_unlisted_port() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok-unlisted",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    // Rule has empty ports -> only covers 443.
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ..Default::default()
    }];
    let mut srv = ProxyServer::new(ca, rules, make_secrets(&[("KEY", "secret-value")]), None);
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();
    let inner_req = format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(inner_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).contains("200"));

    {
        let hdrs = headers.lock().unwrap();
        assert!(!hdrs.iter().any(|(k, _)| k == "x-api-key"));
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn https_connect_header_resolve_error_returns_502() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "should-not-reach",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("Authorization".into(), "Bearer $MISSING_SECRET".into())]),
        secrets: vec!["MISSING_SECRET".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();
    let mut srv = ProxyServer::new(ca, rules, BTreeMap::new(), Some(audit_fn));
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();
    let inner_req = format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(inner_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 502"), "resp={resp}");
    assert!(!reached.load(Ordering::SeqCst));

    {
        let entries = audits.lock().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].op, "proxy:https");
        assert!(!entries[0].ok);
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn https_connect_rejects_inner_host_mismatch_421() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();
    let mut srv = ProxyServer::new(
        ca,
        rules,
        make_secrets(&[("KEY", "secret")]),
        Some(audit_fn),
    );
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();
    tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: api.attacker.com\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 421"), "resp={resp}");
    assert!(!reached.load(Ordering::SeqCst));

    {
        let entries = audits.lock().unwrap();
        assert_eq!(entries[0].op, "proxy:https:blocked");
        assert!(!entries[0].ok);
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn https_connect_rejects_duplicate_host_headers() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();
    let mut srv = ProxyServer::new(
        ca,
        rules,
        make_secrets(&[("KEY", "secret")]),
        Some(audit_fn),
    );
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();
    let raw = format!("GET / HTTP/1.1\r\nHost: {target}\r\nHost: evil.com\r\n\r\n");
    tls_stream.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");
    assert!(!reached.load(Ordering::SeqCst));

    let _ = upstream.shutdown.send(());
    srv.stop().await;

    let entries = audits.lock().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].op, "proxy:https:blocked");
    assert_eq!(entries[0].host, "127.0.0.1");
    assert!(!entries[0].ok);
    assert!(
        entries[0].err_msg.contains("multiple Host headers"),
        "err_msg={}",
        entries[0].err_msg
    );
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn https_connect_rejects_sni_mismatch() {
    let ca = new_test_ca();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    let tls_client = TlsConnector::from(Arc::new(cfg));

    let rules = vec![ProxyRule {
        hosts: vec!["api.example.com".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ..Default::default()
    }];
    let (audit_fn, audits) = record_audits();
    let srv = ProxyServer::new(
        ca,
        rules,
        make_secrets(&[("KEY", "secret")]),
        Some(audit_fn),
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let (reader, status) = connect_tunnel(
        proxy_addr,
        "api.example.com:443",
        Some(&srv.basic_auth_header()),
    )
    .await;
    assert!(status.contains("200"));

    // Accept the server's api.example.com cert during handshake with mismatched SNI ("evil.example.com")
    // so the server's post-handshake SNI enforcement executes and closes the tunnel.
    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("evil.example.com").unwrap(),
            reader.into_inner(),
        )
        .await
        .expect("TLS handshake should succeed with custom verifier");

    let write_res = tls_stream
        .write_all(b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n")
        .await;
    if write_res.is_ok() {
        let mut buf = Vec::new();
        let read_res = tls_stream.read_to_end(&mut buf).await;
        assert!(
            read_res.is_err() || buf.is_empty(),
            "expected closed/errored tunnel on SNI mismatch, got {:?}",
            String::from_utf8_lossy(&buf)
        );
    }

    srv.stop().await;
    let entries = audits.lock().unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.op == "proxy:https:blocked" && e.host == "api.example.com" && !e.ok),
        "expected proxy:https:blocked audit for api.example.com, got {entries:?}"
    );
}

#[tokio::test]
async fn https_connect_tunnels_host_without_rule() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "direct",
    )
    .await;

    let (audit_fn, audits) = record_audits();
    let rules = vec![ProxyRule {
        hosts: vec!["api.example.com".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ..Default::default()
    }];
    let srv = ProxyServer::new(
        new_test_ca(),
        rules,
        make_secrets(&[("KEY", "secret-value")]),
        Some(audit_fn),
    );
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"), "status={status}");

    // Client trusts ONLY the upstream cert (NOT the proxy CA!) -> proves passthrough tunnel.
    let mut roots = RootCertStore::empty();
    roots.add(upstream.cert_der.clone()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls_client = TlsConnector::from(Arc::new(cfg));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();
    let req = format!("GET / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.ends_with("direct"), "resp={resp}");
    assert!(reached.load(Ordering::SeqCst));
    assert!(
        !headers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| k == "x-api-key")
    );

    {
        let entries = audits.lock().unwrap();
        assert_eq!(entries[0].op, "proxy:https:tunnel");
        assert!(entries[0].ok);
    }

    let _ = upstream.shutdown.send(());
    srv.stop().await;
}

#[tokio::test]
async fn stop_closes_listener_immediately() {
    let ca = new_test_ca();
    let srv_ca_pem = ca.cert_pem().to_vec();
    let _ = srv_ca_pem;
    for _ in 0..50 {
        let dir = TempDir::new().unwrap();
        let ca = load_or_create_ca(
            dir.path(),
            &MemKeys(Mutex::new(None)),
            &["example.com".into()],
        )
        .unwrap();
        let srv = ProxyServer::new(ca, vec![], BTreeMap::new(), None);
        let addr = srv.start("127.0.0.1:0").await.unwrap();
        srv.stop().await;
        // Windows retries a refused loopback connect for about 2s, so bound the
        // wait. A listener that was still open would accept well within it.
        let conn = tokio::time::timeout(Duration::from_millis(200), TcpStream::connect(addr)).await;
        assert!(!matches!(conn, Ok(Ok(_))));
    }
}

#[tokio::test]
async fn stop_with_silent_connect_client_and_open_tunnel() {
    // 1. Silent CONNECT MITM client
    {
        let rules = vec![ProxyRule {
            hosts: vec!["example.com".into()],
            headers: BTreeMap::from([("X".into(), "$K".into())]),
            secrets: vec!["K".into()],
            ..Default::default()
        }];
        let srv = ProxyServer::new(new_test_ca(), rules, make_secrets(&[("K", "v")]), None);
        let addr = srv.start("127.0.0.1:0").await.unwrap();
        let (_reader, status) =
            connect_tunnel(addr, "example.com:443", Some(&srv.basic_auth_header())).await;
        assert!(status.contains("200"));

        tokio::time::timeout(Duration::from_secs(3), srv.stop())
            .await
            .expect("stop hung on silent CONNECT client");
    }

    // 2. Open passthrough tunnel
    {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ln_addr = ln.local_addr().unwrap();
        let _accept = tokio::spawn(async move {
            let Ok((conn, _)) = ln.accept().await else {
                return;
            };
            std::mem::forget(conn);
        });

        let srv = ProxyServer::new(new_test_ca(), vec![], BTreeMap::new(), None);
        let addr = srv.start("127.0.0.1:0").await.unwrap();
        let (_reader, status) =
            connect_tunnel(addr, &ln_addr.to_string(), Some(&srv.basic_auth_header())).await;
        assert!(status.contains("200"));

        tokio::time::timeout(Duration::from_secs(3), srv.stop())
            .await
            .expect("stop hung on open tunnel");
    }
}

struct BlockingTransport {
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

#[async_trait]
impl UpstreamTransport for BlockingTransport {
    async fn send(&self, _req: Request<BoxBody>) -> Result<Response<BoxBody>, BoxError> {
        self.arrived.notify_one();
        self.release.notified().await;
        Ok(Response::new(
            Empty::<Bytes>::new().map_err(|n| match n {}).boxed(),
        ))
    }
}

#[tokio::test]
async fn stop_aborts_slow_upstream() {
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut srv = ProxyServer::new(new_test_ca(), vec![], BTreeMap::new(), None);
    srv.set_transport(Arc::new(BlockingTransport {
        arrived: Arc::clone(&arrived),
        release: Arc::clone(&release),
    }));
    let addr = srv.start("127.0.0.1:0").await.unwrap();
    let auth = srv.basic_auth_header();

    let client_task = tokio::spawn(async move {
        let raw = format!(
            "GET http://example.com/slow HTTP/1.1\r\nHost: example.com\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let _ = send_raw_http_via_proxy(addr, &raw).await;
    });

    tokio::time::timeout(Duration::from_secs(3), arrived.notified())
        .await
        .expect("request never reached upstream");

    tokio::time::timeout(Duration::from_secs(3), srv.stop())
        .await
        .expect("stop hung on slow upstream");
    release.notify_waiters();
    let _ = client_task.await;
}

#[tokio::test]
async fn stop_drains_inflight_connect_and_clears_secrets() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));
    let upstream = start_tls_upstream(
        vec!["127.0.0.1".into()],
        Arc::clone(&headers),
        Arc::clone(&reached),
        "ok",
    )
    .await;

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["127.0.0.1".into()],
        headers: BTreeMap::from([("X-Api-Key".into(), "$KEY".into())]),
        secrets: vec!["KEY".into()],
        ports: vec![i32::from(upstream.addr.port())],
        ..Default::default()
    }];
    let mut srv = ProxyServer::new(ca, rules, make_secrets(&[("KEY", "secret")]), None);
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(
        upstream.cert_der.clone(),
    )));
    let proxy_addr = srv.start("127.0.0.1:0").await.unwrap();

    let target = upstream.addr.to_string();
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"));

    let mut tls_stream = tls_client
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            reader.into_inner(),
        )
        .await
        .unwrap();

    // Send a keep-alive request so the tunnel remains open and idle in the proxy.
    let req = format!("GET / HTTP/1.1\r\nHost: {target}\r\n\r\n");
    tls_stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 512];
    let n = tokio::io::AsyncReadExt::read(&mut tls_stream, &mut resp_buf)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&resp_buf[..n]).contains("200"));
    assert!(srv.inflight_count() > 0);
    assert!(!srv.secrets_cleared());

    tokio::time::timeout(Duration::from_secs(3), srv.stop())
        .await
        .expect("stop hung on idle MITM tunnel");

    assert_eq!(srv.inflight_count(), 0);
    assert!(srv.secrets_cleared());

    let _ = upstream.shutdown.send(());
}

#[tokio::test]
async fn https_connect_ipv6_bracketed_host_mitm() {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let reached = Arc::new(AtomicBool::new(false));

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec!["::1".to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let headers_srv = Arc::clone(&headers);
    let reached_srv = Arc::clone(&reached);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { continue };
                    let acceptor = acceptor.clone();
                    let h = Arc::clone(&headers_srv);
                    let r = Arc::clone(&reached_srv);
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else { return };
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let h = Arc::clone(&h);
                            let r = Arc::clone(&r);
                            async move {
                                r.store(true, Ordering::SeqCst);
                                let mut lock = h.lock().unwrap();
                                for (k, v) in req.headers() {
                                    lock.push((k.as_str().to_string(), v.to_str().unwrap_or("").to_string()));
                                }
                                Ok::<_, std::convert::Infallible>(Response::new(full_body("ok-v6")))
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
                    });
                }
            }
        }
    });

    let ca = new_test_ca();
    let tls_client = tls_client_for_ca(&ca);
    let rules = vec![ProxyRule {
        hosts: vec!["::1".into()],
        headers: BTreeMap::from([("X-V6-Secret".into(), "$V6KEY".into())]),
        secrets: vec!["V6KEY".into()],
        ports: vec![i32::from(up_addr.port())],
        ..Default::default()
    }];
    let mut srv = ProxyServer::new(ca, rules, make_secrets(&[("V6KEY", "v6-val")]), None);
    srv.set_transport(Arc::new(CustomRootHttpsTransport::new(cert_der)));
    let proxy_addr = srv.start("[::1]:0").await.unwrap();

    let target = format!("[::1]:{}", up_addr.port());
    let (reader, status) =
        connect_tunnel(proxy_addr, &target, Some(&srv.basic_auth_header())).await;
    assert!(status.contains("200"), "status={status}");

    let mut tls_stream = tls_client
        .connect(ServerName::try_from("::1").unwrap(), reader.into_inner())
        .await
        .unwrap();
    let req = format!("GET /v6 HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    tls_stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(resp.ends_with("ok-v6"), "resp={resp}");
    assert!(reached.load(Ordering::SeqCst));
    assert!(
        headers
            .lock()
            .unwrap()
            .iter()
            .any(|(k, v)| k == "x-v6-secret" && v == "v6-val")
    );

    let _ = tx.send(());
    srv.stop().await;
}
