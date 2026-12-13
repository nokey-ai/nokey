use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nokey_core::sensitive::Zeroizing;
use nokey_proxy::{
    CaKeyStore, NO_DNS_NAME, ProxyError, load_or_create_ca_at, name_constraints, parse_ca, unfit,
};
use tempfile::TempDir;

struct MemKeys(Mutex<Option<String>>);

impl MemKeys {
    fn new(key: Option<String>) -> Self {
        Self(Mutex::new(key))
    }

    fn get(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
}

impl CaKeyStore for MemKeys {
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
        Ok(self.0.lock().unwrap().clone().map(Zeroizing::new))
    }

    fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError> {
        *self.0.lock().unwrap() = Some(key_pem.to_string());
        Ok(())
    }
}

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/compat/proxy_ca")
        .join(name)
}

/// Timestamp within the 90-day validity window of the golden Go-generated fixtures
/// (NotBefore: 2026-12-13, NotAfter: 2027-03-13).
fn fixture_now() -> SystemTime {
    // 2026-12-14T00:00:00Z = 1797206400 seconds since UNIX_EPOCH.
    UNIX_EPOCH + Duration::from_secs(1_797_206_400)
}

#[test]
fn golden_dns_only_loads_without_rotation() {
    let dir = fixture_dir("dns_only");
    let cert_pem = fs::read(dir.join("ca-cert.pem")).unwrap();
    let key_pem = fs::read_to_string(dir.join("ca-key.pem")).unwrap();
    let hosts = vec![
        "api.example.com".to_string(),
        "*.sub.example.org".to_string(),
    ];

    let (dns, ips) = name_constraints(&hosts).unwrap();
    assert_eq!(dns, vec![".sub.example.org", "api.example.com"]);
    assert!(ips.is_empty());

    let parsed = parse_ca(&cert_pem, key_pem.as_bytes()).unwrap();
    assert_eq!(
        unfit(parsed.cert_der(), &dns, &ips, fixture_now()).unwrap(),
        None
    );

    // Load via load_or_create_ca_at -> must NOT rotate cert or key.
    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("ca")).unwrap();
    fs::write(tmp.path().join("ca/ca-cert.pem"), &cert_pem).unwrap();
    let keys = MemKeys::new(Some(key_pem.clone()));

    let loaded = load_or_create_ca_at(tmp.path(), &keys, &hosts, fixture_now()).unwrap();
    assert_eq!(loaded.cert_der(), parsed.cert_der());
    assert_eq!(keys.get().as_deref(), Some(key_pem.as_str()));

    // Signing leaf cert for allowed host works.
    let leaf = loaded.generate_host_cert("api.example.com").unwrap();
    assert!(!leaf.cert_der.is_empty());

    // Uncovered host triggers unfit.
    assert!(
        unfit(
            parsed.cert_der(),
            &["evil.test".to_string()],
            &[],
            fixture_now()
        )
        .unwrap()
        .is_some()
    );
}

#[test]
fn golden_ip_only_loads_without_rotation() {
    let dir = fixture_dir("ip_only");
    let cert_pem = fs::read(dir.join("ca-cert.pem")).unwrap();
    let key_pem = fs::read_to_string(dir.join("ca-key.pem")).unwrap();
    let hosts = vec!["127.0.0.1".to_string(), "::1".to_string()];

    let (dns, ips) = name_constraints(&hosts).unwrap();
    assert!(dns.is_empty());
    assert_eq!(
        ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        vec!["127.0.0.1/32", "::1/128"]
    );

    let parsed = parse_ca(&cert_pem, key_pem.as_bytes()).unwrap();
    assert_eq!(
        unfit(parsed.cert_der(), &dns, &ips, fixture_now()).unwrap(),
        None
    );

    // Verify sentinel nokey.invalid DNS constraint is present so Go/Rust agree.
    assert_eq!(
        unfit(
            parsed.cert_der(),
            &[NO_DNS_NAME.to_string()],
            &ips,
            fixture_now()
        )
        .unwrap(),
        None
    );

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("ca")).unwrap();
    fs::write(tmp.path().join("ca/ca-cert.pem"), &cert_pem).unwrap();
    let keys = MemKeys::new(Some(key_pem.clone()));

    let loaded = load_or_create_ca_at(tmp.path(), &keys, &hosts, fixture_now()).unwrap();
    assert_eq!(loaded.cert_der(), parsed.cert_der());
    assert_eq!(keys.get().as_deref(), Some(key_pem.as_str()));

    let leaf = loaded.generate_host_cert("127.0.0.1").unwrap();
    assert!(!leaf.cert_der.is_empty());
}

#[test]
fn golden_mixed_loads_without_rotation() {
    let dir = fixture_dir("mixed");
    let cert_pem = fs::read(dir.join("ca-cert.pem")).unwrap();
    let key_pem = fs::read_to_string(dir.join("ca-key.pem")).unwrap();
    let hosts = vec!["api.example.com".to_string(), "127.0.0.1".to_string()];

    let (dns, ips) = name_constraints(&hosts).unwrap();
    assert_eq!(dns, vec!["api.example.com"]);
    assert_eq!(
        ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
        vec!["127.0.0.1/32"]
    );

    let parsed = parse_ca(&cert_pem, key_pem.as_bytes()).unwrap();
    assert_eq!(
        unfit(parsed.cert_der(), &dns, &ips, fixture_now()).unwrap(),
        None
    );

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("ca")).unwrap();
    fs::write(tmp.path().join("ca/ca-cert.pem"), &cert_pem).unwrap();
    let keys = MemKeys::new(Some(key_pem.clone()));

    let loaded = load_or_create_ca_at(tmp.path(), &keys, &hosts, fixture_now()).unwrap();
    assert_eq!(loaded.cert_der(), parsed.cert_der());
    assert_eq!(keys.get().as_deref(), Some(key_pem.as_str()));
}

#[test]
fn golden_unconstrained_legacy_is_rejected_and_replaced() {
    let dir = fixture_dir("unconstrained_legacy");
    let cert_pem = fs::read(dir.join("ca-cert.pem")).unwrap();
    let key_pem = fs::read_to_string(dir.join("ca-key.pem")).unwrap();

    let parsed = parse_ca(&cert_pem, key_pem.as_bytes()).unwrap();
    let reason = unfit(
        parsed.cert_der(),
        &["api.example.com".to_string()],
        &[],
        fixture_now(),
    )
    .unwrap();
    assert_eq!(
        reason.as_deref(),
        Some("the old one could sign for any host")
    );

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join("ca")).unwrap();
    fs::write(tmp.path().join("ca/ca-cert.pem"), &cert_pem).unwrap();
    let keys = MemKeys::new(Some(key_pem.clone()));

    let replaced = load_or_create_ca_at(
        tmp.path(),
        &keys,
        &["api.example.com".to_string()],
        fixture_now(),
    )
    .unwrap();
    assert_ne!(replaced.cert_der(), parsed.cert_der());
    assert_ne!(keys.get().as_deref(), Some(key_pem.as_str()));
}

#[test]
fn rust_generated_ca_key_includes_sec1_named_curve_for_go_interop() {
    let tmp = TempDir::new().unwrap();
    let keys = MemKeys::new(None);
    load_or_create_ca_at(
        tmp.path(),
        &keys,
        &["api.example.com".to_string()],
        fixture_now(),
    )
    .unwrap();

    let key_pem = keys.get().expect("CA key stored");
    let (label, der) = sec1::der::pem::decode_vec(key_pem.as_bytes()).unwrap();
    assert_eq!(label, "EC PRIVATE KEY");

    let ec_key = sec1::EcPrivateKey::try_from(der.as_slice()).unwrap();
    assert!(
        ec_key.parameters.is_some(),
        "SEC1 CA key must include [0] named curve OID (prime256v1) so Go crypto/x509.ParseECPrivateKey accepts it"
    );
}

#[tokio::test]
async fn golden_go_ca_signed_leaf_verifies_in_rustls_tls_handshake() {
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    for (fixture, hosts, leaf_host) in [
        (
            "dns_only",
            vec![
                "api.example.com".to_string(),
                "*.sub.example.org".to_string(),
            ],
            "api.example.com",
        ),
        (
            "ip_only",
            vec!["127.0.0.1".to_string(), "::1".to_string()],
            "127.0.0.1",
        ),
        (
            "mixed",
            vec!["api.example.com".to_string(), "127.0.0.1".to_string()],
            "api.example.com",
        ),
    ] {
        let dir = fixture_dir(fixture);
        let cert_pem = fs::read(dir.join("ca-cert.pem")).unwrap();
        let key_pem = fs::read_to_string(dir.join("ca-key.pem")).unwrap();

        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("ca")).unwrap();
        fs::write(tmp.path().join("ca/ca-cert.pem"), &cert_pem).unwrap();
        let keys = MemKeys::new(Some(key_pem));

        let ca = load_or_create_ca_at(tmp.path(), &keys, &hosts, fixture_now()).unwrap();
        let leaf = ca.generate_host_cert(leaf_host).unwrap();

        #[allow(deprecated)]
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.cert_der.clone()], leaf.private_key_der())
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(srv_cfg));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (stream, _) = ln.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            tls.write_all(b"ok").await.unwrap();
            let _ = tls.shutdown().await;
        });

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .unwrap();
        let cli_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(std::sync::Arc::new(cli_cfg));

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from(leaf_host.to_string()).unwrap(), stream)
            .await
            .unwrap_or_else(|e| {
                panic!("{fixture}: TLS handshake with Go-CA-signed leaf failed: {e}")
            });
        let mut buf = [0u8; 4];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ok");
        srv_task.await.unwrap();
    }
}
