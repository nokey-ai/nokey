//! Connections from the broker to the hosts agents may use.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hyper::client::conn::http1::{SendRequest, handshake};
use hyper_util::rt::TokioIo;
use nokey_proxy::BoxBody;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The provider the rest of nokey uses.
#[allow(deprecated)]
pub(crate) fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Trusts the system's certificate authorities and Mozilla's.
pub(crate) fn default_tls() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    tls_with(roots)
}

pub(crate) fn tls_with(roots: RootCertStore) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// Connects to `host`. Aborts the connection when the returned guard is dropped.
pub(crate) async fn connect(
    tls: &Arc<ClientConfig>,
    host: &str,
    port: u16,
    allow_private: bool,
) -> Result<(SendRequest<BoxBody>, Conn), String> {
    let dial = async {
        let stream = dial(host, port, allow_private).await?;
        let _ = stream.set_nodelay(true);
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let stream = TlsConnector::from(Arc::clone(tls))
            .connect(name, stream)
            .await
            .map_err(|e| format!("TLS with {host} failed: {e}"))?;
        handshake(TokioIo::new(stream))
            .await
            .map_err(|e| format!("connecting to {host} failed: {e}"))
    };
    let (sender, conn) = tokio::time::timeout(CONNECT_TIMEOUT, dial)
        .await
        .map_err(|_| format!("connecting to {host} took too long"))??;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((sender, Conn(task)))
}

pub(crate) struct Conn(tokio::task::JoinHandle<()>);

impl Drop for Conn {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn dial(host: &str, port: u16, allow_private: bool) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("{host} can't be resolved: {e}"))?
        .collect();
    let mut last = format!("{host} has no address");
    for addr in addrs {
        if !allow_private && !is_public(addr.ip()) {
            last = format!("{host} is at a private address, which its grant does not allow");
            continue;
        }
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let peer = stream.peer_addr().map_err(|e| e.to_string())?.ip();
                if allow_private || is_public(peer) {
                    return Ok(stream);
                }
                last = format!("{host} is at a private address, which its grant does not allow");
            }
            Err(e) => last = format!("connecting to {host} failed: {e}"),
        }
    }
    Err(last)
}

/// Reports whether `ip` is on the public internet.
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19)))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let embedded = |hi: u16, lo: u16| {
        let [a, b] = hi.to_be_bytes();
        let [c, d] = lo.to_be_bytes();
        is_public_v4(Ipv4Addr::new(a, b, c, d))
    };
    match seg {
        // Well-known NAT64 and 6to4 addresses stand for the IPv4 one inside.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => embedded(hi, lo),
        [0x2002, hi, lo, ..] => embedded(hi, lo),
        [0, 0, 0, 0, 0, 0xffff, hi, lo] => embedded(hi, lo),
        // Teredo, ORCHID, benchmarking and documentation.
        [0x2001, 0..=0x1ff, ..] | [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => false,
        // Everything else assigned to the public internet is in 2000::/3.
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_count_as_public() {
        for ip in [
            "1.1.1.1",
            "140.82.112.3",
            "2606:4700:4700::1111",
            "64:ff9b::101:101",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::",
            "2001:db8::1",
            "2001::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn a_private_address_needs_the_grant_to_say_so() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let err = dial("localhost", port, false).await.unwrap_err();
        assert!(err.contains("private address"), "{err}");
        dial("localhost", port, true).await.unwrap();
    }
}
