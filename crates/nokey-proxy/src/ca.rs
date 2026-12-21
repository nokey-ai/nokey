use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use nokey_core::filelock::FileLockGuard;
use nokey_core::sensitive::Zeroizing;
use p256::elliptic_curve::Generate as _;
use p256::{NistP256, SecretKey};
use pkcs8::{AssociatedOid, DecodePrivateKey, EncodePrivateKey};
use rand::TryRng as _;
use rand::rngs::SysRng;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, SanType, SerialNumber, string,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sec1::LineEnding;
use x509_parser::asn1_rs::Tag;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::ProxyError;

/// Keyring entry name holding the proxy CA's private key PEM.
pub const PROXY_CA_KEY: &str = "__nokey_proxy_ca_key__";

/// Common Name of the local proxy CA certificate.
pub const CA_COMMON_NAME: &str = "nokey local proxy CA";

/// Sentinel DNS name placed in PermittedDNSDomains when proxy rules list only IPs.
pub const NO_DNS_NAME: &str = "nokey.invalid";

/// Lifetime of a newly generated local proxy CA (90 days).
pub const CA_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);

/// Renewal threshold before CA expiry (7 days).
pub const CA_RENEW_BEFORE: Duration = Duration::from_secs(7 * 24 * 3600);

const LEAF_LIFETIME: Duration = Duration::from_secs(24 * 3600);
const CLOCK_SKEW_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Backing store for the proxy CA private key (kept in the OS keyring, never on disk).
pub trait CaKeyStore: Send + Sync {
    /// Returns the stored CA private key PEM, or `Ok(None)` if not present.
    fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError>;

    /// Persists the CA private key PEM in the store.
    fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError>;
}

/// Canonical single-host CIDR representation used for CA name constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpNet {
    V4 { addr: [u8; 4], prefix: u8 },
    V6 { addr: [u8; 16], prefix: u8 },
}

impl IpNet {
    /// Constructs a host CIDR (`/32` for IPv4, `/128` for IPv6), normalizing
    /// IPv4-mapped IPv6 addresses to IPv4.
    #[must_use]
    pub fn host(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4 {
                addr: v4.octets(),
                prefix: 32,
            },
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    Self::V4 {
                        addr: v4.octets(),
                        prefix: 32,
                    }
                } else {
                    Self::V6 {
                        addr: v6.octets(),
                        prefix: 128,
                    }
                }
            }
        }
    }

    /// Returns the base IP address of this CIDR.
    #[must_use]
    pub fn addr(&self) -> IpAddr {
        match self {
            Self::V4 { addr, .. } => IpAddr::V4(Ipv4Addr::from(*addr)),
            Self::V6 { addr, .. } => IpAddr::V6(Ipv6Addr::from(*addr)),
        }
    }

    fn to_rcgen_cidr(self) -> CidrSubnet {
        match self {
            Self::V4 { addr, prefix } => CidrSubnet::from_v4_prefix(addr, prefix),
            Self::V6 { addr, prefix } => CidrSubnet::from_v6_prefix(addr, prefix),
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{}/{prefix}", Ipv4Addr::from(*addr)),
            Self::V6 { addr, prefix } => write!(f, "{}/{prefix}", Ipv6Addr::from(*addr)),
        }
    }
}

/// An in-memory leaf certificate and private key signed by [`ProxyCa`].
#[derive(Debug)]
pub struct LeafCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: Zeroizing<Vec<u8>>,
    pub not_after: SystemTime,
}

impl LeafCert {
    /// Clones the certificate and private key for `rustls`.
    #[must_use]
    pub fn private_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.as_slice().to_vec()))
    }
}

/// Local proxy CA certificate and key used to sign per-host MITM leaf certificates.
#[derive(Debug)]
pub struct ProxyCa {
    cert_der: Vec<u8>,
    cert_pem: Vec<u8>,
    not_after: SystemTime,
    issuer: Issuer<'static, KeyPair>,
}

impl ProxyCa {
    /// Returns the DER-encoded CA certificate.
    #[must_use]
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Returns the PEM-encoded CA certificate.
    #[must_use]
    pub fn cert_pem(&self) -> &[u8] {
        &self.cert_pem
    }

    /// Returns the CA's `NotAfter` timestamp.
    #[must_use]
    pub fn not_after(&self) -> SystemTime {
        self.not_after
    }

    /// Returns the CA's expiry formatted as `YYYY-MM-DD` (UTC).
    #[must_use]
    pub fn not_after_date(&self) -> String {
        format_utc_date(self.not_after)
    }

    /// Generates a short-lived (24h) ECDSA P-256 leaf certificate for `host`
    /// signed by this CA. Never persisted to disk.
    pub fn generate_host_cert(&self, host: &str) -> Result<LeafCert, ProxyError> {
        self.generate_host_cert_at(host, SystemTime::now())
    }

    /// Testable variant of [`Self::generate_host_cert`] using an explicit timestamp.
    pub fn generate_host_cert_at(
        &self,
        host: &str,
        now: SystemTime,
    ) -> Result<LeafCert, ProxyError> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| ProxyError::Ca(format!("failed to generate host key: {e}")))?;

        let not_before = now.checked_sub(CLOCK_SKEW_MARGIN).unwrap_or(UNIX_EPOCH);
        let not_after = now + LEAF_LIFETIME;

        let mut params = CertificateParams::default();
        params.serial_number = Some(random_positive_serial());
        apply_validity(&mut params, not_before, not_after);
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, host.to_string());
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let dns = host
                .to_string()
                .try_into()
                .map_err(|e| ProxyError::Ca(format!("invalid host DNS name {host:?}: {e}")))?;
            params.subject_alt_names = vec![SanType::DnsName(dns)];
        }

        let cert = params
            .signed_by(&key_pair, &self.issuer)
            .map_err(|e| ProxyError::Ca(format!("failed to sign host cert: {e}")))?;

        Ok(LeafCert {
            cert_der: cert.der().clone(),
            key_der: Zeroizing::new(key_pair.serialize_der()),
            not_after,
        })
    }
}

/// Converts proxy rule host patterns into the DNS and IP name constraints a CA
/// may sign for.
pub fn name_constraints(hosts: &[String]) -> Result<(Vec<String>, Vec<IpNet>), ProxyError> {
    if hosts.is_empty() {
        return Err(ProxyError::Ca(
            "the proxy CA is limited to the hosts of the proxy rules, and there are none"
                .to_string(),
        ));
    }

    let mut dns = Vec::new();
    let mut ips = Vec::new();

    for host in hosts {
        let name = host.trim().to_ascii_lowercase();
        let wildcard = name.rfind(['*', '?', '[', ']', '\\']);
        if let Some(idx) = wildcard {
            let fixed = &name[idx + 1..];
            let Some(dot) = fixed.find('.') else {
                return Err(ProxyError::Ca(format!(
                    "proxy rule host {host:?} does not end in a fixed domain, so the proxy CA can't be limited to it; end the pattern with one (\"*.example.com\") or list the hosts"
                )));
            };
            if dot == fixed.len() - 1 || fixed.ends_with('.') || fixed[dot..].contains("..") {
                return Err(ProxyError::Ca(format!(
                    "proxy rule host {host:?} does not end in a fixed domain, so the proxy CA can't be limited to it; end the pattern with one (\"*.example.com\") or list the hosts"
                )));
            }
            dns.push(fixed[dot..].to_string());
        } else if let Ok(ip) = name.parse::<IpAddr>() {
            ips.push(IpNet::host(ip));
        } else {
            dns.push(name);
        }
    }

    dns.sort();
    dns.dedup();
    ips.sort_by_cached_key(ToString::to_string);
    ips.dedup();

    Ok((dns, ips))
}

/// Returns the CA for a proxy serving `hosts`, loading `<config_dir>/ca/ca-cert.pem`
/// and `keys.ca_key()` or creating/replacing the CA when missing or unfit.
pub fn load_or_create_ca(
    config_dir: &Path,
    keys: &dyn CaKeyStore,
    hosts: &[String],
) -> Result<ProxyCa, ProxyError> {
    load_or_create_ca_at(config_dir, keys, hosts, SystemTime::now())
}

/// Deterministic/testable variant of [`load_or_create_ca`] accepting `now`.
pub fn load_or_create_ca_at(
    config_dir: &Path,
    keys: &dyn CaKeyStore,
    hosts: &[String],
    now: SystemTime,
) -> Result<ProxyCa, ProxyError> {
    let (dns, ips) = name_constraints(hosts)?;

    let ca_dir = config_dir.join("ca");
    let cert_path = ca_dir.join("ca-cert.pem");
    let legacy_key_path = ca_dir.join("ca-key.pem");

    fs::create_dir_all(&ca_dir)
        .map_err(|e| ProxyError::Ca(format!("failed to create CA directory: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ca_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| ProxyError::Ca(format!("failed to set CA directory permissions: {e}")))?;
    }

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(ca_dir.join("ca.lock"))
        .map_err(|e| ProxyError::Ca(format!("failed to open CA lock: {e}")))?;
    let _lock = FileLockGuard::acquire_exclusive(lock_file)
        .map_err(|e| ProxyError::Ca(format!("failed to lock CA directory: {e}")))?;

    let (existing, replaced) = load_ca(&cert_path, &legacy_key_path, keys, &dns, &ips, now)?;
    if let Some(ca) = existing {
        return Ok(ca);
    }

    let (ca, key_pem) = generate_ca(&dns, &ips, now)?;

    // Key first: a crash before the cert is written leaves a key that
    // doesn't match the old cert, which the next run replaces again.
    keys.set_ca_key(key_pem.as_str())
        .map_err(|e| ProxyError::KeyStore(format!("failed to store CA key in the keyring: {e}")))?;
    write_file_atomic(&cert_path, ca.cert_pem())
        .map_err(|e| ProxyError::Ca(format!("failed to write CA cert: {e}")))?;

    let mut legacy_removed = false;
    match fs::remove_file(&legacy_key_path) {
        Ok(()) => legacy_removed = true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ProxyError::Ca(format!(
                "failed to remove the old unencrypted CA key: {e}"
            )));
        }
    }

    if let Some(reason) = replaced {
        eprintln!(
            "nokey: made a new proxy CA because {reason}.\n  Anything that trusted the old certificate must trust the new one: {}",
            cert_path.display()
        );
    }
    if legacy_removed {
        eprintln!(
            "  The old CA could sign for any host and its key was an unencrypted file, readable by every program running as you.\n  If you added it to a system trust store, remove it there (it is named {CA_COMMON_NAME:?})."
        );
    }

    Ok(ca)
}

fn load_ca(
    cert_path: &Path,
    legacy_key_path: &Path,
    keys: &dyn CaKeyStore,
    dns: &[String],
    ips: &[IpNet],
    now: SystemTime,
) -> Result<(Option<ProxyCa>, Option<String>), ProxyError> {
    let cert_pem = match fs::read(cert_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(ProxyError::Ca(format!("failed to read CA cert: {e}"))),
    };

    let key_pem = keys.ca_key().map_err(|e| {
        ProxyError::KeyStore(format!("failed to read CA key from the keyring: {e}"))
    })?;
    let key_pem = key_pem.filter(|k| !k.is_empty());

    let legacy_exists = match fs::symlink_metadata(legacy_key_path) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(ProxyError::Ca(format!("failed to stat legacy CA key: {e}"))),
    };

    if legacy_exists {
        return Ok((
            None,
            Some("the old one kept its key in an unencrypted file".to_string()),
        ));
    }

    match (cert_pem, key_pem) {
        (None, None) => Ok((None, None)),
        (None, Some(_)) => Ok((None, Some("its certificate is missing".to_string()))),
        (Some(_), None) => Ok((None, Some("its key is not in the keyring".to_string()))),
        (Some(cert_pem), Some(key_pem)) => {
            let ca = match parse_ca(&cert_pem, key_pem.as_bytes()) {
                Ok(ca) => ca,
                Err(e) => {
                    return Ok((None, Some(format!("the stored one is unusable ({e})"))));
                }
            };
            if let Some(reason) = unfit(ca.cert_der(), dns, ips, now)? {
                return Ok((None, Some(reason)));
            }
            Ok((Some(ca), None))
        }
    }
}

/// Parses a PEM-encoded CA certificate and ECDSA P-256 private key (accepting
/// both SEC1 `BEGIN EC PRIVATE KEY` and PKCS#8 `BEGIN PRIVATE KEY`), verifying
/// `is_ca == true` and that the public key matches.
pub fn parse_ca(cert_pem: &[u8], key_pem: &[u8]) -> Result<ProxyCa, ProxyError> {
    let (_, pem_block) = parse_x509_pem(cert_pem)
        .map_err(|_| ProxyError::Ca("failed to decode CA cert PEM".to_string()))?;
    if pem_block.label != "CERTIFICATE" {
        return Err(ProxyError::Ca(format!(
            "unexpected CA cert PEM label {:?}",
            pem_block.label
        )));
    }
    let cert_der = pem_block.contents;
    let (_, x509) = X509Certificate::from_der(&cert_der)
        .map_err(|e| ProxyError::Ca(format!("failed to parse CA cert: {e}")))?;

    let key_str = std::str::from_utf8(key_pem)
        .map_err(|_| ProxyError::Ca("CA key PEM is not valid UTF-8".to_string()))?;
    let secret_key = parse_p256_secret_key_pem(key_str)?;

    let is_ca = x509
        .basic_constraints()
        .map_err(|e| ProxyError::Ca(format!("invalid CA basic constraints: {e}")))?
        .is_some_and(|ext| ext.value.ca);
    if !is_ca {
        return Err(ProxyError::Ca(
            "CA cert is not a CA certificate".to_string(),
        ));
    }

    // Verify public key matches private key (ECDSA P-256 uncompressed point).
    let expected_pub = secret_key.public_key().to_sec1_bytes();
    let cert_spki = x509.public_key();
    let ec_pub_oid = x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY;
    if cert_spki.algorithm.algorithm != ec_pub_oid
        || cert_spki.subject_public_key.data.as_ref() != expected_pub.as_ref()
    {
        return Err(ProxyError::Ca("CA key does not match CA cert".to_string()));
    }

    let pkcs8_der = Zeroizing::new(
        secret_key
            .to_pkcs8_der()
            .map_err(|e| ProxyError::Ca(format!("failed to convert CA key to PKCS#8: {e}")))?
            .as_bytes()
            .to_vec(),
    );
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8_der.as_slice()),
        &PKCS_ECDSA_P256_SHA256,
    )
    .map_err(|e| ProxyError::Ca(format!("failed to load CA signing key: {e}")))?;

    let issuer = build_issuer_from_x509(&x509, key_pair)?;
    let not_after = asn1_time_to_system_time(x509.validity().not_after.timestamp());

    Ok(ProxyCa {
        cert_der,
        cert_pem: cert_pem.to_vec(),
        not_after,
        issuer,
    })
}

fn parse_p256_secret_key_pem(key_str: &str) -> Result<SecretKey, ProxyError> {
    if key_str.contains("BEGIN EC PRIVATE KEY") {
        SecretKey::from_sec1_pem(key_str)
            .map_err(|e| ProxyError::Ca(format!("failed to parse CA SEC1 key: {e}")))
    } else if key_str.contains("BEGIN PRIVATE KEY") {
        SecretKey::from_pkcs8_pem(key_str)
            .map_err(|e| ProxyError::Ca(format!("failed to parse CA PKCS#8 key: {e}")))
    } else {
        // Fallback: try SEC1 then PKCS#8, else report decode error.
        SecretKey::from_sec1_pem(key_str)
            .or_else(|_| SecretKey::from_pkcs8_pem(key_str))
            .map_err(|_| ProxyError::Ca("failed to decode CA key PEM".to_string()))
    }
}

fn build_issuer_from_x509(
    x509: &X509Certificate<'_>,
    key_pair: KeyPair,
) -> Result<Issuer<'static, KeyPair>, ProxyError> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();

    for rdn in x509.subject().iter() {
        for attr in rdn.iter() {
            let oid_nums: Vec<u64> = attr
                .attr_type()
                .iter()
                .ok_or_else(|| ProxyError::Ca("invalid CA subject OID".to_string()))?
                .collect();
            let dn_type = DnType::from_oid(&oid_nums);
            let data = attr.attr_value().data;
            let dn_value = match attr.attr_value().header.tag() {
                Tag::BmpString => {
                    DnValue::BmpString(string::BmpString::from_utf16be(data.to_vec()).map_err(
                        |e| ProxyError::Ca(format!("invalid CA subject attribute: {e}")),
                    )?)
                }
                Tag::Ia5String => {
                    let s = attr.as_str().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?;
                    DnValue::Ia5String(s.try_into().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?)
                }
                Tag::PrintableString => {
                    let s = attr.as_str().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?;
                    DnValue::PrintableString(s.try_into().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?)
                }
                Tag::T61String => {
                    // x509-parser's `as_str` refuses T61String, so read the
                    // raw bytes, as rcgen's own parser does: UTF-8, and
                    // `TeletexString` then accepts printable ASCII only.
                    let s = std::str::from_utf8(data).map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?;
                    DnValue::TeletexString(s.try_into().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?)
                }
                Tag::UniversalString => DnValue::UniversalString(
                    string::UniversalString::from_utf32be(data.to_vec()).map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?,
                ),
                _ => {
                    let s = attr.as_str().map_err(|e| {
                        ProxyError::Ca(format!("invalid CA subject attribute: {e}"))
                    })?;
                    DnValue::Utf8String(s.to_string())
                }
            };
            dn.push(dn_type, dn_value);
        }
    }
    if dn.iter().next().is_none() {
        dn.push(DnType::CommonName, CA_COMMON_NAME);
    }
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    if let Some(ski) = x509
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(key_id) => Some(key_id.0.to_vec()),
            _ => None,
        })
    {
        params.key_identifier_method = KeyIdMethod::PreSpecified(ski);
    }

    Ok(Issuer::new(params, key_pair))
}

/// Checks whether a DER-encoded CA certificate is unfit for serving `dns` and `ips`
/// at `now`. Returns `Ok(Some(reason))` if it must be replaced, or `Ok(None)` if valid.
pub fn unfit(
    cert_der: &[u8],
    dns: &[String],
    ips: &[IpNet],
    now: SystemTime,
) -> Result<Option<String>, ProxyError> {
    let (_, x509) = X509Certificate::from_der(cert_der)
        .map_err(|e| ProxyError::Ca(format!("failed to parse CA cert: {e}")))?;

    let nc_ext = match x509.name_constraints() {
        Ok(ext) => ext,
        Err(e) => {
            return Ok(Some(format!("the stored one is unusable ({e})")));
        }
    };

    let Some(nc_ext) = nc_ext else {
        return Ok(Some("the old one could sign for any host".to_string()));
    };

    let permitted_dns: Vec<&str> = nc_ext
        .value
        .permitted_subtrees
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|sub| match &sub.base {
            GeneralName::DNSName(name) => Some(*name),
            _ => None,
        })
        .collect();

    if !nc_ext.critical || permitted_dns.is_empty() {
        return Ok(Some("the old one could sign for any host".to_string()));
    }

    let not_after = asn1_time_to_system_time(x509.validity().not_after.timestamp());
    let renew_at = not_after.checked_sub(CA_RENEW_BEFORE).unwrap_or(UNIX_EPOCH);
    if now > renew_at {
        return Ok(Some(format!(
            "the old one expires on {}",
            format_utc_date(not_after)
        )));
    }

    for name in dns {
        if !permitted_dns
            .iter()
            .any(|permitted| dns_covers(permitted, name))
        {
            return Ok(Some(format!(
                "the old one does not cover the proxy rule host {name:?}"
            )));
        }
    }

    let permitted_ips: Vec<&[u8]> = nc_ext
        .value
        .permitted_subtrees
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|sub| match &sub.base {
            GeneralName::IPAddress(bytes) => Some(*bytes),
            _ => None,
        })
        .collect();

    for ip in ips {
        let addr = ip.addr();
        if !permitted_ips
            .iter()
            .any(|cidr_bytes| cidr_bytes_contain(cidr_bytes, addr))
        {
            return Ok(Some(format!(
                "the old one does not cover the proxy rule host {:?}",
                addr.to_string()
            )));
        }
    }

    Ok(None)
}

/// Reports whether the name constraint `permitted` allows `name`.
#[must_use]
pub fn dns_covers(permitted: &str, name: &str) -> bool {
    if permitted.starts_with('.') {
        name.ends_with(permitted)
    } else {
        name == permitted || name.ends_with(&format!(".{permitted}"))
    }
}

fn cidr_bytes_contain(cidr_bytes: &[u8], ip: IpAddr) -> bool {
    let ip_v4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };

    match (cidr_bytes.len(), ip, ip_v4) {
        (8, _, Some(v4)) => {
            let net = &cidr_bytes[..4];
            let mask = &cidr_bytes[4..];
            let octets = v4.octets();
            (0..4).all(|i| (net[i] & mask[i]) == (octets[i] & mask[i]))
        }
        (32, IpAddr::V6(v6), None) => {
            let net = &cidr_bytes[..16];
            let mask = &cidr_bytes[16..];
            let octets = v6.octets();
            (0..16).all(|i| (net[i] & mask[i]) == (octets[i] & mask[i]))
        }
        _ => false,
    }
}

fn generate_ca(
    dns: &[String],
    ips: &[IpNet],
    now: SystemTime,
) -> Result<(ProxyCa, Zeroizing<String>), ProxyError> {
    let secret_key = SecretKey::try_generate_from_rng(&mut SysRng)
        .map_err(|e| ProxyError::Ca(format!("failed to generate CA key: {e}")))?;
    let raw_bytes = Zeroizing::new(secret_key.to_bytes());
    let pub_bytes = secret_key.public_key().to_sec1_bytes();
    let ec_key = sec1::EcPrivateKey {
        private_key: raw_bytes.as_slice(),
        parameters: Some(sec1::EcParameters::NamedCurve(NistP256::OID)),
        public_key: Some(pub_bytes.as_ref()),
    };
    let secret_doc = sec1::der::SecretDocument::try_from(&ec_key)
        .map_err(|e| ProxyError::Ca(format!("failed to marshal CA key: {e}")))?;
    let sec1_pem = secret_doc
        .to_pem("EC PRIVATE KEY", LineEnding::LF)
        .map_err(|e| ProxyError::Ca(format!("failed to encode CA key PEM: {e}")))?;
    let pkcs8_der = Zeroizing::new(
        secret_key
            .to_pkcs8_der()
            .map_err(|e| ProxyError::Ca(format!("failed to encode CA key as PKCS#8: {e}")))?
            .as_bytes()
            .to_vec(),
    );
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8_der.as_slice()),
        &PKCS_ECDSA_P256_SHA256,
    )
    .map_err(|e| ProxyError::Ca(format!("failed to construct CA key pair: {e}")))?;

    let not_before = now.checked_sub(CLOCK_SKEW_MARGIN).unwrap_or(UNIX_EPOCH);
    let not_after = now + CA_LIFETIME;

    let mut params = CertificateParams::default();
    params.serial_number = Some(random_positive_serial());
    apply_validity(&mut params, not_before, not_after);
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, CA_COMMON_NAME);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let mut permitted_subtrees = Vec::new();
    if dns.is_empty() {
        permitted_subtrees.push(GeneralSubtree::DnsName(NO_DNS_NAME.to_string()));
    } else {
        for name in dns {
            permitted_subtrees.push(GeneralSubtree::DnsName(name.clone()));
        }
    }
    for ip in ips {
        permitted_subtrees.push(GeneralSubtree::IpAddress(ip.to_rcgen_cidr()));
    }

    let excluded_subtrees = if ips.is_empty() {
        vec![
            GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([0, 0, 0, 0], 0)),
            GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix([0; 16], 0)),
        ]
    } else {
        Vec::new()
    };

    params.name_constraints = Some(NameConstraints {
        permitted_subtrees,
        excluded_subtrees,
    });

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ProxyError::Ca(format!("failed to create CA cert: {e}")))?;
    let cert_der = cert.der().to_vec();
    let cert_pem = cert.pem().into_bytes();
    let issuer = Issuer::new(params, key_pair);

    let parsed_not_after = X509Certificate::from_der(&cert_der)
        .map(|(_, x)| asn1_time_to_system_time(x.validity().not_after.timestamp()))
        .unwrap_or(not_after);

    Ok((
        ProxyCa {
            cert_der,
            cert_pem,
            not_after: parsed_not_after,
            issuer,
        },
        sec1_pem,
    ))
}

fn random_positive_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    SysRng.try_fill_bytes(&mut bytes).expect("OS RNG failed");
    bytes[0] &= 0x7f;
    // Ensure non-zero serial.
    if bytes.iter().all(|&b| b == 0) {
        bytes[15] = 1;
    }
    SerialNumber::from_slice(&bytes)
}

fn apply_validity(params: &mut CertificateParams, not_before: SystemTime, not_after: SystemTime) {
    let base = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = match not_before.duration_since(UNIX_EPOCH) {
        Ok(d) => base + d,
        Err(e) => base - e.duration(),
    };
    params.not_after = match not_after.duration_since(UNIX_EPOCH) {
        Ok(d) => base + d,
        Err(e) => base - e.duration(),
    };
}

fn asn1_time_to_system_time(ts: i64) -> SystemTime {
    if ts >= 0 {
        UNIX_EPOCH + Duration::from_secs(ts as u64)
    } else {
        UNIX_EPOCH
            .checked_sub(Duration::from_secs(ts.unsigned_abs()))
            .unwrap_or(UNIX_EPOCH)
    }
}

fn format_utc_date(t: SystemTime) -> String {
    let dt: DateTime<Utc> = t.into();
    dt.format("%Y-%m-%d").to_string()
}

fn write_file_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let (mut file, tmp_path) = loop {
        let mut rand_bytes = [0u8; 8];
        SysRng
            .try_fill_bytes(&mut rand_bytes)
            .expect("OS RNG failed");
        let name = format!(".tmp-{:016x}", u64::from_le_bytes(rand_bytes));
        let candidate = dir.join(name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => break (f, candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::thread;

    use tempfile::TempDir;

    use super::*;

    #[derive(Default)]
    struct MemKeys {
        key: Mutex<Option<String>>,
        get_err: Mutex<Option<String>>,
    }

    impl MemKeys {
        fn new() -> Self {
            Self::default()
        }
    }

    impl CaKeyStore for MemKeys {
        fn ca_key(&self) -> Result<Option<Zeroizing<String>>, ProxyError> {
            if let Some(err) = self.get_err.lock().unwrap().as_ref() {
                return Err(ProxyError::KeyStore(err.clone()));
            }
            Ok(self.key.lock().unwrap().clone().map(Zeroizing::new))
        }

        fn set_ca_key(&self, key_pem: &str) -> Result<(), ProxyError> {
            *self.key.lock().unwrap() = Some(key_pem.to_string());
            Ok(())
        }
    }

    fn test_hosts() -> Vec<String> {
        vec![
            "127.0.0.1".into(),
            "localhost".into(),
            "example.com".into(),
            "*.example.com".into(),
        ]
    }

    #[test]
    fn test_load_or_create_ca_new_and_roundtrip() {
        let dir = TempDir::new().unwrap();
        let keys = MemKeys::new();

        let ca1 = load_or_create_ca(dir.path(), &keys, &test_hosts()).unwrap();
        assert!(!ca1.cert_der().is_empty());
        assert!(keys.key.lock().unwrap().is_some());
        assert!(
            keys.key
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains("BEGIN EC PRIVATE KEY")
        );

        let ca_dir = dir.path().join("ca");
        assert!(ca_dir.join("ca-cert.pem").exists());
        for entry in fs::read_dir(&ca_dir).unwrap() {
            let entry = entry.unwrap();
            let content = fs::read_to_string(entry.path()).unwrap_or_default();
            assert!(
                !content.contains("PRIVATE KEY"),
                "{} contains private key",
                entry.path().display()
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ca_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Fewer hosts are still covered, so the CA stays.
        let ca2 = load_or_create_ca(dir.path(), &keys, &["api.example.com".into()]).unwrap();
        assert_eq!(ca1.cert_der(), ca2.cert_der());
    }

    #[test]
    fn test_name_constraints_refuses_unbounded_patterns() {
        for hosts in [
            vec![],
            vec!["*".into()],
            vec!["api.*".into()],
            vec!["10.0.0.*".into()],
            vec!["*.com.".into()],
            vec!["api.example.com".into(), "*".into()],
        ] {
            let dir = TempDir::new().unwrap();
            assert!(
                load_or_create_ca(dir.path(), &MemKeys::new(), &hosts).is_err(),
                "expected error for {hosts:?}"
            );
        }
    }

    #[test]
    fn test_name_constraints_mapping() {
        let (dns, ips) = name_constraints(&[
            "API.Example.COM ".into(),
            "api-*.sub.example.org".into(),
            "*.sub.example.org".into(),
            "::ffff:127.0.0.1".into(),
            "::1".into(),
        ])
        .unwrap();
        assert_eq!(dns, vec![".sub.example.org", "api.example.com"]);
        assert_eq!(
            ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            vec!["127.0.0.1/32", "::1/128"]
        );
    }

    #[test]
    fn test_load_or_create_ca_replaces_unfit() {
        let now = SystemTime::now();

        // 1. Legacy ca-key.pem exists
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            fs::write(dir.path().join("ca/ca-key.pem"), "legacy").unwrap();
            let ca2 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
            assert!(!dir.path().join("ca/ca-key.pem").exists());
        }

        // 2. New rule host / IP
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            let ca2 =
                load_or_create_ca_at(dir.path(), &keys, &["api.other.test".into()], now).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
            let ca3 = load_or_create_ca_at(dir.path(), &keys, &["10.1.2.3".into()], now).unwrap();
            assert_ne!(ca2.cert_der(), ca3.cert_der());
        }

        // 3. Key gone from keyring
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            *keys.key.lock().unwrap() = None;
            let ca2 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
        }

        // 4. Cert gone
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            fs::remove_file(dir.path().join("ca/ca-cert.pem")).unwrap();
            let ca2 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
        }

        // 5. Key of another CA
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            let (_, other_key) = generate_ca(&["example.com".into()], &[], now).unwrap();
            *keys.key.lock().unwrap() = Some(other_key.to_string());
            let ca2 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
        }

        // 6. Near expiry (inside 7-day renewal window)
        {
            let dir = TempDir::new().unwrap();
            let keys = MemKeys::new();
            let ca1 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), now).unwrap();
            let near_expiry = now + (CA_LIFETIME - CA_RENEW_BEFORE + Duration::from_secs(3600));
            let ca2 = load_or_create_ca_at(dir.path(), &keys, &test_hosts(), near_expiry).unwrap();
            assert_ne!(ca1.cert_der(), ca2.cert_der());
        }
    }

    #[test]
    fn test_keyring_error_keeps_ca() {
        let dir = TempDir::new().unwrap();
        let keys = MemKeys::new();
        load_or_create_ca(dir.path(), &keys, &test_hosts()).unwrap();
        let before = fs::read(dir.path().join("ca/ca-cert.pem")).unwrap();

        *keys.get_err.lock().unwrap() = Some("keychain is locked".into());
        let err = load_or_create_ca(dir.path(), &keys, &test_hosts()).unwrap_err();
        assert!(err.to_string().contains("keychain is locked"));
        let after = fs::read(dir.path().join("ca/ca-cert.pem")).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn test_parse_ca_rejects_invalid_and_accepts_pkcs8() {
        let now = SystemTime::now();
        let (ca, sec1_pem) = generate_ca(&["example.com".into()], &[], now).unwrap();

        assert!(parse_ca(b"not-a-pem", sec1_pem.as_bytes()).is_err());
        assert!(parse_ca(ca.cert_pem(), b"not-a-pem").is_err());
        assert!(
            parse_ca(
                ca.cert_pem(),
                b"-----BEGIN EC PRIVATE KEY-----\nYWJj\n-----END EC PRIVATE KEY-----\n"
            )
            .is_err()
        );

        // PKCS#8 PEM format must also be accepted by parse_ca.
        let sk = SecretKey::from_sec1_pem(&sec1_pem).unwrap();
        let pkcs8_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let parsed = parse_ca(ca.cert_pem(), pkcs8_pem.as_bytes()).unwrap();
        assert_eq!(parsed.cert_der(), ca.cert_der());

        // Leaf cert (IsCa = NoCa) must be rejected.
        let leaf = ca.generate_host_cert("api.example.com").unwrap();
        let leaf_pem = pem_encode("CERTIFICATE", leaf.cert_der.as_ref());
        let leaf_sk = SecretKey::from_pkcs8_der(&leaf.key_der).unwrap();
        let leaf_key_pem = leaf_sk.to_sec1_pem(LineEnding::LF).unwrap();
        assert!(parse_ca(leaf_pem.as_bytes(), leaf_key_pem.as_bytes()).is_err());
    }

    fn pem_encode(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn test_concurrent_load_or_create_ca() {
        let dir = Arc::new(TempDir::new().unwrap());
        let keys = Arc::new(MemKeys::new());
        let hosts = test_hosts();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = Arc::clone(&dir);
            let k = Arc::clone(&keys);
            let h = hosts.clone();
            handles.push(thread::spawn(move || {
                load_or_create_ca(d.path(), k.as_ref(), &h)
                    .unwrap()
                    .cert_der()
                    .to_vec()
            }));
        }
        let certs: Vec<Vec<u8>> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for c in &certs[1..] {
            assert_eq!(c, &certs[0]);
        }
    }

    #[test]
    fn test_generate_host_cert_sans() {
        let ca = load_or_create_ca(
            TempDir::new().unwrap().path(),
            &MemKeys::new(),
            &test_hosts(),
        )
        .unwrap();

        let dns_leaf = ca.generate_host_cert("api.example.com").unwrap();
        let (_, x509_dns) = X509Certificate::from_der(&dns_leaf.cert_der).unwrap();
        let san_dns = x509_dns.subject_alternative_name().unwrap().unwrap();
        assert!(matches!(
            san_dns.value.general_names.as_slice(),
            [GeneralName::DNSName("api.example.com")]
        ));

        let ip_leaf = ca.generate_host_cert("127.0.0.1").unwrap();
        let (_, x509_ip) = X509Certificate::from_der(&ip_leaf.cert_der).unwrap();
        let san_ip = x509_ip.subject_alternative_name().unwrap().unwrap();
        assert!(matches!(
            san_ip.value.general_names.as_slice(),
            [GeneralName::IPAddress([127, 0, 0, 1])]
        ));
    }
}
