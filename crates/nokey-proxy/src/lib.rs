//! MITM forward proxy and name-constrained local CA for `nokey`.

pub mod ca;
pub mod error;
mod response;
pub mod rules;
pub mod server;

pub use ca::{
    CA_COMMON_NAME, CA_LIFETIME, CA_RENEW_BEFORE, CaKeyStore, IpNet, LeafCert, NO_DNS_NAME,
    PROXY_CA_KEY, ProxyCa, dns_covers, load_or_create_ca, load_or_create_ca_at, name_constraints,
    parse_ca, unfit,
};
pub use error::ProxyError;
pub use rules::{
    canonical_path, collect_secret_names, match_rules, resolve_headers, resolve_template,
    rule_hosts, scope_rules,
};
pub use server::{
    AuditFn, BoxBody, BoxError, CONNECT_HANDSHAKE_TIMEOUT, CONNECT_IDLE_TIMEOUT,
    DefaultUpstreamTransport, HTTPS_PORT, LEAF_RENEW_BEFORE, MAX_CACHED_CERTS, PROXY_USER,
    ProxyServer, UpstreamTransport, empty_body, full_body, join_host_port, port_of,
    split_host_port, strip_port, validate_listen_addr, verify_loopback_addr,
};
