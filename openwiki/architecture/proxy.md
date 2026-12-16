---
type: architecture
title: Secret-injecting proxy
description: The local HTTP/HTTPS forward proxy behind `nokey proxy start` and `nokey exec --isolate`. It decrypts HTTPS for hosts named in proxy rules (MITM), injects secret-bearing headers, enforces credential, SNI and Host checks, can block egress, and signs with a name-constrained local CA whose private key is stored in the keyring.
tags: [proxy, mitm, tls, ca, egress, policy]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-16T03:40:16.768Z
sources:
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-77ff8364f6101bc999f66d62
    resource: repo://crates/nokey-cli/src/commands/proxy.rs
  - id: openwiki-source-c43902835364c54ec179cde7
    resource: repo://crates/nokey-core/src/policy.rs
  - id: openwiki-source-73f3a907403b8d2b371f3921
    resource: repo://crates/nokey-proxy/src/ca.rs
  - id: openwiki-source-6e827af85ab2fb6f48252be0
    resource: repo://crates/nokey-proxy/src/rules.rs
  - id: openwiki-source-d055fe345723fcd334c228af
    resource: repo://crates/nokey-proxy/src/server.rs
generated: { by: "antigravity", at: "2026-12-14T04:57:08.761Z" }
---

# Secret-injecting proxy

The proxy lets a program call an API **without ever holding the secret**. The program sends its HTTPS requests through a local forward proxy (`crates/nokey-proxy`). For hosts named in `proxy:` rules of the approved `policies.yaml`, the proxy terminates TLS, injects headers resolved from keyring secrets, and forwards the request upstream.

The implementation spans:

- `crates/nokey-proxy` (`server.rs`, `ca.rs`, `rules.rs`): Hyper + Tokio-Rustls server, header template resolution, and local CA management;
- `crates/nokey-core/src/policy.rs`: `ProxyPolicy` / `ProxyRule` schema and `validate_proxy_rules`;
- `crates/nokey-cli/src/commands/proxy.rs` and `setup_isolation_proxy` in `crates/nokey-cli/src/commands/exec.rs`: CLI entrypoints and `--isolate` wiring.

## Rules (in `policies.yaml`)

```yaml
proxy:
  rules:
    - hosts: ["api.openai.com"]
      headers:
        Authorization: "Bearer $OPENAI_API_KEY"
      ports: [443]        # optional; default 443 only
```

`validate_proxy_rules` (`crates/nokey-core/src/policy.rs`) validates every rule on load:

- `hosts` and `headers` must be non-empty.
- At least one header value must reference a secret via `$SECRET_NAME` (`$$` escapes a literal `$`).
- Explicit `ports` must be in `1..=65535`.
- `approval: always` is rejected both globally and per rule because the proxy cannot prompt; only `never` or omitted is accepted.

Referenced secret names are populated into `rule.secrets`. `ProxyRule::allows_port` permits only port `443` when `ports` is empty, preventing injection into unrelated services on the same host. Rules are loaded only from the **approved** policy (`load_approved_policy`). See [Policy file](../security/policies.md).

## Starting it

**`nokey proxy start [--addr 127.0.0.1:0]`** (`crates/nokey-cli/src/commands/proxy.rs`):

1. Validates that `--addr` is a loopback address (`validate_listen_addr`) *before* opening the keyring so a rejected address never triggers a Touch ID prompt or loads secrets.
2. Loads the approved policy and fails if `proxy_rules()` is empty.
3. Loads or creates the local CA (`load_or_create_ca`) covering `rule_hosts(rules)`.
4. Prompts for human confirmation (`confirm_human`) naming all secrets collected by `collect_secret_names(rules)`.
5. Reads those secrets once into `Zeroizing<String>` entries, starts `ProxyServer`, prints the proxy URL (including its per-run Basic auth password), and serves until `SIGINT`/`SIGTERM`.

**`nokey exec --isolate`** (`crates/nokey-cli/src/commands/exec.rs`) starts `ProxyServer` on `127.0.0.1:0` with `set_block_unmatched(true)` on a dedicated thread and passes proxy and CA environment variables to the child:

- `http_proxy`, `https_proxy`, `HTTP_PROXY`, `HTTPS_PROXY`, `all_proxy`, `ALL_PROXY`;
- empty `no_proxy` and `NO_PROXY` so inherited bypass lists cannot skip the egress filter;
- `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, and `REQUESTS_CA_BUNDLE` pointing to `<config>/ca/ca-cert.pem`.

**`nokey proxy init-ca`** creates or verifies the CA for the approved proxy rules. **`nokey proxy trust-ca`** prints per-process environment variable instructions, and `--system` adds OS trust-store commands (discouraged because the CA is rotated when rule hosts change and every 90 days).

## Request handling (`crates/nokey-proxy/src/server.rs`)

### Access control

The server listens only on loopback (`validate_listen_addr` before bind and `verify_loopback_addr` after bind).

`ProxyServer::new` generates a fresh 24-byte random URL-safe base64 credential (`Zeroizing<String>`) embedded in `srv.url()` as `http://nokey:<credential>@<addr>`. Requests without a matching `Proxy-Authorization` Basic password (compared in constant time) are rejected with `407 Proxy Authentication Required` and audited under `proxy:unauthorized`. `Proxy-Authorization` is stripped before forwarding upstream.

### Plain HTTP (`handle_http`)

The proxy **never injects secrets into plain HTTP**:

- Requests to any host covered by a proxy rule are refused with `403` (`proxy:http:blocked`) so credentials never traverse cleartext HTTP.
- With `block_unmatched` enabled, requests to any other host also return `403`.
- Otherwise, plain HTTP requests are forwarded without injection.

### CONNECT / HTTPS (`handle_connect`, `run_mitm_tunnel`, `handle_mitm_request`)

1. If `block_unmatched` is enabled and `match_rules(host, port, &rules)` is empty, refuse with `403` (`proxy:https:blocked`).
2. If no rule names the host (`!has_host_rule`), dial upstream first and tunnel raw TCP bytes bidirectionally without decrypting (`proxy:https:tunnel`).
3. Otherwise, terminate TLS (`tokio_rustls::TlsAcceptor`, TLS 1.2/1.3, ALPN `http/1.1`) using a cached or freshly signed leaf cert. For DNS hosts, require the TLS SNI to match the CONNECT host case-insensitively (missing or mismatched SNI is audited and dropped).
4. Inside the tunnel, reject multiple `Host` headers (`400`) and require the inner `Host` header (port stripped) to match the CONNECT host case-insensitively, returning `421 Misdirected Request` with `Connection: close` otherwise.
5. Resolve headers for every matching rule via `resolve_headers`. If a referenced secret is missing or resolution fails, return `502 Bad Gateway` and do not forward the request without its header.
6. Forward upstream through `DefaultUpstreamTransport`, which connects directly via `HttpConnector` / `TcpStream` + `TlsConnector` (ignoring nokey's own `HTTP(S)_PROXY` environment variables and never following redirects) so injected headers go only to the ruled host.

### Limits and shutdown

- `CONNECT_HANDSHAKE_TIMEOUT`: 10 seconds.
- `CONNECT_IDLE_TIMEOUT`: 120 seconds between HTTP/1.1 requests.
- Leaf cert cache: up to `MAX_CACHED_CERTS` (1024), renewed `LEAF_RENEW_BEFORE` (1 hour) before expiry.
- `ProxyServer::stop` cancels in-flight connections, waits for `InflightTracker::wait_idle`, and zeroizes secrets held in memory.

## Local CA (`crates/nokey-proxy/src/ca.rs`)

- The certificate lives at `<config>/ca/ca-cert.pem`; the **private key is stored in the keyring** under `__nokey_proxy_ca_key__` (`StoreCaKeyStore` in `crates/nokey-cli/src/commands/proxy.rs`), never as a file on disk.
- The CA carries **X.509 Name Constraints** limited to the proxy rule hosts (`name_constraints`). Wildcard patterns must end in a fixed domain (e.g., `*.example.com`). An IP-only CA sets permitted DNS domain `nokey.invalid` (`NO_DNS_NAME`) so it cannot sign arbitrary DNS names.
- `CA_LIFETIME` is 90 days with renewal `CA_RENEW_BEFORE` (7 days) before expiry.
- `load_or_create_ca` acquires an exclusive lock on `<config>/ca/ca.lock` (directory mode `0o700`), regenerates the CA if missing, expired, missing hosts, or if a legacy `ca-key.pem` file exists (writing the key to the keyring first, atomically writing `ca-cert.pem`, and deleting `ca-key.pem`).
- Leaf certificates (`ProxyCa::generate_host_cert`) are ECDSA P-256 (`PKCS_ECDSA_P256_SHA256`), valid for 24 hours (`LEAF_LIFETIME`), scoped to a single host SAN, and kept only in memory (`Zeroizing<Vec<u8>>`).

## Tests

- `crates/nokey-proxy/tests/proxy_integration.rs` and `proptest_server.rs`: auth, SNI/Host mismatches, egress blocking, plain HTTP refusal, and header injection.
- `crates/nokey-proxy/tests/compat_proxy_ca.rs`: CA name constraints, renewal, and legacy key migration.
- `crates/nokey-proxy/tests/proptest_rules.rs`: template resolution and rule matching.
- `crates/nokey-cli/tests/cli_integration.rs`: `nokey proxy` and `nokey exec --isolate` flows.

Related: [Policy file](../security/policies.md), [Command execution and output redaction](exec-and-redaction.md), [Architecture overview](overview.md), [CLI command reference](../reference/cli-commands.md).
