---
type: security
title: Threat model
description: What nokey defends and what it doesn't. Covers the actors (the person at the machine, an AI agent or other program running as the same user, the child process), the trust boundaries the Rust workspace enforces (keyring-held state over writable files, human-only confirmation, fail-closed PIN checks, approved policy digests, expanded env denylist, redaction, proxy, and unsafe_code = deny), documented gaps, and security reporting.
tags: [security, threat-model, trust-boundaries, redaction, memory]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-14T04:57:08.761Z
sources:
  - id: openwiki-source-651d1fb6c9e49916a916ab51
    resource: repo://Cargo.toml
  - id: openwiki-source-c43902835364c54ec179cde7
    resource: repo://crates/nokey-core/src/policy.rs
  - id: openwiki-source-2b2f444aa71c39823c44aed0
    resource: repo://crates/nokey-core/src/sensitive.rs
  - id: openwiki-source-c768bedee35e9ef538b8ed6c
    resource: repo://crates/nokey-macos-sys/src/lib.rs
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
  - id: openwiki-source-3a44815832a872f4778f822b
    resource: repo://SECURITY.md
generated: { by: "antigravity", at: "2026-12-14T04:57:08.761Z" }
---

# Threat model

nokey lets AI coding assistants and other tools **use** credentials without the credentials appearing in the assistant's context, the repository, or shell history. The README's "Threat Model" section and `SECURITY.md` are the user-facing statements. This page maps them onto the mechanisms enforced across the Rust workspace.

## Actors

| Actor | Trust |
|---|---|
| **Person at the machine** | Trusted. The only party that can approve: the OS presence dialog, a PIN at a real TTY, `nokey policy approve`. |
| **Agent or other program running as the same user** | *Not* trusted to approve anything. It can run `nokey`, answer stdin, fake a TTY, answer its own MCP elicitation, and rewrite files under `~/.config/nokey`. |
| **Child process** started by `exec` | Trusted with the secrets it is given. nokey is **not a sandbox**: it can read and send out whatever it receives. |
| **OS keyring** | The storage the design relies on. nokey's own control state lives in `LocalTrustStore`, not in files. |

## Boundaries the code enforces

1. **Approval only from a human.** `confirm_human` (`crates/nokey-cli/src/gate.rs`) accepts the OS presence dialog, or a fresh PIN when no dialog is available. A stdin `y/N` prompt never counts. `nokey auth setup` also invokes the OS presence dialog where available before setting the first PIN so an unattended program cannot enroll its own PIN. MCP approvals require elicitation **and** the OS presence dialog with no PIN fallback. See [Human presence, PIN and sessions](human-presence-and-pin.md) and [Approvals and session tokens](approval-and-tokens.md).
2. **Fail-closed control checks.**
   - `KeyringStore::has_pin()` returns `Ok(false)` only on `NotFound`; any other read error (locked keychain, declined prompt) fails closed rather than bypassing a configured PIN.
   - Missing policy, missing rule, unsupported elicitation, or unavailable OS presence dialog (in MCP) all fail closed.
3. **Files can only add gates.** Anyone running as the user can rewrite `config.yaml` and `policies.yaml`, so:
   - config cannot switch off a stored PIN, and `auth.cli_enforce_policy` is ignored;
   - `policy::load_approved` applies `policies.yaml` only when its SHA-256 matches the human-approved digest stored in the keyring (`__nokey_policy_digest__`);
   - with no policy, every secret access requires human approval.

   See [Configuration](../reference/configuration.md#config-can-only-add-gates) and [Policy file](policies.md).
4. **Control state lives in the keyring** under `__nokey_` (`LocalTrustStore`). That covers the PIN hash, the failure counter, the policy digest, the audit key, and the proxy CA key. User-facing `KeyringStore` methods refuse that prefix and `list()` hides it, so `nokey` itself cannot be used to replace or remove them. See [Secret storage](../architecture/secret-storage.md).
5. **Least exposure per call.**
   - Both CLI `nokey exec` and MCP `exec` list and filter secret names with `env::filter_names` before reading values, so unrelated secrets are never read from the keyring.
   - `exec_with_secrets` keeps secrets out of the child environment.
   - `nokey_core::env` blocks 64 reserved environment variable names (loaders, helpers, toolchains, config redirectors like `HOME`/`KUBECONFIG`/`DOCKER_CONFIG`, host/endpoint redirectors like `GH_HOST`/`DOCKER_HOST`/`AWS_ENDPOINT_URL`, proxies, and CA bundles) and 14 prefixes from being set as caller env vars or secret names (exempting credential-shaped suffixes for secrets).
6. **Output redaction** of literal values and common encodings, including every secret value the MCP server has read during its lifetime. Values shorter than 4 bytes (`MIN_REDACTABLE_LEN`) are refused by MCP. See [Command execution and output redaction](../architecture/exec-and-redaction.md).
7. **Proxy mode** injects secrets into HTTPS request headers without ever placing them in the child process: loopback-only with a per-run credential, HTTPS-only injection, SNI and `Host` pinning, and a name-constrained CA whose private key lives in the keyring. See [Secret-injecting proxy](../architecture/proxy.md).
8. **Tamper-evident audit.** An encrypted XSalsa20-Poly1305 HMAC chain plus `chain_head.json` reveals truncated, appended, or edited entries. See [Audit log](audit-log.md).
9. **Memory safety boundary.** `Cargo.toml` sets `unsafe_code = "deny"` workspace-wide; all `unsafe` C/Objective-C FFI is isolated inside `crates/nokey-macos-sys`.

## Not protected (by design or known limitation)

- **Malicious code given secrets.** A child process that receives a secret through its environment or arguments can exfiltrate it. Mitigation: `--only`, `exec_with_secrets`, proxy mode (`--isolate`), and running only trusted code.
- **Getting around redaction.** Only the exact value and a fixed set of encodings are matched (reversed, base64 variants including offset middles, URL, JSON, hex). Custom encodings, compression, encryption, or character-by-character output can evade redaction. Redaction is defence in depth.
- **Memory.** Secrets sit in process memory while in use. `nokey-core::sensitive` uses `zeroize` and `Zeroizing` without `unsafe` code to zeroize secret values, redactor patterns, and streaming buffers in place and on drop, but process-level zeroization cannot reach copies made by the OS at `execve` / `CreateProcess` or inside external libraries or freed OS pages.
- **A compromised OS account or keyring.** A process running as the user can delete `__nokey_` items with the OS's own tools. On macOS, `security delete-generic-password` works on an unlocked dedicated keychain without a prompt. The README explains:
  - Deleting the policy digest and the file leaves *no* policy, which means more prompts, not fewer.
  - Deleting the PIN hash **does** remove the PIN from CLI `approval: never` rules.
- **Platforms without a presence dialog.** The presence dialog is macOS-only. Elsewhere the CLI gates fall back to the PIN, and MCP approvals, which have no PIN fallback, fail closed.

## Reporting

`SECURITY.md`: report privately to `security@nokey.ai`, not in a public issue. Acknowledgement within 48h, initial assessment within 5 business days, coordinated disclosure.

In scope:

- keyring interactions;
- PIN hashing and authentication;
- cryptography (Argon2id, secretbox);
- redaction;
- MCP and proxy injection.

Out of scope:

- upstream dependency bugs;
- social engineering;
- local denial of service.

Related: [Architecture overview](../architecture/overview.md), [Policy file](policies.md), [Command execution and output redaction](../architecture/exec-and-redaction.md), [Secret-injecting proxy](../architecture/proxy.md).
