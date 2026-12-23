---
type: architecture
title: Architecture overview
description: How nokey is put together as an 8-crate Rust Cargo workspace. Covers crate layering, CLI startup and AppContext/RuntimeDeps dependency injection, and the end-to-end path from a stored secret to a redacted child process on the CLI (`nokey exec`), MCP (`nokey mcp serve`), and proxy routes.
tags: [architecture, overview, cli, mcp, proxy, rust]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-651d1fb6c9e49916a916ab51
    resource: repo://Cargo.toml
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-9625b408445509cde4538042
    resource: repo://crates/nokey-cli/src/commands/mcp.rs
  - id: openwiki-source-99ea5dcab92dbbb12d979708
    resource: repo://crates/nokey-cli/src/gate.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-9bc9132120609530d51c5ade
    resource: repo://crates/nokey-cli/src/main.rs
  - id: openwiki-source-c43902835364c54ec179cde7
    resource: repo://crates/nokey-core/src/policy.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Architecture overview

nokey keeps credentials in OS secure storage and delivers them to programs, often run by an AI agent, without the agent seeing the values. It is compiled as a single Rust binary (`crates/nokey-cli`) backed by an 8-crate Cargo workspace (`Cargo.toml`, edition 2024, MSRV 1.89) with `unsafe_code = "deny"` enforced workspace-wide (all OS C/Objective-C FFI is isolated inside `crates/nokey-macos-sys`).

`crates/nokey-cli/src/main.rs` constructs `RuntimeDeps::production()` and calls `nokey_cli::run_cli(std::env::args_os(), &mut deps)`, exiting with the returned status code.

## Workspace crate graph

```
nokey-cli (Clap commands, AppContext, RuntimeDeps, human gates, wiring)
  ├── nokey-core       config, floor, remote, policy, approval, auth, session, token, audit, backup, env, placeholder, sensitive, filelock, trust
  ├── nokey-provider   KeyringStore, OS backends (macOS, Linux, Windows, JWE file, memory), feature-gated remote providers, OS presence
  │     └── nokey-macos-sys  macOS-only C/ObjC FFI for Security.framework & LocalAuthentication.framework
  ├── nokey-exec       child process runner (direct & PTY) and Aho-Corasick streaming/buffered redactor
  ├── nokey-mcp        rmcp stdio MCP server, 7 tools, elicitation/approval, capped/redacted process runner
  ├── nokey-proxy      local HTTPS MITM proxy, CA lifecycle, host/path header injection rules
  └── nokey-update     GitHub Releases self-updater with checksum and macOS signature verification
```

Every library crate takes its collaborators through traits, closures, or dependency structs so `nokey-cli` and integration tests can swap them deterministically:

- `nokey_cli::RuntimeDeps` (`crates/nokey-cli/src/lib.rs`) injects keyring opening, OS presence confirmation, PIN auth, process execution, stdio, and macOS keychain hooks for in-process CLI testing.
- `nokey_mcp::Deps` injects `get_store`, `get_policy`, `approval_fn`, `remember_approval_fn`, and `audit_fn`.
- `nokey_proxy::ProxyServer::new` takes an audit callback.
- `nokey_core::policy::PolicyStore::new` takes a digest-reader closure.

## Start-up and shared state

`run_cli` (`crates/nokey-cli/src/app.rs`) parses arguments with Clap (`Cli` / `Commands`), then calls `AppContext::load(cli.backend.as_deref(), deps)`:

1. Loads `config.yaml` via `nokey_core::config::load_from_dir`. If the file exists but does not load, it prints a warning, uses the defaults **and records the reason in `Config::load_error`**. Every user-secret operation then fails with that reason, because the defaults may name another keyring than the file does. Commands that need no secret still work.
2. Applies backend overrides in order: `NOKEY_BACKEND` environment variable, then the global `--backend` flag (which takes priority).
3. Builds a current-thread Tokio `Runtime` used for async keyring and server operations.

`AppContext::secured_config` returns the config with the approved **security floor** applied, so an edit to `config.yaml` can tighten but not loosen its security settings. Commands read audit, PIN-session and redaction settings from it. See [Config approval and the security floor](../security/config-approval.md).

`AppContext::record_audit` writes encrypted audit entries only when auditing is on in the floored config, converting write errors into stderr warnings rather than failing commands. If the floor cannot be read, it records anyway. Sibling helpers `make_mcp_audit_fn` (`crates/nokey-cli/src/commands/mcp.rs`) and `make_proxy_audit_fn` (`crates/nokey-cli/src/commands/proxy.rs`) record audit events for the MCP server and proxy using the `"keyring_acl"` auth method label.

`keyring::open_keyring` (`crates/nokey-cli/src/keyring.rs`) opens a `(KeyringStore, KeyringHandle)` pair from config (running one-time legacy file-backend directory migration if needed). `select_secrets` then decides where user secrets come from: the same local keyring, an approved Vault or OpenBao server, or a stand-in that refuses every operation with a reason. See [Secret storage](secret-storage.md) and [Remote secret servers](remote-secrets.md).

## Three ways a secret leaves the keyring

### 1. CLI: `nokey exec -- CMD`

`crates/nokey-cli/src/commands/exec.rs` executes:

1. **Apply the config floor and resolve the auth method** (`gate::resolve_auth_method`): checks `store.has_pin()?` (fail-closed); `require_auth` or a stored PIN forces `"pin"`, and `--auth-method` can add authentication but never weaken it.
2. **List and filter names first**: lists secret names, applies `--only` / `--except` via `env::filter_names`, and reads only the selected secret values (PIN-gated when `"pin"` applies). Refuses any reserved secret name.
3. **Load and enforce the approved policy**: `gate::load_approved_policy` verifies `policies.yaml` against the keyring digest. `p.check` enforces allow/deny; `p.requires_token` is refused outright on the CLI because session tokens exist only in the MCP server.
4. **Require human confirmation** when `p.requires_approval` is true (every matching rule that does not resolve to an explicit `never`), or when no policy exists and secrets are selected (`gate::confirm_human`: OS presence dialog, or a fresh PIN when no presence dialog is available). Then prompt `y/N` unless `--yes` or `auth.skip_confirm` is set.
5. **Run** via `nokey_exec::run` (direct inherited stdio, or PTY/pipe streaming redaction when `--redact` or `redact_by_default` is active). With `--isolate`, `setup_isolation_proxy` starts a local proxy that blocks unmatched hosts and injects proxy/CA env vars while clearing `NO_PROXY`/`no_proxy`.
6. **Audit**, stop the isolation proxy, drop the `Zeroizing` secret map, and return the child's exit code.

See [Command execution and output redaction](exec-and-redaction.md), [Human presence, PIN and sessions](../security/human-presence-and-pin.md), and [Policy file](../security/policies.md).

### 2. MCP: `nokey mcp serve`

An AI agent calls `exec` or `exec_with_secrets` over stdio (`crates/nokey-mcp`). The handler lists names without reading values, checks policy, runs the token/approval gateway (MCP elicitation + OS presence confirmation, tokens, or session grants), reads only approved values, runs the command with a timeout and process-group kill, and returns capped, redacted output. The MCP path never prompts for a PIN. See [MCP server](mcp-server.md) and [Approvals and session tokens](../security/approval-and-tokens.md).

### 3. Proxy: `nokey proxy start` / `exec --isolate`

Secrets never reach the child process at all. A local HTTPS MITM proxy (`crates/nokey-proxy`) injects secrets into request headers for hosts matching `proxy:` rules in `policies.yaml`, and in `--isolate` mode blocks any host without a matching rule. See [Secret-injecting proxy](proxy.md).

## Cross-cutting controls

- **Policy**: `policies.yaml` is inert until a human approves its SHA-256 digest in the keyring (`nokey policy approve`). All three paths enforce it.
- **Config**: loosening a security setting, or changing the remote server, takes effect only after `nokey config approve`.
- **Audit**: every path records successes and denials to the encrypted, HMAC-chained audit log when auditing is enabled. See [Audit log](../security/audit-log.md).
- **Memory**: secret values, redactor patterns, and buffers use `Zeroizing` / `zeroize` to wipe sensitive memory on drop.
- **Trust assumption**: files on disk can only *add* gates; anything that loosens a gate is anchored in the local keyring. See [Threat model](../security/threat-model.md).

Related: [nokey quickstart](../quickstart.md), [Secret storage](secret-storage.md), [Command execution and output redaction](exec-and-redaction.md), [MCP server](mcp-server.md), [Secret-injecting proxy](proxy.md), [Remote secret servers](remote-secrets.md), [Config approval and the security floor](../security/config-approval.md), [Threat model](../security/threat-model.md).
