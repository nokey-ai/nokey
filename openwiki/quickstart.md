---
type: quickstart
title: nokey quickstart
description: Orientation for the nokey Rust Cargo workspace. Covers what nokey does, its three secret delivery paths (CLI exec, MCP server, proxy), how to build, test, and run it, the 8-crate layout, a task-routing table to wiki pages and source files, and core security invariants.
tags: [quickstart, overview, navigation, build, rust]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-9bc9132120609530d51c5ade
    resource: repo://crates/nokey-cli/src/main.rs
  - id: openwiki-source-0b7a13486ae93a3b0282ac7d
    resource: repo://crates/nokey-mcp/src/handler.rs
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# nokey quickstart

**nokey** is a single Rust binary built from an 8-crate Cargo workspace (`Cargo.toml`, edition 2024, MSRV 1.89) that keeps credentials in OS-native secure storage and hands them to commands—usually commands an AI coding assistant runs—**without the assistant seeing the values**. It ships prebuilt binaries for macOS, Linux (static musl), and Windows (`amd64` and `arm64`).

A secret reaches a program in one of three ways:

1. **`nokey exec -- CMD`**: injected as environment variables, optionally with streaming PTY/pipe output redaction (`--redact`).
2. **`nokey mcp serve`**: an `rmcp` stdio MCP server whose `exec` and `exec_with_secrets` tools run commands for an agent behind policy and two-step human approval.
3. **`nokey proxy start` / `nokey exec --isolate`**: a local HTTPS MITM proxy injects secrets into request headers so the child process never holds them.

Every route passes through the same controls:

- an approved `policies.yaml` anchored by its SHA-256 digest in the keyring;
- security settings in `config.yaml` that an edit can tighten but not loosen without approval;
- human-only confirmation (the macOS presence dialog or a fresh PIN);
- output redaction;
- an optional encrypted, HMAC-chained audit log.

Start with [Architecture overview](architecture/overview.md).

## Build, test, run

```bash
make build        # cargo build --release --locked -p nokey-cli -> ./nokey (codesigned on macOS)
make test         # cargo test --workspace --locked
make coverage     # tests under cargo-llvm-cov -> coverage/cobertura.xml
make lint         # cargo clippy --workspace --all-targets --locked -- -D warnings
make check        # fmt-check + lint + test
make lint-macos   # clippy on the macOS-only Rust code, from any host
make deny         # cargo deny check (advisories, licenses, bans, sources)

./nokey init                  # starter config.yaml and policies.yaml
./nokey set OPENAI_API_KEY    # prompted, no echo
./nokey exec --only OPENAI_API_KEY -- some-command
./nokey mcp serve             # MCP stdio server for an AI client
```

Users install with `brew install nokey-ai/tap/nokey`, prebuilt GitHub Release archives, or `cargo install --locked --path crates/nokey-cli` (or `make install` on macOS to codesign for Touch ID). Releases are tag-driven through GitHub Actions. See [Build, CI and release](operations/build-test-release.md).

## Layout

| Path | What |
|---|---|
| `crates/nokey-cli` | binary entrypoint (`main.rs` → `nokey_cli::run_cli`), Clap commands, `AppContext`, `RuntimeDeps`, human gates (`gate.rs`), keyring wiring |
| `crates/nokey-core` | `config`, `floor`, `remote`, `policy`, `approval`, `auth`, `session`, `token`, `audit`, `backup`, `env`, `placeholder`, `sensitive`, `filelock`, `trust` |
| `crates/nokey-provider` | `KeyringStore`, `SecretProvider` / `LocalTrustStore`, OS backends (macOS, Linux Secret Service & keyctl, Windows Credential Manager, JWE file, memory), Vault/OpenBao provider behind a cargo feature, OS presence |
| `crates/nokey-macos-sys` | isolated macOS C/Objective-C FFI for Security.framework & LocalAuthentication.framework (keychain ops, build trust, Developer ID handover, presence) |
| `crates/nokey-exec` | child process runner (direct & Unix PTY / Windows pipes) and Aho-Corasick streaming/buffered redactor |
| `crates/nokey-mcp` | `rmcp` stdio MCP server, 7 tools, elicitation/approval, capped/redacted process runner |
| `crates/nokey-proxy` | local HTTPS MITM proxy, name-constrained CA, host/port header injection rules |
| `crates/nokey-update` | GitHub Releases self-updater with SHA-256 and macOS signature verification, and Homebrew detection |
| `docs/design/` | design proposals; agent identity is not implemented |
| `.github/workflows/`, `scripts/`, `Makefile`, `deny.toml` | CI, 6-target release workflow, macOS lint and runner selection, supply-chain checks |

## Where to go for a task

| If you need to… | Read | Start in |
|---|---|---|
| Understand the end-to-end flow | [Architecture overview](architecture/overview.md) | `crates/nokey-cli/src/app.rs`, `lib.rs`, `commands/exec.rs` |
| Change how secrets are stored, named, or listed | [Secret storage](architecture/secret-storage.md) | `crates/nokey-provider/src/store.rs`, `traits.rs`, `crates/nokey-core/src/trust.rs` |
| Work on Vault or OpenBao support | [Remote secret servers](architecture/remote-secrets.md) | `crates/nokey-provider/src/remote/`, `crates/nokey-core/src/remote.rs`, `crates/nokey-cli/src/keyring.rs` |
| Work on macOS keychain, Touch ID, handover, or backups | [macOS dedicated keychain](architecture/macos-keychain.md) | `crates/nokey-provider/src/macos/`, `crates/nokey-macos-sys/`, `crates/nokey-core/src/backup.rs` |
| Change env injection, reserved names, or redaction | [Command execution and output redaction](architecture/exec-and-redaction.md) | `crates/nokey-core/src/env.rs`, `crates/nokey-exec/src/` |
| Add or change an MCP tool | [MCP server](architecture/mcp-server.md) | `crates/nokey-mcp/src/server.rs`, `handler.rs`, `crates/nokey-cli/src/commands/mcp.rs` |
| Change proxy injection or the CA | [Secret-injecting proxy](architecture/proxy.md) | `crates/nokey-proxy/src/`, `crates/nokey-cli/src/commands/proxy.rs` |
| Change policy semantics or digest approval | [Policy file](security/policies.md) | `crates/nokey-core/src/policy.rs`, `approval.rs`, `crates/nokey-cli/src/commands/policy.rs` |
| Add a security setting, or change what a `config.yaml` edit can do | [Config approval and the security floor](security/config-approval.md) | `crates/nokey-core/src/floor.rs`, `crates/nokey-cli/src/app.rs`, `commands/config.rs` |
| Change MCP prompts, grants, or tokens | [Approvals and session tokens](security/approval-and-tokens.md) | `crates/nokey-cli/src/gate.rs`, `crates/nokey-mcp/src/approval.rs`, `crates/nokey-core/src/token.rs` |
| Change PIN, sessions, or the presence dialog | [Human presence, PIN and sessions](security/human-presence-and-pin.md) | `crates/nokey-core/src/auth.rs`, `session.rs`, `crates/nokey-provider/src/presence/` |
| Change auditing | [Audit log](security/audit-log.md) | `crates/nokey-core/src/audit.rs`, `filelock.rs`, `crates/nokey-cli/src/commands/audit.rs` |
| Judge the security impact of a change | [Threat model](security/threat-model.md) | `README.md` § Threat Model, `SECURITY.md`, `Cargo.toml` |
| Look up a command or flag | [CLI command reference](reference/cli-commands.md) | `crates/nokey-cli/src/commands/` |
| Look up a config key or on-disk file | [Configuration](reference/configuration.md) | `crates/nokey-core/src/config.rs`, `crates/nokey-cli/src/commands/config.rs` |
| Write or fix tests | [Testing](operations/testing.md) | `crates/nokey-cli/tests/cli_integration.rs`, `differential_cli.rs` |
| Ship a release | [Build, CI and release](operations/build-test-release.md) | `.github/workflows/release.yml`, `ci.yml`, `retry-macos.yml`, `Makefile` |

## Invariants to keep

These hold everywhere. Check every change against them:

- **Human approval comes only from the OS presence dialog or a fresh PIN.** A stdin prompt never counts, and neither does an MCP client's Accept on its own.
- **Files can only add gates.** Anything that loosens a gate (an approved policy or config, the PIN) is anchored in `LocalTrustStore`. Read covered security settings from `AppContext::secured_config`, not `app.config`.
- **Filter names before reading values.** Read only the secrets a call selected. The MCP server also checks policy and gets approval before it reads any value. CLI `exec` reads the selected values first, and checks policy and approval before it runs the command.
- **Fail closed.** Unreadable PIN state (`has_pin()`), no matching rule, no policy, or missing elicitation/presence support never bypass a gate.
- **Names, never values,** go into prompts, logs, audit entries, and errors.
- **Denials never coach.** A denial tells an agent that only the user can change the policy, never which rule to add.

Related: [Architecture overview](architecture/overview.md), [CLI command reference](reference/cli-commands.md), [MCP server](architecture/mcp-server.md).
