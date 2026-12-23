---
type: reference
title: CLI command reference
description: Every nokey CLI command in crates/nokey-cli, grouped by job, with its flags, aliases, and security gates (human-presence dialog, PIN, policy). Also covers the global --backend flag and NOKEY_BACKEND.
tags: [cli, commands, reference, flags]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-9a805139d6b010e7c04780fc
    resource: repo://crates/nokey-cli/src/commands/audit.rs
  - id: openwiki-source-6ed81424946cb4e081dccbbe
    resource: repo://crates/nokey-cli/src/commands/config.rs
  - id: openwiki-source-d969c74af9f2c734da99e228
    resource: repo://crates/nokey-cli/src/commands/delete.rs
  - id: openwiki-source-5b95cbef9dae9200dec37870
    resource: repo://crates/nokey-cli/src/commands/export.rs
  - id: openwiki-source-7f5488791f93df5eba4cc9e3
    resource: repo://crates/nokey-cli/src/commands/import.rs
  - id: openwiki-source-b0209a1e1e67af241bc377b1
    resource: repo://crates/nokey-cli/src/commands/keychain.rs
  - id: openwiki-source-4f8e147f778323d21d398589
    resource: repo://crates/nokey-cli/src/commands/policy.rs
  - id: openwiki-source-77ff8364f6101bc999f66d62
    resource: repo://crates/nokey-cli/src/commands/proxy.rs
  - id: openwiki-source-7831cddca984d626e6c69e47
    resource: repo://crates/nokey-cli/src/commands/remote.rs
  - id: openwiki-source-1e20a320ac09bb613f85cbce
    resource: repo://crates/nokey-cli/src/commands/rename.rs
  - id: openwiki-source-d56aa1d4d520b4b9940729a9
    resource: repo://crates/nokey-cli/src/commands/set.rs
  - id: openwiki-source-db6e810dbd15ae3c7b3422a1
    resource: repo://crates/nokey-cli/src/commands/status.rs
  - id: openwiki-source-ae801e1228df5180b64bf8ff
    resource: repo://crates/nokey-cli/src/commands/update.rs
  - id: openwiki-source-99ea5dcab92dbbb12d979708
    resource: repo://crates/nokey-cli/src/gate.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# CLI command reference

All commands are defined with Clap in `crates/nokey-cli/src/app.rs` (`Cli` / `Commands`) and implemented in `crates/nokey-cli/src/commands/<name>.rs`. Errors exit with status `1`; `nokey exec` propagates the child's exit code.

**Global:**

- `--backend BACKEND` overrides the keyring backend globally. Precedence: `--backend` > `NOKEY_BACKEND` > `default_backend` in `config.yaml` ([Secret storage](../architecture/secret-storage.md)).
- `version [--long]` prints the version, plus commit, build date, rustc version, and OS/arch with `--long`.
- `completion bash|zsh|fish|powershell` prints a shell completion script.

**The "human gate".** Commands that mutate or reveal secrets call `confirm_human` (`crates/nokey-cli/src/gate.rs`), which asks the *person at the machine*: the OS presence dialog where available, otherwise a fresh PIN. A plain `y/N` prompt on stdin never counts because any program invoking `nokey` can answer it. See [Human presence, PIN and sessions](../security/human-presence-and-pin.md).

## Secrets

| Command | Notes |
|---|---|
| `set KEY [--stdin]` | Stores a secret read from a hidden terminal prompt or stdin. Validates the name. **Replacing an existing secret** goes through the human gate (`confirm_secret_change`); storing a new secret does not. |
| `list` (`ls`) `[--json]` | Lists secret names only, never values. Internal `__nokey_*` entries are hidden. |
| `rename OLD NEW` (`mv`) | Human gate (`confirm_human`), because policy rules match names. Copies, verifies constant-time byte equality, then deletes `OLD`. |
| `delete KEY` (`rm`, `remove`) | Human gate (`confirm_secret_change`) when the secret exists. |
| `import FILE [--dry-run]` | Imports a `.env` file. Overwriting any existing secrets goes through the human gate (`confirm_secret_change`), listing them. |
| `export --shell bash\|zsh\|fish\|powershell [--only LIST] [--except LIST]` | Prints a shell snippet exporting secrets. Filters names with `only`/`except` before reading values, requires the human gate ("print secrets for the shell"), and then requires a fresh PIN (never using or starting a PIN session) when configured. |

## Running things

| Command | Notes |
|---|---|
| `exec [flags] [--] CMD [ARGS...]` | Injects selected secrets as environment variables. Flags: `--only`, `--except`, `--redact[=bool]`, `--yes`, `--auth-method pin\|none` (can add authentication, never remove it), `--isolate` (egress-blocking proxy). Lists and filters names before reading values, enforces approved policy, and requires the human gate when no policy exists or the matching rule does not resolve to `approval: never`. See [Architecture overview](../architecture/overview.md) and [Command execution and output redaction](../architecture/exec-and-redaction.md). |
| `mcp serve` | Starts the MCP stdio server ([MCP server](../architecture/mcp-server.md)). |
| `proxy start [--addr 127.0.0.1:0]` | Validates loopback address before touching the keyring, requires approved proxy rules, requires the human gate naming injected secrets, and runs in the foreground. |
| `proxy init-ca` | Creates or verifies the local name-constrained proxy CA. |
| `proxy trust-ca [--system]` | Prints per-process CA trust instructions (`--system` adds system trust-store commands). See [Secret-injecting proxy](../architecture/proxy.md). |

## Policy and config

| Command | Notes |
|---|---|
| `policy approve` | Shows `policies.yaml` and what changed since the last approval, then records its SHA-256 digest in the keyring. If the file is gone, approves running without one. Requires the human gate in both cases. See [Policy file](../security/policies.md#digest-approval). |
| `config approve` | Shows the security settings and any `remote:` block, then records them as approved. Requires the human gate, unless nothing changed. See [Config approval and the security floor](../security/config-approval.md). |
| `config validate [--json]` | Strictly validates `config.yaml` and `policies.yaml`. |
| `init [--force]` | Writes starter `config.yaml` and `policies.yaml`. |

## Remote server

These manage the credential for the Vault or OpenBao server in the `remote:` block. `login` needs a build with the `remote-vault` feature. See [Remote secret servers](../architecture/remote-secrets.md#the-credential).

| Command | Notes |
|---|---|
| `remote login` | Reads a token, or a role ID and secret ID, from a hidden prompt on a terminal and stores it in the local keyring. Contacts no server. Replacing a stored credential requires the human gate. |
| `remote logout` | Removes the stored credential after the human gate. It stays valid on the server. |

## Authentication

| Command | Notes |
|---|---|
| `auth setup` | Creates a PIN (Argon2id hash stored in the keyring). Requires the OS presence dialog where available before setting the first PIN. |
| `auth change` | Verifies the current PIN, then sets a new one. |
| `auth disable` | Verifies the current PIN and removes it. |
| `auth status` | Reports whether a PIN is configured (fail-closed if unreadable). |

## Audit

| Command | Notes |
|---|---|
| `audit list` | Filters: `--since 1h\|1d\|1w\|1m`, `--secret`, `--command`, `--operation`, `--limit` (default `20`), `--json`. |
| `audit export` | `--format json\|csv` (default `json`), `--output FILE` (default stdout), plus `--since`, `--secret`, `--command`, `--operation`. |
| `audit clear` | Clears the audit log. Requires PIN authentication when a PIN is configured or `require_auth` is set (fail-closed if PIN state cannot be read). |

See [Audit log](../security/audit-log.md).

## macOS keychain

`keychain migrate [--dry-run] [--yes]` | `to-dedicated [--no-backup] [--yes]` | `from-dedicated [--yes]` | `backup --out FILE [--password-stdin]` (human gate) | `restore --in FILE [--password-stdin] [--dry-run]` | `prune-orphan [--dry-run]`. See [macOS dedicated keychain](../architecture/macos-keychain.md).

## Diagnostics and maintenance

| Command | Notes |
|---|---|
| `status [--json] [--strict]` | Health check and config summary. Reports the settings in force after the approved floor, and the remote server if one is configured. `--strict` exits non-zero if any check fails (warnings never fail). |
| `update [--check] [--force]` | Self-update with SHA-256 checksum verification and, on macOS, a Developer ID signature check; delegates Homebrew installs to `brew upgrade --cask nokey-ai/tap/nokey`. See [Build, CI and release](../operations/build-test-release.md). |

Related: [nokey quickstart](../quickstart.md), [Configuration](configuration.md), [Architecture overview](../architecture/overview.md).
