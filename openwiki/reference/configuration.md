---
type: reference
title: Configuration
description: The config.yaml schema and defaults in nokey-core::config, the optional remote block, lenient versus strict loading and what a file that does not load does, which settings an edit can only tighten, the config directory on each OS, and which nokey state lives on disk versus in the OS keyring.
tags: [configuration, config-yaml, filesystem, keyring, reference]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-6ed81424946cb4e081dccbbe
    resource: repo://crates/nokey-cli/src/commands/config.rs
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-72e918ceebf8de6b21b41346
    resource: repo://crates/nokey-core/src/audit.rs
  - id: openwiki-source-b352a8bff92479114391b4f3
    resource: repo://crates/nokey-core/src/config.rs
  - id: openwiki-source-6cebfac20c5a9875ce796704
    resource: repo://crates/nokey-core/src/floor.rs
  - id: openwiki-source-2e592df91ee5a06dc7b040ec
    resource: repo://crates/nokey-core/src/session.rs
  - id: openwiki-source-9c243a85e09b99424054b864
    resource: repo://crates/nokey-provider/src/file/migrate.rs
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Configuration

## Config directory

`nokey_core::config::config_dir()` (`crates/nokey-core/src/config.rs`) returns `~/.config/nokey`, or `%APPDATA%\nokey` on Windows when `APPDATA` is non-empty. CLI commands resolve it via `RuntimeDeps::resolve_config_dir()`.

| Path (under the config dir unless noted) | Owner | Contents |
|---|---|---|
| `config.yaml` | `nokey-core::config` | settings (below) |
| `policies.yaml` | `nokey-core::policy` | command/secret rules and proxy rules ([Policy file](../security/policies.md)) |
| `policies.approved.yaml` | `nokey-core::approval` | copy of the last approved policy, used only to show changes and ignored if it does not match the approval |
| `audit.log`, `chain_head.json`, `audit.lock` | `nokey-core::audit` | encrypted, HMAC-chained audit log and lockfile ([Audit log](../security/audit-log.md)) |
| `ca/ca-cert.pem`, `ca/ca.lock` | `nokey-proxy::ca` | proxy CA certificate and lockfile; the private key is **not** on disk |
| `backups/*.enc` | `nokey-core::backup` | sealed pre-migration snapshots |
| `~/.config/nokey/session_ticket` | `nokey-core::session` | PIN session ticket |
| `~/.config/nokey/keyring/` | `nokey-provider::file` | JWE-encrypted entries for the `file` backend |
| `~/Library/Keychains/<name>.keychain-db` | `nokey-provider::macos` | dedicated macOS keychain ([macOS dedicated keychain](../architecture/macos-keychain.md)) |

Both `session::ticket_dir()` (`crates/nokey-core/src/session.rs`) and `file::migrate::default_file_backend_dir()` (`crates/nokey-provider/src/file/migrate.rs`) derive `<home>/.config/nokey` directly from the home directory rather than `config_dir()`, so on Windows they do not live under `%APPDATA%`.

### What lives in the keyring instead

Values whose theft or tampering would weaken a security gate are kept in `LocalTrustStore` under the reserved `__nokey_` prefix (see [Secret storage](../architecture/secret-storage.md)):

- PIN hash (`__nokey_pin_hash__`) and auth failure backoff state (`__nokey_auth_failures__`);
- audit log encryption key (`__nokey_audit_encryption_key__`) and legacy chain-head key (`__nokey_audit_chain_head__`);
- policy approval (`__nokey_policy_approval_v2__`) and the retired pre-0.14 digest (`__nokey_policy_digest__`);
- approved security settings (`__nokey_config_floor__`) and approved remote server (`__nokey_remote_approved__`);
- remote server credential (`__nokey_remote_credential__`);
- proxy CA private key (`__nokey_proxy_ca_key__`);
- macOS migration sentinels (`__nokey_keychain_migrated__`, `__nokey_migrated_to_dedicated__`).

## `config.yaml` schema

| Key | Default | Meaning |
|---|---|---|
| `default_backend` | `""` (platform default) | keyring backend; overridden by `NOKEY_BACKEND`, then `--backend` |
| `service_name` | `nokey` | keyring service name |
| `redact_by_default` | `false` | `nokey exec` redacts output unless `--redact` is set explicitly |
| `require_auth` | `false` | deprecated; forces the `pin` auth method |
| `audit.enabled` | `false` | enable encrypted audit logging. Once an audit key exists, `false` needs approval |
| `audit.max_entries` | `1000` | retention entry cap |
| `audit.retention_days` | `90` | retention window in days |
| `auth.default_method` | `""` (auto) | `pin` or `none`. Auto selects `pin` when a PIN is stored. `oauth` and `both` were removed in v0.9.0 and are rejected. |
| `auth.session_ttl` | `15m` (`DEFAULT_TTL`) | PIN session ticket lifetime; capped at `8h` (`MAX_TTL`) |
| `auth.skip_confirm` | `false` | skip `exec`'s terminal `y/N` prompt |
| `auth.auto_mint_token` | `false` | MCP: one approval mints a 1h session token. `true` needs approval ([Approvals and session tokens](../security/approval-and-tokens.md)) |
| `auth.use_biometrics` | `true` on macOS (`None` defaults to true) | Touch ID unlock for the dedicated keychain |
| `auth.biometrics_only_when_locked` | `false` | skip Touch ID when the dedicated keychain is already unlocked |
| `auth.cli_enforce_policy` | `None` | **ignored**. Retained only so older configs still deserialize cleanly. |
| `keyring.dedicated` | `None` (`false`) | macOS: use a dedicated `.keychain-db` file |
| `keyring.name` | `""` (`nokey` when dedicated) | dedicated keychain file name |
| `remote` | absent | keeps user secrets on a Vault or OpenBao server; needs a source build ([keys and rules](../architecture/remote-secrets.md#the-remote-block)) |

### Loading and strict validation

- **`config::load` / `load_from_dir`** (used at startup by `AppContext::load`):
  - Missing or empty/null files return `Config::default()`.
  - Unknown YAML keys are ignored, and explicit YAML `null` values on scalar/struct fields fall back to their defaults via `deserialize_null_*` helpers.
  - If the file exists but does not load, nokey warns, uses the defaults and sets `Config::load_error`. **Every command that reads or writes a user secret then fails**, because the defaults may name another keyring than the file does. `config validate`, `status` and other commands that need no secret still work.
  - An invalid `remote:` block does not fail the load. It is kept as an invalid block, which also refuses user secrets.
- **`config::load_strict` / `parse_strict`** (used by `nokey config validate [--json]` and `nokey config approve` in `crates/nokey-cli/src/commands/config.rs`):
  - Uses `serde_ignored` to reject unknown YAML keys (`ConfigError::UnknownField`).
  - Rejects empty/comment-only files (`EOF`), invalid or removed `auth.default_method` values (`oauth`, `both`), and an invalid `remote:` block.
  - `nokey config validate` also strictly validates `policies.yaml`.

### Config can only add gates

`config.yaml` is an ordinary user-writable file, so an edit alone cannot weaken a gate:

- `audit.enabled`, `audit.max_entries`, `audit.retention_days`, `auth.session_ttl`, `auth.auto_mint_token`, `redact_by_default` and `require_auth` can be tightened at once but loosened only with `nokey config approve`.
- Any change to the `remote:` block, including its removal, refuses user secrets until it is approved.
- `auth.default_method: none` never disables a stored PIN (`resolve_auth_method` forces `pin` whenever `require_auth` or `store.has_pin()?` is true).
- `--auth-method` can add authentication, never remove it.
- `auth.cli_enforce_policy: false` is ignored; `nokey exec` always enforces the approved policy.

The keys that select a keyring (`default_backend`, `service_name`, `keyring.*`) are **not** covered, because the approval is itself stored in the keyring they select. `auth.skip_confirm`, `auth.use_biometrics` and `auth.biometrics_only_when_locked` are not covered either.

See [Config approval and the security floor](../security/config-approval.md) and [Threat model](../security/threat-model.md).

Related: [CLI command reference](cli-commands.md), [Config approval and the security floor](../security/config-approval.md), [Secret storage](../architecture/secret-storage.md), [Audit log](../security/audit-log.md).
