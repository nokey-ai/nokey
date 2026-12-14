---
type: reference
title: Configuration
description: The config.yaml schema and defaults in nokey-core::config, lenient versus strict loading (`nokey config validate`), strict null/unknown-field handling, the config directory on each OS, and which nokey state lives on disk versus in the OS keyring.
tags: [configuration, config-yaml, filesystem, keyring, reference]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-14T04:57:08.761Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-6ed81424946cb4e081dccbbe
    resource: repo://crates/nokey-cli/src/commands/config.rs
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-72e918ceebf8de6b21b41346
    resource: repo://crates/nokey-core/src/audit.rs
  - id: openwiki-source-b352a8bff92479114391b4f3
    resource: repo://crates/nokey-core/src/config.rs
  - id: openwiki-source-2e592df91ee5a06dc7b040ec
    resource: repo://crates/nokey-core/src/session.rs
  - id: openwiki-source-9c243a85e09b99424054b864
    resource: repo://crates/nokey-provider/src/file/migrate.rs
generated: { by: "antigravity", at: "2026-12-14T04:57:08.761Z" }
---

# Configuration

## Config directory

`nokey_core::config::config_dir()` (`crates/nokey-core/src/config.rs`) returns `~/.config/nokey`, or `%APPDATA%\nokey` on Windows when `APPDATA` is non-empty. CLI commands resolve it via `RuntimeDeps::resolve_config_dir()`.

| Path (under the config dir unless noted) | Owner | Contents |
|---|---|---|
| `config.yaml` | `nokey-core::config` | settings (below) |
| `policies.yaml` | `nokey-core::policy` | command/secret rules and proxy rules ([Policy file](../security/policies.md)) |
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
- approved policy digest (`__nokey_policy_digest__`);
- proxy CA private key (`__nokey_proxy_ca_key__`);
- macOS migration sentinels (`__nokey_keychain_migrated__`, `__nokey_migrated_to_dedicated__`).

## `config.yaml` schema

| Key | Default | Meaning |
|---|---|---|
| `default_backend` | `""` (platform default) | keyring backend; overridden by `NOKEY_BACKEND`, then `--backend` |
| `service_name` | `nokey` | keyring service name |
| `redact_by_default` | `false` | `nokey exec` redacts output unless `--redact` is set explicitly |
| `require_auth` | `false` | deprecated; forces the `pin` auth method |
| `audit.enabled` | `false` | enable encrypted audit logging |
| `audit.max_entries` | `1000` | retention entry cap |
| `audit.retention_days` | `90` | retention window in days |
| `auth.default_method` | `""` (auto) | `pin` or `none`. Auto selects `pin` when a PIN is stored. `oauth` and `both` were removed in v0.9.0 and are rejected. |
| `auth.session_ttl` | `15m` (`DEFAULT_TTL`) | PIN session ticket lifetime; capped at `8h` (`MAX_TTL`) |
| `auth.skip_confirm` | `false` | skip `exec`'s terminal `y/N` prompt |
| `auth.auto_mint_token` | `false` | MCP: one approval mints a 1h session token ([Approvals and session tokens](../security/approval-and-tokens.md)) |
| `auth.use_biometrics` | `true` on macOS (`None` defaults to true) | Touch ID unlock for the dedicated keychain |
| `auth.biometrics_only_when_locked` | `false` | skip Touch ID when the dedicated keychain is already unlocked |
| `auth.cli_enforce_policy` | `None` | **ignored**. Retained only so older configs still deserialize cleanly. |
| `keyring.dedicated` | `None` (`false`) | macOS: use a dedicated `.keychain-db` file |
| `keyring.name` | `""` (`nokey` when dedicated) | dedicated keychain file name |

### Loading and strict validation

- **`config::load` / `load_from_dir`** (used at startup by `AppContext::load`):
  - Missing or empty/null files return `Config::default()`.
  - Unknown YAML keys are ignored, and explicit YAML `null` values on scalar/struct fields fall back to their defaults via `deserialize_null_*` helpers.
  - A parse error prints a stderr warning and continues with `Config::default()`.
- **`config::load_strict` / `parse_strict`** (used by `nokey config validate [--json]` in `crates/nokey-cli/src/commands/config.rs`):
  - Uses `serde_ignored` to reject unknown YAML keys (`ConfigError::UnknownField`).
  - Rejects empty/comment-only files (`EOF`) and invalid or removed `auth.default_method` values (`oauth`, `both`).
  - `nokey config validate` also strictly validates `policies.yaml`.

### Config can only add gates

`config.yaml` is an ordinary user-writable file, so nothing in it can weaken a gate:

- `auth.default_method: none` never disables a stored PIN (`resolve_auth_method` forces `pin` whenever `require_auth` or `store.has_pin()?` is true).
- `--auth-method` can add authentication, never remove it.
- `auth.cli_enforce_policy: false` is ignored; `nokey exec` always enforces the approved policy.

See [Threat model](../security/threat-model.md).

Related: [CLI command reference](cli-commands.md), [Secret storage](../architecture/secret-storage.md), [Audit log](../security/audit-log.md).
