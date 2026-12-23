---
type: architecture
title: Secret storage
description: How nokey stores secrets through KeyringStore, SecretProvider, and LocalTrustStore in nokey-provider. Covers backend selection per OS and via --backend/NOKEY_BACKEND, secret-name validation and the reserved __nokey_ namespace for nokey's own trust anchors, in-memory caching, verified rename, and migration of the JWE file backend's directory.
tags: [keyring, storage, backends, secrets, validation]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-b352a8bff92479114391b4f3
    resource: repo://crates/nokey-core/src/config.rs
  - id: openwiki-source-aadddba68590e89994959322
    resource: repo://crates/nokey-core/src/trust.rs
  - id: openwiki-source-9c243a85e09b99424054b864
    resource: repo://crates/nokey-provider/src/file/migrate.rs
  - id: openwiki-source-2afb90cf85b1d14d6134e35a
    resource: repo://crates/nokey-provider/src/linux/keyctl.rs
  - id: openwiki-source-042949ed74bc5d34f019d9a2
    resource: repo://crates/nokey-provider/src/store.rs
  - id: openwiki-source-7571d6e2c57448f313daab00
    resource: repo://crates/nokey-provider/src/traits.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Secret storage

Every user secret and every piece of nokey's own sensitive state (PIN hash, auth failure counter, policy and config approvals, audit keys, proxy CA key, remote server credential, migration sentinels) is managed by `KeyringStore` in `crates/nokey-provider/src/store.rs`.

`KeyringStore` separates two traits (`crates/nokey-provider/src/traits.rs`):

- **`SecretProvider`** (async): user-facing secrets (`get_raw`, `get_many_raw`, `set_raw`, `delete_raw`, `list_keys`).
- **`LocalTrustStore`** (sync, extending `nokey_core::trust::InternalKvStore`): strictly local `__nokey_*` trust anchors, keeping `nokey-core` synchronous with no Tokio dependency.

Commands obtain a `(KeyringStore, KeyringHandle)` pair from `open_keyring` in `crates/nokey-cli/src/keyring.rs`. Usually one backend serves both traits. With an approved `remote:` block, `KeyringStore::with_secrets` swaps the `SecretProvider` half for a Vault or OpenBao server and leaves the trust store local. If the block is unapproved or unusable, or `config.yaml` does not load, that half becomes a stand-in that refuses every operation ([Remote secret servers](remote-secrets.md)).

## Backends

`BackendKind` (`crates/nokey-provider/src/traits.rs`) and `open_keyring` (`crates/nokey-cli/src/keyring.rs`) select the backend:

- `service_name` defaults to `"nokey"`.
- An empty string or `"auto"` selects `BackendKind::Auto`, which picks the OS-native backend: macOS Keychain on macOS, `LinuxProvider::auto` (Secret Service / keyctl) on Linux, Windows Credential Manager on Windows, and the JWE `file` backend on other platforms.
- A named backend restricts nokey to that specific provider.

| Backend | Platform / Implementation |
|---|---|
| `""` / `auto` | Platform default (recommended) |
| `keychain` | macOS Security.framework keychain (login or dedicated `.keychain-db`; see [macOS dedicated keychain](macos-keychain.md)) |
| `secret-service` | Linux freedesktop Secret Service over pure-Rust D-Bus (`oo7` / `zbus`) |
| `keyctl` | Linux kernel `keyctl` keyring (`linux-keyutils`, user scope) |
| `wincred` | Windows Credential Manager |
| `file` | JWE-encrypted files in `~/.config/nokey/keyring`, password prompted on the terminal |
| `memory` | In-memory provider (primarily for tests) |

Keys that the `keyctl` backend adds give everything to a possessor, and view, read and search to the owning user (`new_key_perms` in `crates/nokey-provider/src/linux/keyctl.rs`). Kernel defaults would let a process that does not possess the user keyring, such as a CI runner, store a key and never read it back. The cost is that **any process running as the user can read those keys**, including nokey's own `__nokey_*` entries. Because only a possessor may change permissions, a key is first added to the thread keyring, given its permissions there, then linked into the user keyring.

Previously supported Go backends (`pass`, `passage`, `kwallet`, `1password`, `op`, `op-connect`, `op-desktop`) are explicitly rejected by `BackendKind::from_str` with an error explaining how to back up and restore into a supported backend.

Selection precedence (`AppContext::load` in `crates/nokey-cli/src/app.rs`), highest first:

1. the global `--backend` flag;
2. the `NOKEY_BACKEND` environment variable;
3. `default_backend` in `config.yaml`.

## Names and the reserved namespace

`nokey_core::trust::validate_secret_name` (`crates/nokey-core/src/trust.rs`) enforces that user secret names:

- are non-empty and at most 128 bytes;
- match `^[A-Za-z0-9_][A-Za-z0-9_.-]*$`;
- do not start with `__nokey_` (`RESERVED_PREFIX`);
- are not rejected by `env::reserved_secret_name` (see [Command execution and output redaction](exec-and-redaction.md#reserved-variable-names)).

nokey stores its own state in `LocalTrustStore` under the `__nokey_` prefix:

- `__nokey_pin_hash__` and `__nokey_auth_failures__` (PIN hash and backoff state);
- `__nokey_audit_encryption_key__` (audit log key);
- `__nokey_policy_approval_v2__` (approved `policies.yaml` SHA-256 and time), plus the retired `__nokey_policy_digest__` ([Policy file](../security/policies.md#digest-approval));
- `__nokey_config_floor__` and `__nokey_remote_approved__` (approved security settings and remote server; see [Config approval](../security/config-approval.md));
- `__nokey_remote_credential__` (credential for the remote server);
- `__nokey_proxy_ca_key__` (proxy CA private key);
- `__nokey_keychain_migrated__` and `__nokey_migrated_to_dedicated__` (migration sentinels).

`KeyringStore` enforces strict isolation:

- User methods (`set`, `get`, `get_bytes`, `get_many`, `get_all`, `delete`, `rename`) reject any `__nokey_*` key (`check_user_key_readable` / `validate_secret_name`) and never touch `trust`.
- `list()` filters out `__nokey_*` keys, sorts, and deduplicates so `nokey list` and MCP `list_secrets` never expose internal state.
- Internal methods (`get_internal`, `set_internal`, `delete_internal`, `get_internal_bytes`, `set_internal_bytes`) require the `__nokey_` prefix (`check_internal_key`) and route exclusively to `LocalTrustStore`.

## Reads, caching, and access prompts

- `KeyringStore` caches retrieved secret bytes (`Zeroizing<Vec<u8>>`) in an `RwLock<BTreeMap<...>>` for the lifetime of the store.
- On a macOS dedicated-keychain store, every uncached read first runs the `unlock_hook`, then the one-time `trust_build_hook` (`std::sync::Once`). A failed unlock fails the read and skips the trust pass. `list()` invokes neither. See [macOS dedicated keychain](macos-keychain.md#developer-id-keychain-handover).
- `get_many(keys)` serves cached hits and fetches only the remaining requested keys from the provider, avoiding unnecessary OS access prompts for unrelated items.
- `get_all()` calls `list()` followed by `get_many(&keys)`.
- `LocalTrustStore::has_item` reports whether an internal key exists. On macOS it looks only for the name, because reading a value from a dedicated keychain asks for Touch ID even when the item is missing.
- `has_pin()` fails closed: any error other than `NotFound` is returned as an error rather than treated as "no PIN configured".

## Rename

Because keyrings lack an atomic rename, `KeyringStore::rename(old_key, new_key)` (`crates/nokey-provider/src/store.rs`):

1. Validates `old_key` (not `__nokey_*`), `new_key` (`validate_secret_name`), and rejects `old_key == new_key`.
2. Checks whether `new_key` already exists via `list_keys` rather than reading values, avoiding an access prompt.
3. Reads `old_key`, writes `new_key`, and reads `new_key` back to verify constant-time byte equality (`subtle::ConstantTimeEq`).
4. Only then deletes `old_key`. If verification or deletion of `old_key` fails, `new_key` is deleted to roll back. Both names remain only if that rollback fails too, and the error then says so.

Because policy rules match secret names, renaming can change which commands may read a secret; MCP `rename_secret` therefore always requires human approval ([MCP server](mcp-server.md)).

## File backend directory and migration

The JWE `file` backend (`crates/nokey-provider/src/file/`) treats every file in its directory as an encrypted secret, so it stores entries in `<home>/.config/nokey/keyring` rather than `<home>/.config/nokey`.

On every `open_keyring` call (`crates/nokey-cli/src/keyring.rs`), `migrate_file_backend_dir` (`crates/nokey-provider/src/file/migrate.rs`) runs a one-time idempotent migration from `<home>/.config/nokey` to `<home>/.config/nokey/keyring`:

- No-ops if `new_dir` already exists, `old_dir` is absent, or there are no candidate files.
- Skips `RESERVED_CONFIG_FILES` (`config.yaml`, `policies.yaml`, `policies.approved.yaml`, `audit.log`, `audit.lock`, `chain_head.json`, `session_ticket`), dotfiles, and subdirectories.
- Moves each candidate via `safe_move_file`: copy to `<dst>.tmp`, `sync_all()`, verify exact byte length, atomic rename, and only then remove the source file. Any failure leaves the original intact.

## Tests

- `crates/nokey-provider/src/store.rs` and `crates/nokey-provider/tests/platform_tests.rs`: `KeyringStore` isolation, caching, `get_many`, and rename rollback using `MemoryProvider`.
- `crates/nokey-provider/tests/compat_file_keyring.rs`: JWE wire-format compatibility with Go `byteness/keyring` file entries.
- `crates/nokey-provider/src/file/migrate.rs` (unit tests): directory migration and `safe_move_file`.
- `crates/nokey-core/src/trust.rs` (unit tests): `validate_secret_name` and `InternalKvStore`.
- `crates/nokey-provider/tests/linux_keyctl.rs`: the kernel keyring provider. `crates/nokey-provider/tests/conformance.rs`: one behaviour suite for every provider.

Related: [macOS dedicated keychain](macos-keychain.md), [Remote secret servers](remote-secrets.md), [Architecture overview](overview.md), [Configuration](../reference/configuration.md), [Threat model](../security/threat-model.md).
