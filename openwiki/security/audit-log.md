---
type: security
title: Audit log
description: nokey's optional encrypted audit log in nokey-core::audit. Covers recorded fields (secret names, never values), the XSalsa20-Poly1305 HMAC-chained append-only file and chain_head.json checkpoint, keyring-backed encryption key, in-process and advisory file locking, lazy compaction and retention, legacy migration, and fail-closed audit clear.
tags: [security, audit, logging, hmac, encryption]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-9a805139d6b010e7c04780fc
    resource: repo://crates/nokey-cli/src/commands/audit.rs
  - id: openwiki-source-9625b408445509cde4538042
    resource: repo://crates/nokey-cli/src/commands/mcp.rs
  - id: openwiki-source-77ff8364f6101bc999f66d62
    resource: repo://crates/nokey-cli/src/commands/proxy.rs
  - id: openwiki-source-72e918ceebf8de6b21b41346
    resource: repo://crates/nokey-core/src/audit.rs
  - id: openwiki-source-144a34662b200e97ca2652a6
    resource: repo://crates/nokey-core/src/filelock.rs
  - id: openwiki-source-6cebfac20c5a9875ce796704
    resource: repo://crates/nokey-core/src/floor.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Audit log

`nokey-core::audit` (`crates/nokey-core/src/audit.rs`) maintains a tamper-evident record of secret access. It is **off by default**; enable it by setting `audit.enabled: true` in `config.yaml`. When disabled, all record hooks are no-ops.

A `config.yaml` edit cannot switch auditing off, or lower `max_entries` or `retention_days`, below the approved floor:

- **Nothing approved yet**: auditing stays on once the keyring holds an audit key.
- **After a `nokey config approve`**: the approved value decides. If auditing was off at that approval and turned on later, an edit can turn it off again, so approve again after turning it on.

The CLI, `audit` commands, MCP server and proxy all use the floored values. If the CLI cannot read the floor, it records the entry anyway. See [Config approval and the security floor](config-approval.md).

## Who records

| Source | Hook | Typical operations |
|---|---|---|
| CLI commands | `AppContext::record_audit` (`crates/nokey-cli/src/app.rs`), using the actual auth method | `exec`, `exec:policy_deny`, `exec:approval_denied`, `set`, `rename`, `delete`, `import`, `export`, `policy:approve`, `config:approve`, `remote:login`, `remote:logout`, `keychain:backup` |
| MCP server | `make_mcp_audit_fn` (`crates/nokey-cli/src/commands/mcp.rs`, auth method `keyring_acl`) | `mcp:exec`, `mcp:exec:approval`, `mcp:token_use`, `mcp:grant`, `mcp:auto_mint`, `mcp:mint_token`, `mcp:revoke_token`, `mcp:list_secrets`, `mcp:rename_secret` |
| Proxy | `make_proxy_audit_fn` (`crates/nokey-cli/src/commands/proxy.rs`, auth method `keyring_acl`) | `proxy:https`, `proxy:https:blocked`, `proxy:https:tunnel`, `proxy:http:blocked`, `proxy:unauthorized` |

A failed audit write prints a warning to stderr in `AppContext::record_audit` or is ignored in MCP/proxy callbacks — auditing never blocks or fails the audited operation.

## Entry contents

`AuditEntry` (`crates/nokey-core/src/audit.rs`) records:

- UTC `timestamp`;
- `operation`, `command`, and `auth_method`;
- `secret_names` (**names only, never values**);
- `success` and optional `error` message;
- OS `user`, `hostname`, and `pid`.

Token IDs are never logged in full: `revoke_token` records only a 6-byte SHA-256 fingerprint (`sha256:...`).

## Storage format

| Item | Where |
|---|---|
| Log | `<config_dir>/audit.log`, one base64 line per entry (mode `0o600`) |
| Checkpoint | `<config_dir>/chain_head.json` holding `{hmac, count}` |
| Encryption key | 32-byte base64 key in `LocalTrustStore` (`__nokey_audit_encryption_key__`), generated on first use and cached in `AuditContext`; `clear_in` does not delete it. See [Encryption key lifecycle](#encryption-key-lifecycle) |
| HMAC key | `HMAC-SHA256(enc_key, "nokey-audit-chain-v1")` (`derive_hmac_key`) |

Each line is `base64(nonce(24) || XSalsa20-Poly1305(JSON{entry, prev_hmac}))`.

**Chain:** Each `StoredEntry` embeds `prev_hmac`, the HMAC-SHA256 of the previous *encrypted line* (or 64 hex zeros `ZERO_HMAC` for the first entry). After appending, `save_chain_head` atomically updates `chain_head.json` with the new line's HMAC and count.

**Verification:** `AuditContext::load_in` → `read_and_verify_file` returns entries plus human-readable **warnings** rather than failing hard (printed by `audit list` and `audit export`):

- malformed base64 or JSON lines;
- `prev_hmac` mismatches (**chain breaks**);
- decryption failures (if every line fails, suggests `nokey audit clear` in case the key was reset; partial failures warn of tampering);
- line count below checkpoint (**truncation**) or above checkpoint (**appended entries**);
- final line HMAC differing from checkpoint (**last-entry tampering**).

## Encryption key lifecycle

`load_or_create_encryption_key` creates a new key **only when the store reports `StoreError::NotFound`**. `load_in` and `record_in` both probe first with `create = false`, where a missing key returns `None`, then take the directory lock and call `get_or_create_encryption_key` (`create = true`), which generates 32 random bytes from the OS RNG and stores them. A loaded or created key is cached in `AuditContext`. Any other read failure, such as a denied keychain prompt or a backend error, returns an error and writes nothing. Overwriting the key after a transient failure would make every existing log line undecryptable, so a failed read keeps the stored key and the operation fails with `AuditError::Keyring` instead (for CLI recording, a stderr warning from `AppContext::record_audit`).

## Concurrency (`AuditContext` and `filelock`)

- `AuditContext::record_mu` serializes the load-head → append → save-head sequence across threads in one process (such as concurrent MCP calls).
- `lock_audit_dir` takes an exclusive advisory lock (`nokey_core::filelock::FileLockGuard`, backed by `std::fs::File::lock`) on `<config_dir>/audit.lock` across processes. The lockfile is never deleted so concurrent processes always lock the same inode.
- `record_in` fetches an existing encryption key *before* taking the cross-process lock so a slow keychain prompt does not block other nokey processes; only first-time key creation happens under the lock.
- `load_in` uses `lock_audit_dir_for_load`, falling back to unlocked reading if the lockfile cannot be created.

## Retention and compaction

`audit.max_entries` (default `1000`) and `audit.retention_days` (default `90`; `<= 0` disables the age cutoff) are applied lazily. When `head.count >= 2 * max_entries`, `compact_file` reads and verifies the log, applies retention (`apply_retention_policy`), re-encrypts survivors with a fresh chain into a temp file, atomically renames it over `audit.log`, and resets `chain_head.json`.

## Clearing and migration

- `nokey audit clear` (`crates/nokey-cli/src/commands/audit.rs`) checks `store.has_pin()?` (fail-closed) and requires PIN authentication whenever a PIN is configured or `require_auth` is true. `AuditContext::clear_in` removes `audit.log`, `chain_head.json`, and legacy keyring entries (`__nokey_audit_log__`, `__nokey_audit_chain_head__`), leaving `__nokey_audit_encryption_key__` intact.
- Legacy keyring-stored audit logs and chain heads are migrated to files once on first `record_in` (`migrate_from_keyring`, `migrate_chain_head_from_keyring`). If the checkpoint cannot be saved, the migration removes the new `audit.log` and keeps the keyring copy, so the next load retries in full.

## Tests

- `crates/nokey-core/src/audit.rs` (unit tests) and `crates/nokey-core/tests/compat_backup_audit.rs`: chain breaks, truncation, append detection, compaction, legacy migration, and Go wire-format compatibility. `read_failure_keeps_stored_encryption_key` uses a store whose reads always fail and checks that the stored key survives with both `create` values.
- `crates/nokey-core/src/filelock.rs` (unit tests): exclusive advisory locking.
- `crates/nokey-cli/tests/cli_integration.rs`: `audit list`, `audit export` (JSON/CSV), and `audit clear` PIN gate.

Related: [Configuration](../reference/configuration.md), [Config approval and the security floor](config-approval.md), [CLI command reference](../reference/cli-commands.md), [Threat model](threat-model.md).
