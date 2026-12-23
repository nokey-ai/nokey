---
type: architecture
title: macOS dedicated keychain
description: macOS-only storage features. Covers the nokey-macos-sys C/ObjC FFI layer, the opt-in dedicated .keychain-db file, Touch ID unlock, partition-list build trust, Developer ID keychain handover, lock settings, and the keychain migrate, to-dedicated, from-dedicated, backup, restore, and prune-orphan commands with sealed backups.
tags: [macos, keychain, touch-id, backup, migration, handover, keyring]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-b0209a1e1e67af241bc377b1
    resource: repo://crates/nokey-cli/src/commands/keychain.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-97fe0d88b9b929e0634bf267
    resource: repo://crates/nokey-core/src/backup.rs
  - id: openwiki-source-5552b49c7d797d3097ab7e05
    resource: repo://crates/nokey-macos-sys/c/buildtrust.c
  - id: openwiki-source-689df64042159352127502c8
    resource: repo://crates/nokey-provider/src/macos/buildtrust.rs
  - id: openwiki-source-16da1b1e5b78be4bd67615d0
    resource: repo://crates/nokey-provider/src/macos/handover.rs
  - id: openwiki-source-8766c1c7abd4f236e00bbeb4
    resource: repo://crates/nokey-provider/src/macos/keychain.rs
  - id: openwiki-source-d990cd7ea86ab86cd44f623a
    resource: repo://crates/nokey-provider/src/macos/settings.rs
  - id: openwiki-source-cbd6914f3052d0b47cf9e9c7
    resource: repo://crates/nokey-provider/src/macos/touchid.rs
  - id: openwiki-source-042949ed74bc5d34f019d9a2
    resource: repo://crates/nokey-provider/src/store.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# macOS dedicated keychain

On macOS, nokey stores secrets in the login keychain by default. Configuration can switch it to a **dedicated keychain**, a separate file at `~/Library/Keychains/<name>.keychain-db` that unlocks with Touch ID and locks automatically on sleep and idle.

All macOS Security.framework and LocalAuthentication.framework FFI is isolated in `crates/nokey-macos-sys` (`c/keychain_ops.c`, `c/buildtrust.c`, `c/handover.c`, `c/presence.m`), exposing safe Rust wrappers consumed by `crates/nokey-provider/src/macos/`. The `nokey keychain` subcommands live in `crates/nokey-cli/src/commands/keychain.rs`, and sealed backups live in `crates/nokey-core/src/backup.rs`. For cross-platform storage abstractions, see [Secret storage](secret-storage.md).

## Turning it on

`config.yaml` controls the dedicated keychain and biometrics (`crates/nokey-core/src/config.rs`):

```yaml
keyring:
  dedicated: true      # opt-in
  name: nokey          # optional; defaults to "nokey" when dedicated is true
auth:
  use_biometrics: true             # default true on macOS
  biometrics_only_when_locked: false
```

`open_keyring` (`crates/nokey-cli/src/keyring.rs`) resolves the dedicated flag and defaults the keychain name to `"nokey"` when `dedicated` is enabled and `keyring.name` is empty. `MacOsProvider::new` (`crates/nokey-provider/src/macos/keychain.rs`) resolves `~/Library/Keychains/<name>.keychain-db` via `settings::dedicated_keychain_path` (which is macOS-only).

`MacOsProvider::touch_id_active` returns `true` only when `dedicated && !keychain_name.is_empty() && use_biometrics`. Login-keychain access always ignores `use_biometrics`.

When `auth.biometrics_only_when_locked` is enabled, `use_biometrics` (`crates/nokey-cli/src/keyring.rs`) and `MacOsProvider::unlock_with_touch_id` check `settings::keychain_unlocked`, which calls `SecKeychainGetStatus` via `nokey_macos_sys::keychain_unlocked` without prompting. If the dedicated keychain is already unlocked, nokey skips the Touch ID prompt.

The keychain locks again on sleep and after five idle minutes, so one unlock does not last for the life of a process. `unlock_with_touch_id` treats an earlier Touch ID success as valid only while `settings::keychain_unlocked` still reports the keychain unlocked. A process that outlives the unlock therefore asks for Touch ID again, instead of leaving macOS to ask for the keychain password.

## Touch ID item

To unlock the dedicated keychain with Touch ID (`LAContext` `DeviceOwnerAuthentication`), `MacOsProvider` stores the dedicated keychain's unlock passphrase in the **login** keychain (`crates/nokey-provider/src/macos/touchid.rs`):

| Field | Value |
|---|---|
| Service | nokey `service_name` (default `"nokey"`) |
| Account | `com.nokey.biometrics` (`TOUCH_ID_ACCOUNT`) |
| Label | `Passphrase for <keychain_name>.keychain` (`touch_id_label`) |

macOS indexes generic-password items by service and account alone. A Touch ID item left behind by a *different* dedicated keychain has a different label, so lookup cannot match it and first-time setup fails with `errSecDuplicateItem`.

`touchid::find_stale_touchid_item` runs `/usr/bin/security find-generic-password` (reading attributes only, never secret data, so it never prompts) and parses the label. `nokey keychain to-dedicated` runs this check before migrating and refuses with the exact `security delete-generic-password` command when a stale item is present. `nokey keychain prune-orphan` (with `--dry-run`) removes a leftover Touch ID stash after a dedicated keychain file has been deleted manually.

## Build trust (partition lists)

Each macOS keychain item carries a partition list of code hashes allowed to read it without prompting. Certificate-signed non-Apple binaries are identified by `cdhash:<hex>`, so without updating partition lists, every nokey upgrade would cause macOS to prompt for the keychain password once per stored item.

`crates/nokey-provider/src/macos/buildtrust.rs` and `crates/nokey-macos-sys/c/buildtrust.c` handle this automatically:

1. `running_build_partition` reads the running binary's cdhash and certificate-signed flag via `nokey_macos_sys::self_cdhash`. Ad-hoc builds are skipped.
2. `trust_build` checks each item with `partition_missing` to collect accounts whose partition list lacks `cdhash:<hex>`.
3. If any items need updating, it reads the stored Touch ID passphrase from the login keychain and calls the private `SecKeychainItemSetAccessWithPassword` API (the same call used by `/usr/bin/security set-generic-password-partition-list`) to append the partition.

Without Touch ID set up there is no stored passphrase, so `trust_build` returns `Ok(0)` and macOS falls back to prompting per item. Only the partition list is updated; each item's trusted-application ACL still enforces nokey's signing identity.

## Developer ID keychain handover

Earlier releases signed with nokey's self-issued certificate created keychain items whose trusted-application ACLs do not trust Developer ID-signed releases. Because macOS refuses to edit an item's trusted-application list in place without prompting, `crates/nokey-provider/src/macos/handover.rs` and `crates/nokey-macos-sys/c/handover.c` perform a crash-safe handover when running under the earlier self-issued certificate (`RELEASE_CERT_REQUIREMENT`):

1. Serializes concurrent passes using an exclusive file lock at `<keychainPath>.lock` (`lock_handover` / `await_handover`).
2. Inspects each item's ACL via `nokey_macos_sys::trust_status` against `DEVELOPER_ID_REQUIREMENT` (Team ID `9RGYS99MSY`) and partition `teamid:9RGYS99MSY`.
3. For items that lack Developer ID trust, copies the value to a temporary `__nokey_staged__<account>` item, copies its partition list, deletes the original, re-creates `<account>` trusting `DEVELOPER_ID_REQUIREMENT` with `teamid:9RGYS99MSY`, and removes the staged copy. If a previous pass crashed mid-item, leftover `__nokey_staged__*` entries are recovered on the next run.

`MacOsProvider::trust_build_hook` packages `await_handover`, `trust_running_build`, and `handover_to_developer_id` into a single closure attached via `KeyringStore::with_trust_build_hook`. `KeyringStore` runs it once per dedicated-keychain store via `std::sync::Once` before the first uncached secret read (never during `list`), and any errors are logged as warnings rather than failing the operation.

**Unlock comes first.** The trust pass reads item access lists, and reading one while the keychain is locked makes macOS ask for the keychain password. `open_macos` (`crates/nokey-cli/src/keyring.rs`) therefore also attaches `MacOsProvider::unlock_hook` through `KeyringStore::with_unlock_hook`. The store runs it before the trust-build hook on every uncached read. If the unlock fails or is cancelled, the read fails and the trust pass does not run.

## Lock policy

`settings::apply_keychain_settings` (`crates/nokey-provider/src/macos/settings.rs`) runs `/usr/bin/security set-keychain-settings -l -u -t 300`, configuring the keychain to lock on sleep (`-l`) and after 300 seconds idle (`-u -t 300`). `keychain to-dedicated` applies these settings after copying and verifying secrets.

## Commands (`nokey keychain …`)

| Command | What it does |
|---|---|
| `migrate` | Re-creates keychain items with updated `TrustMode::SelfOnly` ACLs via `MacOsProvider::migrate_all_items`, then writes `__nokey_keychain_migrated__`. Supports `--dry-run`, `--yes`. No-op off macOS. |
| `to-dedicated` | Copies every non-internal secret from the login keychain into the configured dedicated keychain. |
| `from-dedicated` | Reverses `to-dedicated`. Refuses unless `__nokey_migrated_to_dedicated__` is present. Leaves the dedicated file on disk and prints the `security delete-keychain` command. |
| `backup --out FILE` | Checks `store.has_pin()?` (fail-closed), asks for human confirmation (`confirm_human`), loads every secret, strips `__nokey_*`, and writes a sealed backup blob. |
| `restore --in FILE` | Decrypts a backup and writes missing secrets. Supports `--dry-run` and `--password-stdin`. |
| `prune-orphan` | Removes a leftover `com.nokey.biometrics` Touch ID item when the dedicated keychain file is gone. Supports `--dry-run`. |

`to-dedicated` runs in order (`crates/nokey-cli/src/commands/keychain.rs`):

1. Require `keyring.dedicated: true`.
2. Confirm with `y/N` (unless `--yes`).
3. Check for a stale Touch ID item (`find_stale_touchid_item`) when biometrics are enabled.
4. Open login and dedicated keychains, load source secrets (PIN-gated if a PIN is set), and strip `__nokey_*` internal keys.
5. Write a sealed backup to `<config>/backups/v0.5.0-pre-migration-<UTC>.enc` unless `--no-backup` is passed.
6. Compare each secret against the destination: new, identical, or conflicting. **Abort without writing anything if any value conflicts.**
7. Write new secrets to the dedicated keychain.
8. Read every written value back from the destination provider itself (`secrets_provider().get_raw`) and compare it with the source. `dst_store.get` would only return the copy that `set` cached, so it could not reveal a bad write.
9. Apply lock settings (`-l -u -t 300`).
10. Write the `__nokey_migrated_to_dedicated__` sentinel last. Login-keychain entries remain in place.

`from-dedicated` verifies its writes the same way. When `config.yaml` has a `remote:` block, `migrate`, `to-dedicated`, `from-dedicated` and `prune-orphan` still work on the keychain, because they name it explicitly. `backup` and `restore` open the configured store, so they act on the server's secrets ([Remote secret servers](remote-secrets.md)).

`restore` enforces the same conflict semantics (any conflicting existing value aborts the entire restore without writing) and skips any backup key starting with `__nokey_` so a crafted backup cannot overwrite the PIN hash or migration sentinels. Backup and restore passphrases are read from a terminal prompt or `--password-stdin` (requiring non-terminal stdin), never from argv, and empty passphrases are rejected.

## Sealed backups (`nokey-core::backup`)

`crates/nokey-core/src/backup.rs` seals backups with wire layout `salt(16) || nonce(24) || XSalsa20-Poly1305(JSON(Payload))`:

- **KDF**: Argon2id (`Version::V0x13`, time 3, 64 MiB memory, 2 threads, 32-byte key), matching the PIN hash parameters.
- **Cipher**: NaCl secretbox (`crypto_secretbox::XSalsa20Poly1305`).
- **Payload**: JSON `{version, timestamp, secrets}` with `CURRENT_VERSION = 1` (`Drop` zeroizes `secrets`). `restore` rejects any other version.
- **Errors**: `decrypt` distinguishes `BackupError::BlobTruncated` (`< 56` bytes) from `BackupError::DecryptionFailed` (wrong password or tampered salt/nonce/ciphertext).
- **Atomic write**: `backup::write` creates parent directories with mode `0o700`, writes to a temp file with mode `0o600`, calls `sync_all()`, and atomically renames into place.

## Tests

- `crates/nokey-macos-sys/tests/ffi_smoke.rs`: macOS FFI smoke tests for keychain ops, partition lists, and code requirements.
- `crates/nokey-provider/tests/platform_tests.rs` and unit tests in `crates/nokey-provider/src/macos/`: dedicated keychain, Touch ID label parsing, and `touch_id_active` rules.
- `crates/nokey-core/tests/compat_backup_audit.rs` and `crates/nokey-core/tests/proptest_backup.rs`: golden Go-compatibility vectors and property tests for backup encryption/decryption.
- `crates/nokey-provider/src/store.rs` (unit tests): the unlock hook runs before the trust hook on every read path, and a failed unlock skips the trust pass.
- `crates/nokey-cli/tests/cli_integration.rs`: CLI `keychain` subcommand workflows with injected `RuntimeDeps` stubs.

Related: [Secret storage](secret-storage.md), [Human presence, PIN and sessions](../security/human-presence-and-pin.md), [CLI command reference](../reference/cli-commands.md), [Build, CI and release](../operations/build-test-release.md).
