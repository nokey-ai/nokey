---
type: security
title: Human presence, PIN and sessions
description: The CLI's human-only gates. Covers the OS presence dialog (macOS LocalAuthentication), confirm_human fallback to a fresh PIN, fail-closed has_pin error propagation, presence confirmation before setting the first PIN, Argon2id PIN hashing with TTY-only verification and keyring-backed backoff, and mtime-bound PIN session tickets.
tags: [security, pin, presence, touch-id, session, authentication]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-48b31b33b4c5c30263d43e94
    resource: repo://crates/nokey-cli/src/commands/auth.rs
  - id: openwiki-source-6ed81424946cb4e081dccbbe
    resource: repo://crates/nokey-cli/src/commands/config.rs
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-5b95cbef9dae9200dec37870
    resource: repo://crates/nokey-cli/src/commands/export.rs
  - id: openwiki-source-7831cddca984d626e6c69e47
    resource: repo://crates/nokey-cli/src/commands/remote.rs
  - id: openwiki-source-99ea5dcab92dbbb12d979708
    resource: repo://crates/nokey-cli/src/gate.rs
  - id: openwiki-source-b0c97d9ba57cf06fe1ee195a
    resource: repo://crates/nokey-core/src/auth.rs
  - id: openwiki-source-2e592df91ee5a06dc7b040ec
    resource: repo://crates/nokey-core/src/session.rs
  - id: openwiki-source-058f450021d56cd2faf793a4
    resource: repo://crates/nokey-provider/src/presence/darwin.rs
  - id: openwiki-source-f1c244a8f241a64a8354ff9f
    resource: repo://crates/nokey-provider/src/presence/other.rs
  - id: openwiki-source-042949ed74bc5d34f019d9a2
    resource: repo://crates/nokey-provider/src/store.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Human presence, PIN and sessions

nokey's threat model assumes that *another program running as the user* (such as an AI coding agent) may invoke `nokey`. Such a program can answer a `y/N` prompt on stdin, answer its own MCP elicitation, or allocate a pseudo-terminal. Checks that must prove a human is present therefore rely on factors that program cannot supply:

1. the **OS presence dialog**;
2. a **fresh PIN** entered at a real terminal.

## Presence dialog (`nokey-provider::presence` + `nokey-macos-sys`)

`presence::confirm` / `presence::confirm_blocking` (`crates/nokey-provider/src/presence/`) invokes the OS authentication dialog:

- **macOS (`darwin.rs` + `crates/nokey-macos-sys/c/presence.m`)**: evaluates `LAPolicyDeviceOwnerAuthentication` (Touch ID where enrolled, otherwise login password). Without a GUI session or passcode, returns `PresenceError::Unavailable`. Cancellation or failure returns `Cancelled` or `Failed`.
- **Non-macOS (`other.rs`)**: always returns `PresenceError::Unavailable`, so callers fail closed (or fall back to a fresh PIN on the CLI).

## `confirm_human` (`crates/nokey-cli/src/gate.rs`)

The CLI's single gate for sensitive actions:

1. Invoke `(deps.presence_confirm)(reason)`. Success, or any error other than `PresenceError::Unavailable`, is final.
2. If the dialog is unavailable, check `store.has_pin()?` (**fail-closed**: any keyring read error other than `NotFound` aborts rather than treating the store as having no PIN).
3. If a PIN is configured, require a fresh PIN entry via `(deps.auth_authenticate)(&stored_hash, Some(store))`, **never accepting a session ticket**. When `pin_follows` is true, the caller is immediately about to prompt for the PIN itself, so `confirm_human` defers the prompt to the caller.
4. If no PIN is configured, refuse and suggest `nokey auth setup`.

`confirm_human_by` is the same gate, and also returns how the person confirmed: `"presence"` or `"pin"`. Use it when the audit entry should record that.

Callers:

- `exec`: when no policy exists and secrets are selected, or when the matching rule does not resolve to `approval: never`;
- `export`;
- `policy approve` (both approving `policies.yaml` and approving running with no policy);
- `config approve` ([Config approval and the security floor](config-approval.md));
- `remote logout`, and `remote login` when it replaces a stored credential;
- `proxy start`;
- `keychain backup`;
- `rename`;
- `delete`, `set`, and `import` when mutating or removing *existing* secrets (`confirm_secret_change` in `crates/nokey-cli/src/gate.rs`), because policy rules match names and commands trust stored values.

The MCP server runs `presence::confirm` after elicitation with **no PIN fallback** ([Approvals and session tokens](approval-and-tokens.md)).

## PIN (`nokey-core::auth` and `nokey-cli/src/commands/auth.rs`)

**Setup (`nokey auth setup`):**

- Checks `store.has_pin()?` (fail-closed) and refuses if a PIN is already set.
- **Presence gate before setting the first PIN**: calls `(deps.presence_confirm)("set a PIN for nokey")`. Where a presence dialog exists (macOS), refusing or cancelling it blocks setup so a program cannot silently set a PIN and later answer its own PIN prompts. Only `Ok(())` or `PresenceError::Unavailable(_)` lets setup proceed.
- Requires an interactive terminal and a PIN of at least `MIN_PIN_LEN` (4) characters, entered twice.
- Hashes the PIN with **Argon2id** (`t=3`, `m=65536` KiB = 64 MiB, `p=2`, 32-byte key, 16-byte random salt) into `$argon2id$v=19$...` and stores it in `LocalTrustStore` under `__nokey_pin_hash__`.
- `auth change` verifies the current PIN first (the only path that accepts legacy SHA-256 hashes via `verify_pin_or_legacy` so they can be upgraded) and clears any session ticket.
- `auth disable` verifies the current PIN, deletes `__nokey_pin_hash__`, and clears any session ticket.

**Fail-closed `has_pin()` (`crates/nokey-provider/src/store.rs`):**

`KeyringStore::has_pin()` returns `Ok(false)` *only* on `StoreError::NotFound`. Any other error (such as a locked keychain or declined OS prompt) is propagated so `exec`, `export`, `keychain backup`, `audit clear`, `confirm_human`, and `auth status` never skip a configured PIN on read failure.

**Verification (`authenticate_inner` in `crates/nokey-core/src/auth.rs`):**

- Checks brute-force backoff first (`check_backoff_at`).
- Refuses unless `prompter.is_terminal()` is true (`AuthError::NotTerminal`).
- Reads the PIN without echo into `Zeroizing<String>` and compares in constant time (`subtle::ConstantTimeEq`).
- Bounds Argon2id parameters parsed from the stored hash (`1..=16` time, `1..=16` threads, `8*threads..=1 GiB` memory, salt ≥ 8 bytes, key ≥ 16 bytes) and rejects legacy SHA-256 hashes (`AuthError::LegacyHash`) outside `auth change`.

**Backoff (`crates/nokey-core/src/auth.rs`):**

- Failed attempts are stored in `LocalTrustStore` under `__nokey_auth_failures__` (`FailureRecord { count, last_failure }`), shared across processes.
- Starting at `BACKOFF_THRESHOLD` (3) failures, attempts must wait `2^(count - 3)` seconds, capped at `MAX_DELAY_SECS` (60s).
- A successful verification clears `__nokey_auth_failures__`.

**Method resolution (`resolve_auth_method` in `crates/nokey-cli/src/gate.rs`):** `require_auth` or `store.has_pin()?` forces `"pin"`, regardless of `auth.default_method`. `--auth-method` may add `"pin"` but never downgrade `"pin"` to `"none"`.

## PIN session tickets (`nokey-core::session`)

After a successful PIN entry, `nokey exec` writes a sudo-style session ticket (`crates/nokey-core/src/session.rs`) so subsequent runs within `auth.session_ttl` (default `15m`, capped at `8h`) skip re-prompting. A longer TTL in `config.yaml` than the approved one is ignored:

- **File**: `~/.config/nokey/session_ticket`, mode `0o600`, written to a temp file, `sync_all()`ed, `set_modified(issued)`ed, and atomically persisted over any existing file or symlink.
- **Content**: 32-byte random hex token + `\n` + `HMAC-SHA256(key = pin_hash, token || issued_unix_secs_be)`.
- **Expiry**: derived from the file's mtime, which is bound into the HMAC so `touch`ing the file invalidates it.
- **`valid_in_at` rejects**:
  - non-regular files, symlinks, or FIFOs (via `symlink_metadata` before opening);
  - files swapped between `lstat` and `open` (`same_file` device/inode check);
  - group or world permission bits (`mode & 0o077 != 0` on Unix);
  - mtime more than `MAX_CLOCK_SKEW` (60s) in the future;
  - expired tickets (older than `ttl`, which are deleted);
  - files larger than `MAX_TICKET_SIZE` (1024 bytes).
- Changing or disabling the PIN invalidates existing tickets (and clears the ticket file).

Only `nokey exec` passes `use_session = true`; `nokey export` passes `use_session = false`, and `confirm_human` never accepts a session ticket.

## Tests

- `crates/nokey-core/src/auth.rs` and `crates/nokey-core/tests/compat_auth_session.rs`: Argon2id hashing, parameter bounds, backoff timing, and Go compatibility vectors.
- `crates/nokey-core/src/session.rs`: mtime tampering, symlinks, permissions, and TTL grammar.
- `crates/nokey-cli/tests/cli_integration.rs`: `auth setup` presence gate, fail-closed `has_pin`, `confirm_human`, `exec` vs `export` session behavior.

Related: [Approvals and session tokens](approval-and-tokens.md), [Config approval and the security floor](config-approval.md), [macOS dedicated keychain](../architecture/macos-keychain.md), [CLI command reference](../reference/cli-commands.md), [Threat model](threat-model.md).
