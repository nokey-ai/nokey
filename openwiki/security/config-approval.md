---
type: security
title: Config approval and the security floor
description: How nokey stops an edit to config.yaml from loosening security settings or redirecting secrets. Covers the approved floor for seven settings, the all-or-nothing approval of the remote server block, the nokey config approve flow, what happens when config.yaml does not load, where code must use the secured config, and the limits of the design.
tags: [security, config, approval, floor, remote, trust-boundaries]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-6ed81424946cb4e081dccbbe
    resource: repo://crates/nokey-cli/src/commands/config.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-6cebfac20c5a9875ce796704
    resource: repo://crates/nokey-core/src/floor.rs
  - id: openwiki-source-7106bf9683a0a49d388d28ca
    resource: repo://crates/nokey-core/src/remote.rs
  - id: openwiki-source-77bc2a99a4446b51cb35cc2e
    resource: repo://crates/nokey-provider/src/presence/mod.rs
  - id: openwiki-source-23775c3de52f3ab95a13cb8b
    resource: repo://README.md
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Config approval and the security floor

Any program running as the user can rewrite `config.yaml`. nokey therefore records in the local keyring what a person approved, and compares the file with it. There are two kinds of approved state, because the settings fail differently:

| State | Keyring item | When the file differs |
|---|---|---|
| Security floor (`crates/nokey-core/src/floor.rs`) | `__nokey_config_floor__` | The **stricter** value of file and floor applies, with a warning. nokey keeps working |
| Remote destination (`crates/nokey-core/src/remote.rs`) | `__nokey_remote_approved__` | **Every user-secret operation is refused.** A server has no stricter side to fall back to |

`nokey config approve` updates both.

## The floor

| Setting | Stricter means |
|---|---|
| `audit.enabled` | on |
| `audit.max_entries` | higher |
| `audit.retention_days` | longer; zero or less keeps entries forever, so it is the strictest |
| `auth.session_ttl` | shorter |
| `auth.auto_mint_token` | off |
| `redact_by_default` | on |
| `require_auth` | on |

An edit can tighten these at once. Loosening needs approval.

**Tightening does not raise the floor.** The floor changes only when someone approves. If a setting is tightened in the file and never approved, a later edit can loosen it back to the floor. Run `nokey config approve` after tightening a setting to keep it.

Before anything is approved, the floor is the built-in defaults, with `audit.enabled` on if an audit key exists (`ConfigFloor::unapproved`). A keyring read error is an error, never "nothing approved", so a locked keyring cannot let looser file values through.

### Using it in code

`AppContext::secured_config` and `secure_config` (`crates/nokey-cli/src/app.rs`) return the config with the floor applied. **Read a covered setting from that result, never from `app.config`.** A new security setting that a file edit could loosen belongs in `ConfigFloor`: add it to `from_config`, `apply` and `config_with`, and to `describe` in `crates/nokey-cli/src/commands/config.rs`.

| Caller | When the floor is read |
|---|---|
| `exec`, `export`, `audit`, `proxy start` | per command; a read failure stops the command |
| `mcp serve` | once at start-up, for the whole session |
| `status` | per command; a read failure is a warning and the file's values are shown |
| `AppContext::record_audit` | per entry; a read failure means the entry is recorded |

## The remote destination

An edited `address` would send the server credential to someone else. An edited `mount`, `prefix` or `namespace` would swap the secrets. So the whole block, defaults filled in, must equal the approved record.

- Records are compared as text. A record written by a version with other fields never counts as an approval.
- **Removing an approved block is a change too.** Otherwise an edit could make nokey silently store secrets in the local keyring.
- An invalid block refuses secrets. It is not treated as missing.

Commands that need only the local trust store still work, including `config approve`. See [Remote secret servers](../architecture/remote-secrets.md) for the block and its credential.

## `nokey config approve`

`run_approve` in `crates/nokey-cli/src/commands/config.rs`:

1. Loads `config.yaml` **strictly**. A file that does not parse is never approved as the defaults.
2. Refuses a `remote:` block that is invalid or that this build cannot use.
3. Stops if the settings and destination are already approved.
4. Shows the settings, marks each one that is looser than now, and shows the old and new source of secrets if that changed. It warns about plain `http`.
5. Asks the person to confirm through `confirm_human` ([Human presence, PIN and sessions](human-presence-and-pin.md)).
6. Stores the floor, then the destination, and audits `config:approve` with what was loosened.

When the destination changes, the dialog names the server first. If the text would not fit in `MAX_REASON_BYTES` (400 bytes), the command refuses rather than approve something the dialog cut short.

## A config that does not load

If `config.yaml` exists but does not parse, nokey must not quietly use the defaults, because they may name another keyring. `AppContext::load` sets `Config::load_error`, and `check_config_loaded` then refuses every user-secret operation. A missing or empty file means the defaults.

## Limits

The approval protects only while nokey uses the same keyring. A program running as the user can prepare another keyring, with its own approval and credential, and point nokey at it through `NOKEY_BACKEND`, `--backend`, `service_name`, `keyring.*` or `HOME`. The user's credential is not in that keyring and is not sent, but a secret the user then stores would go to the wrong place. These keys cannot be covered, because the approval is in the keyring they select.

`policies.yaml` has its own approval: see [Policy file](policies.md#digest-approval).

## Tests

- `crates/nokey-core/src/floor.rs` and `remote.rs` (unit tests): stricter-value rules, read errors, block validation and record comparison.
- `crates/nokey-cli/tests/cli_integration.rs`: floor behaviour through the commands.
- `crates/nokey-cli/tests/remote_exec.rs`: approval, change and removal of a remote block, unloadable config and the dialog text.

Related: [Configuration](../reference/configuration.md), [Policy file](policies.md), [Audit log](audit-log.md), [Threat model](threat-model.md).
