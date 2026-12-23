---
type: security
title: Approvals and session tokens
description: How the MCP server obtains human consent. Covers two-step approval (MCP elicitation followed by OS presence dialog), Touch ID dialog formatting (spaced sections, session-grant scope), forged-line-resistant quoting and length caps, in-memory session grants, and the TokenStore lease lifecycle.
tags: [security, approval, elicitation, tokens, mcp, presence]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-9625b408445509cde4538042
    resource: repo://crates/nokey-cli/src/commands/mcp.rs
  - id: openwiki-source-99ea5dcab92dbbb12d979708
    resource: repo://crates/nokey-cli/src/gate.rs
  - id: openwiki-source-6cebfac20c5a9875ce796704
    resource: repo://crates/nokey-core/src/floor.rs
  - id: openwiki-source-fda0c4b595a9ad0ff2fb6a4b
    resource: repo://crates/nokey-core/src/token.rs
  - id: openwiki-source-ebb3453f2ebcce6e2680544a
    resource: repo://crates/nokey-mcp/src/approval.rs
  - id: openwiki-source-0b7a13486ae93a3b0282ac7d
    resource: repo://crates/nokey-mcp/src/handler.rs
  - id: openwiki-source-058f450021d56cd2faf793a4
    resource: repo://crates/nokey-provider/src/presence/darwin.rs
  - id: openwiki-source-f1c244a8f241a64a8354ff9f
    resource: repo://crates/nokey-provider/src/presence/other.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Approvals and session tokens

When an MCP call needs consent ([MCP server → Token / approval gateway](../architecture/mcp-server.md#token--approval-gateway)), nokey requires **two-step approval**. A **session grant** or **lease token** can then stand in for repeated approvals.

## Two-step approval

`crates/nokey-cli/src/commands/mcp.rs` wraps `nokey_mcp::approval` elicitation with OS human-presence confirmation:

- `mcp_approval_fn`: `approval::request_with_detail` followed by `presence::confirm`.
- `mcp_remember_approval_fn`: `approval::request_rememberable` followed by `presence::confirm` (passing `remember` to `presence_reason`).

1. **MCP elicitation (`crates/nokey-mcp/src/approval.rs`).** Sends a form `elicitation/create` request via `RmcpRequester`: `"nokey: \"CMD\" wants to access secret(s): …"`, followed by the detail block and `"Accept to approve, Decline to deny."`.
   - **Fail closed**: missing session (`NoActiveSession`), unsupported form elicitation (`NotSupported`), `Decline`, `Cancel`, cancellation, or any unexpected response denies access. Only `Accept` approves.
2. **OS presence dialog (`crates/nokey-provider/src/presence/`).** Because the MCP client answering elicitation may be the requesting agent itself, its `Accept` only lets the request reach the person at the machine. On macOS, `presence::confirm` evaluates `LAPolicyDeviceOwnerAuthentication` (Touch ID or login password) via `nokey-macos-sys`. On non-macOS platforms, `presence::other` always returns `PresenceError::Unavailable`.
   - Because the MCP server has no terminal, **there is no PIN fallback**: where no presence dialog is available, approval fails closed.

### Presence dialog layout (`presence_reason`)

`presence_reason` (`crates/nokey-cli/src/gate.rs`) formats the dialog text as blank-line-separated sections (`"\n\n"`):

1. `approve "<command>"`
2. Either `"for the rest of this session, with any arguments, directory, environment and input"` when `remember` is true (dropping the single-call detail so the broader session-wide scope is unmistakable), or the per-call detail capped at `MAX_REASON_DETAIL_BYTES` (200 bytes)
3. `secrets: <comma-separated names>`

A `"remember": true` choice from the MCP client is returned only *after* the presence dialog stating that session-wide scope has succeeded, so a grant can never skip the dialog or ride on a single-call prompt.

### Prompt text cannot be forged

Model-supplied values are rendered with Go `%q` quoting (`go_quote` in `crates/nokey-mcp/src/approval.rs` and `crates/nokey-cli/src/gate.rs`), escaping newlines and control characters so an agent cannot forge extra prompt lines:

| Helper | Shows | Cap |
|---|---|---|
| `quote` | one value | `MAX_DETAIL_VALUE_BYTES` (256 bytes) |
| `format_args` | command arguments | `MAX_DETAIL_ARGS_BYTES` (512 bytes) + hidden-byte count |
| `format_env` | extra environment variables (sorted) | `MAX_DETAIL_ARGS_BYTES` (512 bytes) + hidden-byte count |
| `format_stdin` | stdin length and preview | `STDIN_PREVIEW_BYTES` (64 bytes) |

In `exec_with_secrets`, arguments are formatted **before** `${{NOKEY:NAME}}` placeholders are resolved, so no secret value ever appears in a prompt.

## "Don't ask again this session" grants

`request_rememberable` adds a `"remember"` boolean checkbox (`"Don't ask again this session"`). When accepted and confirmed by the presence dialog, `Handler::grant` records the approved secret names under `policy::command_key(command)` in memory. Subsequent calls for the same command requesting a **subset** of those names skip prompting (`Handler::granted`, audited as `mcp:grant_use`). Grants accumulate per command and live only for the lifetime of the server process.

A grant replaces *only the prompt* — policy checks, `token_required`, and `approval: never` are evaluated first.

## Tokens (`nokey-core::token`)

`TokenStore` (`crates/nokey-core/src/token.rs`) is a thread-safe, in-memory, per-process store of lease tokens. Each token has a 32-byte random hex ID (`TOKEN_BYTES = 32`, 64 hex chars from `OsRng`) scoped to:

- `secrets: Vec<String>`
- `minted_for: String` (command glob pattern, defaulting to `"*"`)
- `expires_at: DateTime<Utc>` (`ttl_seconds` in `1..=3600`, `MAX_TTL_SECS = 3600`)
- `max_uses: i64` (`0` means unlimited until expiry)

**Minting (`mint_token`):** `MintRequest::validate` checks non-empty secrets, TTL bounds, non-negative `max_uses`, and a valid `for` glob, and `require_secrets_exist` verifies every secret exists *before* prompting. Minting always goes through two-step approval.

**Using a token (`TokenStore::use_for`):** checks in order:

| Check | `Reason` |
|---|---|
| Exists | `not_found` |
| Not expired | `expired` |
| Remaining uses (`max_uses == 0 \|\| uses_left > 0`) | `exhausted` |
| Covers every requested secret | `wrong_secret` |
| `minted_for` matches `policy::command_key(command)` | `wrong_command` |

On success, decrements `uses_left` (when `max_uses > 0`) and deletes exhausted tokens. Expired tokens are pruned on `mint` and `list`.

**Revoke and list:** `revoke_token` removes the token and audits only a 6-byte SHA-256 fingerprint (`sha256:...`). `list_tokens` returns active tokens sorted by ID.

**`token_required` and `auto_mint_token`:** Policy rules with `token_required: true` refuse calls without a valid token (and are refused outright on the CLI). `auth.auto_mint_token: true` loosens approvals, so it has no effect until `nokey config approve` records it ([Config approval and the security floor](config-approval.md)). The MCP server reads it once at start-up. With it on, the first call needing approval triggers a singleflight prompt (`try_auto_mint`, 3-minute prompt timeout) for a 1-hour, unlimited-use, any-command session token covering all stored secrets; declining falls through to the per-call prompt.

## Tests

- `crates/nokey-mcp/src/approval.rs` (unit tests) and `crates/nokey-mcp/tests/handler_tests.rs`: elicitation actions, fail-closed errors, quoting/caps, grants, and auto-mint singleflight.
- `crates/nokey-core/src/token.rs` (unit tests): `TokenStore` with injectable clock.
- `crates/nokey-provider/src/presence/other.rs` (unit tests): non-macOS fail-closed behavior.

Related: [MCP server](../architecture/mcp-server.md), [Human presence, PIN and sessions](human-presence-and-pin.md), [Policy file](policies.md), [Config approval and the security floor](config-approval.md), [Threat model](threat-model.md).
