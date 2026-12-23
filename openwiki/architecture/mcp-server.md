---
type: architecture
title: MCP server
description: The nokey MCP server started by `nokey mcp serve`. Covers its seven tools, rmcp stdio transport, Handler dependency wiring, per-call order of policy check, token/approval gateway, secret read, redacted run and audit, ${{NOKEY:NAME}} placeholders, exec options, timeouts, and process-group killing.
tags: [mcp, server, exec, placeholders, approval, tokens]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-8feb3adf22028cfb9f6c3a2a
    resource: repo://crates/nokey-cli/src/app.rs
  - id: openwiki-source-9625b408445509cde4538042
    resource: repo://crates/nokey-cli/src/commands/mcp.rs
  - id: openwiki-source-492eec717b55ea00f0cf77dd
    resource: repo://crates/nokey-core/src/placeholder.rs
  - id: openwiki-source-c43902835364c54ec179cde7
    resource: repo://crates/nokey-core/src/policy.rs
  - id: openwiki-source-0b7a13486ae93a3b0282ac7d
    resource: repo://crates/nokey-mcp/src/handler.rs
  - id: openwiki-source-62727a5c386a4ac2e9af1202
    resource: repo://crates/nokey-mcp/src/proc.rs
  - id: openwiki-source-0185bffe828146c06196ea17
    resource: repo://crates/nokey-mcp/src/server.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# MCP server

`nokey mcp serve` (`crates/nokey-cli/src/commands/mcp.rs`) runs an MCP stdio server built on `rmcp` (`crates/nokey-mcp/src/server.rs`). `NokeyMcpServer` advertises tool capabilities (`list_changed = false`), sends `MCP_INSTRUCTIONS` during `initialize`, and routes every tool call to `nokey_mcp::Handler` (`crates/nokey-mcp/src/handler.rs`) with a per-request `RmcpRequester` for MCP elicitation and a `CancellationToken`.

## Wiring

`build_handler` (`crates/nokey-cli/src/commands/mcp.rs`) constructs a `Handler` from `nokey_mcp::Deps`:

| Dep | Provided by |
|---|---|
| `get_store` | `open_keyring` wrapped in `KeyringSecretStore` on a blocking thread, opening a fresh `KeyringStore` per call (see [Secret storage](secret-storage.md)) |
| `get_policy` | `PolicyStore::current`, which hot-reloads `policies.yaml` and verifies its SHA-256 digest against a fresh keyring read on each reload so approvals made in another terminal take effect immediately (`None` means no policy) |
| `approval_fn` / `remember_approval_fn` | `mcp_approval_fn` / `mcp_remember_approval_fn`: MCP elicitation followed by OS human presence confirmation (`presence::confirm`, fail-closed, no PIN fallback; see [Approvals and session tokens](../security/approval-and-tokens.md)) |
| `audit_fn` | `make_mcp_audit_fn`, recording encrypted audit entries under auth method `"keyring_acl"` when `audit.enabled` is true (see [Audit log](../security/audit-log.md)) |

`run_serve` applies the approved security floor **once, at start-up** (`secure_config` in `crates/nokey-cli/src/app.rs`), and the `Handler` keeps that config for the whole session. A looser `auth.auto_mint_token` or `audit.*` value in `config.yaml` is ignored until `nokey config approve`, and a running server picks up an approved change only when it restarts. If the floor cannot be read, the server does not start. See [Config approval and the security floor](../security/config-approval.md).

With an approved `remote:` block, `get_store` reads user secrets from that server while approvals and the audit key stay in the local keyring ([Remote secret servers](remote-secrets.md)).

State the `Handler` keeps in memory for the lifetime of the server process:

- `token_store: TokenStore` of minted lease tokens;
- `session_state: Mutex<SessionMintState>` holding the auto-minted session token ID and an in-flight `watch` broadcast for singleflight auto-minting;
- `grants: Mutex<HashMap<String, HashSet<String>>>` for "don't ask again this session" grants keyed by `policy::command_key`;
- `read_secrets: Mutex<BTreeMap<String, Zeroizing<String>>>` recording every secret value read so far during the server's lifetime.

`Handler::redaction_set` merges each call's secrets into `read_secrets` and returns the full accumulated map, so every exec call's output is redacted against **all secret values read during the server's lifetime**, preventing a value written to disk by an earlier call from leaking through a later one.

Unlike the CLI, the MCP server never prompts for a PIN. Access is gated by OS keyring ACLs, `policies.yaml`, and MCP elicitation + OS presence confirmation.

## Tools

`build_tool_router` (`crates/nokey-mcp/src/server.rs`) registers seven tools:

| Tool | Purpose | Gate |
|---|---|---|
| `list_secrets` | Secret names, one per line. | None (names only). Audited. |
| `rename_secret` | Renames a secret without overwriting an existing one. | **Always** an approval prompt (tokens cannot skip it, because policy rules match secret names). |
| `exec` | Runs a command with selected secrets **as environment variables**. Takes `only`/`except`. | Policy, then token or approval. |
| `exec_with_secrets` | Runs a command with `${{NOKEY:NAME}}` placeholders in `args` resolved to secret values. Secrets never enter the child environment. | Policy, then token or approval. |
| `mint_token` | Mints a short-lived lease for given secrets, `for` (command pattern), `ttl_seconds` (max 3600), and `max_uses`. | **Always** an approval prompt. |
| `revoke_token` | Revokes a token by ID. Audits only a 6-byte SHA-256 fingerprint (`sha256:...`). | None. |
| `list_tokens` | Lists active tokens (ID, secrets, remaining uses, expiry, command). | None. |

Both `exec` and `exec_with_secrets` refuse calls that would inject zero secrets (`ERR_NO_SECRETS`), because without a secret nothing would gate running an arbitrary command on the agent's behalf. Both return structured `ExecOutput` JSON alongside text content.

## Order of checks in an exec call

`Handler::handle_exec`:

1. Validate `command` (non-empty, no `..`), parse `args` (JSON array or JSON-encoded string array), parse `ExecOptions` (`cwd`, `stdin`, `env`, `separate_stderr`), validate `only`/`except` filter names, and clamp `timeout_seconds`.
2. Open the keyring and list secret names **without reading values**. Reject any caller `env` entry whose name matches a stored secret (`check_env_not_secret`, case-insensitive on Windows).
3. Filter names via `env::filter_names(&all_names, &only, &except)`. Refuse empty sets and any reserved secret name (`env::reserved_secret_name`).
4. Snapshot the policy once via `(self.get_policy)()`. Call `p.check(&command, &secret_names)`; on denial, audit and return the denial with a hint that only the user can change `policies.yaml`. The hint gives no rule to add, so an agent cannot use it to coach the user into widening its access.
5. Run `check_token_or_approval` with the same policy snapshot (below).
6. Read only the surviving secret values from the store. Refuse any value shorter than `MIN_REDACTABLE_LEN` (4 bytes) via `check_redactable`.
7. Build the child environment (`current_os_env` + `opts.env` + `secrets`, later entries overriding) and execute via `run_redacted_process` using `redaction_set(&secrets)`.
8. Record the audit entry and return structured + text `CallToolResult` via `exec_outcome`.

`Handler::handle_exec_with_secrets` differs in these ways:

- Refuses placeholders in `command` (`placeholder::contains_placeholder`) so a secret value cannot select the executable.
- Derives secret names from `placeholder::extract(&args)`.
- Checks policy **before opening the keyring**.
- Verifies referenced secrets exist (`require_secrets_exist`) before prompting.
- Shows unresolved placeholders in the approval prompt detail.
- Resolves placeholders (`placeholder::resolve`) only after approval, zeroizes temporary plain maps and resolved args after spawning, and never puts secrets in the child environment.

Placeholders match `\$\{\{NOKEY:([A-Za-z0-9_.\-]+)\}\}` (`crates/nokey-core/src/placeholder.rs`). `extract` returns unique, sorted names; `resolve` fails with `PlaceholderError::SecretsNotFound` if any referenced secret is missing.

### Token / approval gateway

`Handler::check_token_or_approval` evaluates in order:

1. **Explicit `token`**: `token_store.use_for(token_id, command, secret_names)` either accepts (recording `mcp:token_use`) or rejects with a specific reason (e.g., `wrong_command`).
2. **Cached auto-minted session token**: `use_session_token(secret_names)` reuses the session token if still valid for all requested names, clearing it if expired/revoked.
3. **`token_required` policy**: if `p.requires_token(command, secret_names)` is true and no token was supplied, refuse and instruct the caller to call `mint_token`.
4. **Approval requirement**: with **no policy, every call that touches a secret requires approval**; otherwise `p.requires_approval(command, secret_names)` decides (so `approval: never` skips prompting).
5. **Session grant**: `granted(command, secret_names)` succeeds if the user previously chose "don't ask again" for that command covering all requested names.
6. **`auth.auto_mint_token`**: `try_auto_mint` serializes concurrent callers via a `watch` channel (`FlightGuard`), prompts once (timing out after `DEFAULT_AUTO_MINT_PROMPT_TIMEOUT` = 3 minutes) to mint a 1-hour (`AUTO_MINT_TTL_SECS` = 3600), unlimited-use, any-command (`"*"`) token covering all stored secrets. If declined or timed out, it falls through to the per-call prompt.
7. **Per-call rememberable prompt**: calls `remember_approval_fn`; if `remember` is returned `true`, stores a session grant and audits `mcp:grant`.

## Exec options and process execution

`exec_options_param` (`crates/nokey-mcp/src/handler.rs`) and `run_redacted_process` (`crates/nokey-mcp/src/proc.rs`) enforce:

- **`cwd`**: must be an absolute path, contain no `..` segments, and exist as a directory; cannot be paired with a relative command path containing `/` or `\`.
- **`stdin`**: passed via a piped writer if non-empty; otherwise `Stdio::null()` because the server's own stdin is the JSON-RPC transport.
- **`env`**: non-secret extras whose names must be valid env identifiers, not `env::reserved`, and not colliding with any stored secret name.
- **`separate_stderr`**: splits the 1 MiB output cap into 512 KiB stdout + 512 KiB stderr and returns stderr under a `[stderr]` heading.
- **Timeout and process-group kill**: `timeout_seconds` defaults to 30 (`DEFAULT_TIMEOUT_SECS`) and clamps to 300 (`MAX_TIMEOUT_SECS`) with a notice. On Unix, the child is placed in its own process group (`cmd.process_group(0)`) and timeout/cancellation sends `SIGKILL` to the entire process group via `kill_process_group`; on Windows only the direct child is killed. `KILL_WAIT_DELAY` (2s) bounds waiting on process exit and pipe draining if grandchildren keep pipes open.
- **Output cap and redaction**: `CappedBuffer` (1 MiB `MAX_OUTPUT_BYTES` plus `6*longest+4` slack) and `cap_output` redact and truncate without leaking boundary fragments (see [Command execution and output redaction](exec-and-redaction.md)).

## Tests

- `crates/nokey-mcp/tests/handler_tests.rs`: tool handlers, policy enforcement, token/approval gateway, auto-mint singleflight, and output capping.
- `crates/nokey-mcp/tests/mcp_protocol_tests.rs`: `rmcp` protocol dispatch, tool schemas, and elicitation roundtrips.
- `crates/nokey-core/tests/proptest_placeholder.rs`: property tests for placeholder extraction and resolution.

Related: [Command execution and output redaction](exec-and-redaction.md), [Architecture overview](overview.md), [Approvals and session tokens](../security/approval-and-tokens.md), [Policy file](../security/policies.md).
