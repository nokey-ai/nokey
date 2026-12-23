---
type: security
title: Policy file
description: The semantics of policies.yaml in nokey-core::policy. Covers rules mapping command patterns to secret patterns, approval modes and token_required, command-key matching (bare name versus absolute path), fail-closed behavior with or without a policy, the refusal of YAML that could look different from what it does, keyring-anchored approval records and change display in nokey policy approve, and hot reload in PolicyStore.
tags: [security, policy, approval, rules, digest]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-9625b408445509cde4538042
    resource: repo://crates/nokey-cli/src/commands/mcp.rs
  - id: openwiki-source-4f8e147f778323d21d398589
    resource: repo://crates/nokey-cli/src/commands/policy.rs
  - id: openwiki-source-77ff8364f6101bc999f66d62
    resource: repo://crates/nokey-cli/src/commands/proxy.rs
  - id: openwiki-source-99ea5dcab92dbbb12d979708
    resource: repo://crates/nokey-cli/src/gate.rs
  - id: openwiki-source-a5cc6fd2664a0855a09dc733
    resource: repo://crates/nokey-core/src/approval.rs
  - id: openwiki-source-c43902835364c54ec179cde7
    resource: repo://crates/nokey-core/src/policy.rs
  - id: openwiki-source-0b7a13486ae93a3b0282ac7d
    resource: repo://crates/nokey-mcp/src/handler.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Policy file

`<config_dir>/policies.yaml` defines **which commands may receive which secrets**, whether human approval is required, whether a session token is required, and which hosts the proxy injects headers for. The implementation lives in `crates/nokey-core/src/policy.rs` and `crates/nokey-cli/src/commands/policy.rs`. The README's "Full reference" section has an annotated example, `testdata/compat/config_policy/policies_full.yaml` is a parsed one, and `nokey init` writes a starter file.

```yaml
approval: always            # global default for rules that omit approval
rules:
  - commands: ["gh"]
    secrets: ["GITHUB_TOKEN"]
    approval: never         # no prompt for this pair
  - commands: ["/usr/local/bin/terraform"]
    secrets: ["AWS_*"]
    token_required: true    # MCP only: requires a minted token
proxy:
  rules:
    - hosts: ["api.openai.com"]
      headers: { Authorization: "Bearer $OPENAI_API_KEY" }
```

Validation (`validate_policy` in `crates/nokey-core/src/policy.rs`):

- Every `Rule` must have non-empty `commands` and `secrets`.
- `approval` must be `always`, `never`, or omitted (`ApprovalMode::Unset`).
- Proxy rules are validated by `validate_proxy_rules` ([Secret-injecting proxy](../architecture/proxy.md#rules-in-policiesyaml)).
- `parse_strict` (used by `nokey config validate` and `nokey policy approve`) rejects empty files and unknown YAML keys via `serde_ignored`, and anything a person could not read faithfully before approving it:
  - hidden, control or text-direction characters, such as a terminal escape sequence that hides a rule (`check_displayable`). Windows line endings, a leading byte order mark and emoji variation selectors are allowed;
  - YAML anchors, aliases, tags and merge keys, which make a line mean something other than what it says (`check_plain_yaml`). Write repeated values out, and quote values that contain `&` or `!`.

## Evaluation

`Policy::check`, `Policy::requires_approval`, and `Policy::requires_token` evaluate per secret against `policy::command_key(command)`, and the **first matching rule** wins:

| Question | No policy (`None`) | No matching rule | Matching rule |
|---|---|---|---|
| `check`: allowed? | allowed at policy layer | **denied** (`PolicyError::Denied`) | allowed |
| `requires_approval` | handled by caller (see below) | **`true`** (fails closed) | `rule.approval`, falling back to global `policy.approval`. **Only an explicit `never` returns `false`**: if both are omitted, the rule prompts |
| `requires_token` | `false` | `false` | `rule.token_required` |

Empty `secret_names` are always allowed.

**No policy still requires human approval.** Both `nokey exec` (`crates/nokey-cli/src/commands/exec.rs`) and the MCP gateway (`crates/nokey-mcp/src/handler.rs`) treat `pol.is_none()` with non-empty secrets as requiring human approval (`confirm_human` on CLI; elicitation + presence on MCP), so removing `policies.yaml` or its approval can never remove the human gate.

`Denial::hint` tells the agent that only the user can change the policy, and not to edit the file. It deliberately gives **no rule to add and no command to run**, because agents relay what they read and were coaching users into widening the agent's own access. Keep new denial messages to the same rule.

### How commands are matched

`policy::command_key` leaves bare command names (like `gh`) unchanged, and converts path commands (containing `/` or `MAIN_SEPARATOR`) into a lexically cleaned absolute path **without reducing to the basename** (so `/tmp/evil/gh` never matches `gh`).

`policy::match_command(pattern, key)`:

- `"*"` matches every command.
- Bare-name patterns match only bare-name keys; path patterns match only path keys (`is_path(pattern) == is_path(key)`).
- Matching uses a pure-Rust `path_match` implementation matching Go's `path.Match` glob rules (`*`, `?`, `[...]`, `\`). Malformed patterns match nothing.

`TokenStore` and MCP session grants reuse `command_key` and `match_command` ([Approvals and session tokens](approval-and-tokens.md)).

### Where it is enforced

| Path | `check` | `token_required` | Approval |
|---|---|---|---|
| `nokey exec` | yes | refused outright (tokens exist only in MCP) | `confirm_human` unless the rule resolves to `never`, or when no policy is loaded |
| MCP `exec`, `exec_with_secrets` | yes, before reading values | must supply a valid token | elicitation + OS presence ([MCP server](../architecture/mcp-server.md)) |
| Proxy | rules come from approved policy | — | `approval: always` rejected; `proxy start` asks `confirm_human` once |

## Digest approval

Because `policies.yaml` is a user-writable file, **edits take no effect until a human approves them**:

- `nokey policy approve` (`crates/nokey-cli/src/commands/policy.rs`):
  1. Strictly parses `policies.yaml` via `policy::parse_strict`.
  2. Displays the file, its SHA-256 digest (`policy::digest`), and a line diff against the last approved version.
  3. Calls `confirm_human` with a summary: how many command and proxy rules there are, and how many never ask.
  4. Stores the approval (`crates/nokey-core/src/approval.rs`) and a copy of the file.
  5. Records audit event `policy:approve`.
- If `policies.yaml` was deleted while an approval is stored, `nokey policy approve` asks `confirm_human` to approve running without a policy and clears the approval.
- `policy::load_approved(config_dir, approved_digest)` applies the file only when `digest(&data) == approved_digest`, returning `PolicyError::NotApproved { path, removed }` for edited/unapproved files (`removed: false`) or a deleted file with a stored digest (`removed: true`).

### The approval record

`approval::load` returns one of three states:

| State | Keyring | Effect |
|---|---|---|
| `Approved` | `__nokey_policy_approval_v2__`: version, digest and time | The file applies if its digest matches |
| `Superseded` | Only the pre-0.14 `__nokey_policy_digest__` | Matches no file, so the policy must be approved again |
| `None` | Neither | Running without a policy is approved, or nothing ever was |

A malformed record, or one from another schema version, is an error and never `None`.

An older nokey can still read the same keyring. Each approval therefore first overwrites the old key with `superseded-by-v2`, which is not a digest, so an old release cannot go on applying a policy that has been replaced.

The copy in `<config_dir>/policies.approved.yaml` exists only to show changes. Any program can edit it, so `load_copy` ignores it unless its digest matches the approval. If saving it fails, the approval still stands.

How callers handle an unapproved policy:

- **CLI** (`gate::load_approved_policy`): `exec` and `proxy start` fail immediately with an error instructing the user to run `nokey policy approve`.
- **MCP** (`PolicyStore` in `crates/nokey-core/src/policy.rs`, wired in `crates/nokey-cli/src/commands/mcp.rs`):
  - On startup, `NotApproved` is non-fatal: logs a warning to stderr and runs with `None` (so every secret access prompts for approval).
  - On each request, `PolicyStore::current()` stats `policies.yaml` and reloads when existence, mtime, or size changes or while approval is pending, reading the approved digest from a fresh keyring store each time so an approval in another terminal takes effect immediately.
  - On a failed or unapproved reload, `PolicyStore` keeps the previously applied policy and warns once until the file or approval changes.

## Tests

- `crates/nokey-core/src/policy.rs` (unit tests), `crates/nokey-core/tests/compat_config_policy.rs`, and `crates/nokey-core/tests/proptest_policy.rs`: rule evaluation, `command_key`, `path_match`, `PolicyStore` hot reload, and proxy rule validation.
- `crates/nokey-core/src/approval.rs` and `crates/nokey-cli/src/diff.rs` (unit tests): approval states, retiring the old record, and the diff.
- `crates/nokey-cli/tests/cli_integration.rs`: `nokey policy approve`, `exec`, and `proxy start` enforcement.

Related: [Approvals and session tokens](approval-and-tokens.md), [Config approval and the security floor](config-approval.md), [MCP server](../architecture/mcp-server.md), [Secret-injecting proxy](../architecture/proxy.md), [Threat model](threat-model.md).
