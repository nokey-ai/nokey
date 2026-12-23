---
type: architecture
title: Command execution and output redaction
description: How nokey selects and validates secrets (only/except filtering, reserved variable names), builds a child process environment, runs the child with signal forwarding (direct or PTY), and redacts secret values and their encodings from output, both streaming (CLI) and buffered (MCP).
tags: [exec, redaction, environment, security, cli, mcp]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-a104a942dc17a8534fd0a3ca
    resource: repo://crates/nokey-cli/src/commands/exec.rs
  - id: openwiki-source-b352a8bff92479114391b4f3
    resource: repo://crates/nokey-core/src/config.rs
  - id: openwiki-source-825671f81fd11000abaf25a6
    resource: repo://crates/nokey-core/src/env.rs
  - id: openwiki-source-2b2f444aa71c39823c44aed0
    resource: repo://crates/nokey-core/src/sensitive.rs
  - id: openwiki-source-1578341ee7ca31ab5c51fa64
    resource: repo://crates/nokey-exec/src/exec.rs
  - id: openwiki-source-296b348404a1cc2661f17b30
    resource: repo://crates/nokey-exec/src/redact.rs
  - id: openwiki-source-0b7a13486ae93a3b0282ac7d
    resource: repo://crates/nokey-mcp/src/handler.rs
  - id: openwiki-source-62727a5c386a4ac2e9af1202
    resource: repo://crates/nokey-mcp/src/proc.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Command execution and output redaction

nokey hands secrets to a program as environment variables. Running a command takes three steps:

1. Select secret names, filter them, and reject reserved names (`nokey-core::env`).
2. Start the child with the loaded secrets merged into its environment, either directly (`nokey-exec::run_unredacted`) or behind a streaming redactor (`nokey-exec::run_redacted`).
3. Zeroize secret buffers on drop (`nokey-core::sensitive`).

The CLI `nokey exec` (`crates/nokey-cli/src/commands/exec.rs`) and the MCP `exec` / `exec_with_secrets` tools (`crates/nokey-mcp/src/handler.rs`) share the environment filtering and redaction crates. Each has its own process runner (`nokey-exec` for CLI, `nokey-mcp::proc` for MCP).

## Choosing secrets: only / except

`nokey_core::env::filter_names` filters a list of secret names before any secret values are read, and `filter_secrets` applies the same rules to a `BTreeMap<String, String>` of loaded values. Both reject `only` and `except` together. With `only`, a name that does not exist returns `EnvError::SecretNotFound` rather than being silently dropped; with `except`, every other secret is kept. Lists are comma-separated and trimmed by `parse_comma_separated`.

- Both the CLI (`crates/nokey-cli/src/commands/exec.rs`) and the MCP server (`crates/nokey-mcp/src/handler.rs`) list stored names first and call `env::filter_names` before reading values from the keyring. Only the selected secret values are ever read, avoiding unnecessary keyring accesses and macOS prompts for unrelated items.
- `nokey export` uses the same name-first filtering pattern.

## Reserved variable names

`crates/nokey-core/src/env.rs` maintains a case-insensitive denylist of 64 `RESERVED_NAMES` and 14 `RESERVED_PREFIXES` that a caller may not set in a child's environment. These cover variables that make a program load or execute other code, redirect its configuration, or route/trust traffic elsewhere:

- **Shells and loaders**: `PATH`, `BASH_ENV`, `ENV`, `IFS`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `PROMPT_COMMAND`, `ZDOTDIR`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`
- **Helper programs**: `PAGER`, `EDITOR`, `VISUAL`, `SSH_ASKPASS`, `LESSOPEN`, `LESSCLOSE`, `MAKEFLAGS`, `GIT_EXEC_PATH`, `GIT_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_PAGER`, `GIT_DIR`, `GIT_TEMPLATE_DIR`
- **Language runtimes and toolchains**: `NODE_OPTIONS`, `NODE_PATH`, `GOFLAGS`, `GOTOOLCHAIN`, `CLASSPATH`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `PERLLIB`, `TCLLIBPATH`, `RUSTC_WRAPPER`
- **Configuration redirectors**: `XDG_CONFIG_HOME`, `CURL_HOME`, `WGETRC`, `HOME`, `NETRC`, `GNUPGHOME`, `KUBECONFIG`, `DOCKER_CONFIG`, `GH_CONFIG_DIR`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG`, `AZURE_CONFIG_DIR`
- **Traffic, host, and TLS redirectors**: `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GH_HOST`, `DOCKER_HOST`, `AWS_ENDPOINT_URL`, `AWS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `GIT_SSL_NO_VERIFY`, `NODE_TLS_REJECT_UNAUTHORIZED`
- **Reserved prefixes**: `LD_`, `DYLD_`, `PYTHON`, `PERL5`, `RUBY`, `LUA_`, `GIT_SSH`, `GIT_CONFIG`, `DOTNET_`, `NPM_CONFIG_`, `GEM_`, `BUNDLE_`, `PIP_`, `CARGO_`

There are two checks:

- `env::reserved(name)` applies to environment variables passed directly by a caller (for example, the MCP `env` parameter in `exec_options_param`).
- `env::reserved_secret_name(name)` applies to stored secret names, because each secret becomes an environment variable. It exempts names ending in one of the five `CREDENTIAL_SUFFIXES` (`_TOKEN`, `_KEY`, `_SECRET`, `_PASSWORD`, `_AUTH`), so `CARGO_REGISTRY_TOKEN` or `NPM_CONFIG__AUTH` remain usable even under a reserved prefix.

Both CLI `exec` and MCP `exec` refuse to run when any selected secret has a reserved name.

## Merging the environment

`env::merge_environment` copies the current environment, omits any inherited variable whose key appears in `secrets`, and appends the secrets. **Secrets take precedence** over inherited variables of the same name. In `nokey-exec`, `apply_env_std` and `apply_env_pty` clear the child environment, copy non-colliding parent variables, apply `secrets`, and finally append `extra_env` (such as `--isolate` proxy variables), so `extra_env` wins over everything.

## Running without redaction: `nokey_exec::run_unredacted`

`run_unredacted` spawns the command with inherited stdin, stdout, and stderr. On Unix, a `SignalForwarder` listens for `SIGINT` and `SIGTERM` and forwards them to the child only after `child.spawn()` records the child PID via `set_pid`. On Windows, a one-time no-op Ctrl+C handler keeps the parent alive until the child exits. Exit codes propagate directly, with Unix signal termination mapped to `128 + signal`.

In `crates/nokey-cli/src/commands/exec.rs`, `run` stops the `IsolationGuard` proxy and drops the `Zeroizing<String>` secret map before returning the exit code to `main.rs`, which passes it to `std::process::exit`.

## Running with redaction: `nokey_exec::run_redacted`

Redaction is enabled when `--redact` is passed, or when `--redact` is omitted and `redact_by_default` is `true` (`crates/nokey-cli/src/commands/exec.rs`, `crates/nokey-core/src/config.rs`). `exec` reads that setting from the *secured* config, so an edit to `config.yaml` cannot switch an approved default off ([Config approval and the security floor](../security/config-approval.md)). An explicit `--redact=false` still wins for that run.

**Unix (`unix::run_redacted_pty`).** The child runs on a PTY created via `portable_pty`:

- `RawModeGuard` puts stdin into raw mode via `rustix::termios` when stdin is a terminal, and restores the original `Termios` on drop.
- A signal thread handles `SIGWINCH` (resizing the PTY to match `tcgetwinsize(stdin)`), `SIGINT`, and `SIGTERM` (forwarded to the child PID).
- Combined PTY output passes through a streaming `RedactingReader` before reaching stdout (`EIO` on PTY close is treated as EOF).
- A detached thread copies stdin to the PTY writer and hands the writer back over a channel on EOF so `pty_writer` is not dropped early (which on Linux would emit `\n\x04` while `ICANON` is set). The thread is deliberately not joined on exit because the CLI exits right after.

**Windows (`windows::run_redacted_pipes`).** There is no PTY. Stdout and stderr are separate pipes, each drained by a thread with its own `RedactingReader` sharing a single `Arc<Redactor>`, with a no-op Ctrl+C handler installed.

### What is matched

`Redactor::new` (`crates/nokey-exec/src/redact.rs`) maps every non-empty secret value to `[REDACTED:<NAME>]` using an `aho-corasick` matcher (`MatchKind::Standard`, switching from DFA to `ContiguousNFA`/`NoncontiguousNFA` when total pattern bytes exceed 4096 to avoid DFA build blowup on periodic patterns).

For values of at least `MIN_REDACTABLE_LEN` (4) bytes, `encoding_variants` also adds:

- reversed bytes;
- standard and URL-safe base64, padded and unpadded;
- URL query escaping and URL path escaping;
- JSON string escaping, with and without HTML escaping (`<`, `>`, `&`);
- lowercase and uppercase hex.

For secrets of at least `MIN_SECRET_LEN_FOR_VARIANTS` (8) bytes, `base64_middle` adds offset base64 middles (offsets 0, 1, and 2 into a 3-byte quantum across all four base64 alphabets), catching a secret embedded inside an encoded string such as a Basic-auth header.

Matching is deterministic:

- Each secret's literal value claims its own label before any secret's encoding variants are added.
- Secret names are stored in a `BTreeMap`, so keys are processed in sorted order.
- Patterns are sorted longest first, with equal lengths broken lexicographically, and overlapping matches are resolved greedily in `(pattern_idx, start)` order.

### Streaming across reads

A secret can be split across read boundaries. `RedactingReader` holds back any trailing suffix that could begin a longer match (`Redactor::pending_len`) and releases it only once subsequent bytes confirm or rule it out. `Redactor::safe_split` also retreats the cut past any complete match that straddles it so a shorter overlapping pattern cannot win on one side. Streaming output therefore equals whole-stream redaction.

When periodic secrets (such as repeated characters) chain overlapping matches beyond `2 * max_len`, `safe_split` falls back to `bounded_split` and marks the reader `inexact`. When no suffix could start any pattern, `pending_len` returns `0`, so interactive prompts without a trailing newline flush immediately.

### Buffered redaction in MCP

The MCP runner (`crates/nokey-mcp/src/proc.rs`) does not stream. It captures output into a `CappedBuffer` (1 MiB total, or 512 KiB each when `separate_stderr` is set) with `redact_slack` of `6 * longest + 4` bytes past the cap so any secret or encoding variant straddling the cap is still whole when `cap_output` calls `redact_bytes`. When the buffer overflowed, `redact_slack - 1` trailing bytes are dropped before appending `\n\n[output truncated]`, preventing a cut secret fragment from leaking at the boundary.

`check_redactable` (`crates/nokey-mcp/src/handler.rs`) also refuses to inject any secret shorter than `MIN_REDACTABLE_LEN` (4 bytes), because short values cannot be redacted reliably.

## Memory hygiene

`crates/nokey-core/src/sensitive.rs` re-exports `secrecy` and `zeroize` (`Zeroize`, `ZeroizeOnDrop`, `Zeroizing`) and provides safe in-place zeroing helpers (`clear_bytes`, `clear_slice`, `clear_string`, `clear_map`, `clear_btree_map`, `clear_vec_strings`) with no `unsafe` code (enforced workspace-wide by `unsafe_code = "deny"`).

- Loaded secrets are held in `Zeroizing<String>` values.
- `Redactor` stores patterns in `Zeroizing<Vec<u8>>` and zeroizes them in `clear()` and `Drop`.
- `RedactingReader` stores `out`, `hold`, and `read_buf` in `Zeroizing<Vec<u8>>` and zeroizes them in `clear()` and `Drop`.
- `run_redacted_process` calls `clear_vec_strings` on the child env vector after configuring `Command` and calls `clear_bytes` on raw `CappedBuffer` contents after redaction.

Process-level zeroization cannot reach copies made by the OS during process spawn (`execve` / `CreateProcess`) or inside external libraries. See [Threat model](../security/threat-model.md) for what this does and does not protect.

## Tests

- `crates/nokey-core/src/env.rs` (unit tests): reserved names/prefixes/suffixes, environment merge, `filter_secrets`, `filter_names`.
- `crates/nokey-exec/tests/redact_streaming.rs`: encoding variants, determinism, split matches across reads, periodic secrets, interactive prompt flushing.
- `crates/nokey-exec/tests/exec_pty.rs`: PTY execution, signal forwarding, and redaction.
- `crates/nokey-cli/tests/cli_integration.rs` and `crates/nokey-mcp/tests/handler_tests.rs`: end-to-end CLI `exec` and MCP `exec` filtering, reserved-name rejection, and output capping.

Related: [MCP server](mcp-server.md), [Architecture overview](overview.md), [Secret-injecting proxy](proxy.md), [Threat model](../security/threat-model.md).
