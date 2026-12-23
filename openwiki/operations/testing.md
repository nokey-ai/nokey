---
type: testing
title: Testing
description: How nokey's Rust Cargo workspace tests are organized and kept hermetic. Covers RuntimeDeps dependency injection and TestHarness in cli_integration, golden Go-compatibility suites, proptest property suites, differential CLI tests against the Go oracle, MCP JSON-RPC protocol tests, platform-gated macOS/Unix tests, feature-gated remote provider suites, cargo-llvm-cov coverage, and workspace lints.
tags: [testing, proptest, differential, lint, ci, seams, coverage]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-ea70eb6c045047448e446296
    resource: repo://.gitignore
  - id: openwiki-source-651d1fb6c9e49916a916ab51
    resource: repo://Cargo.toml
  - id: openwiki-source-49bd2366516d64260a1f6828
    resource: repo://crates/nokey-cli/src/lib.rs
  - id: openwiki-source-9b7754237bf6a79f3013e571
    resource: repo://crates/nokey-cli/tests/cli_integration.rs
  - id: openwiki-source-505c89162832c0980d823caf
    resource: repo://crates/nokey-cli/tests/differential_cli.rs
  - id: openwiki-source-72098d9bbfa2b6e5f42285b6
    resource: repo://crates/nokey-core/tests/proptest_backup.rs
  - id: openwiki-source-76791302f3df782e44ddcb7a
    resource: repo://crates/nokey-core/tests/proptest_placeholder.rs
  - id: openwiki-source-1680baa1da990a6590eb32fb
    resource: repo://crates/nokey-core/tests/proptest_policy.rs
  - id: openwiki-source-14c31a21ac4f40e55096b731
    resource: repo://crates/nokey-exec/tests/exec_pty.rs
  - id: openwiki-source-76da855ca98970f1b4202e58
    resource: repo://crates/nokey-macos-sys/tests/ffi_smoke.rs
  - id: openwiki-source-36636938b4e91d38ae2c2b3f
    resource: repo://crates/nokey-mcp/tests/mcp_protocol_tests.rs
  - id: openwiki-source-042949ed74bc5d34f019d9a2
    resource: repo://crates/nokey-provider/src/store.rs
  - id: openwiki-source-536ab0d15f986b507369e30a
    resource: repo://crates/nokey-provider/tests/support/mod.rs
  - id: openwiki-source-14d94bcb4297f69b981795a5
    resource: repo://crates/nokey-proxy/tests/proptest_rules.rs
  - id: openwiki-source-ed3903db1e157805880c2425
    resource: repo://crates/nokey-proxy/tests/proptest_server.rs
  - id: openwiki-source-845ef3fba7d5519c73daee5e
    resource: repo://deny.toml
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-b7793decf9d7c9ba48e57e0f
    resource: repo://rust-toolchain.toml
  - id: openwiki-source-f6f49ed40e5dfc006f3c3075
    resource: repo://scripts/lint-macos.sh
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Testing

Unit tests live alongside code inside `#[cfg(test)]` modules across all 8 workspace crates, and integration, compatibility, and property test suites live in each crate's `tests/` directory. Run the full suite with `make test` (`cargo test --workspace --locked`), or `make check` to add formatting and Clippy lints. CI runs `cargo clippy` and the tests natively on Ubuntu and Windows, and on macOS for `main` and for pull requests that touch macOS-specific code. The Ubuntu leg runs them under coverage ([Build, CI and release](build-test-release.md#macos-runners)).

The dev profile in `Cargo.toml` compiles five hashing and compression dependencies at `opt-level = 3`. Unoptimized, 64 MiB Argon2id derivations and 200 MiB archive round trips dominate the suite's running time. Release builds are unaffected.

## Coverage

`make coverage` runs the workspace tests under [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov) and writes a Cobertura report to `coverage/cobertura.xml`. It turns on the remote-provider features, because a default-feature run would leave that code out of the report. The pinned toolchain already includes the `llvm-tools-preview` component; install the tool once with `cargo install cargo-llvm-cov --locked`. `cargo llvm-cov --workspace --locked --open` gives a browsable HTML report instead. The `coverage/` directory and `*.profraw` files are git-ignored. Coverage is reported, not gated: no minimum percentage fails the build.

## Keeping CLI tests hermetic (`RuntimeDeps` and `TestHarness`)

A test that touches the real macOS Keychain or `LocalAuthentication` would block on an interactive OS prompt. Instead of global mutable variables, `nokey-cli` passes a `RuntimeDeps` dependency-injection struct (`crates/nokey-cli/src/lib.rs`) into `run_cli`:

- `open_keyring`, `presence_confirm`, `auth_authenticate`, `auth_setup_pin`, `auth_change_pin`, `exec_run`;
- `prompt_secret`, `read_stdin_line`, `read_stdin_all`, `is_stdin_tty`, `stdout`, `stderr`;
- `is_macos`, `dedicated_keychain_path`, `keychain_unlocked`, `apply_keychain_settings`, `find_stale_touchid_item`, `delete_orphan_stash`, `file_exists`;
- `config_dir`, `audit_ctx`, and `env_backend`.

`TestHarness` in `crates/nokey-cli/tests/cli_integration.rs` wires `RuntimeDeps` to in-memory `MemoryProvider` stores (separate login and dedicated providers), a `TempDir` config directory, `SharedBuf` stdout/stderr capture, and deterministic queues for presence/auth/stdin/exec results so tests run in-process without touching OS keyrings or dialogs.

Library crates expose analogous seams:

- `nokey_mcp::Deps` (`get_store`, `get_policy`, `approval_fn`, `remember_approval_fn`, `audit_fn`) and `Handler::set_env_names_fold_case_for_test`;
- `nokey_proxy::ProxyServer::set_transport` and `CaKeyStore`;
- `nokey_core::policy::PolicyStore::new(dir, digest_fn)`;
- `nokey_provider::KeyringStore::with_shared(Arc::new(MemoryProvider::new()))`.

## Remote providers

The remote providers are off by default, so `make test` never compiles them. Turn the features on to test a change:

```bash
cargo test --locked -p nokey-provider --features remote-vault,remote-aws-sm
cargo test --locked -p nokey-cli --features remote-vault --test remote_exec
```

- `crates/nokey-provider/tests/conformance.rs` runs one behaviour suite over every `SecretProvider`.
- `remote_faults.rs`, `remote_auth_http.rs`, `remote_vault_extra.rs` and `remote_mod_aws.rs` cover server errors, authentication, listing and the AWS spike with `wiremock` fakes.
- `crates/nokey-cli/tests/remote_exec.rs` drives the real commands through approval, refusal and use of a fake server.
- Live tests start a `bao` or `vault` dev server. They skip when the binary is not on `PATH`, unless `NOKEY_REQUIRE_LIVE=1`. CI has neither binary.

See [Remote secret servers](../architecture/remote-secrets.md).

## MCP protocol integration tests

`crates/nokey-mcp/tests/mcp_protocol_tests.rs` drives `nokey_mcp::serve_transport` over an in-memory `tokio::io::DuplexStream` with a `JsonRpcClient` and `MemStore`, exercising `initialize`, `tools/list`, and `tools/call` end to end. `crates/nokey-mcp/tests/handler_tests.rs` directly unit-tests all 7 tool handlers, policy denials, auto-mint singleflight, and output capping.

## Golden compatibility and differential CLI tests

To guarantee wire-format and CLI parity across the Go-to-Rust migration, the workspace maintains two layers of compatibility tests:

- **Golden compatibility suites (`compat_*`)**:
  - `crates/nokey-core/tests/compat_auth_session.rs` (Argon2id PIN hashes, session tickets)
  - `crates/nokey-core/tests/compat_backup_audit.rs` (sealed backups, encrypted HMAC-chained audit logs)
  - `crates/nokey-core/tests/compat_config_policy.rs` (`config.yaml`, `policies.yaml`, strict null handling in `regression_config_null_strict.rs`)
  - `crates/nokey-provider/tests/compat_file_keyring.rs` (JWE file backend)
  - `crates/nokey-proxy/tests/compat_proxy_ca.rs` (name-constrained proxy CA)
- **Differential CLI tests (`crates/nokey-cli/tests/differential_cli.rs`)**: runs the compiled Rust `nokey` binary (`CARGO_BIN_EXE_nokey`) side by side against the legacy Go binary (from `NOKEY_GO_BIN` or a temporary `git worktree` of commit `95d9b7f`). Setting `NOKEY_REQUIRE_GO_ORACLE=1` (as CI's `differential` job does) turns a missing Go oracle into a hard failure. Without it, each skipped test writes a `SKIP` line straight to stderr, so a skip is visible instead of looking like a pass.

The `cov_*.rs` suites in most crates cover error, fail-closed and malformed-input paths that the other suites do not reach.

## Property tests (`proptest`)

| Suite | File |
|---|---|
| Policy parsing and rule evaluation | `crates/nokey-core/tests/proptest_policy.rs` |
| Placeholder extraction and resolution | `crates/nokey-core/tests/proptest_placeholder.rs` |
| Sealed backup encryption/decryption | `crates/nokey-core/tests/proptest_backup.rs` |
| Proxy header template resolution | `crates/nokey-proxy/tests/proptest_rules.rs` |
| Proxy listen-address validation | `crates/nokey-proxy/tests/proptest_server.rs` |

## Platform-specific tests

- **macOS FFI (`#![cfg(target_os = "macos")]`)**: `crates/nokey-macos-sys/tests/ffi_smoke.rs` creates throwaway `.keychain-db` files in `TempKeychainDir` (cleaned up on `Drop`) to test keychain CRUD, lock/unlock, partition lists, code requirements, and handover helpers.
- **Unix PTY and streaming redaction**: `crates/nokey-exec/tests/exec_pty.rs` (`#[cfg(unix)]` cases) and `crates/nokey-exec/tests/redact_streaming.rs` test PTY execution, signal forwarding, and chunk-boundary redaction.
- **Linux kernel keyring**: `crates/nokey-provider/tests/linux_keyctl.rs`. Sync tests use a fresh thread keyring. Async tests use the user keyring with unique names and delete what they create.
- **Provider platform suites**: `crates/nokey-provider/tests/platform_tests.rs` exercises OS-specific backends conditionally by target OS.

## Linting and supply-chain checks

Workspace lints are declared in `Cargo.toml`:

- `unsafe_code = "deny"` across all workspace crates (all C/ObjC FFI is isolated in `crates/nokey-macos-sys`).
- `clippy::all = "warn"`, promoted to errors in `make lint` and CI via `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- `make lint-macos` lints the macOS-only Rust code from any host. Use it when you change that code without a Mac. It does not check the C and Objective-C code.
- `cargo fmt --all -- --check` enforces formatting, and `cargo deny check` (`deny.toml`) checks advisories, licenses, bans, and crate sources across the six release targets. The only ignored advisory is `RUSTSEC-2026-0543` (chrono 0.4 unmaintained notice); the earlier zip 2.x and p256 0.13 ignores were dropped when those crates moved to zip 9 and p256 0.14. Sources are limited to crates.io (unknown registries and git sources are denied), and `multiple-versions` and `wildcards` only warn.

Related: [Build, CI and release](build-test-release.md), [Remote secret servers](../architecture/remote-secrets.md), [Architecture overview](../architecture/overview.md), [nokey quickstart](../quickstart.md).
