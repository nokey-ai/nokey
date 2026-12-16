---
type: operations
title: Build, CI and release
description: How nokey is built, checked, and shipped as a Rust Cargo workspace. Covers Makefile targets, build.rs version metadata, cargo-deny, cargo-llvm-cov coverage, GitHub Actions CI (fmt, clippy/test matrix with coverage on Ubuntu, security, differential Go-oracle tests, coverage upload), CodeQL for Rust and Actions, the 6-target native release workflow with macOS Developer ID signing/notarization and Homebrew tap updates, and nokey update self-updating.
tags: [build, ci, release, cargo, codesign, codeql, coverage, homebrew, update]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-16T03:40:16.768Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-c711018384fa6940abb97659
    resource: repo://.github/workflows/codeql.yml
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-b7dd37bf4bd2c26de242d18d
    resource: repo://crates/nokey-cli/build.rs
  - id: openwiki-source-ae801e1228df5180b64bf8ff
    resource: repo://crates/nokey-cli/src/commands/update.rs
  - id: openwiki-source-79d8e5b1b5ab3b475e7a27ec
    resource: repo://crates/nokey-update/src/lib.rs
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
generated: { by: "claude-code", at: "2026-12-16T03:40:16.768Z" }
---

# Build, CI and release

nokey is a Rust Cargo workspace (`Cargo.toml`, workspace version `0.12.0`, edition 2024, MSRV 1.89, `rust-toolchain.toml` pinning `1.100.1` with the `rustfmt`, `clippy` and `llvm-tools-preview` components) with `unsafe_code = "deny"` workspace-wide. Version metadata (`NOKEY_VERSION`, `NOKEY_COMMIT`, `NOKEY_DATE`, and `NOKEY_RUSTC_VERSION`) is embedded at compile time by `crates/nokey-cli/build.rs`.

## Makefile

| Target | What it does |
|---|---|
| `build` | `cargo build --release --locked -p nokey-cli`, copies `target/release/nokey` to `./nokey`, and on macOS runs `codesign -f -s "${NOKEY_CODESIGN_IDENTITY:--}" --identifier com.nokey-ai.nokey nokey` for Touch ID keychain access. |
| `install` | `cargo install --locked --path crates/nokey-cli --force`, plus the same macOS codesigning. |
| `test` | `cargo test --workspace --locked` |
| `coverage` | `cargo llvm-cov --workspace --locked --cobertura --output-path coverage/cobertura.xml` (needs `cargo-llvm-cov` installed; `coverage/` and `*.profraw` are git-ignored) |
| `lint` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| `fmt` / `fmt-check` | `cargo fmt --all` / `cargo fmt --all -- --check` |
| `deny` | `cargo deny check` (advisories, licenses, bans, and sources configured in `deny.toml`) |
| `check` | `fmt-check` + `lint` + `test` — local equivalent of CI |

An ad-hoc signature (`-`) identifies the binary by its hash, so rebuilds lose login-keychain trust; see [macOS dedicated keychain](../architecture/macos-keychain.md) for dedicated keychains, partition-list build trust, and Developer ID handover.

## CI (`.github/workflows/ci.yml`) and CodeQL (`.github/workflows/codeql.yml`)

CI runs on pushes and PRs to `main` (and `rust-rewrite`) with `contents: read` permissions:

- **`fmt`** (`ubuntu-latest`): `cargo fmt --all -- --check`.
- **`test-and-lint`** (`ubuntu-latest`, `macos-latest`, `windows-latest`): `cargo clippy --workspace --all-targets --locked -- -D warnings`, then the tests. The Ubuntu leg runs them under coverage: it installs `cargo-llvm-cov` (pinned by `CARGO_LLVM_COV_VERSION`, binary cached), runs `make coverage`, and uploads `coverage/cobertura.xml` as the `coverage-report-rust` artifact. The macOS and Windows legs run plain `cargo test --workspace --locked`.
- **`security`** (`ubuntu-latest`): installs `cargo-deny` via `cargo install --locked` (with caching and retries) rather than a third-party marketplace action because the org only permits GitHub-owned and Marketplace-verified actions, then runs `cargo deny check` against `deny.toml`.
- **`differential`** (`ubuntu-latest`): fetches Go oracle commit `95d9b7f`, sets up Go, and runs `cargo test -p nokey-cli --test differential_cli --locked` with `NOKEY_REQUIRE_GO_ORACLE=1` to verify CLI parity against the legacy Go binary.
- **`upload-coverage-rust`** (`ubuntu-latest`, `code-quality: write`): after a successful `test-and-lint`, downloads the Cobertura artifact and publishes it with `actions/upload-code-coverage` (language `Rust`). The artifact upload and this job are skipped for pull requests from forks.

**CodeQL (`.github/workflows/codeql.yml`)** runs advanced-setup CodeQL analysis for `[actions, rust]` (`build-mode: none`) on pushes and PRs to `main` plus a weekly Monday schedule, because GitHub's default CodeQL setup cannot analyze Rust.

## Release (`.github/workflows/release.yml`)

The release workflow triggers on `v*` tag pushes and supports `workflow_dispatch` dry runs (`0.0.0-snapshot`), which build and package every target and upload `release-dry-run` artifacts without creating a GitHub Release or updating Homebrew.

1. **Gates**: `fmt`, `test-and-lint` (Ubuntu, macOS, Windows), and `security` (`cargo deny check`) must all pass before building.
2. **`build` matrix** (6 targets):
   - `aarch64-apple-darwin` and `x86_64-apple-darwin` (`macos-latest`)
   - `x86_64-unknown-linux-musl` (`ubuntu-latest`) and `aarch64-unknown-linux-musl` (`ubuntu-24.04-arm`), built statically with `musl-tools` and verified with `file` to be statically linked
   - `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` (`windows-latest`, configuring MSVC ARM64 linker via `vcvarsall.bat`)
3. **macOS signing and notarization**:
   - Tag pushes on Darwin use the protected `release` environment and **fail before building** if any of `MACOS_SIGN_P12`, `MACOS_SIGN_P12_PASSWORD`, `MACOS_NOTARY_KEY`, `MACOS_NOTARY_KEY_ID`, or `MACOS_NOTARY_ISSUER_ID` is missing — never silently falling back to ad-hoc signing on a real release. Dry runs have no environment secrets and sign ad-hoc with a warning.
   - `scripts/sign-darwin.sh` signs and notarizes each Darwin binary under `com.nokey-ai.nokey`, verified with `codesign -dv --verbose=2`. The temporary signing keychain and `.p8` notary key are cleaned up in an `always()` step.
4. **`release` job** (`ubuntu-latest`, `contents: write`):
   - Verifies all 6 archives (`nokey_<version>_<os>_<arch>.tar.gz` / `.zip`) and generates `checksums.txt`.
   - Renders `cask/nokey.rb` (with macOS `postflight_steps` removing `com.apple.quarantine`) and syntax-checks it with `ruby -c`.
   - Publishes the GitHub Release via `gh release create --generate-notes`, passing `--prerelease` for `v*-*` tags so pre-releases stay out of Latest.
   - For **non-prerelease** `v*` tags only, mints a GitHub App token (`actions/create-github-app-token` with `client-id: TAP_APP_ID`) and commits `Casks/nokey.rb` to `nokey-ai/homebrew-tap` via the GitHub Contents API (so commits are GitHub-signed).

## Self-update (`nokey update`, `crates/nokey-update`)

- `nokey update --check` reports whether a newer stable release exists; `--force` replaces a development build or reinstalls the current release.
- When `homebrew_managed(&exe)` detects a Homebrew Caskroom or Cellar path (`crates/nokey-cli/src/commands/update.rs`), `nokey update` runs `brew upgrade --cask nokey-ai/tap/nokey` instead.
- Otherwise `UpdateClient::download` (`crates/nokey-update/src/lib.rs`) fetches the platform archive and `checksums.txt` from GitHub Releases (capped at `MAX_DOWNLOAD`), **verifies the archive's SHA-256 against `checksums.txt`** before extracting the binary in memory, and replaces the executable via `replace_self` / `replace_path` (write temp + rename; moving the running `.exe` aside to `.old` on Windows).

Related: [Testing](testing.md), [macOS dedicated keychain](../architecture/macos-keychain.md), [nokey quickstart](../quickstart.md).
