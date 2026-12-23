---
type: operations
title: Build, CI and release
description: How nokey is built, checked, and shipped as a Rust Cargo workspace. Covers Makefile targets, build.rs version metadata, cargo-deny, cargo-llvm-cov coverage, GitHub Actions CI and when it uses a macOS runner, main-only caches, automatic retries for missing runners, the 6-target release workflow with separate build, sign and publish jobs, provenance attestations, Homebrew tap updates, and nokey update self-updating.
tags: [build, ci, release, cargo, codesign, coverage, provenance, homebrew, update]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-164e2da859b5277df81c7d94
    resource: repo://.github/workflows/ci.yml
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-0c1972ebcb6e7a6ccd94440a
    resource: repo://.github/workflows/retry-macos.yml
  - id: openwiki-source-b7dd37bf4bd2c26de242d18d
    resource: repo://crates/nokey-cli/build.rs
  - id: openwiki-source-ae801e1228df5180b64bf8ff
    resource: repo://crates/nokey-cli/src/commands/update.rs
  - id: openwiki-source-79d8e5b1b5ab3b475e7a27ec
    resource: repo://crates/nokey-update/src/lib.rs
  - id: openwiki-source-012f2c78e3b1446dfc35803f
    resource: repo://Makefile
  - id: openwiki-source-928ce8478ad9c94f25bacf33
    resource: repo://scripts/needs-macos-tests.sh
  - id: openwiki-source-3a44815832a872f4778f822b
    resource: repo://SECURITY.md
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Build, CI and release

nokey is a Rust Cargo workspace (`Cargo.toml`, workspace version `0.14.0-rc1`, edition 2024, MSRV 1.89, `rust-toolchain.toml` pinning `1.100.1` with the `rustfmt`, `clippy` and `llvm-tools-preview` components) with `unsafe_code = "deny"` workspace-wide. Version metadata (`NOKEY_VERSION`, `NOKEY_COMMIT`, `NOKEY_DATE`, and `NOKEY_RUSTC_VERSION`) is embedded at compile time by `crates/nokey-cli/build.rs`.

## Makefile

| Target | What it does |
|---|---|
| `build` | `cargo build --release --locked -p nokey-cli`, copies `target/release/nokey` to `./nokey`, and on macOS runs `codesign -f -s "${NOKEY_CODESIGN_IDENTITY:--}" --identifier com.nokey-ai.nokey nokey` for Touch ID keychain access. |
| `install` | `cargo install --locked --path crates/nokey-cli --force`, plus the same macOS codesigning. |
| `test` | `cargo test --workspace --locked` |
| `coverage` | `cargo llvm-cov` over the workspace with the remote-provider features on, writing `coverage/cobertura.xml` (needs `cargo-llvm-cov` installed; `coverage/` and `*.profraw` are git-ignored) |
| `lint` | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| `lint-macos` | `scripts/lint-macos.sh`: Clippy on the macOS Rust code from any host, with no Mac or Apple SDK. It does not compile the C and Objective-C in `nokey-macos-sys`. |
| `fmt` / `fmt-check` | `cargo fmt --all` / `cargo fmt --all -- --check` |
| `deny` | `cargo deny check` (advisories, licenses, bans, and sources configured in `deny.toml`) |
| `check` | `fmt-check` + `lint` + `test`. CI also runs the remote-provider, macOS lint, `cargo deny` and differential checks |

An ad-hoc signature (`-`) identifies the binary by its hash, so rebuilds lose login-keychain trust; see [macOS dedicated keychain](../architecture/macos-keychain.md) for dedicated keychains, partition-list build trust, and Developer ID handover.

## CI (`.github/workflows/ci.yml`)

CI runs on pushes and pull requests to `main`, except when a change touches only Markdown, `docs/` or `openwiki/`. A new push cancels a pull request's running CI. On `main` the running commit finishes.

- **`fmt`**: `cargo fmt --all -- --check`.
- **`plan`**: chooses the operating systems to test (see below).
- **`lint-macos`**: `scripts/lint-macos.sh` on Ubuntu, once with default features and once with the remote providers.
- **`test-and-lint`**: Clippy with default features, the tests, then Clippy with the remote providers enabled. The Ubuntu leg runs `make coverage` and uploads the report. The other legs run `cargo test --workspace --locked` plus the remote-provider suites.
- **`security`**: `cargo deny check`. It installs `cargo-deny` directly because the org permits only GitHub-owned and Marketplace-verified actions.
- **`differential`**: compares the CLI with the Go oracle at commit `95d9b7f`, with `NOKEY_REQUIRE_GO_ORACLE=1`.
- **`upload-coverage-rust`**: publishes the Cobertura report. It is skipped for pull requests from forks.

No workflow in the repository runs CodeQL. The advanced-setup workflow was removed in favor of GitHub's default setup, which is configured in the repository settings.

### macOS runners

GitHub cancels a job that waits 15 minutes for a runner, and macOS runners are often that scarce. Three things limit the damage:

- **Fewer requests.** A pull request is tested on macOS only if `scripts/needs-macos-tests.sh` finds macOS-specific code in its changed files, or if it has the `test-macos` label. After adding the label, rerun all jobs. Every CI run on `main` tests on macOS.
- **Linting without a Mac.** `lint-macos` catches Rust errors in macOS-only code on every pull request.
- **Retries.** `.github/workflows/retry-macos.yml` reruns the failed jobs of a CI or Release run, up to five attempts in all. It acts only if no job really failed, a job was cancelled for want of a runner, and the commit is still the tip of its branch. Release tags are exempt from the last condition.

### Caches

Only `main` saves the Cargo cache, because pull request caches cannot be shared and pushed the repository over its limit. `main` restores only an exact key match, so a new lockfile starts clean.

Dependabot groups the RustCrypto crates into one pull request. They share trait crates, so a major bump of one alone can break the build.

## Release (`.github/workflows/release.yml`)

A `v*` tag push releases. `workflow_dispatch` is a dry run: it builds, signs ad hoc and packages everything as `0.0.0-snapshot`, then uploads `release-dry-run` artifacts and publishes nothing.

1. **Gates**: `fmt`, `security`, and `test-and-lint` on Ubuntu and Windows. They run alongside the builds. Nothing is signed or published until all of them and every build pass.
2. **`build`** (6 targets, no cache, so another workflow run cannot plant objects in a release binary):
   - `aarch64-apple-darwin` and `x86_64-apple-darwin` share one `macos-latest` job. It uploads the unsigned binaries, then runs Clippy and the tests, so this job is also the macOS gate and nothing the tests build can reach a released binary.
   - `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, checked with `file` to be statically linked.
   - `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc`.
3. **`sign`** (`macos-latest`): signs and notarizes both macOS binaries with `scripts/sign-darwin.sh`. It is separate from `build` so the certificate and notarization key are never on a runner that has run dependency build scripts. On a tag it uses the approval-gated `release` environment and **fails before signing** if any of the five signing secrets is missing, never falling back to ad-hoc signing.
4. **`release`** (`ubuntu-latest`, also in the `release` environment on a tag):
   - checks that all 6 archives exist and generates `checksums.txt`;
   - attests build provenance for each archive, so a swapped asset fails `gh attestation verify` even if `checksums.txt` was swapped too;
   - renders the Homebrew cask. The cask keeps macOS quarantine, so Gatekeeper checks the binary on first run;
   - creates the GitHub Release, marked as a prerelease for `v*-*` tags;
   - for other tags, commits the cask to `nokey-ai/homebrew-tap` with a GitHub App token, so GitHub signs the commit.

`SECURITY.md` ("Verifying Releases") gives the commands a user runs to check a release.

## Self-update (`nokey update`, `crates/nokey-update`)

- `nokey update --check` reports whether a newer stable release exists; `--force` replaces a development build or reinstalls the current release.
- When `homebrew_managed(&exe)` detects a Homebrew Caskroom or Cellar path (`crates/nokey-cli/src/commands/update.rs`), `nokey update` runs `brew upgrade --cask nokey-ai/tap/nokey` instead.
- Otherwise `UpdateClient::download` (`crates/nokey-update/src/lib.rs`) fetches the platform archive and `checksums.txt` from GitHub Releases (capped at `MAX_DOWNLOAD`), **verifies the archive's SHA-256 against `checksums.txt`** before extracting the binary in memory. On macOS, `verify_code_signature` then requires `codesign --verify --strict` to accept the binary against nokey's Developer ID requirement, which someone who can only edit release assets cannot meet. Linux and Windows check only `checksums.txt`, and no platform checks provenance. Finally it replaces the executable via `replace_self` / `replace_path` (write temp + rename; moving the running `.exe` aside to `.old` on Windows).

Related: [Testing](testing.md), [macOS dedicated keychain](../architecture/macos-keychain.md), [nokey quickstart](../quickstart.md).
