# Contributing to nokey

Thanks for your interest in contributing to nokey! This guide will help you get started.

## Development Setup

**Requirements:** Rust 1.89+ (`rust-toolchain.toml` pins `1.100.1` with `rustfmt` and `clippy`)

```bash
# Fork and clone
git clone https://github.com/<your-username>/nokey.git
cd nokey

# Build release binary
make build

# Run workspace tests
make test

# Run linter
make lint

# Run formatting check, linter, and tests
make check
```

## Code Coverage

Coverage uses [cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov), which pairs with
`rustfmt`/`clippy` as the toolchain's own source-based coverage instrumentation (no separate
runtime required).

```bash
# Install once (requires the llvm-tools-preview rustup component)
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked

# Run workspace tests with coverage and write a Cobertura XML report
make coverage
```

This writes `coverage/cobertura.xml`, which most editors and IDE coverage plugins (e.g. Coverage
Gutters) can consume directly. Run `cargo llvm-cov --workspace --locked --open` for an HTML report
to browse locally.

## Code Style

- Run `make fmt` (`cargo fmt --all`) before committing
- Run `make lint` (`cargo clippy --workspace --all-targets --locked -- -D warnings`) before submitting
- Run `make lint-macos` if you change macOS-specific Rust code and have no Mac
- Run `make check` to verify formatting, Clippy lints, and workspace tests
- Run `cargo deny check` (or `make deny`) to verify dependency advisories, licenses, bans, and sources
- Add tests for new functionality — aim to maintain or improve coverage
- Follow existing patterns in the codebase

## Pull Request Process

1. **Branch naming**: `feature/description`, `fix/description`, or `docs/description`
2. **Commit messages**: Use imperative mood, explain the "why" not the "what"
   - Good: `Add OAuth token refresh on expiry`
   - Bad: `Updated provider.rs with refresh logic`
3. **Tests required**: All PRs must include tests and pass `make test`
4. **Lint & format clean**: `make fmt-check` and `make lint` must pass with no issues
5. **One concern per PR**: Keep PRs focused on a single change
6. **macOS tests**: CI tests a PR on macOS only if it touches macOS-specific code. To ask for
   it anyway, a maintainer adds the `test-macos` label and reruns all jobs. Every push to `main`
   is tested on macOS

## Areas for Contribution

- Secret provider implementations (remote vaults, platform integrations, etc.)
- Additional audit export formats
- Integration examples with other AI coding tools
- Documentation improvements
- Bug fixes and performance improvements

## Release Signing (maintainers)

The release workflow signs the macOS binaries with the certificate in the
`MACOS_SIGN_P12` secret, so the keychain keeps trusting nokey across
upgrades. A self-signed certificate is enough; what matters is using the
same one for every release. To create one, or to rotate it:

```bash
cat > sign.cnf <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = nokey release signing
[ext]
basicConstraints = critical,CA:false
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CNF
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
  -keyout sign.key -out sign.crt -config sign.cnf -extensions ext
# -legacy: macOS `security import` can't read OpenSSL 3's default PKCS#12 encryption.
openssl pkcs12 -export -legacy -inkey sign.key -in sign.crt -out sign.p12
base64 -i sign.p12 | gh secret set MACOS_SIGN_P12 -R nokey-ai/nokey
gh secret set MACOS_SIGN_P12_PASSWORD -R nokey-ai/nokey
```

Then delete the working files. The secrets are the only copy, and that's
fine: if the certificate is lost or needs changing, create a new one the
same way. The only cost is one more round of keychain prompts for users
after the next release. Without the secret, releases fall back to ad-hoc
signing.

## Reporting Bugs

Use the [bug report template](https://github.com/nokey-ai/nokey/issues/new?template=bug_report.md) to file issues.

## Security Vulnerabilities

**Do not open a public issue for security vulnerabilities.** See [SECURITY.md](SECURITY.md) for responsible disclosure instructions.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
