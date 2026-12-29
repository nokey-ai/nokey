# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| latest  | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in nokey, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please email: **security@nokey.ai**

Include:
- A description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Response Timeline

- **Acknowledgement**: within 48 hours
- **Initial assessment**: within 5 business days
- **Fix timeline**: depends on severity, typically within 30 days for critical issues

## Scope

The following are in scope:
- Secret storage and retrieval (keyring interactions)
- PIN hashing and authentication
- Cryptographic operations (Argon2id PIN hashing, NaCl secretbox audit encryption)
- Output redaction
- MCP server and proxy secret injection

The following are out of scope:
- Vulnerabilities in upstream dependencies (report to the respective project)
- Social engineering attacks
- Denial of service against local CLI usage

## Disclosure Policy

We follow coordinated disclosure. We will:
1. Confirm the vulnerability and determine its impact
2. Develop and test a fix
3. Release a patched version
4. Credit the reporter (unless anonymity is requested)

We ask that you give us reasonable time to address the issue before public disclosure.

## Verifying Releases

Each GitHub Release carries six archives,
`nokey_<version>_<os>_<arch>.tar.gz` for `darwin` and `linux` and
`nokey_<version>_windows_<arch>.zip`, with `amd64` and `arm64` for each OS,
plus `checksums.txt`.

### Checksums

`checksums.txt` lists the SHA-256 of every archive:

```bash
shasum -a 256 --ignore-missing -c checksums.txt   # macOS
sha256sum --ignore-missing -c checksums.txt       # Linux
```

A checksum catches a damaged download, not a swapped one: `checksums.txt` is
published next to the archives, so whoever can replace an archive can replace
it too. Use the checks below for that.

### Build provenance (v0.12.1 and later, all platforms)

The release workflow publishes a GitHub build provenance attestation for each
archive. It ties the archive's digest to this repository, the workflow that
built it and the tag it was built from:

```bash
gh attestation verify nokey_<version>_<os>_<arch>.tar.gz \
  --repo nokey-ai/nokey \
  --signer-workflow nokey-ai/nokey/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

The archives are the attested subjects; `checksums.txt` itself has no
attestation.

### macOS code signature and notarization (v0.12.0 and later)

The `darwin` binaries are signed with nokey's Developer ID (identifier
`com.nokey-ai.nokey`, Team ID `9RGYS99MSY`), use the hardened runtime and are
notarized by Apple. After extracting the archive:

```bash
codesign -dv --verbose=4 nokey
```

shows `Identifier=com.nokey-ai.nokey` and `TeamIdentifier=9RGYS99MSY`. To
check that the signature is valid and meets the same requirement `nokey update`
enforces:

```bash
codesign --verify --strict -R='identifier "com.nokey-ai.nokey" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "9RGYS99MSY"' nokey
```

`spctl --assess --type execute` rejects any bare command-line binary as "not
an app", whoever signed it, so it says nothing about nokey. To ask Gatekeeper
about notarization, assess the signature itself:

```bash
spctl --assess -vv --type open --context context:primary-signature nokey
```

which should report `source=Notarized Developer ID`. A notarization ticket
cannot be stapled to a bare binary, so this check looks the ticket up online.

The Homebrew cask (`brew install nokey-ai/tap/nokey`) pins each archive's
SHA-256 from `checksums.txt` and keeps the quarantine attribute Homebrew sets
on download, so Gatekeeper checks the binary's signature and notarization
online the first time it runs. On Linux the cask checks only those SHA-256
values. To run the checks above on a cask install, point them at
`$(brew --prefix)/bin/nokey`.

### What `nokey update` checks

`nokey update` checks the downloaded archive against the release's
`checksums.txt`. On macOS it also refuses the new binary unless
`codesign --verify --strict` accepts it against the Developer ID requirement
above. On Linux and Windows it requires a GitHub build provenance attestation
for the exact archive from this repository's release workflow and release tag.
It uses the GitHub CLI (`gh`), which must be installed on a trusted PATH and
authenticated with github.com. If the check fails or the verifier is unavailable,
the binary is left in place. `--force` still requires verification.
