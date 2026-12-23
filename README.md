# nokey

[![CI](https://github.com/nokey-ai/nokey/actions/workflows/ci.yml/badge.svg)](https://github.com/nokey-ai/nokey/actions/workflows/ci.yml)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Zero-trust secret management for AI coding assistants**

`nokey` stores credentials in OS-native secure storage (macOS Keychain, Windows Credential Manager, Linux keyrings) and provides zero-trust access control with PIN authentication and comprehensive audit logging. AI coding assistants can use your secrets without ever seeing the actual values, and you maintain complete control over when and how secrets are accessed.

## Why nokey?

When you use AI coding assistants, you often need to provide API keys, tokens, and other sensitive credentials. Pasting these directly into `.env` files or your terminal exposes them to:

- **Git commits** (accidental check-ins)
- **Command history**
- **AI assistant context windows** (where they could be leaked in responses)
- **Log files and debugging output**

`nokey` solves this with a **zero-trust security model**:

1. **Secrets stored in OS-native secure storage** (encrypted, protected by OS)
2. **PIN authentication required** before any secret access
3. **Comprehensive audit logging** of all secret access (encrypted)
4. **Selective secret injection** (only expose what's needed)
5. **Output redaction** to prevent accidental logging
6. **Cannot be bypassed programmatically** - AI assistants cannot access secrets without you

---

## Installation

### Homebrew

```bash
brew install nokey-ai/tap/nokey
```

### Prebuilt Binaries

Download the latest release archive for macOS (`darwin`), Linux (`linux`), or Windows (`windows`) from [GitHub Releases](https://github.com/nokey-ai/nokey/releases), verify against `checksums.txt`, and place `nokey` (or `nokey.exe`) on your `PATH`.

Releases from v0.12.1 on also carry build provenance. To check that an archive was built by this repository's release workflow from its release tag:

```bash
gh attestation verify nokey_<version>_<os>_<arch>.tar.gz --repo nokey-ai/nokey
```

See [Verifying Releases](SECURITY.md#verifying-releases) for the full checks, including the macOS signature and notarization.

### From Source

Requires Rust 1.89+ (`rust-toolchain.toml` pins `1.100.1`).

```bash
git clone https://github.com/nokey-ai/nokey.git
cd nokey
make build
sudo mv nokey /usr/local/bin/
```

Or install directly with Cargo:

```bash
cargo install --locked --path crates/nokey-cli
```

(On macOS, `make install` also signs the installed binary with `--identifier com.nokey-ai.nokey` for Touch ID keychain access.)

### Updating

```bash
nokey update          # install the latest release
nokey update --check  # only report whether one is available
```

`nokey update` downloads the release archive for your platform from GitHub,
checks it against the release's `checksums.txt` and, on macOS, checks that
the binary is signed with nokey's Developer ID, then replaces the running
binary. A Homebrew install is upgraded with `brew upgrade --cask
nokey-ai/tap/nokey` instead. Development builds (`cargo install`, `make build`)
are left alone unless you pass `--force`.

---

## Quick Start

```bash
# 0. Create starter config and policies files
nokey init

# 1. Store secrets (prompted securely, no echo)
nokey set OPENAI_API_KEY
nokey set DATABASE_PASSWORD

# 2. Set up PIN authentication (optional but recommended)
nokey auth setup

# 3. Enable audit logging (optional)
# Edit ~/.config/nokey/config.yaml:
#   audit:
#     enabled: true

# 4. Run commands with secrets - you'll be prompted for PIN
nokey exec -- claude "help me build a REST API"

# 5. View audit log
nokey audit list
```

---

## Core Commands

### Setup

```bash
# Generate starter config.yaml and policies.yaml
nokey init

# Overwrite existing files
nokey init --force

# Then require a PIN before secrets are read
nokey auth setup
```

### Shell Completions

```bash
# Bash (add to ~/.bashrc)
source <(nokey completion bash)

# Zsh (add to ~/.zshrc)
source <(nokey completion zsh)

# Fish
nokey completion fish | source

# PowerShell
nokey completion powershell | Out-String | Invoke-Expression
```

### Secret Management

```bash
# Store a secret (interactive, secure input)
nokey set OPENAI_API_KEY

# Store from stdin (for piping from password managers)
echo "sk-..." | nokey set OPENAI_API_KEY --stdin
op read "op://Private/OpenAI/key" | nokey set OPENAI_API_KEY --stdin

# List stored secret names (never values)
nokey list

# Rename a secret, keeping its value (refuses to overwrite an existing name)
nokey rename OPENAI_KEY OPENAI_API_KEY

# Delete a secret
nokey delete OPENAI_API_KEY

# Import from .env file (a leading "export " on each line is accepted)
nokey import .env
nokey import --dry-run .env   # list what would be imported, write nothing

# Export to shell (use with caution)
eval "$(nokey export --shell bash)"
eval "$(nokey export --shell bash --only OPENAI_API_KEY)"

# Encrypted backup of every secret (Argon2id + NaCl secretbox)
nokey keychain backup --out snapshot.enc
nokey keychain restore --in snapshot.enc --dry-run
```

`rename`, `delete`, and `set` or `import` over a secret that already exists ask for Touch ID, the login password or your PIN, because policy rules match secret names and commands trust the values behind them. Storing a secret under a new name doesn't prompt.

Passphrases for `backup`/`restore` are prompted on the terminal; pipe one in
with `--password-stdin` for scripting. The passphrase is never accepted as a
CLI flag because argv leaks to the process table on macOS.

### Execute Commands with Secrets

```bash
# Default: shows confirmation prompt
nokey exec -- claude "analyze this code"

# Only inject specific secrets (most secure)
nokey exec --only OPENAI_API_KEY -- claude "task"

# Exclude sensitive secrets
nokey exec --except DATABASE_PASSWORD,AWS_SECRET -- script.py

# Skip confirmation (if you trust the command)
nokey exec --yes -- cursor .

# Enable output redaction
nokey exec --redact -- python script.py

# Combine for maximum security
nokey exec --only GITHUB_TOKEN --redact -- gh api /user
```

---

## Security Features

### 1. PIN Authentication (Zero-Trust)

PIN authentication ensures that even if an AI assistant runs commands, it **cannot access secrets without you entering your PIN**.

```bash
# Set up PIN (requires interactive terminal - AI can't do this)
nokey auth setup

# Check status
nokey auth status

# Change PIN
nokey auth change

# Disable PIN
nokey auth disable
```

**How it works:**
- PIN is hashed (Argon2id with salt) and stored in OS keyring
- Every secret access requires PIN entry
- Cannot be bypassed programmatically
- AI assistants cannot enter the PIN

**Example workflow:**
```bash
$ nokey exec -- python script.py

🔐 Authentication Required
Enter your nokey PIN to access secrets: ****

# Only after you enter correct PIN does the script run
```

**Verify it can't be bypassed:**
```bash
# AI cannot automate PIN setup
echo -e "1234\n1234" | nokey auth setup
# Error: PIN setup requires an interactive terminal

# AI cannot pipe PIN to bypass auth
echo "1234" | nokey exec -- command
# Error: authentication requires an interactive terminal

# --yes does not bypass PIN
nokey exec --yes -- command
# Still prompts for PIN when configured
```

#### Per-command auth method

`--auth-method pin` requires the PIN for one run even when the config does
not; `--auth-method none` is refused when the config requires a PIN. The
flag can add the PIN, never skip it. With no `default_method`, setting a
PIN (or `require_auth`) counts as configuring `pin`.

```bash
# Use default auth method from config
nokey exec -- command

# Require the PIN for this run
nokey exec --auth-method pin -- command
```

### 2. Confirmation Prompts

By default, nokey shows what secrets will be exposed and asks for confirmation:

```bash
$ nokey exec -- ./script.sh

Command './script.sh' will have access to 4 secret(s):
  • OPENAI_API_KEY
  • DATABASE_PASSWORD
  • GITHUB_TOKEN
  • AWS_SECRET_ACCESS_KEY

⚠️  The subprocess will be able to read these secrets from its environment.
   Only proceed if you trust this command.

Continue? [y/N]:
```

**Skip confirmation:**
- Use `--yes` flag to skip the confirmation prompt

### 3. Selective Secret Injection

```bash
# Only inject what's needed (most secure)
nokey exec --only OPENAI_API_KEY,GITHUB_TOKEN -- command

# Inject all except sensitive ones
nokey exec --except DATABASE_PASSWORD,PROD_AWS_KEY -- command
```

### 4. Output Redaction

```bash
# Redact secret values from output
nokey exec --redact -- sh -c 'echo "My key is: sk-123"'
# Output: My key is: [REDACTED:OPENAI_API_KEY]
```

**Note:** Redaction uses string matching. Base64/URL encoding will bypass it. This is defense-in-depth, not a security guarantee.

---

## Audit Logging

Track when secrets are accessed, by whom, and with what authentication method. Each entry is encrypted and appended to `audit.log` in the nokey config directory; the encryption key is stored in your OS keyring.

### Enable Audit Logging

Edit `~/.config/nokey/config.yaml`:

```yaml
audit:
  enabled: true
  max_entries: 1000      # Maximum entries to keep
  retention_days: 90     # Drop entries older than this (0 = no age limit)
```

The log is pruned when it is compacted, which happens once it reaches twice `max_entries`. Compaction keeps the newest `max_entries` entries that are within `retention_days`, so older entries can remain in the log until the next compaction.

### Audit Commands

```bash
# List recent audit entries
nokey audit list

# Filter by time
nokey audit list --since 1h   # Last hour
nokey audit list --since 1d   # Last day
nokey audit list --since 1w   # Last week
nokey audit list --since 1m   # Last month

# Filter by secret name
nokey audit list --secret OPENAI_API_KEY

# Filter by command
nokey audit list --command claude

# Filter by operation
nokey audit list --operation exec

# Limit results
nokey audit list --limit 50

# Machine-readable output: {"entries": [...], "count": N}
nokey audit list --json   # JSON array of entries, same shape as export --format json

# Export to JSON
nokey audit export --format json --output audit.json

# Export to CSV
nokey audit export --format csv --output audit.csv

# Export with filters
nokey audit export --format json --since 7d --secret API_KEY

# Clear audit log (requires PIN authentication if a PIN is configured)
nokey audit clear
```

### What Gets Logged

Each audit entry contains:
- **Timestamp** (UTC)
- **Secret names accessed** (never values)
- **Command executed**
- **Authentication method used** (PIN or none)
- **Success/failure status**
- **User and system info** (username, hostname, process ID)
- **Error message** (if failed)
- **Operation type** (exec, set, delete, rename, import, export, and `mcp:*` for MCP tool calls)

### Example Audit Output

```
Audit Entries (3):

[1] ✓ 2025-01-15 14:23:45 UTC
    Operation: exec
    Command:   claude
    Secrets:   OPENAI_API_KEY, GITHUB_TOKEN
    Auth:      pin
    User:      user@hostname (PID: 12345)

[2] ✗ 2025-01-15 14:20:12 UTC
    Operation: exec
    Command:   python script.py
    Secrets:   DATABASE_PASSWORD
    Auth:      pin
    User:      user@hostname (PID: 12340)
    Error:     authentication failed: incorrect PIN

[3] ✓ 2025-01-15 14:15:33 UTC
    Operation: set
    Command:   set
    Secrets:   NEW_API_KEY
    Auth:      none
    User:      user@hostname (PID: 12320)
```

---

## Configuration

Config file location:
- macOS / Linux: `~/.config/nokey/config.yaml`
- Windows: `%APPDATA%\nokey\config.yaml`

### Approving security settings

Any program running as you can edit `config.yaml`, so an edit can only
tighten its security settings: `audit.enabled`, `audit.max_entries`,
`audit.retention_days`, `auth.session_ttl`, `auth.auto_mint_token`,
`redact_by_default` and `require_auth`. nokey ignores a looser value, warns
about it, and keeps the approved one until you approve the change in a
terminal:

```bash
nokey config approve
```

Until you approve anything, the defaults below are the floor, with audit
logging on once it has been used. Keyring selection (`default_backend`,
`service_name`, `keyring.*`) is not covered: the approval itself lives in the
keyring that config selects.

The `remote` block needs the same approval, but nokey never falls back from
it: see [Remote server](#remote-server-vault-or-openbao).

### Full Configuration Example

```yaml
# Default keyring backend (empty = system default)
default_backend: ""

# Enable output redaction by default
redact_by_default: false

# Custom service name for keyring entries
service_name: "nokey"

# Audit logging configuration
audit:
  enabled: true
  max_entries: 1000
  retention_days: 90

# Authentication configuration
auth:
  default_method: "pin"  # pin or none

  # How long a successful PIN entry stays valid before re-prompting.
  # Duration string (e.g. "15m", "1h"). Default 15m, max 8h.
  session_ttl: "15m"

  # Skip the y/N confirmation prompt in `nokey exec`. The prompt reads
  # stdin, so it only guards against mistakes; `approval: always` rules
  # still need Touch ID, the login password or a fresh PIN.
  skip_confirm: false

  # On first MCP approval, mint a 1h session token automatically so the
  # AI client doesn't re-prompt for every subsequent call in the session.
  auto_mint_token: false

  # On macOS, gate keychain access with Touch ID. Defaults to true on
  # macOS; ignored on other platforms. Set false to disable.
  # use_biometrics: true

  # Only ask for Touch ID when the dedicated keychain is locked. By
  # default every new nokey process asks, even when the keychain is
  # already unlocked. With this on, any process that can run nokey reads
  # secrets without Touch ID while the keychain stays unlocked: until the
  # Mac sleeps, or 5 minutes after the last access. PIN auth and MCP
  # approvals still apply.
  # biometrics_only_when_locked: false


# Keyring backend behaviour (macOS-specific keys are ignored elsewhere).
keyring:
  # Opt in to a dedicated macOS keychain file
  # (~/Library/Keychains/nokey.keychain-db) instead of the login
  # keychain. Default false in v0.5.0. Enable this if you rebuild nokey
  # from source and see a Keychain password prompt every launch —
  # `use_biometrics` is a silent no-op against the login keychain, so
  # only a dedicated keychain lets Touch ID actually gate access. See
  # "Switching to a dedicated keychain (macOS)" below for the one-time
  # migration recipe.
  #
  # Trade-offs: the dedicated keychain shows up as a separate item in
  # Keychain Access (not under "login"), does not sync via iCloud
  # Keychain, and does not auto-unlock at macOS login — Touch ID
  # unlocks it on first nokey use per process.
  dedicated: false

  # Dedicated keychain file name. Defaults to "nokey". Only meaningful
  # when dedicated: true.
  name: nokey

# Legacy: use auth.default_method instead
require_auth: false  # Deprecated, kept for backward compatibility
```

For the optional `remote` block, see
[Remote server](#remote-server-vault-or-openbao).

### Keyring Backend Options

Available backends:
- **(empty)** / **`auto`** - System default (recommended)
- **`keychain`** - macOS Keychain
- **`wincred`** - Windows Credential Manager
- **`secret-service`** - freedesktop.org Secret Service (GNOME Keyring)
- **`keyctl`** - Linux kernel keyring (`keyutils`)
- **`file`** - JWE-encrypted local file (requires password)
- **`memory`** - In-memory store (ephemeral, for testing)

```bash
# Via flag
nokey --backend file set API_KEY

# Via environment variable
export NOKEY_BACKEND=file
nokey set API_KEY
```

### Remote server (Vault or OpenBao)

nokey can keep your secrets in the KV engine of a HashiCorp Vault or OpenBao
server. Release builds do not include this. Build it from source:

```bash
cargo build --release --locked -p nokey-cli --features remote-vault
```

A build without the feature refuses to read or write secrets while
`config.yaml` has a `remote` block.

```yaml
remote:
  type: vault                # vault or openbao
  address: https://vault.example.com:8200
  # namespace: team          # server namespace (default: none)
  # mount: secret            # KV mount
  # kv_version: 2            # 1 or 2
  # prefix: nokey            # folder under the mount
  # auth: token              # token or approle
  # auth_mount: approle      # AppRole mount, only with auth: approle
```

Then, in a terminal:

```bash
nokey config approve   # shows the server, asks for Touch ID, the login password or your PIN
nokey remote login     # reads the token, or role ID and secret ID, from a hidden prompt
nokey list
```

`nokey set NAME` writes `<mount>/<prefix>/NAME` with the value in the field
`value`. Your PIN, the approvals, the audit key and the server credential stay
in the local keyring that `default_backend` selects. `nokey remote logout`
removes the credential from it. The credential belongs to the block it was
stored for: after you change and approve the block, run `nokey remote login`
again. nokey does not send a credential to a server it was not stored for.

**Approval.** Any program running as you can edit `config.yaml`. An edited
`address` would send your credential to another server, and an edited `mount`,
`prefix` or `namespace` would swap your secrets. So nokey sends nothing unless
the whole block, defaults included, is the one recorded as approved in the local
keyring. After any change
every command that needs a secret fails until you run `nokey config approve`.
Removing an approved block counts as a change too: otherwise an edit could make
nokey read and store secrets in the local keyring without telling you.

The approval is as good as the keyring it is in. A program running as you can
prepare another keyring with its own approval and credential, and point nokey at
it with `NOKEY_BACKEND`, `--backend`, `service_name`, `keyring.*` or `HOME`.
nokey then talks to that program's server. Your credential is not in that
keyring and is not sent, but a secret you `set` would be.

**Address.** It must be `https://host[:port]`, without a path, a user name or a
password. For a server on this machine you can use `http` with an IP address:
`http://127.0.0.1:8200` or `http://[::1]:8200`, whichever the server listens
on. `http://localhost` is refused, because it means both addresses and another
program can listen on the one your server does not use. Even with an IP address,
any program on this machine can take the port while the server is stopped, and
nokey would then send it the credential. Use `https` to rule that out.
The server certificate must chain to a public root: a private CA is not
supported yet. nokey does not follow redirects.

`keychain to-dedicated`, `from-dedicated`, `migrate` and `prune-orphan` work on
the macOS keychain, not on the server. AWS Secrets Manager cannot be selected.

### macOS: dedicated keychain + Touch ID (recommended, v0.5.0+)

The macOS login keychain trusts a binary by its code-signing identity.
Every `make build` produces a fresh ad-hoc-signed nokey, so the previous
ACL entry no longer matches and macOS falls back to prompting for the
login-keychain password on every access. `auth.use_biometrics: true` is
a silent no-op here — `nokey`'s macOS keychain backend only wires Touch ID
(`LocalAuthentication`) for dedicated `.keychain-db` files, not the login
keychain.

A dedicated keychain file fixes both problems. Touch ID gates the
keychain once per nokey process; rebuilds no longer break the ACL.

```bash
# 1. Enable opt-in in ~/.config/nokey/config.yaml
cat >> ~/.config/nokey/config.yaml <<'YAML'
keyring:
  dedicated: true
YAML

# 2. Migrate every secret from the login keychain into
#    ~/Library/Keychains/nokey.keychain-db.
#    Writes an encrypted backup under
#    ~/.config/nokey/backups/v0.5.0-pre-migration-<timestamp>.enc first.
nokey keychain to-dedicated
```

The full v0.5.0 keychain command surface:

| Command | What it does |
|---|---|
| `nokey keychain to-dedicated [--no-backup] [--yes]` | Migrate login → dedicated. PIN-gated. Mandatory pre-migration encrypted backup. Roundtrip-verified before sentinel. Refuses atomically on any value conflict. |
| `nokey keychain from-dedicated [--yes]` | Roll back to the login keychain. Same atomic-refusal semantics. Cleans up the orphan Touch ID stash. |
| `nokey keychain backup --out FILE [--password-stdin]` | Encrypted snapshot of every user secret. |
| `nokey keychain restore --in FILE [--password-stdin] [--dry-run]` | Restore from a snapshot. Refuses on value conflict; never overwrites silently. |
| `nokey keychain prune-orphan [--dry-run]` | Remove the stranded `nokey/com.nokey.biometrics` Touch ID stash if you deleted the dedicated keychain file manually. |

Trade-offs of the dedicated keychain: it lives outside "login" in
Keychain Access, doesn't sync via iCloud Keychain, and doesn't
auto-unlock at OS login — Touch ID handles unlock on first nokey use
per process. The keychain locks after 5 minutes idle and on sleep
(applied automatically at creation). Login-keychain entries are left
in place after migration.

Full release notes: [CHANGELOG v0.5.0](CHANGELOG.md#050---2026-05-25).

### macOS: enabling Touch ID for existing secrets (legacy `keychain migrate`)

> Pre-v0.5.0 workflow. Prefer the dedicated keychain above for new
> installs and rebuilds — the legacy path re-ACLs login-keychain items
> to the current binary, which is undone by the next `make build`.

```bash
# Preview which items would be re-created (no changes made)
nokey keychain migrate --dry-run

# Re-create all nokey keychain items so Touch ID can unlock them
nokey keychain migrate
```

`nokey` prints a one-time hint pointing at this command when it sees
login-keychain items that look unmigrated. The hint is suppressed when
`keyring.dedicated: true` is enabled or when the dedicated migration
sentinel is already present.

---

## Use Cases

### With AI Coding Assistants

#### Claude Code
```bash
# Maximum security: PIN + selective injection + redaction
nokey exec --only OPENAI_API_KEY --redact -- claude "help me build an API"
```

#### Cursor
```bash
# Review secrets before allowing access
nokey exec -- cursor .
```

#### Aider
```bash
# Only expose Anthropic API key
nokey exec --only ANTHROPIC_API_KEY -- aider --model claude-3-opus
```

#### GitHub Copilot CLI
```bash
nokey exec --only GITHUB_TOKEN -- gh copilot suggest "optimize this"
```

### CI/CD Pipelines

```bash
# Store deployment credentials
nokey set AWS_ACCESS_KEY_ID
nokey set AWS_SECRET_ACCESS_KEY
nokey set DATABASE_URL

# Run deployment (requires PIN in interactive mode)
nokey exec -- ./deploy.sh

# For automation: use --yes with specific secrets only
nokey exec --yes --only AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY -- ./deploy.sh
```

### Development vs Production

```bash
# Development: exclude production secrets
nokey exec --except PROD_DATABASE_URL,PROD_AWS_KEY -- npm run dev

# Production deployment: only production secrets
nokey exec --only PROD_DATABASE_URL,PROD_AWS_KEY -- npm run deploy
```

---

## MCP Server Mode

Run nokey as an [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server so AI tools can access secrets through a structured, audited interface.

### Setup

Register nokey with Claude Code:

```bash
claude mcp add nokey -- nokey mcp serve
```

This adds it for you in the current project. Add `--scope user` to make it available in every project, or `--scope project` to write it to the project's `.mcp.json` so everyone working in the repository gets it:

```json
{
  "mcpServers": {
    "nokey": {
      "command": "nokey",
      "args": ["mcp", "serve"]
    }
  }
}
```

Other MCP clients take the same command and arguments in their own MCP configuration. Approval prompts use MCP elicitation; with a client that doesn't support it, any access that needs approval is denied.

Approval prompts have no yes/no question of their own: **Accept** approves the request and **Decline** (or Cancel) denies it. Accept is followed by the system authentication dialog (Touch ID, or the login password), because the MCP client answers elicitation prompts and the client may be the very agent asking for the secret: an agent that starts its own `nokey mcp serve` can accept its own prompts, but it can't complete the dialog. The dialog repeats what is being approved, because it is the only prompt the client can't answer or hide: the command, its arguments, directory, extra environment and stdin (shortened), a token's scope, and **for the rest of this session** when the remember box below was ticked. Read it before you touch the sensor. On platforms without that dialog (Linux, Windows) and in sessions without a GUI, MCP access that needs approval is denied; use `approval: never` rules for what may run without a prompt. Prompts for `exec` and `exec_with_secrets` also offer an optional **Don't ask again this session** checkbox. Ticking it before you accept approves that command with those secrets (or fewer) for the rest of the MCP session, which ends when the client closes or reconnects the server. A different command, or a secret you have not approved for it, still prompts. A remembered approval only replaces the prompt: policy denies and `token_required` still apply, and `rename_secret` and `mint_token` always prompt.

### Available MCP Tools

| Tool | Description |
|------|-------------|
| `list_secrets` | List stored secret key names (not values) |
| `rename_secret` | Rename a secret, keeping its value — always asks the user to approve |
| `exec` | Execute a command with secrets as environment variables |
| `exec_with_secrets` | Execute with `${{NOKEY:SECRET_NAME}}` placeholder injection |
| `mint_token` | Create a short-lived access lease token |
| `revoke_token` | Revoke an access lease token |
| `list_tokens` | List active access lease tokens |

All output from `exec` and `exec_with_secrets` is automatically redacted — secret values are replaced with `[REDACTED:KEY_NAME]`.

`rename_secret` always prompts for approval, even when a policy rule says `approval: never` or a session token is in use. Policy rules match secret names, so renaming a secret can change which commands may read it. It refuses to overwrite an existing secret, and if the MCP client can't show approval prompts, renames are denied.

### Session Tokens

Session tokens allow a single user approval to cover multiple secret accesses within a session:

```yaml
# ~/.config/nokey/config.yaml
auth:
  auto_mint_token: true  # Auto-mint a session token on first MCP approval
```

Turning it on loosens approvals, so it applies only after `nokey config approve`.

When `auto_mint_token` is enabled, the first time an AI tool requests secret access, the user approves once. A session token (TTL: 1 hour) is minted and subsequent requests use it without re-prompting. Rules that resolve to `approval: never` raise no prompt at all, not even the session prompt. Declining the session token is never treated as approval: each request is then prompted for on its own.

Manual token management is also available via the `mint_token`, `revoke_token`, and `list_tokens` tools. Tokens support TTL (max 3600s) and max-use limits.

---

## Proxy Mode

The HTTP/HTTPS proxy intercepts outbound requests and injects secrets into headers based on rules — AI agents never handle credentials directly.

### Setup

```bash
# 1. Add proxy rules to policies.yaml (see below), then approve the file
nokey policy approve

# 2. Generate the local CA certificate, limited to the rule hosts
nokey proxy init-ca

# 3. Trust the CA in the commands that use the proxy (prints instructions)
nokey proxy trust-ca

# 4. Start the proxy (asks for Touch ID, the login password or your PIN)
nokey proxy start
```

### The Proxy CA

To inject a header into an HTTPS request the proxy has to decrypt it, so it signs a certificate for the host with a local CA that the client must trust. Whoever holds that CA's key can impersonate hosts to anything that trusts it, so nokey limits what the key is worth:

- **Name constraints.** The CA can sign only for the hosts of your proxy rules (`*.example.com` becomes "any subdomain of example.com"), and only server certificates. A rule host with no fixed domain to limit to, such as `*` or `api.*`, is refused.
- **Key in the keyring.** Only the certificate is on disk, in `~/.config/nokey/ca/ca-cert.pem`.
- **90 days.** nokey makes a new CA before the old one expires, and when a rule names a host the current one doesn't cover. It says so on stderr when it does.

Trust the CA per process, through the environment of the commands that use the proxy (`nokey proxy trust-ca` prints the variables, and `nokey exec --isolate` sets them itself). The certificate path stays the same when the CA is replaced, so these keep working. Adding the CA to the system trust store is not recommended: every program on the machine would accept it, and you would have to swap it by hand after each replacement. `nokey proxy trust-ca --system` prints those commands if you need them.

Upgrading from 0.10.1 or earlier: the old CA could sign for any host, was valid for ten years and kept its key in `~/.config/nokey/ca/ca-key.pem`. The first `nokey proxy start`, `nokey proxy init-ca` or `nokey exec --isolate` replaces it and deletes that file. If you added the old certificate to a system trust store, remove it there (it is named "nokey local proxy CA"): any program that ran as you could have copied its key.

### Proxy Rules

Define proxy rules in `~/.config/nokey/policies.yaml`:

```yaml
proxy:
  rules:
    - hosts: ["api.openai.com"]
      headers:
        Authorization: "Bearer $OPENAI_API_KEY"

    - hosts: ["*.anthropic.com"]
      headers:
        x-api-key: "$ANTHROPIC_API_KEY"

    - hosts: ["api.github.com"]
      headers:
        Authorization: "token $GITHUB_TOKEN"
      approval: never  # optional: proxy rules never prompt

    - hosts: ["dev.internal.example.com"]
      headers:
        Authorization: "Bearer $DEV_TOKEN"
      ports: [8443]    # optional: ports to inject on (default 443 only)
```

Headers are injected only into HTTPS requests, which the proxy decrypts with its local CA, and only on port 443 unless the rule lists `ports`. HTTPS to a host with no rule is passed through undecrypted: the client talks TLS to the host itself and sees its real certificate. A plain `http://` request to a host that has a rule is refused rather than sent without its header, because a secret sent over plain HTTP can be read by anyone on the path. The proxy connects upstream directly: it ignores `HTTP(S)_PROXY` in its own environment, so injected headers only go to the host the rule names.

Proxy rules never prompt. `approval: always` is rejected when the policy loads, both on the `proxy:` section and on its rules, and the top-level `approval` setting does not apply to proxy rules. Blocked and forwarded requests are recorded in the audit log.

### Using the Proxy

Each run of the proxy has its own password, and clients without it get `407 Proxy Authentication Required`: any local process can reach a loopback port, but only the ones you give the URL to can use it.

```bash
# Set environment variables (printed by `proxy start`, password included)
export http_proxy=http://nokey:<password>@127.0.0.1:<port>
export https_proxy=http://nokey:<password>@127.0.0.1:<port>

# Now any HTTP client routes through the proxy
curl https://api.openai.com/v1/models  # Authorization header injected automatically
```

### Egress Isolation

Route a command's HTTP(S) traffic through a proxy that refuses hosts without a proxy rule:

```bash
nokey exec --isolate -- python script.py
```

This starts a local proxy that rejects connections to any host not covered by a proxy rule, and points the command at it via the `http_proxy`/`https_proxy`/`all_proxy` environment variables (and their uppercase forms). It is not a sandbox: clients that ignore those variables, or open raw sockets, are not blocked. Blocked and forwarded requests are recorded in the audit log, as with `nokey proxy start`.

---

## Policy File

`~/.config/nokey/policies.yaml` controls which commands can access which secrets, approval requirements, and proxy rules.

> **Heads-up:** if `policies.yaml` is **absent**, the MCP server asks
> you to approve every secret access (no command is denied outright, and
> `nokey exec` keeps its own confirmation prompt). Deny rules and
> `approval: never` only exist once you have a `policies.yaml` file. Run
> `nokey init` to scaffold a starter policy.

### Approving changes

Any program running as you can edit `policies.yaml`, including an AI agent, so nokey only applies a version you have approved. After creating or editing the file, run:

```bash
nokey policy approve
```

It prints the file, what changed since the version you last approved, and how many rules it has, then asks for Touch ID, the login password or your PIN, and records the file's SHA-256 in the keyring. It refuses a file with unknown keys, or one that could look different from what it does: hidden or control characters, and YAML anchors, aliases, tags and merge keys. To show changes it keeps a copy in `policies.approved.yaml`, which it ignores if anything else has edited it.

Until you approve an edit:

- `nokey exec` and `nokey proxy start` refuse to run, naming the file.
- A running MCP server keeps the version it last applied. If it never applied one, it uses no policy, so every secret access asks for approval.
- `nokey status` reports the policy as not approved.

Deleting an approved file doesn't lift its rules. `nokey policy approve` with no file approves running without one.

Upgrading from 0.13 or earlier: run `nokey policy approve` once more. Approvals made by older versions are no longer honoured.

### Full Reference

```yaml
# Global default for rules that omit approval (always, never, or omit:
# omitted here and on the rule means always)
approval: always

# Command-to-secret access rules
rules:
  - commands: ["claude", "cursor"]
    secrets: ["OPENAI_API_KEY", "ANTHROPIC_API_KEY"]
    approval: never           # Skip approval prompt for these

  - commands: ["gh"]
    secrets: ["GITHUB_TOKEN"]
    approval: always          # Always prompt
    token_required: true      # Require a session token; CLI exec refuses too (tokens exist only in the MCP server)

  - commands: ["*"]
    secrets: ["*"]
    approval: always          # Catch-all: approve everything else

# Proxy header injection rules
proxy:
  rules:
    - hosts: ["api.openai.com"]
      headers:
        Authorization: "Bearer $OPENAI_API_KEY"

    - hosts: ["*.example.com"]
      headers:
        x-api-key: "$API_KEY"
      approval: never
```

A command pattern without a `/` matches a command given by bare name (`gh`), which runs from the `PATH` of the process running nokey. A pattern with a `/` matches a command given as a path (`/opt/homebrew/bin/gh`, or `/opt/homebrew/bin/*`). A path is never reduced to its last element, because a program at `/tmp/x/gh` is not your `gh`. `*` alone matches any command. Secrets and commands support glob patterns (`*`, `?`). Rules are evaluated top-down; the first match wins. If no rule matches, access is denied (fail-closed).

A rule without `approval` takes the top-level `approval`. If that is omitted too, the rule prompts, as if it said `approval: always`: only an explicit `approval: never` skips the prompt. (Proxy rules are the exception: they never prompt.)

A directory on that `PATH` that other programs can write to, such as `~/.local/bin`, still lets them put a program under a trusted bare name. For sensitive secrets, prefer rules with absolute paths.

Secrets can't be named after environment variables that change which code a command runs or where it connects (`PATH`, `BASH_ENV`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHON*`, `HTTPS_PROXY`, `SSL_CERT_FILE` and similar), because `exec` injects secrets as environment variables. Credential names such as `CARGO_REGISTRY_TOKEN` are allowed. A secret already stored under a reserved name is not injected; rename it with `nokey rename`.

---

## Diagnostic Commands

### `nokey status`

Unified health check showing PIN, keyring, config, policy, and secrets status.
Problems are listed with a hint for fixing each one. `status` exits 0 unless
you pass `--strict`, which exits non-zero if any check fails (warnings such as
no PIN or audit logging disabled never fail):

```bash
$ nokey status
nokey status:
  Version:             v0.5.3
  Keyring backend:     accessible
  PIN authentication:  configured
  Auth method:         pin
  Config:              valid
  Config dir:          /Users/you/.config/nokey
  Policy:              valid (3 rules, 2 proxy rules)
  Audit logging:       enabled
  Proxy CA:            present
  Secrets stored:      12

Problems:
  [WARN] PIN            not configured; anything that can run nokey can read secrets
                        -> Run 'nokey auth setup' to require a PIN

# Fail in scripts/CI when a check fails
$ nokey status --strict
...
Error: 1 check(s) failed

# Machine-readable output (includes every check, with hints)
$ nokey status --json
{
  "keyring": "accessible",
  "pin": "configured",
  "config": "valid",
  "policy": "valid",
  "policy_rules": 3,
  "proxy_rules": 2,
  "secrets": 12,
  "audit_enabled": true,
  "auth_method": "pin",
  "config_dir": "/Users/you/.config/nokey",
  "ca_present": true,
  "version": "v0.5.3",
  "checks": [
    {"level": "OK", "name": "config dir", "detail": "/Users/you/.config/nokey"},
    {"level": "WARN", "name": "PIN", "detail": "not configured; ...", "hint": "Run 'nokey auth setup' to require a PIN"}
  ]
}
```

### `nokey list`

```bash
# List stored secret names (never values)
nokey list

# Machine-readable output
$ nokey list --json
{
  "secrets": [
    "DATABASE_PASSWORD",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY"
  ],
  "count": 3
}
```

### `nokey version`

```bash
# Short version
$ nokey version
nokey 0.11.5

# Detailed build info
$ nokey version --long
nokey 0.11.5
  commit: abc1234
  built:  2026-01-15T10:30:00Z
  rust:   rustc 1.100.1
  os:     darwin/arm64
```

### `nokey update`

```bash
$ nokey update --check
nokey 0.7.0 is available (installed: 0.6.5).

$ nokey update
nokey 0.7.0 is available (installed: 0.6.5).
Downloading nokey 0.7.0 for darwin/arm64...
Updated /usr/local/bin/nokey to nokey 0.7.0.
```

See [Updating](#updating).

### `nokey config validate`

Validate config and policy files without side effects. Detects unknown YAML keys (typos):

```bash
$ nokey config validate
config.yaml: OK
policies.yaml: OK
```

Exits with code 1 if either file is invalid. With `--json`, both files are
always checked and reported as `{"config": {...}, "policy": {...}}`, each with
`path`, `found`, `valid` and `error`.

---

## Threat Model

### What nokey protects against ✅

#### Accidental exposure in AI assistant context windows
- Secrets are never visible in the text you share with AI
- AI assistants see `OPENAI_API_KEY` as an environment variable name, not the value

#### Accidental git commits
- No `.env` files with secrets to accidentally commit
- Secrets stored in OS-native secure storage, outside your repository

#### Command history exposure
- Secrets aren't typed in plaintext on the command line
- Secure input prompts don't echo to terminal

#### Unauthorized automated access
- PIN authentication cannot be bypassed programmatically
- AI assistants cannot access secrets without human PIN entry

#### Unaudited secret access
- Comprehensive audit logging (if enabled)
- Know exactly when, how, and by whom secrets were accessed

#### Log file leakage
- With `--redact` flag, secret values are replaced with `[REDACTED:KEY_NAME]`
- Prevents accidental logging of credentials

### What nokey does NOT protect against ❌

#### Determined exfiltration by malicious code
- If you run malicious code with `nokey exec` and enter your PIN, that code has full access to environment variables
- The subprocess can read secrets and exfiltrate them
- `nokey` is not a sandbox or security boundary
- **Mitigation**: Only run trusted code, use `--only` to limit exposure

#### Memory dumps and debugging
- Secrets exist in process memory while the subprocess runs
- Debuggers and memory dump tools can read them

#### Encoding bypass of redaction
- Redaction matches each secret's exact value and a fixed set of transforms: reversed, base64 (standard and URL alphabets, padded or not, and embedded in a longer base64 value for secrets of 8 bytes or more), URL and JSON escaping, and hex
- The MCP server redacts every secret value it has read during the session, not only the current call's, and refuses to inject values under 4 bytes, which can't be redacted reliably
- Anything else gets through: other encodings, compression, encryption, a value split across lines or printed a character at a time
- Redaction is defense-in-depth, not a security guarantee. Where a command can read a secret, it can reveal it. Prefer `exec_with_secrets`, which keeps secrets out of the environment, and proxy mode, where the command never sees them

#### OS-level attacks
- If your OS account is compromised, attackers can read the keyring
- OS keyring security depends on your system's security
- nokey refuses to change or delete its own `__nokey_` entries (such as the
  PIN hash) except through `nokey auth`, but a process running as you may
  can still delete them with the OS's own tools: on macOS,
  `security delete-generic-password` deletes an item from the unlocked
  dedicated keychain without a prompt. Deleting the policy approval
  and `policies.yaml` leaves no policy, and with no policy every secret
  access asks for Touch ID, the login password or a fresh PIN, so this
  adds prompts rather than removing them. Deleting the PIN hash does
  remove the PIN from `approval: never` rules on the CLI.

### Security Best Practices

1. **Set up PIN authentication**
   ```bash
   nokey auth setup
   ```
   This prevents AI assistants from accessing secrets without you

2. **Use selective injection**
   ```bash
   nokey exec --only NEEDED_KEY -- command
   ```
   Only expose secrets that are actually needed

3. **Enable audit logging**
   ```yaml
   # ~/.config/nokey/config.yaml
   audit:
     enabled: true
   ```
   Track all secret access for security monitoring

4. **Only run trusted code**
   - Treat `nokey exec` like `sudo` - only use with code you trust
   - Review code before running it with access to secrets

5. **Rotate secrets regularly**
   - Don't treat `nokey` as permanent secret storage
   - Rotate API keys and tokens on a regular schedule

6. **Use `--redact` for defense-in-depth**
   - While not foolproof, it catches many accidental exposures
   - Especially useful for logging and debugging output

7. **Review audit logs**
   ```bash
   nokey audit list --since 7d
   ```
   Regularly check for unexpected secret access

---

## Comparison to Alternatives

### vs. `.env` files

| Feature | nokey | .env files |
|---------|-------|------------|
| OS-native secure storage | ✅ | ❌ |
| No files to accidentally commit | ✅ | ❌ |
| Hidden from AI context | ✅ | ❌ |
| PIN authentication | ✅ | ❌ |
| Audit logging | ✅ | ❌ |
| Selective injection | ✅ | ❌ |
| Easy to use | ✅ | ✅ |

### vs. `direnv`

`direnv` loads environment variables from `.envrc` files automatically when you `cd` into a directory.

- Still uses plaintext files that can be committed
- Secrets are visible in your shell session permanently
- No integration with OS secure storage
- No authentication or audit logging

**Use direnv for**: Non-secret configuration
**Use nokey for**: Actual secrets and credentials

### vs. `1password-cli` / `op`

1Password CLI is excellent for secret management:

- ✅ Very secure, cloud-synced
- ✅ Team sharing
- ✅ Audit logging
- ❌ Requires 1Password subscription
- ❌ More complex syntax for common operations
- ❌ Cloud dependency

**Use 1Password if**: You need team secret sharing or cloud sync
**Use nokey if**: You want local, simple, zero-dependency secret injection

### vs. HashiCorp Vault

Vault is enterprise-grade secret management:

- ✅ Extremely secure, audited, feature-rich
- ✅ Dynamic secrets, leasing, revocation
- ✅ Enterprise-grade audit logging
- ❌ Complex to set up and operate
- ❌ Requires server infrastructure
- ❌ Overkill for individual developers

**Use Vault if**: You're running production infrastructure
**Use nokey if**: You're an individual developer working locally

---

## How It Works

### 1. Secret Storage

Uses OS-native Rust backends to interact with platform secure storage:

- **macOS**: Keychain via `Security.framework` / `LocalAuthentication` (protected by FileVault, Touch ID, or password)
- **Windows**: Credential Manager via `windows-sys` (protected by Windows security)
- **Linux**: freedesktop.org Secret Service via `oo7` / `zbus` (e.g., GNOME Keyring) and Linux kernel `keyctl` via `linux-keyutils`
- **Fallback**: JWE-encrypted local `file` backend (`~/.config/nokey/keyring`) with password

### 2. Authentication

**PIN Authentication:**
1. PIN is hashed using Argon2id (with random salt and key-stretching)
2. Hash stored in OS keyring under `__nokey_pin_hash__`
3. When accessing secrets, user is prompted for PIN
4. Entered PIN is hashed and verified using constant-time comparison
5. Must run in interactive terminal (cannot be automated)
6. Legacy SHA-256 hashes are detected and users are prompted to upgrade

### 3. Secret Injection

When you run `nokey exec`:
1. Authenticate (PIN if required)
2. Retrieve secrets from keyring
3. Filter secrets based on `--only` or `--except` flags
4. Show confirmation prompt (unless `--yes`)
5. Spawn subprocess with secrets merged into environment
6. Forward stdin/stdout/stderr
7. Handle signals (Ctrl+C, etc.) properly
8. Record audit entry (if enabled)
9. Exit with same code as subprocess

### 4. Audit Logging

When audit logging is enabled:
1. Collect audit entry data (timestamp, secrets, command, auth method, user, etc.)
2. Create AuditEntry struct
3. Load the audit encryption key from the keyring (created on first use)
4. Once the log reaches twice the entry limit, compact it under the retention policy (max entries, age limit)
5. Encrypt the entry with NaCl secretbox, chained to the previous entry by HMAC
6. Append it to the `audit.log` file in the nokey config directory
7. Update the chain head checkpoint used to detect truncation

All audit data is encrypted before storage, so even system administrators cannot read audit logs without the nokey encryption key.

### 5. Output Redaction (optional with `--redact`)

1. Allocate a PTY for the subprocess
2. Intercept all output
3. Replace exact matches of secret values with `[REDACTED:KEY_NAME]`
4. Stream to your terminal

**Note**: Simple string matching, can be bypassed by encoding.

---

## Security Architecture Diagram

```
┌─────────────────────────────────────────────────────┐
│                     USER                            │
│  (Human, Interactive Terminal)                      │
└───────────┬─────────────────────────────────────────┘
            │
            │ 1. nokey exec -- command
            ▼
┌───────────────────────────────────────────────────┐
│              nokey CLI                            │
│  ┌─────────────────────────────────────────────┐ │
│  │ Authentication Layer                        │ │
│  │  • PIN: Prompt for PIN (interactive only)   │ │
│  │  • Cannot be bypassed programmatically      │ │
│  └─────────────────────────────────────────────┘ │
└───────────┬───────────────────────────────────────┘
            │
            │ 2. Retrieve secrets (after auth)
            ▼
┌───────────────────────────────────────────────────┐
│          OS Keyring (Encrypted)                   │
│  • Secrets stored encrypted                      │
│  • Protected by OS security (Touch ID, password) │
│  • Audit log stored encrypted                    │
└───────────┬───────────────────────────────────────┘
            │
            │ 3. Inject secrets as env vars
            ▼
┌───────────────────────────────────────────────────┐
│          Subprocess (command)                     │
│  • Has access to secrets via environment         │
│  • Output optionally redacted                    │
│  • All access audited (if enabled)               │
└───────────────────────────────────────────────────┘
```

**Key Security Properties:**
- ✅ Authentication required (interactive only)
- ✅ All secrets encrypted at rest
- ✅ All access audited
- ✅ AI assistants cannot bypass authentication
- ✅ Selective secret exposure
- ⚠️ Subprocess can read injected secrets (by design)

---

## Development

```bash
# Clone the repository
git clone https://github.com/nokey-ai/nokey.git
cd nokey

# Run formatting check, Clippy lints, and workspace tests
make check

# Build release binary (with version metadata and macOS ad-hoc codesign)
make build

# Run
./nokey --help
```

### Project Structure

```
nokey/
├── Cargo.toml                  # Workspace manifest
├── Cargo.lock                  # Locked dependency versions
├── rust-toolchain.toml         # Pinned Rust toolchain (1.100.1)
├── deny.toml                   # cargo-deny advisories, licenses, bans, sources
├── Makefile                    # Developer build, lint, test, and install targets
├── crates/
│   ├── nokey-core/             # Config, policy, auth/PIN, audit, backup, placeholders
│   ├── nokey-macos-sys/        # C/ObjC FFI bindings to Security & LocalAuthentication
│   ├── nokey-provider/         # OS keyring backends (macOS, Linux, Windows, JWE file, memory)
│   ├── nokey-exec/             # Subprocess execution, env injection, PTY output redaction
│   ├── nokey-proxy/            # HTTP/HTTPS MITM proxy, local CA, egress isolation
│   ├── nokey-mcp/              # Model Context Protocol server, tools, approval gating
│   ├── nokey-update/           # Self-update archive download, checksum verify, swap
│   └── nokey-cli/              # CLI binary entry point and clap subcommands
├── testdata/                   # Golden compatibility fixtures
├── README.md
└── LICENSE
```

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, code style, and PR guidelines.

### Areas for Contribution

- Additional audit export formats
- Integration examples with other tools
- Documentation improvements
- Bug fixes and performance improvements

---

## License

MIT License - see [LICENSE](LICENSE) file for details

---

## Security

If you discover a security vulnerability, please email security@nokey.ai instead of using the issue tracker.

---

## Credits

Built with:
- [clap](https://crates.io/crates/clap) - CLI framework and shell completions
- [oo7](https://crates.io/crates/oo7) / [linux-keyutils](https://crates.io/crates/linux-keyutils) / [windows-sys](https://crates.io/crates/windows-sys) - Cross-platform OS keyring access
- [rmcp](https://crates.io/crates/rmcp) - Model Context Protocol server
- [portable-pty](https://crates.io/crates/portable-pty) - PTY interface for output redaction
- [rustls](https://crates.io/crates/rustls) / [argon2](https://crates.io/crates/argon2) / [crypto_secretbox](https://crates.io/crates/crypto_secretbox) - TLS, PIN hashing, and NaCl secretbox encryption

Inspired by the need to safely use AI coding assistants without exposing credentials.

---

## FAQ

### Do I need to set up PIN authentication?

No, PIN authentication is optional. However, it's **strongly recommended** if you use AI coding assistants, as it prevents them from accessing secrets without your explicit approval (PIN entry).

### Can AI assistants bypass the PIN?

No. PIN entry requires an interactive terminal and cannot be automated. Even if an AI assistant runs `nokey exec`, it will be blocked at the PIN prompt and cannot proceed.

### What happens if I forget my PIN?

The PIN cannot be recovered. You'll need to:
1. Disable PIN authentication with your current PIN
2. If you truly forgot it, you'll need to delete the PIN hash from your keyring manually
3. Set up a new PIN with `nokey auth setup`

Your secrets remain safe in the keyring regardless.

### Does audit logging affect performance?

Audit logging adds minimal overhead:
- Logs are encrypted and stored in the keyring (one operation per command)
- No network calls or external services
- Typical overhead: <50ms per command

### Can I use nokey in CI/CD?

Yes, but consider:
- **With PIN**: Not suitable for fully automated CI/CD (requires interactive PIN entry)
- **Without PIN**: Use `--yes --only` flags to specify exactly which secrets to inject
- **Best practice**: Use dedicated CI/CD secret management for production, use nokey for local development

### How do audit logs stay private?

Audit logs are:
1. Encrypted using NaCl secretbox before storage
2. Stored in your OS keyring (already encrypted by OS)
3. Encryption key itself is stored in the keyring
4. Double-encrypted: once by nokey, once by OS

Even system administrators cannot read your audit logs without the nokey encryption key.

### Can I use nokey with Docker?

Yes, but with caveats:
```bash
# This works - secrets available to docker run command
nokey exec -- docker run -e API_KEY myimage

# This doesn't work - secrets not available inside container
nokey exec -- docker run myimage
```

For secrets inside containers, use Docker secrets or inject them at runtime.

---

**Ready to secure your secrets? Get started with `nokey` today!**

```bash
brew install nokey-ai/tap/nokey   # or: cargo install --locked --path crates/nokey-cli
nokey auth setup
nokey set YOUR_API_KEY
nokey exec -- your-ai-assistant
```
