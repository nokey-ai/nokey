# nokey

[![CI](https://github.com/nokey-ai/nokey/actions/workflows/ci.yml/badge.svg)](https://github.com/nokey-ai/nokey/actions/workflows/ci.yml)
[![Rust 1.89+](https://img.shields.io/badge/Rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Secret management for AI coding assistants**

`nokey` stores credentials in the OS keyring (macOS Keychain, Windows Credential Manager or a Linux keyring) and passes them to the commands you run. An AI coding assistant can run a command that uses a secret without the value entering its context. You can require a PIN before secrets are read, and keep an encrypted audit log of each use.

## Why nokey?

AI coding assistants often need API keys and tokens. Pasting them into `.env` files or your terminal exposes them to:

- Git commits
- Command history
- The assistant's context window, which it can repeat in a response
- Log files and debugging output

With `nokey`:

1. Secrets are encrypted in the OS keyring, not in a file in your repository.
2. You can require a PIN, which only a person at an interactive terminal can enter.
3. You choose which secrets each command receives.
4. Secret values can be redacted from a command's output.
5. An encrypted audit log can record which command used which secret.

---

## Installation

### Homebrew

```bash
brew install nokey-ai/tap/nokey
```

### Prebuilt binaries

Download the latest release archive for macOS (`darwin`), Linux (`linux`) or Windows (`windows`) from [GitHub Releases](https://github.com/nokey-ai/nokey/releases). Check it against `checksums.txt`, then put `nokey` (or `nokey.exe`) on your `PATH`.

Releases from v0.12.1 on also have build provenance. To check that an archive was built by this repository's release workflow from its release tag:

```bash
gh attestation verify nokey_<version>_<os>_<arch>.tar.gz --repo nokey-ai/nokey
```

See [Verifying releases](SECURITY.md#verifying-releases) for the full checks, including the macOS signature and notarization.

### From source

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

On macOS, `make install` also signs the installed binary with `--identifier com.nokey-ai.nokey` for Touch ID keychain access.

### Updating

```bash
nokey update          # install the latest release
nokey update --check  # only report whether one is available
```

`nokey update` downloads the release archive for your platform from GitHub and
checks it against the release's `checksums.txt`. On macOS it verifies the
binary's Developer ID signature. On Linux and Windows it verifies GitHub
build provenance before extracting the binary. For those platforms, install
a trusted GitHub CLI (`gh`) on your PATH and authenticate with `gh auth login
--hostname github.com` before running the update. The binary is replaced
only after verification succeeds. A Homebrew install is upgraded with
`brew upgrade --cask nokey-ai/tap/nokey`. Development builds (`cargo install`,
`make build`) are left alone unless you pass `--force`.

---

## Quick start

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

# 4. Run a command with secrets (asks for your PIN if you set one)
nokey exec -- claude "help me build a REST API"

# 5. View audit log
nokey audit list
```

---

## Core commands

### Setup

```bash
# Generate starter config.yaml and policies.yaml
nokey init

# Overwrite existing files
nokey init --force

# Then require a PIN before secrets are read
nokey auth setup
```

### Shell completions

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

### Secret management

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

`backup` and `restore` ask for the passphrase on the terminal. In a script, pipe
it in with `--password-stdin`. There is no flag that takes the passphrase
itself, because other processes can read a command's arguments.

### Execute commands with secrets

```bash
# Default: shows confirmation prompt
nokey exec -- claude "analyze this code"

# Only inject specific secrets
nokey exec --only OPENAI_API_KEY -- claude "task"

# Exclude sensitive secrets
nokey exec --except DATABASE_PASSWORD,AWS_SECRET -- script.py

# Skip confirmation (if you trust the command)
nokey exec --yes -- cursor .

# Enable output redaction
nokey exec --redact -- python script.py

# Inject one secret and redact it from the output
nokey exec --only GITHUB_TOKEN --redact -- gh api /user
```

---

## Security features

### 1. PIN authentication

With a PIN set, `nokey exec` asks for it before it reads any secret. An AI assistant that runs the command can't answer the prompt.

```bash
# Set up a PIN (requires an interactive terminal; on macOS also Touch ID or
# your login password, so not over SSH)
nokey auth setup

# Check status
nokey auth status

# Change PIN
nokey auth change

# Disable PIN
nokey auth disable
```

- The keyring stores an Argon2id hash of the PIN, with a random salt.
- nokey reads the PIN only from an interactive terminal, so it can't be piped in.
- A correct PIN stays valid for `auth.session_ttl`, 15 minutes by default. During that time `nokey exec` doesn't ask again, whichever of your programs runs it.

Example:

```bash
$ nokey exec -- python script.py

🔐 Authentication Required
Enter your nokey PIN to access secrets: ****

# The script runs only after you enter the correct PIN
```

You can check these limits yourself:
```bash
# PIN setup refuses piped input
echo -e "1234\n1234" | nokey auth setup
# Error: PIN setup requires an interactive terminal

# So does the PIN prompt
echo "1234" | nokey exec -- command
# Error: authentication requires an interactive terminal

# --yes does not bypass PIN
nokey exec --yes -- command
# Still asks for the PIN when one is set and the last entry has expired
```

#### Per-command auth method

`--auth-method pin` requires the PIN for one run even when the config does
not. `--auth-method none` is refused when the config requires a PIN. With no `default_method`, setting a
PIN (or `require_auth`) counts as configuring `pin`.

```bash
# Use default auth method from config
nokey exec -- command

# Require the PIN for this run
nokey exec --auth-method pin -- command
```

### 2. Confirmation prompts

By default, `nokey exec` lists the secrets the command will receive and asks you to confirm:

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

`--yes` skips this prompt. It does not skip the PIN, or the approval that a policy rule or a missing `policies.yaml` calls for.

### 3. Selective secret injection

```bash
# Inject only these secrets
nokey exec --only OPENAI_API_KEY,GITHUB_TOKEN -- command

# Inject everything except these
nokey exec --except DATABASE_PASSWORD,PROD_AWS_KEY -- command
```

### 4. Output redaction

```bash
# Redact secret values from output
nokey exec --redact -- sh -c 'echo "My key is: sk-123"'
# Output: My key is: [REDACTED:OPENAI_API_KEY]
```

Redaction matches each secret's exact value and common encodings of it, such as base64, URL encoding and hex. Other transformations get through. See [Encoding bypass of redaction](#encoding-bypass-of-redaction) for the full list.

---

## Audit logging

The audit log records when secrets are accessed, by whom, and with what authentication method. nokey encrypts each entry and appends it to `audit.log` in its config directory. The encryption key is in your OS keyring.

### Enable audit logging

Edit `~/.config/nokey/config.yaml`:

```yaml
audit:
  enabled: true
  max_entries: 1000      # Maximum entries to keep
  retention_days: 90     # Drop entries older than this (0 = no age limit)
```

The log is pruned when it is compacted, which happens once it reaches twice `max_entries`. Compaction keeps the newest `max_entries` entries that are within `retention_days`, so older entries can remain in the log until the next compaction.

### Audit commands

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

# Show only what nokey refused
nokey audit list --flagged

# Limit results
nokey audit list --limit 50

# Print a JSON array of entries, same shape as export --format json
nokey audit list --json

# Export to JSON
nokey audit export --format json --output audit.json

# Export to CSV
nokey audit export --format csv --output audit.csv

# Export with filters
nokey audit export --format json --since 7d --secret API_KEY

# What one enrolled agent did (Linux)
nokey audit list --agent builder

# Clear audit log (requires PIN authentication if a PIN is configured)
nokey audit clear
```

### What gets logged

Each audit entry contains:

- Timestamp (UTC)
- Names of the secrets accessed, never their values
- Command
- Operation type (`exec`, `set`, `delete`, `rename`, `import`, `export`, and `mcp:*` for MCP tool calls)
- Authentication method
- Success or failure, with the error message if there is one
- Username, hostname and process ID

nokey flags the entries for requests it refused:

| Flag | Meaning |
|------|---------|
| `policy_denied` | The policy doesn't allow the command to use those secrets |
| `proxy_blocked` | The proxy refused the request, for example because no rule covers the host, or its method and path |
| `approval_refused` | The request needed approval, a PIN or a session token and didn't get it |
| `agent_denied` | The broker refused an enrolled agent. These entries are in the agent's own log |

A command that ran and failed is not flagged. `--flagged` works with `audit list` and `audit export`, the flag is in the JSON and CSV output, and `nokey status` counts the flagged entries of the last 7 days.

### A second copy in the system log

`audit.log` is in nokey's config directory, so any program running as you can delete it. nokey notices a log that was cut or edited, but not one that was removed together with its `chain_head.json`. To keep a record such a program can't remove, send a copy of each entry to the system log:

```yaml
audit:
  enabled: true
  copy: syslog
```

Then run `nokey config approve` in a terminal. The copy works without it, but until you approve it an edit to `config.yaml` can turn it off again, and `nokey status` warns about that. Once approved, only another approval turns it off, and that approval is itself the last entry copied.

On Linux, nokey writes each copy to the local syslog socket (`/dev/log`) under the name `nokey` and the facility `authpriv`. Read them with `journalctl -t nokey`, or in `/var/log/auth.log` or `/var/log/secure` if a syslog daemon writes those. Windows has no syslog, so `nokey config validate` and `nokey config approve` reject the setting there.

On macOS, the copies go to the unified log. They are not in `/var/log/system.log`. Read them as an administrator:

```bash
log show --last 1d --style compact --predicate 'process BEGINSWITH "nokey" AND eventMessage CONTAINS "\"hmac\":"'
```

macOS deletes old entries to make room for new ones, so it may keep the copies for a shorter time than `retention_days`.

On Linux, a copy looks like this. On macOS, the part before the `{` is different.

```
Dec 25 10:30:15 host nokey[4242]: {"seq":17,"hmac":"9f2c…","timestamp":"2026-12-25T10:30:15.123456789Z","operation":"exec","success":true,"auth_method":"pin","user":"alice","secret_names":["OPENAI_API_KEY"]}
```

The system log is plain text that administrators can read, so a copy holds less than the entry: the timestamp, operation, flag, success, authentication method, user and secret names. The command line and the error message stay in the encrypted log. If the secret names don't fit in one message (about 1,000 bytes on macOS, 2,000 on Linux), the copy gives their number instead. `seq` is the entry's position in `audit.log` when it was written and `hmac` is its chain hash; for the newest entry they equal `count` and `hmac` in `chain_head.json`. An entry in the system log that `nokey audit list` doesn't show, and that is newer than `retention_days` and within `max_entries`, was removed from `audit.log`.

What the copy does and doesn't protect against:

- A program running as you can't delete or change what the system's logger has stored, because root owns it.
- It can write its own lines to the system log under the name `nokey`. journald records which program sent each line (`journalctl -t nokey -o verbose` shows `_EXE` and `_PID`); a plain syslog file doesn't. macOS records the name and process ID of the program.
- It can run nokey where the socket can't be reached, for example in a sandbox. nokey then still runs the command and writes `audit.log`, and prints a warning that the copy failed, which only that program sees. `nokey status` checks that the socket is reachable for you.
- If the logger is down or not reading, nokey waits at most a quarter of a second, warns, and carries on. `nokey audit clear` is the exception: it copies the clearing first and refuses to clear if that fails.
- macOS doesn't report whether an entry was stored. There, nokey can't warn about a failed copy, and `nokey status` can't check for one. After turning the setting on, run the `log show` command above once to see that copies arrive.

### Example audit output

```
Audit Entries (3):

[1] ✓ 2025-01-15 14:23:45 UTC
    Operation: exec
    Command:   claude
    Secrets:   OPENAI_API_KEY, GITHUB_TOKEN
    Auth:      pin
    User:      user@hostname (PID: 12345)

[2] ✗ 2025-01-15 14:20:12 UTC
    Flag:      approval refused
    Operation: exec:approval_denied
    Command:   python
    Secrets:   DATABASE_PASSWORD
    Auth:      none
    User:      user@hostname (PID: 12340)
    Error:     PIN authentication failed: authentication failed: incorrect PIN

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
`audit.retention_days`, `audit.copy`, `auth.session_ttl`, `auth.auto_mint_token`,
`redact_by_default` and `require_auth`. nokey ignores a looser value, warns
about it, and keeps the approved one until you approve the change in a
terminal:

```bash
nokey config approve
```

Until you approve anything, nokey treats the defaults below as approved, and
audit logging as on once it has been used. Keyring selection (`default_backend`,
`service_name`, `keyring.*`) is not covered, because the
approval itself is in the keyring that the config selects.

The `remote` block needs the same approval. If it changes, nokey refuses to read
or write secrets instead of keeping the approved version. See [Remote server](#remote-server-vault-or-openbao).

### Full configuration example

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
  # Send a copy of each entry to the system log: syslog or none.
  # See "A second copy in the system log".
  copy: none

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
  # from source and see a Keychain password prompt every launch.
  # `use_biometrics` has no effect on the login keychain, so Touch ID
  # only works with a dedicated keychain. See "macOS: dedicated
  # keychain + Touch ID" below for the one-time migration.
  #
  # Trade-offs: the dedicated keychain shows up as a separate item in
  # Keychain Access (not under "login"), does not sync via iCloud
  # Keychain, and does not auto-unlock at macOS login. Touch ID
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

### Keyring backend options
- Empty or `auto`: the system default (recommended)
- `keychain`: macOS Keychain
- `wincred`: Windows Credential Manager
- `secret-service`: freedesktop.org Secret Service (GNOME Keyring)
- `keyctl`: Linux kernel keyring (`keyutils`)
- `file`: JWE-encrypted local file, which needs a password
- `memory`: in-memory store for testing, lost when nokey exits

```bash
# Via flag
nokey --backend file set API_KEY

# Via environment variable
export NOKEY_BACKEND=file
nokey set API_KEY
```

### Remote server (Vault or OpenBao)

nokey can keep your secrets in the KV engine of a HashiCorp Vault or OpenBao
server. Release builds and plain source builds include this. A source build
with `--no-default-features` leaves it out, and refuses to read or write
secrets while `config.yaml` has a `remote` block.

```yaml
remote:
  type: vault                # vault or openbao
  address: https://vault.example.com:8200
  # ca_cert: /etc/ssl/vault-ca.pem   # the server's private CA (default: public CAs)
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

**Secrets you already have.** Approving the block does not move anything:
secrets stored before stay in the local keyring, where nokey no longer looks.
Copy them to the server with:

```bash
nokey remote push --dry-run   # lists what would be copied, sends no secret
nokey remote push             # every local secret, or name the ones you want
```

- It always asks for Touch ID, the login password or your PIN, and the prompt
  shows the server, how many secrets leave the machine and their names.
- A name that already exists on the server is skipped and listed. `--replace`
  overwrites it, and the prompt says so.
- The local copies stay. `--remove-local` removes each one, but only after the
  server has returned the same value for it.
- Only secrets are sent. Your PIN, the approvals, the audit key and the server
  credential are not secrets in this sense and never leave the local keyring.
- The audit log records the copy as `remote:push`, and a refused prompt as
  `remote:push:approval_denied`.

**Approval.** Any program running as you can edit `config.yaml`. An edited
`address` or `ca_cert` would send your credential to another server, and an
edited `mount`, `prefix` or `namespace` would swap your secrets. So nokey sends nothing unless
the whole block, defaults included, is the one recorded as approved in the local
keyring. After any change, every command that needs a secret fails until you run
`nokey config approve`. Removing an approved block counts as a change too.
Otherwise an edit could make nokey read and store secrets in the local keyring
without telling you.

The approval protects you only while nokey uses the same keyring. A program running as you can
prepare another keyring with its own approval and credential, and point nokey at
it with `NOKEY_BACKEND`, `--backend`, `service_name`, `keyring.*` or `HOME`.
nokey then talks to that program's server. Your credential is not in that
keyring and is not sent, but a secret you `set` would be.

**AWS Secrets Manager.** Not tested against AWS yet: nokey signs requests as
AWS documents (Signature Version 4) and passes AWS's published signing test
cases, but no one has run it against the real service. Build with
`--features remote-aws-sm` and name the region:

```yaml
remote:
  type: aws-sm
  region: eu-west-1
  # prefix: nokey            # secrets are named <prefix>/NAME
  # address: https://...     # default: https://secretsmanager.<region>.amazonaws.com
```

`nokey config approve` shows and records the region, address and prefix, and
any change to them is refused like a change to a Vault block. `nokey remote
login` then asks for an access key ID, its secret access key and, for a
temporary key, the session token; leave the token empty for a long-term key.
The key stays in the local keyring and nokey uses it only to sign requests to
the approved address: the secret access key itself is never sent. nokey does
not read `AWS_ACCESS_KEY_ID`, `~/.aws` or an instance role, and does not renew a
temporary key: when it expires, log in again. Set `address` for a region whose
endpoint is not under `amazonaws.com` (China, for example) or for a VPC
endpoint. The key needs the `secretsmanager` actions `GetSecretValue`,
`BatchGetSecretValue`, `ListSecrets`, `PutSecretValue`, `CreateSecret`,
`DescribeSecret` and `DeleteSecret`. `nokey delete` deletes at once, without
the recovery window.

**Address.** It must be `https://host[:port]`, without a path, a user name or a
password. For a server on this machine you can use `http` with an IP address:
`http://127.0.0.1:8200` or `http://[::1]:8200`, whichever the server listens
on. `http://localhost` is refused, because it means both addresses and another
program can listen on the one your server does not use. Even with an IP address,
any program on this machine can take the port while the server is stopped, and
nokey would then send it the credential. Use `https` to rule that out.
nokey does not follow redirects.

**Private CA.** By default the server certificate must chain to a public
certificate authority. If your server's certificate comes from a private one,
set `ca_cert` to the absolute path of a PEM file that holds that CA's
certificate, and only that one. nokey then accepts only server certificates
that chain to it, and no public CA. It does not use the system trust store.
`ca_cert` does not apply to `type: aws-sm`.

The approval covers the certificate and not the path: `nokey config approve`
shows its SHA-256 fingerprint, which you can compare with
`openssl x509 -in /etc/ssl/vault-ca.pem -noout -fingerprint -sha256` (nokey
prints it in lower case without the colons). If the file later holds another
certificate, or cannot be read, nokey contacts no server until you approve
again. A replaced CA also needs a new `nokey remote login`, like any other
change to the block.

`keychain to-dedicated`, `from-dedicated`, `migrate` and `prune-orphan` work on
the macOS keychain, not on the server.

### macOS: dedicated keychain + Touch ID (recommended, v0.5.0+)

The macOS login keychain trusts a binary by its code-signing identity.
Every `make build` produces a fresh ad-hoc-signed nokey, so the previous
access control list (ACL) entry no longer matches and macOS asks for the
login-keychain password on every access. `auth.use_biometrics: true` has no
effect here, because nokey supports Touch ID only for dedicated `.keychain-db`
files.

A dedicated keychain file fixes both problems. Each nokey process asks for
Touch ID once, and a rebuild no longer breaks the ACL.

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

The keychain commands added in v0.5.0:

| Command | What it does |
|---|---|
| `nokey keychain to-dedicated [--no-backup] [--yes]` | Copies your secrets from the login keychain to the dedicated one. Asks for the PIN, writes an encrypted backup first unless you pass `--no-backup`, and reads every secret back before it marks the migration as done. If any value conflicts, it changes nothing. |
| `nokey keychain from-dedicated [--yes]` | Moves back to the login keychain. If any value conflicts, it changes nothing. Also removes the leftover Touch ID entry. |
| `nokey keychain backup --out FILE [--password-stdin]` | Writes an encrypted snapshot of every user secret. |
| `nokey keychain restore --in FILE [--password-stdin] [--dry-run]` | Restores from a snapshot. Refuses if a stored value differs, and never overwrites one. |
| `nokey keychain prune-orphan [--dry-run]` | Removes the leftover `nokey/com.nokey.biometrics` Touch ID entry if you deleted the dedicated keychain file by hand. |

The dedicated keychain has some trade-offs. It appears outside "login" in
Keychain Access, doesn't sync through iCloud Keychain, and doesn't unlock when
you log in to macOS. Touch ID unlocks it the first time each nokey process uses
it. It locks after 5 minutes idle and on sleep. The migration leaves the
login-keychain entries in place.

Full release notes: [CHANGELOG v0.5.0](CHANGELOG.md#050---2026-05-25).

### macOS: enabling Touch ID for existing secrets (legacy `keychain migrate`)

> This is the workflow from before v0.5.0. Prefer the dedicated keychain above.
> This command makes login-keychain items trust the current binary, and the
> next `make build` undoes that.

```bash
# Preview which items would be re-created (no changes made)
nokey keychain migrate --dry-run

# Re-create all nokey keychain items so Touch ID can unlock them
nokey keychain migrate
```

`nokey` prints a one-time hint pointing at this command when it sees
login-keychain items that look unmigrated. It doesn't print the hint if
`keyring.dedicated: true` is set or you have already migrated to a dedicated
keychain.

---

## Use cases

### With AI coding assistants

#### Claude Code
```bash
# Inject one secret and redact it from the output
nokey exec --only OPENAI_API_KEY --redact -- claude "help me build an API"
```

#### Cursor
```bash
# Lists the secrets and asks before injecting them
nokey exec -- cursor .
```

#### Aider
```bash
# Only inject the Anthropic API key
nokey exec --only ANTHROPIC_API_KEY -- aider --model claude-3-opus
```

#### GitHub Copilot CLI
```bash
nokey exec --only GITHUB_TOKEN -- gh copilot suggest "optimize this"
```

### CI/CD pipelines

```bash
# Store deployment credentials
nokey set AWS_ACCESS_KEY_ID
nokey set AWS_SECRET_ACCESS_KEY
nokey set DATABASE_URL

# Run the deployment by hand
nokey exec -- ./deploy.sh

# Run it unattended, with specific secrets only
nokey exec --yes --only AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY -- ./deploy.sh
```

An unattended run also needs an approved [policy file](#policy-file) with an `approval: never` rule for the command, and no PIN. A person has to run `nokey policy approve` on that machine first, so this doesn't suit a fresh runner per job. Without a policy file, `nokey exec` asks for Touch ID, the login password or a PIN even with `--yes`.

### Development and production

```bash
# Development: exclude production secrets
nokey exec --except PROD_DATABASE_URL,PROD_AWS_KEY -- npm run dev

# Production deployment: only production secrets
nokey exec --only PROD_DATABASE_URL,PROD_AWS_KEY -- npm run deploy
```

---

## MCP server mode

Run nokey as an [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server so that AI tools can run commands with your secrets without seeing the values.

### Setup

Register nokey with Claude Code:

```bash
claude mcp add nokey -- nokey mcp serve
```

This registers it for you in the current project only. Add `--scope user` to make it available in every project, or `--scope project` to write it to the project's `.mcp.json` so everyone working in the repository gets it:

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

Other MCP clients take the same command and arguments in their own MCP configuration. Approval prompts use MCP elicitation. If the client doesn't support it, nokey denies any access that needs approval.

#### Approval prompts

In the client's prompt, **Accept** approves the request and **Decline** or Cancel denies it. After you accept, nokey shows the system authentication dialog, which asks for Touch ID or the login password. The client answers elicitation prompts, and the client may be the agent that wants the secret. An agent that starts its own `nokey mcp serve` can accept its own prompts, but it can't complete the dialog.

The dialog repeats what you are approving, because the client can't answer or hide it. It shows the command, its arguments, directory, extra environment and stdin (shortened), and a token's scope. It says **for the rest of this session** if you ticked the checkbox described below. Read it before you touch the sensor.

On Linux the dialog is a pinentry window that shows the same request and asks for your nokey PIN. It needs a graphical session, a PIN (`nokey auth setup`) and a graphical pinentry such as `pinentry-gnome3` or `pinentry-qt`, which most desktops install with GnuPG. nokey runs pinentry only from the system's own directories, without the environment of the program that started the server, and refuses the request after 2 minutes without an answer. A wrong PIN counts towards the PIN lockout. The PIN is what the agent lacks: don't type it anywhere the agent can read.

Windows, and sessions without a GUI, don't have a dialog, so nokey denies MCP access that needs approval there. Use `approval: never` rules for what may run without a prompt.

Prompts for `exec` and `exec_with_secrets` also have an optional **Don't ask again this session** checkbox. If you tick it and accept, that command may use those secrets, or fewer, for the rest of the MCP session. The session ends when the client closes or reconnects the server. A different command, or a secret you haven't approved for that command, still prompts. A remembered approval replaces only the prompt. Policy denies and `token_required` still apply, and `rename_secret` and `mint_token` always prompt.

### Available MCP tools

| Tool | Description |
|------|-------------|
| `list_secrets` | List stored secret key names (not values) |
| `rename_secret` | Rename a secret, keeping its value. Always asks the user to approve |
| `exec` | Execute a command with secrets as environment variables |
| `exec_with_secrets` | Execute a command, replacing `${{NOKEY:SECRET_NAME}}` placeholders with secrets |
| `mint_token` | Create a short-lived access lease token |
| `revoke_token` | Revoke an access lease token |
| `list_tokens` | List active access lease tokens |

nokey redacts all output from `exec` and `exec_with_secrets`, replacing secret values with `[REDACTED:KEY_NAME]`.

#### Placeholders in stdin and files

`exec_with_secrets` fills `${{NOKEY:SECRET_NAME}}` in arguments. It fills the same placeholders in two more places, each only when the call asks for it:

- **Standard input.** With `"fill_stdin": true`, placeholders in `stdin` are filled. Without it, `stdin` reaches the command as written.
- **A file.** `${{NOKEY_FILE:/absolute/path}}` in an argument stands for a filled copy of that file. nokey reads the file, fills its placeholders in memory, and puts the copy's path (`/dev/fd/N`) where the placeholder was.

```json
{ "command": "docker", "args": ["login", "-u", "me", "--password-stdin"],
  "stdin": "${{NOKEY:REGISTRY_TOKEN}}", "fill_stdin": true }

{ "command": "myapp", "args": ["--config", "${{NOKEY_FILE:/home/me/app/config.toml}}"] }
```

A secret named in stdin or in a file is treated like one named in an argument. The policy must allow it for the command, it needs the same approval, the command doesn't start if it isn't stored, and the audit log and the approval prompt list it. Its value is redacted from the output like any other.

The file on disk is never changed, and the filled copy is never written to disk. On Linux it is an in-memory file, which the command can read more than once. On macOS it is a pipe, so the command can read it only once, from start to end. Each placeholder gets its own copy, even for the same file. A few limits apply:

- The file must be a regular file of at most 1 MiB, named by an absolute path. It may hold bytes that aren't UTF-8, which pass through unchanged. One call can have up to 16 of these placeholders.
- The path works only in the command itself and in programs it starts that keep its open files. A wrapper that closes inherited files before starting the real program breaks it.
- The copy has no path on disk, but nokey is not a sandbox. As with a secret in an argument, another program running as you can read it from the command while it runs, for example through `/proc` on Linux.
- `${{NOKEY_FILE:...}}` is not supported on Windows, where the call is refused. `fill_stdin` works everywhere.
- `nokey exec` on the command line has no placeholders. It passes secrets in the environment.

`rename_secret` always prompts for approval, even when a policy rule says `approval: never` or a session token is in use. Policy rules match secret names, so renaming a secret can change which commands may read it. It refuses to overwrite an existing secret, and if the MCP client can't show approval prompts, renames are denied.

### Session tokens

With a session token, one approval covers several secret accesses:

```yaml
# ~/.config/nokey/config.yaml
auth:
  auto_mint_token: true  # Create a session token on the first MCP approval
```

This setting loosens approvals, so it applies only after `nokey config approve`.

The first time an AI tool requests a secret, you approve a session token that lasts 1 hour. Later requests use it without prompting. Rules that resolve to `approval: never` raise no prompt at all, not even the session prompt. If you decline the session token, nokey prompts for each request separately.

The `mint_token`, `revoke_token` and `list_tokens` tools manage tokens by hand. A token can have a time limit, up to 3600 seconds, and a maximum number of uses.

---

## Proxy mode

The HTTP/HTTPS proxy adds secrets to the headers of outbound requests, following rules you write. The program that sends the request never receives the secret.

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

### The proxy CA

To inject a header into an HTTPS request the proxy has to decrypt it, so it signs a certificate for the host with a local CA that the client must trust. Whoever has that CA's key can impersonate hosts to anything that trusts it, so nokey restricts the CA:

- **Name constraints.** The CA can sign only for the hosts of your proxy rules (`*.example.com` becomes "any subdomain of example.com"), and only server certificates. A rule host with no fixed domain to limit to, such as `*` or `api.*`, is refused.
- **Key in the keyring.** Only the certificate is on disk, in `~/.config/nokey/ca/ca-cert.pem`.
- **90 days.** nokey makes a new CA before the old one expires, and when a rule names a host the current one doesn't cover. It says so on stderr when it does.

Trust the CA per process, through the environment of the commands that use the proxy (`nokey proxy trust-ca` prints the variables, and `nokey exec --isolate` sets them itself). The certificate path stays the same when the CA is replaced, so these keep working. Adding the CA to the system trust store is not recommended: every program on the machine would accept it, and you would have to swap it by hand after each replacement. `nokey proxy trust-ca --system` prints those commands if you need them.

Upgrading from 0.10.1 or earlier: the old CA could sign for any host, was valid for ten years and kept its key in `~/.config/nokey/ca/ca-key.pem`. The first `nokey proxy start`, `nokey proxy init-ca` or `nokey exec --isolate` replaces it and deletes that file. If you added the old certificate to a system trust store, remove it there (it is named "nokey local proxy CA"): any program that ran as you could have copied its key.

### Proxy rules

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

    - hosts: ["api.example.com"]
      headers:
        Authorization: "Bearer $EXAMPLE_TOKEN"
      methods: [GET]                     # optional: default every method
      paths: ["/v1/models/**", "/v1/repos/*/issues"]  # optional: default every path
```

Headers are injected only into HTTPS requests, which the proxy decrypts with its local CA, and only on port 443 unless the rule lists `ports`. HTTPS to a host with no rule is passed through undecrypted, so the client sees the host's real certificate. A plain `http://` request to a host that has a rule is refused rather than sent without its header, because a secret sent over plain HTTP can be read by anyone on the path. The proxy ignores `HTTP(S)_PROXY` in its own environment and connects to the host directly, so injected headers go only to the host the rule names.

Use injection rules with upstream endpoints you trust with the credential. The proxy requests identity encoding and checks response headers, trailers, and streamed body bytes for exact matches of the injected secret values. It rejects encoded responses and closes the response stream if it finds a match in the body or trailers. An upstream can still return a transformed or partial credential.

`methods` and `paths` limit a rule to part of a host's API, so a read-only rule can't be used to delete or to reach another endpoint. A rule that sets neither covers every request, as before. In `paths`, `*` matches within one path segment and a final `/**` matches that path and everything below it. Paths are case-sensitive and the query string is ignored. A request to the host that no rule allows gets `403` from the proxy and is not sent, not even without the header, and the audit log records it as `proxy:https:blocked` with the method and path.

A limited rule also refuses requests the server might read differently from the proxy: paths with `.`, `..` or empty segments (`//`), an encoded slash or percent sign (`%2F`, `%25`), a backslash or malformed encoding, and requests with a method override header such as `X-HTTP-Method-Override`. The proxy can't see a method or path override inside the query string or body, so check that the API has none before relying on a limit. Versions before these keys existed ignore them and inject for every request to the host.

Proxy rules never prompt. `approval: always` is rejected when the policy loads, both on the `proxy:` section and on its rules, and the top-level `approval` setting does not apply to proxy rules. Blocked and forwarded requests are recorded in the audit log.

### Changing rules and secrets while the proxy runs

`nokey proxy start` keeps running when you change its rules or secrets:

- **Rules.** Edit `policies.yaml` and run `nokey policy approve`. The proxy notices within a few seconds, prints `Reloaded policies.yaml`, and uses the new rules for every later request, also on connections that are already open. No connection is closed. A rule you removed stops injecting at once.
- **Secrets.** The proxy reads the secrets its rules name again every minute, and whenever it reloads the rules, so a value changed with `nokey set` is picked up without a restart. A secret you deleted is dropped, and requests that need it get `502` instead of the old value.

The proxy never applies a `policies.yaml` that is not approved or can't be read. It keeps the last approved rules, prints a warning and records `proxy:reload:blocked` in the audit log, where it is flagged like a blocked request. The same happens when the keyring can't be read.

While the macOS keychain is locked, for example after the Mac slept, the proxy doesn't ask you to unlock it. It warns once and keeps the rules and secrets it has, so a secret you delete or change in that time stays in use until the keychain is unlocked. It then catches up within a few seconds. To stop using a secret at once, stop the proxy.

Approving the policy already asks for Touch ID, the login password or your PIN, so the proxy does not ask again when a reload adds a secret.

If the new rules name a host the proxy CA can't sign for, nokey makes a new CA, as it does at startup. Programs that are already running keep the old certificate and fail the TLS handshake until you restart them.

`nokey exec --isolate` reads the rules once, for the one command it runs.

### Using the proxy

Each run of the proxy has its own password, and clients without it get `407 Proxy Authentication Required`. Any local process can reach a loopback port, but only the ones you give the URL to can use the proxy.

```bash
# Set environment variables (printed by `proxy start`, password included)
export http_proxy=http://nokey:<password>@127.0.0.1:<port>
export https_proxy=http://nokey:<password>@127.0.0.1:<port>

# Now any HTTP client routes through the proxy
curl https://api.openai.com/v1/models  # The proxy adds the Authorization header
```

### Egress isolation

Route a command's HTTP(S) traffic through a proxy that refuses hosts without a proxy rule:

```bash
nokey exec --isolate -- python script.py
```

This starts a local proxy that rejects connections to any host not covered by a proxy rule, and points the command at it via the `http_proxy`/`https_proxy`/`all_proxy` environment variables (and their uppercase forms). It is not a sandbox. It doesn't block clients that ignore those variables or open raw sockets. Blocked and forwarded requests are recorded in the audit log, as with `nokey proxy start`.

---

## Agents that work unattended

On Linux, you can let an agent use secrets with nobody at the keyboard. You approve it once. After that it proves who it is on every connection, and a broker adds the secret to its HTTPS requests. The agent never receives the secret.

This works for an agent that is kept apart from you, in a container or in a Linux account of its own. An agent that runs as you can't have an identity, because nothing would tell it apart from your other programs.

### Set up an agent in a container

You need a PIN (`nokey auth setup`) and `audit.enabled: true` in `config.yaml`.

```bash
# 1. In the container: make the agent's key, on a volume only it can read.
#    This prints the key's thumbprint.
nokey agent keygen /keys/agent.pem

# 2. On your machine: say what the agent may do, and approve it
nokey agent enroll builder \
  --key "ES256:<thumbprint>" \
  --host api.github.com \
  --header 'Authorization: Bearer $GITHUB_TOKEN' \
  --method GET --method POST --path /repos/acme/app/ \
  --days 30

# 3. On your machine: start the broker. It asks for your PIN and runs until
#    you stop it, for at most 7 days.
nokey broker

# 4. Start the container with the directory that 'enroll' printed
docker run -v ~/.config/nokey/agents/builder:/run/nokey:ro -v builder-key:/keys myimage \
  nokey agent proxy --key /keys/agent.pem -- my-agent
```

`nokey agent proxy` sets the proxy and CA variables that curl, Git, Node, Python and Go read, and runs the command with them.

The container must not be privileged, share the host's process, network or user session, or mount your home directory, the container engine's socket or the session bus. What runs in it could then act as you. nokey can't check this.

### Set up an agent with its own account

Use `--unix-user <account>` in place of `--key`. `enroll` prints a command that makes the agent's directory, which an administrator runs once. The agent needs no key, because the kernel tells the broker which account connected:

```bash
nokey agent proxy --dir /var/lib/nokey/agents/builder -- my-agent
```

### What `enroll` writes

`enroll` adds this to `policies.yaml`. You can also write it yourself and run `nokey policy approve`.

```yaml
agents:
  - id: builder
    sponsor: alice              # Who answers for the agent
    attest:
      key: { alg: ES256, jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" }
    expires: 2027-02-01         # 00:00 UTC, at most 90 days after approval
    use:
      - host: api.github.com    # One host, no wildcards
        headers: { Authorization: "Bearer $GITHUB_TOKEN" }
        methods: [GET, POST]    # Leave out for any
        paths: ["/repos/acme/app/"]   # Leave out for any; one that ends in / allows all below it
    limits:
      requests_per_hour: 120
```

An agent gets only what its own entry grants. `rules` and `proxy.rules` never apply to it. The broker refuses every other host, requests from a web page (`browser: true` allows them), hosts on a private network (`private_address: true` allows them), and secrets that are shorter than 16 bytes or begin or end with a space.

### Stop an agent

```bash
nokey agent list                # Who is enrolled, until when, last use
nokey agent revoke builder      # Denied within about 2 seconds
nokey agent unrevoke builder    # Shows what it may do, then asks
nokey audit list --agent builder
```

To end the access for certain, change the secret at the service that issued it.

If you change `policies.yaml`, or a secret an agent uses, the broker stops serving the agents concerned until you restart it. A secret changed with another tool than nokey is not noticed.

### What this does and doesn't protect

- **Any program running as you can use what an agent was granted**, for as long as the enrolment lasts.
- **The agent can do whatever the credential allows** at the granted host, within the methods and paths. If the service lets it create a new credential, it can. Use a credential with few rights.
- nokey removes the secret from answers, but a service that returns it in some other encoding gets it through. See [Encoding bypass of redaction](#encoding-bypass-of-redaction).
- Each request is in the agent's log before the secret is added to it. If it can't be logged, it is refused.

The [design](docs/design/agent-identity.md) has the details, and the [plan](docs/design/agent-identity-plan.md) compares it with Microsoft Agent 365, SPIFFE and others.

---

## Policy file

`~/.config/nokey/policies.yaml` says which commands can use which secrets, which accesses need approval, and which headers the proxy adds.

> **No policy file.** If `policies.yaml` is absent, no command is denied
> outright, but every secret access needs your approval, in the MCP server and
> in `nokey exec`. Deny rules and `approval: never` need a policy file. Run
> `nokey init` to create a starter policy.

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

### Full reference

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

A command pattern without a `/` matches a command given by bare name (`gh`), which runs from the `PATH` of the process running nokey. A pattern with a `/` matches a command given as a path (`/opt/homebrew/bin/gh`, or `/opt/homebrew/bin/*`). nokey never reduces a path to its last element, because a program at `/tmp/x/gh` is not your `gh`. `*` alone matches any command. Secrets and commands support glob patterns (`*`, `?`). nokey checks rules from the top and uses the first match. If no rule matches, access is denied.

A rule without `approval` takes the top-level `approval`. If that is omitted too, the rule prompts, as if it said `approval: always`. Only an explicit `approval: never` skips the prompt. Proxy rules are the exception and never prompt.

A directory on that `PATH` that other programs can write to, such as `~/.local/bin`, still lets them put a program under a trusted bare name. For sensitive secrets, prefer rules with absolute paths.

### Rules for some arguments or directories

A rule can be limited to the arguments a command starts with, the directory it runs in, or both. This allows `gh pr list` and `gh pr view` in one repository without allowing every `gh` subcommand everywhere:

```yaml
rules:
  - commands: ["gh"]
    args: [["pr", "list"], ["pr", "view"]]
    dirs: ["/Users/me/src/myrepo"]
    secrets: ["GITHUB_TOKEN"]
    approval: never
```

A rule without `args` allows any arguments, and a rule without `dirs` allows any directory, so existing rules mean what they did. To narrow a rule, both keys need at least one entry: an empty `args:` or `dirs:` is an error, not "anything".

**`args`** is a list of argument lists. The rule matches when the command's arguments start with one of them, argument by argument and letter for letter. There are no patterns, and arguments are never joined into one string or split, so `["pr", "list"]` matches `gh pr list` and `gh pr list --limit 5`, and does not match `gh pr merge`, `gh pr`, `gh "pr list"`, `gh -R owner/repo pr list` or `gh -- pr list`. In `exec_with_secrets`, a `${{NOKEY:NAME}}` placeholder is matched as that text, not as the secret's value.

`args` fixes how the arguments start and nothing else. It does not limit:

- What follows. `gh pr list --web` and `gh pr list -R other/repo` match too, and for some commands a later option changes what the command does (`--exec`, `--output`, `-c key=value`). Check which options a subcommand takes before trusting a rule for it.
- Other spellings of the same thing. `["-l", "-a"]` does not match `-la`, and `["--repo", "x"]` does not match `--repo=x`. These are refused, so list each spelling you want to allow.
- What the command reads besides its arguments: environment variables (an MCP client can set them with `env`), config files and aliases. For `git`, a config file or the `GIT_PAGER` variable can make `git log` run another program.

So treat `args` as a way to stop an agent from wandering into other subcommands, not as a sandbox. Where it matters that a token can only read pull requests, also give it only that permission.

**`dirs`** is a list of absolute paths, without patterns or `~`. The rule matches when the command runs in one of them or anywhere beneath it. nokey compares real paths, after following symlinks and `..` on both sides, so a symlink inside `myrepo` that points elsewhere is not inside `myrepo`, and `myrepo2` is not either. The directory checked is the one the command starts in: the `cwd` an MCP client passes, otherwise the directory of the MCP server or of `nokey exec` itself. If that directory or the rule's directory doesn't exist or can't be read, the rule doesn't match. As with commands on the `PATH`, this can't hold against a program that can already rename or replace those directories.

A command that a rule covers except for its arguments or directory is denied like any other, and recorded as `exec:policy_deny`, `mcp:exec:policy_deny` or `mcp:exec_with_secrets:policy_deny`, so `nokey audit list --flagged` shows it. Rules are still checked from the top, so put a narrow rule above a broader one for the same command. Session tokens and approvals you chose to remember are per command and secret, whatever the arguments or directory.

`args` and `dirs` are part of `policies.yaml`, so adding, widening or removing them takes effect only after `nokey policy approve`. Versions before this one ignore both keys and would apply such a rule to every argument and directory, so don't go back to one with these rules in place.

Secrets can't be named after environment variables that change which code a command runs or where it connects (`PATH`, `BASH_ENV`, `LD_*`, `DYLD_*`, `NODE_OPTIONS`, `PYTHON*`, `HTTPS_PROXY`, `SSL_CERT_FILE` and similar), because `exec` injects secrets as environment variables. Credential names such as `CARGO_REGISTRY_TOKEN` are allowed. A secret already stored under a reserved name is not injected. Rename it with `nokey rename`.

---

## Diagnostic commands

### `nokey status`

Checks the PIN, keyring, config, policy and stored secrets, and lists each
problem with a hint for fixing it. `status` exits 0 unless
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
  Refused requests:    2 in the last 7 days (see 'nokey audit list --flagged --since 7d')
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

Checks the config and policy files, including for unknown YAML keys, and changes nothing:

```bash
$ nokey config validate
config.yaml: OK
policies.yaml: OK
```

Exits with code 1 if either file is invalid. With `--json`, both files are
always checked and reported as `{"config": {...}, "policy": {...}}`, each with
`path`, `found`, `valid` and `error`.

---

## Threat model

### What nokey protects against

#### Accidental exposure in AI assistant context windows
- You never paste a secret into a conversation.
- The assistant refers to a secret by name, such as `OPENAI_API_KEY`. A command that receives the secret can still print it, so use `--redact` or the MCP server, which always redacts.

#### Accidental git commits
- Secrets are in the OS keyring, outside your repository, so there is no `.env` file to commit.

#### Command history exposure
- You type a secret into a prompt that doesn't echo, not on the command line.

#### Unauthorized automated access
- With a PIN set, `nokey exec` reads no secrets until a person enters it at an interactive terminal. The entry stays valid for `auth.session_ttl`, 15 minutes by default.
- Without a `policies.yaml`, every secret access needs your approval.

#### Unaudited secret access
- With audit logging on, each entry records the time, user, command and secret names.

#### Log file leakage
- With `--redact`, secret values in the output become `[REDACTED:KEY_NAME]`.

### What nokey does not protect against

#### Determined exfiltration by malicious code
- If you run malicious code with `nokey exec` and approve it, that code can read the injected secrets and send them anywhere.
- `nokey` is not a sandbox.
- Run only code you trust, and use `--only` to limit what it receives.

#### Memory dumps and debugging
- Secrets are in process memory while the subprocess runs, so debuggers and memory dump tools can read them.

#### Encoding bypass of redaction
- Redaction matches each secret's exact value and a fixed set of transforms: reversed, base64 (standard and URL alphabets, padded or not, and embedded in a longer base64 value for secrets of 8 bytes or more), URL, JSON and HTML escaping, and hex
- The MCP server redacts every secret value it has read during the session, not only the current call's, and refuses to inject values under 4 bytes, which can't be redacted reliably
- Anything else gets through: other encodings, compression, encryption, a value split across lines or printed a character at a time
- A command that can read a secret can reveal it, so don't rely on redaction alone. Prefer `exec_with_secrets`, which keeps secrets out of the environment, and proxy mode, which sends credentials to the configured upstream as headers

#### OS-level attacks
- If your OS account is compromised, attackers can read the keyring.
- nokey refuses to change or delete its own `__nokey_` entries (such as the
  PIN hash) except through `nokey auth`, but a process running as you may
  can still delete them with the OS's own tools: on macOS,
  `security delete-generic-password` deletes an item from the unlocked
  dedicated keychain without a prompt. Deleting the policy approval
  and `policies.yaml` leaves no policy, and with no policy every secret
  access asks for Touch ID, the login password or a fresh PIN, so this
  adds prompts rather than removing them. Deleting the PIN hash does
  remove the PIN from `approval: never` rules on the CLI.

### Security best practices

1. **Set a PIN.** An AI assistant can't enter it.
   ```bash
   nokey auth setup
   ```

2. **Inject only the secrets a command needs.**
   ```bash
   nokey exec --only NEEDED_KEY -- command
   ```

3. **Turn on audit logging, and check the log for access you don't recognize.**
   ```yaml
   # ~/.config/nokey/config.yaml
   audit:
     enabled: true
   ```
   ```bash
   nokey audit list --since 7d
   ```

4. **Run only code you trust.** Treat `nokey exec` like `sudo`, and review code before you give it secrets.

5. **Rotate API keys and tokens on a schedule.** Storing a key in `nokey` doesn't replace rotating it.

6. **Use `--redact` when output goes to a log or an AI assistant.** It catches accidental prints, not deliberate ones.

---

## Comparison to alternatives

### vs. `.env` files

| | nokey | .env files |
|---------|-------|------------|
| Encrypted in the OS keyring | Yes | No |
| No secret files to commit by accident | Yes | No |
| Values kept out of AI context | Yes | No |
| PIN authentication | Yes | No |
| Audit logging | Yes | No |
| Choose secrets per command | Yes | No |

### vs. `direnv`

`direnv` loads environment variables from `.envrc` files when you `cd` into a directory.

- The files are plaintext and can be committed.
- Secrets stay in your shell's environment while you are in the directory.
- It has no OS keyring integration, authentication or audit logging.

Use `direnv` for configuration that isn't secret, and `nokey` for credentials.

### vs. 1Password CLI (`op`)

- 1Password has cloud sync, team sharing and audit logging.
- It requires a paid subscription and an account in 1Password's cloud.

Use 1Password if you need team sharing or cloud sync. Use `nokey` if you want secrets kept on your own machine without an account. You can also pipe a secret from `op` into `nokey set --stdin`.

### vs. HashiCorp Vault

- Vault has dynamic secrets, leasing, revocation and audit logging.
- It requires a server that someone runs and maintains.

Use Vault for production infrastructure, and `nokey` for one developer's machine. `nokey` can also [keep its secrets in Vault](#remote-server-vault-or-openbao).

---

## How it works

### 1. Secret storage

- macOS: Keychain, through `Security.framework` and `LocalAuthentication`
- Windows: Credential Manager, through `windows-sys`
- Linux: freedesktop.org Secret Service (such as GNOME Keyring) through `oo7` and `zbus`, or the kernel keyring through `linux-keyutils`
- Any platform: the `file` backend, a JWE-encrypted directory (`~/.config/nokey/keyring`) with a password

### 2. Authentication

1. `nokey auth setup` hashes the PIN with Argon2id and a random salt.
2. It stores the hash in the OS keyring under `__nokey_pin_hash__`.
3. When a command needs secrets, nokey asks for the PIN on an interactive terminal, unless you entered it within `auth.session_ttl`.
4. It hashes what you type and compares the hashes in constant time.

nokey no longer accepts SHA-256 PIN hashes from old versions. Run `nokey auth change` to upgrade one.

### 3. Secret injection

When you run `nokey exec`, nokey:

1. Selects secrets by `--only` or `--except`.
2. Asks for the PIN, if one is required, and reads the selected secrets from the keyring.
3. Checks `policies.yaml`, and asks for approval if a rule requires it or there is no policy file.
4. Shows the confirmation prompt, unless you passed `--yes`.
5. Starts the command with the secrets in its environment.
6. Forwards input, output and signals such as Ctrl+C.
7. Records an audit entry, if audit logging is on.
8. Exits with the command's exit code.

### 4. Audit logging

When audit logging is on, for each entry nokey:

1. Loads the audit encryption key from the keyring, creating it on first use.
2. Compacts the log if it has reached twice `max_entries`, applying `max_entries` and `retention_days`.
3. Encrypts the entry with NaCl secretbox and chains it to the previous entry with an HMAC.
4. Appends it to `audit.log` in the nokey config directory.
5. Updates `chain_head.json`, which it uses to detect a truncated log.

### 5. Output redaction (with `--redact`)

1. nokey runs the command in a pseudo-terminal (PTY), or with pipes on Windows.
2. It replaces secret values, and the encodings listed under [Encoding bypass of redaction](#encoding-bypass-of-redaction), with `[REDACTED:KEY_NAME]`.
3. It streams the result to your terminal.

---

## Security architecture diagram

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
│  │ Authentication                              │ │
│  │  • PIN, if set (interactive terminal only)  │ │
│  │  • Policy check and approval                │ │
│  └─────────────────────────────────────────────┘ │
└───────────┬───────────────────────────────────────┘
            │
            │ 2. Retrieve secrets (after auth)
            ▼
┌───────────────────────────────────────────────────┐
│          OS Keyring (Encrypted)                   │
│  • Secrets stored encrypted                      │
│  • Protected by OS security (Touch ID, password) │
│  • Holds the audit log encryption key            │
└───────────┬───────────────────────────────────────┘
            │
            │ 3. Inject secrets as env vars
            ▼
┌───────────────────────────────────────────────────┐
│          Subprocess (command)                     │
│  • Has access to secrets via environment         │
│  • Output optionally redacted                    │
│  • Use recorded in audit.log (if enabled)        │
└───────────────────────────────────────────────────┘
```

The subprocess can read every secret injected into it. This is by design.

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

### Project structure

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
│   ├── nokey-agent/            # Broker for enrolled agents, and its client (Linux)
│   ├── nokey-mcp/              # Model Context Protocol server, tools, approval gating
│   ├── nokey-update/           # Self-update archive download, checksum verify, swap
│   └── nokey-cli/              # CLI binary entry point and clap subcommands
├── testdata/                   # Golden compatibility fixtures
├── README.md
└── LICENSE
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, code style and pull request guidelines.

### Areas for contribution

- More audit export formats
- Integration examples with other tools
- Documentation
- Bug fixes and performance

---

## License

MIT. See [LICENSE](LICENSE).

---

## Security

Email security vulnerabilities to security@nokey.ai. Don't report them in the issue tracker.

---

## Credits

Built with:

- [clap](https://crates.io/crates/clap): CLI framework and shell completions
- [oo7](https://crates.io/crates/oo7) / [linux-keyutils](https://crates.io/crates/linux-keyutils) / [windows-sys](https://crates.io/crates/windows-sys): Cross-platform OS keyring access
- [rmcp](https://crates.io/crates/rmcp): Model Context Protocol server
- [portable-pty](https://crates.io/crates/portable-pty): PTY interface for output redaction
- [rustls](https://crates.io/crates/rustls) / [argon2](https://crates.io/crates/argon2) / [crypto_secretbox](https://crates.io/crates/crypto_secretbox): TLS, PIN hashing, and NaCl secretbox encryption

---

## FAQ

### Do I need to set up PIN authentication?

No, but we recommend it if you use AI coding assistants. Without a PIN, an `approval: never` rule lets any program that can run `nokey` use the secrets it covers.

### Can AI assistants bypass the PIN?

An assistant that runs `nokey exec` stops at the PIN prompt, because nokey reads the PIN only from an interactive terminal. There are two limits:

- After you enter the PIN, `nokey exec` doesn't ask again until `auth.session_ttl` passes, 15 minutes by default. An assistant can run commands in that time.
- A program running as you can delete the PIN hash with the OS's own tools. See [OS-level attacks](#os-level-attacks) for what that does.

### What happens if I forget my PIN?

nokey can't recover it. Delete the `__nokey_pin_hash__` entry from your keyring with the OS's own tools, then set a new PIN with `nokey auth setup`. Your secrets stay in the keyring.

### Does audit logging affect performance?

Each command reads the encryption key from the keyring and appends one entry to a local file. nokey makes no network calls for it.

### Can I use nokey in CI/CD?

Yes, on a machine you set up in advance, and without a PIN, because a PIN needs a person at a terminal. Use `--yes --only`, and approve a policy with an `approval: never` rule for the command. See [CI/CD pipelines](#cicd-pipelines). For production, use your CI/CD system's own secret store.

### How do audit logs stay private?

nokey encrypts each entry with NaCl secretbox before writing it to `audit.log`. The encryption key is in your OS keyring, so the file alone can't be read.

### Can I use nokey with Docker?

Yes, if you pass each variable to the container by name:

```bash
# The container receives API_KEY
nokey exec -- docker run -e API_KEY myimage

# The container receives no secrets
nokey exec -- docker run myimage
```
