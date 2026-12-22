# Agent identity: unattended access without weakening the human gate

Status: proposal, revision 5, not implemented. Written against `main` at
`c5ef4af` (v0.12.1) and checked against v0.13.0 for the keychain unlock
change in #123. Revisions 1 to 4 were each audited from an attacker's
view in `agent-identity-audit.md`. After the fourth audit the maintainer
narrowed the threat model (section 2). This revision is rewritten around
that decision and is shorter than revision 4 because of it. The table at
the end of section 14 maps every audit finding to where it now stands.
A fifth audit, in the same file, found further problems in this
revision that are not addressed here; three need testing on a Mac.

## 1. Summary

Today nokey has two kinds of caller: the person at the machine, and "any
program running as that person", which is trusted with nothing. Every
access not covered by an `approval: never` rule needs Touch ID, the login
password or a fresh PIN. An agent therefore cannot work unattended, and
when it does work through an `approval: never` rule it is anonymous.

This proposal adds an **agent principal**:

1. A human approves the agent **once**, at enrolment, through a hardened
   version of the existing approval. The approval names the agent, how it
   proves who it is, which secrets it may use, where, and until when.
2. After that the agent proves its identity on every connection and is
   served with no prompt.
3. Agents hold no long-lived nokey credential.
4. Every access is recorded under the agent's identity before it happens.

What this does **not** do, stated first because earlier revisions
overstated it:

- **It does not protect an agent's grants from other programs running as
  you.** Enrolling an agent gives everything that agent may use to every
  process running under your account on that machine, unattended, for as
  long as the enrolment lasts and possibly after. On macOS that is more
  than those processes have today, when no secret can be read without
  Touch ID.
- **Revoking an agent in nokey is not the end of its access.** It stops
  the agent and other sandboxes at once. It does not stop a process
  running as you, and it does not undo anything the agent did. The real
  revocation is rotating the secret at the service that issued it.
- **It does not contain a credential.** Identity bounds who can ask;
  scope bounds what a misdirected agent can do. With the credential
  injected, the agent can do whatever the credential allows at the
  permitted host, including creating new credentials if the service
  offers that. Method limits, path limits and response redaction narrow
  this on a best-effort basis.

## 2. Threat model

| Attacker | Defended? |
|---|---|
| **The enrolled agent**, misdirected or malicious, inside its sandbox | Yes, within its grants. It gets what it was granted and nothing else. |
| **Another sandbox or another local account** | Yes. It cannot act as the agent or reach its endpoint. |
| **A process running as you on the broker's machine** | **No, with one exception.** It can read nokey's files, copy and restore the keychain file, run any past nokey release, and enter a sandbox you started. It is treated as you for everything an agent was ever granted. |
| **A network attacker** | Yes, by TLS to the granted host and to the secret backend. |

The exception is **forging a new approval**. A process running as you
must not be able to enrol an agent or approve a policy without the
presence check, because that would remove the human gate from every
secret, agents or no agents. Section 6 is about holding that line, and it
concerns today's product as much as this proposal.

Why the line is drawn here. On Linux Secret Service, `keyctl` and Windows
Credential Manager, a same-user process can already read every secret
without nokey. On macOS it cannot, but the fourth audit showed that state
the broker keeps cannot be defended from it either: the dedicated
keychain is a file that user owns, and an old copy put back passes every
check (finding Q1). Four revisions tried to make revocation hold against
this attacker and each attempt added machinery that the next audit broke.

Two consequences shape everything else:

1. **A same-user agent gets no identity.** Not offered. It keeps today's
   behaviour.
2. **The component that decides must be outside the agent's reach**:
   across an OS boundary (brokered profile), or in a remote store that
   verifies the agent itself (federated profile).

## 3. Standards this follows

| Concern | Standard | How it is applied |
|---|---|---|
| Workload identity with no bootstrap secret | SPIFFE and SPIRE's workload attestation model | Identity is attested by a key the workload generated or by the platform, never by a shared secret issued by nokey. |
| Federated identity tokens | OpenID Connect Discovery 1.0, RFC 7517, RFC 7523 | Profile B presents the platform's OIDC token to the secret backend, which verifies it. nokey does not verify JWTs. |
| Token handling | RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP) | nokey refuses to forward a token with no `exp` or a lifetime over 1 hour, and sends it only to the backend named for that invocation. |
| Key identity | RFC 7638 (JWK thumbprint) | An enrolled key is recorded by thumbprint only. |
| Architecture | NIST SP 800-207 and 800-207A | Per-request decision at an enforcement point outside the workload; no trust from network location. |
| Non-human identity hygiene | OWASP Non-Human Identities Top 10 (2025) | No long-lived secrets, least privilege, mandatory expiry, one identity per agent. |
| Agent risk | OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency | Scope, not identity, is the control for a misdirected agent. |

The MCP authorization specification covers HTTP transports and does not
apply to `nokey mcp serve` over stdio. The IETF WIMSE and agent-delegation
drafts are not final and should be re-read before this ships.

## 4. Two deployment profiles

### Profile A: brokered

```
 OS boundary (separate account, or a Linux container)
 ┌──────────────────────────────┐       ┌────────────────────────────────┐
 │ agent and its tools          │       │ nokey broker                   │
 │   HTTPS_PROXY=127.0.0.1:…    │  UDS  │  authenticate connection       │
 │ nokey shim ──────────────────┼───────┼▶ policy ▶ audit ▶ inject header │
 │                              │       │  secrets and CA keys in memory │
 └──────────────────────────────┘       └────────────────────────────────┘
```

**The broker**

- `nokey broker` terminates the agent's TLS, applies policy and injects
  headers. It listens on Unix domain sockets only.
- **Starting it needs a human**, through `confirm_human`, as `proxy start`
  does today. The dialog shows when the policy was last approved and how
  many agents it enrols, which is the one cheap sign that an old state has
  been put back. There is no start-at-login service in the first release.
- **It touches the keychain only at start.** With the human present, it
  reads the approval record, the secrets named in agent grants, the CA
  keys and the audit key, and holds them in zeroizing memory in a process
  marked non-dumpable. After that it never reads the keychain again.
  This is deliberate: the macOS dedicated keychain locks on sleep and
  after 5 idle minutes, and a read on a locked keychain raises a Touch ID
  prompt (v0.13.0, #123). A broker that read per request would let an
  agent put a prompt on the screen whenever it liked, and would stall
  every agent on it. The MCP server already keeps the secrets it has read
  for its lifetime.
- **It works from a snapshot.** The policy is the one approved when the
  broker started. If `policies.yaml` no longer hashes to that approval,
  every agent is denied until a human restarts the broker. A changed
  secret is likewise picked up at the next start.
- **It is not a way onto the network.** For an agent it forwards only to
  the literal hosts in that agent's grants, on port 443 unless the grant
  names another, and refuses everything else. The existing proxy forwards
  unmatched hosts unless `block_unmatched` is set; for agents blocking is
  not optional. A granted name whose connected address is loopback,
  link-local or private is refused unless the grant says
  `private_address: true`, which the approval summary shows.
- **No upgraded or long-lived streams.** WebSocket and other upgrades are
  refused. A response is cut after 5 minutes.
- **Limits before authentication.** A bounded number of connections and a
  short deadline to authenticate.

**One endpoint per agent**

Each enrolled agent has its own directory holding its socket and its CA
certificate. Each has **its own CA**, constrained to that agent's hosts;
today one CA covers all proxy rules and is replaced when a new host is not
covered (`crates/nokey-proxy/src/ca.rs`), which shared would break every
sandbox whenever one agent changed.

| Sandbox | How it reaches its directory | Supported in the first release |
|---|---|---|
| Linux container you start | The directory, under the broker's config directory, is bind-mounted read-only into that one container. | Yes |
| Separate local account, Linux or macOS | A directory whose ancestors are owned by root or the broker and writable by no one else, with an ACL (`setfacl`, or `chmod +a` on macOS) giving that one account search and read on the directory and write on the socket. The broker checks this at start and refuses otherwise. | Yes |
| Container in a Linux VM on macOS (Docker Desktop, Lima) | A host Unix socket cannot be connected to from the guest; the forwarder creates the guest socket where these rules no longer hold. | **No.** Needs its own design. |

**The shim**

`nokey agent proxy` runs inside the sandbox. It listens on the sandbox's
loopback, authenticates to the broker, and relays bytes. It makes no
decision. It exists because the current proxy accepts loopback TCP only
and ordinary HTTP clients cannot use a proxy over a Unix socket.

- It **generates its own credential at each start**, keeps it in the
  agent account's private runtime directory, and requires it on every
  connection, as the existing proxy requires its per-start credential.
  Loopback carries no caller identity, so without this any other local
  account sharing the network namespace could use the shim.
- Clients get the credential in the proxy URL. Passed in an environment
  variable it is private to the account; passed on a command line it is
  visible to other accounts. The shim's start-up output says so.

**The principal is the sandbox.** Anything inside it that can reach the
shim acts as the agent. One sandbox, one agent.

### Profile B: federated

```
 ┌──────────────────────────────┐        ┌──────────────────────────────┐
 │ CI job or pod                │        │ Vault / OpenBao / AWS        │
 │  platform OIDC token         │        │  verifies the token,         │
 │  nokey exec ── login ────────┼───────▶│  applies its own policy,     │
 │        ◀── short session ────┼────────│  records its own audit       │
 └──────────────────────────────┘        └──────────────────────────────┘
```

- **The backend is the only control.** A human configures its trust
  policy out of band. nokey is a convenient client.
- **The identity is the whole job or pod.** Every step, action and
  dependency in it can obtain the same token.
- **Every grant is a read.** The agent can fetch the platform token
  itself and call the backend directly, so nokey's proxy, redaction and
  audit contain nothing here. Use the backend's audit log.
- **There is no way to keep values from an agent in CI in the first
  release.** The broker needs a human to start it and a local keyring.

Rules for nokey's part:

- **The backend address, role and token source are chosen per invocation
  with flags, never from `config.yaml`**, for example
  `nokey exec --federated vault --addr … --role … --token-from github-actions`.
  A process that can edit the human's config therefore cannot redirect
  the human's own commands to another server. The token itself comes from
  the platform, which for GitHub Actions means environment variables, and
  the HTTP client honours the usual proxy variables. Separately, the
  config floor (`crates/nokey-core/src/floor.rs`) gains the backend
  selection for the non-federated remote providers.
- **The human gate does not apply to a federated invocation**, and only
  to it. Such an invocation never opens the local keyring. The gate would
  add nothing: whoever holds the token can call the backend directly.
- **Token hygiene.** nokey refuses a token with no `exp` or with
  `exp - iat` over 1 hour plus 60 seconds of skew, and says why.
- **Transport.** The backend address must be `https`. Redirects are never
  followed, as the existing remote client already ensures.
- **The local policy file is not consulted.** The backend's policy is the
  policy.

## 5. Proving identity (Profile A)

| Method | What is verified | For |
|---|---|---|
| `unix` | The kernel-reported peer UID on the agent's socket, on every connection. | A real, separate local account connecting directly. |
| `key` | A signature by the enrolled Ed25519 or P-256 key over a fresh broker nonce, at the start of each connection. | A Linux container. |

Both keep out other sandboxes and other local accounts. Neither keeps out
a process running as you (section 2).

Broker-side verification of OIDC tokens is not offered. The broker never
listens on TCP, so few workloads could present one, and it would put HTTP
fetching and JWT parsing of attacker-supplied input into the process that
holds the secrets.

**`key`**
- Generated by `nokey agent keygen` inside the sandbox. The human enrols
  the RFC 7638 thumbprint. There is no trust on first use.
- The signed message is a fixed context string (`nokey-agent-auth-v1`),
  the nonce, the broker's install ID and a timestamp. Nonces are single
  use. Authentication covers that connection only and lapses after 10
  minutes. Nothing is issued that could be copied and replayed.
- The proof is not bound to the channel. With one socket per agent
  mounted read-only into one container, the only parties able to stand in
  the middle are inside that sandbox or running as you.

**`unix`**
- Refused if the UID is 0, equals the broker's, or falls in any
  subordinate UID range. Rootless containers map into those ranges and
  any process of the owning user can take any UID in them. Ranges are
  taken from every configured source; if they cannot be listed, `unix` is
  refused.

## 6. Hardening approval first

This is the one defence that must hold against a process running as you
(section 2). These changes stand alone and close weaknesses that exist
today.

1. **Reject what cannot be shown faithfully.** `parse_strict` refuses a
   file containing control characters other than newline and tab, Unicode
   bidirectional or format characters, or YAML anchors, aliases, merge
   keys and tags. Today `approve_policy` prints the raw bytes, so terminal
   escape sequences can hide a line.
2. **One versioned approval record.** A hardened binary writes
   `__nokey_policy_approval_v2__`: a schema version, the policy digest and
   the approval time. Hardened binaries honour only this record, for every
   section of the policy.
3. **Retire the old record, do not just stop writing it.** The first
   hardened approval overwrites `__nokey_policy_digest__` with a value
   that can never match a file. Keychain items trust nokey's team ID, not
   a version, so any older signed release can still read the keychain; if
   the old digest stayed, the policy approved at upgrade time would remain
   approved for old binaries forever, and a rule removed later could be
   brought back by restoring the old file. The rule for any future schema
   change is the same: a binary honours its own record and overwrites the
   ones it supersedes.
4. **One-time re-approval on upgrade.** An existing approval is not
   carried over. At that approval nokey uses the old digest to say whether
   the file has changed since it was last approved, so the human is not
   approving blind.
5. **Show a diff.** After an approval nokey saves a copy as
   `policies.approved.yaml` and uses it as the base next time only if it
   hashes to the recorded digest.
6. **Decide what changed from the parsed policies, not the text**, and
   confirm each new or changed agent separately, with its summary. With
   no trusted base, every agent counts as new.
7. **Put the substance in the presence dialog**: the number of agents,
   the number of `read` grants, and the ID of every agent added or
   changed.
8. **Stop coaching.** A denial given to an agent never suggests running
   `nokey policy approve`, unlike `Denial::hint` today.
9. **Refuse dangling grants.** Approval fails if a grant names a secret
   that is not stored, because `set` asks for no confirmation when
   creating a new name.
10. **Check who created a trust item, on macOS.** Today `get_sync`
    (`crates/nokey-provider/src/macos/keychain.rs`) looks an item up by
    name alone. The check needs:
    - one new FFI call that finds an item once, checks it and returns its
      data through that same reference with user interaction disabled, so
      nothing can be swapped between check and read;
    - the item's **partition list** to be exactly nokey's team ID, with no
      other entry. The trusted-application list is no use here: whoever
      creates an item chooses it;
    - `__nokey_` items left out of build-trust adoption (`trust_build`)
      and of the staged-item restore in the handover pass.

**Exit criterion for this phase.** On a Mac, with the oldest release that
still runs the handover pass available to the attacker, a process running
as the user tries to plant an approval record that a hardened nokey
accepts, including by planting a staged copy and running the old release
once. Older releases still adopt and re-create items, and nothing in a
new binary can change that. If the attempt succeeds and cannot be closed,
**the brokered profile is not offered on macOS**, and the result is
reported as a weakness in today's product, since the same plant would
forge today's policy digest.

Out of scope and worth knowing: every past release remains usable against
the same keychain, so a gate fixed in a later version is still open to an
attacker who runs an earlier one.

## 7. Enrolment and policy

Agents live in `policies.yaml`, under the approval record, in a **new
top-level `agents:` section**. An older runtime parser ignores unknown
keys (`policy::parse`), so a new field on existing rules would be dropped
and the rule would apply to every caller; a whole section it does not
know is skipped, which fails closed.

```yaml
agents:
  - id: sandbox-claude            # [a-z0-9-], 1 to 32 characters, unique
    attest:
      key: { alg: ES256, jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" }
    expires: 2027-03-22           # required; at most 90 days after approval
    use:
      - host: api.github.com      # one literal hostname, ASCII, no globs
        headers: { Authorization: "Bearer $GITHUB_TOKEN" }
        methods: [GET, POST]      # optional
        paths: ["/repos/acme/app/"]   # optional prefixes
    limits:
      requests_per_hour: 120      # required
```

- **Default deny, both ways.** An agent gets only its own grants.
  Top-level `rules` and `proxy.rules` never apply to an agent, and agent
  grants never apply to anyone else.
- **Strict at run time.** The broker parses `agents:` strictly, denies an
  agent whose entry has a key it does not know, and refuses an approval
  record with a newer schema version. A lenient parser would drop a
  restriction added by a later release and serve the wider grant.
- **No two agents share an identity.** Entries with the same thumbprint
  or UID are rejected.
- **`use` only in the first release.** The header is injected by the
  broker and the agent never holds the value. A `read` grant, which would
  release the value into the sandbox, gives no containment and is left
  for later.
- **Hosts.** One literal host per entry. Globs are refused because a
  pattern over a shared domain would send the header to another tenant.
  The broker replaces any header of the same name the agent sent.
- **`methods` and `paths` narrow a grant, on a best-effort basis:**
  - A prefix must end in `/` or match the whole path.
  - A request path may contain only letters, digits, `-`, `.`, `_`, `~`
    and `/`, with no dot segments or repeated slashes.
  - Only a fixed list of request headers is forwarded (`Accept`,
    `Content-Type`, `Content-Length`, `User-Agent`, plus any the grant
    names). Headers a grant names are shown at approval and may not be
    ones that change routing, such as `X-HTTP-Method-Override` or
    `X-Original-URL`. Bodies are re-framed by the broker.
  - On a service that puts every operation behind one path, such as a
    GraphQL endpoint, `paths` limits nothing.
- **Never forwarded, on any grant:** `TRACE`; upgrades; and anything a
  browser sent, recognised by an `Origin`, a `Referer` or any `Sec-Fetch-`
  header. Otherwise a page loaded in a browser inside the sandbox could
  send requests to a granted host and have the header added. A grant can
  set `browser: true` to allow it, and the summary says what that means.
- **Not for short secrets.** A `use` grant is refused, at approval and
  again when the broker loads the secret, for a value under 16 bytes.
- **Response redaction, also best effort.** The broker drops `Range` from
  the request, asks for an unencoded response and refuses a compressed
  one, and redacts the injected values from body, headers and trailers.
  For agents it **holds back a constant number of bytes** regardless of
  content. The existing redactor holds back only when the tail begins a
  secret (`Redactor::pending_len`), and that difference in timing would
  tell an agent whether its guess was a correct prefix.
- **No `approval: always`** in agent grants, as `validate_proxy_rules`
  already refuses it for proxy rules. A secret that needs a human each
  time should not be granted to an agent.
- **No broker-side command execution for agents.** It would run code as
  the broker's user.
- **Mandatory expiry**, at most 90 days after the recorded approval time.
- **Human-only operations stay human-only**: `set`, `delete`, `rename`,
  `import`, `export`, `policy approve`, `auth *`, `keychain *`, the proxy
  CA, enrolment and starting the broker.

The approval summary uses only what is enforced:

```
sandbox-claude   key ES256 NzbLsXh8…RGC9Xs   until 2027-03-22
  may USE  GITHUB_TOKEN at api.github.com, GET and POST under /repos/acme/app/
  Every program running as you can also use this, for as long as it lasts.
```

A grant with no `methods` or `paths` is shown as "full API access as this
credential, including creating new credentials if the service allows it".
One with them adds "limits depend on how this service routes requests".
The last line is always shown.

## 8. Serving a request

For each request on an authenticated connection, in this order:

1. Confirm the connection's authentication is still fresh.
2. Hash `policies.yaml` and compare with the approval the broker started
   under; read the revocation file (section 9). The result may be reused
   for at most 2 seconds. A mismatch denies every agent.
3. Check the agent is not expired and not revoked.
4. Match the request against the agent's grants and rate limit.
5. **Write the audit entry. If that fails, deny.**
6. Only then inject the header.

No step reads the keychain. Nothing is issued to the agent that outlives
the connection. Agent state is separate from the MCP `TokenStore`, whose
`list_tokens` tool returns token IDs with no gate.

## 9. Stopping an agent

- **`nokey agent revoke <id>`** adds the agent's ID and its thumbprint or
  UID, taken from `policies.approved.yaml`, to a plain file,
  `agents.revoked`. The broker reads that file on each check, so the
  agent is denied within 2 seconds. No keychain item is written, no lock
  is held across a dialog, and no presence check is needed, because a
  file that only denies can only add a gate.
- **What it stops.** The agent and every other sandbox, at once.
- **What it does not stop.** A process running as you can delete the
  line, restore an older state, or use the grant itself. nokey does not
  try to prevent that (section 2). `agent revoke` prints: "To end this
  access for certain, rotate the secret at the service that issued it."
- **Approval treats a revoked agent as absent** and shows it as revoked,
  so a later approval neither fails on it nor revives it.
- **`nokey agent unrevoke <id>`** removes the line after `confirm_human`.
- `nokey agent list` shows each agent, method, grants, expiry, last use
  and whether it is revoked.

## 10. Audit

`AuditEntry` gains optional fields, omitted when empty so existing
entries and chain verification are unaffected: `principal`, `attestation`
(method plus thumbprint or UID), `delegated_by` (approving user and policy
digest), and the host, method and path prefix matched. `auth_method` is
`agent`.

- Agent access requires `audit.enabled`, and the entry is written before
  the header is injected. `AppContext::record_audit` today downgrades a
  failed write to a warning; for agents a failed write denies.
- **One log, one cap and one chain per agent**, pruned by age. The main
  log compacts when its count reaches twice `max_entries` and drops the
  oldest first (`record_in`), which would let an agent push history out.
- **When an agent's log is full, that agent is denied** until a human
  archives it. No other agent is affected.
- **Denials have a budget** per agent per hour that survives reconnects.
  Past it, denials go into one aggregated entry listing each distinct
  host, method and path prefix tried. A revoked or expired agent gets at
  most one entry an hour.
- **Crash repair.** The chain head stays in a file beside the log, as
  today. If the broker dies between appending an entry and saving the
  head, one trailing entry beyond the head is accepted and the head
  rewritten. Anything else is reported as tampering.
- Every agent-derived string is quoted when printed.
- The audit protects against the agent rewriting its own history. It does
  not protect against a process running as you, which can delete the
  files. Profile B produces no durable nokey audit at all.

## 11. Invariants

| Invariant (`openwiki/quickstart.md`) | Effect |
|---|---|
| Human approval comes only from the OS presence dialog or a fresh PIN. | Holds, and approval is hardened. An agent's proof of identity is never accepted where a human is required. |
| Files can only add gates. | Holds for granting. Grants need the versioned approval record; the revocation file only denies; federated mode cannot be switched on from a file. **Amended:** removing a line from the revocation file loosens, and only the `unrevoke` command checks for a human. This follows from section 2. |
| Policy and filtering before values. | Holds, with audit added before injection. |
| Fail closed. | Holds, with new cases: policy changed since the broker started, unknown, expired or revoked agent, failed or full audit log, unknown key in an agent entry, newer record schema. |
| Names, never values. | Holds. |

A federated invocation (Profile B) has no human gate, for the reason in
section 4. It cannot reach the local keyring.

## 12. Threats and responses

| Threat | Response | Residual risk |
|---|---|---|
| Another sandbox or account acts as the agent | One socket per agent, reachable by one sandbox; key proof or peer UID per connection; shim requires its own credential. | Anything inside the agent's sandbox is the agent. |
| A process running as you uses, keeps or restores an agent's access | **Not defended.** Stated at approval and at revocation. | The agent's grants, unattended. A regression on macOS relative to today. |
| A process running as you forges an approval | Hardened approval, single record, old record retired, provenance check. | macOS: unknown until the phase 0 test is run. Gains nothing on other platforms, where secrets are readable anyway. |
| The sandbox uses the broker to reach the network | Only granted literal hosts; private addresses refused unless the grant says so. | None known. |
| Web content in the sandbox reaches a granted host | Requests carrying `Origin`, `Referer` or `Sec-Fetch-` headers are refused. | A non-browser tool following a redirect to a granted host. |
| Misdirected agent misuses its access | Literal hosts, method and path limits with a header allowlist, no `TRACE`, no upgrades, required rate limits, expiry, truthful summary. | Full power of the credential at the host. |
| Value recovered through `use` | Redaction with constant hold-back; no ranges; no compressed responses; 16-byte floor. | Custom encodings; guessable long secrets; a service that issues new credentials. |
| Agent raises prompts or stalls others | The broker never reads the keychain after start; no `approval: always`; per-agent logs and budgets. | None known. |
| Agent hides its activity | Audit before injection, failure denies; per-agent log that denies when full; aggregated denials list what was tried. | Profile B relies on the backend. |
| A newer restriction ignored by an older broker | Strict parsing of agent entries; record schema version. | None known. |
| The agent goes around nokey (Profile B) | None possible; stated. | By design. No containment in CI. |
| Config edited to redirect to a hostile backend | Federated mode from flags only; backend selection in the config floor. | An attacker running their own command gets only what they could already get. |
| Agent runs code as the human through the broker | No command execution for agents. | None known. |
| Clock tampering extends expiry | Not addressed. | Requires control of the broker host's clock. |

## 13. Decisions taken and open items

Decided by the maintainer:

- Keep the local broker (after the third audit).
- Narrow the threat model: the broker defends against the agent and other
  sandboxes, not against a process running as the human, except for
  forging an approval (after the fourth audit).

Proposed in this revision and still the maintainer's to confirm:

1. Same-user agents get no identity.
2. `use` only in the first release; no `read`.
3. Enrolment lasts at most 90 days.
4. A human starts the broker; no login service; a policy or secret change
   takes effect at the next start.
5. Containers in a Linux VM on macOS are not supported in the first
   release.

Open technical items:

1. **The macOS planting test** (section 6). It gates phase 0 and decides
   whether there is a broker on macOS at all.
2. **A broker for CI**, if containment there is wanted.
3. **Container VMs on macOS.**

## 14. Delivery in phases

0. **Approval hardening** (section 6), with its exit criterion. Stands
   alone and fixes current weaknesses.
1. **Federated mode** (Profile B): authenticators for the remote
   providers that hold no stored credential, platform token sources,
   flag-only selection, token lifetime checks, backend selection in the
   config floor.
2. **Policy model**: `agents:` schema and validation, summary,
   `nokey agent enroll | list | revoke | unrevoke`, per-agent audit logs.
   No runtime effect.
3. **Broker and shim** on Linux, and on macOS for separate-account
   sandboxes if phase 0 allows it.
4. **Windows.**

Each phase needs tests for every fail-closed branch, property tests for
isolation between agents and other callers and for path matching, and
integration tests that an unenrolled, expired, revoked or wrongly
authenticated caller is refused. Specific cases the audits call for: a
hardened binary ignores the old approval key and an old binary no longer
finds a matching one; a second account cannot use the shim without its
credential; an agent entry with an unknown key is denied; a revocation
reaches a running broker within 2 seconds; one agent filling its log does
not affect another; the broker makes no keychain call after start.

Where each audit finding stands:

| Findings | Standing in revision 5 |
|---|---|
| H1, H2, N7 | Profile B restated as backend-enforced; flags only; no containment in CI. Section 4. |
| H3, N1, P12 | `unix` restricted to real accounts outside subordinate ranges. Use by a process running as you is not defended. Sections 2 and 5. |
| H4, N4, N8, P8, P14, Q7 | Literal hosts, method and path limits, header allowlist, redaction with constant hold-back, 16-byte floor, all best effort. Section 7. |
| H5 | `read` grants are not in the first release. Section 7. |
| H6, N2, N6, M6, P1, P11, Q2, Q4 | Hardened approval, one record, old record retired, provenance check respecified. Section 6. The macOS test is open. |
| H7, P2, P6, P10, Q1, Q5 | Revocation is a plain deny file seen within 2 seconds. Durability against a process running as you is not defended; rotate the secret. Sections 2 and 9. |
| M1 | Broker-side OIDC not offered. Section 5. |
| M2, Q3 | Human starts the broker; it reads the keychain only then. Section 4. |
| M3, P3, P5, P13, Q8 | Shim with its own credential; one socket and one CA per agent; supported sandboxes listed; macOS container VMs not supported. Section 4. |
| M4 | No `approval: always` for agents. Section 7. |
| M5, N5, P9, Q6 | Audit before injection; per-agent logs, caps and denial budgets; crash repair. Deletion by a process running as you is not defended. Section 10. |
| N3 | Broker forwards only to granted hosts. Section 4. |
| P4 | Strict parsing at run time. Section 7. |
| P7, Q9 | Browser-sent requests refused unless the grant opts in. Section 7. |
| N9, N10, N11, P15, Q10 | Hash checks, recorded approval time, context string, connected-address check, `private_address` key, re-framed bodies, response time limit. Sections 4, 5, 6, 7 and 8. |
| L1 | Dangling grants refused. Section 6, item 9. |
| L2 | Limits do not bound damage; clock is trusted. Stated, not fixed. |
| L3 | Agent state separate from the MCP token store. Section 8. |
