# Agent identity: unattended access without weakening the human gate

Status: proposal, revision 4, not implemented. Written against `main` at
`c5ef4af` (v0.12.1). Revisions 1, 2 and 3 were each audited from an
attacker's view in `agent-identity-audit.md`. This revision answers all
three audits; the tables at the end of section 14 map every finding to
the change that addresses it. A fourth audit, in the same file, found
further problems in this revision that are not addressed here, and asks
for a decision about what the broker should defend against.

The third audit recommended not building the local broker as designed.
The maintainer chose to keep it. This revision therefore narrows the
broker instead of adding to it: each agent gets its own endpoint and
certificate authority, streaming upgrades are gone, scoped grants pass
only a fixed set of headers, and revocation and audit get their own
files with fixed-size anchors.

## 1. Summary

Today nokey has two kinds of caller: the person at the machine, and "any
program running as that person", which is trusted with nothing. Every
access not covered by an `approval: never` rule needs Touch ID, the login
password or a fresh PIN. An agent therefore cannot work unattended, and
when it does work through an `approval: never` rule it is anonymous: the
rule applies to every process running as the user.

This proposal adds an **agent principal**:

1. A human approves the agent **once**, at enrolment, through a hardened
   version of the existing approval. The approval names the agent, how it
   proves who it is, which secrets it may touch, how, and until when.
2. After that the agent proves its identity on every connection and is
   served with no prompt.
3. Agents hold no long-lived nokey credential.
4. Every access is recorded under the agent's identity before it happens,
   and one command revokes an agent.

Three limits are stated up front because earlier revisions overstated
them:

- **Identity bounds who can ask. Scope bounds what a compromised agent
  can do.** A prompt-injected agent is still the agent.
- **Whoever controls the sandbox is the agent.** If your own account
  starts the container or VM, every process running as you can enter it
  and act as the agent. Enrolling an agent therefore grants the same
  access, unattended, to all of those processes. On macOS that is more
  than they have today, when a secret cannot be read without Touch ID.
- **Keeping the value away from the agent is possible only in the
  brokered profile**, and even there it limits copying, not use. With the
  credential injected, the agent can do whatever the credential allows at
  the permitted host, including creating new credentials if the service
  offers that. Method limits, path limits and response redaction narrow
  this on a best-effort basis and are not guarantees.

Human approval is not removed. It moves from each access to each
delegation.

## 2. The constraint that decides the design

An identity is worth something only if another party cannot claim it.
Checked against the storage backends in `crates/nokey-provider`:

| Backend | Same-user process reads secrets without nokey? | Same-user process writes nokey's trust items? |
|---|---|---|
| macOS dedicated keychain | No prompt-free read: item ACLs trust only nokey's signing identity. | Can delete them (README). nokey does not check who created an item it reads, so planting may work; **untested**. See section 6, item 8. |
| Linux Secret Service | Yes | Yes |
| Linux `keyctl` (user scope) | Yes | Yes |
| Windows Credential Manager | Yes | Yes |
| JWE `file` | Only with the passphrase | Only with the passphrase |

Three conclusions:

1. **A same-user agent cannot be given a meaningful identity.** Not
   offered.
2. **The component that decides must be outside the agent's reach**:
   across an OS boundary (brokered profile), or in a remote store that
   verifies the agent itself (federated profile).
3. **Forged approval matters on one platform.** Wherever a same-user
   process can write trust items it can also read the secrets, so forging
   an enrolment gains it nothing. The exception would be macOS, where
   reading is protected. The code there looks items up by name alone
   (`get_sync` in `crates/nokey-provider/src/macos/keychain.rs`), so
   whether an approval can be forged depends on an OS behaviour that has
   not been tested. Phase 0 adds a provenance check and makes that test
   an exit criterion. This also concerns today's policy digest.

## 3. Standards this follows

| Concern | Standard | How it is applied |
|---|---|---|
| Workload identity with no bootstrap secret | SPIFFE and SPIRE's workload attestation model | Identity is attested by a key the workload generated or by the platform, never by a shared secret issued by nokey. |
| Federated identity tokens | OpenID Connect Discovery 1.0, RFC 7517, RFC 7523 | Profile B presents the platform's OIDC token to the secret backend, which verifies it. nokey does not verify JWTs in this revision. |
| Token handling | RFC 8725 (JWT BCP), RFC 9700 (OAuth 2.0 Security BCP) | nokey refuses to forward a token with no `exp` or a lifetime over 1 hour, and sends it only to the backend named for that invocation. |
| Key identity | RFC 7638 (JWK thumbprint) | An enrolled key is recorded by thumbprint only. |
| Architecture | NIST SP 800-207 and 800-207A | Per-request decision at an enforcement point outside the workload; no trust from network location. |
| Non-human identity hygiene | OWASP Non-Human Identities Top 10 (2025) | No long-lived secrets, least privilege, mandatory expiry, one identity per agent. |
| Agent risk | OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency | Scope, not identity, is the control for a misdirected agent. |

Revision 1 also cited RFC 8693 and RFC 9449. Bearer leases and
broker-side OIDC are gone from this revision, so those no longer apply.
The MCP authorization specification covers HTTP transports and does not
apply to `nokey mcp serve` over stdio. The IETF WIMSE and agent-delegation
drafts are not final and should be re-read before this ships.

## 4. Two deployment profiles

### Profile A: brokered

```
 OS boundary (separate account, container or VM)
 ┌──────────────────────────────┐       ┌────────────────────────────────┐
 │ agent and its tools          │       │ nokey broker                   │
 │   HTTPS_PROXY=127.0.0.1:…    │  UDS  │  authenticate connection       │
 │ nokey shim ──────────────────┼───────┼▶ policy ▶ audit ▶ inject header │
 │ (holds the agent's key)      │       │  keyring, trust store, CA key  │
 └──────────────────────────────┘       └────────────────────────────────┘
```

- **Broker.** `nokey broker` owns keyring access and listens on Unix
  domain sockets only. It terminates the agent's TLS, applies policy and
  injects headers.
- **One endpoint per agent.** Each enrolled agent has its own directory,
  owned by the broker's account and not writable by anyone else, holding
  that agent's socket, its CA certificate and the shim credential. The
  directory is mounted read-only into exactly one sandbox, or made
  readable by exactly one account. A sandbox cannot reach or replace
  another agent's socket, and a connection on a socket can only ever be
  that socket's agent.
- **One CA per agent**, constrained to the hosts in that agent's `use`
  grants, with its key in the keyring. Today a single CA covers all proxy
  rules and is replaced whenever a new host is not covered
  (`crates/nokey-proxy/src/ca.rs`); shared, that would invalidate every
  sandbox's trust whenever one agent changed.
- **Shim.** `nokey agent proxy` runs inside the sandbox, listens on the
  sandbox's loopback, authenticates to the broker (by the agent's key, or
  by its account under `unix`), and relays bytes. It makes no decision.
  **It requires the shim credential** in the proxy URL, as the existing
  proxy requires its per-start credential. Loopback carries no caller
  identity, so without this any local process sharing the network
  namespace could use the shim, which would void `unix` attestation.
  The shim exists because the current proxy accepts loopback TCP only
  and ordinary HTTP clients cannot use a proxy over a Unix socket.
- **No upgraded or long-lived streams.** The broker refuses WebSocket and
  other upgrades on every agent grant and cuts any response still open
  when a re-check (section 8) fails.
- **The principal is the sandbox and everyone who controls it.**
  Anything inside that can reach the shim or read the key acts as the
  agent. So does any process on the host that can enter the sandbox,
  read its disk or stand between the shim and the broker socket; when
  your own account runs the sandbox, that is every process running as
  you. To exclude them, run the sandbox under a separate account or on
  another machine. One sandbox, one agent.
- **The broker is not a way onto the network.** For an agent it forwards
  only to the literal hosts in that agent's `use` grants, on port 443
  unless the grant names another, and refuses everything else. The
  existing proxy forwards unmatched hosts unless `block_unmatched` is
  set; for agents blocking is not optional. A granted name that resolves
  to a loopback, link-local or private address is refused unless the
  approval summary showed it as such.
- **Limits before authentication.** A bounded number of connections, and
  a short deadline to complete authentication.
- **Starting the broker needs a human**, through `confirm_human`, as
  `proxy start` does today. There is no start-at-login service in the
  first release. Once started, the stored PIN is not consulted per agent
  request; this must be documented. The broker marks itself non-dumpable.

### Profile B: federated

```
 ┌──────────────────────────────┐        ┌──────────────────────────────┐
 │ CI job or pod                │        │ Vault / OpenBao / AWS        │
 │  platform OIDC token         │        │  verifies the token,         │
 │  nokey exec ── login ────────┼───────▶│  applies its own policy,     │
 │        ◀── short session ────┼────────│  records its own audit       │
 └──────────────────────────────┘        └──────────────────────────────┘
```

What this profile is, stated without the overreach of revision 1:

- **The backend is the only control.** A human configures its trust
  policy out of band. nokey is a convenient client.
- **The identity is the whole job or pod.** Every step, action and
  dependency in it can obtain the same token.
- **Every grant is a read.** The agent can fetch the platform token
  itself and call the backend directly, so nokey's proxy, redaction and
  audit contain nothing here. Use the backend's audit log.
- **There is no way to keep values from an agent in CI in the first
  release.** The broker needs a human to start it, a presence-approved
  policy and a local keyring, and an ephemeral runner has none of them.
  A broker that runs on federated identity would be separate design work.

Rules for nokey's part:

- **The backend address, role and token source are chosen per
  invocation with flags, never from `config.yaml`**, for example
  `nokey exec --federated vault --addr … --role … --token-from github-actions`.
  The token itself comes from the platform, which for GitHub Actions
  means environment variables, and the HTTP client honours the usual
  proxy variables; TLS to the backend stays end to end.
  A process that can edit the human's config therefore cannot redirect
  the human's own commands to another server, which would leak the
  platform token and substitute values under trusted names. An attacker
  who passes the flags affects only the command they run themselves.
  Separately, the config floor (`crates/nokey-core/src/floor.rs`) gains
  the backend selection for the non-federated remote providers.
- **The human gate does not apply to a federated invocation**, and only
  to it. Such an invocation never opens the local keyring, so nothing the
  human stored is reachable. The gate would add nothing: whoever holds
  the token can call the backend with any HTTP client.
- **Token hygiene.** Tokens are read at run time from a platform source
  (GitHub Actions request endpoint, a projected token file). nokey
  refuses one with no `exp` or with `exp - iat` over 1 hour plus 60
  seconds of skew, and says why. Platforms that issue longer tokens must
  be configured to issue shorter ones.
- **Transport.** The backend address must be `https`. Redirects are
  never followed, as the existing remote client already ensures.
- **The local policy file is not consulted** in a federated invocation.
  The backend's policy is the policy.

### Not offered

An identity for an agent running as the same user with no isolation. It
keeps today's behaviour.

## 5. Proving identity (Profile A)

| Method | What is verified | Keeps out |
|---|---|---|
| `unix` | The kernel-reported peer UID on the agent's socket, on every connection. | Other sandboxes, and other processes on the host, **provided your account cannot become the agent's account without a human factor**. Passwordless `sudo -u` or membership of the `docker` group removes that. Needs a real, separate local account connecting directly. |
| `key` | A signature by the enrolled Ed25519 or P-256 key over a fresh broker nonce, at the start of each connection. | Other sandboxes only. Works through containers, VMs and socket forwarders, but whoever controls the sandbox can use the key (section 4). |

Revision 2 made `key` the default. Against processes running as the
human it is the weaker of the two, so neither is a default: the choice
depends on whether the sandbox can run under a separate account.

Broker-side verification of OIDC tokens is **not** in this revision. The
broker never listens on TCP, so few workloads could present one, and it
would put HTTP fetching and JWT parsing of attacker-supplied input into
the process that holds the keyring.

**`key`**
- Generated by `nokey agent keygen` inside the sandbox, in non-exportable
  storage where the platform has it. The human enrols the RFC 7638
  thumbprint. There is no trust on first use.
- The signed message is a fixed context string
  (`nokey-agent-auth-v1`), the nonce, the broker's install ID and a
  timestamp, so the key cannot be made to sign anything else. Nonces are
  single use. Authentication covers that connection only and lapses
  after 10 minutes, after which the shim proves possession again.
  Nothing is issued that could be copied and replayed.
- The proof is not bound to the channel. With one socket per agent in a
  directory only the broker can write, the only parties able to stand in
  the middle are the broker's own account and whoever controls the
  sandbox, and both are already counted as the agent (section 4).

**`unix`**
- Refused at enrolment and at connection time if the UID is 0, equals the
  broker's, or falls in any subordinate UID range. Rootless containers
  map into those ranges, and any process of the owning user can take any
  UID in them with `newuidmap`. Ranges are taken from every configured
  source, not only `/etc/subuid`; if they cannot be listed, `unix` is
  refused.
- Enrolment warns when it can see that the approving account has
  passwordless `sudo` to the agent's account or is in the `docker` group.
- Not valid through Docker Desktop, Lima, SSH forwarding or any other
  relay: the broker sees the relay's UID, usually its own, and refuses.
  Use `key`.
- Anyone who may start rootful containers can run as any UID. That is
  root-equivalent access and outside what this method can defend.

## 6. Hardening approval first

Everything here rests on `nokey policy approve`, so it is fixed before
anything is built on it. These changes stand alone and also close
weaknesses that exist today.

1. **Reject what cannot be shown faithfully.** `parse_strict` refuses a
   file containing control characters other than newline and tab, or
   Unicode bidirectional and format characters. Today `approve_policy`
   prints the raw bytes, so terminal escape sequences can hide a line.
   It also refuses YAML anchors, aliases, merge keys and tags, which let
   one line change the meaning of another far away.
2. **Record approvals in a new, versioned item, and use only that.** A
   hardened binary writes `__nokey_policy_approval_v2__`: a schema
   version, the policy digest, the approval time, and the digest and
   count of the revoked set (section 9). It is a fixed size, well under
   the 2560-byte limit of a Windows credential. Hardened binaries honour
   **only** this record, for every section of the policy, and stop
   writing the old `__nokey_policy_digest__`. An older binary can still
   approve an old-format policy for its own use, without these checks;
   it cannot approve one with an `agents:` section, because its
   `parse_strict` rejects the unknown key. On first run after upgrading,
   an existing approval is not carried over: the policy counts as
   unapproved until it is approved once through the hardened flow.
3. **Show a diff.** After a successful approval nokey saves a copy as
   `policies.approved.yaml`. At the next approval it uses that copy as
   the base only if its SHA-256 equals the recorded digest.
4. **Decide what changed from the parsed policies, not the text**, and
   confirm each new or changed agent separately, with its summary. With
   no trusted base, every agent counts as new.
5. **Put the substance in the presence dialog**, not only a digest
   prefix: the number of agents, the number of `read` grants, and the ID
   of every agent added or changed.
6. **Stop coaching.** A denial given to an agent never suggests running
   `nokey policy approve`, unlike `Denial::hint` today.
7. **Refuse dangling grants.** Approval fails if a grant names a secret
   that is not stored, because `set` asks for no confirmation when
   creating a new name and anyone could fill it.
8. **Check who created a trust item (macOS).** Before trusting any
   `__nokey_` item, require its access list to be exactly nokey's signing
   identity, and leave `__nokey_` items out of the build-trust adoption
   (`trust_build`) and the staged-item restore in the handover pass. Then
   test on a Mac whether a same-user process can still plant an item
   nokey accepts. **Phase 0 is not done until that test passes.** If it
   cannot be made to pass, the brokered profile is not offered on macOS.
9. **Serialise.** `policy approve`, `agent revoke` and `agent unrevoke`
   hold one file lock (`nokey_core::filelock`) from reading the record to
   writing it, so a revocation made while a presence dialog is open
   cannot be overwritten.

## 7. Enrolment and policy

Agents live in `policies.yaml`, under the existing digest anchor, in a
**new top-level `agents:` section**. The runtime parser (`policy::parse`)
ignores unknown keys, so a new field on existing rules would be dropped by
an older binary and the rule would apply to every caller. A whole section
it does not know is skipped, which fails closed.

```yaml
agents:
  - id: sandbox-claude            # [a-z0-9-], 1 to 32 characters, unique
    attest:
      key: { alg: ES256, jkt: "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" }
    expires: 2027-03-22           # required; at most 90 days after approval
    use:                          # injected by the broker
      - host: api.github.com      # one literal hostname, ASCII, no globs
        headers: { Authorization: "Bearer $GITHUB_TOKEN" }
        methods: [GET, POST]      # optional
        paths: ["/repos/acme/app/"]   # optional prefixes
    read:                         # value released into the sandbox
      - secrets: ["NPM_TOKEN"]
    limits:
      requests_per_hour: 120
```

- **Default deny, both ways.** An agent gets only its own `use` and
  `read` entries. Top-level `rules` and `proxy.rules` never apply to an
  agent, and agent grants never apply to anyone else.
- **Strict at run time.** The broker parses the `agents:` section
  strictly and denies an agent whose entry contains a key it does not
  know, and refuses an approval record with a newer schema version. The
  lenient runtime parser would otherwise drop a restriction added by a
  later release and serve the wider grant.
- **No two agents share an identity.** Two entries with the same key
  thumbprint or UID are rejected.
- **`limits` is required**, with a ceiling on `requests_per_hour`.
- **`use`.** One literal host per entry. Globs are refused because a
  pattern over a shared domain would send the header to another tenant.
  The broker replaces any header of the same name the agent sent.
  `methods` and `paths` narrow the grant, on a best-effort basis:
  - A prefix must end in `/` or match the whole path, so
    `/repos/acme/app` cannot match `/repos/acme/app-other`.
  - For a grant with `paths`, a request path may contain only letters,
    digits, `-`, `.`, `_`, `~` and `/`, with no dot segments or repeated
    slashes. Percent-encoding, backslashes and `;` are refused, since
    upstream servers normalise them differently from the broker.
  - A grant with `methods` or `paths` forwards only a fixed list of
    request headers (`Accept`, `Content-Type`, `Content-Length`,
    `User-Agent`, plus any the grant names). Headers that change how a
    server routes a request, such as `X-HTTP-Method-Override` and
    `X-Original-URL`, are too many to list and strip one by one.
    Override fields inside a request body cannot be removed.
  - On a service that puts every operation behind one path, such as a
    GraphQL endpoint or an API that selects the action in the query
    string, `paths` limits nothing.
- **Never forwarded, on any grant:** `TRACE`, which echoes request
  headers; upgrades; and requests that come from web content, recognised
  by an `Origin` header, a cross-site `Sec-Fetch-Site`, or an `OPTIONS`
  preflight. Without the last rule, any page loaded in a browser inside
  the sandbox could send requests to a granted host and have the header
  added.
- **Not for short secrets.** A `use` grant is refused for a secret under
  16 bytes. Redaction marks any reflected text equal to the secret, so an
  agent that can get input reflected could test many guesses in one
  request. Long but guessable secrets remain exposed to this.
- **Response redaction, also best effort.** The broker drops `Range`
  from the request so a value cannot be fetched in pieces, asks for an
  unencoded response and refuses one that arrives compressed anyway, and
  redacts the injected values from the body, headers and trailers with
  the existing redactor.
- **`read`.** Secret names only. Revision 1 allowed a `commands` list,
  but that would be enforced by a client inside the sandbox, which the
  agent controls. A `read` grant means the agent can copy the value.
- **No `approval: always` in agent grants** in the first release, as
  `validate_proxy_rules` already refuses it for proxy rules. A secret
  that needs a human each time should not be granted to an agent. This
  also removes any way for an agent to raise prompts.
- **No broker-side command execution for agents.** It would run code as
  the broker's user.
- **Mandatory expiry**, at most 90 days after the approval time held in
  the versioned record.
- **Human-only operations stay human-only**: `set`, `delete`, `rename`,
  `import`, `export`, `policy approve`, `auth *`, `keychain *`, the proxy
  CA, enrolment and starting the broker.

The approval summary uses only what is enforced and shows the
attestation verbatim:

```
sandbox-claude   key ES256 NzbLsXh8…RGC9Xs   until 2027-03-22
  may USE  GITHUB_TOKEN at api.github.com, GET and POST under /repos/acme/app/
  may READ NPM_TOKEN and can copy it
```

A `use` entry with no `methods` or `paths` is shown as "full API access
as this credential, including creating new credentials if the service
allows it". One with them adds "limits depend on how this service routes
requests". Every `key` agent's summary also says "every program running
as you can act as this agent unless the sandbox runs under another
account", since nokey cannot know who will run the sandbox.

## 8. Serving a request

For each request on an authenticated connection, in this order:

1. Confirm the connection's authentication is still fresh.
2. Re-read the approval record, hash `policies.yaml` and the revoked-set
   file, and compare. **If anything differs or is missing, deny every
   agent.** Results may be reused for at most 2 seconds, so a revocation,
   an expiry or a policy change takes effect within that time without
   any signal from the command that made it. The same check runs on that
   interval for every response still being streamed, and a failure cuts
   it. Today a changed and unapproved file leaves the previous policy in
   force (`PolicyStore::maybe_reload`), and that function looks at the
   file's modification time and size only, so it would notice neither a
   careful edit nor a revocation.
3. Check the agent is enrolled, not expired and not revoked.
4. Match the request against the agent's grants and rate limit.
5. **Write the audit entry. If that fails, deny.**
6. Only then read the secret and inject or release it.

Denials are counted per agent. After a small number in a row the broker
closes the connection. Further denials within the hour go into one
aggregated entry that lists each distinct host, method and path prefix
tried, up to a fixed number and then a count, and is written when the
connection closes or the hour ends.

A granted host is checked against the address actually connected to, not
only the one first resolved.

Nothing is issued to the agent that outlives the connection. Agent
authorisation state is separate from the MCP `TokenStore`, whose
`list_tokens` tool returns token IDs with no gate, and an auto-minted
session token can never satisfy an agent request.

## 9. Revocation

- `nokey agent revoke <id>` adds the agent's ID **and** its key
  thumbprint or UID to the revoked set. Re-adding the same key under a
  new ID stays revoked. A running broker sees it within 2 seconds
  (section 8).
- **Where it lives.** The set is a file, `revoked.json`. The approval
  record holds its digest and entry count. A missing or altered file no
  longer matches the record, so every agent is denied. The record stays
  a fixed size however many revocations there are.
- **A revocation that cannot be recorded still stops the agent.** If the
  write fails, the command deletes the approval record, which denies
  every agent, and says so.
- **Approval never lifts a revocation.** `policy approve` carries the
  revoked set forward unchanged and refuses a policy that still contains
  a revoked ID, thumbprint or UID, saying which.
- **Lifting is its own command.** `nokey agent unrevoke <id>` needs
  `confirm_human`, with the agent named in the dialog. Revoking only
  tightens and needs no presence check.
- **If the record is missing**, approval says that revocations may have
  been lost, shows any `revoked.json` and audit entries that survive, and
  confirms every agent individually. A process that deletes the record,
  the file and the audit log together can erase the memory of a
  revocation; the human then sees that agent as new and has to confirm
  it by name. Removing a revoked agent from `policies.yaml` at the next
  edit avoids relying on that.
- **Revoking an agent does not undo what it did.** If its grants allowed
  creating credentials upstream, rotate the upstream secret too.
  `nokey agent revoke` prints this.
- `nokey agent list` shows each agent, method, grants, expiry, last use
  and whether it is revoked.

## 10. Audit

`AuditEntry` gains optional fields, omitted when empty so existing
entries and chain verification are unaffected: `principal`, `attestation`
(method plus thumbprint or UID), `delegated_by` (approving user and policy
digest), `delivery` (`use` or `read`), and for `use` the host, method and
path prefix matched. `auth_method` is `agent`.

- Agent access requires `audit.enabled`, and the entry is written before
  the secret is read (section 8). This differs from
  `AppContext::record_audit`, which downgrades a failed write to a
  warning.
- **Agent entries go in their own file**, with their own chain, pruned by
  age and capped in size. The main log compacts when its count reaches
  twice `max_entries` and drops the oldest first (`record_in`), which
  would either let an agent push history out or, with agent entries
  exempted, force a full rewrite on every write.
- **When the agent log is full, agent requests are denied** until a human
  archives it. An agent that floods the log stops itself, not the record.
- **The chain head is anchored in the trust store.** Today
  `load_chain_head` returns an empty head when its file is missing, so
  deleting the log and the head together leaves an empty log and no
  warning. For the agent log, a missing or shorter file under a non-zero
  anchored head is reported as tampering and agents are denied.
- Every agent-derived string is quoted when printed.
- Profile B produces no durable nokey audit. The backend's log is the
  record.

## 11. Invariants

| Invariant | Effect |
|---|---|
| Human approval comes only from the OS presence dialog or a fresh PIN. | Holds, and approval is hardened (section 6). An agent's proof of identity is never accepted where a human is required. |
| Files can only add gates. | Holds. Grants need the versioned approval record; the revoked set is bound to it and only a presence-gated command lifts a revocation; federated mode cannot be switched on from a file. |
| Policy and filtering before values. | Holds, with audit added before values. |
| Fail closed. | Holds, with new cases: unapproved policy change, unknown, expired or revoked agent, failed or full audit log, unknown key in an agent entry, newer record schema, missing revoked-set file, token with no or long expiry. |
| Names, never values. | Holds. |

One scoped exception: a federated invocation (Profile B) has no human
gate, for the reason given in section 4. It cannot reach the local
keyring.

## 12. Threats and responses

| Threat | Response | Residual risk |
|---|---|---|
| Another sandbox claims to be the agent or takes over its connection | One socket per agent in a directory only the broker writes, mounted into one sandbox; key proof or peer UID per connection. | Anything inside the agent's sandbox is the agent. |
| A local process uses the shim | The shim requires its credential. | A process that can read the agent account's files. |
| A process running as the human acts as the agent | A separate account for the sandbox, with `unix` attestation, where the human's account cannot become it unprompted. | With a self-run container and `key`, or with passwordless `sudo` or `docker` group membership, not prevented; stated at approval. A regression on macOS relative to today. |
| Web content in the sandbox sends requests to a granted host | Requests with `Origin`, cross-site `Sec-Fetch-Site`, or `OPTIONS` are refused. | Non-browser tools that follow a redirect to a granted host. |
| The sandbox uses the broker to reach the network | Broker forwards only to granted literal hosts and refuses private addresses. | None known. |
| The agent goes around nokey (Profile B) | None possible; stated. | By design in Profile B. No containment in CI in the first release. |
| Config edited to redirect to a hostile backend | Federated mode from flags only; backend selection added to the config floor. | An attacker running their own command gets only what they could already get. |
| Misdirected agent misuses its access | Literal hosts, method and path limits with a header allowlist, no `TRACE`, no upgrades, required rate limits, expiry, truthful summary. | Full power of the credential at the host. Limits are best effort and mean nothing on single-endpoint APIs. |
| A newer restriction ignored by an older broker | Strict parsing of agent entries; record schema version. | None known. |
| Value recovered through `use` | Redaction of body, headers and trailers; no ranges; no compressed responses. | Custom encodings; an upstream that issues new credentials. |
| Policy edited to add or widen an agent | Inert until approved; no hidden characters or YAML indirection; changes judged on parsed policy; per-agent confirmation; dialog detail. | A human who approves without reading. |
| Approval made with an older binary | Hardened binaries honour only the versioned record, for every section; older binaries cannot parse `agents:`. | An old binary still approves old-format policies for itself. |
| Approval forged by planting a trust item | Gains nothing where secrets are readable anyway. On macOS, provenance check plus a test that gates phase 0. | macOS: unknown until the test is run. |
| Revocation undone, lost or not noticed | Approval never lifts one; explicit `unrevoke` with presence; set bound to the record by digest; one lock for all writers; broker re-checks within 2 seconds, including open responses. | Record, set file and audit log all deleted together: the agent then needs fresh confirmation by name. |
| Unaudited access, or history removed | Audit written first, failure denies; separate agent log that denies when full; chain head anchored in the trust store; aggregated denials list what was tried. | Profile B relies on the backend. |
| Redaction used to confirm guesses | `use` refused for secrets under 16 bytes. | Long but guessable secrets. |
| Agent runs code as the human through the broker | No command execution for agents. | None known. |
| Clock tampering extends expiry | Not addressed. | Requires control of the broker host's clock. |

## 13. Open items and decisions

Open technical items:

1. **The macOS planting test** (section 6, item 8). It gates phase 0.
2. **A broker for CI** running on federated identity, if containment in
   CI is wanted.
3. **Upgraded connections.** Refused for agents in this revision. If
   they are wanted later they need their own design.

Decisions for the maintainer:

1. Accept that same-user agents get no identity? Recommended: yes.
2. Accept that an agent in a container you run yourself is also every
   program running as you, and say so at approval? The alternative is to
   offer only `unix` with a separate account, which is stricter and much
   less convenient. Recommended: accept, with the warning.
3. Ship `read` at all in the first release, or `use` only? Recommended:
   `use` only, since `read` gives no containment.
4. Maximum enrolment lifetime. Proposed: 90 days.
5. Require a human to start the broker, with no login service?
   Recommended: yes for the first release.

## 14. Delivery in phases

0. **Approval hardening** (section 6): the single versioned record, the
   macOS provenance check and its test, the one-time re-approval on
   upgrade. Stands alone; fixes current weaknesses.
1. **Federated mode** (Profile B): JWT and web-identity authenticators
   for the remote providers with no stored credential, platform token
   sources, flag-only selection, token lifetime checks, backend selection
   in the config floor.
2. **Policy model**: `agents:` schema and validation, summary,
   `nokey agent enroll | list | revoke | unrevoke`, the revoked-set
   file, the separate agent audit log. No runtime effect.
3. **Broker and shim**: per-agent endpoints and CAs, `unix` and `key`
   attestation, `use` delivery on Linux and macOS, with host blocking,
   the 2-second re-check and audit-before-release.
4. **`read`, if wanted.**
5. **Windows.**

Each phase needs tests for every fail-closed branch, property tests for
isolation between agents and other callers and for path matching, and
integration tests that an unenrolled, expired, revoked or wrongly
authenticated caller is refused. Specific cases the audits call for: a
hardened binary ignores an approval written under the old key; an
approval never shrinks the revoked set; a second process cannot use the
shim without its credential; an agent entry with an unknown key is
denied; a revocation reaches a running broker and cuts an open response.

How the first audit's findings were addressed:

| Finding | Where |
|---|---|
| H1 agent bypasses nokey in Profile B | Section 4, Profile B restated |
| H2 gate waiver not checkable; backend redirect | Section 4, flags only, token checks, config floor |
| H3 `unix` forgeable | Section 5, restricted |
| H4 `use` does not contain | Sections 1 and 7, literal hosts, method and path scope, redaction, honest summary |
| H5 `read.commands` enforced by attacker | Section 7, removed |
| H6 approval weak or forgeable | Sections 2 and 6; macOS question open in section 13 |
| H7 revocation undone; stale policy | Sections 8 and 9 |
| M1 OIDC bearer and parsing surface | Section 5, broker-side OIDC removed |
| M2 broker start-up and standing | Section 4, Profile A |
| M3 no proxy route across the boundary | Section 4, shim |
| M4 prompt abuse | Section 7, no `approval: always` for agents |
| M5 audit fails open | Sections 8 and 10 |
| M6 misleading summary | Sections 6 and 7 |
| L1 dangling grants | Section 6, item 6 |
| L2 limits do not bound damage; clock | Stated in sections 1 and 12; not fixed |
| L3 shared token store | Section 8 |

How the second audit's findings were addressed:

| Finding | Where |
|---|---|
| N1 whoever controls the sandbox is the agent | Sections 1, 4, 5 and 7; decision 2 in section 13. Stated and mitigated, not eliminated |
| N2 older binary bypasses hardening and erases revocations | Section 6, item 2; section 9. The third audit showed the attack does not exist as described (P11) |
| N3 broker as a route onto the network | Section 4, Profile A |
| N4 method and path limits stepped around | Section 7, tightened and described as best effort |
| N5 audit history rolled out | Sections 8 and 10 |
| N6 text diff misses meaning | Section 6, items 1 and 4 |
| N7 Profile A in CI cannot exist | Section 4, claim removed; section 13 |
| N8 redaction defeated | Section 7, tightened and described as best effort |
| N9 change detection by time and size | Section 8, step 2 |
| N10 expiry needs the approval time | Section 6, item 2; section 7 |
| N11 unspecified details | Sections 4 and 5 |
| Correction on forged approval | Section 2, conclusion 3 |

How the third audit's findings were addressed:

| Finding | Where |
|---|---|
| P1 macOS trusts any item with the right name | Section 2; section 6, item 8. Code check specified; the OS test is still to be run and gates phase 0 |
| P2 revocation undone by the next approval | Section 9; section 6, item 9 |
| P3 shim is an open loopback port | Section 4, shim credential |
| P4 newer restriction dropped by an older broker | Section 7, strict at run time |
| P5 socket replaced by another sandbox | Section 4, one endpoint per agent |
| P6 broker does not learn of revocation; streams outlive it | Section 8, step 2; section 4, no upgrades |
| P7 web content gets the credential | Section 7, never forwarded |
| P8 header-based routing overrides | Section 7, header allowlist; `TRACE` refused |
| P9 audit does not fit the log; log removable without trace | Section 10 |
| P10 record size limit | Section 6, item 2; section 9 |
| P11 two approval anchors | Section 6, item 2. The N2 correction is reflected there |
| P12 separate account reachable by `sudo` or `docker` | Section 5. Stated and warned about, not prevented |
| P13 one CA for every sandbox | Section 4, one CA per agent |
| P14 redaction confirms guesses | Section 7, length floor. Partly: guessable long secrets remain |
| P15 loose ends | Sections 4, 5, 7 and 8 |
