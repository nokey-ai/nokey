# Agent identity: unattended access without weakening the human gate

Status: revision 7. Phases 0, 2 and 3 of section 14 are implemented: the
policy model, and the broker for **Linux only**. Federated mode (Profile B),
macOS and Windows are not. Section 15 lists where the implementation differs
from the text of revision 6, which is otherwise kept as it was audited.

Revisions 1 to 5 were each audited from an attacker's view in
`agent-identity-audit.md`. Revisions 6 and 7 have not been through such an
audit; the code has had one security review, whose findings are fixed except
for the one at the end of section 15. The standards and the alternatives were looked at again for revision 7,
in [agent-identity-plan.md](agent-identity-plan.md). A broker on macOS is on
hold until open questions have been tested on a Mac (section 13). The table at
the end of section 14 maps every audit finding to where it stands.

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
3. nokey issues the agent nothing it could leak. The agent's own key or
   account is its identity, it is useless outside its sandbox's endpoint,
   and it expires with the enrolment.
4. Every access is recorded under the agent's identity before it happens.

What this does **not** do, stated first because earlier revisions
overstated it:

- **It does not protect an agent's grants from other programs running as
  you.** Enrolling an agent gives everything that agent may use to every
  process running under your account on that machine, unattended, for as
  long as the enrolment lasts and possibly after. On Linux with
  Secret Service or `keyctl`, those processes can already read every
  secret without nokey, so this gives them nothing new. With nokey's
  encrypted file backend, or on macOS, it does.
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

The exception is **forging a new approval**. Where the platform protects
stored secrets from a process running as you, that process must not be
able to enrol an agent or approve a policy without the presence check,
because that would remove the human gate from every secret.

What that means per platform:

- **Linux and Windows.** Secret Service, `keyctl` and Windows Credential
  Manager let a same-user process read and write nokey's items directly.
  It can therefore forge an approval, and gains nothing by it, since it
  can read the secrets anyway. The exception is not claimed here. The
  approval still matters against the agent and other sandboxes, which
  cannot reach the keyring, and it still has to show the human truthfully
  what they are approving.
- **The encrypted file backend.** The approval record is inside the
  encrypted file, so forging one takes the passphrase. But a running
  broker holds the granted secrets in use without it, so here enrolling an
  agent does give a same-user process access it did not have. nokey says
  so at enrolment when this backend is configured.
- **macOS.** The exception is the whole question. The fourth and fifth
  audits found that it does not hold as designed, so no broker is
  specified for macOS until it does.

Why the rest is conceded: the fourth audit showed that state the broker
keeps cannot be defended from this attacker even on macOS. The dedicated
keychain is a file that user owns, and an old copy put back passes every
check (finding Q1). Four revisions tried to make revocation hold and each
attempt added machinery that the next audit broke.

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
drafts are not final. What they and newer guidance from Microsoft, the CNCF
and NIST ask for is compared with nokey in
[agent-identity-plan.md](agent-identity-plan.md).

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
  does today. On Linux there is no system dialog, so this is the nokey
  PIN, typed at a terminal; a PIN must be set before an agent can be
  enrolled. Before asking, nokey prints when the policy was approved, the
  agents it enrols, and any grant whose secret is missing or too short.
  There is no start-at-login service in the first release.
- **It stops after 7 days** and has to be started again by a human, so a
  forgotten broker does not serve for the length of an enrolment.
- **It touches the keyring only at start.** With the human present, it
  reads the approval record, the secrets named in agent grants, the CA
  keys and the audit key, and holds them in zeroizing memory in a process
  marked non-dumpable. After that it never reads the keyring again.
  This is deliberate: a keyring can lock while the broker runs, and a read
  would then let an agent put a prompt on the screen whenever it liked and
  stall every other agent on it. The MCP server already keeps the secrets
  it has read for its lifetime.
- **It works from a snapshot.** The policy is the one approved when the
  broker started. If `policies.yaml` no longer hashes to that approval,
  every agent is denied until a human restarts the broker.
- **It does not go on serving a secret you changed or deleted.** `set`,
  `delete`, `rename`, `import` and the `keychain` commands append the
  secret's name to a deny-only file, `agents.stale`, before the change and
  again after it, and refuse to make the change if they cannot. The broker
  notes how long that file is before it reads any secret. From then on,
  any later line naming a secret in an agent's grants denies that agent
  until the broker is restarted; so does the file getting shorter. Writing
  twice means a broker that starts
  in the middle of a change also notices. A secret changed with another
  tool is not noticed until restart.
- **A missing secret denies one agent, not all.** If a granted secret is
  absent or under 16 bytes at start, that agent is denied and the others
  are served.
- **It is not a way onto the network.** For an agent it forwards only to
  the literal hosts in that agent's grants, on port 443 unless the grant
  names another, and refuses everything else. The existing proxy forwards
  unmatched hosts unless `block_unmatched` is set; for agents blocking is
  not optional. A granted name whose connected address is loopback,
  link-local or private is refused unless the grant says
  `private_address: true`, which the approval summary shows.
- **No upgraded connections.** WebSocket and other upgrades are refused.
- **A response may take as long as it needs, but stays revocable.** While
  one is in progress the broker repeats the checks in section 8, steps 2
  and 3, every 2 seconds and ends it if they fail. It is also ended after
  60 seconds with no data from the host.
- **Limits before authentication.** A bounded number of connections and a
  short deadline to authenticate.

**One endpoint per agent**

Each enrolled agent has its own directory holding its socket and its CA
certificate. Each has **its own CA**, constrained to that agent's hosts;
today one CA covers all proxy rules and is replaced when a new host is not
covered (`crates/nokey-proxy/src/ca.rs`), which shared would break every
sandbox whenever one agent changed.

The directories sit under a parent that only the broker's account can
enter (mode 0700, every ancestor owned by root or that account and
writable by no one else). The broker checks this at start and refuses to
run otherwise.

| Sandbox | How it reaches its directory | First release |
|---|---|---|
| Linux container | The agent's own directory is bind-mounted read-only into that one container. The mount bypasses the 0700 parent, so the directory can be 0755 and the socket 0666: whatever user the container runs as can connect, and no other account on the host can reach it. | Yes |
| Separate Linux account | The agent's directory has a second location outside that parent, in a root-owned path, with an ACL (`setfacl`) giving that one account search on the directory and write on the socket. | Yes |
| Anything on macOS | On hold (section 13). | No |

**What counts as a sandbox.** The broker cannot check this, so enrolment
prints it. A container is a boundary only if it does not share the host's
process, network or user session, is not privileged, and does not mount
the home directory, the container engine's socket, or the session bus. A
container with any of those can act as the human, and section 2 applies.
A separate account is a boundary only if it cannot use `sudo` to become
the human.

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
- For a container that is discarded after each run, the agent's key goes on
  a volume mounted only into that container. Otherwise every run would need
  a new enrolment.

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

Status: items 1 to 5 are implemented, with the parts of 8 and 9 that apply
before agents exist: a rule summary above the prompt, and denials that no
longer suggest approving more. "Today" below means before that change. Items
6 and 7, and the grant checks in item 9, wait for `agents:` entries.

These changes stand alone and close weaknesses that exist today. Items 1
to 9 apply to every platform. They make sure that what the human approves
is what they were shown.

1. **Reject what cannot be shown faithfully.** `parse_strict` refuses a
   file containing control characters other than newline and tab, Unicode
   bidirectional or format characters, or YAML anchors, aliases, merge
   keys and tags. Today `approve_policy` prints the raw bytes, so terminal
   escape sequences can hide a line.
2. **One versioned approval record.** A hardened binary writes
   `__nokey_policy_approval_v2__`: a schema version, the policy digest and
   the approval time. Hardened binaries honour only this record, for every
   section of the policy.
3. **Retire the old record at every approval.** Each approval by a
   hardened binary overwrites `__nokey_policy_digest__` with a value that
   can never match a file, including when the policy turns out to be
   approved already. Otherwise older releases would go on honouring the
   policy approved at upgrade time, and an approval made with an old
   binary after a downgrade would stay valid. The rule for any later
   schema change is the same: a binary honours its own record and
   overwrites those it supersedes.
4. **One-time re-approval on upgrade.** An existing approval is not
   carried over. nokey shows the whole policy and says it has no trusted
   earlier version to compare with. It does not say whether the file has
   changed, because the only evidence would be an item it cannot verify.
   It also says that an older proxy or MCP server still running keeps the
   rules it started with, or stops working, until restarted.
5. **Show a diff.** After an approval nokey saves a copy as
   `policies.approved.yaml` and uses it as the base next time only if it
   hashes to the recorded digest.
6. **Decide what changed from the parsed policies, not the text**, and
   confirm each new or changed agent separately, with its summary. With
   no trusted base, every agent counts as new.
7. **Treat every agent entry the same, revoked or not.** A revoked agent
   gets the same validation, the same comparison and the same confirmation
   as a live one, and is marked as revoked in the summary. The digest
   covers its entry, so skipping it would let someone rewrite the entry,
   have it approved unseen, and then lift the revocation.
8. **Put the substance where the human confirms**: the number of agents
   and the ID of every agent added or changed, in the dialog where there
   is one and directly above the PIN prompt where there is not.
9. **Stop coaching, and refuse dangling grants.** A denial given to an
   agent never suggests running `nokey policy approve`, unlike
   `Denial::hint` today. Approval fails if a grant names a secret that is
   not stored. Afterwards, creating a secret whose name appears in an
   approved agent grant asks for confirmation and names the agent; today
   `set` and `import` ask only when replacing one.

**On macOS**, approval also has to be proof against a process running as
the human, which on that platform cannot otherwise read the secrets.
Revisions 4 and 5 proposed checking who created the approval record. The
fifth audit showed that the proposed check rejects items nokey itself
wrote (R4), because the list it inspects is changed by normal use. So
that check is withdrawn, and nothing replaces it yet. What is known is the
requirement: the record has to be authenticated by something that neither
an earlier nokey release nor a system tool can write. A keychain access
group tied to a new entitlement is the candidate to test. Until something
meets that requirement on a real Mac, items 1 to 9 ship on macOS as
improvements, and no broker does.

## 7. Enrolment and policy

`nokey agent enroll <id>` is how an agent is normally added. It takes the
key thumbprint or account, the hosts, headers, optional methods and
paths, limits and expiry, writes the entry below into `policies.yaml`,
prints what a sandbox must not share (section 4), and runs the approval in
section 6. Editing the file and running `nokey policy approve` does the
same. Neither works without a human.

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
- **Never forwarded, on any grant:** `TRACE`, and upgrades.
- **Not for browsers.** A page loaded in a browser inside the sandbox could
  send requests to a granted host and have the header added. A request is
  refused if it carries `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Dest`.
  `Sec-Fetch-Mode` alone is accepted, because Node's built-in `fetch` is
  understood to send it. `Referer` is removed, not refused, because Go's
  client is understood to add it on redirects. Both need confirming with
  the real clients before this ships. A grant can set `browser: true` to
  allow browsers, and the summary says what that means. A browser too old
  to send these headers is not recognised on a plain image or script
  request; the answer is not to run one in the sandbox.
- **Not for short secrets.** A `use` grant is refused, at approval and
  again when the broker loads the secret, for a value under 16 bytes.
- **Response redaction, also best effort.** The broker removes `Range`,
  asks for an unencoded response and refuses a compressed one, and redacts
  the injected values from body, headers and trailers. This is new code:
  the existing proxy does not redact responses.
  - It **holds back a constant number of bytes**, one less than the
    longest form of the secret it looks for, whatever the content. The
    existing redactor holds back only when the tail begins a secret
    (`Redactor::pending_len`), and that difference in timing would tell an
    agent whether its guess was a correct prefix.
  - Held bytes are released when more data arrives or the response ends,
    **never because of a pause**. Releasing on a pause would let a host
    that stops halfway through a secret have the first half through.
  - Since redaction changes the length, `Content-Length` is removed and the
    body is framed again.
  - The cost: the last few hundred bytes of a stream lag behind until more
    arrives, so an API that sends one event and then goes quiet is served
    late. A download that is interrupted starts again from the beginning.
- **No `approval: always`** in agent grants, as `validate_proxy_rules`
  already refuses it for proxy rules. A secret that needs a human each
  time should not be granted to an agent.
- **No broker-side command execution for agents.** It would run code as
  the broker's user.
- **Mandatory expiry**, at most 90 days after the recorded approval time.
- **Human-only operations stay human-only**: `set`, `delete`, `rename`,
  `import`, `export`, `policy approve`, `auth *`, `keychain *`, the proxy
  CA, `agent enroll`, `agent unrevoke` and starting the broker.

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
   under; read `agents.revoked` (section 9) and `agents.stale` (section 4).
   The result may be reused for at most 2 seconds. A mismatch denies every
   agent. So does either file being unreadable or containing a line that
   does not parse. A missing file counts as empty.
3. Check the agent is not expired, not revoked, and has no stale secret.
4. Match the request against the agent's grants and rate limit.
5. **Write the audit entry. If that fails, deny.**
6. Only then inject the header.

Steps 2 and 3 are repeated every 2 seconds while a response is in
progress, and a failure ends it. No step reads the keyring. Nothing is
issued to the agent that outlives the connection. Agent state is separate from the MCP `TokenStore`, whose
`list_tokens` tool returns token IDs with no gate.

## 9. Stopping an agent

- **`nokey agent revoke <id>`** adds the agent's ID and its thumbprint or
  UID, taken from `policies.approved.yaml`, to a plain file,
  `agents.revoked`. The broker reads that file on each check, so the
  agent is denied, and any response in progress ended, within about 2
  seconds. The line is added by writing a new file and renaming it into
  place, so the broker never sees half a line. No keyring item is
  written, no lock is held across a dialog, and no presence check is
  needed, because a file that only denies can only add a gate.
- **What it stops.** The agent and every other sandbox, at once.
- **What it does not stop.** A process running as you can delete the
  line, restore an older state, or use the grant itself. nokey does not
  try to prevent that (section 2). `agent revoke` prints: "To end this
  access for certain, rotate the secret at the service that issued it."
- **Revoking changes nothing about approval.** A revoked agent's entry is
  still checked, compared, confirmed and shown (section 6, item 7). It
  stays revoked through any number of approvals.
- **`nokey agent unrevoke <id>`** shows the agent's full current summary,
  then removes the line after `confirm_human`. It refuses if the entry has
  changed since it was last approved.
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
| Human approval comes only from the OS presence dialog or a fresh PIN. | Holds, and approval is hardened. On Linux it is always the PIN. An agent's proof of identity is never accepted where a human is required. |
| Files can only add gates. | Holds for granting. Grants need the versioned approval record; the revocation file only denies; federated mode cannot be switched on from a file. **Amended:** removing a line from the revocation file loosens, and only the `unrevoke` command checks for a human. This follows from section 2. |
| Policy and filtering before values. | Holds, with audit added before injection. |
| Fail closed. | Holds, with new cases: policy or secret changed since the broker started, unknown, expired or revoked agent, unreadable revocation file, failed or full audit log, unknown key in an agent entry, newer record schema. |
| Names, never values. | Holds. |

A federated invocation (Profile B) has no human gate, for the reason in
section 4. It cannot reach the local keyring.

## 12. Threats and responses

| Threat | Response | Residual risk |
|---|---|---|
| Another sandbox or account acts as the agent | One socket per agent, reachable by one sandbox; key proof or peer UID per connection; shim requires its own credential. | Anything inside the agent's sandbox is the agent. |
| A process running as you uses, keeps or restores an agent's access | **Not defended.** Stated at approval and at revocation. | The agent's grants, unattended. On Linux it can read every secret already, except with the encrypted file backend. |
| A process running as you forges an approval | Linux and Windows: not defended, and gains nothing. macOS: no broker until this holds. | macOS approval of ordinary policies is as strong as it is today. |
| An entry is changed while revoked and approved unseen | Revoked entries are confirmed like any other; `unrevoke` shows the summary and refuses a changed entry. | None known. |
| A sandbox that is not one | Enrolment states what must not be shared. | Not checked by nokey. |
| The sandbox uses the broker to reach the network | Only granted literal hosts; private addresses refused unless the grant says so. | None known. |
| Web content in the sandbox reaches a granted host | Requests carrying `Origin`, `Sec-Fetch-Site` or `Sec-Fetch-Dest` are refused. | Browsers too old to send them; a non-browser tool following a redirect to a granted host. |
| Misdirected agent misuses its access | Literal hosts, method and path limits with a header allowlist, no `TRACE`, no upgrades, required rate limits, expiry, truthful summary. | Full power of the credential at the host. |
| Value recovered through `use` | Redaction with constant hold-back; no ranges; no compressed responses; 16-byte floor. | Custom encodings; guessable long secrets; a service that issues new credentials. |
| Broker keeps using a changed or deleted secret | `agents.stale` denies the agent within 2 seconds; the broker stops after 7 days. | Changes made with other tools, until restart. |
| Agent raises prompts or stalls others | The broker never reads the keyring after start; no `approval: always`; per-agent logs and budgets. | None known. |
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
  sandboxes, not against a process running as the human (after the
  fourth audit).
- Specify the broker for Linux first (after the fifth audit).

Proposed and still the maintainer's to confirm:

1. Same-user agents get no identity.
2. `use` only in the first release; no `read`.
3. Enrolment lasts at most 90 days.
4. A human starts the broker, and it stops after 7 days; no login service;
   a policy or secret change takes effect at the next start.
5. On Linux, a PIN must be set before an agent can be enrolled.

Open technical items:

1. **macOS.** Whether an approval can be made proof against a process
   running as the human has to be tested on a Mac, together with the two
   findings withheld from the fifth audit. The outcome decides whether
   there is a broker on macOS. Containers there have a further problem: a
   host Unix socket cannot be connected to from the Linux VM they run in.
2. **Client behaviour.** Tested: `fetch` in Node 22, Go's `net/http`
   following a redirect, Python's `urllib` and curl are all served. Other
   clients were not tried.
3. **A broker for CI**, if containment there is wanted.

## 14. Delivery in phases

0. **Approval hardening** (section 6, items 1 to 9), on every platform.
   Stands alone and fixes current weaknesses.
1. **Federated mode** (Profile B): authenticators for the remote
   providers that hold no stored credential, platform token sources,
   flag-only selection, token lifetime checks, backend selection in the
   config floor.
2. **Policy model**: `agents:` schema and validation, summary,
   `nokey agent enroll | list | revoke | unrevoke`, `agents.stale`,
   per-agent audit logs. No runtime effect.
3. **Broker and shim on Linux.**
4. **macOS**, only if the tests in section 13 allow it, and with its own
   design for authenticating the approval.
5. **Windows.**

Phases 0 and 1 do not depend on each other.

Each phase needs tests for every fail-closed branch, property tests for
isolation between agents and other callers and for path matching, and
integration tests that an unenrolled, expired, revoked or wrongly
authenticated caller is refused. Specific cases the audits call for: a
hardened binary ignores the old approval key and an old binary no longer
finds a matching one; a second account cannot use the shim without its
credential; an agent entry with an unknown key is denied; a revocation
reaches a running broker within 2 seconds; one agent filling its log does
not affect another; the broker makes no keyring call after start; a
revoked entry that is edited is confirmed at the next approval; a changed
secret stops being served within 2 seconds, also when the broker starts in
the middle of the change; redaction timing does not depend on content.

Where each audit finding stands:

| Findings | Standing in revision 6 |
|---|---|
| H1, H2, N7 | Profile B restated as backend-enforced; flags only; no containment in CI. Section 4. |
| H3, N1, P12 | `unix` restricted to real accounts outside subordinate ranges. Use by a process running as you is not defended. Sections 2 and 5. |
| H4, N4, N8, P8, P14, Q7 | Literal hosts, method and path limits, header allowlist, redaction with constant hold-back, 16-byte floor, all best effort. Section 7. |
| H5 | `read` grants are not in the first release. Section 7. |
| H6, N2, N6, M6, P11, Q4 | Hardened approval, one record, old record retired at every approval. Section 6. |
| P1, Q2, R1, R2, R4 | macOS only. The provenance check is withdrawn; no macOS broker until an approval can be authenticated there. Sections 2, 6 and 13. Open. |
| H7, P2, P6, P10, Q1, Q5 | Revocation is a plain deny file seen within 2 seconds. Durability against a process running as you is not defended; rotate the secret. Sections 2 and 9. |
| M1 | Broker-side OIDC not offered. Section 5. |
| M2, Q3 | Human starts the broker; it reads the keyring only then. Section 4. |
| R3 | Revoked entries are confirmed like any other. Section 6, item 7, and section 9. |
| R6 | No fixed cut; idle limit and repeated checks; re-framed bodies; latency stated. Sections 4, 7 and 8. |
| R7 | `agents.stale`, a 7-day limit, and confirmation when a granted name is created. Sections 4 and 6. |
| R8 | Credential wording, `agent enroll`, socket modes, malformed files, responses in progress, old record and old processes. Sections 1, 4, 6, 7, 8 and 9. |
| M3, P3, P5, P13, Q8 | Shim with its own credential; one socket and one CA per agent; supported sandboxes and their socket modes listed. Section 4. |
| M4 | No `approval: always` for agents. Section 7. |
| M5, N5, P9, Q6 | Audit before injection; per-agent logs, caps and denial budgets; crash repair. Deletion by a process running as you is not defended. Section 10. |
| N3 | Broker forwards only to granted hosts. Section 4. |
| P4 | Strict parsing at run time. Section 7. |
| P7, Q9, R5 | Browser-sent requests refused unless the grant opts in; ordinary clients accepted. Section 7. |
| N9, N10, N11, P15, Q10 | Hash checks, recorded approval time, context string, connected-address check, `private_address` key, re-framed bodies, idle limit. Sections 4, 5, 6, 7 and 8. |
| L1 | Dangling grants refused. Section 6, item 9. |
| L2 | Limits do not bound damage; clock is trusted. Stated, not fixed. |
| L3 | Agent state separate from the MCP token store. Section 8. |

## 15. What the implementation does differently

Sections 4 to 7 describe nokey as of 0.13. Since then proxy rules can be
limited to methods and paths, the proxy blocks responses that reflect a
credential, and MCP requests on Linux are approved in a PIN dialog. None of
this changes the design: the broker has its own, stricter checks, and starting
it still takes the PIN at a terminal.

| Subject | Revision 6 | As built |
|---|---|---|
| Name in the audit log | `principal`, form not given | `spiffe://<install ID>.nokey.internal/agent/<agent ID>`. It is a name only; nokey issues no SVID. The install ID is random and is kept in `agent-state/install.id`. |
| Who answers for an agent | `delegated_by`, the approving user | A required `sponsor`, recorded with the digest of the approved policy. `purpose` is optional. |
| Correlating with the service | Not covered | Every answer carries `X-Nokey-Request-Id`, which is in the audit entry. |
| Key algorithm names | Ed25519 or P-256 | `Ed25519` and `ES256`. `EdDSA` is refused, because RFC 9864 deprecates it. |
| `expires` | A date | 00:00 UTC at the start of that day, at most 90 days after the approval. |
| Directory of an agent with its own account | ACL set with `setfacl` | `/var/lib/nokey/agents/<id>`, made once by an administrator with mode 0750 and the account's group. `--unix-dir` names another parent. |
| The shim's password | In a private file | Never written to a file. It is in the environment of the command the shim runs, or printed. |
| A full log | "Until a human archives it" | `nokey agent archive-log`, which asks. |
| A damaged log | Not covered | Stops that agent only. |
| Policy changed while the broker runs | Denied until restart | The same, and it stays denied if the old text is put back. |
| Enrolling with no policy file | Not covered | The new file also gets a rule that matches every command and always asks, so `nokey exec` works as before. |
| Commands that mark a secret as changed | `set`, `delete`, `rename`, `import`, `keychain` | Also `remote push` and the MCP tool that renames. Of `keychain`, only `restore`; the others move or relabel the same values and matter only on macOS. || Secrets that can't be granted | Shorter than 16 bytes | Also those that begin or end with a space or line break. A host drops the space, so what it repeats would not be recognised. |

Known and not fixed: another local account that shares the shim's loopback
can hold all of its connections for up to 10 seconds at a time without knowing
the password. That delays the agent. It gives no access.
