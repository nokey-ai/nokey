# Agent identity: unattended access without weakening the human gate

Status: proposal, not implemented. Written against `main` at `c5ef4af` (v0.12.1).
An attack audit in `agent-identity-audit.md` found problems that must be
resolved before implementation.

## 1. Summary

Today nokey has two kinds of caller: the person at the machine, and "any
program running as that person", which is trusted with nothing. Every
access that is not covered by an `approval: never` rule needs Touch ID, the
login password or a fresh PIN, and where no presence dialog exists the MCP
path fails closed. An agent therefore cannot work unattended, and when it
does work (through an `approval: never` rule) it does so anonymously: the
rule applies to every process running as the user, and the audit log
cannot say which one used it.

This proposal adds a third kind of caller, an **agent principal**, with
these properties:

1. A human approves the agent **once**, at enrolment, with the existing
   presence gate. That approval names the agent, how it proves who it is,
   exactly which secrets it may touch, how, and until when.
2. After that the agent authenticates itself on every session with
   something a same-user process cannot forge, and receives short-lived,
   narrowly scoped access with no prompt.
3. Agents hold no long-lived nokey credential. There is no API key for
   nokey itself.
4. By default the agent never holds the secret value: nokey injects it
   into outbound HTTPS requests to pinned hosts.
5. Every access is audited under the agent's identity, and a single
   command revokes an agent at once.

Human approval is not removed. It moves from each access to each
delegation, which is the same shift OAuth made from passwords to consent
grants.

## 2. The constraint that decides the design

An identity is only worth something if another party cannot claim it. The
threat model (`openwiki/security/threat-model.md`) already says that a
process running as the user can run `nokey`, fake a TTY, answer its own
MCP elicitation and rewrite `~/.config/nokey`. Checked against the storage
backends in `crates/nokey-provider`:

| Backend | Can a same-user process read secrets without nokey? |
|---|---|
| macOS dedicated keychain | No prompt-free read: item ACLs trust only nokey's signing identity (Team ID `9RGYS99MSY`). |
| Linux Secret Service | Yes. Any process on the session bus can read an unlocked collection. |
| Linux `keyctl` (user scope) | Yes. Any process with the same UID. |
| Windows Credential Manager | Yes. Any process in the same logon session. |
| JWE `file` | Only with the passphrase. |

Two conclusions follow, and the rest of the design is built on them.

**A same-user agent cannot be given a meaningful identity.** Whatever
credential it holds, every other process running as that user can read or
use too, and on three of five backends it does not need nokey at all. A
key file in `~/.config`, an environment variable, or a "client secret"
would be identity theatre. This proposal does not offer one.

**The component that decides must sit outside the agent's reach.** Either
the agent is isolated from the keyring by the OS (another UID, a
container, a VM) and talks to nokey across that boundary, or the secrets
live in a remote store that itself verifies the agent's identity. These
are the two deployment profiles below.

## 3. Standards this follows

| Concern | Standard | How it is applied |
|---|---|---|
| Workload identity without a bootstrap secret | SPIFFE (ID, JWT-SVID, Workload API) and SPIRE's Unix workload attestor | Identity is attested by the platform or the kernel, not presented as a shared secret. Principal names are SPIFFE-ID shaped. |
| Federated identity tokens | OpenID Connect Discovery 1.0, RFC 7517 (JWKS), RFC 7523 (JWT assertions as grants) | Platform-issued OIDC tokens (GitHub Actions, Kubernetes, cloud metadata, SPIRE) are verified against the issuer's published keys. |
| JWT validation rules | RFC 8725 (JWT BCP) | Algorithm allowlist, exact `iss`, mandatory `aud`, `exp`/`nbf` with bounded skew, no `none`, no symmetric algorithms. |
| Exchanging an identity for scoped access | RFC 8693 (Token Exchange), including the `act` (actor) claim | The agent's assertion is exchanged for a short-lived nokey lease; audit records agent and delegating human separately. |
| Stolen-token resistance | RFC 9449 (DPoP), RFC 7638 (JWK thumbprint) | Leases are bound to a key the agent proves it holds, or to the kernel-attested connection. A copied lease is useless. |
| Fine-grained scope | RFC 9396 (Rich Authorization Requests), RFC 8707 (Resource Indicators) | A lease names specific secrets, hosts and delivery mode, never "all". |
| OAuth hardening | RFC 9700 (OAuth 2.0 Security BCP) | Sender-constrained tokens, exact audience matching, short lifetimes, no bearer tokens in URLs. |
| Architecture | NIST SP 800-207 and 800-207A (zero trust; identity-based policy for workloads) | Per-request policy decision, explicit policy enforcement point, no implicit trust from network location or UID alone. |
| Non-human identity hygiene | OWASP Non-Human Identities Top 10 (2025) | No long-lived secrets, least privilege, mandatory expiry and review, one identity per agent, no human use of agent identities. |
| Agent-specific risk | OWASP Top 10 for LLM Applications 2025, LLM06 Excessive Agency | Scope is the control for a prompt-injected agent; identity alone is not. |

Two notes on fit. The MCP authorization specification (OAuth 2.1) covers
HTTP transports and says stdio servers should take credentials from their
environment, so it does not apply to `nokey mcp serve` as it stands. The
IETF WIMSE working group and the OAuth drafts on agent delegation are
still drafts; this design uses only the published RFCs they build on and
should be re-checked against them before a 1.0 of this feature.

## 4. Two deployment profiles

### Profile A: brokered (developer machine, self-hosted runner)

```
 isolation boundary (other UID / container / VM)
 ┌───────────────────────────┐        ┌──────────────────────────────────┐
 │ agent                     │  UDS   │ nokey broker (runs as the human) │
 │  └─ tools ── HTTPS ───────┼────────┼─▶ authenticate ─▶ policy ─▶ lease │
 │     via broker's proxy    │        │   inject header ─▶ upstream host │
 └───────────────────────────┘        │   keyring, trust store, audit    │
                                      └──────────────────────────────────┘
```

A new long-running command, `nokey broker`, owns keyring access and
listens on a Unix domain socket (a named pipe on Windows, in a later
phase). It never listens on TCP. The agent runs on the other side of an OS
boundary and can reach nothing of nokey's except that socket. The broker
is both policy decision point and enforcement point.

### Profile B: federated (CI, Kubernetes, cloud sandboxes)

```
 ┌─────────────────────────────────────┐      ┌───────────────────────────┐
 │ ephemeral workload                  │      │ Vault / OpenBao / AWS     │
 │  platform OIDC token                │      │  verifies the token,      │
 │  nokey exec / proxy ── login ───────┼─────▶│  applies its own policy,  │
 │         ◀── short-lived session ────┼──────│  returns scoped session   │
 └─────────────────────────────────────┘      └───────────────────────────┘
```

There is no keyring with the human's secrets on an ephemeral runner, and
no human. The secrets live in one of the remote providers added in #111.
nokey presents the platform's identity token to the backend (Vault and
OpenBao JWT auth; AWS `AssumeRoleWithWebIdentity`) and receives a
short-lived session. The backend is the decision and enforcement point,
configured by a human out of band. nokey contributes delivery (proxy
injection, `exec`, redaction) and audit. This requires two new
`Authenticator` implementations in `crates/nokey-provider/src/remote/auth.rs`
that hold **no secret zero**, unlike today's `TokenAuth` and `AppRoleAuth`.

### What is deliberately not offered

An identity for an agent that runs as the same user with no isolation.
Such an agent keeps today's behaviour: human-approved `approval: never`
rules, anonymous, or the human gate. The documentation should say plainly
that isolating the agent is the price of unattended, attributable access.

## 5. Proving identity

An enrolled agent has exactly one attestation method. Each has an
assurance level, and a grant may demand a minimum.

| Level | Method | What is verified | Use |
|---|---|---|---|
| 3 | `oidc` | A platform-signed JWT: signature against the issuer's JWKS, exact `iss`, `aud` equal to this install's audience, pinned claims, `exp`/`nbf`/`iat`. | CI, Kubernetes, cloud, SPIRE. Profile A or B. |
| 3 | `key` | Proof of possession of an enrolled key (Ed25519 or P-256) over a broker nonce, DPoP style. The enrolment stores only the RFC 7638 thumbprint. | Agents with a hardware-backed or sandbox-private key. |
| 2 | `unix` | Kernel-reported peer credentials on the socket (`SO_PEERCRED`; the audit token on macOS): UID, and optionally GID. | Agent running as a dedicated local user or in a container with a mapped UID. |

Rules that make each method safe:

**`oidc`**
- `iss` is compared exactly and must be `https`. The JWKS URL comes only
  from that issuer's discovery document, is fetched without following
  redirects to other hosts, and is refused if it resolves to a loopback,
  link-local or private address unless the enrolment says so (Kubernetes
  API servers). This closes the SSRF path through a hostile enrolment.
- `aud` is mandatory and must equal a per-install value
  (`nokey:<random 128-bit id>`, stored in `LocalTrustStore`), so a token
  the agent sends to any other service cannot be replayed at nokey, and
  the reverse.
- Algorithms: `RS256`, `ES256`, `EdDSA` only. The key type must match the
  algorithm. `none` and all `HS*` are rejected before parsing claims.
- Claim pins are exact string matches. No globs and no prefix matches,
  because loose `sub` patterns are the usual way workload-identity trust
  policies get broken. For GitHub Actions the enrolment command insists on
  the immutable `repository_id` and `repository_owner_id` (names can be
  re-registered) and at least one of `ref`, `environment` or
  `job_workflow_ref`.
- Clock skew allowance is 60 seconds, matching `MAX_CLOCK_SKEW` in
  `session.rs`. A token older than 10 minutes by `iat` is refused even if
  unexpired. `jti`, where present, is remembered until `exp` to stop
  replay within the window.
- JWKS is cached for at most 1 hour and re-fetched once on an unknown
  `kid`. If the keys cannot be fetched, authentication fails.

**`key`**
- The key is generated by `nokey agent keygen` inside the agent's
  environment, in non-exportable storage where the platform has it
  (Secure Enclave, TPM 2.0, the sandbox's own keyring). The human enrols
  the thumbprint over a channel they trust, as with SSH `authorized_keys`.
  There is no trust-on-first-use.
- Each proof signs the broker's fresh nonce, the socket's identity and a
  timestamp. Nonces are single use.

**`unix`**
- The broker refuses to enrol a `unix` identity whose UID equals its own.
  That is the same-user case from section 2.
- UID 0 is refused. Binary path and hash selectors are not offered: the
  usual agent binaries are interpreters, so a path proves nothing about
  what is running.

## 6. Enrolment and policy

Agents and their grants live in `policies.yaml`, so the existing digest
anchor (`__nokey_policy_digest__`) and `nokey policy approve` cover them
with no new trust root. They live in a **new top-level `agents:` section,
not as a new field on existing rules**. The runtime parser
(`policy::parse`) ignores unknown keys, so a `principals:` field on a rule
would be dropped by an older binary and the rule would apply to every
caller. A section an older binary does not know is skipped whole, which
fails closed.

```yaml
agents:
  - id: ci-deploy
    attest:
      oidc:
        issuer: https://token.actions.githubusercontent.com
        claims:
          repository_id: "812345678"
          repository_owner_id: "9876543"
          job_workflow_ref: acme/app/.github/workflows/deploy.yml@refs/heads/main
    expires: 2027-03-22            # required; at most 90 days out
    use:                           # injected by the proxy; agent never holds the value
      - hosts: ["api.github.com"]
        headers: { Authorization: "Bearer $GITHUB_TOKEN" }
    read:                          # value enters the agent's environment
      - secrets: ["NPM_TOKEN"]
        commands: ["npm"]
    limits:
      lease_ttl: 10m               # default 10m, hard cap 1h (MAX_TTL_SECS)
      requests_per_hour: 120

  - id: sandbox-claude
    attest:
      unix: { uid: 1501 }
    expires: 2027-02-20
    use:
      - hosts: ["api.anthropic.com"]
        headers: { x-api-key: "$ANTHROPIC_API_KEY" }
```

Semantics:

- **Default deny.** An agent gets only what its own `use` and `read`
  entries name. Top-level `rules` and `proxy.rules` never apply to an
  agent, and agent grants never apply to a human or anonymous caller.
- **`use` versus `read`.** `use` is proxy header injection to pinned hosts
  over HTTPS, reusing `nokey-proxy` with its SNI and `Host` pinning. The
  agent cannot learn the value. `read` releases the value into the agent's
  side of the boundary, where the agent can copy it. `read` is for tools
  that cannot go through a proxy, and should be paired with credentials
  that are themselves short-lived.
- **No wildcards in agent grants.** Secret names are literal. Hosts follow
  the existing proxy rule validation. `commands: ["*"]` is rejected.
- **No broker-side execution for agents.** The MCP `exec` tools run a
  command as the nokey user. For an isolated agent that would be a way out
  of its sandbox, so the broker never runs commands for an agent. `read`
  hands the value to the nokey client on the agent's side, which runs the
  command there.
- **Mandatory expiry.** An enrolment without `expires`, or with one more
  than 90 days out, fails validation. After expiry the agent is denied
  until a human re-approves. This is the periodic access review.
- **Human-only operations stay human-only.** No agent grant can cover
  `set`, `delete`, `rename`, `import`, `export`, `policy approve`,
  `auth *`, `keychain *`, the proxy CA, or agent enrolment.

`nokey agent enroll` is a convenience that edits `policies.yaml` and then
runs the approve flow. `nokey policy approve` gains a plain-language
summary ahead of the presence dialog, for example:

```
ci-deploy (GitHub Actions, acme/app deploy.yml on main), until 2027-03-22
  may USE  GITHUB_TOKEN at api.github.com      without asking you
  may READ NPM_TOKEN when running npm          without asking you
```

The presence reason passed to `confirm_human` states the number of agents
and of `read` grants, so a change that adds one cannot hide in a long file.

## 7. Sessions and leases

1. The agent connects and authenticates (section 5).
2. It requests a lease for a subset of its grants. The broker evaluates
   the approved policy snapshot, expiry, revocation and rate limit.
3. The broker mints a lease in the existing `TokenStore`
   (`crates/nokey-core/src/token.rs`), extended with `principal`, delivery
   mode and a binding: the DPoP key thumbprint for `oidc` and `key`, the
   connection for `unix`. The lease ID is the existing 256-bit random
   value. TTL defaults to 10 minutes and cannot exceed the existing 1 hour
   cap or the remaining life of the OIDC token.
4. For `use`, the lease is the proxy credential. The proxy checks the
   binding on every request and injects only headers from that agent's
   `use` entries. For `read`, each release is a separate audited request.
5. Policy is re-evaluated on every request through `PolicyStore::current`,
   so an approval change or a revocation takes effect on the next request,
   not at lease expiry.

Leases exist only in broker memory and die with the process, as tokens do
today.

## 8. Revocation and limits

- `nokey agent revoke <id>` writes the ID to a deny list in
  `LocalTrustStore` and drops its live leases. Revoking only adds a gate,
  so it needs no presence check and works from any terminal, in line with
  the rule that anything may tighten. Undoing it needs `policy approve`.
- `nokey agent list` shows each agent, its method, grants, expiry and last
  use, read from the audit log.
- Per-agent rate limits are enforced in the broker. Exceeding one denies
  and audits; it does not fall back to a prompt.
- A grant marked `approval: always` keeps the human in the loop for that
  one secret: the broker runs the existing presence dialog, naming the
  agent. This gives step-up for high-value secrets without a second
  mechanism.

## 9. Audit

`AuditEntry` (`crates/nokey-core/src/audit.rs`) gains optional fields,
omitted when empty so existing entries and chain verification are
unaffected:

- `principal`: `agent:<id>`
- `attestation`: `oidc`, `key` or `unix`, plus the issuer and subject, or
  the key thumbprint, or the UID
- `delegated_by`: the user who approved the policy, and the policy digest
  in force
- `delivery`: `use` or `read`
- `lease`: the 6-byte SHA-256 fingerprint already used for tokens

`auth_method` becomes `agent`, alongside today's `pin` and `keyring_acl`.
Denials are recorded with the same fields. As now, names only, never
values. Agent access should refuse to run when `audit.enabled` is false:
unattended access with no record is the one combination this design does
not allow.

## 10. Invariants: what holds, what is amended

| Invariant (`openwiki/quickstart.md`) | Effect |
|---|---|
| Human approval comes only from the OS presence dialog or a fresh PIN. | Holds. Enrolment and every policy change still pass `confirm_human`. An agent's proof of identity is authentication, not approval, and can never satisfy a gate that asks for a human. |
| Files can only add gates. | Holds. Grants take effect only under the approved digest; the audience ID and deny list live in `LocalTrustStore`. |
| Policy and filtering before values. | Holds. Authentication, policy, expiry and limits run before any value is read. |
| Fail closed. | Holds, with new cases: unknown agent, expired enrolment, unreachable JWKS, bad clock, unknown key ID, audit disabled. |
| Names, never values. | Holds. |

One amendment, for Profile B only. Today "no policy means every access
needs a human". On an ephemeral workload there is no human and no keyring
anchor to approve a digest. The human gate is therefore waived only when
**all** of these are true: the backend is remote; the session was obtained
by workload identity with no locally stored credential; and the secret
came from that session. The reasoning is that the gate protects
credentials held on the human's behalf, and such a session holds none: an
attacker who can rewrite the config on that runner already has the same
platform token and could call the backend directly. The waiver can never
reach the local keyring or a remote backend unlocked by a keyring-held
secret zero, so a config file still cannot loosen a gate on anything the
human stored.

## 11. Threats and responses

| Threat | Response |
|---|---|
| Another process claims to be the agent | Kernel peer credentials across an OS boundary, a platform-signed token, or proof of possession of a non-exportable key. Same-user identities are not offered. |
| A lease or OIDC token is stolen | Leases are bound to a key or connection. OIDC tokens are audience-bound to this install, short-lived, and replay-checked. |
| The agent is prompt-injected and misuses its own access | Identity cannot help here. Scope does: literal secrets, pinned hosts, `use` by default, rate limits, expiry. The approval summary shows the human the full blast radius. |
| A program edits `policies.yaml` to add or widen an agent | Inert until a human passes `nokey policy approve`. |
| An older nokey binary reads the new policy | The `agents:` section is ignored whole; no grant leaks to other callers. |
| A fake broker collects agent tokens | The socket sits in a directory owned by the broker's user with mode `0700` or a dedicated group; the agent's token is audience-bound and DPoP-bound, so a captured copy cannot be replayed to the real broker or elsewhere. |
| A hostile enrolment points the JWKS fetch at an internal address | HTTPS only, no cross-host redirects, private address ranges refused by default, and enrolment itself needs a human. |
| The token issuer is compromised | Out of nokey's control. Bounded by exact claim pins, per-agent scope, expiry, and one-command revocation. |
| The agent uses the broker to run code as the human | The broker never executes commands for agents. |
| A `read` secret is exfiltrated | Accepted and stated at approval time. Prefer `use`; pair `read` with short-lived upstream credentials. |
| Flooding the broker | Per-agent rate limits, bounded connection count, authentication before any keyring access. |

## 12. Delivery in phases

1. **Federated login (Profile B).** JWT and web-identity authenticators
   for the remote providers, token sources for GitHub Actions, Kubernetes
   projected tokens and a file path, wiring of remote backends into the
   CLI, and the narrowly scoped gate waiver. Smallest change, largest
   immediate value: CI and cloud sandboxes work unattended with no stored
   secret. JWT verification lands here and is reused later.
2. **Policy model.** `agents:` schema, validation, approval summary,
   `nokey agent enroll | list | revoke`, audit fields. No runtime effect
   yet, so it can be reviewed alone.
3. **Broker with `unix` attestation and `use` delivery** on Linux and
   macOS. Leases, binding, rate limits.
4. **`oidc` and `key` attestation at the broker**, DPoP binding, `read`
   delivery.
5. **Windows** named-pipe transport and hardware-backed `keygen`.

Each phase needs unit tests for every fail-closed branch, property tests
for claim matching and policy isolation between agents and humans, and
integration tests that an unenrolled, expired, revoked or wrongly bound
caller is refused. JWT handling should use `ring` or the RustCrypto crates
already in `Cargo.lock`, with any new dependency passing `cargo deny`.

## 13. Decisions needed

1. **Is "no identity for same-user agents" acceptable?** It is the main
   usability cost. The alternative, trusting a macOS code signature of the
   agent binary, would be level 1 at best and open to any process that can
   drive that binary. Recommendation: do not offer it.
2. **Which profile first?** Recommendation: Profile B (phase 1), since it
   needs no new daemon.
3. **Maximum enrolment lifetime.** Proposed 90 days.
4. **Should agent access require audit logging?** Proposed yes.
5. **Is `read` wanted at all in the first release**, or `use` only?
