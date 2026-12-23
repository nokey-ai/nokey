# Attack audit of the agent identity proposal

Audits **revision 1** of `agent-identity.md` as an attacker would, against
`main` at `c5ef4af`. Revision 2 of the design responds to every finding
here and lists where at the end of its section 14; the second audit at the end
of this file covers that revision. Each finding says what the attacker does, why it works, and
what would close it. "Confirmed" means checked in this repository's code;
"reasoned" means it follows from how the platform behaves and was not
executed here.

**Verdict: do not implement the proposal as written.** Seven findings
break a claim the design makes. None is fatal to the approach, but
together they change the schema, drop one attestation method from the
first release, and narrow what Profile B may promise.

Attackers considered:

- **A1, the enrolled agent itself**, prompt-injected or malicious, inside
  its sandbox.
- **A2, another sandboxed workload** on the same host or CI job.
- **A3, a process running as the human** on the broker's machine.
- **A4, a network attacker** between nokey and an issuer or backend.

## High

### H1. In Profile B the agent can go around nokey entirely

*Attacker A1. Reasoned.* The design says the agent "never holds the
secret value" by default (summary point 4). In Profile B the identity is
the platform token, and the agent can fetch that token itself: in GitHub
Actions any step in a job with `id-token: write` can request one, and in
Kubernetes any container that mounts the service account token can read
it. The agent then logs in to Vault or AWS directly and reads raw values.
nokey's proxy is not in the path, so `use` delivery, redaction and
nokey's audit protect nothing.

It also follows that the identity belongs to the whole job or pod, not to
the agent: every third-party action and every dependency's install script
in that job is the same principal.

Fix: state that in Profile B every grant is equivalent to `read` and that
the backend's policy is the only control. Offer real `use` semantics only
where the token is out of the agent's reach, which means nokey runs in a
separate container or pod that alone holds the token. That is Profile A
across a pod boundary and should be described as such.

### H2. The Profile B gate waiver cannot be checked by a machine

*Attacker A3. Confirmed in part.* The waiver applies when the session
came from "workload identity with no locally stored credential". nokey
cannot tell a short-lived projected token from a long-lived JWT someone
saved to a file; a legacy Kubernetes service account token never expires.
Point the token source at such a file on a laptop and every same-user
process gets unattended access, which is the situation the human gate
exists to prevent.

Two related problems. `default_backend` is not among the settings the
config floor protects (`ConfigFloor` in `crates/nokey-core/src/floor.rs`
covers audit, session TTL, auto-mint, redaction and `require_auth` only),
so a process can repoint nokey at a server it controls. nokey then (a)
posts the platform token to that server, which can replay it at the real
backend while it is valid, and (b) injects attacker-chosen values under
trusted names into commands the human runs, so a deploy script uploads to
the attacker's account.

Fix: the waiver needs explicit human approval recorded in the trust
store, like the config floor, on any machine that has nokey trust state.
Accept only tokens fetched at run time from a platform endpoint, with
`exp` present and `exp - iat` at most 1 hour. Add the backend selection
and address to the config floor.

### H3. `unix` attestation is forgeable where it is most likely to be used

*Attackers A2 and A3. Reasoned.* The design trusts the peer UID when it
differs from the broker's.

- **Rootless containers.** Podman and rootless Docker map container UIDs
  into the user's own subordinate range from `/etc/subuid`. Any process
  running as that user can enter a user namespace with `newuidmap` and
  take any UID in that range. So an "agent UID" inside the range is
  reachable by every other rootless container of that user and by A3. The
  check "UID differs from mine" passes while giving no isolation.
- **Rootful Docker.** Any container can be started with `--user 1501`.
  Whoever may run containers may be any UID.
- **Socket forwarders.** Docker Desktop, Lima and SSH stream forwarding
  proxy the socket. The broker sees the forwarder's UID for every client,
  normally the human's own, so every sandbox looks the same and the rule
  refuses them all. The likely "fix" in the field is to relax the rule.

Fix: refuse UIDs inside any subordinate range of the broker's user;
document that `unix` is valid only for a real, separate local account
connecting with no intermediary; require `key` attestation for anything
that crosses a container runtime or VM.

### H4. `use` delivery does not contain a credential

*Attacker A1. Confirmed in part.* "The agent cannot learn the value" is
true and beside the point:

- **Minting.** With the credential injected, the agent can call any
  endpoint on the pinned host, including those that issue new
  credentials: IAM access keys, deploy keys, new API keys, added
  collaborators. It then holds a long-lived credential of its own that
  survives revocation of the enrolment.
- **No method or path scope.** `validate_proxy_rules` in
  `crates/nokey-core/src/policy.rs` checks hosts, headers and ports only.
- **Reflection.** Any endpoint that echoes request headers returns the
  value. The proxy does not redact response bodies (no redaction in
  `crates/nokey-proxy/src/server.rs`).
- **Shared hosts.** Host patterns are globs and the design reuses that
  validation. A pattern over a multi-tenant domain sends the header to a
  tenant the attacker owns.

Fix: agent `use` grants take literal hostnames only, plus an optional
allowlist of methods and path prefixes, and the approval summary says
"full API access as this credential" when none is given. Redact the
injected values in responses to agents. Recommend upstream credentials
that are themselves narrowly scoped, and say that revoking an agent does
not undo what it did with the credential.

### H5. `read.commands` is enforced by the attacker

*Attacker A1. Reasoned from the design.* The design hands a `read` value
to "the nokey client on the agent's side, which runs the command there".
That client is inside the sandbox, so anything there can speak the
protocol and take the value without running `npm`. The proposed approval
line, "may READ NPM_TOKEN when running npm", tells the human a
restriction exists that does not.

Fix: remove `commands` from `read`. Word the summary as "may READ
NPM_TOKEN and can copy it".

### H6. The one human approval is easier to obtain or forge than the design assumes

*Attacker A3, or A1 before it was sandboxed.* The whole proposal rests on
`nokey policy approve`. Against that:

- **Hidden content. Confirmed.** `approve_policy` in
  `crates/nokey-cli/src/commands/policy.rs` prints the raw file to the
  terminal with `String::from_utf8_lossy`. Terminal escape sequences in a
  YAML comment can conceal or overwrite lines, so an added `agents:` entry
  need not be visible. The presence dialog shows only a 12-character
  digest prefix.
- **No diff. Confirmed.** Only a digest is stored, so the human is shown
  the whole file each time and nothing marks what changed. An entry added
  quietly rides on the next routine approval.
- **Prompted approvals. Confirmed.** `Denial::hint` tells the agent to
  ask the user to run `nokey policy approve`. Agents asking for that
  command becomes normal.
- **Forged approval on Linux and Windows. Reasoned.** The digest and the
  PIN hash are ordinary keyring items. A same-user process can write them
  through the Secret Service, `keyctl` or Credential Manager without
  nokey, so it can replace the PIN hash and approve anything. This exists
  today; the proposal raises its value because the prize becomes standing
  unattended access. Whether a same-user process can also plant a digest
  item on the macOS dedicated keychain was **not verified** here and
  should be tested before relying on it.

Fix: escape the file when printing; keep the last approved copy and show
a diff; put the count of agents and of `read` grants, and each new
agent's ID, in the presence dialog itself; ask for a separate
confirmation per new agent. On platforms with no presence dialog, say
that enrolment is only as strong as the separation between the human's
account and everything untrusted, and require that the agent has never
run as that account.

### H7. Revocation can be undone without a human, and a removed agent can keep access

*Attacker A3; second part is also an operator mistake.*

- **Deny list deletion. Reasoned.** The design stores revoked IDs as
  their own trust store item. The README already says a same-user process
  can delete `__nokey_` items with OS tools. Deleting this one restores
  the agent, which loosens a gate with no human involved.
- **Stale policy. Confirmed.** When `policies.yaml` changes and is not
  yet approved, `PolicyStore::maybe_reload` returns `NotApproved` and
  leaves `current` untouched, so the previous policy stays in force. A
  human who deletes an agent from the file and forgets to approve has
  revoked nothing in a running broker.

Fix: keep the revoked set in the same item as the policy digest, so
removing it removes the approval and every agent is denied. For agent
grants, treat a changed and unapproved file as "deny all agents" until it
is approved.

## Medium

### M1. The OIDC assertion is a bearer token, and broker-side OIDC is not worth its attack surface

*Attackers A2 and A4.* DPoP binds the lease to a key, but nothing binds
that key to the OIDC token. Whoever obtains the token first presents it
with a fresh key of their own. The replay cache helps only after the
legitimate use, only when `jti` is present, and is lost on restart.

Gaps in the validation rules: JWT headers `jwk`, `jku` and `x5u` are not
excluded, which is the classic way to supply one's own key; `aud` given
as an array is not addressed; duplicate claim names are not rejected; the
private-address check does not pin the resolved address for the
connection, so DNS rebinding passes it; an unknown `kid` triggers a
refetch with no rate limit.

More basically, the broker never listens on TCP, so only a workload on
the same host can present a token to it. That is rare, and supporting it
puts HTTP fetching and JWT parsing of attacker-supplied input into the
process that holds the keyring.

Fix: drop `oidc` at the broker from the first release and keep OIDC to
Profile B, where the backend verifies it. If it returns later, require
`jti`, allow one lease per token, and close the gaps above.

### M2. The broker's own start-up and standing are unspecified

*Attacker A3.* The design does not say whether starting the broker needs
a human, although `proxy start` does today. It serves agents without the
stored PIN, which the CLI requires even for `approval: never` rules. It
is a long-lived process holding keyring access, and on Linux a same-user
process can read its memory unless ptrace is restricted.

Fix: specify a presence check at start, or state why none is needed and
that the PIN does not protect agent grants. Recommend running the broker
as a dedicated account, and set it non-dumpable.

### M3. The proxy has no defined route across the boundary

*Design gap. Confirmed.* The proxy accepts loopback TCP only
(`validate_listen_addr` in `crates/nokey-proxy/src/server.rs`), which a
container cannot reach, and the design says the broker never listens on
TCP. Ordinary HTTP clients cannot use a proxy over a Unix socket or sign
a DPoP proof per request, so a shim inside the sandbox is implied. Then
anything in the sandbox that can reach the shim acts as the agent, and
"bound to the connection" cannot hold for clients that open many
connections.

Fix: specify the shim, state that the principal is the sandbox and not a
process, and bind `unix` leases to the peer UID checked on every
connection.

### M4. Step-up prompts can be abused

*Attacker A1.* An agent can trigger `approval: always` dialogs at will:
repeat them until the human gives in, or time one to land when the human
expects a prompt of their own.

Fix: one prompt at a time, a cool-down after a denial, a cap per agent
per hour, and no agent-supplied text in the dialog.

### M5. Audit is weaker than claimed

*Confirmed in part.* `AppContext::record_audit`
(`crates/nokey-cli/src/app.rs`) turns write failures into warnings, so
filling the disk or breaking the directory gives unaudited access even
with auditing on. In Profile B the log lives on a runner that is
destroyed, so "every access is audited" is false there unless the
backend's audit is used. Issuer and subject strings chosen by an attacker
would be printed by `nokey audit list`.

Fix: for agents, write the audit entry before release and refuse on
failure. Point Profile B at the backend's audit log. Quote all
agent-derived strings on output.

### M6. The approval summary can mislead

*Attacker A3.* Agent IDs and hostnames may contain look-alike characters.
A numeric `repository_id` cannot be checked by eye, and an ID such as
`ci-deploy` suggests an origin the claims may not match. Two entries with
the same ID are not ruled out.

Fix: ASCII-only IDs, hostnames shown in their ASCII form, duplicate IDs
rejected, and the pinned claims shown verbatim next to the ID.

## Low

- **L1. Value substitution through new names. Confirmed.** `set` asks for
  confirmation only when a secret already exists (`confirm_secret_change`
  in `crates/nokey-cli/src/gate.rs`). A grant naming a secret that is not
  yet stored can be filled by anyone. Fix: refuse to approve a grant for a
  secret that does not exist.
- **L2. Limits do not bound damage.** One request can delete a
  repository. Rate limits and expiry reduce exposure over time only.
  Expiry also trusts the host clock.
- **L3. Shared token store.** MCP `list_tokens` returns token IDs with no
  gate. Agent leases should live in a separate store and must never be
  satisfiable by the auto-minted session token.

## What held up

- Approval has no check-then-use gap: the digest is computed from the
  same bytes that are displayed (`approve_policy`).
- An older binary ignores the `agents:` section whole, so grants do not
  leak to other callers. Confirmed against `policy::parse`.
- Refusing broker-side command execution for agents removes the most
  direct sandbox escape.
- The algorithm rules, exact `iss`, per-install `aud` and exact claim
  pins are sound as far as they go.
- Refusing an identity to same-user agents is correct, and H3 and H6 show
  the same reasoning has to be applied more widely than the design did.

## Changes to make before implementation

1. Restate Profile B: backend-enforced, every grant is a `read`, identity
   is the job or pod. Move the gate waiver behind recorded human approval
   and put backend selection in the config floor. (H1, H2)
2. Restrict `unix` to real separate accounts outside subordinate UID
   ranges; make `key` the method for containers and VMs; drop broker-side
   `oidc` for now. (H3, M1)
3. Give `use` grants literal hosts with optional method and path scope,
   redact responses, and remove `commands` from `read`. (H4, H5)
4. Harden approval first, as its own change: escaped output, a diff, and
   agent details in the presence dialog. This also fixes a weakness that
   exists today. (H6, M6)
5. Bind revocation to the policy digest item and deny agents while a
   policy change is unapproved. (H7)
6. Specify broker start-up, the in-sandbox shim, prompt limits and
   fail-closed audit. (M2 to M5)
7. Test on macOS whether a same-user process can plant a `__nokey_`
   item that nokey will read. The answer decides how much the approval
   anchor is worth on the one platform where it may be strong. (H6)

---

# Second audit: revision 2

Audits revision 2 of `agent-identity.md`, concentrating on the mechanisms
it introduced. Same attackers and same meaning of "confirmed" and
"reasoned" as above. Revision 3 of the design responds to these findings
and lists where at the end of its section 14. The third audit, at the end
of this file, covers revision 3.

**Verdict: phases 0 and 1 can start once N2 and N11 are folded in.
Phases 2 and later should wait** for decisions on N1 and N3 and for the
macOS test in the design's section 13.

## Status of the first audit's findings

| Finding | Status in revision 2 |
|---|---|
| H1, H2, H5, M1, M2, M3, M4, L1, L3 | Resolved |
| H3 `unix` forgeable | Resolved for `unix`; the replacement default has its own weakness, N1 |
| H4 `use` does not contain | Partly: scoping and redaction can be stepped around, N4 and N8 |
| H6 approval weak or forgeable | Partly: the hardening can be bypassed, N2 and N6 |
| H7 revocation and stale policy | Resolved in intent; the storage format needs N2, detection needs N9 |
| M5 audit fails open | Partly: the log can be rolled, N5 |
| M6 misleading summary | Resolved, subject to N6 |
| L2 | Unchanged, as stated |

## High

### N1. An agent grant is also a grant to every process that controls the sandbox

*Attacker A3. Reasoned.* The design says the principal is the sandbox.
It does not say who else can get into the sandbox. When the human's own
account starts the container or VM, any process running as that account
can enter it (`docker exec`, reading the VM's disk), copy or use the
agent's key, or sit between the shim and the broker socket and relay the
signed nonce, since nothing binds the proof to the channel.

On Linux and Windows this changes nothing, because A3 can already read
the keyring. On macOS it is a regression: today A3 cannot read a secret
without Touch ID, and after an agent is enrolled A3 can obtain everything
that agent was granted, unattended. A hardware-backed key in the sandbox
does not help, because A3 uses it in place.

It also reverses the ranking in revision 2: `unix` with a real separate
account is the stronger method against A3, since A3 cannot become that
account, while `key` in a container the human runs is the weaker one.

Fix: state this in sections 1 and 5 and in the approval summary. On
macOS, recommend running the sandbox under a separate account, or on
another machine, when grants matter. Treat `key` in a self-run container
as protecting against the agent and other sandboxes only.

### N2. Approving with an older binary bypasses the hardening and erases revocations

*Attacker A3, or an accident. Confirmed for current behaviour.* Phase 0
hardens `nokey policy approve`. An older nokey left on the machine, or
placed earlier on `PATH`, still prints the raw file and stores a plain
digest under `__nokey_policy_digest__` (`approve_policy`). The human sees
the old generic dialog, and the new broker then honours the `agents:`
section under that digest. None of the hidden-character check, diff,
dialog detail or per-agent confirmation took place.

The same path undoes revocation. Revision 2 stores the revoked set inside
the digest item. An older binary reads that item as a digest, finds it
does not match, asks for approval and overwrites it with a plain digest.

Fix: agents are honoured only under a new, versioned approval record
(for example `__nokey_policy_approval_v2__`) that only a hardened binary
writes, holding the digest, the revoked set and the approval time. An
older binary's approval changes the old key only, the new record goes
stale, and agents are denied. The approval time is also what makes "at
most 90 days after approval" checkable later (N10).

### N3. The broker is a way out of the sandbox's network

*Attacker A1. Confirmed for current behaviour.* The proxy forwards
requests to hosts with no matching rule unless `block_unmatched` is set,
and its default is `false` (`crates/nokey-proxy/src/server.rs`). Revision
2 does not say which the broker uses. If it forwards, a sandbox with no
network access gains the host's: the internet, the host's loopback
services, the local network and cloud metadata addresses.

Fix: for agents the broker refuses every host that is not a literal host
in that agent's `use` grants, on port 443 unless the grant names another,
and refuses a granted name that resolves to a loopback, link-local or
private address unless the approval summary showed it as such.

## Medium

### N4. Method and path limits can be stepped around

*Attacker A1. Reasoned.*

- Many services honour `X-HTTP-Method-Override` or a `_method` field, so
  a permitted `POST` becomes a `DELETE`.
- Single-endpoint APIs put everything under one path: a GraphQL endpoint,
  or APIs that select the operation in the query string or body. A path
  prefix means nothing there.
- Revision 2 rejects dot segments, encoded slashes and repeated slashes.
  Encoded dots, backslashes, `;` path parameters and null bytes are other
  ways upstream servers normalise a path differently from the broker.
- A prefix with no trailing slash, `/repos/acme/app`, also matches
  `/repos/acme/app-other`.
- The design does not say an `Authorization` header sent by the agent is
  replaced, not added to.

Fix: strip method-override headers; for a scoped grant accept only paths
made of unreserved characters and `/`; require prefixes to end in `/` or
match exactly; replace headers the grant injects; show a scoped grant as
"limited by path, which this service may not respect" unless the service
is known to be path-shaped.

### N5. The agent can roll evidence out of the audit log

*Attacker A1. Confirmed.* `apply_retention_policy_at`
(`crates/nokey-core/src/audit.rs`) drops the oldest entries beyond
`max_entries`, which defaults to 1000. Every agent request, including
each denial, is audited, and denials are not rate limited. An agent can
push its earlier entries out with a thousand cheap requests.

Fix: limit and aggregate denials per agent, close the connection after a
small number, and exempt agent entries from the count-based limit so only
the time-based one applies.

### N6. A text diff can miss a change in meaning

*Attacker A3. Reasoned.* YAML anchors and aliases let one line far from
an agent's entry change that agent's grants, and `policy.rs` does not
reject them. A text diff shows the changed line with nothing tying it to
the agent, and "confirm each changed agent" is undefined if it is judged
on text. Separately, deleting `policies.approved.yaml` forces the
"no trusted base" path, which revision 2 does not constrain.

Fix: `parse_strict` rejects anchors, aliases, merge keys and tags. Decide
which agents changed by comparing parsed policies. With no trusted base,
treat every agent as new.

### N7. Profile A in CI is recommended but cannot exist

*Design gap.* Section 4 says that to keep values from an agent in CI,
run nokey in a separate container as Profile A. The broker needs a human
to start it, a presence-approved policy and a local keyring, none of
which an ephemeral runner has.

Fix: remove the sentence and say that the first release offers no
containment in CI, or design a federated broker as separate work.

### N8. Response redaction is easy to defeat

*Attacker A1. Reasoned.* Against an endpoint that echoes the header, a
`Range` request returns the value in pieces shorter than the redactor
matches. A server may compress despite being asked not to. Values can
come back in response headers or trailers, which the design does not
mention.

Fix: drop `Range` on requests to agents' grants, refuse or decode
compressed responses, and redact headers and trailers. Keep describing
redaction as defence in depth.

## Low

- **N9.** `PolicyStore::maybe_reload` notices a change by modification
  time and size. "Deny agents while the file differs from the approved
  digest" should hash the file, since both can be preserved.
- **N10.** "At most 90 days after approval" needs the approval time
  stored. Covered by N2.
- **N11.** Unspecified details: a fixed context string in the signed
  message so the key cannot be made to sign anything else; connection and
  time limits before authentication; that a federated invocation ignores
  the local policy file; and that `--addr` must be `https`. The existing
  remote client already refuses redirects (confirmed in
  `crates/nokey-provider/src/remote/http.rs`); whether it refuses plain
  `http` was not checked.

## A correction in the design's favour

Revision 2's third conclusion says that where a same-user process can
write trust items, it can forge an enrolment, and asks for a dedicated
broker account on Linux and Windows. By the design's own table, every
backend with writable trust items also has readable secrets. Forging an
approval there gains the attacker nothing they lack. The dedicated
account is worth having for secrecy in general, but it is not a
precondition for enrolment, and the open item about unlocking its keyring
need not block phase 2. The macOS test remains the one that matters,
because that is the only platform where reading is protected and writing
may not be.

## Changes to make

1. Versioned approval record written only by hardened binaries; goes in
   phase 0. (N2, N10)
2. State who else is the agent, and re-rank `key` and `unix`. (N1)
3. Broker refuses all hosts outside the agent's grants. (N3)
4. Tighten scoping and redaction and describe both as best effort. (N4,
   N8)
5. Protect agent audit entries from count-based pruning. (N5)
6. Reject YAML indirection and compare parsed policies. (N6)
7. Drop the claim of containment in CI. (N7)
8. Hash the policy per request for agents; fill in the unspecified
   details. (N9, N11)

---

# Third audit: revision 3

Audits revision 3 of `agent-identity.md`. Revision 4 of the design
responds to these findings and keeps the broker at the maintainer's
choice. The fourth audit, at the end of this file, covers revision 4.
Revision 5 takes that audit's recommendation to narrow the threat model.
The fifth audit, at the end of this file, covers revision 5. Revision 6
answers it for Linux, puts the macOS broker on hold, and has not been
audited. Two reviewers contributed: the
design's author, and an independent reviewer who had not seen the
author's conclusions. Findings marked *(independent)* came from the
second; the author re-read the cited code for P1, P9, P10 and P11 before
including them. Same attackers and same meaning of "confirmed" and
"reasoned" as above.

**Verdict: the brokered profile is not ready to build.** Three audits
have each found high-severity problems in it, and most of them come from
the same place: a local broker has to defend a boundary against other
processes on the same machine, and each fix adds a mechanism with its own
gaps. The federated profile and the approval hardening have held up much
better. The recommendation at the end is to ship those two and treat the
broker as separate, later work.

## High

### P1. On macOS nokey trusts any keychain item with the right name *(independent)*

*Attacker A3. Confirmed in code; the OS step is untested.* Revision 3
left "can a same-user process plant a trust item on macOS" as an open
question. The code half of the answer is no defence:

- `get_sync` in `crates/nokey-provider/src/macos/keychain.rs` looks an
  item up by service and account only. Nothing checks who created it.
- `trust_build` in `macos/buildtrust.rs` adds the running build's
  partition to listed items that lack it, which would adopt a planted one.
- The handover pass in `macos/handover.rs` restores any
  `__nokey_staged__X` with no matching `X`.

What was not tested is whether macOS lets a same-user process add such an
item to the unlocked dedicated keychain, and have nokey read it, without
a prompt. If it does, the approval record, the revoked set and the 90-day
clock are all forgeable, and so is today's `__nokey_policy_digest__`,
which would give `approval: never` rules to any process without a human.

Fix: before trusting a `__nokey_` item, require its access list to be
exactly nokey's signing identity; exclude `__nokey_` items from adoption
and staged restore. Make the macOS test an exit criterion of phase 0,
not of phase 2, because it concerns current behaviour.

### P2. A revocation is undone by the next approval *(independent)*

*Attacker A3, or an accident. Reasoned from sections 6 and 9.*

- **Silent lift.** `agent revoke` changes only the record; the agent
  stays in `policies.yaml`. Any later edit forces a re-approval. The
  comparison of parsed policies shows no agent changed, so there is no
  per-agent confirmation, and section 9 offers no way to lift a
  revocation other than "`policy approve`". The design does not say the
  approval carries the revoked set forward, or how a human would lift one
  deliberately.
- **Deletion.** Deleting the record denies all agents, as designed. The
  human then re-approves; with no trusted base every agent "counts as
  new", and nothing remembers which one had been revoked.
- **Lost update.** `approve` reads the set, waits for the presence
  dialog, then writes. A `revoke` in that window is overwritten.

Fix: an approval never shrinks the revoked set; a file containing a
revoked ID, thumbprint or UID is refused; lifting needs an explicit,
presence-gated `nokey agent unrevoke` naming the agent; a second copy of
the set is kept in the audit chain and the union is used; one file lock
covers read, confirm and write in both commands.

### P3. The shim is an open loopback port, so `unix` attestation keeps nobody out *(independent)*

*Attackers A2 and A3. Reasoned; the existing control is confirmed.* A
sandbox that is a separate local account shares the host's network. The
shim listens on `127.0.0.1` and "holds no secret". Any local process
under any UID can connect to it; the shim then opens the broker socket as
the agent's UID and the credential is injected. This contradicts the
section 5 claim that `unix` keeps out other processes on the host. The
existing proxy prevents exactly this with a per-start credential
(`handle_proxy_request` in `crates/nokey-proxy/src/server.rs` answers 407
without it), and the shim design dropped it. A `key` agent in a container
on host networking has the same problem.

Fix: the shim requires a random credential kept in a file only the agent
account can read, or listens on a Unix socket and checks peer
credentials.

### P4. A grant can be wider than what was approved after a version change

*Attacker A1, or an accident. Confirmed for the parser.* The runtime
parser ignores unknown keys (`policy::parse`). Revisions 1 to 3 used that
to argue older binaries skip `agents:` safely. The same property works
against the design once agents exist: a later release adds a restricting
field inside an agent entry, a human approves with it, and a broker one
version older silently drops the field and serves the wider grant.

Fix: the broker parses the `agents:` section strictly and denies an agent
whose entry has a key it does not know. The approval record carries a
schema version and the broker refuses a newer one.

### P5. Another sandbox can take over a `key` connection by replacing the socket *(independent)*

*Attacker A2. Reasoned.* The socket must be reachable from sandboxes, and
the design gives it no location, owner or mode. A second sandbox with
write access to the directory renames it, listens in its place, relays
the broker's nonce to the victim's shim, and keeps the authenticated
connection. The signed message is not bound to the channel and the shim
never authenticates the broker. Section 5 accepted relay only by whoever
controls the sandbox; a second sandbox is not that party.

Fix: one socket per agent, in a directory owned by the broker and
mounted read-only into exactly one sandbox.

## Medium

### P6. A running broker has no way to learn of a revocation, and open streams outlive it *(independent)*

*Attacker A1. Confirmed in part.* `nokey agent revoke` is a separate
process and the design defines no channel to the broker, so "drops its
connections" has no mechanism. The existing reload logic re-reads the
approval only when the policy file's metadata changes
(`PolicyStore::maybe_reload`), and a revocation does not change the file.
Checks are per request, so a WebSocket or long streaming response on an
unscoped grant continues after revocation, expiry or a policy change.

Fix: re-read the record on every request or every few seconds; enforce
it on open streams; refuse upgrades for all agent grants in the first
release.

### P7. Anything that makes HTTP requests inside the sandbox gets the credential, including web pages *(both reviewers)*

*Attacker A4 as web content. Reasoned.* Injection depends only on host,
method and path. A page loaded in the sandbox's browser can send
cross-origin requests to a granted host and the broker adds the header.
The browser sent no credentials itself, so where the API allows any
origin the page can also read the response. No prompt injection is
needed. A redirect from an attacker's URL to a granted host has a similar
effect on tools that follow redirects. The existing proxy has the same
property.

Fix: refuse to inject when the request carries `Origin`, a cross-site
`Sec-Fetch-Site`, or is an `OPTIONS` preflight; say so in the approval
summary.

### P8. More ways around method and path limits

*Attacker A1. Reasoned.* Revision 3 strips `X-HTTP-Method-Override`.
Other headers change how upstream servers route a request:
`X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method`, `X-Method-Override`,
`X-Forwarded-Prefix`. A list of headers to strip will always be
incomplete. `TRACE` echoes request headers and should never be allowed.

Fix: for a scoped grant, forward only an allowlist of request headers.
Refuse `TRACE` on every grant.

### P9. The audit design does not fit the log, and the log can be removed without trace *(independent)*

*Confirmed in code.*

- `record_in` (`crates/nokey-core/src/audit.rs`) compacts when the entry
  count reaches twice `max_entries`, and compaction rewrites the whole
  file. If agent entries are exempt from the count limit, the count never
  falls below the trigger and every later write is a full rewrite. At 120
  requests an hour for 90 days that is about 259,000 entries per agent.
  Because a failed or slow audit write denies, an agent can degrade the
  broker.
- Aggregating denials lets an agent spend its itemised denials on junk
  and then probe hosts and paths inside one aggregated entry.
- `load_chain_head` returns an empty head when the file is missing, and
  truncation is checked only when the head's count is above zero.
  Deleting the log and the head together yields an empty log with no
  warning. Under a self-run sandbox, the party that can do this is also
  counted as the agent.

Fix: keep agent entries in a separate file with its own limits; make
`limits` mandatory; record the distinct host, method and path of
aggregated denials; keep the chain head in the trust store and treat a
missing log with a non-zero head as tampering.

### P10. The approval record has a size limit and the revoked set does not *(independent)*

*Confirmed in code.* On Windows a trust item is capped at 2560 bytes
(`CRED_MAX_CREDENTIAL_BLOB_SIZE` in `crates/nokey-provider/src/windows.rs`)
and the store does no chunking. Each revocation adds an ID and a
thumbprint or UID, and revoking needs no human. After roughly 25
revocations the next one fails to write and the agent stays live.

Fix: bound the set, or keep it in an authenticated file with only its
head in the trust store. A revocation that cannot be written must still
stop the agent, for example by invalidating the record.

### P11. Two approval anchors, and a correction to the second audit *(independent)*

*Confirmed in code.*

- Revision 3 keeps the old digest key up to date and never says hardened
  binaries stop honouring it for `rules` and `proxy.rules`. An old binary
  can therefore still approve a file that hides an `approval: never` rule
  behind escape sequences, and the claim that phase 0 closes today's
  weaknesses is false for everything outside `agents:`.
- **Correction to N2.** The second audit said approving with an older
  binary would enrol agents and erase revocations. An older binary's
  `parse_strict` rejects `agents:` as an unknown key, so it cannot
  approve such a file at all. That attack does not exist as described,
  and the integration test revision 3 plans for it would pass without
  testing anything. The versioned record is still worth having for the
  approval time and revoked set, but not for the reason given.

Fix: hardened binaries honour only the versioned record, for every
section, and stop writing the old key. State plainly that an old binary
remains able to approve old-format policies for itself.

### P12. A separate account keeps out your other programs only if they cannot become it

*Attacker A3. Reasoned.* Revision 3 says `unix` with a separate account
excludes processes running as the human. That fails when the human's
account can switch to the agent's account without a human factor:
passwordless `sudo -u`, which is the convenient way to launch such an
agent, or membership of the `docker` group.

Fix: say so, and have enrolment warn when it can detect either.

### P13. One CA for every sandbox

*Design gap. Confirmed in part.* The proxy CA is constrained to the hosts
in the approved proxy rules and is replaced when a new host is not
covered (`crates/nokey-proxy/src/ca.rs`). Adding a host for one agent
would replace the certificate every sandbox trusts. The design does not
say how a sandbox gets the certificate or learns of a replacement.

Fix: one CA per agent, constrained to that agent's hosts, delivered with
the socket.

## Low

- **P14. Redaction confirms guesses.** *(independent)* An agent that can
  get input reflected by the granted host can send many candidates in one
  request; the one equal to the secret comes back redacted. Only
  low-entropy secrets are at risk. Fix: refuse `use` grants on short
  secrets.
- **P15. Loose ends.** The "every program running as you" warning must
  always be shown for `key`, since nokey cannot know who runs the
  sandbox. Two IDs with the same key or UID are not ruled out. The
  private-address check must apply to the address actually connected to.
  Subordinate UID ranges can come from sources other than `/etc/subuid`.
  "Never from the environment" is not literally true of federated mode:
  the GitHub token source is environment variables and the HTTP client
  honours proxy variables. No gain was found from either.

## What held up *(checked by the independent reviewer)*

- Host, SNI and `Host` pinning in the proxy; an absolute-form request
  line cannot redirect, because the upstream address is rebuilt from the
  CONNECT authority.
- Header replacement: an injected header replaces every instance the
  client sent, and requests are re-serialised, so no smuggling path was
  found.
- Redaction across chunk boundaries.
- The name-constrained CA: no sandbox can get a certificate for a host
  outside the rules.
- Audit retention cannot be shortened through `config.yaml`.
- Federated selection by flags: no way was found to redirect another
  user's command.
- Forging approval on Linux and Windows gains nothing, as revision 3
  says.
- Expiry cannot be extended without a human, apart from P1.

## Recommendation

1. **Phase 0, approval hardening, can go ahead** with two changes: the
   macOS provenance check and test become part of it (P1), and hardened
   binaries use one anchor for all sections (P11). These fix weaknesses
   that exist today regardless of agents.
2. **Phase 1, federated login, can go ahead.** Nothing in three audits
   broke it once its claims were cut back to "the backend is the control".
3. **Do not start the broker.** P2 to P10 and P12 to P13 are all
   brokered-profile problems. Before another revision, decide whether a
   local broker is the right shape at all. The alternatives worth
   comparing are a separate machine or VM holding the secrets, where the
   boundary is a real one, and leaving local unattended use to today's
   `approval: never` rules.

---

# Fourth audit: revision 4

Audits revision 4 of `agent-identity.md`, again with the design's author
and an independent reviewer working separately. Q3, Q4, Q6 and the first
part of Q7 were found by both. The rest are marked *(independent)*; the
author re-read the cited code for Q3, Q5 and Q8. The design was written
against `c5ef4af`; `main` has since moved to v0.13.0, and one change
there, #123, bears on Q3.

**Verdict: the brokered profile is still not ready, and the pattern in
the findings points at a decision, not another round of fixes.** Most of
this audit's high and medium findings are attacks by a process running
as the human on a Mac (attacker A3), against state the broker keeps in
the keychain. The keychain is a file that user owns, can copy, and can
put back. Revision 4 tries to make revocation and approval hold against
that attacker and cannot. See "The decision" at the end.

## High

### Q1. Restoring an old copy of the keychain undoes a revocation with no human *(independent)*

*Attacker A3, on the macOS dedicated keychain or the JWE file backend.
Reasoned; the file location is confirmed.* The dedicated keychain is an
ordinary file under `~/Library/Keychains` (`dedicated_keychain_path`).
While an agent is enrolled, A3 copies that file along with
`revoked.json`, the policy files and the agent audit log. After the human
revokes the agent or approves a narrower policy, A3 copies them back.

Every item in the restored keychain was written by nokey, so the
provenance check passes. The record matches the restored set, and the
anchored audit head matches the restored log. Nothing asks a human. The
residual risk the design admits, deleting everything and needing fresh
confirmation, does not cover this: no confirmation happens.

Fix: none that is complete on a single-user machine. A running broker can
refuse anything older than the newest state it has seen, and broker start
can show "last approval, N revoked" in its presence dialog. Beyond that
the design has to say that revocation does not hold against a same-user
process and that rotating the upstream secret is the real revocation.

### Q2. The macOS provenance check cannot be built as described *(independent)*

*Attacker A3. Confirmed in code; the OS behaviour remains untested.*

- "Access list exactly nokey's signing identity" describes the
  trusted-application list, which the creator of an item sets. Any
  process can create an item with that list. The signal that depends on
  the creator is the partition list.
- The FFI does not expose what the check needs. `trust_status` answers
  only for two fixed requirement strings and `partition_list` returns
  partition IDs.
- Every call finds the item again by name, and no item reference crosses
  the FFI, so there is a gap between checking an item and reading it. A
  process that can delete items can swap one in that gap.
- Older releases still adopt items. Revision 4 removes `__nokey_` items
  from adoption and staged restore in new binaries only. Any older
  release, run once by the attacker, still adds nokey's partition to an
  item whose list names the Developer ID requirement, and still
  re-creates a `__nokey_staged__X` as `X` (`handover.rs`,
  `buildtrust.rs`). A planted record could be laundered that way.

Fix: one FFI call that checks and reads through a single item reference
with interaction disabled; require the partition list to be exactly
nokey's team ID; run the phase 0 test with the oldest capable release
available to the attacker. If laundering works, the record needs to be
authenticated by something older binaries cannot be made to write, or
the brokered profile is not offered on macOS.

### Q3. An agent request raises an authentication prompt whenever the keychain has locked *(both reviewers)*

*Attacker A1, and with no attacker at all. Confirmed in code.* The
dedicated keychain locks on sleep and after 5 idle minutes
(`apply_keychain_settings`). Revision 4 has the broker re-read the
approval record from the keychain at most every 2 seconds, read a secret
per request and write the audit head per request. After #123 on `main`,
every uncached read on a locked keychain first asks for Touch ID; at the
commit the design was written against, the same read would have raised
the keychain password dialog instead.

Either way, an agent can make an authentication prompt appear on the
human's screen by sending a request after an idle spell, and chooses
when. Section 7 says agents have no way to raise prompts. The read is
shared, so while it waits every agent waits. If the human declines, every
agent is denied. "Unattended" is not true on macOS as designed.

Fix: the broker reads with interaction disabled and treats a locked
keychain as its own state: deny, record once, never prompt. Then decide
openly between two behaviours: agents stop when the keychain locks, or
the broker keeps the keychain unlocked for as long as it runs, which
also changes what Touch ID protects for every other nokey command.

### Q4. The old approval stays in the keyring and stays honoured by old releases *(both reviewers)*

*Attacker A3 on macOS. Confirmed in code.* Revision 4 stops writing
`__nokey_policy_digest__` and never removes it. Keychain items trust
nokey's team ID, not a version (`DEVELOPER_ID_PARTITION`), so any older
signed release still reads the keychain, and it accepts any policy file
whose digest equals that key (`approved_policy_digest`, `load_approved`).
The policy that was approved at upgrade time is therefore approved for
old binaries permanently. After the human removes an `approval: never`
rule, A3 puts the old file back, or points the config directory at a
copy, and runs an old release. Today a new approval overwrites the
digest, so revision 4 creates this.

At the upgrade itself, the forced re-approval has no trusted base, so the
human gets no diff and expects a formality.

Fix: the first hardened approval overwrites the old key with a value that
can never match. State the rule for every later schema change. At the
one-time re-approval, use the old digest to say whether the file has
changed since the last approval.

More broadly, every past release remains usable against the same
keychain. Any gate fixed in a later version is still open to an attacker
who runs the earlier one. That is a property of the product today and is
outside this design, but it limits what any hardening here can claim.

### Q5. `agent revoke` can bless a tampered revoked set, and can be blocked *(both; the blocking part independent)*

*Attacker A3. Reasoned from the design; the lock is confirmed.*

- **Blessing.** Revoke needs no human and rewrites the approval record.
  The design does not say it first checks `revoked.json` against the
  record. If it does not, A3 removes an entry from the file and runs
  `nokey agent revoke dummy`; nokey writes a record matching the edited
  file and the removed agent is live again.
- **Wrong identity.** The design does not say where revoke takes the
  thumbprint from. If it reads the live `policies.yaml`, A3 changes the
  agent's thumbprint there first and the real key is never recorded.
- **Blocking.** Section 6 item 9 holds one lock from reading the record
  to writing it, across the presence dialog.
  `FileLockGuard::acquire_exclusive` is a blocking lock with no timeout.
  A pending `policy approve`, or any process holding the lock file, makes
  `agent revoke` wait indefinitely. The fallback for a failed write never
  runs, because a wait is not a failure.
- **Approval then fails.** Revoke leaves the agent in `policies.yaml`,
  and approval refuses a policy containing a revoked agent. After any
  revoke, the next approval fails until the file is edited by hand.

Fix: revoke verifies the set against the record before changing it, and
deletes the record on mismatch; takes identities only from
`policies.approved.yaml` when that file matches the recorded digest;
never creates a record; uses a bounded lock and deletes the record on
timeout. Approval re-reads after its dialog instead of holding a lock
through it. Revoke also removes the agent's entry from `policies.yaml`,
or approval treats a revoked entry as absent.

## Medium

### Q6. One agent can stop every agent through the audit log *(both reviewers)*

*Attacker A1, including after it has been revoked.* Agent entries share
one file, and when it is full every agent is denied. Denial entries are
written when a connection closes, and the broker closes connections after
a few denials, so a reconnect loop writes entries at connection rate with
no regard to `requests_per_hour`. A revoked or expired agent can still
connect and be denied, so it can still fill the log.

Separately, `record_in` appends the entry and then saves the head. With
the head in the keychain, the second step fails whenever the keychain is
locked or the broker is killed, and the next read looks like tampering,
which the design answers by denying agents. No repair is specified. Each
request also costs a keychain write.

Fix: one log, cap and chain per agent; a denial budget per agent that
survives reconnects; no entries for a revoked agent beyond one an hour;
anchor the head every so many entries and define how one unanchored
trailing entry is accepted after a crash.

### Q7. The streaming redactor leaks whether a guess is a prefix of the secret *(independent)*

*Attacker A1. Confirmed in code that the hold-back depends on content.*
`Redactor::pending_len` withholds trailing bytes only when they begin a
secret. An agent that can get input reflected just before a pause can
tell from the timing whether its guess is a correct prefix, and recover a
secret one character at a time. The 16-byte floor in revision 4 does not
bound this. Whether the delay is observable through the broker was not
tested.

Fix: for agent responses hold back a constant number of bytes regardless
of content, or buffer the whole response up to a size cap.

### Q8. The per-agent directory does not fit Unix permissions or Mac containers *(independent)*

*Attacker A2. Reasoned.* "Owned by the broker, writable by no one else,
readable by exactly one other account" cannot be expressed with mode
bits, and a non-root broker cannot assign a group it is not in. No
location is given, and the natural ones are not reachable by another
account. A shim credential written by the broker into a directory the
agent can traverse is either world-readable or unreadable by the agent.
Tools given the proxy URL on their command line expose the credential to
other accounts. On macOS, a host socket in a bind-mounted directory
cannot be connected to from a Linux container VM; the forwarder creates
the guest-side socket somewhere the "only the broker can write" rule no
longer holds.

Fix: name the path, the ancestor ownership check and the access-control
mechanism per OS; have the shim generate its own credential; say that on
macOS only a separate-account sandbox is supported until the guest side
of a forwarded socket is specified.

### Q9. The web-content rule lets same-site requests through *(both reviewers)*

*Attacker A4. Reasoned.* Only `Origin`, a cross-site `Sec-Fetch-Site` and
`OPTIONS` are refused. An image or script request from a sibling
subdomain of the granted host is same-site and carries no `Origin`. A
page served by the granted host itself is same-origin. Older engines send
no fetch metadata at all.

Fix: refuse any request that carries `Origin`, `Referer` or any
`Sec-Fetch-*` header, unless the grant opts in to browser use.

## Low

- **Q10. Contradictions and gaps.** *(independent)* Section 14's table
  points L1 at section 6 item 6; dangling grants are item 7. Section 4
  allows a private address "if the approval summary showed it", but
  nothing stores that; it needs a key in the grant. The header allowlist
  drops `Transfer-Encoding` without saying bodies are re-framed. "No
  long-lived streams" sets no maximum response time. The 16-byte floor
  must be checked when the secret is injected, not only at approval.
  Extra headers a grant names must be shown at approval and may not
  include routing overrides.

## What held up *(checked by the independent reviewer)*

- nokey cannot be made to copy trust items between stores.
- An old binary cannot write the versioned record.
- An older runtime parser skips `agents:` and fails closed.
- Read-only bind mounts do not block socket connections on Linux, so the
  per-agent mount works there.
- Header smuggling through the scoped allowlist, and address rebinding
  past the connected-address check, were not found.
- Forging on Linux or Windows gains nothing.

## The decision

Four audits have now found high-severity problems in the broker, and in
this one Q1, Q2, Q4 and Q5 share a cause. The design tries to make
approval and revocation hold against a process running as the human on
the same Mac. That process can copy and restore the keychain, run any
past release, hold locks and edit every file involved. On Linux and
Windows the design already concedes this attacker everything.

Two things are being defended against it, and they are not equally
defensible:

1. **Forging a new approval.** This is worth holding, because if it falls
   the human gate falls for every secret, with or without agents. It
   concerns today's product too. It comes down to Q2 and the macOS test.
   If that test fails and cannot be fixed, there should be no broker on
   macOS.
2. **Undoing a revocation or a narrowing.** Q1 shows this cannot be made
   to hold on a single-user machine: there is nowhere to keep "the newest
   state" that this attacker cannot roll back.

The recommendation is to stop defending the second. State in the design
that the broker protects against the agent and other sandboxes only, that
any process running as you can use and can restore whatever an agent was
ever granted, and that revoking means rotating the secret upstream. That
removes the revoked-set file, its binding to the record, the locking
rules and the anti-deletion machinery, and with them Q1, Q5 and part of
Q6. What is left to fix is smaller and concrete: Q3 (a functional
blocker on macOS), Q4, Q6, Q7, Q8 and Q9.

---

# Fifth audit: revision 5

Audits revision 5 of `agent-identity.md`, with the design's author and an
independent reviewer working separately. Attacks that revision 5 concedes
(a process running as the human using, keeping or restoring an agent's
grants) are not reported. R3, R4 and R7 were found by both. R1, R2, R5 and
R6 are the reviewer's; the author re-read the cited code for R4. Nothing was run on a Mac, so every statement about macOS behaviour is
reasoned.

**Verdict: the narrowing worked for everything except the one line it
kept, and that line does not hold on macOS as designed.** Revision 5 says
a process running as the human must not be able to forge an approval. R1
and R2, withheld below until tested, question that. R3 is a further route
that revision 5 itself introduced. R4 shows the check the design relies on would also
reject legitimate items. On Linux the design is now consistent and the
remaining findings are ordinary ones.

## High

### R1 and R2. Withheld

Two findings about whether an approval can be obtained on macOS without
the presence check are withheld from this public file until they have
been tested on a Mac. The maintainer has the details.

### R3. A revoked agent's entry can be rewritten and approved unseen *(both reviewers)*

*Attacker: a process running as the human. Reasoned from the design.
Introduced by revision 5.* Section 9 says approval treats a revoked agent
as absent. The approval digest still covers the whole file. The attacker
adds an agent, or rewrites a revoked one with its own key and wider
grants, and makes sure it is listed in `agents.revoked`. At the human's
next routine approval that entry is skipped: no per-agent confirmation,
no mention in the dialog. The attacker then deletes the line from the
revocation file, which needs no presence. The broker now serves an
enrolment no human confirmed. This is the conceded attacker reaching the
one thing that was not conceded.

Fix: revocation must not change what approval checks or shows. Every
agent entry, revoked or not, gets the same validation and confirmation,
and `unrevoke` shows the agent's current summary in its dialog.

### R4. "Partition list exactly nokey's team ID" is false for legitimate items *(both reviewers)*

*Code confirmed.* Before any read, `KeyringStore` runs the build-trust
hook, and `trust_running_build`
(`crates/nokey-provider/src/macos/buildtrust.rs`) adds the running
build's `cdhash:` entry to every item that lacks it, for any
certificate-signed build. Entries are only ever added. So:

- existing trust items already carry extra entries and fail an exact
  check from day one;
- running any earlier release once, by anyone, adds its entry to the new
  record, after which every hardened binary rejects it;
- a build from source has no team ID at all and can never pass. Skipping
  the check for such builds would be a bypass.

The "has the file changed since your last approval" line in item 4 reads
the old digest, which for the same reason cannot be checked, so a planted
old digest can make the upgrade approval say "unchanged".

Fix: the partition list is the wrong authenticator. State which builds the brokered profile supports, and do
not show a line derived from an item that cannot be authenticated.

## Medium

### R5. The browser test refuses ordinary clients *(independent)*

*Reasoned from client behaviour, not tested.* Section 7 refuses any
request carrying `Origin`, `Referer` or a `Sec-Fetch-` header. Node's
built-in `fetch` sends `sec-fetch-mode` on every request, and Go's HTTP
client adds `Referer` when following a redirect. Many agents and tools
would be refused, people would set `browser: true` everywhere, and the
defence would be gone.

Fix: refuse on `Sec-Fetch-Site` or `Sec-Fetch-Dest`, or on `Origin`;
treat a lone `Sec-Fetch-Mode` as not a browser; strip `Referer` instead
of refusing.

### R6. Long responses cannot complete *(independent)*

A response is cut at 5 minutes and `Range` is removed, so a large
download or a long model stream can never finish or resume. A constant
hold-back with no flush delays the end of every streamed event until the
next arrives. Redaction changes body length, so `Content-Length` has to
be dropped and the body re-chunked, which the design does not say. The
existing proxy has no response redaction (`crates/nokey-proxy/src/server.rs`),
so this is all new code.

Fix: replace the fixed cut with an idle timeout, and re-run the
revocation and expiry check every 2 seconds while a response streams,
ending it on failure. State the added latency and the re-framing.

### R7. The broker keeps serving a secret that was deleted or replaced *(both reviewers)*

*Attacker: the enrolled agent. Reasoned from sections 4 and 8.* The
broker loads secrets once and afterwards checks only the policy hash and
the revocation file. After `nokey delete TOKEN` or `nokey set TOKEN`, it
goes on injecting the old value until restarted, with no limit on how
long it runs. Also, a secret deleted after approval and created again
later is silently covered by the standing grant at the next start, and
what happens at start when a granted secret is missing or too short is
not specified.

Fix: `set`, `delete` and `rename` append the name to a deny-only file the
broker reads on each check; agents whose grants name it are denied until
restart. The start dialog lists grants whose secret is missing. Give the
broker a maximum lifetime.

## Low

- **R8. Contradictions and gaps.** *(independent, except the first)*
  - Sections 1 and 3 say agents hold no long-lived credential, but the
    `key` method is a private key in the sandbox valid for up to 90
    days. A container that is discarded after each run loses it and
    needs a new approval.
  - `nokey agent enroll` is listed in section 14 and defined nowhere;
    `agent unrevoke` is missing from the human-only list.
  - The container row gives no socket mode. For a non-root or remapped
    container user the socket must be connectable by others, which lets
    any local account that can reach it hold connection slots.
  - A malformed `agents.revoked` must deny everyone; unspecified.
  - Revoking does not end responses already in progress.
  - The old approval key must be overwritten at every approval,
    including when the policy is already approved, or an approval made
    with an old binary after a downgrade stays honoured.
  - An older proxy still running keeps the rules it loaded at start
    (`commands/proxy.rs`).

## What held up *(checked by the independent reviewer)*

- The agent and other sandboxes cannot reach the revocation file, audit
  logs or chain heads.
- Old binaries treat the overwritten approval key as "not approved" and
  still need presence to approve.
- Backup and restore drop `__nokey_` items.
- An older parser ignores `agents:`; the strict parser rejects it.
- A network attacker gets nothing beyond denial of service.

## Recommendation

1. **Stop revising on paper and test on a Mac.** R1, R2 and the planting
   question behind Q2 can only be settled by running them. The results
   decide whether a Mac broker is possible.
2. **Build the broker for Linux first.** There the design is consistent:
   a same-user process is conceded everything, so R1, R2 and R4 do not
   apply. What remains is R3, R5, R6, R7 and R8, each with a concrete fix.
3. **Phase 0 and the federated profile are unaffected** apart from item
   10 and the exit criterion, which need the Mac results.
