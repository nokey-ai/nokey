# Attack audit of the agent identity proposal

Audits **revision 1** of `agent-identity.md` as an attacker would, against
`main` at `c5ef4af`. Revision 2 of the design responds to every finding
here and lists where at the end of its section 14; it has not itself been
re-audited. Each finding says what the attacker does, why it works, and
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
