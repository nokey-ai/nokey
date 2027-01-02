# Agent identity: plan and how the approach was chosen

Written on 2 January 2027 against v0.15.1. It records which standards were
looked at, how the approach was chosen, and what was built. The design itself
is in [agent-identity.md](agent-identity.md), and the audits of it in
[agent-identity-audit.md](agent-identity-audit.md).

## Result

nokey gets a local broker on Linux. A person enrols an agent once. The agent
then proves who it is on every connection, by a key or by its own Linux
account, and the broker adds the secret to its requests without showing it.
An identity from SPIRE or Entra scores lower for one reason above all: both
need a server that somebody runs, and nokey is a tool for one machine.

## What was looked at

Most of these sites could not be reached from the machine this was written
on. Statements marked † come from search results and summaries of the page,
not from reading it, and should be checked before anything quotes them.

| Source | What it asks for | What nokey does |
|---|---|---|
| [Microsoft Agent 365](https://learn.microsoft.com/en-us/microsoft-agent-365/overview) † | One registry of agents, access control, a view of what they do, the means to stop one | `agents:` in the approved policy is the registry; grants per agent; a log per agent; `agent revoke` |
| [Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/agent-owners-sponsors-managers) † | A human sponsor is required for each agent identity | `sponsor` is required and is in every audit entry |
| [CNCF, cloud native agentic standards](https://www.cncf.io/blog/2026/03/23/cloud-native-agentic-standards/) † | A distinct identity per agent, short-lived and least-privilege access, a tamper-evident record of who used what | One key or account per agent; literal hosts, methods and paths; expiry; a hash-chained log |
| [CNCF, the platform must account for what its agents do](https://www.cncf.io/blog/2026/12/15/the-platform-must-account-for-what-its-agents-do/) † | A gateway that authenticates the agent, applies fixed limits and logs its SPIFFE ID | The broker does these three things |
| [SPIFFE ID](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md) | The form of a workload's name | The name in the log is a valid SPIFFE ID. nokey issues no SVID, so it is a name and not a credential |
| [IETF draft-ietf-wimse-aims](https://datatracker.ietf.org/doc/draft-ietf-wimse-aims/) † | One identifier per agent; an audit entry with agent, delegating user, resource, action, decision, time and a correlation ID | All of these are recorded. The correlation ID is returned as `X-Nokey-Request-Id`. This is a draft and will change |
| [NIST, design tenets for agent identity](https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems) † | Persistent identity apart from its credentials, least standing privilege, deterministic decisions, evidence | See "Where it falls short" |
| [OWASP ASI03](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/) † | Agents must not inherit a person's full access | An agent gets only its own grants; the other rules never apply to it |
| [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) † | `Ed25519` in place of the deprecated `EdDSA` | Key algorithms are `ES256` and `Ed25519` |
| [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) † | Covers HTTP; stdio servers should not follow it | Nothing changes for `nokey mcp serve` |

## Which approach

Each option is scored from 0 (fails) to 5 (fully meets it). The total is out
of 100. Weights and scores are judgments, so the next section tests how much
they matter.

| Option | Agent never holds the secret (25) | Others can't pose as the agent (20) | Works on one machine, no server (20) | Fits current standards (15) | Keeps the human gate (10) | Little to build and run (10) | Total |
|---|---|---|---|---|---|---|---|
| **A. Local broker; agent proves a key or account** | 5 | 4 | 5 | 3 | 5 | 2 | **84** |
| B. Local broker; identity from SPIRE | 5 | 5 | 1 | 5 | 4 | 1 | **74** |
| C. An identity provider issues tokens (Entra Agent ID, OAuth) | 3 | 4 | 1 | 5 | 3 | 1 | **58** |
| E. Only a name in the audit log | 3 | 0 | 5 | 1 | 3 | 5 | **54** |
| D. The platform's OIDC token, straight to Vault or AWS | 1 | 4 | 2 | 4 | 2 | 4 | **53** |

The weights follow nokey's purpose. Keeping the value from the agent is what
nokey is for, so it counts most. Being safe from impersonation is what makes
it an identity and not a label. Running on one machine is what nokey's users
have today.

### How firm the result is

| Change | A | B | C | D | E |
|---|---|---|---|---|---|
| As above | **84** | 74 | 58 | 53 | 54 |
| All weights equal | **80** | 70 | 57 | 57 | 57 |
| Standards weighted 30 instead of 15 | **80** | 79 | 65 | 58 | 48 |
| No weight on working on one machine | 80 | **88** | 68 | 56 | 43 |

A wins unless running on one machine counts for less than about 9 of the 100.
For a team that runs SPIRE already, B is the better choice. A leads there: the
broker, the grants, the log and the revocation stay the same, and a SPIRE
identity would be a third kind of `attest`.

## How the agent proves itself

| Option | Nothing to replay (30) | nokey issues no secret (25) | Works in a container, no server (25) | Little code near the secrets (20) | Total |
|---|---|---|---|---|---|
| **Signature over a fresh nonce** | 5 | 5 | 5 | 4 | **96** |
| Mutual TLS with a pinned certificate | 5 | 5 | 5 | 2 | **88** |
| JWT-SVID or OIDC token | 2 | 5 | 1 | 2 | **50** |
| Bearer token from nokey | 0 | 0 | 5 | 5 | **45** |

An agent with its own Linux account needs no key: the kernel tells the broker
which account connected.

## What was built, and what was not

| Step | State |
|---|---|
| `agents:` in the policy, `nokey agent enroll`, `list`, `revoke`, `unrevoke`, `archive-log` | Built, Linux |
| `nokey broker`, `nokey agent keygen`, `nokey agent proxy` | Built, Linux |
| A log per agent, `nokey audit list --agent` and `export --agent` | Built |
| Federated mode for CI (profile B) | Not started |
| A SPIRE identity as a kind of `attest` | Not planned yet; option B |
| macOS and Windows | Waiting on the open items in section 13 of the design |

## Where it falls short

- **Access is not short-lived.** An enrolment lasts up to 90 days. The
  standards above prefer minutes or hours. What limits this is that a
  connection is authenticated for 10 minutes at most, the broker stops after 7
  days, and nothing the agent holds works outside its sandbox.
- **The secret behind a grant may be long-lived.** nokey passes on the
  credential it was given and can't shorten its life.
- **No delegation chain.** An entry names the agent and its sponsor. An agent
  that starts another agent in its sandbox is one agent to nokey.
- **No person is asked about risky requests.** A grant is all or nothing.
- **A process running as you can use a grant.** See section 2 of the design.
- **The log is tamper-evident against the agent**, not against you.
