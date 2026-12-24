# Roadmap

What comes after 0.14.0. These are plans, not promises, and none has a date.
Progress is tracked in [issues](https://github.com/nokey-ai/nokey/issues).

This is the roadmap from [nokey.ai](https://nokey.ai/#roadmap). Change both
together.

## Agent identity tied to secrets

**Planned.** Approve an agent once, and say which secrets it may use, on which hosts and until when. It proves who it is on every connection, then works without prompts, and the audit log shows which agent did what. Linux comes first.

The [design](../docs/design/agent-identity.md) is a proposal; none of it is built.

## OpenBao, Vault and password managers

**Planned.** Read secrets from the store you already use and keep nokey’s approval, policy, redaction and audit on top. 1Password and pass are likely first, then OpenBao and HashiCorp Vault.

Progress: Vault and OpenBao work in builds from source with the `remote-vault`
feature ([#120](https://github.com/nokey-ai/nokey/pull/120)). Still open:
[release builds](https://github.com/nokey-ai/nokey/issues/139),
[private certificate authorities](https://github.com/nokey-ai/nokey/issues/138),
[existing local secrets](https://github.com/nokey-ai/nokey/issues/140) and
[AWS Secrets Manager](https://github.com/nokey-ai/nokey/issues/141).

## Out-of-bounds audit flags

**Planned.** Mark audit entries that fell outside policy, such as denied commands, blocked hosts and refused approvals. Filter to them, and see a count in `nokey status`.

Progress: on `main`, and in the next release.

## Proxy v2 on the CLI

**Planned.** Limit an injected credential to specific methods and paths on a host, and keep the proxy running as rules and secrets change.

## Approval dialogs on Linux and Windows

**Planned.** Approve MCP requests at the machine with a system prompt (pinentry or polkit on Linux, Windows Hello), where they are refused today.

## Proxy web interface

**Exploring.** A browser view of what the proxy injects and blocks, next to the CLI. What it should show and control is still open.

## Rules scoped to arguments and directory

**Exploring.** Allow `gh pr list` without allowing every `gh` subcommand under the same rule.

## Placeholders in stdin and files

**Exploring.** Fill `${{NOKEY:NAME}}` in a tool’s stdin or config file, not only in arguments.

## Audit copy outside the config directory

**Exploring.** Send a second copy of audit entries to syslog or a file elsewhere, so a local program cannot quietly delete them.
