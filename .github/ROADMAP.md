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

Progress: on `main`, and in the next release, Vault and OpenBao are in release
builds ([#157](https://github.com/nokey-ai/nokey/pull/157)), connect to servers
with a private certificate authority
([#159](https://github.com/nokey-ai/nokey/pull/159)), and `nokey remote push`
copies existing local secrets to the server
([#151](https://github.com/nokey-ai/nokey/pull/151)). Still open:
[AWS Secrets Manager](https://github.com/nokey-ai/nokey/issues/141), which
works in builds from source with the `remote-aws-sm` feature but is not yet
tested against AWS. Work on 1Password and pass has not started.

## Out-of-bounds audit flags

**Planned.** Mark audit entries that fell outside policy, such as denied commands, blocked hosts and refused approvals. Filter to them, and see a count in `nokey status`.

Progress: on `main`, and in the next release
([#149](https://github.com/nokey-ai/nokey/pull/149)).

## Proxy v2 on the CLI

**Planned.** Limit an injected credential to specific methods and paths on a host, and keep the proxy running as rules and secrets change.

Progress: on `main`, and in the next release
([#153](https://github.com/nokey-ai/nokey/pull/153),
[#160](https://github.com/nokey-ai/nokey/pull/160)).

## Approval dialogs on Linux and Windows

**Planned.** Approve MCP requests at the machine with a system prompt (pinentry or polkit on Linux, Windows Hello), where they are refused today.

Progress: on `main`, and in the next release, Linux asks for your nokey PIN in
a pinentry dialog ([#152](https://github.com/nokey-ai/nokey/pull/152)). Still
open: Windows, which still refuses, and polkit.

## Proxy web interface

**Exploring.** A browser view of what the proxy injects and blocks, next to the CLI. What it should show and control is still open.

## Rules scoped to arguments and directory

**Exploring.** Allow `gh pr list` without allowing every `gh` subcommand under the same rule.

Progress: on `main`, and in the next release
([#155](https://github.com/nokey-ai/nokey/pull/155)).

## Placeholders in stdin and files

**Exploring.** Fill `${{NOKEY:NAME}}` in a tool’s stdin or config file, not only in arguments.

Progress: on `main`, and in the next release, for the MCP tool
`exec_with_secrets` ([#154](https://github.com/nokey-ai/nokey/pull/154)). Still
open: `nokey exec`, and files on Windows.

## Audit copy outside the config directory

**Exploring.** Send a second copy of audit entries to syslog or a file elsewhere, so a local program cannot quietly delete them.

Progress: on `main`, and in the next release, `audit.copy: syslog` sends the
copy to the system log on Linux and macOS
([#158](https://github.com/nokey-ai/nokey/pull/158)). Still open: a file
elsewhere, and Windows.
