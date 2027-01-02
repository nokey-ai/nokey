# Roadmap

What comes after 0.15.0. These are plans, not promises, and none has a date.
Progress is tracked in [issues](https://github.com/nokey-ai/nokey/issues).

This is the roadmap from [nokey.ai](https://nokey.ai/#roadmap). Change both
together.

## Agent identity tied to secrets

**Linux is built, and not yet released.** Approve an agent once, and say which secrets it may use, on which hosts and until when. It proves who it is on every connection, then works without prompts, and the audit log shows which agent did what.

Still to come: agents in CI that sign in to Vault or AWS with the platform's own token, and macOS and Windows. The [design](../docs/design/agent-identity.md) says what each waits for, and the [plan](../docs/design/agent-identity-plan.md) why it works this way.

## Password managers and AWS Secrets Manager

**Planned.** Read secrets from the store you already use and keep nokey’s approval, policy, redaction and audit on top. Vault and OpenBao work since 0.15.0. AWS Secrets Manager works in builds from source but is not yet tested against AWS. Work on 1Password and pass has not started.

[AWS Secrets Manager](https://github.com/nokey-ai/nokey/issues/141) needs the
`remote-aws-sm` feature in a build from source.

## Approval dialog on Windows

**Planned.** Approve MCP requests at the machine with Windows Hello, where they are refused today. Linux has had a PIN dialog since 0.15.0; polkit is still to come there.

## Proxy web interface

**Exploring.** A browser view of what the proxy injects and blocks, next to the CLI. What it should show and control is still open.

## Placeholders in more places

**Exploring.** Fill `${{NOKEY:NAME}}` in `nokey exec`, and in files on Windows. The MCP tool `exec_with_secrets` has filled standard input, and files on macOS and Linux, since 0.15.0.

## Audit copy on Windows or to a file

**Exploring.** Send the second copy of audit entries to a file elsewhere, and support Windows. Since 0.15.0, `audit.copy: syslog` sends it to the system log on Linux and macOS.
