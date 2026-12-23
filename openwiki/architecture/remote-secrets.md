---
type: architecture
title: Remote secret servers
description: How a source build of nokey keeps user secrets in HashiCorp Vault or OpenBao. Covers the remote-vault and remote-aws-sm cargo features, the remote block in config.yaml, select_secrets and its refusals, the credential bound to one destination, token login and renewal, name-to-path mapping, HTTP safety rules, error mapping, and tests.
tags: [remote, vault, openbao, aws, storage, providers, credentials]
verified:
  - by: openwiki/0.9.0
    at: 2026-12-23T05:29:24.267Z
sources:
  - id: openwiki-source-fee3b480b3cd93d479714493
    resource: repo://crates/nokey-cli/Cargo.toml
  - id: openwiki-source-7831cddca984d626e6c69e47
    resource: repo://crates/nokey-cli/src/commands/remote.rs
  - id: openwiki-source-cfac6aa0d16c4b6baea5a202
    resource: repo://crates/nokey-cli/src/keyring.rs
  - id: openwiki-source-8a8803d3cf128d4ddfcac767
    resource: repo://crates/nokey-cli/tests/remote_exec.rs
  - id: openwiki-source-7106bf9683a0a49d388d28ca
    resource: repo://crates/nokey-core/src/remote.rs
  - id: openwiki-source-de5cf974429d84d75b4ebbf7
    resource: repo://crates/nokey-provider/src/remote/aws_sm.rs
  - id: openwiki-source-1f3671f081b00598814caed5
    resource: repo://crates/nokey-provider/src/remote/http.rs
  - id: openwiki-source-84df9774c59c72ceb2254652
    resource: repo://crates/nokey-provider/src/remote/naming.rs
  - id: openwiki-source-7f1998130727dbfc095a60e4
    resource: repo://crates/nokey-provider/src/remote/vault.rs
  - id: openwiki-source-042949ed74bc5d34f019d9a2
    resource: repo://crates/nokey-provider/src/store.rs
generated: { by: "claude-code", at: "2026-12-23T05:29:24.267Z" }
---

# Remote secret servers

nokey can keep **user secrets** in the KV engine of a HashiCorp Vault or OpenBao server. Everything nokey trusts stays local: the PIN hash, approvals, the audit key and the server credential live in the local keyring that `default_backend` selects ([Secret storage](secret-storage.md)).

The feature is off in release builds. It needs a cargo feature:

| Feature on `nokey-cli` | Effect |
|---|---|
| `remote-vault` | A `remote:` block can select Vault or OpenBao |
| `remote-aws-sm` | Compiles the AWS Secrets Manager provider. No config selects it, and it does not sign requests, so it cannot talk to AWS |

A build without `remote-vault` still parses the block and refuses to use any user secret while it is present. It never falls back to the local keyring.

## The pieces

| Part | Where | Job |
|---|---|---|
| `RemoteBlock`, `RemoteDestination` | `crates/nokey-core/src/remote.rs` | Parse and validate the block, compare it with the approval, store and load the credential |
| `select_secrets`, `RefusedSecrets` | `crates/nokey-cli/src/keyring.rs` | Decide whether secrets come from the local store, the server or nowhere |
| `remote login` / `logout` | `crates/nokey-cli/src/commands/remote.rs` | Manage the credential |
| `VaultKvProvider` | `crates/nokey-provider/src/remote/vault.rs` | One `SecretProvider` for both servers, KV v1 and v2 |
| `Authenticator` | `crates/nokey-provider/src/remote/auth.rs` | Turn a stored credential into a client token |
| `HttpClient`, `classify` | `crates/nokey-provider/src/remote/http.rs` | Requests, zeroizing buffers, status mapping |

## From config to provider

`open_keyring` opens the local backend first and passes it to `select_secrets`, which swaps only the user-secret half of the `KeyringStore`:

1. If `config.yaml` exists but did not load, refuse. The defaults may point at a different keyring.
2. If the caller asked for one particular macOS keychain (`dedicated_override`), stay local.
3. If there is no `remote:` block, stay local, **unless a remote destination is still approved**. Removing an approved block is a change that needs approval. This check uses `has_item`, which on macOS looks only for the name, so the normal case costs no Touch ID prompt.
4. Otherwise the block must be valid, the build must support it, the whole destination must equal the approved record, and a credential must be stored for exactly that destination.

When any check fails, the store gets `RefusedSecrets`, whose every operation returns the reason. Opening the keyring still succeeds, because `config approve`, `remote login`, `auth` and `audit` need only the local trust store and some of them are the way out.

Approval is covered in [Config approval and the security floor](../security/config-approval.md#the-remote-destination).

## The `remote:` block

| Key | Default | Rule |
|---|---|---|
| `type` | required | `vault` or `openbao` |
| `address` | required | `https://host[:port]`, no path, user name or password |
| `namespace` | none | Server namespace |
| `mount` | `secret` | KV mount |
| `kv_version` | `2` | `1` or `2` |
| `prefix` | `nokey` | Folder under the mount |
| `auth` | `token` | `token` or `approle` |
| `auth_mount` | `approle` | Only with `auth: approle` |

Plain `http` is accepted only for a loopback **IP address**. `http://localhost` is refused because the name means two addresses, and another program could listen on the one the server does not use. Shorthand numeric hosts such as `127.1` are refused so that the HTTP client cannot parse a different host than the one approved. Errors name the setting and never repeat its value, because people paste credentials in the wrong place.

An invalid block stays present as `RemoteBlock::Invalid`. It must not look like an absent block, which would mean the local keyring.

## The credential

`nokey remote login` reads a token, or a role ID and secret ID, from a hidden prompt on a terminal. It stores them in one keyring item, `__nokey_remote_credential__`, together with the destination they are for. It contacts no server. Replacing a stored credential goes through the human gate.

`load_credential` returns nothing when the stored destination differs from the current one, so a credential is never sent to a server it was not stored for. After changing and approving the block, log in again. `nokey remote logout` removes the item after the human gate. It does not revoke the credential on the server.

## Names and values on the server

The default `NameScheme::Flat` maps one name to one object: `NAME` becomes `<mount>/<prefix>/NAME`, field `value`. One policy pattern match is then one server object. Path segments are limited to letters, digits, `_`, `.` and `-`, so a name cannot leave the prefix.

- UTF-8 values are stored as text. Other bytes are stored as base64 with `value_encoding: base64`.
- A missing field, a non-string field or an unknown encoding is an error, never an empty value.
- `delete` removes every version, after checking that the secret exists, because KV answers success for a missing path.
- `get_many_raw` reads up to 8 secrets at once. If one read fails, the call fails and returns no values.
- On KV v2, `VersionedSecrets` offers reads of old versions and check-and-set writes. No command uses it yet.

## Tokens

`VaultKvProvider` logs in on first use and keeps the client token in memory. It renews a renewable token once a third of its lifetime is left.

| Method | Login | After expiry |
|---|---|---|
| `token` | `lookup-self`, only to learn the lifetime. A `403` is tolerated: the token may lack that permission and still work | Fails with `AuthExpired` |
| `approle` | `auth/<mount>/login` | Logs in again and retries the request once |

OpenBao answers `permission denied` for both an expired token and a forbidden path. On a `403`, the provider asks `lookup-self` to tell them apart, so an expired token is not reported as a policy problem.

`Flavour` also controls listing. OpenBao pages KV v2 lists and Vault does not. A server that ignores paging fails the call instead of returning a partial list.

## HTTP rules

`HttpClient` holds the rules every provider must follow:

- **No redirects.** A redirect is an error, so a token never reaches another host. Point `address` at the active node.
- **No proxy for cleartext.** An `http` base ignores `HTTP_PROXY` and `ALL_PROXY`, which would see the token.
- **Zeroizing buffers** for request and response bodies. Chunks inside hyper's own read buffer usually cannot be wiped.
- **No server message in an error** when the request carried a secret, in case the server echoes its input.

The certificate must chain to a public root. A private CA is not supported. The request timeout is 10 seconds.

`classify` maps statuses in one place:

| Status | `ProviderError` |
|---|---|
| `401`, or `403` with `invalid token` | `AuthExpired` |
| other `403` | `AccessDenied` |
| `404` | `NotFound` |
| `400` naming check-and-set | `Conflict` |
| `503` saying sealed | `Sealed` |
| `412`, `429`, other `5xx` | `Unavailable` |

These variants exist only when the `remote` feature is compiled in.

## Tests

- `crates/nokey-cli/tests/remote_exec.rs` drives the real commands against a fake Vault: approval, refusal, credential binding, MCP and proxy use. Some tests need `remote-vault`. One checks that a build without it says so.
- `crates/nokey-provider/tests/conformance.rs` runs one behaviour suite over every provider. `remote_faults.rs` covers server errors, expiry, redirects and leaks.
- `crates/nokey-provider/tests/support/mod.rs` supplies the fakes and starts live `bao` or `vault` dev servers. Live tests skip when the binary is not on `PATH`, unless `NOKEY_REQUIRE_LIVE=1`.

See [Testing](../operations/testing.md#remote-providers) for the commands.

Source comments cite a design record at `docs/design/remote-providers.md`. It is not in the repository.

Related: [Secret storage](secret-storage.md), [Config approval and the security floor](../security/config-approval.md), [Configuration](../reference/configuration.md), [Testing](../operations/testing.md).
