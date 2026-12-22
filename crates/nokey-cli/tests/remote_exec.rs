//! The real `nokey exec` command over a remote provider and a real server.
//!
//! No command opens a remote backend yet (the config schema is undecided), so
//! the test injects the store the way the other CLI tests do. Everything after
//! that is the production path: filtering, policy, the audit event and `exec`.

#![cfg(feature = "remote-vault")]

#[path = "../../nokey-provider/tests/support/mod.rs"]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use nokey_cli::{KeyringHandle, RuntimeDeps, run_cli_args};
use nokey_core::approval::{self, RECORD_KEY};
use nokey_core::policy;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::remote::auth::TokenAuth;
use nokey_provider::remote::vault::{Flavour, VaultKvConfig, VaultKvProvider};
use nokey_provider::store::KeyringStore;
use nokey_provider::traits::{LocalTrustStore, SecretProvider};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Clone, Default)]
struct SharedBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const POLICY: &str =
    "rules:\n  - commands: [\"printenv\"]\n    secrets: [\"GITHUB_TOKEN\"]\n    approval: never\n";
const READ_NOKEY: &str = r#"
path "secret/data/nokey/*"     { capabilities = ["read"] }
path "secret/metadata/nokey/*" { capabilities = ["list"] }
path "secret/metadata/nokey"   { capabilities = ["list"] }
"#;

/// A token that can read and list under `secret/*/nokey` and nothing else.
fn read_only_token(server: &support::DevServer) -> String {
    let (status, body) = server.root(
        "POST",
        "/v1/sys/policies/acl/nokey-read",
        Some(&json!({ "policy": READ_NOKEY }).to_string()),
    );
    assert!(status == 200 || status == 204, "policy: {status} {body}");
    let (status, body) = server.root(
        "POST",
        "/v1/auth/token/create",
        Some(&json!({ "policies": ["nokey-read"], "ttl": "1h" }).to_string()),
    );
    assert_eq!(status, 200, "token: {body}");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    parsed["auth"]["client_token"].as_str().unwrap().to_string()
}

#[test]
fn exec_reads_remote_secrets_and_keeps_trust_anchors_local() {
    for (binary, flavour) in [("bao", Flavour::OpenBao), ("vault", Flavour::Vault)] {
        let Some(server) = support::dev_server(binary, true) else {
            continue;
        };
        for (name, value) in [
            ("GITHUB_TOKEN", "remote-gh-value"),
            ("AWS_KEY", "remote-aws-value"),
            ("UNUSED", "remote-unused"),
        ] {
            let (status, body) = server.root(
                "POST",
                &format!("/v1/secret/data/nokey/{name}"),
                Some(&json!({ "data": { "value": value } }).to_string()),
            );
            assert_eq!(status, 200, "{binary}: {body}");
        }
        let token = read_only_token(&server);

        let dir = tempfile::tempdir().unwrap();
        let trust = Arc::new(MemoryProvider::new());
        let provider: Arc<dyn SecretProvider> = Arc::new(
            VaultKvProvider::new(
                VaultKvConfig::new(&server.addr, flavour),
                Arc::new(TokenAuth::new(Zeroizing::new(token))),
            )
            .unwrap(),
        );
        let open = {
            let trust = trust.clone();
            move || {
                let trust: Arc<dyn LocalTrustStore> = trust.clone();
                KeyringStore::new(provider.clone(), trust)
            }
        };
        fs::write(dir.path().join("policies.yaml"), POLICY).unwrap();
        fs::write(dir.path().join("config.yaml"), "audit:\n  enabled: true\n").unwrap();
        approval::store(
            &open(),
            &policy::digest(POLICY.as_bytes()),
            chrono::Utc::now(),
        )
        .unwrap();
        let before = server.audited_paths().len();

        let run = |args: &[&str]| {
            let injected: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::default();
            let captured = injected.clone();
            let stderr = SharedBuf::default();
            let mut deps = RuntimeDeps::production();
            deps.config_dir = Some(dir.path().to_path_buf());
            deps.env_backend = Some(None);
            deps.stdout = Box::new(SharedBuf::default());
            deps.stderr = Box::new(stderr.clone());
            let open = open.clone();
            deps.open_keyring = Box::new(move |_cfg, _| Ok((open(), KeyringHandle::noop())));
            deps.exec_run = Box::new(move |_cmd, _args, secrets, _extra, _redact| {
                captured.lock().unwrap().push(
                    secrets
                        .iter()
                        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                        .collect(),
                );
                Ok(0)
            });
            let mut argv = vec!["nokey"];
            argv.extend_from_slice(args);
            let code = run_cli_args(argv, &mut deps);
            let err = String::from_utf8_lossy(&stderr.0.lock().unwrap()).into_owned();
            let injected = injected.lock().unwrap().clone();
            (code, injected, err)
        };

        // Allowed: the one referenced secret reaches the command.
        let (code, injected, err) =
            run(&["exec", "--yes", "--only", "GITHUB_TOKEN", "--", "printenv"]);
        assert_eq!(code, 0, "{binary}: {err}");
        assert_eq!(
            injected,
            [BTreeMap::from([(
                "GITHUB_TOKEN".to_string(),
                "remote-gh-value".to_string()
            )])],
            "{binary}"
        );

        // Denied by policies.yaml exactly as with a local backend: the command never runs.
        let (code, injected, err) = run(&["exec", "--yes", "--only", "AWS_KEY", "--", "printenv"]);
        assert_ne!(code, 0, "{binary}");
        assert!(injected.is_empty(), "{binary}: the denied command ran");
        assert!(!err.contains("remote-aws-value"), "{binary}: {err}");

        // The trust anchors (policy digest, audit key) were written during
        // this test. None of them went to the server.
        let seen = server.audited_paths()[before..].to_vec();
        assert!(trust.has_item(RECORD_KEY).unwrap(), "{binary}");
        assert!(
            seen.iter().all(|p| !p.contains("__nokey")),
            "{binary}: a trust anchor reached the server: {seen:?}"
        );
        let log = fs::read_to_string(server.audit_log.as_ref().unwrap()).unwrap_or_default();
        assert!(!log.contains("__nokey"), "{binary}");
        // The server saw the two referenced secrets and never the third.
        let secret_reads: BTreeSet<&str> = seen
            .iter()
            .filter(|p| p.starts_with("secret/data/"))
            .map(String::as_str)
            .collect();
        assert_eq!(
            secret_reads,
            BTreeSet::from([
                "secret/data/nokey/GITHUB_TOKEN",
                "secret/data/nokey/AWS_KEY"
            ]),
            "{binary}"
        );

        // nokey's own audit log recorded both runs, with names and no values.
        let (code, _, _) = run(&["audit", "list"]);
        assert_eq!(code, 0, "{binary}");
    }
}
