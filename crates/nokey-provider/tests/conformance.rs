//! One behavioural contract for every `SecretProvider`. Each provider runs
//! the same `suite` unchanged; only the constructor differs.

mod support;

use std::sync::Arc;

use nokey_provider::error::ProviderError;
use nokey_provider::file::{FileProvider, StaticPasswordPrompt};
use nokey_provider::memory::MemoryProvider;
use nokey_provider::traits::SecretProvider;

const NS: &str = "conformance-ns";

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

async fn sorted_list(p: &dyn SecretProvider, ns: Option<&str>) -> Vec<String> {
    let mut l = p.list_keys(ns).await.unwrap();
    l.sort();
    l
}

/// The contract callers of `KeyringStore` rely on.
pub async fn suite(p: &dyn SecretProvider) {
    let caps = p.capabilities();
    assert!(caps.supports_write && caps.supports_delete && caps.supports_list);
    let tag = caps.backend_name;

    // Missing secret.
    let err = p.get_raw(None, "MISSING").await.unwrap_err();
    assert!(err.is_not_found(), "{tag}: get missing -> {err:?}");
    assert!(sorted_list(p, None).await.is_empty(), "{tag}: starts empty");

    // Round trips: text with JSON-hostile characters, binary, empty.
    let text = "line1\n\"quoted\" \\ back\tslash ünïcödé 🔑";
    let binary = [0u8, 0xff, 0x80, 0x00, b'z'];
    p.set_raw(None, "API_KEY", text.as_bytes(), Some("nokey: API_KEY"))
        .await
        .unwrap();
    p.set_raw(None, "BIN.blob", &binary, None).await.unwrap();
    p.set_raw(None, "EMPTY_ONE", b"", None).await.unwrap();
    assert_eq!(
        p.get_raw(None, "API_KEY").await.unwrap().as_slice(),
        text.as_bytes(),
        "{tag}"
    );
    assert_eq!(
        p.get_raw(None, "BIN.blob").await.unwrap().as_slice(),
        binary,
        "{tag}"
    );
    assert_eq!(
        p.get_raw(None, "EMPTY_ONE").await.unwrap().as_slice(),
        b"",
        "{tag}"
    );

    // Overwrite.
    p.set_raw(None, "API_KEY", b"second", None).await.unwrap();
    assert_eq!(
        p.get_raw(None, "API_KEY").await.unwrap().as_slice(),
        b"second",
        "{tag}"
    );

    // List is exactly what was written.
    assert_eq!(
        sorted_list(p, None).await,
        names(&["API_KEY", "BIN.blob", "EMPTY_ONE"]),
        "{tag}"
    );

    // get_many: all present, then fail closed on one missing.
    let many = p
        .get_many_raw(None, &names(&["API_KEY", "EMPTY_ONE"]))
        .await
        .unwrap();
    assert_eq!(many.len(), 2, "{tag}");
    assert_eq!(many["API_KEY"].as_slice(), b"second", "{tag}");
    let err = p
        .get_many_raw(None, &names(&["API_KEY", "NOPE", "EMPTY_ONE"]))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProviderError::NotFound(k) if k.contains("NOPE")),
        "{tag}: {err:?}"
    );
    let shown = format!("{err} {err:?}");
    assert!(
        !shown.contains("second"),
        "{tag}: value leaked into {shown}"
    );

    // Delete, then gone everywhere; deleting again is NotFound.
    p.delete_raw(None, "EMPTY_ONE").await.unwrap();
    assert!(
        p.get_raw(None, "EMPTY_ONE")
            .await
            .unwrap_err()
            .is_not_found(),
        "{tag}"
    );
    assert_eq!(
        sorted_list(p, None).await,
        names(&["API_KEY", "BIN.blob"]),
        "{tag}"
    );
    let err = p.delete_raw(None, "EMPTY_ONE").await.unwrap_err();
    assert!(err.is_not_found(), "{tag}: delete missing -> {err:?}");

    // A deleted name is free again at once.
    p.set_raw(None, "EMPTY_ONE", b"again", None).await.unwrap();
    assert_eq!(
        p.get_raw(None, "EMPTY_ONE").await.unwrap().as_slice(),
        b"again",
        "{tag}"
    );
    p.delete_raw(None, "EMPTY_ONE").await.unwrap();

    // A value longer than one read, with spaces at the ends that must survive.
    let long = format!("  {}\n ", "x".repeat(32 * 1024));
    p.set_raw(None, "LONG", long.as_bytes(), None)
        .await
        .unwrap();
    assert!(
        p.get_raw(None, "LONG").await.unwrap().as_slice() == long.as_bytes(),
        "{tag}: long value changed"
    );
    p.delete_raw(None, "LONG").await.unwrap();

    // No names is no secrets, and an empty namespace is the default one.
    assert!(p.get_many_raw(None, &[]).await.unwrap().is_empty(), "{tag}");
    assert_eq!(
        p.get_raw(Some(""), "API_KEY").await.unwrap().as_slice(),
        b"second",
        "{tag}"
    );

    // Namespaces isolate both values and listings.
    if caps.supports_namespaces {
        p.set_raw(Some(NS), "API_KEY", b"in-ns", None)
            .await
            .unwrap();
        assert_eq!(
            p.get_raw(Some(NS), "API_KEY").await.unwrap().as_slice(),
            b"in-ns",
            "{tag}"
        );
        assert_eq!(
            p.get_raw(None, "API_KEY").await.unwrap().as_slice(),
            b"second",
            "{tag}"
        );
        assert_eq!(sorted_list(p, Some(NS)).await, names(&["API_KEY"]), "{tag}");
        assert_eq!(
            sorted_list(p, None).await,
            names(&["API_KEY", "BIN.blob"]),
            "{tag}"
        );
        p.delete_raw(Some(NS), "API_KEY").await.unwrap();
        assert_eq!(
            p.get_raw(None, "API_KEY").await.unwrap().as_slice(),
            b"second",
            "{tag}"
        );
    } else {
        assert!(
            p.get_raw(Some(NS), "API_KEY").await.is_err(),
            "{tag}: ns must not be ignored"
        );
    }

    for k in ["API_KEY", "BIN.blob"] {
        p.delete_raw(None, k).await.unwrap();
    }
    assert!(sorted_list(p, None).await.is_empty(), "{tag}: ends empty");
}

#[tokio::test]
async fn memory_conforms() {
    suite(&MemoryProvider::new()).await;
}

#[tokio::test]
async fn file_conforms() {
    let dir = tempfile::tempdir().unwrap();
    let password = format!(
        "conformance-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let p = FileProvider::new(
        dir.path(),
        Arc::new(StaticPasswordPrompt::new(password.as_str())),
    );
    suite(&p).await;
}

#[cfg(feature = "remote-vault")]
mod vault_family {
    use super::*;
    use nokey_provider::remote::auth::{Authenticator, TokenAuth};
    use nokey_provider::remote::vault::{Flavour, KvVersion, VaultKvConfig, VaultKvProvider};
    use zeroize::Zeroizing;

    fn token(t: &str) -> Arc<dyn Authenticator> {
        Arc::new(TokenAuth::new(Zeroizing::new(t.to_string())))
    }

    fn provider(addr: &str, flavour: Flavour, kv: KvVersion, tok: &str) -> VaultKvProvider {
        let mut cfg = VaultKvConfig::new(addr, flavour);
        if kv == KvVersion::V1 {
            cfg.mount = "kv1".into();
        }
        cfg.kv = kv;
        VaultKvProvider::new(cfg, token(tok)).unwrap()
    }

    async fn live(bin: &str, flavour: Flavour, kv: KvVersion) {
        let Some(server) = support::dev_server(bin, false) else {
            return;
        };
        suite(&provider(&server.addr, flavour, kv, "root")).await;
    }

    #[tokio::test]
    async fn openbao_kv2_conforms() {
        live("bao", Flavour::OpenBao, KvVersion::V2).await;
    }

    #[tokio::test]
    async fn openbao_kv1_conforms() {
        live("bao", Flavour::OpenBao, KvVersion::V1).await;
    }

    #[tokio::test]
    async fn vault_kv2_conforms() {
        live("vault", Flavour::Vault, KvVersion::V2).await;
    }

    #[tokio::test]
    async fn vault_kv1_conforms() {
        live("vault", Flavour::Vault, KvVersion::V1).await;
    }

    /// The flavour decision: each flavour setting against the other server.
    /// `vault` on OpenBao only loses pagination; `openbao` on Vault must
    /// refuse to list rather than trust a listing Vault did not paginate.
    #[tokio::test]
    async fn flavours_cross_run() {
        live("bao", Flavour::Vault, KvVersion::V2).await;
        let Some(server) = support::dev_server("vault", false) else {
            return;
        };
        let p = provider(&server.addr, Flavour::OpenBao, KvVersion::V2, "root");
        let err = p.list_keys(None).await.unwrap_err();
        assert!(matches!(err, ProviderError::Unsupported(_)), "{err:?}");
        p.set_raw(None, "A", b"x", None).await.unwrap();
        let err = p.list_keys(None).await.unwrap_err();
        assert!(matches!(err, ProviderError::Unsupported(_)), "{err:?}");
        assert_eq!(p.get_raw(None, "A").await.unwrap().as_slice(), b"x");
    }

    #[tokio::test]
    async fn wiremock_fake_vault_conforms() {
        let (server, _fake, root) = support::fake_vault().await;
        suite(&provider(
            &server.uri(),
            Flavour::Vault,
            KvVersion::V2,
            &root,
        ))
        .await;
    }
}

#[cfg(feature = "remote-aws-sm")]
#[tokio::test]
async fn wiremock_fake_aws_sm_conforms() {
    let (server, _fake) = support::fake_aws().await;
    let p = nokey_provider::remote::aws_sm::AwsSmProvider::new(
        &server.uri(),
        support::AWS_REGION,
        "nokey",
        support::aws_credentials(None),
    )
    .unwrap();
    suite(&p).await;
}
