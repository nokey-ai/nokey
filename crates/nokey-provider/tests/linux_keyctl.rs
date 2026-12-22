#![cfg(target_os = "linux")]
//! Kernel keyring (`keyctl`) provider tests.
//!
//! Sync tests use `KeyctlScope::Thread` on a freshly spawned thread, so each
//! one starts with an empty thread keyring that the kernel drops when the
//! thread exits.
//!
//! Async tests hop threads through `spawn_blocking`, so they cannot use the
//! thread or process keyring: the kernel attaches a process keyring to the
//! creating thread's credentials only, so a blocking-pool thread that already
//! existed never sees it, and a `get` after a `set` misses. They use the user
//! keyring instead, which is also what nokey uses in production, with names
//! unique to the test, and delete every key they create.

use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use linux_keyutils::KeyRingIdentifier;
use nokey_core::error::StoreError;
use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::linux::{KeyctlProvider, KeyctlScope, LinuxProvider};
use nokey_provider::traits::{LocalTrustStore, ProviderCapabilities, SecretProvider};

static SEQ: AtomicUsize = AtomicUsize::new(0);

/// Returns a name no other test (or concurrent test binary) uses.
fn unique(tag: &str) -> String {
    format!(
        "nokey-test-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Runs `f` on a new OS thread, so its thread keyring is new and is destroyed
/// when `f` returns, whatever thread the test harness uses.
fn on_fresh_thread<F: FnOnce() + Send + 'static>(f: F) {
    if let Err(panic) = std::thread::spawn(f).join() {
        std::panic::resume_unwind(panic);
    }
}

fn thread_provider(tag: &str) -> KeyctlProvider {
    KeyctlProvider::new(unique(tag), KeyctlScope::Thread)
}

fn user_provider(tag: &str) -> KeyctlProvider {
    KeyctlProvider::new(unique(tag), KeyctlScope::User)
}

/// Whether this process can read back what it writes to the user keyring.
///
/// New keys get the kernel's default permissions: everything for a process
/// that "possesses" the key, view only for the rest of the user. A key in the
/// user keyring is possessed only if this process's session keyring links the
/// user keyring, as a desktop login's `pam_keyinit` does. A CI runner (and
/// likely a systemd service or container) has no such link, so a read of a
/// key just added is refused there. The probe key may be left behind then,
/// since deleting needs the same permission.
fn user_keyring_is_readable() -> bool {
    let p = user_provider("probe");
    let key = unique("PROBE");
    if p.set_sync(&key, b"x", None).is_err() {
        return false;
    }
    let readable = p.get_sync(&key).is_ok();
    let _ = p.delete_sync(&key);
    readable
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn expected_capabilities() -> ProviderCapabilities {
    ProviderCapabilities {
        backend_name: "keyctl",
        supports_write: true,
        supports_delete: true,
        supports_list: true,
        supports_rename_atomic: false,
        is_remote: false,
        supports_namespaces: false,
    }
}

// ---------------------------------------------------------------------------
// KeyctlScope
// ---------------------------------------------------------------------------

#[test]
fn scope_from_str_accepts_every_valid_name() {
    let cases = [
        ("", KeyctlScope::User),
        ("user", KeyctlScope::User),
        ("  USER  ", KeyctlScope::User),
        ("usersession", KeyctlScope::UserSession),
        ("user-session", KeyctlScope::UserSession),
        ("UserSession", KeyctlScope::UserSession),
        ("session", KeyctlScope::Session),
        ("Session", KeyctlScope::Session),
        ("process", KeyctlScope::Process),
        ("PROCESS", KeyctlScope::Process),
        ("thread", KeyctlScope::Thread),
        ("\tthread\n", KeyctlScope::Thread),
    ];
    for (input, want) in cases {
        let got = KeyctlScope::from_str(input)
            .unwrap_or_else(|e| panic!("{input:?} should parse, got {e}"));
        assert_eq!(got, want, "input {input:?}");
        // `str::parse` goes through the same impl.
        assert_eq!(input.parse::<KeyctlScope>().ok(), Some(want));
    }
}

#[test]
fn scope_from_str_rejects_unknown_names() {
    for input in ["bogus", "group", "user_session", "threads"] {
        match KeyctlScope::from_str(input) {
            Err(ProviderError::Backend(msg)) => {
                assert!(msg.contains("unknown keyctl scope"), "message: {msg}");
                assert!(msg.contains(input), "message {msg:?} should name {input:?}");
            }
            other => panic!("{input:?}: expected Backend error, got {other:?}"),
        }
    }
    // The error names the normalized (trimmed, lowercased) input.
    match KeyctlScope::from_str("  Bogus ") {
        Err(ProviderError::Backend(msg)) => assert!(msg.contains("\"bogus\""), "message: {msg}"),
        other => panic!("expected Backend error, got {other:?}"),
    }
}

#[test]
fn scope_default_is_user() {
    assert_eq!(KeyctlScope::default(), KeyctlScope::User);
}

#[test]
fn scope_to_identifier_maps_each_variant() {
    assert_eq!(KeyctlScope::User.to_identifier(), KeyRingIdentifier::User);
    assert_eq!(
        KeyctlScope::UserSession.to_identifier(),
        KeyRingIdentifier::UserSession
    );
    assert_eq!(
        KeyctlScope::Session.to_identifier(),
        KeyRingIdentifier::Session
    );
    assert_eq!(
        KeyctlScope::Process.to_identifier(),
        KeyRingIdentifier::Process
    );
    assert_eq!(
        KeyctlScope::Thread.to_identifier(),
        KeyRingIdentifier::Thread
    );
}

// ---------------------------------------------------------------------------
// Construction and metadata
// ---------------------------------------------------------------------------

#[test]
fn new_keeps_service_name_and_scope() {
    let p = KeyctlProvider::new("my-service", KeyctlScope::Session);
    assert_eq!(p.service_name(), "my-service");
    assert_eq!(p.scope(), KeyctlScope::Session);

    let owned = KeyctlProvider::new(String::from("owned"), KeyctlScope::Thread);
    assert_eq!(owned.service_name(), "owned");
    assert_eq!(owned.scope(), KeyctlScope::Thread);

    let cloned = owned.clone();
    assert_eq!(cloned.service_name(), "owned");
    assert_eq!(cloned.scope(), KeyctlScope::Thread);
}

#[test]
fn new_defaults_empty_service_name_to_nokey() {
    let p = KeyctlProvider::new("", KeyctlScope::Process);
    assert_eq!(p.service_name(), "nokey");
    assert_eq!(p.scope(), KeyctlScope::Process);
}

#[test]
fn capabilities_and_backend_name() {
    let p = KeyctlProvider::new("caps", KeyctlScope::Thread);
    assert_eq!(p.capabilities(), expected_capabilities());
    assert_eq!(LocalTrustStore::backend_name(&p), "keyctl");

    let linux = LinuxProvider::Keyctl(p);
    assert_eq!(linux.capabilities(), expected_capabilities());
    assert_eq!(LocalTrustStore::backend_name(&linux), "keyctl");
}

// ---------------------------------------------------------------------------
// Sync API (thread keyring)
// ---------------------------------------------------------------------------

#[test]
fn sync_round_trip_preserves_binary_bytes() {
    on_fresh_thread(|| {
        let p = thread_provider("binary");
        let value: Vec<u8> = (0..=255u8).collect();
        p.set_sync("BINARY", &value, Some("label"))
            .expect("set binary");
        let got = p.get_sync("BINARY").expect("get binary");
        assert_eq!(got.as_slice(), value.as_slice());

        p.set_sync("TEXT", b"hello world", None).expect("set text");
        assert_eq!(
            p.get_sync("TEXT").expect("get text").as_slice(),
            b"hello world"
        );

        p.delete_sync("BINARY").expect("delete binary");
        p.delete_sync("TEXT").expect("delete text");
    });
}

#[test]
fn sync_set_overwrites_existing_key() {
    on_fresh_thread(|| {
        let p = thread_provider("overwrite");
        p.set_sync("TOKEN", b"first", None).expect("first set");
        p.set_sync("TOKEN", b"second-and-longer", None)
            .expect("second set");
        assert_eq!(
            p.get_sync("TOKEN").expect("get").as_slice(),
            b"second-and-longer"
        );
        // Overwriting updates the key in place: there is still one entry.
        assert_eq!(p.list_sync().expect("list"), vec!["TOKEN".to_string()]);
        p.delete_sync("TOKEN").expect("delete");
    });
}

#[test]
fn sync_missing_key_is_not_found() {
    on_fresh_thread(|| {
        let p = thread_provider("missing");
        let err = p.get_sync("NOPE").expect_err("get missing");
        assert!(err.is_not_found(), "get: {err:?}");
        assert!(matches!(&err, ProviderError::NotFound(k) if k == "NOPE"));

        let err = p.delete_sync("NOPE").expect_err("delete missing");
        assert!(err.is_not_found(), "delete: {err:?}");
    });
}

#[test]
fn sync_get_and_delete_after_delete_are_not_found() {
    on_fresh_thread(|| {
        let p = thread_provider("gone");
        p.set_sync("GONE", b"v", None).expect("set");
        p.delete_sync("GONE").expect("delete");

        assert!(p.get_sync("GONE").expect_err("get").is_not_found());
        assert!(p.delete_sync("GONE").expect_err("delete").is_not_found());
        assert!(p.list_sync().expect("list").is_empty());
    });
}

#[test]
fn sync_empty_key_is_invalid() {
    on_fresh_thread(|| {
        let p = thread_provider("empty-key");
        assert!(matches!(p.get_sync(""), Err(ProviderError::InvalidKey(_))));
        assert!(matches!(
            p.set_sync("", b"v", None),
            Err(ProviderError::InvalidKey(_))
        ));
        assert!(matches!(
            p.delete_sync(""),
            Err(ProviderError::InvalidKey(_))
        ));
        assert!(p.list_sync().expect("list").is_empty());
    });
}

#[test]
fn sync_nul_in_key_is_backend_error_not_not_found() {
    on_fresh_thread(|| {
        let p = thread_provider("nul-key");
        for err in [
            p.get_sync("A\0B").expect_err("get"),
            p.set_sync("A\0B", b"v", None).expect_err("set"),
            p.delete_sync("A\0B").expect_err("delete"),
        ] {
            match err {
                ProviderError::Backend(msg) => assert!(msg.contains("keyctl error"), "{msg}"),
                other => panic!("expected Backend, got {other:?}"),
            }
        }
        assert!(p.list_sync().expect("list").is_empty());
    });
}

#[test]
fn sync_rejected_payloads_are_backend_errors() {
    on_fresh_thread(|| {
        let p = thread_provider("payload");
        // The kernel's "user" key type takes 1..=32767 payload bytes.
        let err = p.set_sync("EMPTY", b"", None).expect_err("empty payload");
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        let huge = vec![b'x'; 40_000];
        let err = p.set_sync("HUGE", &huge, None).expect_err("huge payload");
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        assert!(p.list_sync().expect("list").is_empty());
    });
}

#[test]
fn sync_list_returns_exactly_created_keys() {
    on_fresh_thread(|| {
        let p = thread_provider("list");
        assert!(p.list_sync().expect("empty list").is_empty());

        for name in ["CHARLIE", "ALPHA", "BRAVO"] {
            p.set_sync(name, name.as_bytes(), None).expect("set");
        }
        assert_eq!(
            sorted(p.list_sync().expect("list")),
            vec!["ALPHA", "BRAVO", "CHARLIE"]
        );

        p.delete_sync("BRAVO").expect("delete");
        assert_eq!(
            sorted(p.list_sync().expect("list after delete")),
            vec!["ALPHA", "CHARLIE"]
        );

        p.delete_sync("ALPHA").expect("delete");
        p.delete_sync("CHARLIE").expect("delete");
        assert!(p.list_sync().expect("final list").is_empty());
    });
}

#[test]
fn sync_providers_sharing_a_thread_keyring_see_each_other() {
    // With no named sub-keyring, the service name does not partition keys:
    // both providers resolve to the same thread keyring.
    on_fresh_thread(|| {
        let a = thread_provider("share-a");
        let b = thread_provider("share-b");
        a.set_sync("SHARED", b"from-a", None).expect("set");
        assert_eq!(b.get_sync("SHARED").expect("get").as_slice(), b"from-a");
        assert_eq!(b.list_sync().expect("list"), vec!["SHARED".to_string()]);
        b.delete_sync("SHARED").expect("delete");
        assert!(a.get_sync("SHARED").expect_err("get").is_not_found());
    });
}

#[test]
fn sync_list_sees_many_keys() {
    // 40 keys stays well inside the default per-user key quota
    // (kernel.keys.maxkeys = 200) even with other tests running in parallel.
    const COUNT: usize = 40;
    on_fresh_thread(|| {
        let p = thread_provider("many");
        let mut want: Vec<String> = (0..COUNT).map(|i| format!("KEY_{i:03}")).collect();
        for name in &want {
            p.set_sync(name, b"v", None).expect("set");
        }
        let got = sorted(p.list_sync().expect("list"));
        want.sort();
        assert_eq!(got, want);
        for name in &want {
            p.delete_sync(name).expect("delete");
        }
        assert!(p.list_sync().expect("final list").is_empty());
    });
}

// ---------------------------------------------------------------------------
// InternalKvStore / LocalTrustStore (thread keyring)
// ---------------------------------------------------------------------------

#[test]
fn internal_kv_store_round_trip() {
    on_fresh_thread(|| {
        let p = thread_provider("internal");
        let key = "__nokey_test_internal";

        assert!(!p.has_item(key).expect("has_item before"));
        assert!(matches!(
            p.get_internal_bytes(key),
            Err(StoreError::NotFound(_))
        ));

        let blob = [0u8, 1, 2, 0xfe, 0xff];
        p.set_internal_bytes(key, &blob).expect("set bytes");
        assert_eq!(p.get_internal_bytes(key).expect("get bytes"), blob.to_vec());
        assert!(p.has_item(key).expect("has_item after"));

        // Non-UTF-8 bytes fail the default string getter.
        assert!(matches!(p.get_internal(key), Err(StoreError::Backend(_))));

        p.set_internal(key, "text-value").expect("set string");
        assert_eq!(p.get_internal(key).expect("get string"), "text-value");

        p.delete_internal(key).expect("delete");
        assert!(!p.has_item(key).expect("has_item after delete"));
        assert!(matches!(
            p.delete_internal(key),
            Err(StoreError::NotFound(_))
        ));
    });
}

#[test]
fn internal_kv_store_maps_errors() {
    on_fresh_thread(|| {
        let p = thread_provider("internal-err");
        assert!(matches!(
            p.set_internal_bytes("", b"v"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            p.get_internal_bytes(""),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            p.delete_internal(""),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            p.get_internal_bytes("A\0B"),
            Err(StoreError::Backend(_))
        ));
        assert!(p.list_sync().expect("list").is_empty());
    });
}

#[test]
fn linux_provider_delegates_internal_kv_store() {
    on_fresh_thread(|| {
        let inner = thread_provider("linux-internal");
        let linux = LinuxProvider::Keyctl(inner.clone());
        let key = "__nokey_test_linux_internal";

        assert!(!linux.has_item(key).expect("has_item before"));
        linux.set_internal_bytes(key, b"anchor").expect("set");
        assert_eq!(
            linux.get_internal_bytes(key).expect("get"),
            b"anchor".to_vec()
        );
        // The write went to the wrapped keyctl provider.
        assert_eq!(
            inner.get_sync(key).expect("inner get").as_slice(),
            b"anchor"
        );

        linux.delete_internal(key).expect("delete");
        assert!(matches!(
            linux.get_internal_bytes(key),
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            linux.delete_internal(key),
            Err(StoreError::NotFound(_))
        ));
    });
}

// ---------------------------------------------------------------------------
// Async SecretProvider API (user keyring, unique names)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn async_round_trip_on_user_keyring() {
    if !user_keyring_is_readable() {
        eprintln!("SKIP: the user keyring is not readable here (no session keyring links it)");
        return;
    }
    let p = user_provider("async");
    let key = unique("ASYNC_KEY");
    let value = [0u8, 0x80, 0xff, b'a', 0];

    p.set_raw(None, &key, &value, Some("label"))
        .await
        .expect("set");
    assert_eq!(p.get_raw(None, &key).await.expect("get").as_slice(), &value);

    // An empty namespace is the same as none.
    p.set_raw(Some(""), &key, b"overwritten", None)
        .await
        .expect("set empty ns");
    assert_eq!(
        p.get_raw(Some(""), &key)
            .await
            .expect("get empty ns")
            .as_slice(),
        b"overwritten"
    );

    let listed = p.list_keys(None).await.expect("list");
    assert_eq!(listed.iter().filter(|k| **k == key).count(), 1);
    assert!(
        p.list_keys(Some(""))
            .await
            .expect("list empty ns")
            .contains(&key)
    );

    let many = p
        .get_many_raw(None, std::slice::from_ref(&key))
        .await
        .expect("get_many");
    assert_eq!(many.len(), 1);
    assert_eq!(many[&key].as_slice(), b"overwritten");

    p.delete_raw(Some(""), &key).await.expect("delete");
    assert!(p.get_raw(None, &key).await.expect_err("get").is_not_found());
    assert!(
        p.delete_raw(None, &key)
            .await
            .expect_err("delete again")
            .is_not_found()
    );
    assert!(!p.list_keys(None).await.expect("list after").contains(&key));
}

#[tokio::test]
async fn async_rejects_non_empty_namespace() {
    let p = user_provider("ns");
    let key = unique("NS_KEY");
    let ns = Some("team");

    let errs = [
        p.get_raw(ns, &key).await.expect_err("get"),
        p.set_raw(ns, &key, b"v", None).await.expect_err("set"),
        p.delete_raw(ns, &key).await.expect_err("delete"),
        p.list_keys(ns).await.expect_err("list"),
    ];
    for err in errs {
        match err {
            ProviderError::Unsupported(msg) => assert!(msg.contains("namespaces"), "{msg}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }
    // The rejected set wrote nothing.
    assert!(p.get_raw(None, &key).await.expect_err("get").is_not_found());
}

#[tokio::test]
async fn async_errors_propagate_from_sync_layer() {
    let p = user_provider("async-err");
    assert!(matches!(
        p.get_raw(None, "").await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        p.set_raw(None, "", b"v", None).await,
        Err(ProviderError::InvalidKey(_))
    ));
    assert!(matches!(
        p.delete_raw(None, "").await,
        Err(ProviderError::InvalidKey(_))
    ));
    let missing = unique("ASYNC_MISSING");
    assert!(
        p.get_raw(None, &missing)
            .await
            .expect_err("get")
            .is_not_found()
    );
}

#[tokio::test]
async fn linux_provider_delegates_secret_provider() {
    if !user_keyring_is_readable() {
        eprintln!("SKIP: the user keyring is not readable here (no session keyring links it)");
        return;
    }
    let linux = LinuxProvider::Keyctl(user_provider("linux-async"));
    let key = unique("LINUX_KEY");

    assert_eq!(linux.capabilities(), expected_capabilities());

    linux
        .set_raw(None, &key, b"delegated", Some("label"))
        .await
        .expect("set");
    assert_eq!(
        linux.get_raw(None, &key).await.expect("get").as_slice(),
        b"delegated"
    );
    assert!(linux.list_keys(None).await.expect("list").contains(&key));

    linux.delete_raw(None, &key).await.expect("delete");
    assert!(
        linux
            .get_raw(None, &key)
            .await
            .expect_err("get")
            .is_not_found()
    );
    assert!(
        linux
            .delete_raw(None, &key)
            .await
            .expect_err("delete again")
            .is_not_found()
    );
    assert!(
        !linux
            .list_keys(None)
            .await
            .expect("list after")
            .contains(&key)
    );

    assert!(matches!(
        linux.list_keys(Some("team")).await,
        Err(ProviderError::Unsupported(_))
    ));
}

#[tokio::test]
async fn linux_provider_auto_selects_a_backend() {
    let name = unique("auto");
    // Secret Service is normally absent on CI; bound the D-Bus probe anyway.
    let Ok(result) =
        tokio::time::timeout(Duration::from_secs(10), LinuxProvider::auto(name.as_str())).await
    else {
        return;
    };
    match result.expect("auto never fails: it falls back to keyctl") {
        LinuxProvider::Keyctl(p) => {
            assert_eq!(p.service_name(), name);
            assert_eq!(p.scope(), KeyctlScope::User);
            assert_eq!(p.capabilities(), expected_capabilities());
        }
        // A Secret Service is reachable on this host: nothing keyctl-specific to check.
        LinuxProvider::SecretService(_) => {}
    }
}
