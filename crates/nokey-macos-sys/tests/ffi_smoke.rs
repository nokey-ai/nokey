#![cfg(target_os = "macos")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use nokey_macos_sys::{
    Accessible, KeychainItemWrite, LaContext, LaPolicy, Synchronizable, TrustMode,
    canonical_requirement, delete_item, get_item, get_item_metadata, handover_add,
    handover_available, handover_delete, handover_read, keychain_create, keychain_delete,
    keychain_lock, keychain_status, keychain_unlock, keychain_unlocked, la_can_evaluate,
    list_accounts, osstatus_message, partition_list, partition_missing, read_noninteractive,
    self_cdhash, self_meets, self_requirement, set_item,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempKeychainDir {
    root: PathBuf,
    kc_path: Option<PathBuf>,
}

impl TempKeychainDir {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "nokey-macos-sys-smoke-{}-{}-{}",
            std::process::id(),
            id,
            name
        ));
        let kc_dir = root.join("Library").join("Keychains");
        fs::create_dir_all(&kc_dir).expect("create temp keychains dir");
        Self {
            root,
            kc_path: None,
        }
    }

    fn keychain_path(&mut self, filename: &str) -> String {
        let p = self.root.join("Library").join("Keychains").join(filename);
        self.kc_path = Some(p.clone());
        p.to_string_lossy().into_owned()
    }
}

impl Drop for TempKeychainDir {
    fn drop(&mut self) {
        if let Some(ref p) = self.kc_path {
            let _ = keychain_delete(&p.to_string_lossy());
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn osstatus_message_non_empty() {
    let msg = osstatus_message(nokey_macos_sys::ffi::ERR_SEC_ITEM_NOT_FOUND);
    assert!(
        !msg.is_empty(),
        "expected non-empty message for errSecItemNotFound"
    );
}

#[test]
fn self_cdhash_does_not_panic() {
    match self_cdhash() {
        Ok((hex, _has_cert)) => {
            assert_eq!(hex.len(), 40);
            assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
        }
        Err(err) => {
            // Ad-hoc / unsigned test binaries in some environments return errSecCSUnsigned.
            assert!(
                err.is_unsigned() || err.status != 0,
                "unexpected error: {err}"
            );
        }
    }
}

#[test]
fn handover_non_interactive_checks() {
    let _avail = handover_available();
    let canon = canonical_requirement(r#"identifier "com.nokey-ai.nokey""#)
        .expect("canonical_requirement should succeed");
    assert!(canon.contains("com.nokey-ai.nokey"));

    if let Ok(self_req) = self_requirement() {
        let meets = self_meets(&self_req).expect("self_meets should succeed");
        assert!(meets, "binary should meet its own designated requirement");
    }
}

#[test]
fn local_authentication_can_evaluate_and_invalidate() {
    let _res = la_can_evaluate(LaPolicy::DeviceOwnerAuthentication);
    let ctx = LaContext::new().expect("LaContext::new");
    let cancel = ctx.cancel_handle();
    let _ = ctx.can_evaluate(LaPolicy::DeviceOwnerAuthentication);
    cancel.invalidate();
    ctx.invalidate();
}

#[test]
fn missing_keychain_status_and_list_are_safe() {
    let missing = "/tmp/nokey-definitely-missing-123456789.keychain-db";
    assert!(!keychain_unlocked(missing));
    let status_err = keychain_status(missing).expect_err("missing keychain status should err");
    if status_err.status == nokey_macos_sys::ffi::ERR_SEC_PARAM {
        eprintln!("skipping missing keychain list assertion (securityd blocked in sandbox)");
        return;
    }

    let keys = list_accounts(Some(missing), "nokey-smoke-test")
        .expect("missing keychain should return empty list");
    assert!(keys.is_empty());
}

#[test]
fn isolated_keychain_lifecycle_and_crud() {
    let mut tmp = TempKeychainDir::new("crud");
    let kc_path = tmp.keychain_path("smoke.keychain-db");
    let pw = b"smoke-test-passphrase";
    let svc = "nokey-sys-smoke";

    if let Err(err) = keychain_create(&kc_path, Some(pw)) {
        eprintln!("skipping keychain CRUD smoke test (create failed: {err})");
        return;
    }

    assert!(keychain_status(&kc_path).is_ok());

    keychain_unlock(&kc_path, pw).expect("unlock newly created keychain");
    assert!(keychain_unlocked(&kc_path));

    keychain_lock(&kc_path).expect("lock keychain");
    assert!(!keychain_unlocked(&kc_path));

    keychain_unlock(&kc_path, pw).expect("re-unlock keychain");
    assert!(keychain_unlocked(&kc_path));

    let empty_keys = list_accounts(Some(&kc_path), svc).expect("list empty keychain");
    assert!(empty_keys.is_empty());

    // Create item
    set_item(&KeychainItemWrite {
        keychain_path: Some(&kc_path),
        service: svc,
        account: "ALPHA",
        label: Some("nokey: ALPHA"),
        description: Some("first"),
        data: b"secret-v1",
        synchronizable: Synchronizable::Default,
        accessible: Accessible::Default,
        trust_mode: TrustMode::SelfOnly,
    })
    .expect("set_item create");

    let keys = list_accounts(Some(&kc_path), svc).expect("list after add");
    assert_eq!(keys, vec!["ALPHA".to_string()]);

    let meta = get_item_metadata(Some(&kc_path), svc, "ALPHA").expect("get_item_metadata");
    assert!(meta.data.is_empty());
    assert_eq!(meta.label.as_deref(), Some("nokey: ALPHA"));
    assert_eq!(meta.description.as_deref(), Some("first"));

    let got = get_item(Some(&kc_path), svc, "ALPHA").expect("get_item");
    assert_eq!(got.data, b"secret-v1");
    assert_eq!(got.label.as_deref(), Some("nokey: ALPHA"));

    // Update item (tests SecItemUpdate omitting kSecClass/kSecUseKeychain/kSecAttrAccess)
    set_item(&KeychainItemWrite {
        keychain_path: Some(&kc_path),
        service: svc,
        account: "ALPHA",
        label: Some("nokey: ALPHA-v2"),
        description: Some("second"),
        data: b"secret-v2",
        synchronizable: Synchronizable::Default,
        accessible: Accessible::Default,
        trust_mode: TrustMode::SelfOnly,
    })
    .expect("set_item update");

    let got2 = get_item(Some(&kc_path), svc, "ALPHA").expect("get_item after update");
    assert_eq!(got2.data, b"secret-v2");
    assert_eq!(got2.label.as_deref(), Some("nokey: ALPHA-v2"));
    assert_eq!(got2.description.as_deref(), Some("second"));

    // Non-interactive read check
    if let Err(err) = read_noninteractive(&kc_path, svc, "ALPHA") {
        // If unsigned test binary lacks partition enforcement or similar, log only if unexpected
        eprintln!("read_noninteractive returned: {err}");
    }

    // Partition list/status inspection should succeed on item
    let _parts = partition_list(&kc_path, svc, "ALPHA").expect("partition_list");
    let _missing = partition_missing(
        &kc_path,
        svc,
        "ALPHA",
        "cdhash:0000000000000000000000000000000000000000",
    )
    .expect("partition_missing");

    // Delete item
    delete_item(Some(&kc_path), svc, "ALPHA").expect("delete_item");
    let not_found =
        get_item(Some(&kc_path), svc, "ALPHA").expect_err("deleted item should not exist");
    assert!(not_found.is_not_found());

    let keys_after_del = list_accounts(Some(&kc_path), svc).expect("list after delete");
    assert!(keys_after_del.is_empty());

    // Handover add/read/delete smoke test
    handover_add(&kc_path, svc, "BETA", "nokey: BETA", b"beta-val", None).expect("handover_add");
    let beta = handover_read(&kc_path, svc, "BETA").expect("handover_read");
    assert_eq!(beta, b"beta-val");
    handover_delete(&kc_path, svc, "BETA").expect("handover_delete");

    keychain_delete(&kc_path).expect("keychain_delete");
    tmp.kc_path = None;
}
