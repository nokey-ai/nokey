use std::time::Duration;

use nokey_provider::presence::{self, MAX_REASON_BYTES, PresenceError, cap_reason};

#[test]
fn presence_cap_reason_edge_cases() {
    assert_eq!(cap_reason(""), "");

    let short = "nokey: gh wants GITHUB_TOKEN";
    assert_eq!(cap_reason(short), short);

    let exact = "a".repeat(MAX_REASON_BYTES);
    assert_eq!(cap_reason(&exact), exact);

    let over = "a".repeat(MAX_REASON_BYTES + 25);
    let capped = cap_reason(&over);
    assert_eq!(capped, format!("{}\u{2026}", "a".repeat(MAX_REASON_BYTES)));

    // 2-byte UTF-8 runes crossing boundary
    let two_byte = "\u{00e9}".repeat(MAX_REASON_BYTES);
    let capped_two = cap_reason(&two_byte);
    assert!(capped_two.ends_with('\u{2026}'));
    assert_eq!(
        capped_two,
        format!("{}\u{2026}", "\u{00e9}".repeat(MAX_REASON_BYTES / 2))
    );

    // 3-byte UTF-8 runes (`€`): 133 * 3 = 399 bytes, 134 * 3 = 402 > 400.
    let three_byte = "\u{20ac}".repeat(140);
    let capped_three = cap_reason(&three_byte);
    assert_eq!(capped_three, format!("{}\u{2026}", "\u{20ac}".repeat(133)));

    // 4-byte UTF-8 emoji (`🔐`): 398 ASCII + 🔐 = 402 bytes -> truncates before 🔐.
    let mut boundary_emoji = "x".repeat(MAX_REASON_BYTES - 2);
    boundary_emoji.push('\u{1f510}');
    let capped_emoji = cap_reason(&boundary_emoji);
    assert_eq!(
        capped_emoji,
        format!("{}\u{2026}", "x".repeat(MAX_REASON_BYTES - 2))
    );
}

#[test]
fn presence_error_display_variants() {
    assert!(
        PresenceError::Unavailable("no gui".into())
            .to_string()
            .contains("no gui")
    );
    assert!(PresenceError::Cancelled.to_string().contains("cancelled"));
    assert!(
        PresenceError::Failed("biometry failed".into())
            .to_string()
            .contains("biometry failed")
    );
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn presence_non_macos_fails_closed() {
    let err = presence::confirm("test reason", Some(Duration::from_secs(1)))
        .await
        .unwrap_err();
    assert!(matches!(err, PresenceError::Unsupported(_)));

    let err_sync = presence::confirm_blocking("test reason", None).unwrap_err();
    assert!(matches!(err_sync, PresenceError::Unsupported(_)));
}

#[cfg(target_os = "macos")]
#[test]
fn presence_macos_confirm_signatures_compile_without_triggering_ui() {
    type ConfirmFut<'a> =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), PresenceError>> + Send + 'a>>;
    type ConfirmFn = fn(&str, Option<Duration>) -> ConfirmFut<'_>;

    // Compile-time check only: never invoke live GUI Touch ID prompts in automated tests.
    let _async_fn: ConfirmFn = |reason, timeout| Box::pin(presence::confirm(reason, timeout));
    let _sync_fn: fn(&str, Option<Duration>) -> Result<(), PresenceError> =
        presence::confirm_blocking;
}

#[cfg(target_os = "macos")]
mod macos_tests {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use nokey_core::trust::InternalKvStore;
    use nokey_provider::file::StaticPasswordPrompt;
    use nokey_provider::macos::buildtrust::{partitions_of, trust_build};
    use nokey_provider::macos::handover::{
        DEVELOPER_ID_REQUIREMENT, RELEASE_CERT_REQUIREMENT, await_handover, canonical_requirement,
        lock_handover,
    };
    use nokey_provider::macos::{
        MacOsConfig, MacOsProvider, StaleTouchIdItem, TOUCH_ID_ACCOUNT, apply_keychain_settings,
        dedicated_keychain_path, find_stale_touchid_item, keychain_status_info, keychain_unlocked,
        parse_security_label, touch_id_label,
    };
    use nokey_provider::origin;
    use nokey_provider::store::KeyringStore;
    use nokey_provider::traits::SecretProvider;
    use tempfile::TempDir;

    struct TempKeychainGuard {
        path: PathBuf,
    }

    impl Drop for TempKeychainGuard {
        fn drop(&mut self) {
            let _ = Command::new("/usr/bin/security")
                .arg("delete-keychain")
                .arg(&self.path)
                .output();
        }
    }

    fn create_temp_keychain(
        dir: &TempDir,
        name: &str,
        pw: &str,
    ) -> Option<(PathBuf, TempKeychainGuard)> {
        if !Path::new("/usr/bin/security").exists() {
            eprintln!("skipping macOS keychain integration test: /usr/bin/security missing");
            return None;
        }
        let kc_dir = dir.path().join("Library").join("Keychains");
        std::fs::create_dir_all(&kc_dir).ok()?;
        let path = kc_dir.join(format!("{name}.keychain-db"));

        let out = Command::new("/usr/bin/security")
            .arg("create-keychain")
            .arg("-p")
            .arg(pw)
            .arg(&path)
            .output()
            .ok()?;
        if !out.status.success() {
            eprintln!(
                "skipping macOS keychain integration test: create-keychain failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            return None;
        }
        let guard = TempKeychainGuard { path: path.clone() };

        let unlock = Command::new("/usr/bin/security")
            .arg("unlock-keychain")
            .arg("-p")
            .arg(pw)
            .arg(&path)
            .output()
            .ok()?;
        if !unlock.status.success() {
            eprintln!(
                "skipping macOS keychain integration test: unlock-keychain failed: {}",
                String::from_utf8_lossy(&unlock.stderr).trim()
            );
            return None;
        }

        Some((path, guard))
    }

    #[test]
    fn non_interactive_helpers_on_missing_items_and_paths() {
        let missing = Path::new("/tmp/nokey-definitely-missing-123456.keychain-db");
        assert!(!keychain_unlocked(missing));

        let status = keychain_status_info(missing);
        assert!(!status.unlocked);

        assert!(apply_keychain_settings(missing).is_err());

        let svc = format!("nokey-test-nonexistent-{}", std::process::id());
        assert_eq!(find_stale_touchid_item(&svc, "nokey").unwrap(), None);

        assert_eq!(touch_id_label("custom"), "Passphrase for custom.keychain");
        assert_eq!(TOUCH_ID_ACCOUNT, "com.nokey.biometrics");
        assert!(dedicated_keychain_path("").is_none());
        assert!(
            dedicated_keychain_path("nokey")
                .unwrap()
                .ends_with("Library/Keychains/nokey.keychain-db")
        );

        let stale = StaleTouchIdItem {
            service: "nokey".into(),
            label: "Passphrase for other.keychain".into(),
        };
        assert_eq!(
            stale.delete_command(),
            "security delete-generic-password -s nokey -a com.nokey.biometrics"
        );
        assert_eq!(
            parse_security_label(r#"    0x00000007 <blob>="Passphrase for x.keychain""#),
            "Passphrase for x.keychain"
        );
    }

    #[test]
    fn handover_requirements_compile_and_lock_serializes() {
        assert!(canonical_requirement(DEVELOPER_ID_REQUIREMENT).is_ok());
        assert!(canonical_requirement(RELEASE_CERT_REQUIREMENT).is_ok());

        let dir = TempDir::new().unwrap();
        let kc_path = dir.path().join("test.keychain-db");

        // No lockfile exists yet: returns immediately.
        await_handover(&kc_path);

        let guard = lock_handover(&kc_path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let kc_clone = kc_path.clone();
        std::thread::spawn(move || {
            await_handover(&kc_clone);
            let _ = tx.send(());
        });

        // Should still be blocked while lock is held.
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
        guard.unlock().unwrap();
        rx.recv_timeout(Duration::from_secs(3))
            .expect("await_handover did not unblock after lock release");
    }

    #[test]
    fn dedicated_keychain_settings_and_status_lifecycle() {
        let dir = TempDir::new().unwrap();
        let Some((kc_path, _guard)) = create_temp_keychain(&dir, "settings-test", "testpw") else {
            return;
        };

        assert!(keychain_unlocked(&kc_path));
        let info = keychain_status_info(&kc_path);
        assert!(info.exists);
        assert!(info.unlocked);

        apply_keychain_settings(&kc_path).unwrap();
        // Idempotent second call.
        apply_keychain_settings(&kc_path).unwrap();

        let info_cmd = Command::new("/usr/bin/security")
            .arg("show-keychain-info")
            .arg(&kc_path)
            .output()
            .unwrap();
        assert!(info_cmd.status.success());
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&info_cmd.stdout),
            String::from_utf8_lossy(&info_cmd.stderr)
        );
        assert!(combined.contains("timeout=300"), "got: {combined}");
        assert!(combined.contains("lock-on-sleep"), "got: {combined}");

        let lock_out = Command::new("/usr/bin/security")
            .arg("lock-keychain")
            .arg(&kc_path)
            .output()
            .unwrap();
        assert!(lock_out.status.success());
        assert!(!keychain_unlocked(&kc_path));
    }

    /// Adds an item the way any other program could, readable by every app.
    fn plant(kc: &Path, service: &str, account: &str, value: &[u8]) {
        let out = Command::new("/usr/bin/security")
            .args(["add-generic-password", "-A", "-s", service, "-a", account])
            .args(["-w", std::str::from_utf8(value).unwrap()])
            .arg(kc)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn provider_at(kc: &Path, service: &str) -> MacOsProvider {
        MacOsProvider::dedicated_at(
            service,
            "origin-test",
            kc,
            Some(Arc::new(StaticPasswordPrompt::new("testpw"))),
        )
        .unwrap()
    }

    #[test]
    fn planted_records_are_ignored_and_replaced() {
        let dir = TempDir::new().unwrap();
        let Some((kc, _guard)) = create_temp_keychain(&dir, "origin-test", "testpw") else {
            return;
        };
        let svc = "nokey-origin-test";
        let provider = provider_at(&kc, svc);
        for key in [
            nokey_core::approval::RECORD_KEY,
            nokey_core::auth::PIN_HASH_KEY,
            nokey_core::floor::FLOOR_KEY,
            nokey_core::remote::APPROVED_KEY,
        ] {
            // Even a perfect seal does not help: another program made the item.
            plant(&kc, svc, key, &origin::seal(svc, key, b"forged"));
            assert!(provider.get_internal(key).unwrap_err().is_untrusted());

            provider.migrate_all_items().unwrap();
            assert!(provider.get_internal(key).unwrap_err().is_untrusted());

            provider.set_internal(key, "genuine").unwrap();
            assert_eq!(provider.get_internal(key).unwrap(), "genuine");
            provider.set_internal(key, "updated").unwrap();
            assert_eq!(provider.get_internal(key).unwrap(), "updated");
        }
    }

    #[test]
    fn a_renamed_secret_is_not_a_record() {
        let dir = TempDir::new().unwrap();
        let Some((kc, _guard)) = create_temp_keychain(&dir, "origin-test", "testpw") else {
            return;
        };
        let svc = "nokey-origin-test";
        let key = nokey_core::approval::RECORD_KEY;
        let provider = provider_at(&kc, svc);
        let kc_str = kc.to_str().unwrap();

        // What the item looks like after the rename: made by this very program,
        // under the record's name, with a value the attacker chose.
        let write = |value: &[u8]| {
            nokey_macos_sys::set_item(&nokey_macos_sys::KeychainItemWrite {
                keychain_path: Some(kc_str),
                service: svc,
                account: key,
                label: None,
                description: None,
                data: value,
                synchronizable: nokey_macos_sys::Synchronizable::Default,
                accessible: nokey_macos_sys::Accessible::Default,
                trust_mode: nokey_macos_sys::TrustMode::SelfOnly,
            })
            .unwrap();
        };
        write(b"forged");
        assert!(provider.get_internal(key).unwrap_err().is_untrusted());
        write(&origin::seal(
            svc,
            nokey_core::auth::PIN_HASH_KEY,
            b"forged",
        ));
        assert!(provider.get_internal(key).unwrap_err().is_untrusted());
        // The creator is right here, so only the seal decides.
        write(&origin::seal(svc, key, b"real"));
        assert_eq!(provider.get_internal(key).unwrap(), "real");
    }

    #[test]
    fn a_secret_cannot_imitate_a_sealed_record() {
        let dir = TempDir::new().unwrap();
        let provider = provider_at(&dir.path().join("absent.keychain-db"), "svc");
        let value = origin::seal("svc", nokey_core::approval::RECORD_KEY, b"forged");
        let err = provider.set_sync("RENAMEME", &value, None).unwrap_err();
        assert!(err.to_string().contains("internal nokey record"), "{err}");
    }

    #[test]
    fn trust_build_leaves_planted_internal_records_alone() {
        let dir = TempDir::new().unwrap();
        let Some((kc, _guard)) = create_temp_keychain(&dir, "origin-test", "testpw") else {
            return;
        };
        let svc = "nokey-origin-test";
        let record = nokey_core::approval::RECORD_KEY;
        plant(&kc, svc, record, b"forged");
        plant(&kc, svc, "USER_SECRET", b"value");
        let build = "cdhash:0000000000000000000000000000000000000000";
        let accounts = [record.to_string(), "USER_SECRET".to_string()];
        let n = trust_build(&kc, svc, &accounts, build, |_| {
            Ok(zeroize::Zeroizing::new(b"testpw".to_vec()))
        })
        .unwrap();
        // The user secret shows that the call really changes items.
        assert_eq!(n, 1);
        let has = |account: &str| {
            partitions_of(&kc, svc, account)
                .unwrap()
                .iter()
                .any(|p| p == build)
        };
        assert!(has("USER_SECRET"));
        assert!(!has(record));
    }

    #[tokio::test]
    async fn dedicated_macos_provider_crud_list_isolation_and_migrate() {
        let dir = TempDir::new().unwrap();
        let nonexistent_path = dir.path().join("missing.keychain-db");
        let missing_provider = MacOsProvider::dedicated_at(
            "nokey-test-missing",
            "missing",
            &nonexistent_path,
            Some(Arc::new(StaticPasswordPrompt::new("testpw"))),
        )
        .unwrap();
        assert!(missing_provider.list_keys(None).await.unwrap().is_empty());

        let Some((kc_path, _guard)) = create_temp_keychain(&dir, "crud-test", "testpw") else {
            return;
        };

        let svc = format!("nokey-test-{}", std::process::id());
        let provider = Arc::new(
            MacOsProvider::new(MacOsConfig {
                service_name: svc,
                dedicated: true,
                keychain_name: "crud-test".into(),
                keychain_path: Some(kc_path.clone()),
                use_biometrics: false,
                biometrics_only_when_locked: false,
                password_prompt: Some(Arc::new(StaticPasswordPrompt::new("testpw"))),
            })
            .unwrap(),
        );

        assert_eq!(provider.capabilities().backend_name, "keychain");
        assert!(!provider.touch_id_active());
        assert!(provider.list_keys(None).await.unwrap().is_empty());

        let store = KeyringStore::with_shared(provider.clone());
        store.set("OPENAI_API_KEY", "sk-mac-123").await.unwrap();
        store.set("OTHER_KEY", "val-2").await.unwrap();
        assert_eq!(
            store.get("OPENAI_API_KEY").await.unwrap().as_str(),
            "sk-mac-123"
        );
        assert_eq!(
            store.list().await.unwrap(),
            vec!["OPENAI_API_KEY", "OTHER_KEY"]
        );

        // Internal binary & UTF-8 trust anchors isolated from user list()
        store
            .set_internal("__nokey_pin_hash__", "$argon2id$test")
            .unwrap();
        store
            .set_internal_bytes("__nokey_audit_log__", &[0x00, 0xfe, 0xff, 0x42])
            .unwrap();
        assert_eq!(
            store.get_internal("__nokey_pin_hash__").unwrap(),
            "$argon2id$test"
        );
        assert_eq!(
            store.get_internal_bytes("__nokey_audit_log__").unwrap(),
            vec![0x00, 0xfe, 0xff, 0x42]
        );
        assert_eq!(
            store.list().await.unwrap(),
            vec!["OPENAI_API_KEY", "OTHER_KEY"]
        );

        // Rename & delete
        store.rename("OTHER_KEY", "RENAMED_KEY").await.unwrap();
        assert_eq!(store.get("RENAMED_KEY").await.unwrap().as_str(), "val-2");
        store.delete("RENAMED_KEY").await.unwrap();
        assert!(store.get("RENAMED_KEY").await.unwrap_err().is_not_found());

        // Migrate all items (re-creates ACLs safely)
        let migrated = provider.migrate_all_items().unwrap();
        // The PIN record stays as nokey wrote it.
        assert_eq!(migrated, 2);
        assert_eq!(
            provider.get_sync("OPENAI_API_KEY").unwrap().as_slice(),
            b"sk-mac-123"
        );
        assert_eq!(
            provider.get_internal_bytes("__nokey_audit_log__").unwrap(),
            vec![0x00, 0xfe, 0xff, 0x42]
        );
    }
}
