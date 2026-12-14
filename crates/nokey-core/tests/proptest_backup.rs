use std::collections::BTreeMap;

use chrono::{TimeZone as _, Utc};
use proptest::prelude::*;

use nokey_core::backup::{CURRENT_VERSION, Payload, decrypt, encrypt};

fn payload_strategy() -> impl Strategy<Value = Payload> {
    (
        0i64..2_000_000_000i64,
        prop::collection::btree_map("[A-Za-z0-9_]{1,16}", ".*", 0..6),
    )
        .prop_map(|(secs, secrets): (i64, BTreeMap<String, String>)| Payload {
            version: CURRENT_VERSION,
            timestamp: Utc.timestamp_opt(secs, 0).single().unwrap(),
            secrets,
        })
}

proptest! {
    // Argon2id (64 MiB, t=3) is intentionally expensive; keep case count bounded so
    // `cargo test` finishes quickly while still exercising arbitrary payloads & blobs.
    #![proptest_config(ProptestConfig::with_cases(8))]

    #[test]
    fn fuzz_backup_roundtrip_arbitrary_payload_and_password(
        payload in payload_strategy(),
        password in ".{1,32}",
    ) {
        let blob = encrypt(&payload, &password).expect("encrypt should succeed");
        let decoded = decrypt(&blob, &password).expect("decrypt should succeed");
        prop_assert_eq!(decoded, payload);
    }

    #[test]
    fn fuzz_backup_decrypt_never_panics_on_arbitrary_bytes(
        blob in prop::collection::vec(any::<u8>(), 0..256),
        password in ".{1,16}",
    ) {
        let _ = decrypt(&blob, &password);
    }
}
