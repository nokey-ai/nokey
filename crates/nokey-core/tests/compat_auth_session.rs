use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use tempfile::TempDir;

use nokey_core::auth::{
    self, AuthError, FAILURE_KEY, FailureRecord, check_backoff_at, is_legacy_hash, verify_pin,
    verify_pin_or_legacy,
};
use nokey_core::error::StoreError;
use nokey_core::session;
use nokey_core::trust::InternalKvStore;

#[derive(Debug, Deserialize)]
struct AuthVectors {
    argon2id_cases: Vec<Argon2idCase>,
    legacy_sha256_cases: Vec<LegacyCase>,
    invalid_argon2id_cases: Vec<InvalidCase>,
    backoff_record_json: String,
}

#[derive(Debug, Deserialize)]
struct Argon2idCase {
    name: String,
    pin: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
struct LegacyCase {
    name: String,
    pin: String,
    sha256_hex: String,
}

#[derive(Debug, Deserialize)]
struct InvalidCase {
    name: String,
    encoded: String,
}

#[derive(Debug, Deserialize)]
struct SessionVectors {
    pin_hash: String,
    issued_unix_secs: u64,
    token_hex: String,
    hmac_hex: String,
    file_content: String,
    cases: Vec<SessionCase>,
}

#[derive(Debug, Deserialize)]
struct SessionCase {
    name: String,
    pin_hash: Option<String>,
    now_unix_secs: u64,
    ttl_secs: u64,
    file_mtime_secs: u64,
    mode_octal: String,
    tamper_content: Option<String>,
    expected_valid: bool,
}

struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

impl MemKv {
    fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }
}

impl InternalKvStore for MemKv {
    fn delete_internal(&self, key: &str) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .remove(key)
            .map(|_| ())
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn get_internal_bytes(&self, key: &str) -> Result<Vec<u8>, StoreError> {
        self.0
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(key.to_string()))
    }

    fn set_internal_bytes(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_vec());
        Ok(())
    }
}

fn compat_dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/compat")
        .join(sub)
}

#[test]
fn compat_auth_vectors_match_go() {
    let dir = compat_dir("auth");
    let data = std::fs::read(dir.join("vectors.json")).expect("read auth/vectors.json");
    let vectors: AuthVectors = serde_json::from_slice(&data).expect("parse auth/vectors.json");

    assert!(!vectors.argon2id_cases.is_empty());
    for case in &vectors.argon2id_cases {
        assert!(!is_legacy_hash(&case.hash), "case {}", case.name);
        assert!(
            verify_pin(&case.pin, &case.hash).expect("verify_pin ok"),
            "valid pin rejected for {}",
            case.name
        );
        assert!(
            !verify_pin("definitely-wrong-pin", &case.hash).expect("verify_pin ok"),
            "wrong pin accepted for {}",
            case.name
        );
    }

    assert!(!vectors.legacy_sha256_cases.is_empty());
    for case in &vectors.legacy_sha256_cases {
        assert!(is_legacy_hash(&case.sha256_hex), "case {}", case.name);
        let err = verify_pin(&case.pin, &case.sha256_hex).unwrap_err();
        assert!(matches!(err, AuthError::LegacyHash), "case {}", case.name);
        assert!(
            err.to_string().contains("nokey auth change"),
            "case {}: {err}",
            case.name
        );

        assert!(
            verify_pin_or_legacy(&case.pin, &case.sha256_hex).unwrap(),
            "case {}",
            case.name
        );
        assert!(
            !verify_pin_or_legacy("wrong-pin", &case.sha256_hex).unwrap(),
            "case {}",
            case.name
        );
    }

    assert!(!vectors.invalid_argon2id_cases.is_empty());
    for case in &vectors.invalid_argon2id_cases {
        let res = verify_pin("1234", &case.encoded);
        assert!(
            res.is_err(),
            "invalid argon2id case {} was unexpectedly accepted: {:?}",
            case.name,
            res
        );
    }

    // Backoff record JSON schema parity
    let rec: FailureRecord =
        serde_json::from_str(&vectors.backoff_record_json).expect("parse backoff_record_json");
    assert_eq!(rec.count, 3);
    let expected_ts = DateTime::parse_from_rfc3339("2026-05-24T01:23:45Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(rec.last_failure, expected_ts);

    let store = MemKv::new();
    store
        .set_internal(FAILURE_KEY, &vectors.backoff_record_json)
        .unwrap();
    assert!(check_backoff_at(&store, expected_ts).is_err());
    assert!(check_backoff_at(&store, expected_ts + TimeDelta::seconds(2)).is_ok());
    // Ensure round-trip of generated hash works with Go's verify expectations
    let generated = auth::hash_pin_argon2id("1234").unwrap();
    assert!(verify_pin("1234", &generated).unwrap());
}

#[test]
fn compat_session_vectors_match_go() {
    let dir = compat_dir("session");
    let data = std::fs::read(dir.join("vectors.json")).expect("read session/vectors.json");
    let vectors: SessionVectors =
        serde_json::from_slice(&data).expect("parse session/vectors.json");

    let valid_ticket_txt =
        std::fs::read_to_string(dir.join("valid_ticket.txt")).expect("read valid_ticket.txt");
    assert_eq!(valid_ticket_txt.replace("\r\n", "\n"), vectors.file_content);
    assert_eq!(
        vectors.file_content,
        format!("{}\n{}", vectors.token_hex, vectors.hmac_hex)
    );
    assert!(vectors.issued_unix_secs > 0);

    for case in &vectors.cases {
        #[cfg(not(unix))]
        if case.mode_octal != "0600" {
            continue;
        }

        let tmp = TempDir::new().unwrap();
        let path = session::ticket_path_in(tmp.path());
        let content = case
            .tamper_content
            .as_deref()
            .unwrap_or(&vectors.file_content);
        std::fs::write(&path, content.as_bytes()).unwrap();

        let mtime = UNIX_EPOCH + Duration::from_secs(case.file_mtime_secs);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = u32::from_str_radix(&case.mode_octal, 8).expect("valid octal mode");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        let pin_hash = case.pin_hash.as_deref().unwrap_or(&vectors.pin_hash);
        let now = UNIX_EPOCH + Duration::from_secs(case.now_unix_secs);
        let ttl = Duration::from_secs(case.ttl_secs);

        let actual = session::valid_in_at(tmp.path(), pin_hash, ttl, now);
        assert_eq!(
            actual, case.expected_valid,
            "session case {} mismatch (got {actual}, want {})",
            case.name, case.expected_valid
        );
    }
}
