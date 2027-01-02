use std::io::{IsTerminal, Write};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chrono::{DateTime, Utc};
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use crate::trust::InternalKvStore;

/// Keyring key storing the Argon2id (or legacy SHA-256) PIN hash.
pub const PIN_HASH_KEY: &str = "__nokey_pin_hash__";

/// Keyring key storing serialized [`FailureRecord`] for brute-force backoff.
pub const FAILURE_KEY: &str = "__nokey_auth_failures__";

// Argon2id parameters (identical to Go `internal/auth`).
const ARGON2_TIME: u32 = 3;
const ARGON2_MEMORY: u32 = 64 * 1024; // 65536 KiB = 64 MiB
const ARGON2_THREADS: u32 = 2;
const ARGON2_KEY_LEN: usize = 32;
const ARGON2_SALT_LEN: usize = 16;

// Strict parameter bounds accepted from stored Argon2id hashes.
const MAX_ARGON2_TIME: u32 = 16;
const MAX_ARGON2_MEMORY: u32 = 1024 * 1024; // 1_048_576 KiB = 1 GiB
const MAX_ARGON2_THREADS: u32 = 16;
const MIN_ARGON2_SALT_LEN: usize = 8;
const MIN_ARGON2_KEY_LEN: usize = 16;

// Brute-force backoff constants.
const BACKOFF_THRESHOLD: i64 = 3;
const MAX_DELAY_SECS: i64 = 60;
const MIN_PIN_LEN: usize = 4;

/// Errors returned by PIN hashing, verification, prompting, and backoff enforcement.
#[derive(Debug, Error)]
pub enum AuthError {
    /// Too many failed authentication attempts; caller must wait.
    #[error("{0}")]
    Backoff(String),

    /// Interactive terminal is required for PIN input.
    #[error("{0}")]
    NotTerminal(String),

    /// Failed to read PIN from terminal or prompt failed.
    #[error("failed to read PIN: {0}")]
    ReadPin(String),

    /// Stored PIN hash is malformed or has out-of-range Argon2id parameters.
    #[error("{0}")]
    InvalidHash(String),

    /// Stored PIN hash uses legacy SHA-256, which is rejected outside PIN upgrade.
    #[error(
        "the stored PIN uses legacy SHA-256 hashing, which is no longer accepted; run 'nokey auth change' to upgrade it"
    )]
    LegacyHash,

    /// Entered PIN did not match the stored hash.
    #[error("authentication failed: incorrect PIN")]
    IncorrectPin,

    /// New PIN entered during setup is shorter than 4 bytes.
    #[error("PIN must be at least 4 characters")]
    PinTooShort,

    /// Confirmation PIN did not match the initial PIN during setup.
    #[error("PINs do not match")]
    PinMismatch,

    /// Cryptographic operation failed.
    #[error("{0}")]
    Crypto(String),

    /// I/O error writing prompts.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// Tracks consecutive failed authentication attempts for brute-force backoff.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FailureRecord {
    pub count: i64,
    pub last_failure: DateTime<Utc>,
}

/// Abstraction for interactive PIN prompting, enabling deterministic testing
/// without global mutable test hooks.
pub trait PinPrompter {
    /// Returns `true` if input is connected to an interactive terminal.
    fn is_terminal(&self) -> bool;

    /// Prompts the user on `out` and reads a PIN without echoing.
    fn read_pin(
        &mut self,
        prompt: &str,
        out: &mut dyn Write,
    ) -> Result<Zeroizing<String>, AuthError>;
}

/// Default [`PinPrompter`] backed by `std::io::stdin().is_terminal()` and `rpassword`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdioPrompter;

impl PinPrompter for StdioPrompter {
    fn is_terminal(&self) -> bool {
        std::io::stdin().is_terminal()
    }

    fn read_pin(
        &mut self,
        prompt: &str,
        out: &mut dyn Write,
    ) -> Result<Zeroizing<String>, AuthError> {
        write!(out, "{prompt}")?;
        out.flush()?;
        let pin = rpassword::read_password().map_err(|e| AuthError::ReadPin(e.to_string()))?;
        writeln!(out)?;
        Ok(Zeroizing::new(pin))
    }
}

/// Hashes `pin` using Argon2id (`t=3, m=65536, p=2, key_len=32, salt_len=16`),
/// returning `$argon2id$v=19$m=65536,t=3,p=2$<unpadded-b64-salt>$<unpadded-b64-hash>`.
pub fn hash_pin_argon2id(pin: &str) -> Result<String, AuthError> {
    let mut salt = [0u8; ARGON2_SALT_LEN];
    SysRng.try_fill_bytes(&mut salt).expect("OS RNG failed");

    let params = Params::new(
        ARGON2_MEMORY,
        ARGON2_TIME,
        ARGON2_THREADS,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|e| AuthError::Crypto(format!("invalid argon2id params: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut hash = Zeroizing::new([0u8; ARGON2_KEY_LEN]);
    argon2
        .hash_password_into(pin.as_bytes(), &salt, &mut *hash)
        .map_err(|e| AuthError::Crypto(format!("failed to hash PIN: {e}")))?;

    let salt_b64 = STANDARD_NO_PAD.encode(salt);
    let hash_b64 = STANDARD_NO_PAD.encode(*hash);
    salt.zeroize();

    Ok(format!(
        "$argon2id$v=19$m={ARGON2_MEMORY},t={ARGON2_TIME},p={ARGON2_THREADS}${salt_b64}${hash_b64}"
    ))
}

/// Returns `true` if `stored_hash` is not an `$argon2id$` hash (e.g., legacy SHA-256).
#[must_use]
pub fn is_legacy_hash(stored_hash: &str) -> bool {
    !stored_hash.starts_with("$argon2id$")
}

/// Verifies `pin` against an Argon2id PHC hash.
///
/// Rejects non-`$argon2id$` hashes (such as legacy unsalted SHA-256) with [`AuthError::LegacyHash`].
pub fn verify_pin(pin: &str, encoded: &str) -> Result<bool, AuthError> {
    if encoded.starts_with("$argon2id$") {
        verify_argon2id(pin, encoded)
    } else {
        Err(AuthError::LegacyHash)
    }
}

/// Verifies `pin` against either an Argon2id hash or a legacy 64-char hex SHA-256 hash.
///
/// Used only during PIN upgrade ([`change_pin_with`]) so existing legacy PINs can be upgraded.
pub fn verify_pin_or_legacy(pin: &str, encoded: &str) -> Result<bool, AuthError> {
    if is_legacy_hash(encoded) {
        Ok(verify_legacy_sha256(pin, encoded))
    } else {
        verify_pin(pin, encoded)
    }
}

fn verify_argon2id(pin: &str, encoded: &str) -> Result<bool, AuthError> {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" {
        return Err(AuthError::InvalidHash(
            "invalid argon2id hash format".to_string(),
        ));
    }

    if parts[2] != "v=19" {
        return Err(AuthError::InvalidHash(format!(
            "unsupported argon2id version {:?}",
            parts[2]
        )));
    }

    let (memory, time, threads) = parse_argon2id_params(parts[3])?;

    if !(1..=MAX_ARGON2_TIME).contains(&time)
        || !(1..=MAX_ARGON2_THREADS).contains(&u32::from(threads))
        || memory < 8 * u32::from(threads)
        || memory > MAX_ARGON2_MEMORY
    {
        return Err(AuthError::InvalidHash(format!(
            "argon2id parameters out of range: {}",
            parts[3]
        )));
    }

    let salt = STANDARD_NO_PAD
        .decode(parts[4])
        .map_err(|e| AuthError::InvalidHash(format!("invalid salt encoding: {e}")))?;

    let expected_hash = STANDARD_NO_PAD
        .decode(parts[5])
        .map_err(|e| AuthError::InvalidHash(format!("invalid hash encoding: {e}")))?;

    if salt.len() < MIN_ARGON2_SALT_LEN || expected_hash.len() < MIN_ARGON2_KEY_LEN {
        return Err(AuthError::InvalidHash(
            "argon2id salt or hash too short".to_string(),
        ));
    }

    let params = Params::new(memory, time, u32::from(threads), Some(expected_hash.len()))
        .map_err(|e| AuthError::InvalidHash(format!("invalid argon2id parameters: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut computed = Zeroizing::new(vec![0u8; expected_hash.len()]);
    argon2
        .hash_password_into(pin.as_bytes(), &salt, &mut computed)
        .map_err(|e| AuthError::Crypto(format!("argon2id verification failed: {e}")))?;

    Ok(bool::from(computed.as_slice().ct_eq(&expected_hash)))
}

fn parse_argon2id_params(s: &str) -> Result<(u32, u32, u8), AuthError> {
    let mut items = s.split(',');
    let (Some(m_str), Some(t_str), Some(p_str), None) =
        (items.next(), items.next(), items.next(), items.next())
    else {
        return Err(AuthError::InvalidHash(format!(
            "invalid argon2id parameters: {s}"
        )));
    };

    let m_val = m_str
        .strip_prefix("m=")
        .ok_or_else(|| AuthError::InvalidHash(format!("invalid argon2id parameters: {s}")))?;
    let t_val = t_str
        .strip_prefix("t=")
        .ok_or_else(|| AuthError::InvalidHash(format!("invalid argon2id parameters: {s}")))?;
    let p_val = p_str
        .strip_prefix("p=")
        .ok_or_else(|| AuthError::InvalidHash(format!("invalid argon2id parameters: {s}")))?;

    let memory: u32 = m_val
        .parse()
        .map_err(|e| AuthError::InvalidHash(format!("invalid argon2id memory parameter: {e}")))?;
    let time: u32 = t_val
        .parse()
        .map_err(|e| AuthError::InvalidHash(format!("invalid argon2id time parameter: {e}")))?;
    let threads: u8 = p_val
        .parse()
        .map_err(|e| AuthError::InvalidHash(format!("invalid argon2id threads parameter: {e}")))?;

    Ok((memory, time, threads))
}

fn verify_legacy_sha256(pin: &str, stored_hex: &str) -> bool {
    let digest = Sha256::digest(pin.as_bytes());
    let computed_hex = hex::encode(digest);
    bool::from(computed_hex.as_bytes().ct_eq(stored_hex.as_bytes()))
}

/// Checks whether brute-force backoff currently blocks authentication at `now`.
pub fn check_backoff_at(store: &dyn InternalKvStore, now: DateTime<Utc>) -> Result<(), AuthError> {
    let Some(rec) = load_failure_record(store) else {
        return Ok(());
    };

    if rec.count < BACKOFF_THRESHOLD {
        return Ok(());
    }

    let shift = u32::try_from(rec.count - BACKOFF_THRESHOLD).unwrap_or(u32::MAX);
    let delay_secs = if shift >= 6 {
        MAX_DELAY_SECS
    } else {
        (1i64 << shift).min(MAX_DELAY_SECS)
    };
    let earliest = rec.last_failure + chrono::TimeDelta::seconds(delay_secs);

    if now < earliest {
        let remaining_ms = (earliest - now).num_milliseconds();
        let remaining_secs = (remaining_ms + 500) / 1000;
        return Err(AuthError::Backoff(format!(
            "too many failed attempts — try again in {remaining_secs}s"
        )));
    }

    Ok(())
}

/// Increments the consecutive failure counter at `now`.
pub fn record_failure_at(store: &dyn InternalKvStore, now: DateTime<Utc>) {
    let mut rec = load_failure_record(store).unwrap_or_default();
    rec.count += 1;
    rec.last_failure = now;
    if let Ok(json) = serde_json::to_string(&rec) {
        let _ = store.set_internal(FAILURE_KEY, &json);
    }
}

/// Clears the consecutive failure counter after successful authentication.
pub fn clear_failures(store: &dyn InternalKvStore) {
    let _ = store.delete_internal(FAILURE_KEY);
}

fn load_failure_record(store: &dyn InternalKvStore) -> Option<FailureRecord> {
    let data = store.get_internal(FAILURE_KEY).ok()?;
    serde_json::from_str(&data).ok()
}

/// Prompts for a PIN via `prompter`, checks/updates `backoff_store` using `now`,
/// and verifies against `stored_hash`. Rejects legacy SHA-256 hashes.
pub fn authenticate_with(
    stored_hash: &str,
    prompter: &mut dyn PinPrompter,
    backoff_store: Option<&dyn InternalKvStore>,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> Result<(), AuthError> {
    authenticate_inner(stored_hash, verify_pin, prompter, backoff_store, now, out)
}

fn authenticate_inner<F>(
    stored_hash: &str,
    verify: F,
    prompter: &mut dyn PinPrompter,
    backoff_store: Option<&dyn InternalKvStore>,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> Result<(), AuthError>
where
    F: Fn(&str, &str) -> Result<bool, AuthError>,
{
    if let Some(store) = backoff_store {
        check_backoff_at(store, now)?;
    }

    if !prompter.is_terminal() {
        return Err(AuthError::NotTerminal(
            "authentication requires an interactive terminal (stdin is not a TTY)\n\
             This is a security feature to prevent automated access to secrets"
                .to_string(),
        ));
    }

    writeln!(out)?;
    writeln!(out, "🔐 Authentication Required")?;
    let pin = prompter.read_pin("Enter your nokey PIN to access secrets: ", out)?;

    match verify(&pin, stored_hash) {
        Ok(true) => {
            if let Some(store) = backoff_store {
                clear_failures(store);
            }
            Ok(())
        }
        Ok(false) => {
            if let Some(store) = backoff_store {
                record_failure_at(store, now);
            }
            Err(AuthError::IncorrectPin)
        }
        Err(e) => {
            if let Some(store) = backoff_store {
                record_failure_at(store, now);
            }
            Err(e)
        }
    }
}

/// Prompts the user to authenticate with an interactive terminal using stdio.
pub fn authenticate(
    stored_hash: &str,
    backoff_store: Option<&dyn InternalKvStore>,
) -> Result<(), AuthError> {
    let mut prompter = StdioPrompter;
    let mut stderr = std::io::stderr();
    authenticate_with(
        stored_hash,
        &mut prompter,
        backoff_store,
        Utc::now(),
        &mut stderr,
    )
}

/// Prompts for a new PIN twice via `prompter`, validates length (>= 4) and equality,
/// and returns its Argon2id hash.
pub fn setup_pin_with(
    prompter: &mut dyn PinPrompter,
    out: &mut dyn Write,
) -> Result<String, AuthError> {
    if !prompter.is_terminal() {
        return Err(AuthError::NotTerminal(
            "PIN setup requires an interactive terminal".to_string(),
        ));
    }

    writeln!(out)?;
    writeln!(out, "🔐 PIN Setup")?;
    writeln!(
        out,
        "Create a PIN to protect your secrets (at least 4 characters)"
    )?;
    writeln!(out)?;

    let pin1 = prompter.read_pin("Enter new PIN: ", out)?;
    crate::typed::check_new(&pin1).map_err(|e| AuthError::ReadPin(e.to_string()))?;
    if pin1.len() < MIN_PIN_LEN {
        return Err(AuthError::PinTooShort);
    }

    let pin2 = prompter.read_pin("Confirm PIN: ", out)?;
    if *pin1 != *pin2 {
        return Err(AuthError::PinMismatch);
    }

    let hash = hash_pin_argon2id(&pin1)?;

    writeln!(out)?;
    writeln!(out, "✅ PIN created successfully")?;
    writeln!(
        out,
        "⚠️  Keep this PIN safe - it cannot be recovered if lost"
    )?;
    writeln!(out)?;

    Ok(hash)
}

/// Prompts the user on stdio to set up a new PIN.
pub fn setup_pin() -> Result<String, AuthError> {
    let mut prompter = StdioPrompter;
    let mut stderr = std::io::stderr();
    setup_pin_with(&mut prompter, &mut stderr)
}

/// Prompts to verify the current PIN (accepting legacy SHA-256 hashes for upgrade)
/// and then prompts to set up a new Argon2id PIN hash.
pub fn change_pin_with(
    old_hash: &str,
    prompter: &mut dyn PinPrompter,
    backoff_store: Option<&dyn InternalKvStore>,
    now: DateTime<Utc>,
    out: &mut dyn Write,
) -> Result<String, AuthError> {
    writeln!(out)?;
    writeln!(out, "🔐 Change PIN")?;
    writeln!(out, "First, verify your current PIN")?;
    authenticate_inner(
        old_hash,
        verify_pin_or_legacy,
        prompter,
        backoff_store,
        now,
        out,
    )?;

    setup_pin_with(prompter, out)
}

/// Prompts the user on stdio to change their PIN.
pub fn change_pin(
    old_hash: &str,
    backoff_store: Option<&dyn InternalKvStore>,
) -> Result<String, AuthError> {
    let mut prompter = StdioPrompter;
    let mut stderr = std::io::stderr();
    change_pin_with(
        old_hash,
        &mut prompter,
        backoff_store,
        Utc::now(),
        &mut stderr,
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Mutex;

    use chrono::TimeDelta;

    use super::*;
    use crate::error::StoreError;

    struct MemKv(Mutex<BTreeMap<String, Vec<u8>>>);

    impl MemKv {
        fn new() -> Self {
            Self(Mutex::new(BTreeMap::new()))
        }

        fn contains(&self, key: &str) -> bool {
            self.0.lock().unwrap().contains_key(key)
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

    struct MockPrompter {
        terminal: bool,
        pins: VecDeque<String>,
    }

    impl MockPrompter {
        fn tty(pins: &[&str]) -> Self {
            Self {
                terminal: true,
                pins: pins.iter().map(|s| (*s).to_string()).collect(),
            }
        }

        fn non_tty() -> Self {
            Self {
                terminal: false,
                pins: VecDeque::new(),
            }
        }
    }

    impl PinPrompter for MockPrompter {
        fn is_terminal(&self) -> bool {
            self.terminal
        }

        fn read_pin(
            &mut self,
            _prompt: &str,
            _out: &mut dyn Write,
        ) -> Result<Zeroizing<String>, AuthError> {
            self.pins
                .pop_front()
                .map(Zeroizing::new)
                .ok_or_else(|| AuthError::ReadPin("no more mock pins".to_string()))
        }
    }

    #[test]
    fn hash_and_verify_argon2id_roundtrip() {
        let hash1 = hash_pin_argon2id("testpin").unwrap();
        let hash2 = hash_pin_argon2id("testpin").unwrap();
        assert!(hash1.starts_with("$argon2id$v=19$m=65536,t=3,p=2$"));
        assert_eq!(hash1.split('$').count(), 6);
        assert_ne!(hash1, hash2);

        assert!(verify_pin("testpin", &hash1).unwrap());
        assert!(!verify_pin("wrongpin", &hash1).unwrap());
    }

    #[test]
    fn verify_pin_rejects_legacy_sha256() {
        let legacy = hex::encode(Sha256::digest(b"testpin"));
        let err = verify_pin("testpin", &legacy).unwrap_err();
        assert!(matches!(err, AuthError::LegacyHash));
        assert!(err.to_string().contains("nokey auth change"));

        assert!(verify_pin_or_legacy("testpin", &legacy).unwrap());
        assert!(!verify_pin_or_legacy("wrong", &legacy).unwrap());
    }

    #[test]
    fn authenticate_setup_and_change_with_mock_prompter() {
        let mut sink = Vec::new();

        // Setup too short
        let mut p = MockPrompter::tty(&["123"]);
        assert!(matches!(
            setup_pin_with(&mut p, &mut sink),
            Err(AuthError::PinTooShort)
        ));

        // Setup mismatch
        let mut p = MockPrompter::tty(&["1234", "5678"]);
        assert!(matches!(
            setup_pin_with(&mut p, &mut sink),
            Err(AuthError::PinMismatch)
        ));

        // Setup non-terminal
        let mut p = MockPrompter::non_tty();
        assert!(matches!(
            setup_pin_with(&mut p, &mut sink),
            Err(AuthError::NotTerminal(_))
        ));

        // Setup success
        let mut p = MockPrompter::tty(&["newpin1234", "newpin1234"]);
        let hash = setup_pin_with(&mut p, &mut sink).unwrap();
        assert!(verify_pin("newpin1234", &hash).unwrap());

        // Authenticate non-terminal
        let mut p = MockPrompter::non_tty();
        let err = authenticate_with(&hash, &mut p, None, Utc::now(), &mut sink).unwrap_err();
        assert!(err.to_string().contains("interactive terminal"));

        // Authenticate success
        let mut p = MockPrompter::tty(&["newpin1234"]);
        authenticate_with(&hash, &mut p, None, Utc::now(), &mut sink).unwrap();

        // Change from legacy SHA-256
        let legacy = hex::encode(Sha256::digest(b"legacypin"));
        let mut p = MockPrompter::tty(&["legacypin", "upgraded99", "upgraded99"]);
        let upgraded = change_pin_with(&legacy, &mut p, None, Utc::now(), &mut sink).unwrap();
        assert!(!is_legacy_hash(&upgraded));
        assert!(verify_pin("upgraded99", &upgraded).unwrap());
    }

    #[test]
    fn undecodable_new_pin_is_refused_but_an_old_one_still_works() {
        let mut sink = Vec::new();

        // Two different PINs typed in a Latin-1 terminal arrive as this.
        let garbled = "\u{FFFD}\u{FFFD}";
        let mut p = MockPrompter::tty(&[garbled, garbled]);
        let err = setup_pin_with(&mut p, &mut sink).unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "{err}");
        assert_eq!(p.pins.len(), 1, "asked to confirm a PIN it can't accept");

        // A PIN stored that way before must not lock its owner out.
        let old = cheap_hash(garbled);
        let mut p = MockPrompter::tty(&[garbled]);
        authenticate_with(&old, &mut p, None, Utc::now(), &mut sink).unwrap();
        let mut p = MockPrompter::tty(&[garbled, "readable1", "readable1"]);
        let new = change_pin_with(&old, &mut p, None, Utc::now(), &mut sink).unwrap();
        assert!(verify_pin("readable1", &new).unwrap());
    }

    #[test]
    fn backoff_enforces_exponential_delay_and_clears_on_success() {
        let store = MemKv::new();
        let t0 = DateTime::parse_from_rfc3339("2026-05-24T01:23:45Z")
            .unwrap()
            .with_timezone(&Utc);
        let hash = hash_pin_argon2id("correctpin").unwrap();
        let mut sink = Vec::new();

        // 2 failures -> below threshold of 3
        for _ in 0..2 {
            let mut p = MockPrompter::tty(&["wrong"]);
            assert!(matches!(
                authenticate_with(&hash, &mut p, Some(&store), t0, &mut sink),
                Err(AuthError::IncorrectPin)
            ));
        }
        assert!(check_backoff_at(&store, t0).is_ok());

        // 3rd failure triggers 2^(3-3) = 1s delay
        let mut p = MockPrompter::tty(&["wrong"]);
        assert!(matches!(
            authenticate_with(&hash, &mut p, Some(&store), t0, &mut sink),
            Err(AuthError::IncorrectPin)
        ));

        let mut p = MockPrompter::tty(&["correctpin"]);
        let err = authenticate_with(&hash, &mut p, Some(&store), t0, &mut sink).unwrap_err();
        assert!(matches!(err, AuthError::Backoff(_)));
        assert!(err.to_string().contains("too many failed attempts"));
        // Prompter was not consumed due to early backoff rejection
        assert_eq!(p.pins.len(), 1);

        // After 2 seconds -> allowed and clears failures
        let t1 = t0 + TimeDelta::seconds(2);
        authenticate_with(&hash, &mut p, Some(&store), t1, &mut sink).unwrap();
        assert!(!store.contains(FAILURE_KEY));

        // 20 failures -> capped at 60s
        for _ in 0..20 {
            record_failure_at(&store, t0);
        }
        assert!(check_backoff_at(&store, t0 + TimeDelta::seconds(59)).is_err());
        assert!(check_backoff_at(&store, t0 + TimeDelta::seconds(61)).is_ok());
    }

    /// A writer whose every write fails, to drive the prompt I/O error paths.
    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            ))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Cheap Argon2id hash (m=8, t=1, p=1) so malformed-variant tests run fast.
    fn cheap_hash(pin: &str) -> String {
        let salt = [7u8; 16];
        let params = Params::new(8, 1, 1, Some(32)).unwrap();
        let mut out = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(pin.as_bytes(), &salt, &mut out)
            .unwrap();
        format!(
            "$argon2id$v=19$m=8,t=1,p=1${}${}",
            STANDARD_NO_PAD.encode(salt),
            STANDARD_NO_PAD.encode(out)
        )
    }

    #[test]
    fn malformed_argon2id_hashes_are_rejected() {
        let good = cheap_hash("1234");
        assert!(verify_pin("1234", &good).unwrap());
        assert!(verify_pin_or_legacy("1234", &good).unwrap());
        assert!(!verify_pin_or_legacy("4321", &good).unwrap());

        let parts: Vec<&str> = good.split('$').collect();
        let (salt, hash) = (parts[4], parts[5]);
        let cases = [
            (
                "$argon2id$v=19$m=8,t=1,p=1$only-five".to_string(),
                "invalid argon2id hash format",
            ),
            (
                format!("$argon2id$v=16$m=8,t=1,p=1${salt}${hash}"),
                "unsupported argon2id version",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1${salt}${hash}"),
                "invalid argon2id parameters",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=1,x=2${salt}${hash}"),
                "invalid argon2id parameters",
            ),
            (
                format!("$argon2id$v=19$x=8,t=1,p=1${salt}${hash}"),
                "invalid argon2id parameters",
            ),
            (
                format!("$argon2id$v=19$m=8,x=1,p=1${salt}${hash}"),
                "invalid argon2id parameters",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,x=1${salt}${hash}"),
                "invalid argon2id parameters",
            ),
            (
                format!("$argon2id$v=19$m=lots,t=1,p=1${salt}${hash}"),
                "memory parameter",
            ),
            (
                format!("$argon2id$v=19$m=8,t=-1,p=1${salt}${hash}"),
                "time parameter",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=300${salt}${hash}"),
                "threads parameter",
            ),
            (
                format!("$argon2id$v=19$m=8,t=0,p=1${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=8,t=17,p=1${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=0${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=17${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=15,t=1,p=2${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=1048577,t=1,p=1${salt}${hash}"),
                "out of range",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=1$!!!${hash}"),
                "invalid salt encoding",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=1${salt}$!!!"),
                "invalid hash encoding",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=1$AAAA${hash}"),
                "too short",
            ),
            (
                format!("$argon2id$v=19$m=8,t=1,p=1${salt}$AAAA"),
                "too short",
            ),
        ];
        for (encoded, want) in cases {
            let err = verify_pin("1234", &encoded).unwrap_err();
            assert!(
                matches!(&err, AuthError::InvalidHash(m) if m.contains(want)),
                "{encoded}: want {want:?}, got {err}"
            );
        }
    }

    #[test]
    fn malformed_hash_counts_as_a_failure_and_wrong_pin_without_store() {
        let store = MemKv::new();
        let now = Utc::now();
        let mut sink = Vec::new();
        let mut p = MockPrompter::tty(&["1234"]);
        let err = authenticate_with("$argon2id$broken", &mut p, Some(&store), now, &mut sink)
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidHash(_)), "{err}");
        assert_eq!(load_failure_record(&store).unwrap().count, 1);

        let mut p = MockPrompter::tty(&["9999"]);
        let err = authenticate_with(&cheap_hash("1234"), &mut p, None, now, &mut sink).unwrap_err();
        assert!(matches!(err, AuthError::IncorrectPin));

        // A legacy hash is never accepted by plain authentication, even with the right PIN.
        let legacy = hex::encode(Sha256::digest(b"1234"));
        let mut p = MockPrompter::tty(&["1234"]);
        let err = authenticate_with(&legacy, &mut p, Some(&store), now, &mut sink).unwrap_err();
        assert!(matches!(err, AuthError::LegacyHash));
        assert_eq!(load_failure_record(&store).unwrap().count, 2);
    }

    #[test]
    fn change_pin_requires_the_current_pin() {
        let store = MemKv::new();
        let mut sink = Vec::new();
        let mut p = MockPrompter::tty(&["wrong", "newpin99", "newpin99"]);
        let err = change_pin_with(
            &cheap_hash("1234"),
            &mut p,
            Some(&store),
            Utc::now(),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::IncorrectPin));
        assert_eq!(p.pins.len(), 2, "setup prompts must not run");
        assert!(String::from_utf8(sink).unwrap().contains("Change PIN"));
    }

    #[test]
    fn corrupt_failure_record_is_ignored() {
        let store = MemKv::new();
        store.set_internal(FAILURE_KEY, "{not json").unwrap();
        let now = Utc::now();
        assert!(check_backoff_at(&store, now).is_ok());
        record_failure_at(&store, now);
        assert_eq!(load_failure_record(&store).unwrap().count, 1);
        clear_failures(&store);
        clear_failures(&store);
        assert!(!store.contains(FAILURE_KEY));
    }

    #[test]
    fn prompt_write_errors_surface_as_io() {
        let mut p = MockPrompter::tty(&["1234", "1234"]);
        let err = setup_pin_with(&mut p, &mut BrokenWriter).unwrap_err();
        assert!(matches!(err, AuthError::Io(_)), "{err}");
        assert_eq!(p.pins.len(), 2);

        let mut p = MockPrompter::tty(&["1234"]);
        let err = authenticate_with(
            &cheap_hash("1234"),
            &mut p,
            None,
            Utc::now(),
            &mut BrokenWriter,
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::Io(_)), "{err}");

        let mut p = MockPrompter::tty(&["1234"]);
        let err = change_pin_with(
            &cheap_hash("1234"),
            &mut p,
            None,
            Utc::now(),
            &mut BrokenWriter,
        )
        .unwrap_err();
        assert!(matches!(err, AuthError::Io(_)), "{err}");
    }

    #[test]
    fn stdio_entry_points_refuse_without_a_terminal() {
        // A developer running the suite from a terminal would get a real prompt.
        if std::io::stdin().is_terminal() {
            return;
        }
        assert!(!StdioPrompter.is_terminal());
        let hash = cheap_hash("1234");
        let store = MemKv::new();
        assert!(matches!(
            authenticate(&hash, Some(&store)),
            Err(AuthError::NotTerminal(_))
        ));
        assert!(!store.contains(FAILURE_KEY), "no prompt, so no failure");
        assert!(matches!(setup_pin(), Err(AuthError::NotTerminal(_))));
        assert!(matches!(
            change_pin(&hash, None),
            Err(AuthError::NotTerminal(_))
        ));
    }
}
