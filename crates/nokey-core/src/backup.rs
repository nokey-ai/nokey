use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use crypto_secretbox::aead::Aead as _;
use crypto_secretbox::{KeyInit as _, XSalsa20Poly1305};
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer, Serialize};
use tempfile::Builder;
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

/// Schema version embedded in every backup payload.
pub const CURRENT_VERSION: i32 = 1;

const ARGON2_TIME: u32 = 3;
const ARGON2_MEMORY: u32 = 64 * 1024; // 64 MiB
const ARGON2_THREADS: u32 = 2;
const ARGON2_KEY_LEN: usize = 32;
const ARGON2_SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SECRETBOX_OVERHEAD: usize = 16;

/// Errors returned by backup encryption, decryption, and atomic file I/O.
#[derive(Debug, Error)]
pub enum BackupError {
    /// Empty password was provided.
    #[error("backup: password is required")]
    PasswordRequired,

    /// Encrypted blob is shorter than the minimum `salt(16) + nonce(24) + tag(16)` size.
    #[error("backup: blob truncated")]
    BlobTruncated,

    /// Secretbox authentication failed (wrong password or tampered salt/nonce/ciphertext).
    #[error("backup: decryption failed (wrong password or tampered blob)")]
    DecryptionFailed,

    /// Failed to serialize backup payload JSON.
    #[error("backup: marshal payload: {0}")]
    MarshalPayload(String),

    /// Failed to deserialize decrypted payload JSON.
    #[error("backup: parse payload: {0}")]
    ParsePayload(String),

    /// Cryptographic derivation or encryption failure.
    #[error("backup: {0}")]
    Crypto(String),

    /// Filesystem I/O failure.
    #[error("backup: {context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Plaintext backup snapshot payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    pub version: i32,
    pub timestamp: DateTime<Utc>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secrets: BTreeMap<String, String>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        crate::sensitive::clear_btree_map(&mut self.secrets);
    }
}

/// Seals `payload` with a key derived from `password` and a fresh random 16-byte salt.
///
/// Output wire layout: `salt(16) || nonce(24) || XSalsa20-Poly1305(JSON(payload))`.
/// Rejects empty passwords.
pub fn encrypt(payload: &Payload, password: &str) -> Result<Vec<u8>, BackupError> {
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }

    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| BackupError::MarshalPayload(e.to_string()))?,
    );

    let mut salt = [0u8; ARGON2_SALT_LEN];
    SysRng.try_fill_bytes(&mut salt).expect("OS RNG failed");

    let mut nonce = [0u8; NONCE_LEN];
    SysRng.try_fill_bytes(&mut nonce).expect("OS RNG failed");

    let key = derive_key(password, &salt)?;
    let cipher = XSalsa20Poly1305::new((&*key).into());
    let ciphertext = cipher
        .encrypt((&nonce).into(), plaintext.as_slice())
        .map_err(|e| BackupError::Crypto(format!("encrypt: {e}")))?;

    let mut out = Vec::with_capacity(ARGON2_SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    salt.zeroize();
    nonce.zeroize();

    Ok(out)
}

/// Decrypts and authenticates a backup blob produced by [`encrypt`].
pub fn decrypt(blob: &[u8], password: &str) -> Result<Payload, BackupError> {
    if password.is_empty() {
        return Err(BackupError::PasswordRequired);
    }
    if blob.len() < ARGON2_SALT_LEN + NONCE_LEN + SECRETBOX_OVERHEAD {
        return Err(BackupError::BlobTruncated);
    }

    let salt = &blob[..ARGON2_SALT_LEN];
    let nonce = &blob[ARGON2_SALT_LEN..ARGON2_SALT_LEN + NONCE_LEN];
    let ciphertext = &blob[ARGON2_SALT_LEN + NONCE_LEN..];

    let key = derive_key(password, salt)?;
    let cipher = XSalsa20Poly1305::new((&*key).into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce.into(), ciphertext)
            .map_err(|_| BackupError::DecryptionFailed)?,
    );

    serde_json::from_slice::<Payload>(&plaintext)
        .map_err(|e| BackupError::ParsePayload(e.to_string()))
}

fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; ARGON2_KEY_LEN]>, BackupError> {
    let params = Params::new(
        ARGON2_MEMORY,
        ARGON2_TIME,
        ARGON2_THREADS,
        Some(ARGON2_KEY_LEN),
    )
    .map_err(|e| BackupError::Crypto(format!("invalid argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; ARGON2_KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|e| BackupError::Crypto(format!("derive key: {e}")))?;
    Ok(key)
}

/// Atomically writes `blob` to `path` with `0o600` permissions (creating parent
/// directories with `0o700` on Unix).
pub fn write(path: &Path, blob: &[u8]) -> Result<(), BackupError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut dir_builder = std::fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    dir_builder.mode(0o700);
    dir_builder.create(parent).map_err(|e| BackupError::Io {
        context: "create dir",
        source: e,
    })?;

    let mut builder = Builder::new();
    builder.prefix(".backup-");
    builder.suffix(".tmp");
    #[cfg(unix)]
    builder.permissions(std::fs::Permissions::from_mode(0o600));

    let mut tmp = builder.tempfile_in(parent).map_err(|e| BackupError::Io {
        context: "create temp file",
        source: e,
    })?;

    tmp.write_all(blob).map_err(|e| BackupError::Io {
        context: "write",
        source: e,
    })?;

    #[cfg(unix)]
    tmp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|e| BackupError::Io {
            context: "chmod",
            source: e,
        })?;

    tmp.as_file().sync_all().map_err(|e| BackupError::Io {
        context: "sync",
        source: e,
    })?;

    tmp.persist(path).map_err(|e| BackupError::Io {
        context: "rename",
        source: e.error,
    })?;

    Ok(())
}

/// Reads an encrypted backup file from `path`.
pub fn read(path: &Path) -> Result<Vec<u8>, BackupError> {
    std::fs::read(path).map_err(|e| BackupError::Io {
        context: "read",
        source: e,
    })
}

/// Returns `<config_dir>/backups/v0.5.0-pre-migration-YYYY-MM-DDTHH-MM-SSZ.enc`
/// formatted in UTC without colons so the filename is safe on all filesystems.
#[must_use]
pub fn default_path(config_dir: &Path, now: DateTime<Utc>) -> PathBuf {
    let stamp = now.naive_utc().format("%Y-%m-%dT%H-%M-%SZ");
    let name = format!("v0.5.0-pre-migration-{stamp}.enc");
    config_dir.join("backups").join(name)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn sample_payload() -> Payload {
        let mut secrets = BTreeMap::new();
        secrets.insert("OPENAI_API_KEY".into(), "sk-test-123".into());
        secrets.insert("DB_URL".into(), "postgres://user:p@ss/db".into());
        secrets.insert("MULTILINE".into(), "line1\nline2\nline3".into());
        secrets.insert("QUOTES".into(), r#"he said "hi" \\ goodbye"#.into());
        secrets.insert("UNICODE".into(), "café-π-🔐".into());
        secrets.insert("EMPTY".into(), String::new());

        Payload {
            version: CURRENT_VERSION,
            timestamp: DateTime::parse_from_rfc3339("2026-05-24T01:23:45Z")
                .unwrap()
                .with_timezone(&Utc),
            secrets,
        }
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_fresh_salt_nonce() {
        let payload = sample_payload();
        let a = encrypt(&payload, "correct-horse").unwrap();
        let b = encrypt(&payload, "correct-horse").unwrap();
        assert_ne!(a, b);
        assert_ne!(&a[..ARGON2_SALT_LEN], &b[..ARGON2_SALT_LEN]);

        let decoded = decrypt(&a, "correct-horse").unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn decrypt_errors_match_spec() {
        let payload = sample_payload();
        let blob = encrypt(&payload, "pw").unwrap();

        assert!(matches!(
            encrypt(&payload, ""),
            Err(BackupError::PasswordRequired)
        ));
        assert!(matches!(
            decrypt(&blob, ""),
            Err(BackupError::PasswordRequired)
        ));

        for len in [0, 1, 16, 40, 55] {
            let err = decrypt(&vec![0u8; len], "pw").unwrap_err();
            assert_eq!(err.to_string(), "backup: blob truncated");
        }

        let err = decrypt(&blob, "wrong").unwrap_err();
        assert_eq!(
            err.to_string(),
            "backup: decryption failed (wrong password or tampered blob)"
        );

        let mut tampered_ct = blob.clone();
        tampered_ct[ARGON2_SALT_LEN + NONCE_LEN + 2] ^= 0xff;
        assert!(matches!(
            decrypt(&tampered_ct, "pw"),
            Err(BackupError::DecryptionFailed)
        ));

        let mut tampered_salt = blob;
        tampered_salt[0] ^= 0xff;
        assert!(matches!(
            decrypt(&tampered_salt, "pw"),
            Err(BackupError::DecryptionFailed)
        ));
    }

    #[test]
    fn null_secrets_in_json_deserializes_as_empty_map() {
        let json = br#"{"version":1,"timestamp":"2026-05-24T01:23:45Z","secrets":null}"#;
        let p: Payload = serde_json::from_slice(json).unwrap();
        assert!(p.secrets.is_empty());
    }

    #[test]
    fn write_read_permissions_and_default_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("backups/snap.enc");
        let data = b"encrypted-bytes";
        write(&path, data).unwrap();
        assert_eq!(read(&path).unwrap(), data);

        #[cfg(unix)]
        {
            let dir_mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        let ts = DateTime::parse_from_rfc3339("2026-05-24T01:23:45+02:00")
            .unwrap()
            .with_timezone(&Utc);
        let dp = default_path(dir.path(), ts);
        assert_eq!(
            dp,
            dir.path()
                .join("backups/v0.5.0-pre-migration-2026-05-23T23-23-45Z.enc")
        );
    }

    #[test]
    fn authentic_blob_with_non_payload_json_is_a_parse_error() {
        let salt = [1u8; ARGON2_SALT_LEN];
        let nonce = [2u8; NONCE_LEN];
        let key = derive_key("pw", &salt).unwrap();
        let ct = XSalsa20Poly1305::new((&*key).into())
            .encrypt((&nonce).into(), br#"{"version":1}"#.as_slice())
            .unwrap();
        let mut blob = salt.to_vec();
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);

        let err = decrypt(&blob, "pw").unwrap_err();
        assert!(
            matches!(&err, BackupError::ParsePayload(m) if m.contains("timestamp")),
            "{err:?}"
        );
        assert!(err.to_string().starts_with("backup: parse payload: "));
    }
}
