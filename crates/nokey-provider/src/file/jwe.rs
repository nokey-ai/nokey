use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use aes_kw::KekAes128;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use pbkdf2::pbkdf2_hmac;
use rand::TryRng as _;
use rand::rngs::SysRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::ProviderError;

pub const JWE_ALG: &str = "PBES2-HS256+A128KW";
pub const JWE_ENC: &str = "A256GCM";
pub const DEFAULT_P2C: u32 = 8192;
pub const MAX_P2C: u32 = 1_300_000;
pub const SALT_LEN: usize = 12;
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KEK_LEN: usize = 16;
const CEK_LEN: usize = 32;

/// JSON representation of a keyring item matching `github.com/byteness/keyring`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct KeyringItem {
    pub key: String,
    #[serde(default, with = "base64_std_zeroizing")]
    pub data: Zeroizing<Vec<u8>>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub keychain_not_trust_application: bool,
    #[serde(default)]
    pub keychain_not_synchronizable: bool,
}

impl KeyringItem {
    /// Serializes the item to compact JSON bytes inside a zeroizing buffer.
    pub fn to_json_bytes(&self) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let bytes = serde_json::to_vec(self)
            .map_err(|e| ProviderError::Backend(format!("serialize keyring item: {e}")))?;
        Ok(Zeroizing::new(bytes))
    }

    /// Parses a [`KeyringItem`] from JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProviderError> {
        serde_json::from_slice(bytes)
            .map_err(|e| ProviderError::Backend(format!("parse keyring item JSON: {e}")))
    }
}

mod base64_std_zeroizing {
    use super::*;

    pub fn serialize<S>(val: &Zeroizing<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = STANDARD.encode(val.as_slice());
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(Zeroizing::new(Vec::new())),
            Some(s) => STANDARD
                .decode(s.as_bytes())
                .map(Zeroizing::new)
                .map_err(serde::de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JweHeader {
    alg: String,
    enc: String,
    p2c: u32,
    p2s: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<String>,
}

fn derive_kek(password: &str, p2s: &[u8], p2c: u32) -> Zeroizing<[u8; KEK_LEN]> {
    let mut salt = Vec::with_capacity(JWE_ALG.len() + 1 + p2s.len());
    salt.extend_from_slice(JWE_ALG.as_bytes());
    salt.push(0);
    salt.extend_from_slice(p2s);

    // jose2go treats p2c == 0 identically to 1 iteration in PBKDF2 loop.
    let rounds = p2c.max(1);
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rounds, kek.as_mut());
    kek
}

/// Encrypts `plaintext` into a compact 5-part JWE (`PBES2-HS256+A128KW` + `A256GCM`)
/// compatible with `github.com/dvsekhvalnov/jose2go` and `github.com/byteness/keyring`.
pub fn encrypt_jwe(plaintext: &[u8], password: &str) -> Result<String, ProviderError> {
    let mut p2s = [0u8; SALT_LEN];
    SysRng.try_fill_bytes(&mut p2s).expect("OS RNG failed");

    let header = JweHeader {
        alg: JWE_ALG.to_string(),
        enc: JWE_ENC.to_string(),
        p2c: DEFAULT_P2C,
        p2s: URL_SAFE_NO_PAD.encode(p2s),
        created: Some(chrono::Utc::now().to_rfc3339()),
    };

    let header_json = serde_json::to_vec(&header)
        .map_err(|e| ProviderError::Backend(format!("serialize JWE header: {e}")))?;
    let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);

    let kek_bytes = derive_kek(password, &p2s, DEFAULT_P2C);
    let mut cek = Zeroizing::new([0u8; CEK_LEN]);
    SysRng.try_fill_bytes(cek.as_mut()).expect("OS RNG failed");

    let kek = KekAes128::from(*kek_bytes);
    let enc_cek = kek
        .wrap_vec(cek.as_ref())
        .map_err(|e| ProviderError::Backend(format!("JWE key wrap failed: {e}")))?;

    let mut iv = [0u8; IV_LEN];
    SysRng.try_fill_bytes(&mut iv).expect("OS RNG failed");

    let cipher = Aes256Gcm::new_from_slice(cek.as_ref())
        .map_err(|e| ProviderError::Backend(format!("JWE cipher init failed: {e}")))?;

    let mut buffer = Zeroizing::new(plaintext.to_vec());
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&iv), header_b64.as_bytes(), &mut buffer)
        .map_err(|e| ProviderError::Backend(format!("JWE encryption failed: {e}")))?;

    Ok(format!(
        "{header_b64}.{}.{}.{}.{}",
        URL_SAFE_NO_PAD.encode(&enc_cek),
        URL_SAFE_NO_PAD.encode(iv),
        URL_SAFE_NO_PAD.encode(buffer.as_slice()),
        URL_SAFE_NO_PAD.encode(tag.as_slice()),
    ))
}

/// Decrypts a compact 5-part JWE (`PBES2-HS256+A128KW` + `A256GCM`).
pub fn decrypt_jwe(compact: &str, password: &str) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let trimmed = compact.trim();
    let mut parts = trimmed.split('.');
    let (Some(hdr_b64), Some(cek_b64), Some(iv_b64), Some(ct_b64), Some(tag_b64), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(ProviderError::Backend(
            "invalid JWE compact serialization: expected 5 dot-separated parts".to_string(),
        ));
    };

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE header base64url: {e}")))?;
    let header: JweHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE header JSON: {e}")))?;

    if header.alg != JWE_ALG {
        return Err(ProviderError::Unsupported(format!(
            "unsupported JWE alg {:?} (expected {JWE_ALG})",
            header.alg
        )));
    }
    if header.enc != JWE_ENC {
        return Err(ProviderError::Unsupported(format!(
            "unsupported JWE enc {:?} (expected {JWE_ENC})",
            header.enc
        )));
    }
    if header.p2c > MAX_P2C {
        return Err(ProviderError::Backend(format!(
            "JWE p2c iteration count {} exceeds maximum {MAX_P2C}",
            header.p2c
        )));
    }

    let p2s = URL_SAFE_NO_PAD
        .decode(header.p2s.as_bytes())
        .map_err(|e| ProviderError::Backend(format!("invalid JWE p2s base64url: {e}")))?;
    if p2s.is_empty() || p2s.len() > 1024 {
        return Err(ProviderError::Backend(format!(
            "invalid JWE salt length: {} bytes",
            p2s.len()
        )));
    }

    let enc_cek = URL_SAFE_NO_PAD
        .decode(cek_b64)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE encrypted key base64url: {e}")))?;
    let iv = URL_SAFE_NO_PAD
        .decode(iv_b64)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE IV base64url: {e}")))?;
    if iv.len() != IV_LEN {
        return Err(ProviderError::Backend(format!(
            "invalid JWE IV length: expected {IV_LEN} bytes, got {}",
            iv.len()
        )));
    }
    let ciphertext = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE ciphertext base64url: {e}")))?;
    let tag = URL_SAFE_NO_PAD
        .decode(tag_b64)
        .map_err(|e| ProviderError::Backend(format!("invalid JWE tag base64url: {e}")))?;
    if tag.len() != TAG_LEN {
        return Err(ProviderError::Backend(format!(
            "invalid JWE tag length: expected {TAG_LEN} bytes, got {}",
            tag.len()
        )));
    }

    let kek_bytes = derive_kek(password, &p2s, header.p2c);
    let kek = KekAes128::from(*kek_bytes);
    let cek_vec = Zeroizing::new(kek.unwrap_vec(&enc_cek).map_err(|_| {
        ProviderError::AccessDenied(
            "decryption failed (wrong passphrase or corrupted keyring entry)".to_string(),
        )
    })?);
    if cek_vec.len() != CEK_LEN {
        return Err(ProviderError::Backend(format!(
            "unexpected unwrapped CEK length: expected {CEK_LEN} bytes, got {}",
            cek_vec.len()
        )));
    }

    let cipher = Aes256Gcm::new_from_slice(cek_vec.as_slice())
        .map_err(|e| ProviderError::Backend(format!("JWE cipher init failed: {e}")))?;

    let mut plaintext = Zeroizing::new(ciphertext);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&iv),
            hdr_b64.as_bytes(),
            &mut plaintext,
            Tag::from_slice(&tag),
        )
        .map_err(|_| {
            ProviderError::AccessDenied(
                "decryption failed (wrong passphrase or corrupted keyring entry)".to_string(),
            )
        })?;

    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_jwe_and_keyring_item() {
        let item = KeyringItem {
            key: "MY_KEY".to_string(),
            data: Zeroizing::new("super-secret-🔐".as_bytes().to_vec()),
            label: "nokey: MY_KEY".to_string(),
            description: String::new(),
            keychain_not_trust_application: false,
            keychain_not_synchronizable: false,
        };
        let json = item.to_json_bytes().unwrap();
        let compact = encrypt_jwe(&json, "pw-123").unwrap();
        assert_eq!(compact.split('.').count(), 5);

        let pt = decrypt_jwe(&compact, "pw-123").unwrap();
        let decoded = KeyringItem::from_json_bytes(&pt).unwrap();
        assert_eq!(decoded, item);

        // Wrong password fails cleanly with AccessDenied
        let err = decrypt_jwe(&compact, "wrong-pw").unwrap_err();
        assert!(matches!(err, ProviderError::AccessDenied(_)));

        // Tampered header AAD fails authentication
        let mut parts: Vec<String> = compact.split('.').map(str::to_string).collect();
        let mut hdr_bytes = URL_SAFE_NO_PAD.decode(&parts[0]).unwrap();
        let mut hdr_val: serde_json::Value = serde_json::from_slice(&hdr_bytes).unwrap();
        hdr_val["created"] = serde_json::Value::String("tampered".to_string());
        hdr_bytes = serde_json::to_vec(&hdr_val).unwrap();
        parts[0] = URL_SAFE_NO_PAD.encode(hdr_bytes);
        let tampered = parts.join(".");
        assert!(matches!(
            decrypt_jwe(&tampered, "pw-123"),
            Err(ProviderError::AccessDenied(_))
        ));
    }

    #[test]
    fn malformed_jwe_returns_typed_errors_never_panics() {
        for bad in [
            "",
            "a.b.c",
            "a.b.c.d.e.f",
            "!!!.b.c.d.e",
            "e30.b.c.d.e", // "{}" missing fields
        ] {
            assert!(decrypt_jwe(bad, "pw").is_err(), "expected err for {bad:?}");
        }

        // Reject excessive p2c > 1_300_000
        let hdr = URL_SAFE_NO_PAD.encode(
            r#"{"alg":"PBES2-HS256+A128KW","enc":"A256GCM","p2c":1300001,"p2s":"ISA2TexEGD5NVTM0"}"#,
        );
        let excessive = format!("{hdr}.AA.AA.AA.AA");
        let err = decrypt_jwe(&excessive, "pw").unwrap_err();
        assert!(err.to_string().contains("exceeds maximum"));
    }

    #[test]
    fn unwrapped_cek_with_wrong_length_is_rejected() {
        let p2s = [3u8; SALT_LEN];
        let p2c = 2;
        let kek = KekAes128::from(*derive_kek("pw", &p2s, p2c));
        // A correctly wrapped 16-byte key: unwrap succeeds, length check fails.
        let enc_cek = kek.wrap_vec(&[9u8; 16]).unwrap();
        let hdr = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"{JWE_ALG}","enc":"{JWE_ENC}","p2c":{p2c},"p2s":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(p2s)
        ));
        let compact = format!(
            "{hdr}.{}.{}.AA.{}",
            URL_SAFE_NO_PAD.encode(enc_cek),
            URL_SAFE_NO_PAD.encode([0u8; IV_LEN]),
            URL_SAFE_NO_PAD.encode([0u8; TAG_LEN]),
        );
        let err = decrypt_jwe(&compact, "pw").unwrap_err();
        assert!(
            matches!(err, ProviderError::Backend(ref m) if m.contains("unexpected unwrapped CEK length")),
            "{err:?}"
        );
    }

    #[test]
    fn p2c_zero_derives_like_one_iteration() {
        let salt = [1u8; SALT_LEN];
        assert_eq!(*derive_kek("pw", &salt, 0), *derive_kek("pw", &salt, 1));
        assert_ne!(*derive_kek("pw", &salt, 1), *derive_kek("pw", &salt, 2));
    }
}
