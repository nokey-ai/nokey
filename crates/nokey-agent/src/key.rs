//! The key an agent signs with. It is made in the sandbox and stays there.

use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use nokey_core::agent::KeyAlg;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ED25519, EcdsaKeyPair,
    Ed25519KeyPair, KeyPair as _, UnparsedPublicKey,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use rustls_pki_types::pem::PemObject as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::AgentError;

enum Pair {
    ES256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

pub struct AgentKey {
    pair: Pair,
    rng: SystemRandom,
}

impl AgentKey {
    /// Makes a key and writes it to `path`, which must not exist.
    pub fn generate(alg: KeyAlg, path: &Path) -> Result<Self, AgentError> {
        let rng = SystemRandom::new();
        let failed = |_| AgentError::msg("failed to generate a key");
        let der = match alg {
            KeyAlg::ES256 => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng),
            KeyAlg::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng),
        }
        .map_err(failed)?;
        let key = Self::from_pkcs8(der.as_ref())?;

        let body = Zeroizing::new(STANDARD.encode(der.as_ref()));
        let mut pem = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
        for line in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(AgentError::io(format!("create {}", path.display())))?;
        file.write_all(pem.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(AgentError::io(format!("write {}", path.display())))?;
        Ok(key)
    }

    /// Reads a PKCS#8 PEM file that only its owner can read.
    pub fn load(path: &Path) -> Result<Self, AgentError> {
        let context = format!("read the agent's key {}", path.display());
        let meta = std::fs::metadata(path).map_err(AgentError::io(context.clone()))?;
        if meta.mode() & 0o077 != 0 {
            return Err(AgentError::msg(format!(
                "{} can be read by other accounts; run: chmod 600 {}",
                path.display(),
                path.display()
            )));
        }
        let pem = Zeroizing::new(std::fs::read(path).map_err(AgentError::io(context))?);
        let der = PrivatePkcs8KeyDer::from_pem_slice(&pem)
            .map_err(|_| AgentError::msg(format!("{} is not a private key", path.display())))?;
        Self::from_pkcs8(der.secret_pkcs8_der())
    }

    fn from_pkcs8(der: &[u8]) -> Result<Self, AgentError> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)
            .map(Pair::ES256)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(der).map(Pair::Ed25519))
            .map_err(|_| AgentError::msg("the agent's key must be a P-256 or Ed25519 key"))?;
        Ok(Self { pair, rng })
    }

    #[must_use]
    pub fn alg(&self) -> KeyAlg {
        match self.pair {
            Pair::ES256(_) => KeyAlg::ES256,
            Pair::Ed25519(_) => KeyAlg::Ed25519,
        }
    }

    #[must_use]
    pub fn public(&self) -> &[u8] {
        match &self.pair {
            Pair::ES256(pair) => pair.public_key().as_ref(),
            Pair::Ed25519(pair) => pair.public_key().as_ref(),
        }
    }

    /// The RFC 7638 thumbprint a person enrols the agent with.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        thumbprint(self.alg(), self.public()).expect("own public key is well formed")
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, AgentError> {
        match &self.pair {
            Pair::ES256(pair) => pair
                .sign(&self.rng, msg)
                .map(|sig| sig.as_ref().to_vec())
                .map_err(|_| AgentError::msg("failed to sign")),
            Pair::Ed25519(pair) => Ok(pair.sign(msg).as_ref().to_vec()),
        }
    }
}

/// Returns the RFC 7638 thumbprint of a raw public key, or `None` if it does
/// not have the form `alg` needs.
pub(crate) fn thumbprint(alg: KeyAlg, public: &[u8]) -> Option<String> {
    let b64 = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let jwk = match (alg, public) {
        (KeyAlg::ES256, [0x04, point @ ..]) if point.len() == 64 => format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            b64(&point[..32]),
            b64(&point[32..])
        ),
        (KeyAlg::Ed25519, key) if key.len() == 32 => {
            format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64(key))
        }
        _ => return None,
    };
    Some(b64(&Sha256::digest(jwk.as_bytes())))
}

pub(crate) fn verify(alg: KeyAlg, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        KeyAlg::ES256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public).verify(msg, sig),
        KeyAlg::Ed25519 => UnparsedPublicKey::new(&ED25519, public).verify(msg, sig),
    }
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprint_matches_rfc_8037() {
        let public = URL_SAFE_NO_PAD
            .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
            .unwrap();
        assert_eq!(
            thumbprint(KeyAlg::Ed25519, &public).unwrap(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
        assert_eq!(thumbprint(KeyAlg::ES256, &public), None);
    }

    #[test]
    fn keys_survive_a_round_trip_and_verify() {
        let dir = tempfile::tempdir().unwrap();
        for alg in [KeyAlg::ES256, KeyAlg::Ed25519] {
            let path = dir.path().join(alg.as_str());
            let made = AgentKey::generate(alg, &path).unwrap();
            assert!(AgentKey::generate(alg, &path).is_err(), "overwrote a key");
            let key = AgentKey::load(&path).unwrap();
            assert_eq!(key.alg(), alg);
            assert_eq!(key.thumbprint(), made.thumbprint());
            let sig = key.sign(b"hello").unwrap();
            assert!(verify(alg, made.public(), b"hello", &sig));
            assert!(!verify(alg, made.public(), b"hullo", &sig));
        }
    }

    #[test]
    fn refuses_a_key_others_can_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        AgentKey::generate(KeyAlg::ES256, &path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = AgentKey::load(&path).err().unwrap().to_string();
        assert!(err.contains("chmod 600"), "{err}");
    }
}
