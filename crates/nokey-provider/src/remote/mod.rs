//! Remote secret providers (design: `docs/design/remote-providers.md`).
//!
//! A remote provider only ever serves user secrets through
//! [`SecretProvider`](crate::traits::SecretProvider). Trust anchors stay in
//! the local [`LocalTrustStore`](crate::traits::LocalTrustStore), which also
//! holds the remote credential ("secret zero").

pub mod auth;
#[cfg(feature = "remote-aws-sm")]
pub mod aws_sm;
pub mod http;
pub mod naming;
#[cfg(feature = "remote-aws-sm")]
pub mod sigv4;
#[cfg(feature = "remote-vault")]
pub mod vault;

use async_trait::async_trait;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use zeroize::Zeroizing;

use crate::error::ProviderError;

/// Versioned reads and check-and-set writes. Only backends that keep
/// versions implement it; callers find it through
/// [`SecretProvider::versioned`](crate::traits::SecretProvider::versioned).
#[async_trait]
pub trait VersionedSecrets: Send + Sync {
    /// Reads one historical version. A deleted or destroyed version is
    /// `NotFound`.
    async fn get_version(
        &self,
        namespace: Option<&str>,
        key: &str,
        version: u64,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError>;

    /// Writes only if the current version is `expected` (`0`: the secret
    /// must not exist). Returns the new version, or `Conflict`.
    async fn set_cas(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        expected: u64,
    ) -> Result<u64, ProviderError>;
}

/// Field naming how a value was encoded. Absent means UTF-8 text.
pub const ENCODING_FIELD: &str = "value_encoding";

/// A JSON field value that is either a string (kept in a zeroizing buffer)
/// or something else. Its `Deserialize` never copies a non-string value into
/// an error message, which serde's typed errors would do
/// (`invalid type: integer 1234`).
pub struct FieldValue(pub Option<Zeroizing<String>>);

impl<'de> serde::Deserialize<'de> for FieldValue {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FieldValue;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<FieldValue, E> {
                Ok(FieldValue(Some(Zeroizing::new(v.to_owned()))))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<FieldValue, E> {
                Ok(FieldValue(Some(Zeroizing::new(v))))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<FieldValue, E> {
                Ok(FieldValue(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<FieldValue, E> {
                Ok(FieldValue(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<FieldValue, E> {
                Ok(FieldValue(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<FieldValue, E> {
                Ok(FieldValue(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<FieldValue, E> {
                Ok(FieldValue(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<FieldValue, A::Error> {
                while a.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FieldValue(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<FieldValue, A::Error> {
                while a.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FieldValue(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// Turns the fields of one stored object into the secret bytes for `field`.
/// Fails closed: a missing field, a non-string field or an unknown encoding
/// is an error, never an empty value. Errors name the secret, never a value.
pub fn decode_field(
    fields: &std::collections::BTreeMap<String, FieldValue>,
    field: &str,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let value = match fields.get(field) {
        Some(FieldValue(Some(v))) => v,
        Some(FieldValue(None)) => {
            return Err(ProviderError::Backend(format!(
                "{name}: field {field:?} is not a string"
            )));
        }
        None => {
            return Err(ProviderError::Backend(format!(
                "{name}: stored object has no field {field:?}"
            )));
        }
    };
    let encoding = match fields.get(ENCODING_FIELD) {
        None => None,
        Some(FieldValue(Some(e))) => Some(e.as_str()),
        Some(FieldValue(None)) => Some("<non-string>"),
    };
    match encoding {
        None => Ok(Zeroizing::new(value.as_bytes().to_vec())),
        Some("base64") => {
            use base64::Engine as _;
            let mut out = Zeroizing::new(Vec::with_capacity(value.len()));
            base64::engine::general_purpose::STANDARD
                .decode_vec(value.as_bytes(), &mut out)
                .map_err(|_| ProviderError::Backend(format!("{name}: invalid base64 value")))?;
            Ok(out)
        }
        Some(other) => Err(ProviderError::Unsupported(format!(
            "{name}: unknown {ENCODING_FIELD} {other:?}"
        ))),
    }
}

/// The value as a JSON string plus its encoding: UTF-8 values are stored as
/// text so other tools read them; anything else is base64 with a marker.
#[must_use]
pub fn encode_value(value: &[u8]) -> (Zeroizing<String>, Option<&'static str>) {
    match std::str::from_utf8(value) {
        Ok(s) => (Zeroizing::new(s.to_owned()), None),
        Err(_) => {
            use base64::Engine as _;
            let mut s = Zeroizing::new(String::with_capacity(value.len().div_ceil(3) * 4));
            base64::engine::general_purpose::STANDARD.encode_string(value, &mut s);
            (s, Some("base64"))
        }
    }
}

/// Serializes `body` into a zeroizing buffer that never reallocates.
///
/// A first pass counts the encoded length without storing a byte, so the
/// buffer is allocated once at its final size. A reallocation would free the
/// old buffer, which holds the secret, without wiping it.
pub fn to_json_zeroizing<T: serde::Serialize>(
    body: &T,
) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let encoding = |_: serde_json::Error| ProviderError::Backend("encoding request body".into());
    let mut len = Count(0);
    serde_json::to_writer(&mut len, body).map_err(encoding)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(len.0));
    let cap = buf.capacity();
    serde_json::to_writer(&mut *buf, body).map_err(encoding)?;
    debug_assert_eq!(cap, buf.capacity(), "request buffer reallocated");
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn non_string_values_never_reach_errors() {
        let body = br#"{"value": 987654321, "other": {"nested": "s3cr3t-nested"}}"#;
        let fields: BTreeMap<String, FieldValue> = serde_json::from_slice(body).unwrap();
        let err = decode_field(&fields, "value", "API_KEY").unwrap_err();
        let shown = format!("{err} {err:?}");
        assert!(!shown.contains("987654321"), "{shown}");
        let err = decode_field(&fields, "other", "API_KEY").unwrap_err();
        assert!(!format!("{err} {err:?}").contains("s3cr3t"));
    }

    #[test]
    fn binary_values_round_trip_through_base64_marker() {
        let raw = [0u8, 0xff, 0x80, b'a'];
        let (text, enc) = encode_value(&raw);
        assert_eq!(enc, Some("base64"));
        let mut fields = BTreeMap::new();
        fields.insert("value".to_string(), FieldValue(Some(text)));
        fields.insert(
            ENCODING_FIELD.to_string(),
            FieldValue(Some(Zeroizing::new("base64".into()))),
        );
        assert_eq!(decode_field(&fields, "value", "K").unwrap().as_slice(), raw);
    }

    fn parse(body: &str) -> BTreeMap<String, FieldValue> {
        serde_json::from_str(body).unwrap()
    }

    /// Every JSON type other than a string parses (so one odd field never
    /// fails the whole object) and is marked as "not a string".
    #[test]
    fn field_value_accepts_every_json_type() {
        let fields = parse(
            r#"{"s": "text", "esc": "a\nb", "t": true, "neg": -7, "pos": 7,
                "f": 1.5, "null": null, "arr": [1, "x", [2]], "obj": {"k": "v"}}"#,
        );
        assert_eq!(fields["s"].0.as_deref().map(String::as_str), Some("text"));
        // An escaped string reaches `visit_string`, not `visit_str`.
        assert_eq!(fields["esc"].0.as_deref().map(String::as_str), Some("a\nb"));
        for k in ["t", "neg", "pos", "f", "null", "arr", "obj"] {
            assert!(fields[k].0.is_none(), "{k} should not be a string");
        }
        // Owned string input goes through `visit_string` as well.
        let owned: FieldValue = serde_json::from_value(serde_json::json!("owned")).unwrap();
        assert_eq!(owned.0.as_deref().map(String::as_str), Some("owned"));
    }

    /// A type JSON never produces (bytes) is rejected with the visitor's
    /// `expecting` text, which names no value.
    #[test]
    fn field_value_rejects_bytes_without_echoing_them() {
        use serde::de::value::{BytesDeserializer, Error};
        let Err(err) = <FieldValue as serde::Deserialize>::deserialize(
            BytesDeserializer::<Error>::new(b"s3cr3t"),
        ) else {
            panic!("bytes parsed as a field value");
        };
        let msg = err.to_string();
        assert!(msg.contains("any JSON value"), "{msg}");
        assert!(!msg.contains("s3cr3t"), "{msg}");
    }

    #[test]
    fn missing_field_is_an_error_not_an_empty_value() {
        let fields = parse(r#"{"other": "x"}"#);
        let err = decode_field(&fields, "value", "API_KEY").unwrap_err();
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("API_KEY") && msg.contains("no field"), "{msg}");
    }

    #[test]
    fn absent_encoding_means_utf8_text() {
        let fields = parse(r#"{"value": "aGk="}"#);
        assert_eq!(
            decode_field(&fields, "value", "K").unwrap().as_slice(),
            b"aGk="
        );
    }

    #[test]
    fn unknown_or_non_string_encoding_fails_closed() {
        let fields = parse(r#"{"value": "aGk=", "value_encoding": "rot13"}"#);
        let err = decode_field(&fields, "value", "K").unwrap_err();
        assert!(matches!(err, ProviderError::Unsupported(_)), "{err:?}");
        assert!(err.to_string().contains("\"rot13\""), "{err}");

        let fields = parse(r#"{"value": "aGk=", "value_encoding": 64}"#);
        let err = decode_field(&fields, "value", "K").unwrap_err();
        assert!(matches!(err, ProviderError::Unsupported(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("<non-string>") && !msg.contains("64"), "{msg}");
    }

    #[test]
    fn invalid_base64_is_a_backend_error_without_the_value() {
        let fields = parse(r#"{"value": "not*base64!", "value_encoding": "base64"}"#);
        let err = decode_field(&fields, "value", "API_KEY").unwrap_err();
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        let msg = err.to_string();
        assert!(
            msg.contains("API_KEY") && msg.contains("invalid base64"),
            "{msg}"
        );
        assert!(!msg.contains("not*base64"), "{msg}");
    }

    #[test]
    fn utf8_values_are_stored_as_plain_text() {
        let (text, enc) = encode_value("héllo".as_bytes());
        assert_eq!(enc, None);
        assert_eq!(text.as_str(), "héllo");
        let (text, enc) = encode_value(b"");
        assert_eq!((text.as_str(), enc), ("", None));
    }

    #[test]
    fn base64_output_is_standard_padded() {
        let (text, enc) = encode_value(&[0xff]);
        assert_eq!((text.as_str(), enc), ("/w==", Some("base64")));
        let (text, _) = encode_value(&[0xfb, 0xff, 0xfe]);
        assert_eq!(text.as_str(), "+//+");
    }

    #[test]
    fn to_json_zeroizing_writes_compact_json() {
        let body = serde_json::json!({ "k": "v\u{1}" });
        let out = to_json_zeroizing(&body).unwrap();
        assert_eq!(out.as_slice(), br#"{"k":"v\u0001"}"#);
    }

    /// The worst JSON escape (`\u0001` per byte) still fits in one allocation.
    #[test]
    fn to_json_zeroizing_sizes_worst_case_escapes_exactly() {
        let secret = "\u{1}".repeat(4096);
        let body = serde_json::json!({ "value": secret });
        let out = to_json_zeroizing(&body).unwrap();
        assert_eq!(out.capacity(), out.len());
        assert_eq!(out.len(), 4096 * 6 + r#"{"value":""}"#.len());
    }

    #[test]
    fn to_json_zeroizing_maps_serialize_errors() {
        struct Fails;
        impl serde::Serialize for Fails {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("s3cr3t in serializer error"))
            }
        }
        let err = to_json_zeroizing(&Fails).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        assert_eq!(err.to_string(), "encoding request body");
    }
}
