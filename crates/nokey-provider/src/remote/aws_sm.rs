//! AWS Secrets Manager behind the unchanged `SecretProvider` trait.
//!
//! Modelled from the public API reference (JSON 1.1 protocol,
//! `X-Amz-Target: secretsmanager.<Action>`), served by wiremock in tests;
//! not captured from a live service. Every request is signed on its own
//! ([`sigv4`](crate::remote::sigv4)), so there is no token to renew and no
//! [`Authenticator`](crate::remote::auth::Authenticator).

use std::collections::BTreeMap;

use async_trait::async_trait;
use reqwest::Method;
use zeroize::Zeroizing;

use crate::error::ProviderError;
use crate::remote::http::{HttpClient, Request};
use crate::remote::naming::{NameScheme, check_path, check_segment};
use crate::remote::sigv4::{AwsCredentials, Signer};
use crate::remote::to_json_zeroizing;
use crate::traits::{ProviderCapabilities, SecretProvider};

/// `BatchGetSecretValue` takes at most 20 ids.
const BATCH: usize = 20;
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";

#[derive(Debug, Clone)]
pub struct AwsSmProvider {
    http: HttpClient,
    /// The `Host` header the HTTP client sends, which the signature covers.
    host: String,
    signer: Signer,
    prefix: String,
}

#[derive(serde::Deserialize)]
struct AwsError {
    #[serde(rename = "__type", default)]
    kind: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SecretValue {
    name: String,
    secret_string: Option<Zeroizing<String>>,
    secret_binary: Option<Zeroizing<String>>,
}

impl AwsSmProvider {
    pub fn new(
        endpoint: &str,
        region: &str,
        prefix: &str,
        credentials: AwsCredentials,
    ) -> Result<Self, ProviderError> {
        check_path("prefix", prefix)?;
        let url = reqwest::Url::parse(endpoint).ok();
        let host = url.as_ref().and_then(|url| {
            let host = url.host_str()?;
            // `port` is `None` for the scheme's own port, which `Host` omits.
            Some(match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            })
        });
        Ok(Self {
            http: HttpClient::new(endpoint, std::time::Duration::from_secs(10))?,
            host: host.ok_or_else(|| ProviderError::Backend("endpoint has no host".into()))?,
            signer: Signer::new(credentials, region, "secretsmanager"),
            prefix: prefix.to_string(),
        })
    }

    /// AWS has no namespaces or folders: both become a name prefix.
    fn secret_id(&self, namespace: Option<&str>, key: &str) -> Result<String, ProviderError> {
        check_segment("secret name", key)?;
        Ok(format!(
            "{}/{key}",
            NameScheme::folder(&self.prefix, namespace)?
        ))
    }

    async fn call(
        &self,
        action: &str,
        body: Zeroizing<Vec<u8>>,
        target: &str,
        carried_secret: bool,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let header = format!("secretsmanager.{action}");
        let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let signed = [
            ("content-type", CONTENT_TYPE),
            ("host", self.host.as_str()),
            ("x-amz-target", header.as_str()),
        ];
        let authorization = self.signer.authorization("POST", &amz_date, &signed, &body);
        let mut request = Request::new(Method::POST, "/")
            .header("x-amz-target", &header)
            .header("content-type", CONTENT_TYPE)
            .header("x-amz-date", &amz_date)
            .header("authorization", &authorization);
        if let Some(token) = self.signer.session_token() {
            request = request.header("x-amz-security-token", token);
        }
        let reply = self.http.send(request.body(body)).await?;
        if reply.status.is_success() {
            return Ok(reply.body);
        }
        let kind = serde_json::from_slice::<AwsError>(&reply.body)
            .map(|e| e.kind)
            .unwrap_or_default();
        let kind = kind.rsplit('#').next().unwrap_or_default().to_string();
        let detail = if carried_secret {
            format!("{action} {target}: {kind}")
        } else {
            format!("{action} {target}: {kind} (HTTP {})", reply.status.as_u16())
        };
        Err(map_aws_error(&kind, reply.status.as_u16(), target, detail))
    }

    fn decode(v: SecretValue) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        match (v.secret_string, v.secret_binary) {
            (Some(s), _) => Ok(Zeroizing::new(s.as_bytes().to_vec())),
            (None, Some(b)) => {
                use base64::Engine as _;
                let mut out = Zeroizing::new(Vec::with_capacity(b.len()));
                base64::engine::general_purpose::STANDARD
                    .decode_vec(b.as_bytes(), &mut out)
                    .map_err(|_| ProviderError::Backend(format!("{}: bad SecretBinary", v.name)))?;
                Ok(out)
            }
            (None, None) => Err(ProviderError::Backend(format!("{}: no value", v.name))),
        }
    }
}

fn map_aws_error(kind: &str, status: u16, target: &str, detail: String) -> ProviderError {
    match kind {
        "ResourceNotFoundException" => ProviderError::NotFound(target.to_string()),
        "AccessDeniedException" => ProviderError::AccessDenied(detail),
        "ExpiredTokenException" | "UnrecognizedClientException" | "InvalidSignatureException" => {
            ProviderError::AuthExpired(detail)
        }
        "ThrottlingException" | "InternalServiceError" | "ServiceUnavailable" => {
            ProviderError::Unavailable(detail)
        }
        // A secret scheduled for deletion, or a create racing a create.
        "InvalidRequestException" | "ResourceExistsException" => ProviderError::Conflict(detail),
        _ if status >= 500 => ProviderError::Unavailable(detail),
        _ => ProviderError::Backend(detail),
    }
}

#[async_trait]
impl SecretProvider for AwsSmProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            backend_name: "aws-secrets-manager",
            supports_write: true,
            supports_delete: true,
            supports_list: true,
            supports_rename_atomic: false,
            is_remote: true,
            supports_namespaces: true,
        }
    }

    async fn get_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
    ) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
        let id = self.secret_id(namespace, key)?;
        let body = to_json_zeroizing(&serde_json::json!({ "SecretId": id }))?;
        let out = self.call("GetSecretValue", body, key, false).await?;
        let v: SecretValue = serde_json::from_slice(&out)
            .map_err(|_| ProviderError::Backend(format!("{key}: malformed response")))?;
        Self::decode(v)
    }

    /// `BatchGetSecretValue` reports missing ids in `Errors` next to the
    /// values it found. nokey fails the whole call on any entry there.
    async fn get_many_raw(
        &self,
        namespace: Option<&str>,
        keys: &[String],
    ) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, ProviderError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct BatchErr {
            secret_id: String,
            error_code: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Batch {
            #[serde(default)]
            secret_values: Vec<SecretValue>,
            #[serde(default)]
            errors: Vec<BatchErr>,
        }
        let mut by_id = BTreeMap::new();
        for key in keys {
            by_id.insert(self.secret_id(namespace, key)?, key.clone());
        }
        let ids: Vec<&String> = by_id.keys().collect();
        let mut out = BTreeMap::new();
        for chunk in ids.chunks(BATCH) {
            let body = to_json_zeroizing(&serde_json::json!({ "SecretIdList": chunk }))?;
            let raw = self
                .call("BatchGetSecretValue", body, "batch", false)
                .await?;
            let batch: Batch = serde_json::from_slice(&raw)
                .map_err(|_| ProviderError::Backend("malformed batch response".into()))?;
            if let Some(e) = batch.errors.first() {
                let key = by_id.get(&e.secret_id).cloned().unwrap_or_default();
                return Err(map_aws_error(
                    &e.error_code,
                    400,
                    &key,
                    format!("BatchGetSecretValue {key}: {}", e.error_code),
                ));
            }
            for v in batch.secret_values {
                let key = by_id
                    .get(&v.name)
                    .cloned()
                    .ok_or_else(|| ProviderError::Backend("batch returned an unasked id".into()))?;
                out.insert(key, Self::decode(v)?);
            }
        }
        if let Some(missing) = keys.iter().find(|k| !out.contains_key(*k)) {
            return Err(ProviderError::NotFound(missing.clone()));
        }
        Ok(out)
    }

    /// `PutSecretValue` only updates; a new name needs `CreateSecret`.
    async fn set_raw(
        &self,
        namespace: Option<&str>,
        key: &str,
        value: &[u8],
        _label: Option<&str>,
    ) -> Result<(), ProviderError> {
        let id = self.secret_id(namespace, key)?;
        let (field, text) = match std::str::from_utf8(value) {
            Ok(s) => ("SecretString", Zeroizing::new(s.to_owned())),
            Err(_) => {
                let (b64, _) = crate::remote::encode_value(value);
                ("SecretBinary", b64)
            }
        };
        let put = |id_field: &str| {
            let mut m = BTreeMap::new();
            m.insert(id_field.to_string(), id.as_str());
            m.insert(field.to_string(), text.as_str());
            to_json_zeroizing(&m)
        };
        match self
            .call("PutSecretValue", put("SecretId")?, key, true)
            .await
        {
            Ok(_) => Ok(()),
            Err(ProviderError::NotFound(_)) => self
                .call("CreateSecret", put("Name")?, key, true)
                .await
                .map(|_| ()),
            Err(e) => Err(e),
        }
    }

    /// Without `ForceDeleteWithoutRecovery` AWS keeps the name reserved for
    /// 7 to 30 days, so a later `set` of the same name would fail. A forced
    /// delete succeeds for a secret that does not exist, so the provider asks
    /// first to keep the `NotFound` contract.
    async fn delete_raw(&self, namespace: Option<&str>, key: &str) -> Result<(), ProviderError> {
        let id = self.secret_id(namespace, key)?;
        let body = to_json_zeroizing(&serde_json::json!({ "SecretId": id }))?;
        self.call("DescribeSecret", body, key, false).await?;
        let body = to_json_zeroizing(
            &serde_json::json!({ "SecretId": id, "ForceDeleteWithoutRecovery": true }),
        )?;
        self.call("DeleteSecret", body, key, false)
            .await
            .map(|_| ())
    }

    async fn list_keys(&self, namespace: Option<&str>) -> Result<Vec<String>, ProviderError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Entry {
            name: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Page {
            #[serde(default)]
            secret_list: Vec<Entry>,
            next_token: Option<String>,
        }
        let folder = format!("{}/", NameScheme::folder(&self.prefix, namespace)?);
        let mut names = Vec::new();
        let mut next: Option<String> = None;
        loop {
            let mut req = serde_json::json!({
                "MaxResults": 100,
                "Filters": [{ "Key": "name", "Values": [folder] }],
            });
            if let Some(t) = &next {
                req["NextToken"] = serde_json::Value::String(t.clone());
            }
            let raw = self
                .call("ListSecrets", to_json_zeroizing(&req)?, &folder, false)
                .await?;
            let page: Page = serde_json::from_slice(&raw)
                .map_err(|_| ProviderError::Backend("malformed ListSecrets response".into()))?;
            // The name filter is a prefix match: drop deeper namespaces.
            names.extend(page.secret_list.into_iter().filter_map(|e| {
                e.name
                    .strip_prefix(&folder)
                    .filter(|rest| check_segment("secret name", rest).is_ok())
                    .map(str::to_owned)
            }));
            match page.next_token {
                Some(t) if Some(&t) != next.as_ref() => next = Some(t),
                _ => break,
            }
        }
        names.sort();
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(endpoint: &str, prefix: &str) -> Result<AwsSmProvider, ProviderError> {
        let secret = |s: &str| Zeroizing::new(s.to_string());
        let credentials = AwsCredentials {
            access_key_id: secret("AKIDEXAMPLE"),
            secret_access_key: secret("fake-secret-access-key"),
            session_token: Some(secret("fake-session-token")),
        };
        AwsSmProvider::new(endpoint, "us-east-1", prefix, credentials)
    }

    /// The signed `Host` is the one the HTTP client derives from the URL.
    #[test]
    fn host_header_drops_only_the_default_port() {
        for (endpoint, host) in [
            (
                "https://secretsmanager.us-east-1.amazonaws.com",
                "secretsmanager.us-east-1.amazonaws.com",
            ),
            ("https://sm.example.com:443", "sm.example.com"),
            ("https://sm.example.com:8443", "sm.example.com:8443"),
            ("http://127.0.0.1:4566", "127.0.0.1:4566"),
            ("http://[::1]:4566", "[::1]:4566"),
        ] {
            assert_eq!(provider(endpoint, "nokey").unwrap().host, host);
        }
    }

    #[test]
    fn debug_shows_no_credential() {
        let shown = format!("{:?}", provider("http://127.0.0.1:1", "nokey").unwrap());
        assert!(!shown.contains("fake-"), "{shown}");
    }

    fn kind(e: &ProviderError) -> &'static str {
        match e {
            ProviderError::NotFound(_) => "NotFound",
            ProviderError::AccessDenied(_) => "AccessDenied",
            ProviderError::AuthExpired(_) => "AuthExpired",
            ProviderError::Unavailable(_) => "Unavailable",
            ProviderError::Conflict(_) => "Conflict",
            ProviderError::Backend(_) => "Backend",
            _ => "Other",
        }
    }

    #[test]
    fn aws_error_kinds_map_onto_the_taxonomy() {
        for (aws, status, want) in [
            ("ResourceNotFoundException", 400, "NotFound"),
            ("AccessDeniedException", 400, "AccessDenied"),
            ("ExpiredTokenException", 400, "AuthExpired"),
            ("UnrecognizedClientException", 400, "AuthExpired"),
            ("InvalidSignatureException", 400, "AuthExpired"),
            ("ThrottlingException", 400, "Unavailable"),
            ("InternalServiceError", 500, "Unavailable"),
            ("ServiceUnavailable", 503, "Unavailable"),
            ("InvalidRequestException", 400, "Conflict"),
            ("ResourceExistsException", 400, "Conflict"),
            ("SomethingNew", 502, "Unavailable"),
            ("", 500, "Unavailable"),
            ("SomethingNew", 400, "Backend"),
            ("", 499, "Backend"),
        ] {
            let e = map_aws_error(aws, status, "API_KEY", "detail".into());
            assert_eq!(kind(&e), want, "{aws} {status}");
        }
    }

    /// `NotFound` carries the nokey name, every other kind the detail.
    #[test]
    fn not_found_names_the_target_others_keep_detail() {
        let e = map_aws_error("ResourceNotFoundException", 400, "API_KEY", "d".into());
        assert!(matches!(e, ProviderError::NotFound(ref t) if t == "API_KEY"));
        let e = map_aws_error("AccessDeniedException", 400, "API_KEY", "d".into());
        assert!(matches!(e, ProviderError::AccessDenied(ref t) if t == "d"));
    }

    fn value(s: Option<&str>, b: Option<&str>) -> SecretValue {
        SecretValue {
            name: "nokey/API_KEY".into(),
            secret_string: s.map(|s| Zeroizing::new(s.to_string())),
            secret_binary: b.map(|s| Zeroizing::new(s.to_string())),
        }
    }

    #[test]
    fn decode_prefers_secret_string_then_binary() {
        assert_eq!(
            AwsSmProvider::decode(value(Some("text"), Some("AA==")))
                .unwrap()
                .as_slice(),
            b"text"
        );
        assert_eq!(
            AwsSmProvider::decode(value(None, Some("AP+A")))
                .unwrap()
                .as_slice(),
            [0x00, 0xff, 0x80]
        );
    }

    #[test]
    fn decode_rejects_bad_binary_and_empty_values() {
        let err = AwsSmProvider::decode(value(None, Some("s3cr3t*!"))).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("nokey/API_KEY: bad SecretBinary"), "{msg}");
        assert!(!msg.contains("s3cr3t"), "{msg}");

        let err = AwsSmProvider::decode(value(None, None)).unwrap_err();
        assert_eq!(err.to_string(), "nokey/API_KEY: no value");
    }

    #[test]
    fn secret_ids_join_prefix_namespace_and_name() {
        let p = provider("http://127.0.0.1:1", "team/nokey").unwrap();
        assert_eq!(p.secret_id(None, "API_KEY").unwrap(), "team/nokey/API_KEY");
        assert_eq!(
            p.secret_id(Some(""), "API_KEY").unwrap(),
            "team/nokey/API_KEY"
        );
        assert_eq!(
            p.secret_id(Some("prod"), "API_KEY").unwrap(),
            "team/nokey/prod/API_KEY"
        );
        for (ns, key) in [(None, "../x"), (None, "a/b"), (Some("a/b"), "K")] {
            assert!(
                matches!(p.secret_id(ns, key), Err(ProviderError::InvalidKey(_))),
                "{ns:?} {key}"
            );
        }
        assert!(matches!(
            provider("http://127.0.0.1:1", "a/../b"),
            Err(ProviderError::InvalidKey(_))
        ));
    }

    #[test]
    fn capabilities_report_a_remote_namespaced_backend() {
        let c = provider("http://127.0.0.1:1", "nokey")
            .unwrap()
            .capabilities();
        assert_eq!(c.backend_name, "aws-secrets-manager");
        assert!(c.is_remote && c.supports_namespaces && !c.supports_rename_atomic);
    }
}
