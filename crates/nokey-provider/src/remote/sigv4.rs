//! AWS Signature Version 4, for the one request shape nokey sends: the path
//! `/`, no query string, and every header given signed.
//!
//! Nothing here returns an error or implements `Display`, so the secret key,
//! the session token and the text that gets signed cannot reach a message.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// An AWS access key. Temporary keys come with a session token.
#[derive(Clone)]
pub struct AwsCredentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// Signs requests to one service in one region with one access key.
#[derive(Clone)]
pub struct Signer {
    credentials: AwsCredentials,
    region: String,
    service: &'static str,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("region", &self.region)
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}

impl Signer {
    #[must_use]
    pub fn new(credentials: AwsCredentials, region: &str, service: &'static str) -> Self {
        Self {
            credentials,
            region: region.to_string(),
            service,
        }
    }

    /// The token to send as `x-amz-security-token`, for a temporary key.
    #[must_use]
    pub fn session_token(&self) -> Option<&str> {
        self.credentials.session_token.as_ref().map(|t| t.as_str())
    }

    /// The `Authorization` value for `method /` at `amz_date`
    /// (`20150830T123600Z`).
    ///
    /// `headers` must be sent as given and include `host`. The signature also
    /// covers `x-amz-date: amz_date` and, with a session token,
    /// `x-amz-security-token`: the caller sends those two as well.
    #[must_use]
    pub fn authorization(
        &self,
        method: &str,
        amz_date: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> String {
        let mut signed: Vec<(String, &str)> = headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), *value))
            .collect();
        signed.push(("x-amz-date".to_string(), amz_date));
        if let Some(token) = self.session_token() {
            signed.push(("x-amz-security-token".to_string(), token));
        }
        signed.sort();
        let names: Vec<&str> = signed.iter().map(|(name, _)| name.as_str()).collect();
        let names = names.join(";");

        // Holds the session token.
        let mut request = Zeroizing::new(format!("{method}\n/\n\n"));
        for (name, value) in &signed {
            request.push_str(name);
            request.push(':');
            // Outer spaces go, inner runs of spaces become one.
            for (i, word) in value.split_ascii_whitespace().enumerate() {
                if i > 0 {
                    request.push(' ');
                }
                request.push_str(word);
            }
            request.push('\n');
        }
        request.push_str(&format!("\n{names}\n{}", hex(&Sha256::digest(body))));

        let date = amz_date.get(..8).unwrap_or(amz_date);
        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex(&Sha256::digest(request.as_bytes()))
        );

        let secret = Zeroizing::new(format!("AWS4{}", *self.credentials.secret_access_key));
        let mut key = hmac(secret.as_bytes(), date.as_bytes());
        for part in [self.region.as_str(), self.service, "aws4_request"] {
            key = hmac(&*key, part.as_bytes());
        }
        let signature = hex(&*hmac(&*key, to_sign.as_bytes()));
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
            *self.credentials.access_key_id
        )
    }
}

fn hmac(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 takes a key of any length");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";

    fn signer(session_token: Option<&str>) -> Signer {
        let secret = |s: &str| Zeroizing::new(s.to_string());
        Signer::new(
            AwsCredentials {
                access_key_id: secret("AKIDEXAMPLE"),
                secret_access_key: secret("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
                session_token: session_token.map(secret),
            },
            "us-east-1",
            "service",
        )
    }

    /// Cases of AWS's published Signature Version 4 test suite
    /// (`aws-sig-v4-test-suite`), each named after its directory there: the
    /// request as its `.req` file gives it, the result as its `.authz` file.
    #[test]
    fn matches_the_aws_test_suite() {
        const HOST: (&str, &str) = ("Host", "example.amazonaws.com");
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a [(&'a str, &'a str)],
            &'a str,
            Option<&'a str>,
            &'a str,
            &'a str,
        );
        let cases: [Case; 7] = [
            (
                "get-vanilla",
                "GET",
                &[HOST],
                "",
                None,
                "host;x-amz-date",
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "post-vanilla",
                "POST",
                &[HOST],
                "",
                None,
                "host;x-amz-date",
                "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b",
            ),
            (
                "get-header-value-trim",
                "GET",
                &[
                    HOST,
                    ("My-Header1", " value1"),
                    ("My-Header2", " \"a   b   c\""),
                ],
                "",
                None,
                "host;my-header1;my-header2;x-amz-date",
                "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736",
            ),
            (
                "post-header-key-sort",
                "POST",
                &[("My-Header1", "value1"), HOST],
                "",
                None,
                "host;my-header1;x-amz-date",
                "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c",
            ),
            (
                "post-header-value-case",
                "POST",
                &[HOST, ("My-Header1", "VALUE1")],
                "",
                None,
                "host;my-header1;x-amz-date",
                "cdbc9802e29d2942e5e10b5bccfdd67c5f22c7c4e8ae67b53629efa58b974b7d",
            ),
            (
                "post-x-www-form-urlencoded",
                "POST",
                &[("Content-Type", "application/x-www-form-urlencoded"), HOST],
                "Param1=value1",
                None,
                "content-type;host;x-amz-date",
                "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a",
            ),
            (
                "post-sts-header-before",
                "POST",
                &[HOST],
                "",
                Some(TOKEN),
                "host;x-amz-date;x-amz-security-token",
                "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead",
            ),
        ];
        for (name, method, headers, body, token, signed, signature) in cases {
            let got =
                signer(token).authorization(method, "20150830T123600Z", headers, body.as_bytes());
            assert_eq!(
                got,
                format!(
                    "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders={signed}, Signature={signature}"
                ),
                "{name}"
            );
        }
    }

    /// The region, the service and the day are part of the signing key.
    #[test]
    fn scope_changes_the_signature() {
        let headers = [("host", "example.amazonaws.com")];
        let base = signer(None).authorization("POST", "20150830T123600Z", &headers, b"");
        let mut other = signer(None);
        other.region = "eu-west-1".to_string();
        assert_ne!(
            other.authorization("POST", "20150830T123600Z", &headers, b""),
            base
        );
        other = signer(None);
        other.service = "secretsmanager";
        assert_ne!(
            other.authorization("POST", "20150830T123600Z", &headers, b""),
            base
        );
        assert_ne!(
            signer(None).authorization("POST", "20150831T123600Z", &headers, b""),
            base
        );
        assert_ne!(
            signer(None).authorization("POST", "20150830T123600Z", &headers, b"x"),
            base
        );
    }

    #[test]
    fn debug_and_the_header_show_no_secret() {
        let signer = signer(Some(TOKEN));
        let shown = format!(
            "{signer:?} {}",
            signer.authorization("POST", "20150830T123600Z", &[], b"")
        );
        for secret in ["wJalrXUtnFEMI", "AQoDYXdzEPT"] {
            assert!(!shown.contains(secret), "a secret is shown");
        }
        assert!(shown.contains("us-east-1"), "the region is not shown");
    }
}
