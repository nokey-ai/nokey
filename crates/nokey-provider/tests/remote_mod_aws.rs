//! AWS Secrets Manager provider against scripted wiremock replies: error
//! mapping, value encoding on the wire, batching, pagination and malformed
//! responses.
#![cfg(feature = "remote-aws-sm")]

mod support;

use std::sync::{Arc, Mutex};

use nokey_provider::error::ProviderError;
use nokey_provider::remote::aws_sm::AwsSmProvider;
use nokey_provider::traits::SecretProvider;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn provider(endpoint: &str, prefix: &str, session_token: Option<&str>) -> AwsSmProvider {
    let credentials = support::aws_credentials(session_token);
    AwsSmProvider::new(endpoint, support::AWS_REGION, prefix, credentials).unwrap()
}

type Reply = dyn Fn(&str, &Value) -> ResponseTemplate + Send + Sync;

/// Answers every action from `f` and records `(action, body)`.
#[derive(Clone)]
struct Script {
    f: Arc<Reply>,
    log: Arc<Mutex<Vec<(String, Value)>>>,
    /// Every `content-type` value of each request.
    types: Arc<Mutex<Vec<Vec<String>>>>,
}

impl Respond for Script {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let action = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("secretsmanager."))
            .unwrap_or("")
            .to_string();
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let types: Vec<String> = req
            .headers
            .get_all("content-type")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        self.types.lock().unwrap().push(types);
        let reply = (self.f)(&action, &body);
        self.log.lock().unwrap().push((action, body));
        reply
    }
}

async fn scripted(
    f: impl Fn(&str, &Value) -> ResponseTemplate + Send + Sync + 'static,
) -> (MockServer, AwsSmProvider, Arc<Mutex<Vec<(String, Value)>>>) {
    let server = MockServer::start().await;
    let script = Script {
        f: Arc::new(f),
        log: Arc::default(),
        types: Arc::default(),
    };
    let log = script.log.clone();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(script)
        .mount(&server)
        .await;
    let p = provider(&server.uri(), "nokey", None);
    (server, p, log)
}

fn aws_err(status: u16, kind: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"__type": kind, "message": "s3cr3t-echo"}))
}

fn actions(log: &Mutex<Vec<(String, Value)>>) -> Vec<String> {
    log.lock().unwrap().iter().map(|(a, _)| a.clone()).collect()
}

/// The JSON 1.1 `__type` may carry a namespace (`ns#Kind`); only the part
/// after `#` decides the error.
#[tokio::test]
async fn namespaced_error_types_map_by_their_last_segment() {
    for (kind, status, check) in [
        (
            "com.amazonaws.secretsmanager#AccessDeniedException",
            400,
            (|e: &ProviderError| matches!(e, ProviderError::AccessDenied(_)))
                as fn(&ProviderError) -> bool,
        ),
        ("ExpiredTokenException", 400, |e| {
            matches!(e, ProviderError::AuthExpired(_))
        }),
        ("ThrottlingException", 400, |e| {
            matches!(e, ProviderError::Unavailable(_))
        }),
        ("aws#InvalidRequestException", 400, |e| {
            matches!(e, ProviderError::Conflict(_))
        }),
        ("Unmapped", 400, |e| matches!(e, ProviderError::Backend(_))),
        ("Unmapped", 503, |e| {
            matches!(e, ProviderError::Unavailable(_))
        }),
    ] {
        let (_s, p, _) = scripted(move |_, _| aws_err(status, kind)).await;
        let err = p.get_raw(None, "API_KEY").await.unwrap_err();
        assert!(check(&err), "{kind} {status}: {err:?}");
        let msg = err.to_string();
        assert!(!msg.contains('#'), "{msg}");
        assert!(!msg.contains("s3cr3t"), "server message leaked: {msg}");
    }
}

/// A read's error names the action, the key, the kind and the status.
#[tokio::test]
async fn read_errors_carry_action_key_kind_and_status() {
    let (_s, p, _) = scripted(|_, _| aws_err(400, "AccessDeniedException")).await;
    let err = p.get_raw(None, "API_KEY").await.unwrap_err();
    assert_eq!(
        err.to_string(),
        "access denied: GetSecretValue API_KEY: AccessDeniedException (HTTP 400)"
    );
}

/// A write carries the secret: its error leaves the status out, and never
/// echoes the server's message.
#[tokio::test]
async fn write_errors_omit_status_and_server_message() {
    let (_s, p, log) = scripted(|_, _| aws_err(400, "AccessDeniedException")).await;
    let err = p
        .set_raw(None, "API_KEY", b"hunter2", None)
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "access denied: PutSecretValue API_KEY: AccessDeniedException"
    );
    // A non-NotFound failure is final: no CreateSecret fallback.
    assert_eq!(actions(&log), ["PutSecretValue"]);
}

/// An error body that is not JSON still maps by status.
#[tokio::test]
async fn non_json_error_bodies_map_by_status() {
    let (_s, p, _) = scripted(|_, _| ResponseTemplate::new(502).set_body_string("<html>")).await;
    let err = p.list_keys(None).await.unwrap_err();
    assert!(matches!(err, ProviderError::Unavailable(_)), "{err:?}");
    assert!(err.to_string().contains("HTTP 502"), "{err}");

    let (_s, p, _) = scripted(|_, _| ResponseTemplate::new(418)).await;
    let err = p.delete_raw(None, "API_KEY").await.unwrap_err();
    assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
}

#[tokio::test]
async fn binary_values_travel_as_secret_binary() {
    let (_s, p, log) = scripted(|a, b| match a {
        "PutSecretValue" => ResponseTemplate::new(200).set_body_json(json!({})),
        "GetSecretValue" => ResponseTemplate::new(200)
            .set_body_json(json!({"Name": b["SecretId"], "SecretBinary": "AP+A"})),
        _ => aws_err(400, "InvalidAction"),
    })
    .await;
    p.set_raw(Some("prod"), "BLOB", &[0x00, 0xff, 0x80], None)
        .await
        .unwrap();
    let got = p.get_raw(Some("prod"), "BLOB").await.unwrap();
    assert_eq!(got.as_slice(), [0x00, 0xff, 0x80]);
    let log = log.lock().unwrap();
    assert_eq!(
        log[0].1,
        json!({"SecretId": "nokey/prod/BLOB", "SecretBinary": "AP+A"})
    );
    assert_eq!(log[1].1, json!({"SecretId": "nokey/prod/BLOB"}));
}

/// `PutSecretValue` on a missing name falls back to `CreateSecret`, which
/// takes `Name` instead of `SecretId`.
#[tokio::test]
async fn set_creates_a_missing_secret_with_name_field() {
    let (_s, p, log) = scripted(|a, _| match a {
        "PutSecretValue" => aws_err(400, "ResourceNotFoundException"),
        "CreateSecret" => ResponseTemplate::new(200).set_body_json(json!({})),
        _ => aws_err(400, "InvalidAction"),
    })
    .await;
    p.set_raw(None, "API_KEY", b"v", None).await.unwrap();
    let log = log.lock().unwrap();
    assert_eq!(
        log[0].1,
        json!({"SecretId": "nokey/API_KEY", "SecretString": "v"})
    );
    assert_eq!(log[1].0, "CreateSecret");
    assert_eq!(
        log[1].1,
        json!({"Name": "nokey/API_KEY", "SecretString": "v"})
    );
}

/// A create racing another create is a `Conflict`.
#[tokio::test]
async fn racing_create_is_a_conflict() {
    let (_s, p, _) = scripted(|a, _| match a {
        "PutSecretValue" => aws_err(400, "ResourceNotFoundException"),
        _ => aws_err(400, "ResourceExistsException"),
    })
    .await;
    let err = p.set_raw(None, "API_KEY", b"v", None).await.unwrap_err();
    assert!(matches!(err, ProviderError::Conflict(_)), "{err:?}");
}

#[tokio::test]
async fn delete_forces_deletion_without_recovery() {
    let (_s, p, log) = scripted(|_, _| ResponseTemplate::new(200).set_body_json(json!({}))).await;
    p.delete_raw(None, "API_KEY").await.unwrap();
    assert_eq!(
        *log.lock().unwrap(),
        [
            (
                "DescribeSecret".to_string(),
                json!({"SecretId": "nokey/API_KEY"})
            ),
            (
                "DeleteSecret".to_string(),
                json!({"SecretId": "nokey/API_KEY", "ForceDeleteWithoutRecovery": true})
            ),
        ]
    );
}

#[tokio::test]
async fn malformed_success_bodies_are_backend_errors() {
    let (_s, p, _) = scripted(|_, _| ResponseTemplate::new(200).set_body_string("not json")).await;
    let err = p.get_raw(None, "API_KEY").await.unwrap_err();
    assert_eq!(err.to_string(), "API_KEY: malformed response");
    let err = p
        .get_many_raw(None, &["API_KEY".to_string()])
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "malformed batch response");
    let err = p.list_keys(None).await.unwrap_err();
    assert_eq!(err.to_string(), "malformed ListSecrets response");
}

/// A value without `SecretString` or `SecretBinary` fails, never reads as
/// empty.
#[tokio::test]
async fn value_without_string_or_binary_fails_closed() {
    let (_s, p, _) =
        scripted(|_, _| ResponseTemplate::new(200).set_body_json(json!({"Name": "nokey/K"}))).await;
    let err = p.get_raw(None, "K").await.unwrap_err();
    assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
}

fn batch_reply(body: &Value) -> ResponseTemplate {
    let values: Vec<Value> = body["SecretIdList"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| json!({"Name": id, "SecretString": format!("v:{}", id.as_str().unwrap())}))
        .collect();
    ResponseTemplate::new(200).set_body_json(json!({"SecretValues": values}))
}

/// More than 20 keys go out in chunks of at most 20 ids.
#[tokio::test]
async fn batch_reads_chunk_at_twenty_ids() {
    let (_s, p, log) = scripted(|_, b| batch_reply(b)).await;
    let keys: Vec<String> = (0..45).map(|i| format!("K{i:02}")).collect();
    let got = p.get_many_raw(Some("ns"), &keys).await.unwrap();
    assert_eq!(got.len(), 45);
    assert_eq!(got["K07"].as_slice(), b"v:nokey/ns/K07");
    let sizes: Vec<usize> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(a, b)| {
            assert_eq!(a, "BatchGetSecretValue");
            b["SecretIdList"].as_array().unwrap().len()
        })
        .collect();
    assert_eq!(sizes, [20, 20, 5]);
}

/// An entry in `Errors` fails the whole call with that entry's mapped kind
/// and the nokey name, not the server id.
#[tokio::test]
async fn batch_errors_fail_the_whole_call() {
    let (_s, p, _) = scripted(|_, _| {
        ResponseTemplate::new(200).set_body_json(json!({
            "SecretValues": [{"Name": "nokey/A", "SecretString": "a"}],
            "Errors": [{"SecretId": "nokey/B", "ErrorCode": "AccessDeniedException"}],
        }))
    })
    .await;
    let err = p
        .get_many_raw(None, &["A".to_string(), "B".to_string()])
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::AccessDenied(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "access denied: BatchGetSecretValue B: AccessDeniedException"
    );

    let (_s, p, _) = scripted(|_, _| {
        ResponseTemplate::new(200).set_body_json(json!({
            "Errors": [{"SecretId": "nokey/B", "ErrorCode": "ResourceNotFoundException"}],
        }))
    })
    .await;
    let err = p.get_many_raw(None, &["B".to_string()]).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::NotFound(ref k) if k == "B"),
        "{err:?}"
    );
}

#[tokio::test]
async fn batch_rejects_ids_it_did_not_ask_for() {
    let (_s, p, _) = scripted(|_, _| {
        ResponseTemplate::new(200).set_body_json(json!({
            "SecretValues": [{"Name": "nokey/OTHER", "SecretString": "x"}],
        }))
    })
    .await;
    let err = p.get_many_raw(None, &["A".to_string()]).await.unwrap_err();
    assert_eq!(err.to_string(), "batch returned an unasked id");
}

/// An id silently absent from both lists is still `NotFound`.
#[tokio::test]
async fn batch_missing_without_error_entry_is_not_found() {
    let (_s, p, _) =
        scripted(|_, _| ResponseTemplate::new(200).set_body_json(json!({"SecretValues": []})))
            .await;
    let err = p.get_many_raw(None, &["A".to_string()]).await.unwrap_err();
    assert!(
        matches!(err, ProviderError::NotFound(ref k) if k == "A"),
        "{err:?}"
    );
}

/// The name filter is a prefix match: deeper namespaces and names that are
/// not valid segments are dropped; the result is sorted.
#[tokio::test]
async fn list_keeps_only_direct_children_sorted() {
    let (_s, p, log) = scripted(|_, _| {
        ResponseTemplate::new(200).set_body_json(json!({"SecretList": [
            {"Name": "nokey/prod/ZED"},
            {"Name": "nokey/prod/deeper/X"},
            {"Name": "nokey/prod/ALPHA"},
            {"Name": "nokey/production/NOPE"},
            {"Name": "other/prod/Y"},
        ]}))
    })
    .await;
    assert_eq!(p.list_keys(Some("prod")).await.unwrap(), ["ALPHA", "ZED"]);
    assert_eq!(
        log.lock().unwrap()[0].1,
        json!({"MaxResults": 100, "Filters": [{"Key": "name", "Values": ["nokey/prod/"]}]})
    );
}

/// Pagination follows `NextToken`, and stops if the server repeats one
/// (otherwise a buggy server would loop forever).
#[tokio::test]
async fn list_follows_next_token_and_stops_on_a_repeat() {
    let (_s, p, log) = scripted(|_, b| {
        let page = match b["NextToken"].as_str() {
            None => json!({"SecretList": [{"Name": "nokey/A"}], "NextToken": "t1"}),
            Some("t1") => json!({"SecretList": [{"Name": "nokey/B"}], "NextToken": "t2"}),
            // Repeats its own token.
            Some(_) => json!({"SecretList": [{"Name": "nokey/C"}], "NextToken": "t2"}),
        };
        ResponseTemplate::new(200).set_body_json(page)
    })
    .await;
    assert_eq!(p.list_keys(None).await.unwrap(), ["A", "B", "C"]);
    let tokens: Vec<Value> = log
        .lock()
        .unwrap()
        .iter()
        .map(|(_, b)| b["NextToken"].clone())
        .collect();
    assert_eq!(tokens, [Value::Null, json!("t1"), json!("t2")]);
}

/// AWS SM keeps no versions nokey can address: `versioned()` is `None`.
#[tokio::test]
async fn aws_sm_offers_no_versioned_access() {
    let p = provider("http://127.0.0.1:1", "nokey", None);
    assert!(p.versioned().is_none());
}

/// Long but valid prefixes must not trip the request buffer's
/// no-reallocation assertion: the buffer is sized from the whole body,
/// secret id included, not from the secret alone.
#[tokio::test]
async fn long_prefix_does_not_reallocate_request_buffer() {
    let (server, _, _) = scripted(|_, _| ResponseTemplate::new(200).set_body_json(json!({}))).await;
    let seg = "p".repeat(128);
    let prefix = [seg.as_str(); 4].join("/");
    let p = provider(&server.uri(), &prefix, None);
    p.set_raw(None, &"K".repeat(128), b"x", None).await.unwrap();
}

/// AWS JSON 1.1 needs exactly one `Content-Type: application/x-amz-json-1.1`.
#[tokio::test]
async fn requests_carry_one_amz_json_content_type() {
    let server = MockServer::start().await;
    let script = Script {
        f: Arc::new(|_, _| ResponseTemplate::new(200).set_body_json(json!({}))),
        log: Arc::default(),
        types: Arc::default(),
    };
    let types = script.types.clone();
    Mock::given(method("POST"))
        .respond_with(script)
        .mount(&server)
        .await;
    let p = provider(&server.uri(), "nokey", None);
    p.delete_raw(None, "API_KEY").await.unwrap();
    assert_eq!(
        types.lock().unwrap()[0],
        ["application/x-amz-json-1.1".to_string()]
    );
}

/// The fake recomputes the signature from the headers and body that arrived,
/// so these pass only if what was signed is what was sent.
#[tokio::test]
async fn requests_are_signed_with_the_stored_key() {
    for session_token in [None, Some("fake-session-token")] {
        let (server, _fake) = support::fake_aws().await;
        let p = provider(&server.uri(), "nokey", session_token);
        p.set_raw(None, "API_KEY", b"fake-value", None)
            .await
            .unwrap();
        assert_eq!(
            p.get_raw(None, "API_KEY").await.unwrap().as_slice(),
            b"fake-value"
        );

        for req in server.received_requests().await.unwrap() {
            let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok());
            assert_eq!(header("x-amz-security-token"), session_token);
            let authorization = header("authorization").unwrap();
            let scope = format!(
                "Credential={}/{}/us-east-1/secretsmanager/aws4_request",
                support::AWS_KEY_ID,
                &header("x-amz-date").unwrap()[..8]
            );
            assert!(authorization.contains(&scope), "{authorization}");
            let signed = match session_token {
                None => "SignedHeaders=content-type;host;x-amz-date;x-amz-target,",
                Some(_) => {
                    "SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target,"
                }
            };
            assert!(authorization.contains(signed), "{authorization}");
        }
    }
}

/// A key the service does not accept: the error names neither the key nor
/// the signature.
#[tokio::test]
async fn a_wrong_key_is_refused_without_showing_it() {
    use nokey_provider::remote::sigv4::AwsCredentials;
    use zeroize::Zeroizing;

    let (server, _fake) = support::fake_aws().await;
    let credentials = AwsCredentials {
        secret_access_key: Zeroizing::new("fake-wrong-secret-key".to_string()),
        ..support::aws_credentials(Some("fake-session-token"))
    };
    let p = AwsSmProvider::new(&server.uri(), support::AWS_REGION, "nokey", credentials).unwrap();
    for err in [
        p.get_raw(None, "API_KEY").await.unwrap_err(),
        p.set_raw(None, "API_KEY", b"fake-value", None)
            .await
            .unwrap_err(),
        p.list_keys(None).await.unwrap_err(),
    ] {
        assert!(matches!(err, ProviderError::AuthExpired(_)), "{err:?}");
        let shown = format!("{err} {err:?}");
        for hidden in ["fake-wrong", "fake-session", "Signature=", "fake-value"] {
            assert!(!shown.contains(hidden), "{shown}");
        }
    }
}
