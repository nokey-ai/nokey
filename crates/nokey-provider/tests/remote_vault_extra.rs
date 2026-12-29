#![cfg(feature = "remote-vault")]
//! Vault-family provider paths the shared fake does not reach: renew-ahead
//! failures, concurrent re-login, OpenBao list pagination, KV v1 limits and
//! malformed server replies. Each test scripts its own wiremock server.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nokey_provider::error::ProviderError;
use nokey_provider::remote::VersionedSecrets;
use nokey_provider::remote::auth::{AppRoleAuth, Authenticator, TokenAuth};
use nokey_provider::remote::naming::NameScheme;
use nokey_provider::remote::vault::{Flavour, KvVersion, VaultKvConfig, VaultKvProvider};
use nokey_provider::traits::SecretProvider;
use serde_json::json;
use wiremock::matchers::{method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};
use zeroize::Zeroizing;

const DATA: &str = "/v1/secret/data/nokey/API";
const LIST: &str = "/v1/secret/metadata/nokey/";
const LOGIN: &str = "/v1/auth/approle/login";
const RENEW: &str = "/v1/auth/token/renew-self";
const LOOKUP: &str = "/v1/auth/token/lookup-self";

fn approle() -> Arc<dyn Authenticator> {
    Arc::new(AppRoleAuth::new(
        "approle",
        Zeroizing::new("role".into()),
        Zeroizing::new("secret-id".into()),
    ))
}

fn static_token() -> Arc<dyn Authenticator> {
    Arc::new(TokenAuth::new(Zeroizing::new("static".into())))
}

fn provider(
    server: &MockServer,
    flavour: Flavour,
    auth: Arc<dyn Authenticator>,
    f: impl FnOnce(&mut VaultKvConfig),
) -> VaultKvProvider {
    let mut cfg = VaultKvConfig::new(&server.uri(), flavour);
    f(&mut cfg);
    VaultKvProvider::new(cfg, auth).unwrap()
}

fn token_of(req: &Request) -> String {
    req.headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

fn auth_reply(token: &str, lease: u64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "auth": {"client_token": token, "lease_duration": lease, "renewable": true}
    }))
}

fn kv_value(v: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "data": {"data": {"value": v}, "metadata": {"version": 1}}
    }))
}

/// AppRole login that hands out `tok-1`, `tok-2`, ... with lease `lease`.
async fn mount_login(server: &MockServer, lease: u64) -> Arc<AtomicUsize> {
    let logins = Arc::new(AtomicUsize::new(0));
    let n = logins.clone();
    Mock::given(method("POST"))
        .and(path(LOGIN))
        .respond_with(move |_: &Request| {
            let i = n.fetch_add(1, Ordering::SeqCst) + 1;
            auth_reply(&format!("tok-{i}"), lease)
        })
        .mount(server)
        .await;
    logins
}

async fn requests_to(server: &MockServer, p: &str) -> Vec<Request> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == p)
        .collect()
}

/// Waits past the renew-ahead point of a 1-second lease (two thirds of it).
async fn past_renew_point() {
    tokio::time::sleep(Duration::from_millis(800)).await;
}

#[tokio::test]
async fn renew_refused_falls_back_to_a_fresh_login() {
    let server = MockServer::start().await;
    let logins = mount_login(&server, 1).await;
    Mock::given(method("POST"))
        .and(path(RENEW))
        .respond_with(
            ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(DATA))
        .respond_with(kv_value("v"))
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::OpenBao, approle(), |_| {});

    assert_eq!(&*p.get_raw(None, "API").await.unwrap(), b"v");
    past_renew_point().await;
    assert_eq!(&*p.get_raw(None, "API").await.unwrap(), b"v");

    assert_eq!(logins.load(Ordering::SeqCst), 2, "renew refusal re-logs in");
    let renews = requests_to(&server, RENEW).await;
    assert_eq!(renews.len(), 1);
    assert_eq!(token_of(&renews[0]), "tok-1");
    let reads: Vec<String> = requests_to(&server, DATA)
        .await
        .iter()
        .map(token_of)
        .collect();
    assert_eq!(reads, ["tok-1", "tok-2"], "second read uses the new token");
}

#[tokio::test]
async fn renew_refused_for_a_static_token_is_auth_expired() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(LOOKUP))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"data": {"ttl": 1, "renewable": true}})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(RENEW))
        .respond_with(
            ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(DATA))
        .respond_with(kv_value("v"))
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::OpenBao, static_token(), |_| {});

    p.get_raw(None, "API").await.unwrap();
    past_renew_point().await;
    let err = p.get_raw(None, "API").await.unwrap_err();
    assert!(
        matches!(&err, ProviderError::AuthExpired(m) if m.contains("renew-self refused")),
        "{err:?}"
    );
    assert_eq!(
        requests_to(&server, DATA).await.len(),
        1,
        "no read is sent once the token cannot be renewed"
    );
}

#[tokio::test]
async fn renew_server_error_is_reported_without_relogin() {
    let server = MockServer::start().await;
    let logins = mount_login(&server, 1).await;
    Mock::given(method("POST"))
        .and(path(RENEW))
        .respond_with(
            ResponseTemplate::new(500).set_body_string(r#"{"errors":["internal error"]}"#),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(DATA))
        .respond_with(kv_value("v"))
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::Vault, approle(), |_| {});

    p.get_raw(None, "API").await.unwrap();
    past_renew_point().await;
    let err = p.get_raw(None, "API").await.unwrap_err();
    match &err {
        ProviderError::Unavailable(m) => {
            assert!(m.contains("POST auth/token/renew-self: HTTP 500"), "{m}");
            assert!(m.contains("internal error"), "{m}");
        }
        other => panic!("want Unavailable, got {other:?}"),
    }
    assert_eq!(logins.load(Ordering::SeqCst), 1, "a 500 is not an expiry");
}

#[tokio::test]
async fn concurrent_expiry_logs_in_once() {
    let server = MockServer::start().await;
    let logins = mount_login(&server, 3600).await;
    // tok-1 is dead: every read with it fails slowly, so both reads are in
    // flight with tok-1 before either learns it expired.
    Mock::given(method("GET"))
        .and(path_regex("^/v1/secret/data/nokey/[AB]$"))
        .respond_with(|req: &Request| {
            if token_of(req) == "tok-1" {
                ResponseTemplate::new(403)
                    .set_body_string(r#"{"errors":["permission denied","invalid token"]}"#)
                    .set_delay(Duration::from_millis(300))
            } else {
                let name = req.url.path().rsplit('/').next().unwrap().to_string();
                kv_value(&name)
            }
        })
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::Vault, approle(), |c| c.concurrency = 2);

    let got = p
        .get_many_raw(None, &["A".to_string(), "B".to_string()])
        .await
        .unwrap();
    assert_eq!(&*got["A"], b"A");
    assert_eq!(&*got["B"], b"B");
    assert_eq!(
        logins.load(Ordering::SeqCst),
        2,
        "the second task reuses the first task's new token"
    );
}

/// One failed read fails the whole call, and the error is the first one in
/// the order asked, not the first to arrive. Otherwise the same command could
/// name a different secret on each run.
#[tokio::test]
async fn get_many_reports_the_first_failure_in_the_order_asked() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    Mock::given(method("GET"))
        .and(path_regex("^/v1/secret/data/nokey/"))
        .respond_with(|req: &Request| match req.url.path().rsplit('/').next() {
            Some("GONE") => ResponseTemplate::new(404)
                .set_body_string(r#"{"errors":[]}"#)
                .set_delay(Duration::from_millis(200)),
            Some("LIMITED") => ResponseTemplate::new(429)
                .set_body_string(r#"{"errors":["rate limit quota exceeded"]}"#),
            _ => kv_value("v"),
        })
        .mount(&server)
        .await;
    let names = |v: &[&str]| v.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    for concurrency in [1, 2, 8] {
        let p = provider(&server, Flavour::Vault, approle(), |c| {
            c.concurrency = concurrency;
        });
        let err = p
            .get_many_raw(None, &names(&["A", "GONE", "LIMITED", "B"]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ProviderError::NotFound(n) if n == "GONE"),
            "{concurrency} at a time: {err:?}"
        );
        let err = p
            .get_many_raw(None, &names(&["A", "LIMITED", "GONE", "B"]))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ProviderError::Unavailable(_)),
            "{concurrency} at a time: {err:?}"
        );
    }
}

#[tokio::test]
async fn path_field_scheme_refuses_writes_before_any_request() {
    let server = MockServer::start().await;
    let p = provider(&server, Flavour::Vault, approle(), |c| {
        c.scheme = NameScheme::PathField;
    });
    let err = p
        .set_raw(None, "db.password", b"x", None)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProviderError::Unsupported(m) if m.contains("path-field")),
        "{err:?}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn kv_v1_has_no_check_and_set() {
    let server = MockServer::start().await;
    let p = provider(&server, Flavour::Vault, approle(), |c| c.kv = KvVersion::V1);
    assert!(p.versioned().is_none());
    let err = VersionedSecrets::set_cas(&p, None, "API", b"x", 0)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ProviderError::Unsupported(m) if m.contains("KV v1")),
        "{err:?}"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn kv_v1_write_sends_bare_fields_to_the_mount_path() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    Mock::given(method("POST"))
        .and(path("/v1/kv1/nokey/API"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::Vault, approle(), |c| {
        c.kv = KvVersion::V1;
        c.mount = "kv1".into();
    });
    p.set_raw(None, "API", b"v", None).await.unwrap();
    let writes = requests_to(&server, "/v1/kv1/nokey/API").await;
    let body: serde_json::Value = serde_json::from_slice(&writes[0].body).unwrap();
    assert_eq!(
        body,
        json!({"value": "v"}),
        "no data/options envelope on v1"
    );
}

/// Keys `k1`..`k5`, served like OpenBao: `limit` per page, after `after`.
fn paged_list(req: &Request) -> ResponseTemplate {
    let all: Vec<String> = (1..=5).map(|i| format!("k{i}")).collect();
    let q = |k: &str| {
        req.url
            .query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    let limit: usize = q("limit")
        .and_then(|l| l.parse().ok())
        .unwrap_or(usize::MAX);
    let after = q("after");
    let keys: Vec<&String> = all
        .iter()
        .filter(|k| after.as_ref().is_none_or(|a| *k > a))
        .take(limit)
        .collect();
    ResponseTemplate::new(200).set_body_json(json!({"data": {"keys": keys}}))
}

#[tokio::test]
async fn openbao_list_follows_the_after_cursor() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    Mock::given(method("GET"))
        .and(path(LIST))
        .respond_with(paged_list)
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::OpenBao, approle(), |c| {
        c.list_page_size = 2
    });

    let keys = p.list_keys(None).await.unwrap();
    assert_eq!(keys, ["k1", "k2", "k3", "k4", "k5"]);
    let cursors: Vec<Option<String>> = requests_to(&server, LIST)
        .await
        .iter()
        .map(|r| {
            assert!(r.url.query_pairs().any(|(k, v)| k == "limit" && v == "2"));
            r.url
                .query_pairs()
                .find(|(k, _)| k == "after")
                .map(|(_, v)| v.into_owned())
        })
        .collect();
    assert_eq!(
        cursors,
        [None, Some("k2".into()), Some("k4".into())],
        "one page per request, stopping at the short page"
    );
}

/// The cursor is an entry name another tool may have chosen, so it must reach
/// the server as one query value.
#[tokio::test]
async fn openbao_list_cursor_is_one_query_value() {
    for last in ["x+y", "x&limit=9", "x#y", "x%25y", "x y", "é"] {
        let server = MockServer::start().await;
        mount_login(&server, 3600).await;
        Mock::given(method("GET"))
            .and(path(LIST))
            .respond_with(move |req: &Request| {
                let first = !req.url.query_pairs().any(|(k, _)| k == "after");
                let keys = if first { vec!["A", last] } else { vec![] };
                ResponseTemplate::new(200).set_body_json(json!({"data": {"keys": keys}}))
            })
            .mount(&server)
            .await;
        let p = provider(&server, Flavour::OpenBao, approle(), |c| {
            c.list_page_size = 2
        });
        assert_eq!(p.list_keys(None).await.unwrap(), ["A"]);
        let second: Vec<(String, String)> = requests_to(&server, LIST).await[1]
            .url
            .query_pairs()
            .into_owned()
            .collect();
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(
            second,
            [
                pair("list", "true"),
                pair("limit", "2"),
                pair("after", last)
            ]
        );
    }
}

#[tokio::test]
async fn openbao_list_that_restarts_its_pages_fails_closed() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    // Ignores `after` without a warning: every page is the first page.
    Mock::given(method("GET"))
        .and(path(LIST))
        .and(query_param("list", "true"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"data": {"keys": ["k1", "k2"]}})),
        )
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::OpenBao, approle(), |c| {
        c.list_page_size = 2
    });

    let err = p.list_keys(None).await.unwrap_err();
    assert!(
        matches!(&err, ProviderError::Backend(m) if m.contains("ignored pagination")),
        "{err:?}"
    );
    assert_eq!(requests_to(&server, LIST).await.len(), 2, "no endless loop");
}

#[tokio::test]
async fn list_server_error_is_not_an_empty_folder() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    Mock::given(method("GET"))
        .and(path(LIST))
        .respond_with(
            ResponseTemplate::new(503).set_body_string(r#"{"errors":["Vault is sealed"]}"#),
        )
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::Vault, approle(), |_| {});
    let err = p.list_keys(None).await.unwrap_err();
    assert!(matches!(err, ProviderError::Sealed(_)), "{err:?}");
}

#[tokio::test]
async fn malformed_list_replies_are_backend_errors() {
    for body in ["not json", r#"{"data":{}}"#, r#"{"warnings":[]}"#] {
        let server = MockServer::start().await;
        mount_login(&server, 3600).await;
        Mock::given(method("GET"))
            .and(path(LIST))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let p = provider(&server, Flavour::Vault, approle(), |_| {});
        let err = p.list_keys(None).await.unwrap_err();
        assert!(
            matches!(&err, ProviderError::Backend(m) if m == "malformed list response"),
            "{body}: {err:?}"
        );
    }
}

#[tokio::test]
async fn soft_deleted_v2_version_reads_as_not_found() {
    let server = MockServer::start().await;
    mount_login(&server, 3600).await;
    Mock::given(method("GET"))
        .and(path(DATA))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"data": null, "metadata": {"version": 2, "deletion_time": "2026-01-01T00:00:00Z"}}
        })))
        .mount(&server)
        .await;
    let p = provider(&server, Flavour::Vault, approle(), |_| {});
    let err = p.get_raw(None, "API").await.unwrap_err();
    assert!(
        matches!(&err, ProviderError::NotFound(n) if n == "API"),
        "{err:?}"
    );
    let err = VersionedSecrets::get_version(&p, None, "API", 2)
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::NotFound(_)), "{err:?}");
    let reads = requests_to(&server, DATA).await;
    assert_eq!(reads[1].url.query(), Some("version=2"));
}

#[tokio::test]
async fn malformed_read_replies_are_backend_errors() {
    for (kv, body) in [
        (KvVersion::V2, r#"{"data":{"value":"flat v1 shape"}}"#),
        (KvVersion::V2, "<html>proxy</html>"),
        (KvVersion::V1, r#"{"data":"not a map"}"#),
    ] {
        let server = MockServer::start().await;
        mount_login(&server, 3600).await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&server)
            .await;
        let p = provider(&server, Flavour::Vault, approle(), |c| c.kv = kv);
        let err = p.get_raw(None, "API").await.unwrap_err();
        assert!(
            matches!(&err, ProviderError::Backend(m) if m == "API: malformed read response"),
            "{kv:?} {body}: {err:?}"
        );
    }
}
