#![cfg(feature = "remote-vault")]
//! Unit-level behaviour of the shared remote HTTP layer and the Vault-family
//! authenticators: status classification, redaction, redirect refusal, body
//! handling, secret-zero loading and login parsing.

use std::time::Duration;

use nokey_core::trust::InternalKvStore;
use nokey_provider::error::ProviderError;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::remote::auth::{AppRoleAuth, Authenticator, Login, TokenAuth};
use nokey_provider::remote::http::{HttpClient, Op, Reply, Request, classify, vault_errors};
use reqwest::{Method, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

const SECRET: &str = "s.super-secret-token-value";

fn client(base: &str) -> HttpClient {
    HttpClient::new(base, Duration::from_secs(5)).unwrap()
}

fn op(carried_secret: bool) -> Op<'static> {
    Op {
        method: "GET",
        target: "app/db",
        carried_secret,
    }
}

fn errs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

/// Serves exactly one connection with a canned raw HTTP response, so tests
/// can send shapes wiremock cannot (chunked bodies, truncated bodies).
async fn raw_server(response: Vec<u8>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(&response).await;
        let _ = sock.flush().await;
        // Dropping the socket closes the connection (truncating if short).
    });
    format!("http://{addr}")
}

// ---------------------------------------------------------------- classify

#[test]
fn classify_maps_every_status_to_its_variant() {
    type Case = (u16, Vec<String>, fn(&ProviderError) -> bool);
    let cases: Vec<Case> = vec![
        (400, errs(&["check-and-set parameter did not match"]), |e| {
            matches!(e, ProviderError::Conflict(_))
        }),
        (400, errs(&["bad json"]), |e| {
            matches!(e, ProviderError::Backend(_))
        }),
        (401, vec![], |e| matches!(e, ProviderError::AuthExpired(_))),
        (403, errs(&["2 errors occurred: invalid token"]), |e| {
            matches!(e, ProviderError::AuthExpired(_))
        }),
        (403, errs(&["permission denied"]), |e| {
            matches!(e, ProviderError::AccessDenied(_))
        }),
        (404, vec![], |e| matches!(e, ProviderError::NotFound(_))),
        (405, vec![], |e| matches!(e, ProviderError::Unsupported(_))),
        (412, vec![], |e| matches!(e, ProviderError::Unavailable(_))),
        (429, vec![], |e| matches!(e, ProviderError::Unavailable(_))),
        (503, errs(&["Vault is sealed"]), |e| {
            matches!(e, ProviderError::Sealed(_))
        }),
        (503, errs(&["standby"]), |e| {
            matches!(e, ProviderError::Unavailable(_))
        }),
        (500, vec![], |e| matches!(e, ProviderError::Unavailable(_))),
        (599, vec![], |e| matches!(e, ProviderError::Unavailable(_))),
        (418, vec![], |e| matches!(e, ProviderError::Backend(_))),
    ];
    for (code, errors, check) in cases {
        let err = classify(StatusCode::from_u16(code).unwrap(), &errors, op(false));
        assert!(check(&err), "HTTP {code} {errors:?} -> {err:?}");
    }
}

#[test]
fn classify_not_found_names_only_the_target() {
    let err = classify(StatusCode::NOT_FOUND, &errs(&["no handler"]), op(false));
    match err {
        ProviderError::NotFound(m) => assert_eq!(m, "app/db"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn classify_includes_server_messages_joined_and_flattened() {
    let err = classify(
        StatusCode::FORBIDDEN,
        &errs(&["permission denied\n", "  second  "]),
        op(false),
    );
    let ProviderError::AccessDenied(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert_eq!(m, "GET app/db: HTTP 403: permission denied ;   second");
    assert!(!m.contains('\n'));
}

/// Errors are printed on a terminal, where an escape sequence could rewrite
/// what nokey shows.
#[test]
fn classify_removes_control_characters_from_server_messages() {
    let err = classify(
        StatusCode::INTERNAL_SERVER_ERROR,
        &errs(&["a\u{1b}[2Jb\rc\u{9b}d\te"]),
        op(false),
    );
    let ProviderError::Unavailable(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert_eq!(m, "GET app/db: HTTP 500: a [2Jb c d e");
}

#[test]
fn classify_without_messages_reports_only_status() {
    let err = classify(StatusCode::INTERNAL_SERVER_ERROR, &[], op(false));
    let ProviderError::Unavailable(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert_eq!(m, "GET app/db: HTTP 500");
}

#[test]
fn classify_suppresses_server_messages_when_request_carried_a_secret() {
    // A server that echoes its input must not leak the value into errors.
    let err = classify(
        StatusCode::BAD_REQUEST,
        &errs(&[&format!("bad value {SECRET}")]),
        op(true),
    );
    let msg = err.to_string();
    assert!(!msg.contains(SECRET), "{msg}");
    assert!(msg.contains("HTTP 400"), "{msg}");
    // Matching on the message still works for classification.
    let err = classify(
        StatusCode::SERVICE_UNAVAILABLE,
        &errs(&["Vault is sealed"]),
        op(true),
    );
    let ProviderError::Sealed(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert!(!m.contains("sealed"), "{m}");
}

// ------------------------------------------------------------ vault_errors

#[test]
fn vault_errors_parses_only_the_errors_shape() {
    assert_eq!(
        vault_errors(br#"{"errors":["a","b"]}"#),
        vec!["a".to_string(), "b".to_string()]
    );
    assert!(vault_errors(br#"{"warnings":["x"]}"#).is_empty());
    assert!(vault_errors(b"<html>bad gateway</html>").is_empty());
    assert!(vault_errors(b"").is_empty());
    assert!(vault_errors(br#"{"errors":"not-a-list"}"#).is_empty());
}

// ------------------------------------------------------------- HttpClient

#[test]
fn client_trims_trailing_slashes_from_base() {
    assert_eq!(client("http://h:8200///").base(), "http://h:8200");
    assert_eq!(client("http://h:8200").base(), "http://h:8200");
}

#[test]
fn reply_debug_shows_length_not_body() {
    let reply = Reply {
        status: StatusCode::OK,
        body: Zeroizing::new(SECRET.as_bytes().to_vec()),
    };
    let dbg = format!("{reply:?}");
    assert!(!dbg.contains(SECRET), "{dbg}");
    assert!(
        dbg.contains(&format!("body_len: {}", SECRET.len())),
        "{dbg}"
    );
}

#[tokio::test]
async fn send_passes_headers_and_json_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/x"))
        .and(header("x-vault-token", SECRET))
        .and(header("x-vault-namespace", "team"))
        .and(header("content-type", "application/json"))
        .and(body_json(serde_json::json!({"k": "v"})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let reply = client(&server.uri())
        .send(
            Request::new(Method::POST, "/v1/x")
                .header("x-vault-token", SECRET)
                .header("x-vault-namespace", "team")
                .body(Zeroizing::new(br#"{"k":"v"}"#.to_vec())),
        )
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.body.is_empty());
}

#[tokio::test]
async fn send_returns_error_statuses_unclassified() {
    let server = MockServer::start().await;
    Mock::given(path("/v1/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_string(r#"{"errors":[]}"#))
        .mount(&server)
        .await;
    let reply = client(&server.uri())
        .send(Request::new(Method::GET, "/v1/missing"))
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(&reply.body[..], br#"{"errors":[]}"#);
}

#[tokio::test]
async fn send_blanks_an_echoed_credential_in_an_error_body_only() {
    let server = MockServer::start().await;
    for (route, status) in [("/v1/bad", 400), ("/v1/ok", 200)] {
        Mock::given(path(route))
            .respond_with(ResponseTemplate::new(status).set_body_string(format!("<{SECRET}>")))
            .mount(&server)
            .await;
    }
    let body = async |route| {
        let request = Request::new(Method::GET, route).header("x-vault-token", SECRET);
        let reply = client(&server.uri()).send(request).await.unwrap();
        String::from_utf8(reply.body.to_vec()).unwrap()
    };
    assert_eq!(
        body("/v1/bad").await,
        format!("<{}>", "*".repeat(SECRET.len()))
    );
    // A renewal answers with the same token, which the caller needs.
    assert_eq!(body("/v1/ok").await, format!("<{SECRET}>"));
}

#[tokio::test]
async fn send_rejects_header_values_that_are_not_valid_http() {
    // No server needed: the header is refused before any connection.
    let err = client("http://127.0.0.1:9")
        .send(Request::new(Method::GET, "/v1/x").header("x-vault-token", "bad\nvalue"))
        .await
        .unwrap_err();
    match err {
        ProviderError::InvalidKey(m) => {
            assert_eq!(m, "invalid header x-vault-token");
            assert!(!m.contains("bad"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn send_refuses_to_follow_redirects() {
    let elsewhere = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&elsewhere)
        .await;
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/v1/x", elsewhere.uri()).as_str()),
        )
        .mount(&server)
        .await;
    let err = client(&server.uri())
        .send(Request::new(Method::GET, "/v1/x").header("x-vault-token", SECRET))
        .await
        .unwrap_err();
    let ProviderError::Unavailable(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert!(m.contains("GET /v1/x"), "{m}");
    assert!(m.contains("307"), "{m}");
    assert!(m.contains("does not follow redirects"), "{m}");
    // `elsewhere` verifies on drop that it got no request (and no token).
}

#[tokio::test]
async fn send_reports_transport_failure_as_unavailable_without_url() {
    // Bind then drop to get a port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let err = client(&format!("http://127.0.0.1:{port}"))
        .send(Request::new(Method::GET, "/v1/secret/data/app"))
        .await
        .unwrap_err();
    let ProviderError::Unavailable(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert!(m.starts_with("GET /v1/secret/data/app: "), "{m}");
    assert!(!m.contains(&port.to_string()), "url leaked into {m}");
}

#[tokio::test]
async fn send_times_out_as_unavailable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        .mount(&server)
        .await;
    let err = HttpClient::new(&server.uri(), Duration::from_millis(100))
        .unwrap()
        .send(Request::new(Method::GET, "/v1/slow"))
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::Unavailable(_)), "{err:?}");
}

#[tokio::test]
async fn send_reads_chunked_body_larger_than_initial_buffer() {
    // No content-length, many chunks: the zeroizing buffer must grow and keep
    // every byte in order.
    let expected: Vec<u8> = (0..5000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let mut resp =
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
    for part in expected.chunks(300) {
        resp.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        resp.extend_from_slice(part);
        resp.extend_from_slice(b"\r\n");
    }
    resp.extend_from_slice(b"0\r\n\r\n");
    let base = raw_server(resp).await;
    let reply = client(&base)
        .send(Request::new(Method::GET, "/v1/big"))
        .await
        .unwrap();
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(&reply.body[..], &expected[..]);
}

/// The header is the server's claim, not a size to allocate.
#[tokio::test]
async fn send_survives_an_absurd_content_length() {
    let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 9999999999999999999\r\n\r\nshort".to_vec();
    let base = raw_server(resp).await;
    let err = client(&base)
        .send(Request::new(Method::GET, "/v1/x"))
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::Unavailable(_)), "{err:?}");
}

#[tokio::test]
async fn send_reports_truncated_body_as_unavailable() {
    let resp =
        b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\nconnection: close\r\n\r\nshort".to_vec();
    let base = raw_server(resp).await;
    let err = client(&base)
        .send(Request::new(Method::GET, "/v1/cut"))
        .await
        .unwrap_err();
    let ProviderError::Unavailable(m) = err else {
        panic!("unexpected {err:?}")
    };
    assert!(m.starts_with("reading response: "), "{m}");
    assert!(!m.contains("127.0.0.1"), "url leaked into {m}");
}

// ------------------------------------------------------------- Login/Debug

#[test]
fn debug_output_redacts_every_secret_zero() {
    let login = Login {
        token: Zeroizing::new(SECRET.into()),
        ttl: Some(Duration::from_secs(60)),
        renewable: true,
    };
    let token = TokenAuth::new(Zeroizing::new(SECRET.into()));
    let approle = AppRoleAuth::new(
        "/approle/",
        Zeroizing::new("role-id-value".into()),
        Zeroizing::new(SECRET.into()),
    );
    for dbg in [
        format!("{login:?}"),
        format!("{token:?}"),
        format!("{approle:?}"),
    ] {
        assert!(!dbg.contains(SECRET), "{dbg}");
        assert!(!dbg.contains("role-id-value"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
    }
    // The mount is trimmed of slashes and is not secret.
    assert!(format!("{approle:?}").contains(r#"mount: "approle""#));
    assert!(format!("{login:?}").contains("renewable: true"));
}

#[test]
fn authenticators_report_method_and_relogin() {
    let token = TokenAuth::new(Zeroizing::new("t".into()));
    let approle = AppRoleAuth::new(
        "approle",
        Zeroizing::new("r".into()),
        Zeroizing::new("s".into()),
    );
    assert_eq!(token.method(), "token");
    assert!(!token.can_relogin());
    assert_eq!(approle.method(), "approle");
    assert!(approle.can_relogin());
}

// ------------------------------------------------------- secret-zero loading

#[tokio::test]
async fn token_auth_from_trust_store_uses_stored_token() {
    let mem = MemoryProvider::new();
    mem.set_internal_bytes("__nokey_vault_token", SECRET.as_bytes())
        .unwrap();
    let auth = TokenAuth::from_trust_store(&mem, "__nokey_vault_token").unwrap();
    let server = MockServer::start().await;
    Mock::given(path("/v1/auth/token/lookup-self"))
        .and(header("x-vault-token", SECRET))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"data":{"ttl":0,"renewable":false}}"#),
        )
        .expect(1)
        .mount(&server)
        .await;
    let login = auth.login(&client(&server.uri()), "").await.unwrap();
    assert_eq!(login.token.as_str(), SECRET);
}

#[test]
fn from_trust_store_reports_missing_item_as_not_found() {
    let mem = MemoryProvider::new();
    let err = TokenAuth::from_trust_store(&mem, "__nokey_absent").unwrap_err();
    assert!(matches!(err, ProviderError::NotFound(_)), "{err:?}");
    mem.set_internal_bytes("__nokey_role", b"r").unwrap();
    let err = AppRoleAuth::from_trust_store(&mem, "approle", "__nokey_role", "__nokey_absent")
        .unwrap_err();
    assert!(matches!(err, ProviderError::NotFound(_)), "{err:?}");
}

#[test]
fn from_trust_store_rejects_non_utf8_secret_zero() {
    let mem = MemoryProvider::new();
    mem.set_internal_bytes("__nokey_bin", &[0xff, 0xfe, 0x00])
        .unwrap();
    match TokenAuth::from_trust_store(&mem, "__nokey_bin") {
        Err(ProviderError::InvalidKey(m)) => assert_eq!(m, "__nokey_bin is not UTF-8"),
        other => panic!("unexpected {other:?}"),
    }
}

// --------------------------------------------------------- TokenAuth::login

async fn token_login_with(status: u16, body: &str, ns: &str) -> Result<Login, ProviderError> {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/{ns}auth/token/lookup-self")))
        .and(header("x-vault-token", SECRET))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .expect(1)
        .mount(&server)
        .await;
    TokenAuth::new(Zeroizing::new(SECRET.into()))
        .login(&client(&server.uri()), ns)
        .await
}

#[tokio::test]
async fn token_login_reads_ttl_and_renewable_from_lookup_self() {
    let login = token_login_with(200, r#"{"data":{"ttl":120,"renewable":true}}"#, "team/")
        .await
        .unwrap();
    assert_eq!(login.token.as_str(), SECRET);
    assert_eq!(login.ttl, Some(Duration::from_secs(120)));
    assert!(login.renewable);
}

#[tokio::test]
async fn token_login_zero_ttl_is_non_expiring() {
    let login = token_login_with(200, r#"{"data":{"ttl":0}}"#, "")
        .await
        .unwrap();
    assert_eq!(login.ttl, None);
    assert!(!login.renewable);
}

#[tokio::test]
async fn token_login_tolerates_403_on_lookup_self() {
    // A token without the default policy cannot look itself up but still works.
    let login = token_login_with(403, r#"{"errors":["permission denied"]}"#, "")
        .await
        .unwrap();
    assert_eq!(login.token.as_str(), SECRET);
    assert_eq!(login.ttl, None);
    assert!(!login.renewable);
}

#[tokio::test]
async fn token_login_classifies_other_failures() {
    let err = token_login_with(401, r#"{"errors":["missing client token"]}"#, "")
        .await
        .unwrap_err();
    match err {
        ProviderError::AuthExpired(m) => {
            assert!(m.contains("GET auth/token/lookup-self: HTTP 401"), "{m}");
            assert!(m.contains("missing client token"), "{m}");
        }
        other => panic!("unexpected {other:?}"),
    }
    let err = token_login_with(503, r#"{"errors":["Vault is sealed"]}"#, "")
        .await
        .unwrap_err();
    assert!(matches!(err, ProviderError::Sealed(_)), "{err:?}");
}

#[tokio::test]
async fn token_login_rejects_malformed_lookup_self() {
    let err = token_login_with(200, r#"{"data":{"renewable":true}}"#, "")
        .await
        .unwrap_err();
    match err {
        ProviderError::Backend(m) => assert_eq!(m, "malformed token lookup-self response"),
        other => panic!("unexpected {other:?}"),
    }
}

// -------------------------------------------------------- AppRoleAuth::login

async fn approle_login_with(
    status: u16,
    body: &str,
    ns: &str,
) -> (Result<Login, ProviderError>, MockServer) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/{ns}auth/my-approle/login")))
        .and(header("content-type", "application/json"))
        .and(body_json(
            serde_json::json!({"role_id": "role-\"quoted\"", "secret_id": SECRET}),
        ))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .expect(1)
        .mount(&server)
        .await;
    let auth = AppRoleAuth::new(
        "/my-approle/",
        Zeroizing::new("role-\"quoted\"".into()),
        Zeroizing::new(SECRET.into()),
    );
    let res = auth.login(&client(&server.uri()), ns).await;
    (res, server)
}

#[tokio::test]
async fn approle_login_posts_json_escaped_credentials_and_parses_auth() {
    let (res, _server) = approle_login_with(
        200,
        r#"{"auth":{"client_token":"hvs.minted","lease_duration":30,"renewable":true}}"#,
        "team/",
    )
    .await;
    let login = res.unwrap();
    assert_eq!(login.token.as_str(), "hvs.minted");
    assert_eq!(login.ttl, Some(Duration::from_secs(30)));
    assert!(login.renewable);
}

#[tokio::test]
async fn approle_from_trust_store_logs_in_with_stored_ids() {
    let mem = MemoryProvider::new();
    mem.set_internal_bytes("__nokey_role", "role-\"quoted\"".as_bytes())
        .unwrap();
    mem.set_internal_bytes("__nokey_sid", SECRET.as_bytes())
        .unwrap();
    let auth =
        AppRoleAuth::from_trust_store(&mem, "my-approle", "__nokey_role", "__nokey_sid").unwrap();
    let server = MockServer::start().await;
    Mock::given(path("/v1/auth/my-approle/login"))
        .and(body_json(
            serde_json::json!({"role_id": "role-\"quoted\"", "secret_id": SECRET}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"auth":{"client_token":"hvs.x","lease_duration":0}}"#),
        )
        .expect(1)
        .mount(&server)
        .await;
    let login = auth.login(&client(&server.uri()), "").await.unwrap();
    assert_eq!(login.token.as_str(), "hvs.x");
}

#[tokio::test]
async fn approle_rejected_secret_id_is_access_denied_not_expiry() {
    for (status, body) in [
        (401, r#"{"errors":["invalid secret id"]}"#),
        (403, r#"{"errors":["invalid token"]}"#),
    ] {
        let (res, _server) = approle_login_with(status, body, "").await;
        match res {
            Err(ProviderError::AccessDenied(m)) => {
                assert!(m.contains(&format!("HTTP {status}")), "{m}");
            }
            other => panic!("HTTP {status}: unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn approle_login_error_never_echoes_server_message() {
    // The request carried secret_id; a server that echoes it must not leak it.
    let body = format!(r#"{{"errors":["bad secret_id {SECRET}"]}}"#);
    let (res, _server) = approle_login_with(400, &body, "").await;
    let err = res.unwrap_err();
    assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
    let msg = err.to_string();
    assert!(!msg.contains(SECRET), "{msg}");
    assert!(
        msg.contains("POST /v1/auth/my-approle/login: HTTP 400"),
        "{msg}"
    );
}

#[tokio::test]
async fn approle_login_passes_through_non_auth_failures() {
    let (res, _server) = approle_login_with(503, r#"{"errors":["Vault is sealed"]}"#, "").await;
    assert!(matches!(res, Err(ProviderError::Sealed(_))), "{res:?}");
    let (res, _server) = approle_login_with(500, "", "").await;
    assert!(matches!(res, Err(ProviderError::Unavailable(_))), "{res:?}");
}

#[tokio::test]
async fn approle_login_rejects_success_without_auth_block() {
    let (res, _server) = approle_login_with(200, r#"{"data":{}}"#, "").await;
    match res {
        Err(ProviderError::Backend(m)) => assert_eq!(m, "auth response has no auth block"),
        other => panic!("unexpected {other:?}"),
    }
}

// ---------------------------------------------------------------- env proxies

/// Set by [`cleartext_requests_ignore_proxy_variables`] for its child process.
const CHILD_BASE: &str = "NOKEY_TEST_PROXY_CHILD_BASE";

/// `HTTP_PROXY` is read once per process, so the request runs in a child.
#[tokio::test]
async fn proxy_variable_child() {
    let Ok(base) = std::env::var(CHILD_BASE) else {
        return;
    };
    let req = Request::new(Method::GET, "/v1/x").header("x-vault-token", SECRET);
    assert_eq!(client(&base).send(req).await.unwrap().status, 200);
}

#[tokio::test]
async fn cleartext_requests_ignore_proxy_variables() {
    let target = MockServer::start().await;
    let proxy = MockServer::start().await;
    for server in [&target, &proxy] {
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
    }
    let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", "proxy_variable_child"]);
    child.env(CHILD_BASE, target.uri());
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        child.env(name, proxy.uri());
    }
    for name in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        child.env_remove(name);
    }
    let out = child.output().await.unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        proxy.received_requests().await.unwrap().len(),
        0,
        "the token went to the proxy in cleartext"
    );
    assert_eq!(target.received_requests().await.unwrap().len(), 1);
}

#[test]
fn a_ca_certificate_that_cannot_be_used_builds_no_client() {
    let timeout = Duration::from_secs(5);
    for (base, der) in [
        ("https://v.example.com", &b"not a certificate"[..]),
        ("http://127.0.0.1:8200", &[]),
    ] {
        let err = HttpClient::with_ca(base, timeout, Some(der)).unwrap_err();
        assert!(matches!(err, ProviderError::Backend(_)), "{err:?}");
    }
}
