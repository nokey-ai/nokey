//! Failure model of the Vault-family provider: captured server errors,
//! token expiry, redirects, leaks, and what the audit log shows.
#![cfg(feature = "remote-vault")]

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use nokey_provider::error::ProviderError;
use nokey_provider::remote::auth::{AppRoleAuth, Authenticator, TokenAuth};
use nokey_provider::remote::naming::NameScheme;
use nokey_provider::remote::vault::{
    Flavour, KvVersion, RenewPolicy, VaultKvConfig, VaultKvProvider,
};
use nokey_provider::traits::SecretProvider;
use support::Fault;
use zeroize::Zeroizing;

fn token(t: &str) -> Arc<dyn Authenticator> {
    Arc::new(TokenAuth::new(Zeroizing::new(t.to_string())))
}

fn approle() -> Arc<dyn Authenticator> {
    Arc::new(AppRoleAuth::new(
        "approle",
        Zeroizing::new("role".into()),
        Zeroizing::new("secret-id".into()),
    ))
}

fn provider(
    addr: &str,
    auth: Arc<dyn Authenticator>,
    f: impl FnOnce(&mut VaultKvConfig),
) -> VaultKvProvider {
    let mut cfg = VaultKvConfig::new(addr, Flavour::OpenBao);
    f(&mut cfg);
    VaultKvProvider::new(cfg, auth).unwrap()
}

fn kind(e: &ProviderError) -> &'static str {
    match e {
        ProviderError::NotFound(_) => "NotFound",
        ProviderError::AccessDenied(_) => "PermissionDenied",
        ProviderError::Unavailable(_) => "Unavailable",
        ProviderError::Sealed(_) => "Sealed",
        ProviderError::AuthExpired(_) => "AuthExpired",
        ProviderError::Conflict(_) => "Conflict",
        ProviderError::Unsupported(_) => "Unsupported",
        ProviderError::InvalidKey(_) => "InvalidKey",
        _ => "Other",
    }
}

/// Bodies copied verbatim from the captures of OpenBao 2.7.3 and Vault 2.2.2.
const CAPTURED: &[(&str, u16, &str, &str)] = &[
    (
        "403 policy denial (both)",
        403,
        r#"{"errors":["1 error occurred:\n\t* permission denied\n\n"]}"#,
        "PermissionDenied",
    ),
    (
        "403 expired token (Vault)",
        403,
        r#"{"errors":["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]}"#,
        "AuthExpired",
    ),
    ("404 missing (both)", 404, r#"{"errors":[]}"#, "NotFound"),
    (
        "404 namespace not found (OpenBao)",
        404,
        r#"{"errors":["namespace not found"]}"#,
        "NotFound",
    ),
    (
        "429 rate limit quota (both)",
        429,
        r#"{"errors":["request path \"secret/data/nokey/API_KEY\": rate limit quota exceeded"]}"#,
        "Unavailable",
    ),
    (
        "503 sealed (both)",
        503,
        r#"{"errors":["Vault is sealed"]}"#,
        "Sealed",
    ),
    (
        "500 internal",
        500,
        r#"{"errors":["internal error"]}"#,
        "Unavailable",
    ),
    (
        "412 perf-standby index not present (docs)",
        412,
        r#"{"errors":["required index state not present"]}"#,
        "Unavailable",
    ),
    (
        "405 unsupported operation",
        405,
        r#"{"errors":["unsupported operation"]}"#,
        "Unsupported",
    ),
];

#[tokio::test]
async fn captured_errors_map_to_the_taxonomy() {
    let (server, fake, root) = support::fake_vault().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    p.set_raw(None, "API_KEY", b"v", None).await.unwrap();
    for (label, status, body, want) in CAPTURED {
        fake.state.lock().unwrap().fault = Fault::Status(*status, (*body).to_string());
        let err = p.get_raw(None, "API_KEY").await.unwrap_err();
        assert_eq!(kind(&err), *want, "{label}: {err:?}");
    }
    fake.state.lock().unwrap().fault = Fault::Status(
        400,
        r#"{"errors":["check-and-set parameter did not match the current version"]}"#.into(),
    );
    let err = p.set_raw(None, "API_KEY", b"v", None).await.unwrap_err();
    assert_eq!(kind(&err), "Conflict", "{err:?}");
}

#[tokio::test]
async fn transport_failure_is_unavailable() {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let p = provider(&format!("http://127.0.0.1:{port}"), token("t"), |_| {});
    let err = p.get_raw(None, "API_KEY").await.unwrap_err();
    assert_eq!(kind(&err), "Unavailable", "{err:?}");
}

/// A standby (or anything else) answering 307 must not receive nor forward
/// the token to the redirect target.
#[tokio::test]
async fn redirects_are_not_followed() {
    let (server, fake, root) = support::fake_vault().await;
    let elsewhere = wiremock::MockServer::start().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    p.set_raw(None, "API_KEY", b"v", None).await.unwrap();
    fake.state.lock().unwrap().fault =
        Fault::Redirect(format!("{}/v1/secret/data/nokey/API_KEY", elsewhere.uri()));
    let err = p.get_raw(None, "API_KEY").await.unwrap_err();
    assert_eq!(kind(&err), "Unavailable", "{err:?}");
    assert!(elsewhere.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn names_cannot_leave_the_prefix() {
    let (server, fake, root) = support::fake_vault().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    for bad in ["../../sys/seal", "a/b", "%2e%2e", ".."] {
        let err = p.get_raw(None, bad).await.unwrap_err();
        assert_eq!(kind(&err), "InvalidKey", "{bad}: {err:?}");
        let err = p.get_raw(Some(bad), "OK").await.unwrap_err();
        assert_eq!(kind(&err), "InvalidKey", "ns {bad}: {err:?}");
    }
    assert!(
        fake.state.lock().unwrap().log.is_empty(),
        "a request was sent"
    );
}

/// A value must not reach error text, `Debug` output, or the provider's own
/// `Debug`, even when the server echoes the request body in its error.
#[tokio::test]
async fn no_secret_in_errors_or_debug() {
    const SENTINEL: &str = "SENTINEL-c0ffee-value";
    let (server, fake, root) = support::fake_vault().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    p.set_raw(None, "API_KEY", SENTINEL.as_bytes(), None)
        .await
        .unwrap();
    let mut shown = vec![format!("{p:?}"), format!("{:?}", token(&root))];
    for (_, status, _, _) in CAPTURED {
        let echo = format!(r#"{{"errors":["bad request body: {{\"value\":\"{SENTINEL}\"}}"]}}"#);
        fake.state.lock().unwrap().fault = Fault::Status(*status, echo.clone());
        let e = p
            .set_raw(None, "API_KEY", SENTINEL.as_bytes(), None)
            .await
            .unwrap_err();
        shown.push(format!("{e} {e:?}"));
        fake.state.lock().unwrap().fault = Fault::Status(400, echo);
        let e = p
            .set_raw(None, "API_KEY", SENTINEL.as_bytes(), None)
            .await
            .unwrap_err();
        shown.push(format!("{e} {e:?}"));
    }
    // A stored non-string field must not be echoed by the JSON decoder.
    fake.state.lock().unwrap().fault = Fault::None;
    fake.state.lock().unwrap().kv.insert(
        "nokey/NUM".into(),
        vec![Some(serde_json::json!({"value": 424242424242_u64}))],
    );
    let e = p.get_raw(None, "NUM").await.unwrap_err();
    shown.push(format!("{e} {e:?}"));
    for s in &shown {
        assert!(!s.contains(SENTINEL), "value leaked: {s}");
        assert!(!s.contains(&root), "token leaked: {s}");
        assert!(!s.contains("424242424242"), "value leaked: {s}");
    }
}

/// Reads spread over time, as in a long `exec` that resolves secrets as it
/// goes. Returns the outcome of each read and (logins, renewals).
async fn timeline(
    auth: &'static str,
    ttl: u64,
    max: u64,
    renew: RenewPolicy,
) -> (Vec<&'static str>, usize, usize) {
    let (server, fake, root) = support::fake_vault().await;
    let seed = provider(&server.uri(), token(&root), |_| {});
    seed.set_raw(None, "API_KEY", b"v", None).await.unwrap();
    let (ttl, max) = (Duration::from_secs(ttl), Duration::from_secs(max));
    let a = match auth {
        "token" => token(&fake.state.lock().unwrap().issue(ttl, max, true)),
        _ => {
            fake.state.lock().unwrap().approle_ttl = (ttl, max);
            approle()
        }
    };
    let p = provider(&server.uri(), a, |c| c.renew = renew);
    let mut out = Vec::new();
    for step in 0..4 {
        if step > 0 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        out.push(match p.get_raw(None, "API_KEY").await {
            Ok(_) => "ok",
            Err(e) => kind(&e),
        });
    }
    let st = fake.state.lock().unwrap();
    (out, st.logins, st.renewals)
}

/// The renewal decision, observed: reads at 0 s, 1.5 s, 3 s and 4.5 s.
#[tokio::test]
async fn token_renewal_strategies_mid_exec() {
    let both = RenewPolicy {
        ahead: true,
        reauth_on_expiry: true,
    };
    let ahead = RenewPolicy {
        ahead: true,
        reauth_on_expiry: false,
    };
    let reauth = RenewPolicy {
        ahead: false,
        reauth_on_expiry: true,
    };
    let runs = [
        ("token ttl=2s max=60s", "token", 2, 60, both),
        ("token ttl=2s max=60s", "token", 2, 60, reauth),
        ("approle ttl=2s max=2s", "approle", 2, 2, ahead),
        ("approle ttl=2s max=2s", "approle", 2, 2, reauth),
        ("approle ttl=2s max=2s", "approle", 2, 2, both),
    ];
    let handles: Vec<_> = runs
        .iter()
        .map(|&(_, a, t, m, r)| tokio::spawn(timeline(a, t, m, r)))
        .collect();
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.unwrap());
    }
    let mut table = String::from("credential | ahead | reauth | reads | logins | renewals\n");
    for ((label, _, _, _, r), (reads, logins, renewals)) in runs.iter().zip(&results) {
        table.push_str(&format!(
            "{label} | {} | {} | {} | {logins} | {renewals}\n",
            r.ahead,
            r.reauth_on_expiry,
            reads.join(",")
        ));
    }
    eprintln!("{table}");
    let reads: Vec<&Vec<&str>> = results.iter().map(|r| &r.0).collect();
    assert_eq!(reads[0], &vec!["ok"; 4], "{table}");
    assert_eq!(
        reads[1],
        &vec!["ok", "ok", "AuthExpired", "AuthExpired"],
        "{table}"
    );
    assert_eq!(reads[2][..2], ["ok", "ok"], "{table}");
    assert!(reads[2][2..].iter().all(|r| *r == "AuthExpired"), "{table}");
    assert_eq!(reads[3], &vec!["ok"; 4], "{table}");
    assert_eq!(reads[4], &vec!["ok"; 4], "{table}");
}

/// Live servers: an expired token reads as AuthExpired on both, although
/// OpenBao's 403 body does not say "invalid token"; a policy denial with a
/// live token reads as PermissionDenied.
#[tokio::test]
async fn live_expiry_and_denial_are_told_apart() {
    for (bin, flavour) in [("bao", Flavour::OpenBao), ("vault", Flavour::Vault)] {
        let Some(server) = support::dev_server(bin, false) else {
            continue;
        };
        let root = provider(&server.addr, token("root"), |c| c.flavour = flavour);
        root.set_raw(None, "ALLOWED", b"a", None).await.unwrap();
        root.set_raw(None, "FORBIDDEN", b"f", None).await.unwrap();
        let policy =
            r#"{"policy":"path \"secret/data/nokey/ALLOWED\" { capabilities = [\"read\"] }"}"#;
        assert_eq!(
            server
                .root("PUT", "/v1/sys/policies/acl/ro", Some(policy))
                .0,
            204
        );
        let (_, body) = server.root(
            "POST",
            "/v1/auth/token/create",
            Some(r#"{"policies":["ro"],"ttl":"2s","renewable":false}"#),
        );
        let child: serde_json::Value = serde_json::from_str(&body).unwrap();
        let child = child["auth"]["client_token"].as_str().unwrap().to_string();
        let p = provider(&server.addr, token(&child), |c| c.flavour = flavour);
        assert_eq!(p.get_raw(None, "ALLOWED").await.unwrap().as_slice(), b"a");
        let e = p.get_raw(None, "FORBIDDEN").await.unwrap_err();
        assert_eq!(kind(&e), "PermissionDenied", "{bin}: {e:?}");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let e = p.get_raw(None, "ALLOWED").await.unwrap_err();
        assert_eq!(kind(&e), "AuthExpired", "{bin}: {e:?}");
    }
}

/// Vault OSS ignores `X-Vault-Namespace` and would serve the root
/// namespace. With the namespace in the path, a wrong namespace fails.
#[tokio::test]
async fn wrong_server_namespace_fails_closed() {
    for bin in ["bao", "vault"] {
        let Some(server) = support::dev_server(bin, false) else {
            continue;
        };
        let root = provider(&server.addr, token("root"), |_| {});
        root.set_raw(None, "API_KEY", b"root-ns-value", None)
            .await
            .unwrap();
        let p = provider(&server.addr, token("root"), |c| {
            c.server_namespace = Some("ghost".into())
        });
        let e = p.get_raw(None, "API_KEY").await.unwrap_err();
        assert_eq!(kind(&e), "NotFound", "{bin}: {e:?}");
    }
}

#[tokio::test]
async fn check_and_set_and_versions_on_live_servers() {
    for bin in ["bao", "vault"] {
        let Some(server) = support::dev_server(bin, false) else {
            continue;
        };
        let p = provider(&server.addr, token("root"), |_| {});
        let v = p.versioned().expect("kv2 provider is versioned");
        assert_eq!(v.set_cas(None, "K", b"one", 0).await.unwrap(), 1);
        let e = v.set_cas(None, "K", b"again", 0).await.unwrap_err();
        assert_eq!(kind(&e), "Conflict", "{bin}: {e:?}");
        assert_eq!(v.set_cas(None, "K", b"two", 1).await.unwrap(), 2);
        assert_eq!(
            v.get_version(None, "K", 1).await.unwrap().as_slice(),
            b"one"
        );
        assert_eq!(p.get_raw(None, "K").await.unwrap().as_slice(), b"two");
        let kv1 = provider(&server.addr, token("root"), |c| {
            c.mount = "kv1".into();
            c.kv = KvVersion::V1;
        });
        assert!(
            kv1.versioned().is_none(),
            "{bin}: kv1 must not claim versions"
        );
    }
}

fn data_paths(paths: &[String]) -> BTreeSet<String> {
    paths
        .iter()
        .filter(|p| p.starts_with("secret/"))
        .cloned()
        .collect()
}

/// What the server's audit device recorded for one `get_many` of two of
/// four secrets, and for the rejected path-field scheme.
#[tokio::test]
async fn audit_log_shows_only_referenced_paths() {
    for (bin, flavour) in [("bao", Flavour::OpenBao), ("vault", Flavour::Vault)] {
        let Some(server) = support::dev_server(bin, true) else {
            continue;
        };
        let seed = provider(&server.addr, token("root"), |_| {});
        for k in ["A", "B", "C", "D"] {
            seed.set_raw(None, k, b"x", None).await.unwrap();
        }
        let body = r#"{"data":{"user":"u","password":"p"}}"#;
        assert_eq!(
            server
                .root("POST", "/v1/secret/data/nokey/db", Some(body))
                .0,
            200
        );

        let mark = server.audited_paths().len();
        let p = provider(&server.addr, token("root"), |_| {});
        p.get_many_raw(None, &["A".to_string(), "C".to_string()])
            .await
            .unwrap();
        let after = server.audited_paths()[mark..].to_vec();
        let want: BTreeSet<String> = ["secret/data/nokey/A", "secret/data/nokey/C"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(data_paths(&after), want, "{bin}: {after:?}");
        assert!(
            after
                .iter()
                .all(|p| p.starts_with("secret/data/nokey/") || p == "auth/token/lookup-self"),
            "{bin}: unexpected request {after:?}"
        );
        eprintln!("{bin} flat get_many(A,C) audited: {after:?}");

        // Path-field: asking for one field reads the whole object.
        let mark = server.audited_paths().len();
        let pf = provider(&server.addr, token("root"), |c| {
            c.scheme = NameScheme::PathField;
            c.flavour = flavour;
        });
        assert_eq!(pf.get_raw(None, "db.user").await.unwrap().as_slice(), b"u");
        let after = server.audited_paths()[mark..].to_vec();
        eprintln!("{bin} path-field get(db.user) audited: {after:?}");
        assert!(after.contains(&"secret/data/nokey/db".to_string()));

        // Path-field list reads every object to learn its fields.
        let mark = server.audited_paths().len();
        let names = pf.list_keys(None).await.unwrap();
        let reads = server.audited_paths()[mark..]
            .iter()
            .filter(|p| p.starts_with("secret/data/"))
            .count();
        eprintln!("{bin} path-field list -> {names:?} with {reads} data reads");
        assert_eq!(reads, 5, "{bin}");
    }
}

/// Bodies copied verbatim from OpenBao 2.7.4 and Vault 2.2.2. Only
/// `{"errors":[]}` means "nothing stored here yet"; the others mean nokey
/// asked in the wrong place, and "no secrets" would hide that.
#[tokio::test]
async fn a_404_that_is_not_an_empty_folder_fails_the_listing() {
    let (server, fake, root) = support::fake_vault().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    let answer = |body: &str| {
        fake.state.lock().unwrap().fault = Fault::Status(404, body.to_string());
    };
    answer(r#"{"errors":[]}"#);
    assert!(p.list_keys(None).await.unwrap().is_empty());
    for (label, body) in [
        (
            "no such mount (both)",
            r#"{"errors":["no handler for route \"nomount/metadata/nokey/\". route entry not found."]}"#,
        ),
        (
            "namespace header refused (OpenBao)",
            r#"{"errors":["namespace not found"]}"#,
        ),
        (
            "KV v1 path on a v2 mount (Vault)",
            r#"{"request_id":"r","data":null,"warnings":["Invalid path for a versioned K/V secrets engine."],"auth":null}"#,
        ),
        ("not a Vault server", "<html>404</html>"),
    ] {
        answer(body);
        let listed = p.list_keys(None).await;
        assert!(
            matches!(listed, Err(ProviderError::Backend(_))),
            "{label}: {listed:?}"
        );
    }
}

#[tokio::test]
async fn a_wrong_mount_namespace_or_kv_version_fails_the_listing_on_live_servers() {
    type Change = fn(&mut VaultKvConfig);
    for bin in ["bao", "vault"] {
        let Some(server) = support::dev_server(bin, false) else {
            continue;
        };
        let wrong: [(&str, Change); 3] = [
            ("mount", |c| c.mount = "nomount".into()),
            ("namespace", |c| c.server_namespace = Some("ghost".into())),
            ("kv version", |c| c.kv = KvVersion::V1),
        ];
        for (what, change) in wrong {
            let p = provider(&server.addr, token("root"), change);
            let listed = p.list_keys(None).await;
            assert!(listed.is_err(), "{bin}, wrong {what}: {listed:?}");
        }
    }
}

/// Another tool can store an entry in the folder whose name nokey would not
/// accept. When one ends a page, its name is the cursor for the next page.
/// The page sizes put every entry at a page end, and end the listing both on a
/// full page and on a short one.
#[tokio::test]
async fn paged_listing_survives_entries_nokey_cannot_name() {
    let Some(server) = support::dev_server("bao", false) else {
        return;
    };
    let names = ["A", "B", "a-b", "a.b", "b"];
    // `x+y`, `x&y`, `x#y`, `x%y` and `x y`, plus a folder.
    let foreign = ["x+y", "x&y", "x%23y", "x%25y", "x%20y", "a/NESTED"];
    for entry in names.iter().chain(&foreign) {
        let path = format!("/v1/secret/data/nokey/{entry}");
        let (status, body) = server.root("POST", &path, Some(r#"{"data":{"value":"v"}}"#));
        assert_eq!(status, 200, "{entry}: {body}");
    }
    for size in 1..=12 {
        let p = provider(&server.addr, token("root"), |c| c.list_page_size = size);
        let listed = p.list_keys(None).await;
        assert!(
            matches!(&listed, Ok(l) if *l == names),
            "page size {size}: {listed:?}"
        );
    }
}

/// Every request carries the token, also the ones without a body. A server or
/// proxy that repeats the request in its error must not put the token there.
#[tokio::test]
async fn an_echoed_token_never_reaches_an_error() {
    let (server, fake, root) = support::fake_vault().await;
    let p = provider(&server.uri(), token(&root), |_| {});
    p.set_raw(None, "API_KEY", b"v", None).await.unwrap();
    let keys = ["API_KEY".to_string(), "OTHER".to_string()];
    for status in [400, 403, 404, 405, 429, 500, 503] {
        let echo = format!(r#"{{"errors":["bad request: X-Vault-Token: {root}, sealed"]}}"#);
        fake.state.lock().unwrap().fault = Fault::Status(status, echo);
        for (operation, err) in [
            ("get", p.get_raw(None, "API_KEY").await.unwrap_err()),
            ("get_many", p.get_many_raw(None, &keys).await.unwrap_err()),
            ("list", p.list_keys(None).await.unwrap_err()),
            (
                "set",
                p.set_raw(None, "API_KEY", b"v", None).await.unwrap_err(),
            ),
            ("delete", p.delete_raw(None, "API_KEY").await.unwrap_err()),
        ] {
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains(&root), "{status} on {operation}: {shown}");
        }
    }
}
