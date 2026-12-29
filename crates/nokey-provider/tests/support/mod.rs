//! Servers for the provider conformance suite: live `bao`/`vault` dev
//! servers, wiremock fakes of Vault KV v2 and AWS Secrets Manager, and a
//! latency proxy.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Respond, ResponseTemplate, matchers::any};

// ---------------------------------------------------------------- live servers

/// A `bao` or `vault` dev server on a free port, killed on drop.
pub struct DevServer {
    child: Child,
    pub addr: String,
    pub audit_log: Option<PathBuf>,
    _home: tempfile::TempDir,
}

impl Drop for DevServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

/// Starts `bin` in dev mode with root token `root`. Returns `None` (and says
/// so) when the binary is missing, unless `NOKEY_REQUIRE_LIVE=1`.
pub fn dev_server(bin: &str, with_audit: bool) -> Option<DevServer> {
    if !on_path(bin) {
        assert!(
            std::env::var("NOKEY_REQUIRE_LIVE").as_deref() != Ok("1"),
            "{bin} not on PATH and NOKEY_REQUIRE_LIVE=1"
        );
        eprintln!("SKIP: {bin} not on PATH");
        return None;
    }
    // OpenBao 2.7 dev servers that start in the same instant can stall at
    // "Initializing version history cache"; start one at a time.
    static START: Mutex<()> = Mutex::new(());
    let _one_at_a_time = START
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let home = tempfile::tempdir().unwrap();
    let audit = home.path().join("audit.log");
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home.path())
        .args(["server", "-dev", "-dev-root-token-id=root"])
        .arg(format!("-dev-listen-address=127.0.0.1:{port}"))
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(home.path().join("server.log")).unwrap());
    // OpenBao refuses to enable audit devices over the API.
    if with_audit && bin == "bao" {
        let hcl = home.path().join("audit.hcl");
        std::fs::write(
            &hcl,
            format!(
                "audit \"file\" \"file\" {{\n  options = {{ file_path = {:?} }}\n}}\n",
                audit.display().to_string()
            ),
        )
        .unwrap();
        cmd.arg(format!("-config={}", hcl.display()));
    }
    let child = cmd.spawn().unwrap();
    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(20);
    while raw(&addr, "GET", "/v1/sys/health", None, None).map(|r| r.0) != Some(200) {
        assert!(
            Instant::now() < deadline,
            "{bin} dev server did not start: {}",
            std::fs::read_to_string(home.path().join("server.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    if with_audit && bin == "vault" {
        let body = json!({"type":"file","options":{"file_path": audit}}).to_string();
        let (s, _) = raw(
            &addr,
            "PUT",
            "/v1/sys/audit/file",
            Some("root"),
            Some(&body),
        )
        .unwrap();
        assert_eq!(s, 204, "enable vault audit");
    }
    let (s, _) = raw(
        &addr,
        "POST",
        "/v1/sys/mounts/kv1",
        Some("root"),
        Some(r#"{"type":"kv","options":{"version":"1"}}"#),
    )
    .unwrap();
    assert_eq!(s, 204, "mount kv1");
    Some(DevServer {
        child,
        addr: format!("http://{addr}"),
        audit_log: with_audit.then_some(audit),
        _home: home,
    })
}

impl DevServer {
    pub fn root(&self, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        raw(
            self.addr.trim_start_matches("http://"),
            method,
            path,
            Some("root"),
            body,
        )
        .unwrap()
    }

    /// Request paths recorded by the audit device (`type: request`).
    pub fn audited_paths(&self) -> Vec<String> {
        let path = self
            .audit_log
            .as_ref()
            .expect("server started without audit");
        read_audit(path)
    }
}

pub fn read_audit(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["type"] == "request")
        .filter_map(|v| v["request"]["path"].as_str().map(str::to_owned))
        .collect()
}

/// Minimal blocking HTTP/1.1 client for fixtures (no reqwest in default builds).
pub fn raw(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let body = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(t) = token {
        req.push_str(&format!("X-Vault-Token: {t}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let status = out.split_whitespace().nth(1)?.parse().ok()?;
    let body = out
        .split_once("\r\n\r\n")
        .map(|x| x.1.to_string())
        .unwrap_or_default();
    Some((status, body))
}

// ---------------------------------------------------------------- fake Vault

/// What the fake does to KV requests, to inject captured failures.
#[derive(Clone, Default)]
pub enum Fault {
    #[default]
    None,
    /// Answer every KV request with this status and body.
    Status(u16, String),
    /// Answer every KV request with a redirect to another host.
    Redirect(String),
}

pub struct TokenState {
    expires: Instant,
    max: Instant,
    ttl: Duration,
    renewable: bool,
}

#[derive(Default)]
pub struct VaultState {
    /// path -> versions (None = soft-deleted).
    pub kv: BTreeMap<String, Vec<Option<Value>>>,
    pub tokens: BTreeMap<String, TokenState>,
    pub fault: Fault,
    /// `METHOD path` of every request, in order.
    pub log: Vec<String>,
    pub logins: usize,
    pub renewals: usize,
    /// TTL and max TTL for tokens issued by AppRole login.
    pub approle_ttl: (Duration, Duration),
    next: usize,
}

impl VaultState {
    pub fn issue(&mut self, ttl: Duration, max: Duration, renewable: bool) -> String {
        self.next += 1;
        let tok = format!("fake-token-{}", self.next);
        let now = Instant::now();
        self.tokens.insert(
            tok.clone(),
            TokenState {
                expires: now + ttl,
                max: now + max,
                ttl,
                renewable,
            },
        );
        tok
    }
}

#[derive(Clone)]
pub struct FakeVault {
    pub state: Arc<Mutex<VaultState>>,
}

fn denied() -> ResponseTemplate {
    // OpenBao's shape: no "invalid token" hint.
    ResponseTemplate::new(403).set_body_string(r#"{"errors":["permission denied"]}"#)
}

fn errors(status: u16) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_string(r#"{"errors":[]}"#)
}

impl Respond for FakeVault {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let mut st = self.state.lock().unwrap();
        let path = req.url.path().trim_start_matches("/v1/").to_string();
        let method = req.method.as_str().to_string();
        st.log.push(format!("{method} {path}"));
        let now = Instant::now();

        if path.starts_with("auth/approle/login") {
            st.logins += 1;
            let (ttl, max) = st.approle_ttl;
            let tok = st.issue(ttl, max, true);
            return ResponseTemplate::new(200).set_body_json(json!({
                "auth": {"client_token": tok, "lease_duration": ttl.as_secs(), "renewable": true}
            }));
        }
        let token = req
            .headers
            .get("x-vault-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let live = st.tokens.get(&token).is_some_and(|t| t.expires > now);
        if !live {
            return denied();
        }
        if path == "auth/token/lookup-self" {
            let t = &st.tokens[&token];
            return ResponseTemplate::new(200).set_body_json(json!({
                "data": {"ttl": (t.expires - now).as_secs(), "renewable": t.renewable}
            }));
        }
        if path == "auth/token/renew-self" {
            st.renewals += 1;
            let t = st.tokens.get_mut(&token).unwrap();
            if !t.renewable {
                return ResponseTemplate::new(400)
                    .set_body_string(r#"{"errors":["lease is not renewable"]}"#);
            }
            t.expires = (now + t.ttl).min(t.max);
            let left = (t.expires - now).as_secs();
            return ResponseTemplate::new(200).set_body_json(json!({
                "auth": {"client_token": token, "lease_duration": left, "renewable": true}
            }));
        }
        match st.fault.clone() {
            Fault::None => {}
            Fault::Status(code, body) => return ResponseTemplate::new(code).set_body_string(body),
            Fault::Redirect(to) => {
                return ResponseTemplate::new(307).insert_header("location", to.as_str());
            }
        }
        let Some((mount, rest)) = path.split_once('/') else {
            return errors(404);
        };
        if mount != "secret" {
            return errors(404);
        }
        let (kind, p) = rest.split_once('/').unwrap_or((rest, ""));
        let p = p.trim_end_matches('/').to_string();
        let list = req
            .url
            .query_pairs()
            .any(|(k, v)| k == "list" && v == "true");
        match (method.as_str(), kind) {
            ("GET", "metadata") if list => {
                let prefix = format!("{p}/");
                let mut keys: Vec<String> = st
                    .kv
                    .keys()
                    .filter_map(|k| k.strip_prefix(&prefix))
                    .map(|rest| match rest.split_once('/') {
                        Some((dir, _)) => format!("{dir}/"),
                        None => rest.to_string(),
                    })
                    .collect();
                keys.dedup();
                if keys.is_empty() {
                    return errors(404);
                }
                ResponseTemplate::new(200).set_body_json(json!({"data": {"keys": keys}}))
            }
            ("GET", "metadata") => match st.kv.get(&p) {
                Some(_) => ResponseTemplate::new(200).set_body_json(json!({"data": {}})),
                None => errors(404),
            },
            ("DELETE", "metadata") => {
                st.kv.remove(&p);
                ResponseTemplate::new(204)
            }
            ("GET", "data") => {
                let want: Option<usize> = req
                    .url
                    .query_pairs()
                    .find(|(k, _)| k == "version")
                    .and_then(|(_, v)| v.parse().ok());
                let Some(versions) = st.kv.get(&p) else {
                    return errors(404);
                };
                let v = want.unwrap_or(versions.len());
                match versions.get(v.wrapping_sub(1)).cloned().flatten() {
                    Some(data) => ResponseTemplate::new(200).set_body_json(json!({
                        "data": {"data": data, "metadata": {"version": v}}
                    })),
                    None => errors(404),
                }
            }
            ("POST" | "PUT", "data") => {
                let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                let current = st.kv.get(&p).map_or(0, Vec::len);
                if let Some(cas) = body["options"]["cas"].as_u64()
                    && cas as usize != current
                {
                    return ResponseTemplate::new(400).set_body_string(
                        r#"{"errors":["check-and-set parameter did not match the current version"]}"#,
                    );
                }
                let versions = st.kv.entry(p).or_default();
                versions.push(Some(body["data"].clone()));
                let v = versions.len();
                ResponseTemplate::new(200).set_body_json(json!({"data": {"version": v}}))
            }
            _ => errors(405),
        }
    }
}

/// Starts the fake and returns it with a root token valid for an hour.
pub async fn fake_vault() -> (MockServer, FakeVault, String) {
    let server = MockServer::start().await;
    let fake = FakeVault {
        state: Arc::new(Mutex::new(VaultState {
            approle_ttl: (Duration::from_secs(3600), Duration::from_secs(3600)),
            ..VaultState::default()
        })),
    };
    let root = fake.state.lock().unwrap().issue(
        Duration::from_secs(3600),
        Duration::from_secs(3600),
        true,
    );
    Mock::given(any())
        .respond_with(fake.clone())
        .mount(&server)
        .await;
    (server, fake, root)
}

// ---------------------------------------------------------------- fake AWS SM

#[derive(Clone, Default)]
pub struct FakeAws {
    pub secrets: Arc<Mutex<BTreeMap<String, Value>>>,
    pub log: Arc<Mutex<Vec<String>>>,
}

fn aws_err(kind: &str) -> ResponseTemplate {
    ResponseTemplate::new(400).set_body_json(json!({"__type": kind, "message": "fake"}))
}

pub const AWS_REGION: &str = "us-east-1";
pub const AWS_KEY_ID: &str = "AKIDEXAMPLE";
pub const AWS_SECRET_KEY: &str = "fake-secret-access-key";

/// The access key the fake accepts, with any session token.
#[cfg(feature = "remote-aws-sm")]
pub fn aws_credentials(
    session_token: Option<&str>,
) -> nokey_provider::remote::sigv4::AwsCredentials {
    let secret = |s: &str| zeroize::Zeroizing::new(s.to_string());
    nokey_provider::remote::sigv4::AwsCredentials {
        access_key_id: secret(AWS_KEY_ID),
        secret_access_key: secret(AWS_SECRET_KEY),
        session_token: session_token.map(secret),
    }
}

/// Whether the request is dated within five minutes and carries the signature
/// the fake's key gives for the headers and body that arrived.
#[cfg(feature = "remote-aws-sm")]
fn signed_by_fake_key(req: &wiremock::Request) -> bool {
    let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok());
    let date = header("x-amz-date").unwrap_or_default();
    let fresh = chrono::NaiveDateTime::parse_from_str(date, "%Y%m%dT%H%M%SZ")
        .is_ok_and(|at| (chrono::Utc::now().naive_utc() - at).num_seconds().abs() < 300);
    let signed = ["content-type", "host", "x-amz-target"].map(|n| (n, header(n).unwrap_or("")));
    let want = nokey_provider::remote::sigv4::Signer::new(
        aws_credentials(header("x-amz-security-token")),
        AWS_REGION,
        "secretsmanager",
    )
    .authorization("POST", date, &signed, &req.body);
    fresh && header("authorization") == Some(want.as_str())
}

impl Respond for FakeAws {
    fn respond(&self, req: &wiremock::Request) -> ResponseTemplate {
        let action = req
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("secretsmanager."))
            .unwrap_or("")
            .to_string();
        self.log.lock().unwrap().push(action.clone());
        #[cfg(feature = "remote-aws-sm")]
        if !signed_by_fake_key(req) {
            return aws_err("InvalidSignatureException");
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let mut db = self.secrets.lock().unwrap();
        let value_of = |name: &str, v: &Value| {
            let mut out =
                json!({"Name": name, "ARN": format!("arn:fake:{name}"), "VersionId": "v"});
            for f in ["SecretString", "SecretBinary"] {
                if let Some(x) = v.get(f) {
                    out[f] = x.clone();
                }
            }
            out
        };
        let stored = |b: &Value| {
            let mut v = json!({});
            for f in ["SecretString", "SecretBinary"] {
                if let Some(x) = b.get(f) {
                    v[f] = x.clone();
                }
            }
            v
        };
        match action.as_str() {
            "GetSecretValue" => {
                let id = body["SecretId"].as_str().unwrap_or("");
                match db.get(id) {
                    Some(v) => ResponseTemplate::new(200).set_body_json(value_of(id, v)),
                    None => aws_err("ResourceNotFoundException"),
                }
            }
            "BatchGetSecretValue" => {
                let mut values = Vec::new();
                let mut errs = Vec::new();
                for id in body["SecretIdList"].as_array().into_iter().flatten() {
                    let id = id.as_str().unwrap_or("");
                    match db.get(id) {
                        Some(v) => values.push(value_of(id, v)),
                        None => errs.push(json!({"SecretId": id, "ErrorCode": "ResourceNotFoundException", "Message": "fake"})),
                    }
                }
                ResponseTemplate::new(200)
                    .set_body_json(json!({"SecretValues": values, "Errors": errs}))
            }
            "PutSecretValue" => {
                let id = body["SecretId"].as_str().unwrap_or("").to_string();
                if !db.contains_key(&id) {
                    return aws_err("ResourceNotFoundException");
                }
                db.insert(id.clone(), stored(&body));
                ResponseTemplate::new(200).set_body_json(json!({"Name": id}))
            }
            "CreateSecret" => {
                let id = body["Name"].as_str().unwrap_or("").to_string();
                if db.contains_key(&id) {
                    return aws_err("ResourceExistsException");
                }
                db.insert(id.clone(), stored(&body));
                ResponseTemplate::new(200).set_body_json(json!({"Name": id}))
            }
            "DeleteSecret" => {
                let id = body["SecretId"].as_str().unwrap_or("");
                // From the API reference: "If you forcibly delete an already
                // deleted or nonexistent secret, the operation does not
                // return ResourceNotFoundException."
                let forced = body["ForceDeleteWithoutRecovery"] == true;
                match db.remove(id) {
                    None if !forced => aws_err("ResourceNotFoundException"),
                    _ => ResponseTemplate::new(200).set_body_json(json!({"Name": id})),
                }
            }
            "DescribeSecret" => {
                let id = body["SecretId"].as_str().unwrap_or("");
                match db.get(id) {
                    Some(_) => ResponseTemplate::new(200).set_body_json(json!({"Name": id})),
                    None => aws_err("ResourceNotFoundException"),
                }
            }
            "ListSecrets" => {
                let prefix = body["Filters"][0]["Values"][0].as_str().unwrap_or("");
                let start: usize = body["NextToken"]
                    .as_str()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(0);
                let all: Vec<&String> = db.keys().filter(|k| k.starts_with(prefix)).collect();
                // Small pages so the provider's pagination runs.
                let page: Vec<Value> = all
                    .iter()
                    .skip(start)
                    .take(2)
                    .map(|n| json!({"Name": n}))
                    .collect();
                let mut out = json!({"SecretList": page});
                if start + 2 < all.len() {
                    out["NextToken"] = json!((start + 2).to_string());
                }
                ResponseTemplate::new(200).set_body_json(out)
            }
            _ => aws_err("InvalidAction"),
        }
    }
}

pub async fn fake_aws() -> (MockServer, FakeAws) {
    let server = MockServer::start().await;
    let fake = FakeAws::default();
    Mock::given(any())
        .respond_with(fake.clone())
        .mount(&server)
        .await;
    (server, fake)
}

// ---------------------------------------------------------------- latency proxy

/// TCP proxy that delays every client-to-server read by `delay`: one HTTP
/// request on a keep-alive connection pays it once.
pub async fn latency_proxy(upstream: String, delay: Duration) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let Ok(mut server) = tokio::net::TcpStream::connect(&upstream).await else {
                    return;
                };
                let (mut cr, mut cw) = client.split();
                let (mut sr, mut sw) = server.split();
                let up = async {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        let n = cr.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            let _ = sw.shutdown().await;
                            return;
                        }
                        tokio::time::sleep(delay).await;
                        if sw.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                };
                let down = tokio::io::copy(&mut sr, &mut cw);
                let _ = tokio::join!(up, down);
            });
        }
    });
    format!("http://{addr}")
}
