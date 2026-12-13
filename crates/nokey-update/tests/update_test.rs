use std::collections::BTreeMap;
use std::io::{Cursor, Read as _, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::GzEncoder;
use nokey_update::{
    Asset, DEFAULT_BASE_URL, MAX_DOWNLOAD, REPO, Release, UpdateClient, archive_name,
    homebrew_managed, is_release, newer, replace_path,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[derive(Clone, Debug)]
struct RecordedRequest {
    path: String,
    headers: BTreeMap<String, String>,
}

enum MockResponse {
    Static {
        status: u16,
        reason: &'static str,
        body: Vec<u8>,
        extra_headers: Vec<(String, String)>,
    },
    StreamZeroes {
        total_bytes: usize,
    },
}

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: JoinHandle<()>,
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn start_mock_server<F>(responder: F) -> MockServer
where
    F: Fn(&str) -> MockResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let requests_clone = Arc::clone(&requests);
    let responder = Arc::new(responder);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let requests = Arc::clone(&requests_clone);
            let responder = Arc::clone(&responder);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_text = String::from_utf8_lossy(&buf);
                let mut lines = req_text.split("\r\n");
                let request_line = lines.next().unwrap_or_default();
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                let mut headers = BTreeMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                requests.lock().unwrap().push(RecordedRequest {
                    path: path.clone(),
                    headers,
                });

                match responder(&path) {
                    MockResponse::Static {
                        status,
                        reason,
                        body,
                        extra_headers,
                    } => {
                        let mut head = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                            body.len()
                        );
                        for (k, v) in extra_headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str("\r\n");
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    MockResponse::StreamZeroes { total_bytes } => {
                        let head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
                        if stream.write_all(head.as_bytes()).await.is_err() {
                            return;
                        }
                        let chunk = vec![0u8; 1 << 20];
                        let mut remaining = total_bytes;
                        while remaining > 0 {
                            let n = remaining.min(chunk.len());
                            if stream.write_all(&chunk[..n]).await.is_err() {
                                return;
                            }
                            remaining -= n;
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });

    MockServer {
        base_url,
        requests,
        handle,
    }
}

fn make_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tw = tar::Builder::new(gz);
    for (name, data) in files {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(0o755);
        hdr.set_size(data.len() as u64);
        tw.append_data(&mut hdr, *name, *data).unwrap();
    }
    tw.finish().unwrap();
    let gz = tw.into_inner().unwrap();
    gz.finish().unwrap()
}

fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default();
        for (name, data) in files {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    cur.into_inner()
}

async fn fake_release(
    tag: &str,
    archives: BTreeMap<String, Vec<u8>>,
    tamper: bool,
) -> (MockServer, UpdateClient) {
    let tag_owned = tag.to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    drop(listener);

    // Build checksums and routes using a real bound server.
    let mut sums = String::new();
    let mut routes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut assets = Vec::new();

    // Start the server first so we know its exact URL for asset download URLs.
    let state: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let state_ref = Arc::clone(&state);

    let srv = start_mock_server(move |path| {
        if let Some(body) = state_ref.lock().unwrap().get(path) {
            MockResponse::Static {
                status: 200,
                reason: "OK",
                body: body.clone(),
                extra_headers: vec![],
            }
        } else {
            MockResponse::Static {
                status: 404,
                reason: "Not Found",
                body: b"not found".to_vec(),
                extra_headers: vec![],
            }
        }
    })
    .await;

    for (name, data) in archives {
        let digest = hex::encode(Sha256::digest(&data));
        sums.push_str(&format!("{digest}  {name}\n"));
        assets.push(Asset {
            name: name.clone(),
            url: format!("{}/dl/{name}", srv.base_url),
        });
        let served = if tamper {
            let mut tampered = vec![b'x'];
            tampered.extend_from_slice(&data);
            tampered
        } else {
            data
        };
        routes.insert(format!("/dl/{name}"), served);
    }

    assets.push(Asset {
        name: "checksums.txt".to_string(),
        url: format!("{}/dl/checksums.txt", srv.base_url),
    });
    routes.insert("/dl/checksums.txt".to_string(), sums.into_bytes());

    let rel = Release {
        tag_name: tag_owned,
        assets,
    };
    routes.insert(
        format!("/repos/{REPO}/releases/latest"),
        serde_json::to_vec(&rel).unwrap(),
    );

    *state.lock().unwrap() = routes;
    let _ = base_url;

    let client = UpdateClient::with_base_url(&srv.base_url).unwrap();
    (srv, client)
}

#[test]
fn constants_and_archive_names() {
    assert_eq!(REPO, "nokey-ai/nokey");
    assert_eq!(DEFAULT_BASE_URL, "https://api.github.com");
    assert_eq!(MAX_DOWNLOAD, 200 << 20);

    assert_eq!(
        archive_name("1.2.3", "darwin", "arm64"),
        "nokey_1.2.3_darwin_arm64.tar.gz"
    );
    assert_eq!(
        archive_name("1.2.3", "linux", "amd64"),
        "nokey_1.2.3_linux_amd64.tar.gz"
    );
    assert_eq!(
        archive_name("1.2.3", "windows", "amd64"),
        "nokey_1.2.3_windows_amd64.zip"
    );
}

#[tokio::test]
async fn latest_and_download_tar_gz_and_checks_headers() {
    let bin = b"new nokey binary";
    let name = archive_name("1.2.3", "darwin", "arm64");
    let mut archives = BTreeMap::new();
    archives.insert(
        name,
        make_tar_gz(&[("README.md", b"readme"), ("nokey", bin)]),
    );
    let (srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    assert_eq!(rel.version(), "1.2.3");

    let got = client.download(&rel, "darwin", "arm64").await.unwrap();
    assert_eq!(got, bin);

    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].path, format!("/repos/{REPO}/releases/latest"));
    assert_eq!(reqs[1].path, "/dl/checksums.txt");
    assert_eq!(
        reqs[2].path,
        format!("/dl/{}", archive_name("1.2.3", "darwin", "arm64"))
    );
    for req in reqs.iter() {
        assert_eq!(
            req.headers.get("accept").map(String::as_str),
            Some("application/vnd.github+json")
        );
        assert_eq!(
            req.headers.get("user-agent").map(String::as_str),
            Some("nokey")
        );
    }
}

#[tokio::test]
async fn download_zip() {
    let bin = b"windows binary";
    let name = archive_name("1.2.3", "windows", "amd64");
    let mut archives = BTreeMap::new();
    archives.insert(name, make_zip(&[("nokey.exe", bin)]));
    let (_srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    let got = client.download(&rel, "windows", "amd64").await.unwrap();
    assert_eq!(got, bin);
}

#[tokio::test]
async fn download_checksum_mismatch() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let mut archives = BTreeMap::new();
    archives.insert(name, make_tar_gz(&[("nokey", b"bin")]));
    let (_srv, client) = fake_release("v1.2.3", archives, true).await;

    let rel = client.latest().await.unwrap();
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(
        err.to_string().contains("checksum mismatch"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_no_build_for_platform() {
    let mut archives = BTreeMap::new();
    archives.insert(
        archive_name("1.2.3", "linux", "amd64"),
        make_tar_gz(&[("nokey", b"bin")]),
    );
    let (_srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    let err = client.download(&rel, "plan9", "386").await.unwrap_err();
    assert!(
        err.to_string().contains("no build for plan9/386"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_missing_checksums_txt() {
    let srv = start_mock_server(|_| MockResponse::Static {
        status: 200,
        reason: "OK",
        body: b"{}".to_vec(),
        extra_headers: vec![],
    })
    .await;
    let client = UpdateClient::with_base_url(&srv.base_url).unwrap();
    let rel = Release {
        tag_name: "v1.2.3".to_string(),
        assets: vec![Asset {
            name: archive_name("1.2.3", "linux", "amd64"),
            url: format!("{}/dl/archive.tar.gz", srv.base_url),
        }],
    };
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(
        err.to_string().contains("no checksums.txt"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_missing_checksum_entry() {
    let srv = start_mock_server(|path| {
        if path == "/dl/checksums.txt" {
            MockResponse::Static {
                status: 200,
                reason: "OK",
                body: b"0123456789abcdef  other_file.tar.gz\n".to_vec(),
                extra_headers: vec![],
            }
        } else {
            MockResponse::Static {
                status: 404,
                reason: "Not Found",
                body: vec![],
                extra_headers: vec![],
            }
        }
    })
    .await;
    let client = UpdateClient::with_base_url(&srv.base_url).unwrap();
    let name = archive_name("1.2.3", "linux", "amd64");
    let rel = Release {
        tag_name: "v1.2.3".to_string(),
        assets: vec![
            Asset {
                name: name.clone(),
                url: format!("{}/dl/{name}", srv.base_url),
            },
            Asset {
                name: "checksums.txt".to_string(),
                url: format!("{}/dl/checksums.txt", srv.base_url),
            },
        ],
    };
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(
        err.to_string()
            .contains(&format!("checksums.txt has no entry for {name}")),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_rejects_oversized_content_length_header() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_DOWNLOAD + 1
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let client = UpdateClient::with_base_url(&base_url).unwrap();
    let err = client.latest().await.unwrap_err();
    handle.abort();
    assert!(
        err.to_string().contains("response larger than"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_archive_without_binary() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let mut archives = BTreeMap::new();
    archives.insert(name, make_tar_gz(&[("README.md", b"readme")]));
    let (_srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(
        err.to_string().contains("archive has no nokey"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn latest_http_error_and_empty_tag() {
    let srv_403 = start_mock_server(|_| MockResponse::Static {
        status: 403,
        reason: "Forbidden",
        body: b"rate limited".to_vec(),
        extra_headers: vec![],
    })
    .await;
    let client = UpdateClient::with_base_url(&srv_403.base_url).unwrap();
    let err = client.latest().await.unwrap_err();
    assert!(err.to_string().contains("403"), "unexpected error: {err}");

    let srv_empty = start_mock_server(|_| MockResponse::Static {
        status: 200,
        reason: "OK",
        body: br#"{"tag_name":"","assets":[]}"#.to_vec(),
        extra_headers: vec![],
    })
    .await;
    let client2 = UpdateClient::with_base_url(&srv_empty.base_url).unwrap();
    let err2 = client2.latest().await.unwrap_err();
    assert!(
        err2.to_string().contains("latest release has no tag"),
        "unexpected error: {err2}"
    );
}

#[tokio::test]
async fn download_rejects_oversized_http_stream() {
    let srv = start_mock_server(|path| {
        if path.ends_with("/releases/latest") {
            MockResponse::StreamZeroes {
                total_bytes: MAX_DOWNLOAD + 1,
            }
        } else {
            MockResponse::Static {
                status: 404,
                reason: "Not Found",
                body: vec![],
                extra_headers: vec![],
            }
        }
    })
    .await;

    let client = UpdateClient::with_base_url(&srv.base_url).unwrap();
    let err = client.latest().await.unwrap_err();
    assert!(
        err.to_string().contains("response larger than"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_rejects_oversized_decompressed_tar_gz() {
    let oversized_len = (MAX_DOWNLOAD + 1) as u64;
    let gz = GzEncoder::new(Vec::new(), Compression::fast());
    let mut tw = tar::Builder::new(gz);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_mode(0o755);
    hdr.set_size(oversized_len);
    tw.append_data(&mut hdr, "nokey", std::io::repeat(0u8).take(oversized_len))
        .unwrap();
    tw.finish().unwrap();
    let archive = tw.into_inner().unwrap().finish().unwrap();

    let name = archive_name("1.2.3", "linux", "amd64");
    let mut archives = BTreeMap::new();
    archives.insert(name, archive);
    let (_srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(
        err.to_string().contains("binary in archive is too large"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn download_rejects_oversized_decompressed_zip() {
    let oversized_len = (MAX_DOWNLOAD + 1) as u64;
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("nokey.exe", opts).unwrap();
        std::io::copy(&mut std::io::repeat(0u8).take(oversized_len), &mut zw).unwrap();
        zw.finish().unwrap();
    }
    let archive = cur.into_inner();

    let name = archive_name("1.2.3", "windows", "amd64");
    let mut archives = BTreeMap::new();
    archives.insert(name, archive);
    let (_srv, client) = fake_release("v1.2.3", archives, false).await;

    let rel = client.latest().await.unwrap();
    let err = client.download(&rel, "windows", "amd64").await.unwrap_err();
    assert!(
        err.to_string().contains("binary in archive is too large"),
        "unexpected error: {err}"
    );
}

#[test]
fn replace_path_replaces_binary_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nokey");
    std::fs::write(&path, b"old").unwrap();

    let current_os = if cfg!(windows) { "windows" } else { "linux" };
    replace_path(&path, b"new", current_os).unwrap();

    let got = std::fs::read(&path).unwrap();
    assert_eq!(got, b"new");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let entries: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(entries.len(), 1, "want only the replaced binary in dir");
    }
}

#[test]
fn replace_path_windows_moves_old_aside() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nokey.exe");
    std::fs::write(&path, b"old").unwrap();

    replace_path(&path, b"new", "windows").unwrap();

    let got = std::fs::read(&path).unwrap();
    let old_path = dir.path().join("nokey.exe.old");
    let old = std::fs::read(&old_path).unwrap();
    assert_eq!(got, b"new");
    assert_eq!(old, b"old");

    // Replacing a second time should overwrite the existing .old file cleanly.
    replace_path(&path, b"newer", "windows").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"newer");
    assert_eq!(std::fs::read(&old_path).unwrap(), b"new");
}

#[test]
fn replace_path_windows_errors_when_target_missing() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist.exe");
    let err = replace_path(&missing, b"new", "windows").unwrap_err();
    assert!(
        err.to_string().contains("move old binary aside"),
        "unexpected error: {err}"
    );
}

#[test]
fn newer_comparisons_and_errors() {
    let cases = [
        ("0.6.6", "0.6.5", true),
        ("v0.7.0", "0.6.9", true),
        ("1.0.0", "0.99.99", true),
        ("0.6.5", "0.6.5", false),
        ("0.6.4", "v0.6.5", false),
        ("0.10.0", "0.9.0", true),
    ];
    for (a, b, want) in cases {
        assert_eq!(newer(a, b).unwrap(), want, "newer({a:?}, {b:?})");
    }

    for invalid in ["dev", "v0.6.5-3-gabc1234", "1.2", "1.2.3.4", "", "v1.+2.3"] {
        assert!(
            newer(invalid, "0.6.5").is_err(),
            "expected error for {invalid:?}"
        );
        assert!(
            newer("0.6.5", invalid).is_err(),
            "expected error for {invalid:?}"
        );
    }
}

#[test]
fn is_release_checks() {
    let cases = [
        ("0.6.5", true),
        ("v0.6.5", true),
        ("dev", false),
        ("v0.6.5-3-gabc1234", false),
        ("v0.6.5-dirty", false),
        ("c6cb909", false),
        ("1.2", false),
        ("1.2.3.4", false),
        ("", false),
        ("v1.+2.3", false),
        ("v1.-2.3", false),
    ];
    for (v, want) in cases {
        assert_eq!(is_release(v), want, "is_release({v:?})");
    }
}

#[test]
fn homebrew_managed_paths() {
    let cases = [
        ("/opt/homebrew/Caskroom/nokey/0.6.5/nokey", true),
        ("/usr/local/Cellar/nokey/0.6.5/bin/nokey", true),
        ("/home/linuxbrew/.linuxbrew/Cellar/nokey/x", true),
        (r"C:\opt\homebrew\Caskroom\nokey\0.6.5\nokey", true),
        ("/usr/local/bin/nokey", false),
        ("/Users/me/go/bin/nokey", false),
    ];
    for (p, want) in cases {
        assert_eq!(homebrew_managed(Path::new(p)), want, "path={p:?}");
    }
}
