//! Error and refusal paths of the updater against a loopback HTTP server.

use std::collections::BTreeMap;
use std::io::{Cursor, Write as _};
use std::sync::Arc;

use flate2::Compression;
use flate2::write::GzEncoder;
use nokey_update::{
    Asset, DEFAULT_BASE_URL, Release, UpdateClient, UpdateError, archive_name, newer, replace_path,
    verify_code_signature,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// Serves the raw HTTP response bytes in `routes` for each request path;
/// unknown paths get a 404.
async fn raw_server(routes: BTreeMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let routes = Arc::clone(&routes);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
                let resp = routes.get(&path).cloned().unwrap_or_else(|| {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                });
                let _ = stream.write_all(&resp).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    base
}

fn ok(body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

fn release(base: &str, archive: &str, with_sums: bool) -> Release {
    let mut assets = vec![Asset {
        name: archive.to_string(),
        url: format!("{base}/dl/{archive}"),
    }];
    if with_sums {
        assets.push(Asset {
            name: "checksums.txt".to_string(),
            url: format!("{base}/dl/checksums.txt"),
        });
    }
    Release {
        tag_name: "v1.2.3".to_string(),
        assets,
    }
}

/// Routes serving `archive` and a matching checksums.txt for `name`.
fn signed_routes(name: &str, archive: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let sums = format!("{}  {name}\n", hex::encode(Sha256::digest(archive)));
    BTreeMap::from([
        ("/dl/checksums.txt".to_string(), ok(sums.as_bytes())),
        (format!("/dl/{name}"), ok(archive)),
    ])
}

#[test]
fn client_constructors_and_base_url_accessors() {
    let mut c = UpdateClient::new().unwrap();
    assert_eq!(c.base_url(), DEFAULT_BASE_URL);
    c.set_base_url("http://127.0.0.1:1");
    assert_eq!(c.base_url(), "http://127.0.0.1:1");

    let c = UpdateClient::with_client(reqwest::Client::new(), "http://example.invalid/");
    assert_eq!(c.base_url(), "http://example.invalid/");
}

#[tokio::test]
async fn production_client_requires_a_release_tag_for_linux_and_windows_archives() {
    for os in ["linux", "windows"] {
        let tag = "main";
        let name = archive_name(tag, os, "amd64");
        let base = raw_server(signed_routes(&name, b"invalid archive bytes")).await;
        let mut rel = release(&base, &name, true);
        rel.tag_name = tag.to_string();

        let client = UpdateClient::new().unwrap();
        assert!(matches!(
            client.download(&rel, os, "amd64").await,
            Err(UpdateError::InvalidVersion(invalid_tag)) if invalid_tag == tag
        ));
    }
}

/// Runs in a child process, because the client finds `gh` through the
/// process-wide `PATH`, which must hold only a fake one.
#[cfg(unix)]
#[tokio::test]
async fn production_client_installs_only_what_gh_accepts() {
    use std::os::unix::fs::PermissionsExt as _;

    const DIR: &str = "NOKEY_TEST_FAKE_GH_DIR";
    let Some(dir) = std::env::var_os(DIR).map(std::path::PathBuf::from) else {
        let dir = tempfile::tempdir().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "production_client_installs_only_what_gh_accepts"])
            .env(DIR, dir.path())
            .env("PATH", dir.path())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    };

    // Records its arguments and the file it was asked to verify.
    let install_gh = |exit_code: u8| {
        let gh = dir.join("gh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{0}/args'\nfor file; do :; done\n\
             /bin/cat \"$file\" >'{0}/archive'\nexit {exit_code}\n",
            dir.display()
        );
        std::fs::write(&gh, script).unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    let client = UpdateClient::new().unwrap();

    // Not an archive, so an Archive error would mean it was parsed unverified.
    let name = archive_name("1.2.3", "linux", "amd64");
    let base = raw_server(signed_routes(&name, b"not an archive")).await;
    let rel = release(&base, &name, true);

    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(matches!(err, UpdateError::Provenance(_)), "{err:?}");
    assert!(err.to_string().contains("install gh"), "{err}");

    install_gh(1);
    let err = client.download(&rel, "linux", "amd64").await.unwrap_err();
    assert!(matches!(err, UpdateError::Provenance(_)), "{err:?}");
    assert!(err.to_string().contains("GitHub CLI exited with"), "{err}");

    install_gh(0);
    let mut tw = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    let mut hdr = tar::Header::new_gnu();
    hdr.set_size(7);
    hdr.set_mode(0o755);
    tw.append_data(&mut hdr, "nokey", &b"new-bin"[..]).unwrap();
    let archive = tw.into_inner().unwrap().finish().unwrap();
    let base = raw_server(signed_routes(&name, &archive)).await;
    let rel = release(&base, &name, true);

    let bin = client.download(&rel, "linux", "amd64").await.unwrap();
    assert_eq!(bin, b"new-bin");
    assert_eq!(std::fs::read(dir.join("archive")).unwrap(), archive);
    let args = std::fs::read_to_string(dir.join("args")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(
        args[..args.len() - 1],
        [
            "attestation",
            "verify",
            "--hostname=github.com",
            "--repo",
            "nokey-ai/nokey",
            "--signer-workflow",
            "nokey-ai/nokey/.github/workflows/release.yml",
            "--source-ref",
            "refs/tags/v1.2.3",
            "--",
        ]
    );
}

#[tokio::test]
async fn latest_rejects_malformed_json() {
    let routes = BTreeMap::from([(
        "/repos/nokey-ai/nokey/releases/latest".to_string(),
        ok(b"{not json"),
    )]);
    let base = raw_server(routes).await;
    let err = UpdateClient::with_base_url(&base)
        .unwrap()
        .latest()
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Json(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("parse latest release:"),
        "{err}"
    );
}

#[tokio::test]
async fn latest_reports_connection_failure() {
    // Bind then drop a listener so the port refuses connections.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let err = UpdateClient::with_base_url(format!("http://127.0.0.1:{port}"))
        .unwrap()
        .latest()
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Http(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("fetch latest release:"),
        "{err}"
    );
}

#[tokio::test]
async fn download_reports_missing_checksums_file() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let base = raw_server(BTreeMap::new()).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "linux", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Http(_)), "{err:?}");
    assert!(err.to_string().starts_with("fetch checksums:"), "{err}");
    assert!(err.to_string().contains("404"), "{err}");
}

#[tokio::test]
async fn download_reports_missing_archive_after_checksums() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let mut routes = signed_routes(&name, b"irrelevant");
    routes.remove(&format!("/dl/{name}"));
    let base = raw_server(routes).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "linux", "amd64")
        .await
        .unwrap_err();
    assert!(
        err.to_string().starts_with(&format!("fetch {name}:")),
        "{err}"
    );
}

#[tokio::test]
async fn download_reports_truncated_body() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let sums = format!("{}  {name}\n", "0".repeat(64));
    // Promise 1000 bytes, send 3, then close: the body read must fail.
    let routes = BTreeMap::from([
        ("/dl/checksums.txt".to_string(), ok(sums.as_bytes())),
        (
            format!("/dl/{name}"),
            b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\nabc".to_vec(),
        ),
    ]);
    let base = raw_server(routes).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "linux", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Http(_)), "{err:?}");
    assert!(
        err.to_string().starts_with(&format!("fetch {name}:")),
        "{err}"
    );
}

#[tokio::test]
async fn download_rejects_garbage_zip_for_windows() {
    let name = archive_name("1.2.3", "windows", "amd64");
    let base = raw_server(signed_routes(&name, b"this is not a zip")).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "windows", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Archive(_)), "{err:?}");
    assert!(err.to_string().starts_with("open archive:"), "{err}");
}

#[tokio::test]
async fn download_rejects_zip_without_binary() {
    let name = archive_name("1.2.3", "windows", "amd64");
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        zw.start_file("README.txt", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"hello").unwrap();
        zw.finish().unwrap();
    }
    let base = raw_server(signed_routes(&name, cur.get_ref())).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "windows", "amd64")
        .await
        .unwrap_err();
    assert_eq!(err.to_string(), "archive has no nokey.exe");
}

#[tokio::test]
async fn download_rejects_corrupt_gzip_payload() {
    let name = archive_name("1.2.3", "linux", "amd64");
    // A valid gzip header followed by bytes that do not inflate.
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&[0u8; 4096]).unwrap();
    let mut bytes = gz.finish().unwrap();
    let mid = bytes.len() / 2;
    for b in &mut bytes[10..mid] {
        *b ^= 0xA5;
    }
    let base = raw_server(signed_routes(&name, &bytes)).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "linux", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Archive(_)), "{err:?}");
}

#[test]
fn verify_code_signature_rejects_unsigned_bytes() {
    // On macOS codesign rejects the bytes; elsewhere /usr/bin/codesign does
    // not exist. Either way the result is a Signature error, never Ok.
    let err = verify_code_signature(b"not a binary", "anchor apple").unwrap_err();
    assert!(matches!(err, UpdateError::Signature(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("downloaded binary is not signed by nokey's release identity:"),
        "{err}"
    );
}

#[test]
fn replace_path_fails_when_directory_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("no-such-dir").join("nokey");
    let err = replace_path(&target, b"new", "linux").unwrap_err();
    assert!(matches!(err, UpdateError::Replace(_)), "{err:?}");
    assert!(err.to_string().starts_with("create temp file in"), "{err}");
    assert!(!target.exists());
}

#[test]
fn replace_path_fails_when_target_is_a_non_empty_directory() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("nokey");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"x").unwrap();
    let err = replace_path(&target, b"new", "linux").unwrap_err();
    assert!(err.to_string().starts_with("install new binary:"), "{err}");
    // The directory and its contents survive, and no temp file is left over.
    assert_eq!(std::fs::read(target.join("keep")).unwrap(), b"x");
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".nokey-update-")
        })
        .collect();
    assert!(leftovers.is_empty(), "temp file left behind");
}

#[test]
fn newer_rejects_overflowing_component() {
    let err = newer("99999999999999999999.0.0", "1.0.0").unwrap_err();
    assert!(matches!(err, UpdateError::InvalidVersion(_)), "{err:?}");
}

/// Deterministic, poorly compressible bytes.
fn noise(len: usize) -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

#[tokio::test]
async fn download_rejects_a_tar_gz_cut_off_inside_the_binary() {
    let name = archive_name("1.2.3", "linux", "amd64");
    let payload = noise(64 * 1024);
    let gz = GzEncoder::new(Vec::new(), Compression::default());
    let mut tw = tar::Builder::new(gz);
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_mode(0o755);
    hdr.set_size(payload.len() as u64);
    tw.append_data(&mut hdr, "nokey", &payload[..]).unwrap();
    let full = tw.into_inner().unwrap().finish().unwrap();
    let cut = &full[..full.len() / 2];

    let base = raw_server(signed_routes(&name, cut)).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "linux", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Archive(_)), "{err:?}");
    assert!(err.to_string().starts_with("read binary:"), "{err}");
}

#[tokio::test]
async fn download_rejects_a_zip_with_a_corrupt_local_header() {
    let name = archive_name("1.2.3", "windows", "amd64");
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut cur);
        zw.start_file("nokey.exe", zip::write::SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"win-bin").unwrap();
        zw.finish().unwrap();
    }
    let mut bytes = cur.into_inner();
    // The central directory still lists the entry; its local header is gone.
    bytes[..4].copy_from_slice(b"XXXX");
    let base = raw_server(signed_routes(&name, &bytes)).await;
    let client = UpdateClient::with_base_url(&base).unwrap();
    let err = client
        .download(&release(&base, &name, true), "windows", "amd64")
        .await
        .unwrap_err();
    assert!(matches!(err, UpdateError::Archive(_)), "{err:?}");
    assert!(err.to_string().starts_with("read archive:"), "{err}");
}

#[test]
fn replace_path_with_an_empty_path_fails_cleanly() {
    let before: Vec<_> = std::fs::read_dir(".")
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .collect();
    let err = replace_path(std::path::Path::new(""), b"new", "linux").unwrap_err();
    assert!(err.to_string().starts_with("install new binary:"), "{err}");
    let after: Vec<_> = std::fs::read_dir(".")
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().starts_with(".nokey-update-"))
        .filter(|n| !before.contains(n))
        .collect();
    assert!(after.is_empty(), "temp file left in the working directory");
}

#[cfg(unix)]
#[test]
fn replace_self_installs_the_given_bytes_executable() {
    use std::os::unix::fs::PermissionsExt as _;
    // Reinstall this test binary's own bytes, so the file on disk is unchanged.
    let exe = std::env::current_exe().unwrap();
    let bytes = std::fs::read(&exe).unwrap();
    nokey_update::replace_self(&bytes).unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), bytes);
    let mode = std::fs::metadata(&exe).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}
