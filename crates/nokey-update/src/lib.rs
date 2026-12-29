//! Self-updater for `nokey`.
//!
//! Fetches the latest GitHub release, verifies the platform archive against
//! `checksums.txt` (SHA-256) and, on Linux and Windows, GitHub build
//! provenance. Extracts the `nokey` binary with bounded decompression and
//! atomically replaces the running executable.

mod error;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use reqwest::header::{ACCEPT, USER_AGENT};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub use error::UpdateError;

/// GitHub repository where `nokey` releases are published.
pub const REPO: &str = "nokey-ai/nokey";

/// Default GitHub API base URL.
pub const DEFAULT_BASE_URL: &str = "https://api.github.com";

/// Maximum accepted HTTP response or decompressed binary size (200 MiB).
pub const MAX_DOWNLOAD: usize = 200 << 20;

/// Subset of the GitHub release object used by `nokey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

impl Release {
    /// Returns the release tag without its leading `"v"`.
    #[must_use]
    pub fn version(&self) -> &str {
        self.tag_name.strip_prefix('v').unwrap_or(&self.tag_name)
    }
}

/// File attached to a GitHub release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub name: String,
    #[serde(rename = "browser_download_url")]
    pub url: String,
}

/// Client for fetching and verifying `nokey` GitHub releases.
///
/// `base_url` defaults to [`DEFAULT_BASE_URL`] and can be overridden to point
/// at a local mock server in tests.
#[derive(Debug, Clone)]
pub struct UpdateClient {
    http: reqwest::Client,
    base_url: String,
    verify_provenance: bool,
}

impl UpdateClient {
    /// Creates a GitHub release client that requires build provenance for
    /// Linux and Windows archives.
    pub fn new() -> Result<Self, UpdateError> {
        let mut client = Self::with_base_url(DEFAULT_BASE_URL)?;
        client.verify_provenance = true;
        Ok(client)
    }

    /// Creates a client for a custom server using pure-Rust TLS and checksum verification.
    pub fn with_base_url(base_url: impl Into<String>) -> Result<Self, UpdateError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .user_agent("nokey")
            .build()
            .map_err(|e| UpdateError::Http(format!("build HTTP client: {e}")))?;
        Ok(Self {
            http,
            base_url: base_url.into(),
            verify_provenance: false,
        })
    }

    /// Creates a client using the supplied HTTP transport and checksum verification.
    #[must_use]
    pub fn with_client(http: reqwest::Client, base_url: impl Into<String>) -> Self {
        Self {
            http,
            base_url: base_url.into(),
            verify_provenance: false,
        }
    }

    /// Returns the configured API base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Updates the API base URL.
    pub fn set_base_url(&mut self, base_url: impl Into<String>) {
        self.base_url = base_url.into();
    }

    /// Fetches the newest non-prerelease release from GitHub.
    pub async fn latest(&self) -> Result<Release, UpdateError> {
        let url = format!(
            "{}/repos/{REPO}/releases/latest",
            self.base_url.trim_end_matches('/')
        );
        let body = self
            .get(&url)
            .await
            .map_err(|e| UpdateError::Http(format!("fetch latest release: {e}")))?;
        let rel: Release = serde_json::from_slice(&body)
            .map_err(|e| UpdateError::Json(format!("parse latest release: {e}")))?;
        if rel.tag_name.is_empty() {
            return Err(UpdateError::InvalidRelease(
                "latest release has no tag".to_string(),
            ));
        }
        Ok(rel)
    }

    /// Downloads the archive for `os`/`arch` from `rel`, verifies it against
    /// `checksums.txt` and any required build provenance, then returns the
    /// extracted `nokey` binary bytes.
    pub async fn download(
        &self,
        rel: &Release,
        os: &str,
        arch: &str,
    ) -> Result<Vec<u8>, UpdateError> {
        let name = archive_name(rel.version(), os, arch);
        let mut archive_url = None;
        let mut sums_url = None;
        for asset in &rel.assets {
            if asset.name == name {
                archive_url = Some(asset.url.as_str());
            } else if asset.name == "checksums.txt" {
                sums_url = Some(asset.url.as_str());
            }
        }
        let archive_url = archive_url.ok_or_else(|| {
            UpdateError::InvalidRelease(format!(
                "release {} has no build for {os}/{arch}",
                rel.tag_name
            ))
        })?;
        let sums_url = sums_url.ok_or_else(|| {
            UpdateError::InvalidRelease(format!("release {} has no checksums.txt", rel.tag_name))
        })?;

        let sums = self
            .get(sums_url)
            .await
            .map_err(|e| UpdateError::Http(format!("fetch checksums: {e}")))?;
        let want = checksum_for(&sums, &name)?;

        let archive = self
            .get(archive_url)
            .await
            .map_err(|e| UpdateError::Http(format!("fetch {name}: {e}")))?;

        let got = hex::encode(Sha256::digest(&archive));
        if got != want {
            return Err(UpdateError::ChecksumMismatch(name));
        }

        if self.verify_provenance && matches!(os, "linux" | "windows") {
            verify_release_provenance(&archive, &rel.tag_name).await?;
        }

        if os == "windows" {
            extract_zip(&archive, "nokey.exe")
        } else {
            extract_tar_gz(&archive, "nokey")
        }
    }

    async fn get(&self, url: &str) -> Result<Vec<u8>, UpdateError> {
        let mut resp = self
            .http
            .get(url)
            .header(ACCEPT, "application/vnd.github+json")
            .header(USER_AGENT, "nokey")
            .send()
            .await
            .map_err(|e| UpdateError::Http(e.to_string()))?;

        if resp.status() != reqwest::StatusCode::OK {
            return Err(UpdateError::Http(format!("GET {url}: {}", resp.status())));
        }

        if let Some(len) = resp.content_length()
            && len > MAX_DOWNLOAD as u64
        {
            return Err(UpdateError::Http(format!(
                "GET {url}: response larger than {MAX_DOWNLOAD} bytes"
            )));
        }

        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| UpdateError::Http(e.to_string()))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_DOWNLOAD {
                return Err(UpdateError::Http(format!(
                    "GET {url}: response larger than {MAX_DOWNLOAD} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// Checks the exact archive bytes before passing them to the archive parser.
async fn verify_release_provenance(archive: &[u8], tag: &str) -> Result<(), UpdateError> {
    if !tag.starts_with('v') || !is_release(tag) {
        return Err(UpdateError::InvalidVersion(tag.to_string()));
    }

    let mut file = tempfile::NamedTempFile::new()
        .map_err(|e| UpdateError::Provenance(format!("create temporary archive: {e}")))?;
    file.write_all(archive)
        .map_err(|e| UpdateError::Provenance(format!("write temporary archive: {e}")))?;

    let status = tokio::process::Command::new("gh")
        .args([
            "attestation",
            "verify",
            "--hostname=github.com",
            "--repo",
            REPO,
            "--signer-workflow",
            "nokey-ai/nokey/.github/workflows/release.yml",
            "--source-ref",
        ])
        .arg(format!("refs/tags/{tag}"))
        .arg("--")
        .arg(file.path())
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .map_err(|e| {
            UpdateError::Provenance(format!(
                "run GitHub CLI (install gh and make it available on PATH): {e}"
            ))
        })?;

    if !status.success() {
        return Err(UpdateError::Provenance(format!(
            "GitHub CLI exited with {status}; ensure gh supports attestation verification and is authenticated with github.com"
        )));
    }
    Ok(())
}

/// Returns the GoReleaser archive filename for a version and target platform.
#[must_use]
pub fn archive_name(version: &str, os: &str, arch: &str) -> String {
    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    format!("nokey_{version}_{os}_{arch}.{ext}")
}

/// Finds `name`'s lowercase SHA-256 hex digest in a `sha256sum`-format file.
fn checksum_for(sums: &[u8], name: &str) -> Result<String, UpdateError> {
    let text = String::from_utf8_lossy(sums);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(hash), Some(file), None) = (fields.next(), fields.next(), fields.next())
            && file == name
        {
            return Ok(hash.to_ascii_lowercase());
        }
    }
    Err(UpdateError::MissingChecksum(name.to_string()))
}

fn extract_tar_gz(archive: &[u8], bin_name: &str) -> Result<Vec<u8>, UpdateError> {
    let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(archive));
    let mut tar = tar::Archive::new(gz);
    let entries = tar
        .entries()
        .map_err(|e| UpdateError::Archive(format!("open archive: {e}")))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| UpdateError::Archive(format!("read archive: {e}")))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|e| UpdateError::Archive(format!("read archive: {e}")))?;
        let is_match = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == bin_name);
        if is_match {
            return read_bounded(entry);
        }
    }
    Err(UpdateError::Archive(format!("archive has no {bin_name}")))
}

fn extract_zip(archive: &[u8], bin_name: &str) -> Result<Vec<u8>, UpdateError> {
    let mut zr = zip::ZipArchive::new(std::io::Cursor::new(archive))
        .map_err(|e| UpdateError::Archive(format!("open archive: {e}")))?;
    for i in 0..zr.len() {
        let file = zr
            .by_index(i)
            .map_err(|e| UpdateError::Archive(format!("read archive: {e}")))?;
        if !file.is_file() {
            continue;
        }
        let name = file
            .name()
            .map_err(|e| UpdateError::Archive(format!("read archive entry name: {e}")))?;
        let is_match = name
            .rsplit(['/', '\\'])
            .next()
            .is_some_and(|n| n == bin_name);
        if is_match {
            return read_bounded(file);
        }
    }
    Err(UpdateError::Archive(format!("archive has no {bin_name}")))
}

fn read_bounded<R: std::io::Read>(reader: R) -> Result<Vec<u8>, UpdateError> {
    let mut data = Vec::new();
    reader
        .take((MAX_DOWNLOAD + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|e| UpdateError::Archive(format!("read binary: {e}")))?;
    if data.len() > MAX_DOWNLOAD {
        return Err(UpdateError::Archive(
            "binary in archive is too large".to_string(),
        ));
    }
    Ok(data)
}

/// Checks that `bin` carries a valid code signature meeting the code-signing
/// `requirement`, using `/usr/bin/codesign`.
///
/// `checksums.txt` sits in the same release as the archives, so whoever can
/// edit release assets can swap both. A requirement naming the release
/// signing identity is something they cannot forge.
pub fn verify_code_signature(bin: &[u8], requirement: &str) -> Result<(), UpdateError> {
    let mut tmp = tempfile::NamedTempFile::new()
        .map_err(|e| UpdateError::Signature(format!("create temp file: {e}")))?;
    tmp.as_file_mut()
        .write_all(bin)
        .and_then(|()| tmp.as_file_mut().flush())
        .map_err(|e| UpdateError::Signature(format!("write temp file: {e}")))?;
    let out = std::process::Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg("--strict")
        .arg(format!("-R={requirement}"))
        .arg(tmp.path())
        .output()
        .map_err(|e| UpdateError::Signature(format!("run codesign: {e}")))?;
    if !out.status.success() {
        return Err(UpdateError::Signature(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(())
}

/// Atomically replaces the currently running executable with `bin`.
pub fn replace_self(bin: &[u8]) -> Result<(), UpdateError> {
    let mut tmp = tempfile::NamedTempFile::new()
        .map_err(|e| UpdateError::Replace(format!("create temp file: {e}")))?;
    tmp.as_file_mut()
        .write_all(bin)
        .and_then(|()| tmp.as_file_mut().flush())
        .map_err(|e| UpdateError::Replace(format!("write new binary: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
            .map_err(|e| UpdateError::Replace(format!("chmod new binary: {e}")))?;
    }

    self_replace::self_replace(tmp.path())
        .map_err(|e| UpdateError::Replace(format!("install new binary: {e}")))?;
    Ok(())
}

/// Writes `bin` over the executable at `path`.
///
/// The new file is written next to `path` and renamed into place so a failure
/// leaves the old binary intact. When `os == "windows"`, the existing binary
/// is moved aside to `<path>.old` first.
pub fn replace_path(path: &Path, bin: &[u8], os: &str) -> Result<(), UpdateError> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let mut tmp = tempfile::Builder::new()
        .prefix(".nokey-update-")
        .tempfile_in(dir)
        .map_err(|e| UpdateError::Replace(format!("create temp file in {}: {e}", dir.display())))?;

    tmp.as_file_mut()
        .write_all(bin)
        .and_then(|()| tmp.as_file_mut().flush())
        .map_err(|e| UpdateError::Replace(format!("write new binary: {e}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o755))
            .map_err(|e| UpdateError::Replace(format!("chmod new binary: {e}")))?;
    }

    if os == "windows" {
        let mut old_os = path.as_os_str().to_os_string();
        old_os.push(".old");
        let old = PathBuf::from(old_os);
        let _ = std::fs::remove_file(&old);
        std::fs::rename(path, &old)
            .map_err(|e| UpdateError::Replace(format!("move old binary aside: {e}")))?;
        if let Err(e) = tmp.persist(path) {
            let _ = std::fs::rename(&old, path);
            return Err(UpdateError::Replace(format!(
                "install new binary: {}",
                e.error
            )));
        }
        return Ok(());
    }

    tmp.persist(path)
        .map_err(|e| UpdateError::Replace(format!("install new binary: {}", e.error)))?;
    Ok(())
}

/// Reports whether release version `a` is strictly newer than `b`.
///
/// Both versions must be plain `MAJOR.MINOR.PATCH` (with optional leading `"v"`).
pub fn newer(a: &str, b: &str) -> Result<bool, UpdateError> {
    let pa = parse_version(a)?;
    let pb = parse_version(b)?;
    Ok(pa > pb)
}

/// Reports whether `v` is a strict `MAJOR.MINOR.PATCH` release version rather
/// than a development build (such as `"dev"` or `"v0.6.5-3-gabc1234"`).
#[must_use]
pub fn is_release(v: &str) -> bool {
    parse_version(v).is_ok()
}

fn parse_version(v: &str) -> Result<[u64; 3], UpdateError> {
    let stripped = v.strip_prefix('v').unwrap_or(v);
    let mut parts = stripped.split('.');
    let Some(maj) = parts.next() else {
        return Err(UpdateError::InvalidVersion(v.to_string()));
    };
    let Some(min) = parts.next() else {
        return Err(UpdateError::InvalidVersion(v.to_string()));
    };
    let Some(pat) = parts.next() else {
        return Err(UpdateError::InvalidVersion(v.to_string()));
    };
    if parts.next().is_some() {
        return Err(UpdateError::InvalidVersion(v.to_string()));
    }

    let mut out = [0u64; 3];
    for (slot, part) in out.iter_mut().zip([maj, min, pat]) {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(UpdateError::InvalidVersion(v.to_string()));
        }
        *slot = part
            .parse::<u64>()
            .map_err(|_| UpdateError::InvalidVersion(v.to_string()))?;
    }
    Ok(out)
}

/// Reports whether the resolved executable path lives in a Homebrew Caskroom or
/// Cellar, where `brew` must perform the upgrade.
#[must_use]
pub fn homebrew_managed(resolved: &Path) -> bool {
    let s = resolved.to_string_lossy();
    let normalized = s.replace('\\', "/");
    normalized.contains("/Caskroom/") || normalized.contains("/Cellar/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn verify_code_signature_checks_the_requirement() {
        let ls = std::fs::read("/bin/ls").unwrap();
        verify_code_signature(&ls, "anchor apple").unwrap();
        let err = verify_code_signature(&ls, r#"identifier "com.nokey-ai.nokey""#).unwrap_err();
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
        let err = verify_code_signature(b"not a binary", "anchor apple").unwrap_err();
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
    }

    #[test]
    fn checksum_for_parses_sha256sum_lines() {
        let sums = b"deadbeef  other.tar.gz\nABCDEF0123  nokey_1.2.3_linux_amd64.tar.gz\n";
        assert_eq!(
            checksum_for(sums, "nokey_1.2.3_linux_amd64.tar.gz").unwrap(),
            "abcdef0123"
        );
        let err = checksum_for(sums, "missing.tar.gz").unwrap_err();
        assert!(err.to_string().contains("checksums.txt has no entry"));
    }

    #[test]
    fn read_bounded_rejects_oversized_stream() {
        let reader = std::io::repeat(0u8).take((MAX_DOWNLOAD + 1) as u64);
        let err = read_bounded(reader).unwrap_err();
        assert!(err.to_string().contains("binary in archive is too large"));
    }

    #[test]
    fn read_bounded_accepts_exact_max_download() {
        // Test boundary logic with a small reader and full MAX_DOWNLOAD via io::repeat.
        let reader = std::io::repeat(0x41u8).take(MAX_DOWNLOAD as u64);
        let data = read_bounded(reader).unwrap();
        assert_eq!(data.len(), MAX_DOWNLOAD);
    }

    #[test]
    fn extract_tar_gz_skips_non_regular_entries() {
        let mut buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
            let mut tw = tar::Builder::new(gz);

            // Symlink named "nokey" must be ignored.
            let mut sym = tar::Header::new_gnu();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_mode(0o777);
            tw.append_link(&mut sym, "nokey", "/etc/passwd").unwrap();

            // Directory named "sub" must be ignored.
            let mut dir = tar::Header::new_gnu();
            dir.set_entry_type(tar::EntryType::Directory);
            dir.set_size(0);
            dir.set_mode(0o755);
            tw.append_data(&mut dir, "sub/", &[][..]).unwrap();

            // Regular file inside "sub/nokey" must be extracted.
            let payload = b"real-binary";
            let mut reg = tar::Header::new_gnu();
            reg.set_entry_type(tar::EntryType::Regular);
            reg.set_size(payload.len() as u64);
            reg.set_mode(0o755);
            tw.append_data(&mut reg, "sub/nokey", &payload[..]).unwrap();

            tw.finish().unwrap();
            let gz = tw.into_inner().unwrap();
            gz.finish().unwrap();
        }
        let got = extract_tar_gz(&buf, "nokey").unwrap();
        assert_eq!(got, b"real-binary");
    }

    #[test]
    fn extract_zip_skips_directory_and_extracts_nested_file() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.add_directory("nokey.exe/", opts).unwrap();
            zw.start_file("bin/nokey.exe", opts).unwrap();
            zw.write_all(b"win-bin").unwrap();
            zw.finish().unwrap();
        }
        let got = extract_zip(buf.get_ref(), "nokey.exe").unwrap();
        assert_eq!(got, b"win-bin");
    }
}
