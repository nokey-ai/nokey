use std::fs::OpenOptions;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit as _, Mac as _};
use rand::TryRng as _;
use rand::rngs::SysRng;
use sha2::Sha256;
use tempfile::Builder;
use thiserror::Error;
use zeroize::Zeroize as _;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

type HmacSha256 = Hmac<Sha256>;

const TICKET_FILE_NAME: &str = "session_ticket";

/// Maximum allowed future clock skew on a ticket's modification time.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Maximum number of bytes read from a ticket file.
pub const MAX_TICKET_SIZE: usize = 1024;

/// Default session TTL when `session_ttl` is empty (`15m`).
pub const DEFAULT_TTL: Duration = Duration::from_secs(15 * 60);

/// Maximum allowed session TTL (`8h`).
pub const MAX_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// Errors returned by session ticket operations and TTL parsing.
#[derive(Debug, Error)]
pub enum SessionError {
    /// Failed to resolve the user's home directory.
    #[error("{0}")]
    HomeDir(String),

    /// Filesystem I/O failure.
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },

    /// Invalid or out-of-range session TTL string.
    #[error("{0}")]
    InvalidTtl(String),

    /// Cryptographic primitive error.
    #[error("{0}")]
    Crypto(String),
}

fn home_dir() -> Result<PathBuf, SessionError> {
    #[cfg(target_os = "windows")]
    let var = "USERPROFILE";
    #[cfg(not(target_os = "windows"))]
    let var = "HOME";

    if let Some(val) = std::env::var_os(var)
        && !val.is_empty()
    {
        return Ok(PathBuf::from(val));
    }

    #[allow(deprecated)]
    std::env::home_dir()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| SessionError::HomeDir("failed to get home directory".to_string()))
}

fn ensure_dir_0700(dir: &Path) -> Result<(), SessionError> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir).map_err(|e| SessionError::Io {
        context: "failed to create config directory",
        source: e,
    })
}

/// Returns `~/.config/nokey` and ensures it exists with `0o700` permissions on Unix.
pub fn ticket_dir() -> Result<PathBuf, SessionError> {
    let dir = home_dir()?.join(".config").join("nokey");
    ensure_dir_0700(&dir)?;
    Ok(dir)
}

/// Returns the `session_ticket` path inside `dir`.
#[must_use]
pub fn ticket_path_in(dir: &Path) -> PathBuf {
    dir.join(TICKET_FILE_NAME)
}

/// Generates a new session ticket bound to `pin_hash` in `~/.config/nokey`.
pub fn create(pin_hash: &str) -> Result<(), SessionError> {
    let dir = ticket_dir()?;
    create_in(&dir, pin_hash)
}

/// Generates a new session ticket bound to `pin_hash` inside `dir`.
pub fn create_in(dir: &Path, pin_hash: &str) -> Result<(), SessionError> {
    create_in_at(dir, pin_hash, SystemTime::now())
}

/// Generates a new session ticket bound to `pin_hash` inside `dir` with an explicit issue time.
pub fn create_in_at(dir: &Path, pin_hash: &str, now: SystemTime) -> Result<(), SessionError> {
    ensure_dir_0700(dir)?;
    let path = ticket_path_in(dir);
    let issued = truncate_to_seconds(now);
    write_ticket(&path, pin_hash, issued)
}

fn truncate_to_seconds(t: SystemTime) -> SystemTime {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => UNIX_EPOCH + Duration::from_secs(d.as_secs()),
        Err(e) => {
            let d = e.duration();
            let secs = d.as_secs();
            let extra = u64::from(d.subsec_nanos() > 0);
            UNIX_EPOCH - Duration::from_secs(secs + extra)
        }
    }
}

fn system_time_to_unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            if d.subsec_nanos() > 0 {
                -secs - 1
            } else {
                -secs
            }
        }
    }
}

fn sign(pin_hash: &str, token: &[u8], issued_unix_secs: i64) -> Result<[u8; 32], SessionError> {
    let mut mac = HmacSha256::new_from_slice(pin_hash.as_bytes())
        .map_err(|e| SessionError::Crypto(format!("failed to initialize HMAC: {e}")))?;
    mac.update(token);
    mac.update(&issued_unix_secs.to_be_bytes());
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

fn write_ticket(path: &Path, pin_hash: &str, issued: SystemTime) -> Result<(), SessionError> {
    use std::io::Write as _;

    let mut token = [0u8; 32];
    SysRng.try_fill_bytes(&mut token).expect("OS RNG failed");

    let issued_secs = system_time_to_unix_secs(issued);
    let sig = sign(pin_hash, &token, issued_secs)?;
    let mut content = format!("{}\n{}", hex::encode(token), hex::encode(sig));
    token.zeroize();

    let parent = path.parent().ok_or_else(|| SessionError::Io {
        context: "session ticket path has no parent",
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent dir"),
    })?;

    let prefix = format!("{TICKET_FILE_NAME}.");
    let mut builder = Builder::new();
    builder.prefix(&prefix);
    #[cfg(unix)]
    builder.permissions(std::fs::Permissions::from_mode(0o600));

    let mut tmp = builder.tempfile_in(parent).map_err(|e| SessionError::Io {
        context: "failed to create session ticket",
        source: e,
    })?;

    let write_res = tmp
        .write_all(content.as_bytes())
        .and_then(|()| tmp.as_file().sync_all())
        .and_then(|()| tmp.as_file().set_modified(issued));
    content.zeroize();

    if let Err(e) = write_res {
        return Err(SessionError::Io {
            context: "failed to write session ticket",
            source: e,
        });
    }

    tmp.persist(path).map_err(|e| SessionError::Io {
        context: "failed to install session ticket",
        source: e.error,
    })?;

    Ok(())
}

/// Checks whether a valid, non-expired session ticket exists in `~/.config/nokey`
/// bound to `pin_hash`.
#[must_use]
pub fn valid(pin_hash: &str, ttl: Duration) -> bool {
    let Ok(dir) = ticket_dir() else {
        return false;
    };
    valid_in(&dir, pin_hash, ttl)
}

/// Checks whether a valid, non-expired session ticket exists in `dir`
/// bound to `pin_hash`.
#[must_use]
pub fn valid_in(dir: &Path, pin_hash: &str, ttl: Duration) -> bool {
    valid_in_at(dir, pin_hash, ttl, SystemTime::now())
}

/// Checks whether a valid, non-expired session ticket exists in `dir`
/// at timestamp `now`. Expired tickets are removed.
#[must_use]
pub fn valid_in_at(dir: &Path, pin_hash: &str, ttl: Duration, now: SystemTime) -> bool {
    let path = ticket_path_in(dir);

    // Lstat first so symlinks and special files (FIFOs, sockets) are rejected without opening.
    let Ok(linfo) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !linfo.file_type().is_file() {
        return false;
    }

    let Ok(f) = OpenOptions::new().read(true).open(&path) else {
        return false;
    };
    let Ok(info) = f.metadata() else {
        return false;
    };
    if !same_file(&linfo, &info) {
        return false;
    }

    #[cfg(unix)]
    if (info.mode() & 0o077) != 0 {
        return false;
    }

    let Ok(issued) = info.modified() else {
        return false;
    };

    if let Ok(ahead) = issued.duration_since(now)
        && ahead > MAX_CLOCK_SKEW
    {
        return false;
    }
    if let Ok(age) = now.duration_since(issued)
        && age > ttl
    {
        // Remove only if the path still refers to the same file we inspected.
        if let Ok(cur) = std::fs::symlink_metadata(&path)
            && same_file(&cur, &info)
        {
            let _ = std::fs::remove_file(&path);
        }
        return false;
    }

    let mut buf = Vec::new();
    if f.take(MAX_TICKET_SIZE as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&buf) else {
        return false;
    };
    let Some((token_hex, sig_hex)) = text.split_once('\n') else {
        return false;
    };

    let Ok(token) = hex::decode(token_hex.trim()) else {
        return false;
    };
    let Ok(sig) = hex::decode(sig_hex.trim()) else {
        return false;
    };

    let issued_secs = system_time_to_unix_secs(issued);
    let Ok(mut mac) = HmacSha256::new_from_slice(pin_hash.as_bytes()) else {
        return false;
    };
    mac.update(&token);
    mac.update(&issued_secs.to_be_bytes());
    mac.verify_slice(&sig).is_ok()
}

fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len() && a.modified().ok() == b.modified().ok()
    }
}

/// Removes `session_ticket` and leftover `session_ticket.*` temp files from `~/.config/nokey`.
pub fn clear() -> Result<(), SessionError> {
    let dir = ticket_dir()?;
    clear_in(&dir)
}

/// Removes `session_ticket` and leftover `session_ticket.*` temp files from `dir`.
pub fn clear_in(dir: &Path) -> Result<(), SessionError> {
    let path = ticket_path_in(dir);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(SessionError::Io {
                context: "failed to remove session ticket",
                source: e,
            });
        }
    }

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(&format!("{TICKET_FILE_NAME}."))
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    Ok(())
}

/// Parses a Go `time.ParseDuration` string into a [`Duration`].
///
/// An empty string defaults to 15 minutes (`DEFAULT_TTL`).
/// Enforces `0 < duration <= 8h`.
pub fn parse_ttl(s: &str) -> Result<Duration, SessionError> {
    if s.is_empty() {
        return Ok(DEFAULT_TTL);
    }
    let nanos = parse_go_duration_nanos(s)
        .map_err(|msg| SessionError::InvalidTtl(format!("invalid session TTL {s:?}: {msg}")))?;

    if nanos <= 0 {
        return Err(SessionError::InvalidTtl(format!(
            "session TTL must be positive, got {s}"
        )));
    }

    let max_nanos = i128::from(MAX_TTL.as_secs()) * 1_000_000_000;
    if nanos > max_nanos {
        return Err(SessionError::InvalidTtl(format!(
            "session TTL {s} exceeds maximum of 8h"
        )));
    }

    Ok(Duration::from_nanos(nanos as u64))
}

fn parse_go_duration_nanos(orig: &str) -> Result<i128, &'static str> {
    let mut s = orig;
    let mut neg = false;

    if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }

    if s.is_empty() {
        return Err("invalid duration");
    }

    // Special case in Go: "0" (with optional sign) is valid zero duration without unit.
    if s == "0" {
        return Ok(0);
    }

    let mut total_nanos: i128 = 0;

    while !s.is_empty() {
        // Consume [0-9]* (.[0-9]*)?
        let mut int_part: i128 = 0;
        let mut frac_part: i128 = 0;
        let mut frac_scale: i128 = 1;
        let mut has_digits = false;

        while let Some(&b) = s.as_bytes().first() {
            if b.is_ascii_digit() {
                has_digits = true;
                int_part = int_part
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(i128::from(b - b'0')))
                    .ok_or("duration overflow")?;
                s = &s[1..];
            } else {
                break;
            }
        }

        if let Some(rest) = s.strip_prefix('.') {
            s = rest;
            let mut overflow_frac = false;
            while let Some(&b) = s.as_bytes().first() {
                if b.is_ascii_digit() {
                    has_digits = true;
                    if !overflow_frac {
                        if let Some(next_scale) = frac_scale.checked_mul(10)
                            && next_scale <= 1_000_000_000_000
                        {
                            frac_part = frac_part * 10 + i128::from(b - b'0');
                            frac_scale = next_scale;
                        } else {
                            overflow_frac = true;
                        }
                    }
                    s = &s[1..];
                } else {
                    break;
                }
            }
        }

        if !has_digits {
            return Err("invalid duration");
        }

        // Consume unit up to next digit or '.'
        let unit_end = s
            .char_indices()
            .find(|&(_, ch)| ch.is_ascii_digit() || ch == '.')
            .map_or(s.len(), |(idx, _)| idx);
        let unit = &s[..unit_end];
        if unit.is_empty() {
            return Err("missing unit in duration");
        }
        s = &s[unit_end..];

        let unit_nanos: i128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60 * 1_000_000_000,
            "h" => 3600 * 1_000_000_000,
            _ => return Err("unknown unit in duration"),
        };

        let part_int = int_part
            .checked_mul(unit_nanos)
            .ok_or("duration overflow")?;
        let part_frac = frac_part
            .checked_mul(unit_nanos)
            .map(|v| v / frac_scale)
            .ok_or("duration overflow")?;

        total_nanos = total_nanos
            .checked_add(part_int)
            .and_then(|v| v.checked_add(part_frac))
            .ok_or("duration overflow")?;

        if total_nanos > i128::from(i64::MAX) {
            return Err("duration overflow");
        }
    }

    if neg {
        Ok(-total_nanos)
    } else {
        Ok(total_nanos)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn create_validate_and_clear_in_dir() {
        let dir = TempDir::new().unwrap();
        let pin_hash = "$argon2id$v=19$m=65536,t=3,p=2$abc$def";
        let now = UNIX_EPOCH + Duration::from_secs(1_797_135_200);

        create_in_at(dir.path(), pin_hash, now).unwrap();

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(ticket_path_in(dir.path()))
                .unwrap()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(valid_in_at(
            dir.path(),
            pin_hash,
            Duration::from_secs(300),
            now + Duration::from_secs(60)
        ));
        assert!(!valid_in_at(
            dir.path(),
            "wrong-hash",
            Duration::from_secs(300),
            now + Duration::from_secs(60)
        ));

        // Leftover temp file cleanup
        let leftover = dir.path().join("session_ticket.123456");
        std::fs::write(&leftover, b"partial").unwrap();
        clear_in(dir.path()).unwrap();
        assert!(!ticket_path_in(dir.path()).exists());
        assert!(!leftover.exists());

        // Clear when absent is ok
        clear_in(dir.path()).unwrap();
    }

    #[test]
    fn expired_ticket_is_deleted_and_touched_mtime_rejected() {
        let dir = TempDir::new().unwrap();
        let pin_hash = "hash";
        let t0 = UNIX_EPOCH + Duration::from_secs(1_797_135_200);
        create_in_at(dir.path(), pin_hash, t0).unwrap();

        // Touch mtime +2s -> invalid HMAC
        let path = ticket_path_in(dir.path());
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(t0 + Duration::from_secs(2))
            .unwrap();
        assert!(!valid_in_at(
            dir.path(),
            pin_hash,
            Duration::from_secs(300),
            t0 + Duration::from_secs(10)
        ));

        // Fresh ticket checked past TTL -> invalid AND removed
        create_in_at(dir.path(), pin_hash, t0).unwrap();
        assert!(!valid_in_at(
            dir.path(),
            pin_hash,
            Duration::from_secs(300),
            t0 + Duration::from_secs(301)
        ));
        assert!(!path.exists());
    }

    #[test]
    fn future_skew_and_symlink_and_permissions() {
        let dir = TempDir::new().unwrap();
        let pin_hash = "hash";
        let t0 = UNIX_EPOCH + Duration::from_secs(1_797_135_200);
        create_in_at(dir.path(), pin_hash, t0).unwrap();

        assert!(valid_in_at(
            dir.path(),
            pin_hash,
            Duration::from_secs(300),
            t0 - Duration::from_secs(60)
        ));
        assert!(!valid_in_at(
            dir.path(),
            pin_hash,
            Duration::from_secs(300),
            t0 - Duration::from_secs(61)
        ));

        #[cfg(unix)]
        {
            let path = ticket_path_in(dir.path());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(!valid_in_at(
                dir.path(),
                pin_hash,
                Duration::from_secs(300),
                t0 + Duration::from_secs(5)
            ));

            // Replace with symlink -> rejected, and create_in replaces symlink safely
            let victim = dir.path().join("victim");
            std::fs::write(&victim, b"original").unwrap();
            std::fs::remove_file(&path).unwrap();
            std::os::unix::fs::symlink(&victim, &path).unwrap();
            assert!(!valid_in_at(
                dir.path(),
                pin_hash,
                Duration::from_secs(300),
                t0
            ));

            create_in_at(dir.path(), pin_hash, t0).unwrap();
            assert_eq!(std::fs::read(&victim).unwrap(), b"original");
            assert!(valid_in_at(
                dir.path(),
                pin_hash,
                Duration::from_secs(300),
                t0
            ));
        }
    }

    #[test]
    fn parse_ttl_matches_go_grammar() {
        assert_eq!(parse_ttl("").unwrap(), Duration::from_secs(15 * 60));
        assert_eq!(parse_ttl("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_ttl("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_ttl("1h30m").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_ttl("1.5h").unwrap(), Duration::from_secs(5400));
        assert_eq!(parse_ttl(".5s").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_ttl("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_ttl("100us").unwrap(), Duration::from_micros(100));
        assert_eq!(parse_ttl("100µs").unwrap(), Duration::from_micros(100));
        assert_eq!(parse_ttl("100μs").unwrap(), Duration::from_micros(100));
        assert_eq!(parse_ttl("1000ns").unwrap(), Duration::from_nanos(1000));
        assert_eq!(parse_ttl("8h").unwrap(), Duration::from_secs(8 * 3600));

        for bad in ["9h", "-5m", "0s", "0", "bad", "1d", "1w", "1h 30m", "1"] {
            assert!(parse_ttl(bad).is_err(), "expected err for {bad:?}");
        }
    }

    /// Writes raw ticket bytes with owner-only permissions and an explicit mtime.
    fn write_raw_ticket(dir: &Path, bytes: &[u8], mtime: SystemTime) {
        let path = ticket_path_in(dir);
        std::fs::write(&path, bytes).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    #[test]
    fn missing_or_malformed_tickets_are_rejected() {
        let dir = TempDir::new().unwrap();
        let t0 = UNIX_EPOCH + Duration::from_secs(1_797_135_200);
        let ttl = Duration::from_secs(300);
        assert!(!valid_in_at(dir.path(), "hash", ttl, t0), "no ticket");

        let good_token = "ab".repeat(32);
        let good_sig = "cd".repeat(32);
        let cases: [Vec<u8>; 5] = [
            vec![0xff, 0xfe, b'\n', 0xfd],
            format!("{good_token}{good_sig}").into_bytes(),
            format!("zz-not-hex\n{good_sig}").into_bytes(),
            format!("{good_token}\nnot-hex!").into_bytes(),
            format!("{good_token}\n{good_sig}").into_bytes(),
        ];
        for bytes in cases {
            write_raw_ticket(dir.path(), &bytes, t0);
            assert!(
                !valid_in_at(dir.path(), "hash", ttl, t0 + Duration::from_secs(1)),
                "accepted {:?}",
                String::from_utf8_lossy(&bytes)
            );
            // A rejected but unexpired ticket is left in place.
            assert!(ticket_path_in(dir.path()).exists());
        }
    }

    #[test]
    fn ticket_path_that_is_a_directory_is_not_valid_and_cannot_be_cleared() {
        let dir = TempDir::new().unwrap();
        let path = ticket_path_in(dir.path());
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"x").unwrap();

        assert!(!valid_in(dir.path(), "hash", DEFAULT_TTL));
        let err = clear_in(dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                SessionError::Io {
                    context: "failed to remove session ticket",
                    ..
                }
            ),
            "{err}"
        );

        // Installing over a non-empty directory fails and leaves no temp file behind.
        let err = create_in(dir.path(), "hash").unwrap_err();
        assert!(
            matches!(
                err,
                SessionError::Io {
                    context: "failed to install session ticket",
                    ..
                }
            ),
            "{err}"
        );
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [TICKET_FILE_NAME]);
    }

    #[test]
    fn create_in_a_file_path_fails() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        let err = create_in(&file, "hash").unwrap_err();
        assert!(
            matches!(
                err,
                SessionError::Io {
                    context: "failed to create config directory",
                    ..
                }
            ),
            "{err}"
        );
        assert!(
            err.to_string()
                .starts_with("failed to create config directory: ")
        );
    }

    #[test]
    fn pre_epoch_times_round_down() {
        let before = UNIX_EPOCH - Duration::from_millis(1500);
        assert_eq!(
            truncate_to_seconds(before),
            UNIX_EPOCH - Duration::from_secs(2)
        );
        assert_eq!(system_time_to_unix_secs(before), -2);
        let exact = UNIX_EPOCH - Duration::from_secs(3);
        assert_eq!(truncate_to_seconds(exact), exact);
        assert_eq!(system_time_to_unix_secs(exact), -3);
        let after = UNIX_EPOCH + Duration::from_millis(2500);
        assert_eq!(
            truncate_to_seconds(after),
            UNIX_EPOCH + Duration::from_secs(2)
        );
        assert_eq!(system_time_to_unix_secs(after), 2);
    }

    #[test]
    fn parse_ttl_signs_fractions_and_overflow() {
        assert_eq!(parse_ttl("+5m").unwrap(), Duration::from_secs(300));
        // Fraction digits past picosecond precision are ignored.
        assert_eq!(
            parse_ttl("1.0000000000009999s").unwrap(),
            Duration::from_secs(1)
        );
        for (bad, want) in [
            ("+", "invalid duration"),
            ("-", "invalid duration"),
            ("-0", "must be positive"),
            (".s", "invalid duration"),
            ("5", "missing unit"),
            ("5x", "unknown unit"),
            ("9999999999999999999h", "duration overflow"),
            (
                "99999999999999999999999999999999999999999s",
                "duration overflow",
            ),
        ] {
            let err = parse_ttl(bad).unwrap_err();
            assert!(
                matches!(&err, SessionError::InvalidTtl(m) if m.contains(want)),
                "{bad:?}: want {want:?}, got {err}"
            );
        }
        let err = parse_ttl("8h1s").unwrap_err();
        assert_eq!(err.to_string(), "session TTL 8h1s exceeds maximum of 8h");
    }
}
