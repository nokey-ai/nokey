//! The copy of each audit entry that goes to the local syslog socket.
//!
//! `audit.log` is in a directory any program running as the user can write
//! to, so such a program can delete it. What journald or syslogd has received
//! is owned by root and it cannot. The copy is plain text that administrators
//! can read, so it holds the names of secrets and no free text: the command
//! line and the error message stay in the encrypted log.

use std::io;
use std::path::Path;

use chrono::{DateTime, Local, Utc};
use serde::Serialize;

use super::{AuditEntry, AuditFlag, ChainHead};

/// Where the system logger listens.
#[cfg(target_os = "macos")]
const SOCKET: &str = "/var/run/syslog";
#[cfg(all(unix, not(target_os = "macos")))]
const SOCKET: &str = "/dev/log";

/// How long a send may wait for a logger that has stopped reading.
#[cfg(unix)]
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Syslog facility `authpriv`, which loggers keep out of world-readable files.
const FACILITY: u8 = 10;
const SEVERITY_WARNING: u8 = 4;
const SEVERITY_NOTICE: u8 = 5;

/// Longest message sent. Loggers cut or drop longer ones.
const MAX_MESSAGE_BYTES: usize = 2048;

/// The fields of an entry that are copied. A field added to [`AuditEntry`]
/// is not sent until it is listed here.
#[derive(Serialize)]
struct Copy<'a> {
    /// Position of the entry in `audit.log` when it was written.
    seq: usize,
    /// Chain hash of the entry's line in `audit.log`.
    hmac: &'a str,
    timestamp: DateTime<Utc>,
    operation: &'a str,
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    flag: Option<AuditFlag>,
    auth_method: &'a str,
    user: &'a str,
    secret_names: &'a [String],
}

/// Formats `entry` as one RFC 3164 line. The fields that show an entry is
/// missing from `audit.log` come first, so they survive a logger's cut.
pub(super) fn line(entry: &AuditEntry, head: &ChainHead) -> Result<String, serde_json::Error> {
    let flag = entry.flag();
    let mut copy = Copy {
        seq: head.count,
        hmac: &head.hmac,
        timestamp: entry.timestamp,
        operation: &entry.operation,
        success: entry.success,
        flag,
        auth_method: &entry.auth_method,
        user: &entry.user,
        secret_names: &entry.secret_names,
    };
    let mut json = serde_json::to_string(&copy)?;
    let count;
    if json.len() > MAX_MESSAGE_BYTES {
        count = [format!("{} names", entry.secret_names.len())];
        copy.secret_names = &count;
        json = serde_json::to_string(&copy)?;
    }
    let severity = if flag.is_some() {
        SEVERITY_WARNING
    } else {
        SEVERITY_NOTICE
    };
    Ok(format!(
        "<{}>{} nokey[{}]: {json}",
        FACILITY * 8 + severity,
        Local::now().format("%b %e %H:%M:%S"),
        entry.pid
    ))
}

/// Sends `line` to the logger at `socket`, or at the system's own socket.
#[cfg(unix)]
pub(super) fn send(socket: Option<&Path>, line: &str) -> io::Result<()> {
    let sock = connect(socket)?;
    sock.set_write_timeout(Some(SEND_TIMEOUT))?;
    sock.send(line.as_bytes()).map(drop)
}

/// Checks that a logger is listening, without sending anything.
#[cfg(unix)]
pub(super) fn probe(socket: Option<&Path>) -> io::Result<()> {
    connect(socket).map(drop)
}

#[cfg(unix)]
fn connect(socket: Option<&Path>) -> io::Result<std::os::unix::net::UnixDatagram> {
    let sock = std::os::unix::net::UnixDatagram::unbound()?;
    sock.connect(socket.unwrap_or_else(|| Path::new(SOCKET)))?;
    Ok(sock)
}

#[cfg(not(unix))]
pub(super) fn send(_socket: Option<&Path>, _line: &str) -> io::Result<()> {
    probe(None)
}

#[cfg(not(unix))]
pub(super) fn probe(_socket: Option<&Path>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "syslog is not available on this platform",
    ))
}
