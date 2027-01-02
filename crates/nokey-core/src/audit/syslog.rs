//! The copy of each audit entry that goes to the system log.
//!
//! `audit.log` is in a directory any program running as the user can write
//! to, so such a program can delete it. What the system's logger has received
//! is owned by root and it cannot. The copy is plain text that administrators
//! can read, so it holds the names of secrets and no free text: the command
//! line and the error message stay in the encrypted log.

use std::io;
use std::path::Path;

#[cfg(unix)]
use chrono::Local;
use chrono::{DateTime, Utc};
use serde::Serialize;

use super::{AuditEntry, AuditFlag, ChainHead};

/// Where the system logger listens. macOS has no usable socket: it accepts what
/// is sent to `/var/run/syslog` and drops it, so there nokey calls syslog(3).
#[cfg(all(unix, not(target_os = "macos")))]
const SOCKET: &str = "/dev/log";

/// How long a send may wait for a logger that has stopped reading.
#[cfg(unix)]
const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Syslog facility `authpriv`, which loggers keep out of world-readable files.
const FACILITY: u8 = 10;
const SEVERITY_WARNING: u8 = 4;
const SEVERITY_NOTICE: u8 = 5;

/// Longest message sent. Loggers cut or drop longer ones; macOS cuts after
/// about 1020 bytes.
pub(super) const MAX_MESSAGE_BYTES: usize = if cfg!(target_os = "macos") {
    1000
} else {
    2048
};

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
    /// SPIFFE ID of the agent that acted, if one did.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<&'a str>,
}

/// A copy ready to send.
#[cfg_attr(not(unix), allow(dead_code))]
pub(super) struct Message {
    /// Syslog facility and severity.
    priority: u8,
    pid: i64,
    pub(super) json: String,
}

#[cfg(unix)]
impl Message {
    /// The message as one RFC 3164 line.
    fn line(&self) -> String {
        format!(
            "<{}>{} nokey[{}]: {}",
            self.priority,
            Local::now().format("%b %e %H:%M:%S"),
            self.pid,
            self.json
        )
    }
}

/// Builds the copy of `entry`. The fields that show an entry is missing from
/// `audit.log` come first, so they survive a logger's cut.
pub(super) fn message(entry: &AuditEntry, head: &ChainHead) -> Result<Message, serde_json::Error> {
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
        agent: entry.agent.as_ref().map(|a| a.principal.as_str()),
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
    Ok(Message {
        priority: FACILITY * 8 + severity,
        pid: entry.pid,
        json,
    })
}

/// Sends `message` to the logger at `socket`, or to the system's own.
#[cfg(unix)]
pub(super) fn send(socket: Option<&Path>, message: &Message) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if socket.is_none() {
        return nokey_macos_sys::system_log(message.priority.into(), &message.json)
            .map_err(io::Error::from);
    }
    let sock = connect(socket)?;
    sock.set_write_timeout(Some(SEND_TIMEOUT))?;
    sock.send(message.line().as_bytes()).map(drop)
}

/// Checks that a logger is listening, without sending anything. macOS gives no
/// way to tell, so there its own logger always passes.
#[cfg(unix)]
pub(super) fn probe(socket: Option<&Path>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if socket.is_none() {
        return Ok(());
    }
    connect(socket).map(drop)
}

#[cfg(unix)]
fn connect(socket: Option<&Path>) -> io::Result<std::os::unix::net::UnixDatagram> {
    let sock = std::os::unix::net::UnixDatagram::unbound()?;
    #[cfg(not(target_os = "macos"))]
    let socket = socket.or(Some(Path::new(SOCKET)));
    sock.connect(socket.ok_or(io::ErrorKind::NotFound)?)?;
    Ok(sock)
}

#[cfg(not(unix))]
pub(super) fn send(_socket: Option<&Path>, _message: &Message) -> io::Result<()> {
    probe(None)
}

#[cfg(not(unix))]
pub(super) fn probe(_socket: Option<&Path>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "syslog is not available on this platform",
    ))
}
