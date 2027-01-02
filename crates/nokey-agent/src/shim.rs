//! The shim: an ordinary proxy inside an agent's sandbox. It proves who the
//! agent is to the broker and passes bytes on. It decides nothing.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use subtle::ConstantTimeEq as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Semaphore;

use crate::AgentError;
use crate::auth::{self, Proof};

const USER: &str = "nokey";
const MAX_HEAD: usize = 16 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 256;

pub struct Shim {
    listener: TcpListener,
    addr: SocketAddr,
    password: String,
    socket: PathBuf,
    proof: Proof,
}

impl Shim {
    /// Listens on loopback. Port 0 picks a free one.
    ///
    /// Other accounts can reach a loopback port, so each start makes up a
    /// password that clients have to send.
    pub async fn bind(socket: PathBuf, proof: Proof, port: u16) -> Result<Self, AgentError> {
        let io = || AgentError::io(format!("listen on 127.0.0.1:{port}"));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(io())?;
        Ok(Self {
            addr: listener.local_addr().map_err(io())?,
            listener,
            password: auth::random_hex::<32>(),
            socket,
            proof,
        })
    }

    /// Proxy URL for clients, with the password.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{USER}:{}@{}", self.password, self.addr)
    }

    /// Checks that the broker can be reached and accepts this agent.
    pub async fn check(&self) -> Result<(), AgentError> {
        dial(&self.socket, &self.proof).await.map(drop)
    }

    pub async fn run(self) {
        let expected = STANDARD.encode(format!("{USER}:{}", self.password));
        let shared = Arc::new((self.socket, self.proof, expected));
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
                return;
            };
            let Ok((stream, _)) = self.listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let shared = Arc::clone(&shared);
            tokio::spawn(async move {
                let (socket, proof, expected) = &*shared;
                let _ = relay(stream, socket, proof, expected).await;
                drop(slot);
            });
        }
    }
}

/// Serves `shim` while `command` runs, and returns its exit code.
pub async fn run_with(shim: Shim, mut command: std::process::Command) -> Result<i32, AgentError> {
    use std::os::unix::process::ExitStatusExt as _;
    use tokio::signal::unix::{SignalKind, signal};

    let io = || AgentError::io("run the command");
    // The terminal sends SIGINT to the command too, which decides what to do.
    let mut interrupt = signal(SignalKind::interrupt()).map_err(io())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(io())?;
    let server = tokio::spawn(shim.run());
    let mut child = command.spawn().map_err(io())?;
    let pid = i32::try_from(child.id())
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    let mut waiting = tokio::task::spawn_blocking(move || child.wait());
    let status = loop {
        tokio::select! {
            status = &mut waiting => break status,
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {
                if let Some(pid) = pid {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
                }
            }
        }
    };
    server.abort();
    let status = status
        .map_err(|e| AgentError::msg(format!("run the command: {e}")))?
        .map_err(io())?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

async fn dial(socket: &PathBuf, proof: &Proof) -> Result<UnixStream, AgentError> {
    let exchange = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(AgentError::io(format!(
                "connect to the broker at {}",
                socket.display()
            )))?;
        auth::prove(&mut stream, proof).await?;
        Ok(stream)
    };
    tokio::time::timeout(auth::DEADLINE, exchange)
        .await
        .map_err(|_| AgentError::msg("the broker does not answer"))?
}

/// Reads the head of a request. Returns it and what came after it.
async fn read_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Some((String::from_utf8(buf).ok()?, rest));
        }
        if buf.len() > MAX_HEAD || stream.read_buf(&mut buf).await.ok()? == 0 {
            return None;
        }
    }
}

/// Returns the `host:port` of a `CONNECT` request.
fn connect_target(head: &str) -> Option<&str> {
    let mut words = head.lines().next()?.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("CONNECT"), Some(target), Some("HTTP/1.1" | "HTTP/1.0"), None) => Some(target),
        _ => None,
    }
}

fn authorized(head: &str, expected: &str) -> bool {
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
        .filter_map(|(_, value)| value.trim().split_once(' '))
        .any(|(scheme, sent)| {
            scheme.eq_ignore_ascii_case("basic")
                && bool::from(sent.trim().as_bytes().ct_eq(expected.as_bytes()))
        })
}

async fn answer(mut stream: TcpStream, status: &str, text: &str) -> std::io::Result<()> {
    let challenge = if status.starts_with("407") {
        "Proxy-Authenticate: Basic realm=\"nokey\"\r\n"
    } else {
        ""
    };
    let body = format!("nokey: {text}\n");
    let head = format!(
        "HTTP/1.1 {status}\r\n{challenge}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

async fn relay(
    mut stream: TcpStream,
    socket: &PathBuf,
    proof: &Proof,
    expected: &str,
) -> std::io::Result<()> {
    let _ = stream.set_nodelay(true);
    let head = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut stream)).await;
    let Ok(Some((head, rest))) = head else {
        return Ok(());
    };
    if !authorized(&head, expected) {
        let text = "this proxy needs the user name and password from its URL";
        return answer(stream, "407 Proxy Authentication Required", text).await;
    }
    let Some(target) = connect_target(&head) else {
        return answer(stream, "400 Bad Request", "only HTTPS is served").await;
    };
    let mut broker = match dial(socket, proof).await {
        Ok(broker) => broker,
        Err(e) => return answer(stream, "502 Bad Gateway", &e.to_string()).await,
    };
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    broker.write_all(request.as_bytes()).await?;
    broker.write_all(&rest).await?;
    copy_bidirectional(&mut stream, &mut broker).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_connect_with_the_password_passes() {
        let head =
            "CONNECT a.example:443 HTTP/1.1\r\nHost: x\r\nproxy-authorization: basic abc\r\n\r\n";
        assert_eq!(connect_target(head), Some("a.example:443"));
        assert!(authorized(head, "abc"));
        assert!(!authorized(head, "abd"));
        assert!(!authorized("CONNECT a:443 HTTP/1.1\r\n\r\n", "abc"));
        assert_eq!(connect_target("GET http://a/ HTTP/1.1\r\n\r\n"), None);
        assert_eq!(connect_target("CONNECT a b HTTP/1.1\r\n\r\n"), None);
    }
}
