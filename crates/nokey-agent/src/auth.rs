//! How an agent proves who it is, at the start of each connection.
//!
//! ```text
//! broker: nokey-broker/1 <install ID> <agent ID> <nonce>
//! agent:  key <unix time> <public key> <signature>     or     unix
//! broker: ok
//! ```
//!
//! The signature covers everything that identifies the exchange, so it is of no
//! use for another agent, installation or connection.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use nokey_core::agent::{Agent, Attestation};
use rand::TryRng as _;
use rand::rngs::SysRng;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

use crate::AgentError;
use crate::key::{self, AgentKey};

const GREETING: &str = "nokey-broker/1";
const CONTEXT: &str = "nokey-agent-auth-v1";
const MAX_LINE: usize = 512;
const MAX_SKEW_SECS: i64 = 120;

/// How long a caller has to prove who it is.
pub(crate) const DEADLINE: Duration = Duration::from_secs(5);

/// What an agent proves its identity with.
pub enum Proof {
    Key(Box<AgentKey>),
    /// Nothing: the kernel tells the broker the user ID.
    Unix,
}

/// Reads one line, a byte at a time so that nothing after it is consumed.
async fn read_line(stream: &mut UnixStream) -> std::io::Result<String> {
    let mut line = Vec::new();
    loop {
        match stream.read_u8().await? {
            b'\n' => break,
            _ if line.len() == MAX_LINE => return Err(std::io::ErrorKind::InvalidData.into()),
            byte => line.push(byte),
        }
    }
    String::from_utf8(line).map_err(|_| std::io::ErrorKind::InvalidData.into())
}

fn message(install_id: &str, agent_id: &str, nonce: &str, time: &str) -> String {
    format!("{CONTEXT}\n{install_id}\n{agent_id}\n{nonce}\n{time}\n")
}

/// Random bytes in hex.
#[must_use]
pub fn random_hex<const N: usize>() -> String {
    let mut raw = [0u8; N];
    SysRng.try_fill_bytes(&mut raw).expect("OS RNG failed");
    hex::encode(raw)
}

/// Reports whether the account `uid` is at the other end of `stream`.
pub(crate) fn is_peer(stream: &UnixStream, uid: u32) -> bool {
    stream.peer_cred().is_ok_and(|peer| peer.uid() == uid)
}

/// Broker side: returns why the caller is not `agent`, if it isn't.
pub(crate) async fn accept(
    stream: &mut UnixStream,
    install_id: &str,
    agent: &Agent,
) -> Result<(), String> {
    let nonce = random_hex::<32>();
    let io = |e: std::io::Error| format!("connection failed during authentication: {e}");
    let greeting = format!("{GREETING} {install_id} {} {nonce}\n", agent.id);
    stream.write_all(greeting.as_bytes()).await.map_err(io)?;
    let reply = read_line(stream).await.map_err(io)?;
    match &agent.attest {
        Attestation::Unix { uid } => {
            let peer = stream.peer_cred().map_err(io)?.uid();
            if peer != *uid {
                return Err(format!("connected as user ID {peer}"));
            }
        }
        Attestation::Key { alg, jkt } => {
            let fields: Vec<&str> = reply.split(' ').collect();
            let ["key", time, public, sig] = fields[..] else {
                return Err("no key proof".to_string());
            };
            let (Ok(secs), Ok(public), Ok(sig)) = (
                time.parse::<i64>(),
                URL_SAFE_NO_PAD.decode(public),
                URL_SAFE_NO_PAD.decode(sig),
            ) else {
                return Err("malformed key proof".to_string());
            };
            // The nonce is what stops a replay. The time only shows a clock
            // that is off, which would also make expiry dates wrong.
            if Utc::now().timestamp().abs_diff(secs) > MAX_SKEW_SECS.unsigned_abs() {
                return Err("the clocks differ by more than 2 minutes".to_string());
            }
            if key::thumbprint(*alg, &public).as_deref() != Some(jkt.as_str()) {
                return Err("a key that is not enrolled for this agent".to_string());
            }
            let signed = message(install_id, &agent.id, &nonce, time);
            if !key::verify(*alg, &public, signed.as_bytes(), &sig) {
                return Err("a wrong signature".to_string());
            }
        }
    }
    stream.write_all(b"ok\n").await.map_err(io)
}

/// Agent side: proves who it is on a fresh connection to the broker.
pub(crate) async fn prove(stream: &mut UnixStream, proof: &Proof) -> Result<(), AgentError> {
    let io = || AgentError::io("the broker closed the connection");
    let greeting = read_line(stream).await.map_err(io())?;
    let fields: Vec<&str> = greeting.split(' ').collect();
    let [GREETING, install_id, agent_id, nonce] = fields[..] else {
        return Err(AgentError::msg(
            "the broker speaks a protocol this nokey version does not know",
        ));
    };
    let reply = match proof {
        Proof::Unix => "unix\n".to_string(),
        Proof::Key(key) => {
            let time = Utc::now().timestamp().to_string();
            let sig = key.sign(message(install_id, agent_id, nonce, &time).as_bytes())?;
            format!(
                "key {time} {} {}\n",
                URL_SAFE_NO_PAD.encode(key.public()),
                URL_SAFE_NO_PAD.encode(sig)
            )
        }
    };
    stream.write_all(reply.as_bytes()).await.map_err(io())?;
    match read_line(stream).await {
        Ok(line) if line == "ok" => Ok(()),
        _ => Err(AgentError::msg(
            "the broker did not accept this agent's identity",
        )),
    }
}
