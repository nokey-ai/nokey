//! Approval at the machine on Linux: a pinentry dialog that asks for the nokey PIN.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use nokey_core::auth::{self, AuthError, PinPrompter};
use nokey_mcp::BoxFuture;
use nokey_provider::presence::pinentry::{DialogError, Pinentry};
use nokey_provider::presence::{PresenceError, cap_reason};
use nokey_provider::store::KeyringStore;
use zeroize::Zeroizing;

use crate::commands::mcp::{AsyncPresenceConfirmFn, KeyringOpenerFn};

/// How long the dialog waits before the request is refused.
pub const TIMEOUT: Duration = Duration::from_secs(120);

/// Shows a dialog with the given text and returns the PIN typed into it.
pub type AskPinFn =
    Arc<dyn Fn(String) -> BoxFuture<'static, Result<Zeroizing<String>, DialogError>> + Send + Sync>;

/// [`AskPinFn`] backed by the system's pinentry.
#[must_use]
pub fn system_dialog() -> AskPinFn {
    Arc::new(|text| Box::pin(async move { Pinentry::system()?.ask_pin(&text, TIMEOUT).await }))
}

/// Builds the confirmation step of an MCP approval: `ask` shows the request
/// and the answer must be the nokey PIN. Refuses when no PIN is set, because a
/// dialog with only a button proves nothing about who pressed it.
pub fn presence(opener: KeyringOpenerFn, ask: AskPinFn) -> AsyncPresenceConfirmFn {
    Arc::new(move |reason| {
        let (opener, ask) = (Arc::clone(&opener), Arc::clone(&ask));
        Box::pin(async move {
            let (store, hash) = blocking(move || pin_record(&opener)).await?;
            let text = format!(
                "An MCP client asks you to {}\n\nEnter your nokey PIN to approve.",
                cap_reason(&reason)
            );
            let pin = ask(text).await.map_err(|err| match err {
                DialogError::Cancelled => PresenceError::Cancelled,
                err => PresenceError::Failed(err.to_string()),
            })?;
            blocking(move || check_pin(&store, &hash, pin)).await
        })
    })
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, PresenceError> + Send + 'static,
) -> Result<T, PresenceError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| PresenceError::Failed(format!("approval task failed: {e}")))?
}

fn failed(err: impl std::fmt::Display) -> PresenceError {
    PresenceError::Failed(err.to_string())
}

/// Opens the keyring and reads the PIN hash, before anything is shown: nobody
/// is asked for a PIN that isn't set or is locked out.
fn pin_record(
    opener: &KeyringOpenerFn,
) -> Result<(KeyringStore, Zeroizing<String>), PresenceError> {
    let store = opener().map_err(failed)?;
    if !store.has_pin().map_err(failed)? {
        return Err(PresenceError::Failed(
            "approving at this machine needs a nokey PIN; run 'nokey auth setup' in a terminal"
                .to_string(),
        ));
    }
    let hash = store.get_pin_hash().map_err(failed)?;
    auth::check_backoff_at(&store, Utc::now()).map_err(failed)?;
    Ok((store, hash))
}

/// Checks `pin` the way the terminal prompt does, counting a wrong one
/// towards the lockout.
fn check_pin(
    store: &KeyringStore,
    hash: &str,
    pin: Zeroizing<String>,
) -> Result<(), PresenceError> {
    let mut entered = Entered(Some(pin));
    auth::authenticate_with(
        hash,
        &mut entered,
        Some(store),
        Utc::now(),
        &mut std::io::sink(),
    )
    .map_err(failed)
}

/// Hands [`auth::authenticate_with`] the PIN the dialog already collected.
struct Entered(Option<Zeroizing<String>>);

impl PinPrompter for Entered {
    fn is_terminal(&self) -> bool {
        true
    }

    fn read_pin(
        &mut self,
        _prompt: &str,
        _out: &mut dyn std::io::Write,
    ) -> Result<Zeroizing<String>, AuthError> {
        self.0
            .take()
            .ok_or_else(|| AuthError::ReadPin("the dialog was already answered".to_string()))
    }
}
