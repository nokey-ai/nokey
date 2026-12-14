use std::time::Duration;

use nokey_macos_sys::{LaContext, LaError, LaPolicy};

use super::PresenceError;

pub(crate) fn map_la_error(err: LaError) -> PresenceError {
    if err.is_unavailable() {
        PresenceError::Unavailable(err.to_string())
    } else if err.is_cancelled() {
        PresenceError::Cancelled
    } else {
        PresenceError::Failed(err.to_string())
    }
}

/// Evaluates `LAPolicyDeviceOwnerAuthentication` asynchronously on a blocking thread.
///
/// If `timeout` elapses, [`nokey_macos_sys::LaCancelHandle::invalidate`] cancels the
/// underlying `LAContext` and returns [`PresenceError::Cancelled`].
pub async fn confirm(reason: &str, timeout: Option<Duration>) -> Result<(), PresenceError> {
    let ctx = LaContext::new().map_err(map_la_error)?;
    let cancel = ctx.cancel_handle();
    let reason_owned = reason.to_string();

    let mut handle = tokio::task::spawn_blocking(move || {
        ctx.evaluate(LaPolicy::DeviceOwnerAuthentication, &reason_owned, timeout)
    });

    match timeout {
        Some(dur) => match tokio::time::timeout(dur, &mut handle).await {
            Ok(join_res) => match join_res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(map_la_error(err)),
                Err(err) => Err(PresenceError::Failed(format!(
                    "presence task failed: {err}"
                ))),
            },
            Err(_elapsed) => {
                cancel.invalidate();
                let _ = handle.await;
                Err(PresenceError::Cancelled)
            }
        },
        None => match handle.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(map_la_error(err)),
            Err(err) => Err(PresenceError::Failed(format!(
                "presence task failed: {err}"
            ))),
        },
    }
}

/// Synchronous version of [`confirm`].
pub fn confirm_blocking(reason: &str, timeout: Option<Duration>) -> Result<(), PresenceError> {
    let ctx = LaContext::new().map_err(map_la_error)?;
    ctx.evaluate(LaPolicy::DeviceOwnerAuthentication, reason, timeout)
        .map_err(map_la_error)
}
