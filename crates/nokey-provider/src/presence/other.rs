use std::time::Duration;

use super::PresenceError;

const UNAVAILABLE_MSG: &str = "platform does not support LocalAuthentication";

/// Fails closed on non-macOS platforms where no OS presence dialog is implemented.
pub async fn confirm(_reason: &str, _timeout: Option<Duration>) -> Result<(), PresenceError> {
    Err(PresenceError::Unavailable(UNAVAILABLE_MSG.to_string()))
}

/// Synchronous version of [`confirm`] (fails closed on non-macOS platforms).
pub fn confirm_blocking(_reason: &str, _timeout: Option<Duration>) -> Result<(), PresenceError> {
    Err(PresenceError::Unavailable(UNAVAILABLE_MSG.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn non_macos_fails_closed_as_unavailable() {
        let err = confirm("test", None).await.unwrap_err();
        assert!(matches!(err, PresenceError::Unavailable(_)));
        let err_sync = confirm_blocking("test", Some(Duration::from_secs(1))).unwrap_err();
        assert!(matches!(err_sync, PresenceError::Unavailable(_)));
    }
}
