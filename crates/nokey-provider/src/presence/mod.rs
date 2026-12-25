use std::time::Duration;

use thiserror::Error;

#[cfg(target_os = "macos")]
pub mod darwin;
#[cfg(not(target_os = "macos"))]
pub mod other;
#[cfg(target_os = "linux")]
pub mod pinentry;

/// Maximum byte length of the reason string displayed in the OS presence dialog.
pub const MAX_REASON_BYTES: usize = 400;

/// Errors returned by human presence confirmation checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PresenceError {
    /// This platform has no dialog that nokey can use (every one but macOS).
    #[error("no Touch ID or login-password prompt is available: {0}")]
    Unsupported(String),

    /// The dialog can't be shown right now (headless/SSH, or no passcode).
    #[error("no Touch ID or login-password prompt is available: {0}")]
    Unavailable(String),

    /// The user or system cancelled the confirmation prompt (or it timed out).
    #[error("not confirmed: cancelled")]
    Cancelled,

    /// Authentication failed or encountered an unexpected platform error.
    #[error("not confirmed: {0}")]
    Failed(String),
}

impl PresenceError {
    /// Whether nobody could be asked, as opposed to someone not confirming.
    #[must_use]
    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unsupported(_) | Self::Unavailable(_))
    }
}

/// Truncates `reason` to at most [`MAX_REASON_BYTES`] bytes on a valid UTF-8
/// character boundary, appending `"…"` (`\u{2026}`) when truncated.
#[must_use]
pub fn cap_reason(reason: &str) -> String {
    if reason.len() <= MAX_REASON_BYTES {
        return reason.to_string();
    }
    let mut cut = MAX_REASON_BYTES;
    while cut > 0 && !reason.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}\u{2026}", &reason[..cut])
}

/// Prompts the person at the machine to confirm an action using the OS
/// authentication dialog (Touch ID or login password on macOS).
///
/// Fails closed with [`PresenceError::Unsupported`] on non-macOS platforms, and
/// with [`PresenceError::Unavailable`] in non-interactive sessions or when no
/// device passcode is set.
pub async fn confirm(reason: &str, timeout: Option<Duration>) -> Result<(), PresenceError> {
    let capped = cap_reason(reason);
    #[cfg(target_os = "macos")]
    {
        darwin::confirm(&capped, timeout).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        other::confirm(&capped, timeout).await
    }
}

/// Synchronous version of [`confirm`] for non-async callers.
pub fn confirm_blocking(reason: &str, timeout: Option<Duration>) -> Result<(), PresenceError> {
    let capped = cap_reason(reason);
    #[cfg(target_os = "macos")]
    {
        darwin::confirm_blocking(&capped, timeout)
    }
    #[cfg(not(target_os = "macos"))]
    {
        other::confirm_blocking(&capped, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_reason_under_at_and_over_limit() {
        let short = "nokey: gh wants GITHUB_TOKEN";
        assert_eq!(cap_reason(short), short);

        let exact = "a".repeat(MAX_REASON_BYTES);
        assert_eq!(cap_reason(&exact), exact);

        let over = "a".repeat(MAX_REASON_BYTES + 1);
        let got_over = cap_reason(&over);
        assert_eq!(got_over.len(), MAX_REASON_BYTES + "\u{2026}".len());
        assert!(got_over.ends_with('\u{2026}'));

        // Two-byte UTF-8 rune repeated: 400 chars = 800 bytes.
        let two_byte = "\u{00e9}".repeat(MAX_REASON_BYTES);
        let got_two = cap_reason(&two_byte);
        assert!(got_two.is_char_boundary(got_two.len()));
        assert!(got_two.len() <= MAX_REASON_BYTES + "\u{2026}".len());
        assert!(got_two.ends_with('\u{2026}'));

        // 4-byte emoji crossing the 400-byte boundary (e.g. 399 ASCII + emoji).
        let mut cross = "x".repeat(MAX_REASON_BYTES - 1);
        cross.push('\u{1f510}');
        let got_cross = cap_reason(&cross);
        assert_eq!(
            got_cross,
            format!("{}\u{2026}", "x".repeat(MAX_REASON_BYTES - 1))
        );
    }
}
