//! Input typed at a hidden terminal prompt.

/// Refuses typed input that is about to be stored but could not be decoded.
///
/// `rpassword` turns each byte that is not UTF-8 into U+FFFD instead of
/// failing, so the value would be stored wrong with no message. Call this only
/// where something new is stored: a PIN or passphrase already stored that way
/// still has to open what it protects.
pub fn check_new(typed: &str) -> Result<(), UndecodableInput> {
    if typed.contains(char::REPLACEMENT_CHARACTER) {
        return Err(UndecodableInput);
    }
    Ok(())
}

/// See [`check_new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "some of what you typed is not valid UTF-8, so it would be stored wrong; set your terminal's text encoding to UTF-8 and try again"
)]
pub struct UndecodableInput;
