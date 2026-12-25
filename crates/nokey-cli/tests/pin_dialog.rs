//! The Linux approval dialog: what is shown, and which answers approve.
#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use nokey_cli::commands::mcp::KeyringOpenerFn;
use nokey_cli::pin_dialog::{AskPinFn, presence};
use nokey_core::auth::hash_pin_argon2id;
use nokey_provider::memory::MemoryProvider;
use nokey_provider::presence::PresenceError;
use nokey_provider::presence::pinentry::DialogError;
use nokey_provider::store::KeyringStore;
use zeroize::Zeroizing;

type Shown = Arc<Mutex<Vec<String>>>;

/// A keyring, with `pin` set if given.
fn keyring(pin: Option<&str>) -> KeyringOpenerFn {
    let provider = Arc::new(MemoryProvider::new());
    if let Some(pin) = pin {
        KeyringStore::with_shared(provider.clone())
            .set_pin_hash(&hash_pin_argon2id(pin).unwrap())
            .unwrap();
    }
    Arc::new(move || Ok(KeyringStore::with_shared(provider.clone())))
}

/// A dialog that records what it showed and gives `answers` in turn.
fn dialog(answers: Vec<Result<&'static str, DialogError>>) -> (AskPinFn, Shown) {
    let shown = Shown::default();
    let answers = Mutex::new(VecDeque::from(answers));
    let record = Arc::clone(&shown);
    let ask: AskPinFn = Arc::new(move |text| {
        record.lock().unwrap().push(text);
        let answer = answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected dialog");
        Box::pin(async move { answer.map(|pin| Zeroizing::new(pin.to_string())) })
    });
    (ask, shown)
}

#[tokio::test]
async fn the_right_pin_approves_what_the_dialog_showed() {
    let (ask, shown) = dialog(vec![Ok("2468")]);
    let confirm = presence(keyring(Some("2468")), ask);

    confirm("approve \"gh\"\n\nsecrets: GITHUB_TOKEN".to_string())
        .await
        .unwrap();
    assert_eq!(
        *shown.lock().unwrap(),
        [
            "An MCP client asks you to approve \"gh\"\n\nsecrets: GITHUB_TOKEN\n\nEnter your nokey PIN to approve."
        ]
    );
}

#[tokio::test]
async fn a_dialog_that_is_not_answered_with_a_pin_refuses() {
    let refusals = [
        (DialogError::Cancelled, "not confirmed: cancelled"),
        (
            DialogError::TimedOut,
            "not confirmed: nobody answered the approval dialog in time",
        ),
        (
            DialogError::Unavailable("this session has no graphical display".to_string()),
            "not confirmed: no approval dialog is available: this session has no graphical display",
        ),
    ];
    for (answer, want) in refusals {
        let (ask, _) = dialog(vec![Err(answer)]);
        let err = presence(keyring(Some("2468")), ask)("approve".to_string())
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), want);
    }
}

#[tokio::test]
async fn wrong_pins_refuse_and_then_lock_out_without_asking() {
    let (ask, shown) = dialog(vec![Ok("0000"); 3]);
    let confirm = presence(keyring(Some("2468")), ask);

    for _ in 0..3 {
        let err = confirm("approve".to_string()).await.unwrap_err();
        assert_eq!(
            err,
            PresenceError::Failed("authentication failed: incorrect PIN".to_string())
        );
    }
    let err = confirm("approve".to_string()).await.unwrap_err();
    assert!(
        err.to_string().contains("too many failed attempts"),
        "{err}"
    );
    assert_eq!(shown.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn without_a_pin_nothing_is_shown_and_the_request_is_refused() {
    let (ask, shown) = dialog(Vec::new());
    let err = presence(keyring(None), ask)("approve".to_string())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("nokey auth setup"), "{err}");
    assert!(shown.lock().unwrap().is_empty());
}
