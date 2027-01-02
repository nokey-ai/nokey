//! Bytes that are not UTF-8, typed at a real terminal.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};

use portable_pty::{CommandBuilder, PtySize, native_pty_system};

#[test]
fn set_refuses_a_value_the_terminal_sent_in_another_encoding() {
    let home = tempfile::tempdir().unwrap();
    let pty = native_pty_system().openpty(PtySize::default()).unwrap();
    let mut cmd = CommandBuilder::new(env!("CARGO_BIN_EXE_nokey"));
    cmd.args(["--backend", "file", "set", "API_KEY"]);
    cmd.env("HOME", home.path());
    cmd.env_remove("XDG_CONFIG_HOME");
    let mut child = pty.slave.spawn_command(cmd).unwrap();
    drop(pty.slave);
    let mut reader = pty.master.try_clone_reader().unwrap();
    let mut writer = pty.master.take_writer().unwrap();

    let mut shown = String::new();
    let mut buf = [0u8; 1024];
    let mut answers = [
        ("Enter value for API_KEY: ", &b"caf\xff\n"[..]),
        // Only reached when the value is accepted.
        ("Enter passphrase", b"a-passphrase\n"),
    ]
    .into_iter()
    .peekable();
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        shown.push_str(&String::from_utf8_lossy(&buf[..n]));
        if let Some((_, typed)) =
            answers.next_if(|(prompt, _)| shown.contains(prompt) && shown.ends_with(": "))
        {
            writer.write_all(typed).unwrap();
        }
    }

    assert!(!child.wait().unwrap().success(), "{shown}");
    assert!(shown.contains("UTF-8"), "{shown}");
    let stored = walk(home.path()).iter().any(|p| p.ends_with("API_KEY"));
    assert!(!stored, "the value was stored");
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}
