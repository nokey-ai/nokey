//! Asks for the nokey PIN in a graphical pinentry dialog.
//!
//! The program that wants the approval may be an agent running as the same
//! user, so nothing it controls picks the dialog: pinentry is run from a fixed
//! system path with a scrubbed environment. A dialog alone proves little (the
//! agent can point it at a display of its own), which is why it asks for the
//! PIN and the caller checks it.

use std::ffi::OsString;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{ChildStdin, ChildStdout, Command};
use zeroize::Zeroizing;

/// Graphical pinentry programs, then the system default.
const PROGRAMS: &[&str] = &[
    "/usr/bin/pinentry-gnome3",
    "/usr/bin/pinentry-qt",
    "/usr/bin/pinentry-qt5",
    "/usr/bin/pinentry-gtk-2",
    "/usr/bin/pinentry-fltk",
    "/usr/bin/pinentry",
    "/run/current-system/sw/bin/pinentry",
];

/// The only variables pinentry gets: where the graphical session is.
const SESSION_ENV: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
];

/// Longest line the Assuan protocol allows, without its newline.
const MAX_LINE: usize = 1000;

/// Room left on the `SETDESC` line for the escaped description.
const MAX_DESCRIPTION: usize = MAX_LINE - 100;

/// Low 16 bits of a pinentry error code (libgpg-error).
const ERR_TIMEOUT: u32 = 62;
const ERR_CANCELED: u32 = 99;
const ERR_NOT_CONFIRMED: u32 = 114;

/// Why the dialog returned no PIN.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DialogError {
    /// Nobody could be asked: no graphical session or no pinentry program.
    #[error("no approval dialog is available: {0}")]
    Unavailable(String),

    /// The person closed the dialog or left the PIN empty.
    #[error("cancelled")]
    Cancelled,

    /// Nobody answered in time.
    #[error("nobody answered the approval dialog in time")]
    TimedOut,

    /// pinentry failed or answered something unexpected.
    #[error("the approval dialog failed: {0}")]
    Failed(String),
}

/// A pinentry program and the environment it runs with.
#[derive(Debug)]
pub struct Pinentry {
    program: PathBuf,
    env: Vec<(&'static str, OsString)>,
}

impl Pinentry {
    /// Finds the system's pinentry and the graphical session to show it in.
    pub fn system() -> Result<Self, DialogError> {
        let env = session_env(|name| std::env::var_os(name))?;
        let program = PROGRAMS
            .iter()
            .map(Path::new)
            .find(|path| is_system_program(path))
            .ok_or_else(|| {
                DialogError::Unavailable(
                    "no pinentry program is installed (install pinentry-gnome3 or pinentry-qt)"
                        .to_string(),
                )
            })?;
        Ok(Self {
            program: program.to_path_buf(),
            env,
        })
    }

    /// Shows `description` and returns the PIN the person typed. The dialog is
    /// closed after `timeout`.
    pub async fn ask_pin(
        &self,
        description: &str,
        timeout: Duration,
    ) -> Result<Zeroizing<String>, DialogError> {
        let mut child = Command::new(&self.program)
            .env_clear()
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                DialogError::Unavailable(format!("cannot run {}: {e}", self.program.display()))
            })?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(DialogError::Failed("pinentry has no pipes".to_string()));
        };
        let mut conn = Connection { stdin, stdout };
        let pin = tokio::time::timeout(timeout, conn.get_pin(description))
            .await
            .unwrap_or(Err(DialogError::TimedOut));
        // Closes a dialog that is still open. `kill_on_drop` covers a caller
        // that gives up first.
        let _ = child.kill().await;
        pin
    }
}

/// Returns the graphical session's variables, or an error if there is no session.
fn session_env(
    var: impl Fn(&str) -> Option<OsString>,
) -> Result<Vec<(&'static str, OsString)>, DialogError> {
    let env: Vec<_> = SESSION_ENV
        .iter()
        .filter_map(|&name| Some((name, var(name).filter(|value| !value.is_empty())?)))
        // Fixed, so the description's UTF-8 is read as such.
        .chain([("LC_CTYPE", OsString::from("C.UTF-8"))])
        .collect();
    if env
        .iter()
        .any(|(name, _)| matches!(*name, "DISPLAY" | "WAYLAND_DISPLAY"))
    {
        Ok(env)
    } else {
        Err(DialogError::Unavailable(
            "this session has no graphical display".to_string(),
        ))
    }
}

/// Whether `path` is a program only root can replace.
fn is_system_program(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

struct Connection {
    stdin: ChildStdin,
    stdout: ChildStdout,
}

impl Connection {
    async fn get_pin(&mut self, description: &str) -> Result<Zeroizing<String>, DialogError> {
        self.reply().await?;
        let description = format!("SETDESC {}", escape(description));
        for command in [
            "SETTITLE nokey",
            &description,
            "SETPROMPT nokey PIN:",
            "SETOK Approve",
            "SETCANCEL Refuse",
        ] {
            self.command(command).await?;
        }
        match self.command("GETPIN").await? {
            Some(pin) if !pin.is_empty() => Ok(pin),
            _ => Err(DialogError::Cancelled),
        }
    }

    async fn command(&mut self, line: &str) -> Result<Option<Zeroizing<String>>, DialogError> {
        let write = async {
            self.stdin.write_all(line.as_bytes()).await?;
            self.stdin.write_all(b"\n").await?;
            self.stdin.flush().await
        };
        write.await.map_err(|e| closed(&e))?;
        self.reply().await
    }

    /// Reads up to the `OK` or `ERR` that ends a reply, returning its data line.
    async fn reply(&mut self) -> Result<Option<Zeroizing<String>>, DialogError> {
        let mut data = None;
        loop {
            let line = self.line().await?;
            let (word, rest) = match line.iter().position(|&b| b == b' ') {
                Some(space) => (&line[..space], &line[space + 1..]),
                None => (&line[..], &[][..]),
            };
            match word {
                b"OK" => return Ok(data),
                b"D" => data = Some(unescape(rest)?),
                b"ERR" => return Err(error_reply(rest)),
                // Status lines and comments.
                b"S" | b"#" => {}
                _ => return Err(DialogError::Failed("unexpected reply".to_string())),
            }
        }
    }

    /// Reads one line, a byte at a time so that no buffer keeps the PIN.
    async fn line(&mut self) -> Result<Zeroizing<Vec<u8>>, DialogError> {
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
        loop {
            match self.stdout.read_u8().await.map_err(|e| closed(&e))? {
                b'\n' => return Ok(line),
                _ if line.len() == MAX_LINE => {
                    return Err(DialogError::Failed("reply is too long".to_string()));
                }
                byte => line.push(byte),
            }
        }
    }
}

fn closed(err: &std::io::Error) -> DialogError {
    DialogError::Failed(format!("pinentry stopped: {err}"))
}

/// Maps `ERR <code> <text>`.
fn error_reply(rest: &[u8]) -> DialogError {
    let text = String::from_utf8_lossy(rest);
    let code = text
        .split(' ')
        .next()
        .and_then(|code| code.parse::<u32>().ok());
    match code.map(|code| code & 0xffff) {
        Some(ERR_CANCELED | ERR_NOT_CONFIRMED) => DialogError::Cancelled,
        Some(ERR_TIMEOUT) => DialogError::TimedOut,
        _ => DialogError::Failed(text.chars().filter(|c| !c.is_control()).take(120).collect()),
    }
}

/// Encodes `text` as one Assuan argument that shows exactly what it says.
///
/// Newlines and `%` are percent-escaped, so text cannot end the command or
/// spell an escape of its own. Other control characters, and the invisible
/// ones that reorder or hide text, become U+FFFD. Text that would overflow the
/// line is cut and ends with an ellipsis.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut utf8 = [0; 4];
    for c in text.chars() {
        let piece: &str = match c {
            '\n' => "%0A",
            '%' => "%25",
            c if c.is_control() || is_invisible(c) => "\u{fffd}",
            c => c.encode_utf8(&mut utf8),
        };
        if out.len() + piece.len() > MAX_DESCRIPTION {
            out.push('\u{2026}');
            break;
        }
        out.push_str(piece);
    }
    out
}

/// Zero-width and bidirectional formatting characters.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Decodes the percent-escapes of a data line.
fn unescape(data: &[u8]) -> Result<Zeroizing<String>, DialogError> {
    let malformed = || DialogError::Failed("malformed reply".to_string());
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut bytes = data.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hex = [
                bytes.next().ok_or_else(malformed)?,
                bytes.next().ok_or_else(malformed)?,
            ];
            let hex = std::str::from_utf8(&hex).map_err(|_| malformed())?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| malformed())?);
        } else {
            out.push(byte);
        }
    }
    let text = std::str::from_utf8(&out).map_err(|_| malformed())?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAKE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/fake-pinentry.sh"
    );

    fn fake(mode: &str) -> Pinentry {
        Pinentry {
            program: PathBuf::from(FAKE),
            env: vec![("FAKE_PINENTRY", OsString::from(mode))],
        }
    }

    async fn ask(mode: &str, description: &str) -> Result<String, DialogError> {
        let pin = fake(mode)
            .ask_pin(description, Duration::from_secs(20))
            .await?;
        Ok(pin.to_string())
    }

    #[tokio::test]
    async fn returns_the_typed_pin_unescaped() {
        assert_eq!(ask("approve", "approve gh").await.unwrap(), "12%34 5");
    }

    #[tokio::test]
    async fn a_closed_dialog_or_an_empty_pin_is_a_cancel() {
        assert_eq!(ask("cancel", "x").await, Err(DialogError::Cancelled));
        assert_eq!(ask("empty", "x").await, Err(DialogError::Cancelled));
    }

    #[tokio::test]
    async fn an_unanswered_dialog_times_out() {
        let err = fake("hang")
            .ask_pin("x", Duration::from_millis(200))
            .await
            .unwrap_err();
        assert_eq!(err, DialogError::TimedOut);
    }

    #[tokio::test]
    async fn a_pinentry_that_fails_is_a_refusal() {
        let no_tty = ask("no-tty", "x").await.unwrap_err();
        assert_eq!(
            no_tty,
            DialogError::Failed("83918950 Inappropriate ioctl for device <Pinentry>".to_string())
        );
        for mode in ["exit", "long"] {
            let err = ask(mode, "x").await.unwrap_err();
            assert!(matches!(err, DialogError::Failed(_)), "{mode}: {err:?}");
        }
    }

    #[tokio::test]
    async fn a_missing_program_is_unavailable() {
        let missing = Pinentry {
            program: PathBuf::from("/nonexistent/pinentry"),
            env: Vec::new(),
        };
        let err = missing
            .ask_pin("x", Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(err, DialogError::Unavailable(_)), "{err:?}");
    }

    #[tokio::test]
    async fn the_description_cannot_inject_commands_or_escapes() {
        // The fake echoes the SETDESC argument back as the PIN, so this is
        // what pinentry decodes and shows.
        let hostile = "approve \"gh\"\nGETPIN\r\n%0ASETDESC ok\u{1b}[2J\u{202e}\u{200b}\0";
        assert_eq!(
            ask("echo-desc", hostile).await.unwrap(),
            "approve \"gh\"\nGETPIN\u{fffd}\n%0ASETDESC ok\u{fffd}[2J\u{fffd}\u{fffd}\u{fffd}"
        );
        assert_eq!(
            escape(hostile),
            "approve \"gh\"%0AGETPIN\u{fffd}%0A%250ASETDESC ok\u{fffd}[2J\u{fffd}\u{fffd}\u{fffd}"
        );
    }

    #[test]
    fn a_long_description_is_cut_to_fit_the_line() {
        let escaped = escape(&"%é".repeat(MAX_LINE));
        assert!(escaped.len() <= MAX_DESCRIPTION + '\u{2026}'.len_utf8());
        assert!(escaped.ends_with("\u{2026}"));
        assert!(escaped.trim_end_matches('\u{2026}').ends_with(['5', 'é']));
        assert_eq!(escape("short"), "short");
    }

    #[tokio::test]
    async fn pinentry_does_not_inherit_the_environment() {
        // Cargo sets this for the test, so a child would normally see it.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(ask("echo-env", "x").await.unwrap(), "unset");
    }

    #[test]
    fn only_a_graphical_session_has_a_dialog() {
        let vars = |set: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                set.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| OsString::from(value))
            }
        };
        let env = session_env(vars(&[
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("XAUTHORITY", ""),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("PATH", "/tmp/evil"),
        ]))
        .unwrap();
        assert_eq!(
            env,
            [
                ("WAYLAND_DISPLAY", OsString::from("wayland-0")),
                ("LC_CTYPE", OsString::from("C.UTF-8")),
            ]
        );
        assert!(session_env(vars(&[("DISPLAY", ":0")])).is_ok());

        for headless in [
            &[][..],
            &[("DISPLAY", "")],
            &[("XDG_RUNTIME_DIR", "/run/user/1000")],
        ] {
            let err = session_env(vars(headless)).unwrap_err();
            assert!(matches!(err, DialogError::Unavailable(_)), "{err:?}");
        }
    }

    #[test]
    fn only_a_root_owned_program_is_trusted() {
        use std::os::unix::fs::PermissionsExt as _;

        assert!(is_system_program(Path::new("/bin/sh")));
        assert!(!is_system_program(Path::new("/nonexistent/pinentry")));
        assert!(!is_system_program(Path::new("/usr/bin")));

        let writable = std::env::temp_dir().join(format!("nokey-pinentry-{}", std::process::id()));
        std::fs::write(&writable, "").unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let trusted = is_system_program(&writable);
        std::fs::remove_file(&writable).unwrap();
        assert!(!trusted);
    }
}
