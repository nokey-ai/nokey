use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

use crate::error::ExecError;
use crate::redact::{RedactingReader, Redactor};

/// Runs `command` with `args`, merging `secrets` and `extra_env` into the
/// environment without output redaction.
///
/// Forwards `SIGINT`/`SIGTERM` on Unix (and keeps the console process alive on
/// Windows) and propagates the child's exit code.
pub fn run_unredacted<S: AsRef<str>>(
    command: &str,
    args: &[String],
    secrets: &BTreeMap<String, S>,
    extra_env: &[String],
) -> Result<i32, ExecError> {
    if command.is_empty() {
        return Err(ExecError::EmptyCommand);
    }

    #[cfg(windows)]
    install_noop_ctrlc_handler();

    let mut cmd = Command::new(command);
    cmd.args(args);
    apply_env_std(&mut cmd, secrets, extra_env);
    cmd.stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    #[cfg(unix)]
    let sig_forwarder = unix::SignalForwarder::new()?;

    let mut child = cmd
        .spawn()
        .map_err(|e| ExecError::StartFailed(format!("failed to start command: {e}")))?;

    #[cfg(unix)]
    sig_forwarder.set_pid(child.id());

    let status = child
        .wait()
        .map_err(|e| ExecError::ExecutionFailed(e.to_string()))?;

    #[cfg(unix)]
    sig_forwarder.stop();

    Ok(exit_status_to_code(status))
}

/// Runs `command` with `args`, merging `secrets` and `extra_env` into the
/// environment and redacting any secret (or encoded variant) from child output.
///
/// On Unix, executes under a PTY with raw-mode restoration and `SIGWINCH`/
/// `SIGINT`/`SIGTERM` forwarding. On Windows, executes with piped stdout/stderr.
pub fn run_redacted<S: AsRef<str>>(
    command: &str,
    args: &[String],
    secrets: &BTreeMap<String, S>,
    extra_env: &[String],
) -> Result<i32, ExecError> {
    if command.is_empty() {
        return Err(ExecError::EmptyCommand);
    }

    #[cfg(unix)]
    {
        unix::run_redacted_pty(command, args, secrets, extra_env)
    }
    #[cfg(windows)]
    {
        windows::run_redacted_pipes(command, args, secrets, extra_env)
    }
}

/// Runs `command` either with output redaction (`redact == true`) or without
/// (`redact == false`).
pub fn run<S: AsRef<str>>(
    command: &str,
    args: &[String],
    secrets: &BTreeMap<String, S>,
    extra_env: &[String],
    redact: bool,
) -> Result<i32, ExecError> {
    if redact {
        run_redacted(command, args, secrets, extra_env)
    } else {
        run_unredacted(command, args, secrets, extra_env)
    }
}

fn apply_env_std<S: AsRef<str>>(
    cmd: &mut Command,
    secrets: &BTreeMap<String, S>,
    extra_env: &[String],
) {
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        if k.to_str().is_some_and(|ks| secrets.contains_key(ks)) {
            continue;
        }
        cmd.env(k, v);
    }
    for (k, v) in secrets {
        cmd.env(k, v.as_ref());
    }
    for entry in extra_env {
        if let Some((k, v)) = entry.split_once('=') {
            cmd.env(k, v);
        } else if !entry.is_empty() {
            cmd.env(entry, "");
        }
    }
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(windows)]
fn install_noop_ctrlc_handler() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = ctrlc::set_handler(|| {});
    });
}

fn copy_redacted_to_writer<R: Read, W: Write>(
    reader: &mut RedactingReader<R>,
    writer: &mut W,
    ignore_eio: bool,
) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if ignore_eio && e.raw_os_error() == Some(5) => break,
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::BTreeMap;
    use std::io::{self, Read as _, Write as _};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};
    use std::thread::JoinHandle;

    use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
    use rustix::process::{Pid, Signal, kill_process};
    use rustix::stdio::stdin;
    use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
    use signal_hook::consts::signal::{SIGINT, SIGTERM, SIGWINCH};
    use signal_hook::iterator::{Handle as SignalsHandle, Signals};

    use super::{ExecError, RedactingReader, Redactor, copy_redacted_to_writer};

    pub(super) struct SignalForwarder {
        pid: Arc<OnceLock<Pid>>,
        handle: SignalsHandle,
        thread: Option<JoinHandle<()>>,
    }

    impl SignalForwarder {
        pub(super) fn new() -> Result<Self, ExecError> {
            let mut signals = Signals::new([SIGINT, SIGTERM])?;
            let handle = signals.handle();
            let pid = Arc::new(OnceLock::new());
            let pid_ref = Arc::clone(&pid);

            let thread = std::thread::spawn(move || {
                for sig in signals.forever() {
                    let Some(&child_pid) = pid_ref.get() else {
                        continue;
                    };
                    match sig {
                        SIGINT => {
                            let _ = kill_process(child_pid, Signal::INT);
                        }
                        SIGTERM => {
                            let _ = kill_process(child_pid, Signal::TERM);
                        }
                        _ => {}
                    }
                }
            });

            Ok(Self {
                pid,
                handle,
                thread: Some(thread),
            })
        }

        pub(super) fn set_pid(&self, raw_pid: u32) {
            if let Ok(raw) = i32::try_from(raw_pid)
                && let Some(pid) = Pid::from_raw(raw)
            {
                let _ = self.pid.set(pid);
            }
        }

        pub(super) fn stop(mut self) {
            self.handle.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for SignalForwarder {
        fn drop(&mut self) {
            self.handle.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    struct PtySignalGuard {
        handle: SignalsHandle,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for PtySignalGuard {
        fn drop(&mut self) {
            self.handle.close();
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    struct RawModeGuard {
        orig: Option<Termios>,
    }

    impl RawModeGuard {
        fn enter() -> Self {
            let fd = stdin();
            match tcgetattr(fd) {
                Ok(orig) => {
                    let mut raw = orig.clone();
                    raw.make_raw();
                    if tcsetattr(fd, OptionalActions::Now, &raw).is_ok() {
                        Self { orig: Some(orig) }
                    } else {
                        Self { orig: None }
                    }
                }
                Err(_) => Self { orig: None },
            }
        }
    }

    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            if let Some(orig) = self.orig.take() {
                let _ = tcsetattr(stdin(), OptionalActions::Now, &orig);
            }
        }
    }

    fn current_pty_size() -> PtySize {
        if let Ok(ws) = tcgetwinsize(stdin())
            && ws.ws_row > 0
            && ws.ws_col > 0
        {
            return PtySize {
                rows: ws.ws_row,
                cols: ws.ws_col,
                pixel_width: ws.ws_xpixel,
                pixel_height: ws.ws_ypixel,
            };
        }
        PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    fn apply_env_pty<S: AsRef<str>>(
        cmd: &mut CommandBuilder,
        secrets: &BTreeMap<String, S>,
        extra_env: &[String],
    ) {
        cmd.env_clear();
        for (k, v) in std::env::vars_os() {
            if k.to_str().is_some_and(|ks| secrets.contains_key(ks)) {
                continue;
            }
            cmd.env(k, v);
        }
        for (k, v) in secrets {
            cmd.env(k, v.as_ref());
        }
        for entry in extra_env {
            if let Some((k, v)) = entry.split_once('=') {
                cmd.env(k, v);
            } else if !entry.is_empty() {
                cmd.env(entry, "");
            }
        }
    }

    pub(super) fn run_redacted_pty<S: AsRef<str>>(
        command: &str,
        args: &[String],
        secrets: &BTreeMap<String, S>,
        extra_env: &[String],
    ) -> Result<i32, ExecError> {
        let pty_system = native_pty_system();
        let pair = pty_system.openpty(current_pty_size()).map_err(|e| {
            ExecError::StartFailed(format!("failed to start command with PTY: {e}"))
        })?;

        let mut cmd = CommandBuilder::new(command);
        cmd.args(args);
        apply_env_pty(&mut cmd, secrets, extra_env);

        let mut child = pair.slave.spawn_command(cmd).map_err(|e| {
            ExecError::StartFailed(format!("failed to start command with PTY: {e}"))
        })?;
        drop(pair.slave);

        let pty_reader = pair.master.try_clone_reader().map_err(|e| {
            ExecError::StartFailed(format!("failed to start command with PTY: {e}"))
        })?;
        let mut pty_writer = pair.master.take_writer().map_err(|e| {
            ExecError::StartFailed(format!("failed to start command with PTY: {e}"))
        })?;

        let master: Arc<Mutex<Box<dyn MasterPty + Send>>> = Arc::new(Mutex::new(pair.master));
        if let Ok(m) = master.lock() {
            let _ = m.resize(current_pty_size());
        }

        let _raw_guard = RawModeGuard::enter();

        let child_pid = child
            .process_id()
            .and_then(|p| i32::try_from(p).ok())
            .and_then(Pid::from_raw);

        let mut signals = Signals::new([SIGWINCH, SIGINT, SIGTERM])?;
        let sig_handle = signals.handle();
        let master_for_sig = Arc::clone(&master);
        let sig_thread = std::thread::spawn(move || {
            for sig in signals.forever() {
                match sig {
                    SIGWINCH => {
                        let size = current_pty_size();
                        if let Ok(m) = master_for_sig.lock() {
                            let _ = m.resize(size);
                        }
                    }
                    SIGINT => {
                        if let Some(pid) = child_pid {
                            let _ = kill_process(pid, Signal::INT);
                        }
                    }
                    SIGTERM => {
                        if let Some(pid) = child_pid {
                            let _ = kill_process(pid, Signal::TERM);
                        }
                    }
                    _ => {}
                }
            }
        });

        let sig_guard = PtySignalGuard {
            handle: sig_handle,
            thread: Some(sig_thread),
        };

        // Keep `pty_writer` alive until after `copy_redacted_to_writer` and
        // `child.wait()` complete: `portable-pty`'s `UnixMasterWriter::drop`
        // writes `\n\x04` while `ICANON` is enabled on the PTY, which Linux
        // echoes as `\r\n` onto the child's output stream if dropped early on
        // stdin EOF (e.g., `/dev/null`).
        let (writer_tx, writer_rx) = mpsc::sync_channel(1);
        // Detached stdin-copy thread: deliberately not joined so run_redacted
        // returns immediately when the child exits even if stdin stays open.
        std::thread::spawn(move || {
            let mut stdin = io::stdin();
            let mut buf = [0u8; 8192];
            'copy: loop {
                match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if pty_writer.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        loop {
                            match pty_writer.flush() {
                                Ok(()) => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => break 'copy,
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = writer_tx.send(pty_writer);
        });

        let redactor = Arc::new(Redactor::new(secrets));
        let mut reader = RedactingReader::new(pty_reader, Arc::clone(&redactor));
        let mut stdout = std::io::stdout();
        copy_redacted_to_writer(&mut reader, &mut stdout, true);
        reader.clear();
        drop(reader);

        let status = child
            .wait()
            .map_err(|e| ExecError::ExecutionFailed(e.to_string()))?;

        drop(master);
        drop(writer_rx);
        drop(sig_guard);

        Ok(pty_exit_status_to_code(&status))
    }

    fn pty_exit_status_to_code(status: &portable_pty::ExitStatus) -> i32 {
        if let Some(sig_name) = status.signal() {
            return signal_name_to_code(sig_name);
        }
        i32::try_from(status.exit_code()).unwrap_or(1)
    }

    fn signal_name_to_code(name: &str) -> i32 {
        if let Some(rest) = name.strip_prefix("Signal ")
            && let Ok(n) = rest.trim().parse::<i32>()
        {
            return 128 + n;
        }
        if let Some((_, num)) = name.rsplit_once(": ")
            && let Ok(n) = num.trim().parse::<i32>()
        {
            return 128 + n;
        }
        let lower = name.trim().to_ascii_lowercase();
        let sig = match lower.as_str() {
            "hup" | "sighup" | "hangup" => Signal::HUP,
            "int" | "sigint" | "interrupt" => Signal::INT,
            "quit" | "sigquit" => Signal::QUIT,
            "ill" | "sigill" | "illegal instruction" => Signal::ILL,
            "trap" | "sigtrap" | "trace/bpt trap" | "trace/breakpoint trap" => Signal::TRAP,
            "abrt" | "sigabrt" | "iot" | "sigiot" | "abort trap" | "aborted" => Signal::ABORT,
            "bus" | "sigbus" | "bus error" => Signal::BUS,
            "fpe" | "sigfpe" | "floating point exception" | "arithmetic exception" => Signal::FPE,
            "kill" | "sigkill" | "killed" => Signal::KILL,
            "usr1" | "sigusr1" | "user defined signal 1" => Signal::USR1,
            "segv" | "sigsegv" | "segmentation fault" => Signal::SEGV,
            "usr2" | "sigusr2" | "user defined signal 2" => Signal::USR2,
            "pipe" | "sigpipe" | "broken pipe" => Signal::PIPE,
            "alrm" | "sigalrm" | "alarm clock" => Signal::ALARM,
            "term" | "sigterm" | "terminated" => Signal::TERM,
            "stop" | "sigstop" | "stopped (signal)" => Signal::STOP,
            "tstp" | "sigtstp" | "suspended" | "stopped" => Signal::TSTP,
            _ => return 1,
        };
        128 + sig.as_raw()
    }
}

#[cfg(windows)]
mod windows {
    use std::collections::BTreeMap;
    use std::process::{Command, Stdio};
    use std::sync::Arc;

    use super::{
        ExecError, RedactingReader, Redactor, apply_env_std, copy_redacted_to_writer,
        install_noop_ctrlc_handler,
    };

    pub(super) fn run_redacted_pipes<S: AsRef<str>>(
        command: &str,
        args: &[String],
        secrets: &BTreeMap<String, S>,
        extra_env: &[String],
    ) -> Result<i32, ExecError> {
        install_noop_ctrlc_handler();

        let mut cmd = Command::new(command);
        cmd.args(args);
        apply_env_std(&mut cmd, secrets, extra_env);
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| ExecError::StartFailed(format!("failed to start command: {e}")))?;

        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| ExecError::PipeFailed("stdout pipe unavailable".to_string()))?;
        let child_stderr = child
            .stderr
            .take()
            .ok_or_else(|| ExecError::PipeFailed("stderr pipe unavailable".to_string()))?;

        let redactor = Arc::new(Redactor::new(secrets));

        let out_redactor = Arc::clone(&redactor);
        let out_handle = std::thread::spawn(move || {
            let mut reader = RedactingReader::new(child_stdout, out_redactor);
            let mut stdout = std::io::stdout();
            copy_redacted_to_writer(&mut reader, &mut stdout, false);
            reader.clear();
        });

        let err_redactor = Arc::clone(&redactor);
        let err_handle = std::thread::spawn(move || {
            let mut reader = RedactingReader::new(child_stderr, err_redactor);
            let mut stderr = std::io::stderr();
            copy_redacted_to_writer(&mut reader, &mut stderr, false);
            reader.clear();
        });

        let _ = out_handle.join();
        let _ = err_handle.join();

        let status = child
            .wait()
            .map_err(|e| ExecError::ExecutionFailed(e.to_string()))?;

        Ok(status.code().unwrap_or(1))
    }
}
