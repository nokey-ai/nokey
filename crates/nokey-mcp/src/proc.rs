use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nokey_core::sensitive::{Zeroizing, clear_bytes, clear_vec_strings};
use nokey_exec::redact_bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::fillfile::FilledFile;

/// Maximum total output returned by `exec` / `exec_with_secrets` (1 MiB).
pub const MAX_OUTPUT_BYTES: usize = 1 << 20;

/// Post-exit / post-kill wait delay before abandoning pipes held open by grandchildren.
pub const KILL_WAIT_DELAY: Duration = Duration::from_secs(2);

/// Suffix appended when captured output exceeds the cap.
pub const TRUNCATION_NOTICE: &str = "\n\n[output truncated]";

/// Optional parameters shared by `exec` and `exec_with_secrets`.
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub dir: String,
    pub stdin: String,
    pub env: BTreeMap<String, String>,
    pub separate_stderr: bool,
    /// Fill `${{NOKEY:NAME}}` placeholders in `stdin` (`exec_with_secrets` only).
    pub fill_stdin: bool,
}

/// Process execution specification for [`run_redacted_process`].
#[derive(Debug)]
pub struct RunSpec {
    pub command: String,
    pub args: Vec<String>,
    /// Filled templates the command inherits; `args` name them by [`FilledFile::path`].
    pub files: Vec<FilledFile>,
    pub env: Vec<String>,
    pub secrets: BTreeMap<String, Zeroizing<String>>,
    pub timeout: Duration,
    pub opts: ExecOptions,
}

/// Redacted and size-bounded process execution result.
#[derive(Debug, Clone, Default)]
pub struct RunResult {
    pub output: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: Option<i32>,
    pub spawn_or_wait_err: Option<String>,
    pub timed_out: bool,
    pub truncated: bool,
    pub original_bytes: i64,
}

impl RunResult {
    /// Renders `output` and optional separated `stderr` into the tool text representation.
    #[must_use]
    pub fn text(&self) -> String {
        let mut out = String::from_utf8_lossy(&self.output).into_owned();
        if !self.stderr.is_empty() {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("[stderr]\n");
            out.push_str(&String::from_utf8_lossy(&self.stderr));
        }
        out
    }
}

/// Bounded buffer that keeps the first `limit` bytes written, counts all bytes, and never fails writes.
#[derive(Debug)]
pub struct CappedBuffer {
    pub buf: Vec<u8>,
    pub max: usize,
    pub limit: usize,
    pub total: i64,
}

impl CappedBuffer {
    /// Creates a buffer whose redacted output fits within `size`, retaining `redact_slack(secrets)`
    /// extra bytes so secrets straddling `size` are still recognized and redacted.
    #[must_use]
    pub fn new(size: usize, secrets: &BTreeMap<String, Zeroizing<String>>) -> Self {
        Self {
            buf: Vec::new(),
            max: size,
            limit: size + redact_slack(secrets),
            total: 0,
        }
    }

    /// Appends `p` up to `limit` and always increments `total` by `p.len()`.
    pub fn write(&mut self, p: &[u8]) {
        self.total += p.len() as i64;
        let room = self.limit.saturating_sub(self.buf.len());
        if room > 0 {
            self.buf.extend_from_slice(&p[..p.len().min(room)]);
        }
    }

    /// Reports whether any written bytes were dropped past `limit`.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.total > self.buf.len() as i64
    }

    /// Redacts and truncates the captured bytes, then zeroizes the raw buffer.
    pub fn into_redacted(
        mut self,
        secrets: &BTreeMap<String, Zeroizing<String>>,
    ) -> (Vec<u8>, bool) {
        let (out, truncated) = cap_output(&self, secrets);
        clear_bytes(&mut self.buf);
        (out, truncated)
    }
}

/// Extra bytes retained past `max` so a secret (or encoded variant) straddling the cap is still whole.
#[must_use]
pub fn redact_slack(secrets: &BTreeMap<String, Zeroizing<String>>) -> usize {
    let longest = secrets.values().map(|v| v.len()).max().unwrap_or(0);
    6 * longest + 4
}

/// Redacts and caps `b` to `b.max`.
#[must_use]
pub fn cap_output(
    b: &CappedBuffer,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> (Vec<u8>, bool) {
    let out = redact_bytes(&b.buf, secrets);
    if !b.overflowed() {
        let truncated = out.len() > b.max;
        return (truncate_output(out, b.max), truncated);
    }
    let drop_bytes = redact_slack(secrets).saturating_sub(1).min(out.len());
    (
        with_truncation_notice(&out[..out.len() - drop_bytes], b.max),
        true,
    )
}

/// Truncates `data` to `max_bytes`, appending [`TRUNCATION_NOTICE`] if needed.
#[must_use]
pub fn truncate_output(data: Vec<u8>, max_bytes: usize) -> Vec<u8> {
    if data.len() <= max_bytes {
        data
    } else {
        with_truncation_notice(&data, max_bytes)
    }
}

/// Cuts `data` so `cut_data + TRUNCATION_NOTICE` fits in `max_bytes`.
#[must_use]
pub fn with_truncation_notice(data: &[u8], max_bytes: usize) -> Vec<u8> {
    let notice = TRUNCATION_NOTICE.as_bytes();
    if max_bytes <= notice.len() {
        return notice[..max_bytes].to_vec();
    }
    let keep = data.len().min(max_bytes - notice.len());
    let mut truncated = Vec::with_capacity(keep + notice.len());
    truncated.extend_from_slice(&data[..keep]);
    truncated.extend_from_slice(notice);
    truncated
}

async fn drain_pipe<R: AsyncRead + Unpin>(mut pipe: R, buf: Arc<Mutex<CappedBuffer>>) {
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                if let Ok(mut guard) = buf.lock() {
                    guard.write(&chunk[..n]);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn kill_process_tree(child: &mut tokio::process::Child, pid: Option<u32>) {
    #[cfg(unix)]
    {
        if let Some(raw) = pid
            && let Ok(raw_i32) = i32::try_from(raw)
            && let Some(pgid) = rustix::process::Pid::from_raw(raw_i32)
        {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
        let _ = child.start_kill();
    }
    #[cfg(windows)]
    {
        let _ = pid;
        let _ = child.start_kill();
    }
}

/// Spawns and monitors a child process with timeout/cancellation process-group kill,
/// concurrent `stdin` feeding, capped output capture, and secret redaction.
pub async fn run_redacted_process(ctx: CancellationToken, mut spec: RunSpec) -> RunResult {
    let mut cmd = Command::new(&spec.command);
    cmd.args(&spec.args);
    cmd.env_clear();
    for entry in &spec.env {
        if let Some((k, v)) = entry.split_once('=') {
            cmd.env(k, v);
        } else if !entry.is_empty() {
            cmd.env(entry, "");
        }
    }
    clear_vec_strings(&mut spec.env);

    if !spec.opts.dir.is_empty() {
        cmd.current_dir(&spec.opts.dir);
    }

    if spec.opts.stdin.is_empty() {
        cmd.stdin(Stdio::null());
    } else {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    #[cfg(unix)]
    cmd.process_group(0);

    for file in &spec.files {
        file.inherit(&mut cmd);
    }
    let spawned = cmd.spawn();
    // The child has its own copies now. Keeping ours would hold the content
    // in memory, and keep a pipe's writer waiting, after the command exits.
    spec.files.clear();

    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => {
            return RunResult {
                spawn_or_wait_err: Some(err.to_string()),
                ..RunResult::default()
            };
        }
    };

    let child_pid = child.id();

    let stdin_task = if let Some(mut stdin_pipe) = child.stdin.take() {
        let stdin_data = Zeroizing::new(std::mem::take(&mut spec.opts.stdin));
        Some(tokio::spawn(async move {
            let _ = stdin_pipe.write_all(stdin_data.as_bytes()).await;
            let _ = stdin_pipe.shutdown().await;
            drop(stdin_pipe);
        }))
    } else {
        None
    };

    let budget = if spec.opts.separate_stderr {
        MAX_OUTPUT_BYTES / 2
    } else {
        MAX_OUTPUT_BYTES
    };
    let out_buf = Arc::new(Mutex::new(CappedBuffer::new(budget, &spec.secrets)));
    let err_buf = if spec.opts.separate_stderr {
        Some(Arc::new(Mutex::new(CappedBuffer::new(
            budget,
            &spec.secrets,
        ))))
    } else {
        None
    };

    let stdout_task = child.stdout.take().map(|pipe| {
        let buf = Arc::clone(&out_buf);
        tokio::spawn(drain_pipe(pipe, buf))
    });
    let stderr_task = child.stderr.take().map(|pipe| {
        let buf = err_buf
            .as_ref()
            .map(Arc::clone)
            .unwrap_or_else(|| Arc::clone(&out_buf));
        tokio::spawn(drain_pipe(pipe, buf))
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let wait_status: Result<std::process::ExitStatus, std::io::Error>;

    let sleep = tokio::time::sleep(spec.timeout);
    tokio::pin!(sleep);

    tokio::select! {
        status = child.wait() => {
            wait_status = status;
        }
        _ = &mut sleep => {
            timed_out = true;
            kill_process_tree(&mut child, child_pid);
            wait_status = match tokio::time::timeout(KILL_WAIT_DELAY, child.wait()).await {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(ErrorKind::TimedOut, "process did not exit after kill")),
            };
        }
        _ = ctx.cancelled() => {
            cancelled = true;
            kill_process_tree(&mut child, child_pid);
            wait_status = match tokio::time::timeout(KILL_WAIT_DELAY, child.wait()).await {
                Ok(res) => res,
                Err(_) => Err(std::io::Error::new(ErrorKind::Interrupted, "context canceled")),
            };
        }
    }

    if let Some(task) = stdin_task {
        task.abort();
        let _ = task.await;
    }

    // Drain stdout/stderr up to KILL_WAIT_DELAY after child exits (handles grandchildren holding pipes).
    let mut stdout_task = stdout_task;
    let mut stderr_task = stderr_task;
    let drain_deadline = tokio::time::sleep(KILL_WAIT_DELAY);
    tokio::pin!(drain_deadline);

    if let Some(task) = stdout_task.take() {
        tokio::pin!(task);
        tokio::select! {
            _ = &mut task => {}
            _ = &mut drain_deadline => {
                task.abort();
                let _ = task.await;
            }
        }
    }
    if let Some(task) = stderr_task.take() {
        tokio::pin!(task);
        tokio::select! {
            _ = &mut task => {}
            _ = &mut drain_deadline => {
                task.abort();
                let _ = task.await;
            }
        }
    }

    let (exit_code, spawn_or_wait_err) = match wait_status {
        Ok(status) => {
            let code = status.code().unwrap_or(-1);
            let err_msg = if timed_out {
                Some("timeout".to_string())
            } else if cancelled {
                Some("signal: killed".to_string())
            } else if code != 0 {
                Some(format!("exit status {code}"))
            } else {
                None
            };
            (Some(code), err_msg)
        }
        Err(e) => (None, Some(e.to_string())),
    };

    // Lock and take ownership of CappedBuffers (note: if a grandchild still holds a pipe
    // after KILL_WAIT_DELAY, its detached reader task would still own an Arc clone, so
    // we take out the CappedBuffer via std::mem::replace rather than Arc::try_unwrap).
    let captured_out = {
        let mut guard = out_buf.lock().expect("output buffer lock poisoned");
        std::mem::replace(&mut *guard, CappedBuffer::new(0, &spec.secrets))
    };
    let original_bytes_out = captured_out.total;
    let (output, out_truncated) = captured_out.into_redacted(&spec.secrets);

    let (stderr, err_truncated, original_bytes_err) = if let Some(eb) = err_buf {
        let captured_err = {
            let mut guard = eb.lock().expect("stderr buffer lock poisoned");
            std::mem::replace(&mut *guard, CappedBuffer::new(0, &spec.secrets))
        };
        let total = captured_err.total;
        let (bytes, trunc) = captured_err.into_redacted(&spec.secrets);
        (bytes, trunc, total)
    } else {
        (Vec::new(), false, 0)
    };

    RunResult {
        output,
        stderr,
        exit_code,
        spawn_or_wait_err,
        timed_out,
        truncated: out_truncated || err_truncated,
        original_bytes: original_bytes_out + original_bytes_err,
    }
}
