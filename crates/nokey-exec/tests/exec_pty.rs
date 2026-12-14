use std::collections::BTreeMap;

#[cfg(unix)]
use nokey_core::sensitive::Zeroizing;
use nokey_exec::{ExecError, run, run_redacted, run_unredacted};

#[cfg(unix)]
fn map_from(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn empty_command_returns_empty_command_error() {
    let empty: BTreeMap<String, String> = BTreeMap::new();
    assert!(matches!(
        run_unredacted("", &[], &empty, &[]),
        Err(ExecError::EmptyCommand)
    ));
    assert!(matches!(
        run_redacted("", &[], &empty, &[]),
        Err(ExecError::EmptyCommand)
    ));
    assert!(matches!(
        run("", &[], &empty, &[], true),
        Err(ExecError::EmptyCommand)
    ));
}

#[test]
fn nonexistent_command_returns_start_failed() {
    let empty: BTreeMap<String, String> = BTreeMap::new();
    let err_unredacted =
        run_unredacted("nonexistent_command_xyz_nokey_test", &[], &empty, &[]).unwrap_err();
    assert!(matches!(err_unredacted, ExecError::StartFailed(_)));
    assert!(
        err_unredacted
            .to_string()
            .contains("failed to start command")
    );

    let err_redacted =
        run_redacted("nonexistent_command_xyz_nokey_test", &[], &empty, &[]).unwrap_err();
    assert!(matches!(err_redacted, ExecError::StartFailed(_)));
    #[cfg(unix)]
    assert!(
        err_redacted
            .to_string()
            .contains("failed to start command with PTY")
    );
}

#[cfg(unix)]
#[test]
fn unredacted_unix_execution_and_env() {
    let empty: BTreeMap<String, String> = BTreeMap::new();
    assert_eq!(run_unredacted("true", &[], &empty, &[]).unwrap(), 0);
    assert_eq!(run_unredacted("false", &[], &empty, &[]).unwrap(), 1);
    assert_eq!(
        run_unredacted(
            "sh",
            &["-c".to_string(), "exit 42".to_string()],
            &empty,
            &[],
        )
        .unwrap(),
        42
    );
    assert_eq!(
        run_unredacted("echo", &["-n".to_string(), "test".to_string()], &empty, &[],).unwrap(),
        0
    );

    let mut z_secrets: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
    z_secrets.insert(
        "TEST_SECRET_NOKEY".to_string(),
        Zeroizing::new("supersecret123".to_string()),
    );
    assert_eq!(
        run_unredacted(
            "sh",
            &[
                "-c".to_string(),
                r#"test "$TEST_SECRET_NOKEY" = supersecret123"#.to_string(),
            ],
            &z_secrets,
            &[],
        )
        .unwrap(),
        0
    );

    let multi = map_from(&[("SECRET_A", "alpha"), ("SECRET_B", "bravo")]);
    assert_eq!(
        run_unredacted(
            "sh",
            &[
                "-c".to_string(),
                r#"test "$SECRET_A" = alpha && test "$SECRET_B" = bravo"#.to_string(),
            ],
            &multi,
            &[],
        )
        .unwrap(),
        0
    );

    assert_eq!(
        run_unredacted(
            "sh",
            &[
                "-c".to_string(),
                r#"test "$SEC" = secval && test "$EXT" = extval"#.to_string(),
            ],
            &map_from(&[("SEC", "secval")]),
            &["EXT=extval".to_string()],
        )
        .unwrap(),
        0
    );

    // Secrets override existing env vars at the exec layer.
    assert_eq!(
        run_unredacted(
            "/bin/sh",
            &[
                "-c".to_string(),
                r#"test "$PATH" = /custom/path"#.to_string(),
            ],
            &map_from(&[("PATH", "/custom/path")]),
            &[],
        )
        .unwrap(),
        0
    );

    // Signal termination maps to 128 + signal.
    assert_eq!(
        run_unredacted(
            "sh",
            &["-c".to_string(), "kill -TERM $$".to_string()],
            &empty,
            &[],
        )
        .unwrap(),
        143
    );
}

#[cfg(unix)]
mod unix_pty_subprocess_tests {
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use nokey_exec::run;

    const HELPER_ENV: &str = "NOKEY_EXEC_PTY_HELPER";

    fn run_helper_in_subprocess(mode: &str) -> (String, i32) {
        let exe = std::env::current_exe().expect("current_exe");
        let output = Command::new(exe)
            .args([
                "--exact",
                "unix_pty_subprocess_tests::pty_helper_entrypoint",
                "--nocapture",
            ])
            .env(HELPER_ENV, mode)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn helper");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let code = output.status.code().unwrap_or(-1);
        assert!(
            output.status.success() || mode == "nonzero" || mode == "sigterm",
            "helper {mode} failed (code={code}): stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        (stdout, code)
    }

    #[test]
    fn pty_helper_entrypoint() {
        let Ok(mode) = std::env::var(HELPER_ENV) else {
            return;
        };
        let empty: BTreeMap<String, String> = BTreeMap::new();
        let code = match mode.as_str() {
            "basic" => run("echo", &["hello".to_string()], &empty, &[], true).unwrap(),
            "redact" => {
                let secrets = super::map_from(&[("API_KEY", "supersecretvalue123")]);
                let b64 = STANDARD.encode(b"supersecretvalue123");
                run(
                    "sh",
                    &[
                        "-c".to_string(),
                        format!("printf 'raw=supersecretvalue123 b64={b64}\\n'"),
                    ],
                    &secrets,
                    &[],
                    true,
                )
                .unwrap()
            }
            "split_writes" => {
                let secrets = super::map_from(&[("API_KEY", "supersecretvalue123")]);
                let script = "printf 'start '; printf 'superse'; sleep 0.2; printf 'cretvalue123'; sleep 0.2; printf ' end\\n'";
                run(
                    "sh",
                    &["-c".to_string(), script.to_string()],
                    &secrets,
                    &[],
                    true,
                )
                .unwrap()
            }
            "nonzero" => run(
                "sh",
                &["-c".to_string(), "exit 42".to_string()],
                &empty,
                &[],
                true,
            )
            .unwrap(),
            "sigterm" => run(
                "sh",
                &["-c".to_string(), "kill -TERM $$".to_string()],
                &empty,
                &[],
                true,
            )
            .unwrap(),
            "extra_env" => run(
                "sh",
                &["-c".to_string(), "echo $NOKEY_TEST_EXTRA".to_string()],
                &empty,
                &["NOKEY_TEST_EXTRA=injected".to_string()],
                true,
            )
            .unwrap(),
            "stdin_open" => run("true", &[], &empty, &[], true).unwrap(),
            other => panic!("unknown helper mode: {other}"),
        };
        std::process::exit(code);
    }

    #[test]
    fn pty_basic_and_redaction_and_extra_env() {
        let (out, code) = run_helper_in_subprocess("basic");
        assert_eq!(code, 0);
        assert!(out.contains("hello"), "got {out:?}");

        let (out, code) = run_helper_in_subprocess("redact");
        assert_eq!(code, 0);
        assert!(!out.contains("supersecretvalue123"), "leaked in {out:?}");
        assert!(
            out.contains("raw=[REDACTED:API_KEY] b64=[REDACTED:API_KEY]"),
            "got {out:?}"
        );

        let (out, code) = run_helper_in_subprocess("extra_env");
        assert_eq!(code, 0);
        assert!(out.contains("injected"), "got {out:?}");
    }

    #[test]
    fn pty_redaction_across_write_boundaries() {
        let (out, code) = run_helper_in_subprocess("split_writes");
        assert_eq!(code, 0);
        assert!(!out.contains("supersecretvalue123"), "leaked in {out:?}");
        assert!(out.contains("[REDACTED:API_KEY]"), "got {out:?}");
        assert!(
            out.contains("start ") && out.contains(" end"),
            "got {out:?}"
        );
    }

    #[test]
    fn pty_exit_codes_and_signal_propagation() {
        let (_, code) = run_helper_in_subprocess("nonzero");
        assert_eq!(code, 42);

        let (_, code) = run_helper_in_subprocess("sigterm");
        assert_eq!(code, 143);
    }

    #[test]
    fn pty_returns_while_stdin_stays_open() {
        let exe = std::env::current_exe().expect("current_exe");
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "unix_pty_subprocess_tests::pty_helper_entrypoint",
                "--nocapture",
            ])
            .env(HELPER_ENV, "stdin_open")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn helper");

        // Keep child's stdin pipe open the entire time.
        let mut stdin_pipe = child.stdin.take().expect("stdin pipe");
        let start = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            if start.elapsed() > Duration::from_secs(5) {
                let _ = child.kill();
                panic!("run_redacted did not return while stdin stayed open");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _ = stdin_pipe.flush();
        drop(stdin_pipe);
        assert_eq!(status.code(), Some(0));
    }
}
