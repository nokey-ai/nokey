use std::collections::BTreeSet;
use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
#[cfg(unix)]
use std::sync::Arc;
use std::sync::OnceLock;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use chrono::Utc;
#[cfg(unix)]
use nokey_core::approval;
#[cfg(unix)]
use nokey_core::backup::{self, CURRENT_VERSION, Payload};
#[cfg(unix)]
use nokey_core::policy;
#[cfg(unix)]
use nokey_provider::file::{FileProvider, StaticPasswordPrompt};
#[cfg(unix)]
use nokey_provider::store::KeyringStore;
use serde_json::Value;
use tempfile::TempDir;

struct WorktreeGuard {
    repo_root: PathBuf,
    worktree_dir: PathBuf,
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        let _ = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "remove", "--force"])
            .arg(&self.worktree_dir)
            .output();
        let _ = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(&self.repo_root)
            .args(["worktree", "prune"])
            .output();
    }
}

struct GoBinaryHolder {
    _tmp_dir: Option<TempDir>,
    bin_path: PathBuf,
}

static GO_BIN_STATE: OnceLock<Result<GoBinaryHolder, String>> = OnceLock::new();

fn rust_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_nokey"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn is_require_go_oracle_enabled(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        let trimmed = v.trim();
        !trimmed.is_empty() && trimmed != "0"
    })
}

fn go_oracle_required() -> bool {
    let val = std::env::var("NOKEY_REQUIRE_GO_ORACLE").ok();
    is_require_go_oracle_enabled(val.as_deref())
}

fn resolve_go_bin() -> Option<&'static Path> {
    let res = GO_BIN_STATE.get_or_init(|| {
        if let Some(override_path) = std::env::var_os("NOKEY_GO_BIN")
            && !override_path.is_empty()
        {
            let p = PathBuf::from(override_path);
            if p.is_file() {
                return Ok(GoBinaryHolder {
                    _tmp_dir: None,
                    bin_path: p,
                });
            }
            return Err(format!(
                "NOKEY_GO_BIN is set to {:?} but file does not exist",
                p
            ));
        }

        let go_ok = Command::new("go")
            .arg("version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !go_ok {
            return Err("`go` toolchain not available on PATH".to_string());
        }

        let root = repo_root();
        let target_rev = ["95d9b7f^{commit}", "main^{commit}"]
            .into_iter()
            .find(|rev| {
                Command::new("git")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .arg("-C")
                    .arg(&root)
                    .args(["rev-parse", "--verify", "--quiet", rev])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
        let Some(rev) = target_rev else {
            return Err("neither commit 95d9b7f nor main is present in git".to_string());
        };
        let commit_short = rev.trim_end_matches("^{commit}");

        let tmp = TempDir::new().map_err(|e| format!("create temp dir: {e}"))?;
        let worktree_dir = tmp.path().join("go-src");

        let wt_out = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .arg("-C")
            .arg(&root)
            .args(["worktree", "add", "--detach"])
            .arg(&worktree_dir)
            .arg(commit_short)
            .output()
            .map_err(|e| format!("git worktree add failed: {e}"))?;

        let guard = if wt_out.status.success() {
            Some(WorktreeGuard {
                repo_root: root,
                worktree_dir: worktree_dir.clone(),
            })
        } else {
            // Fallback when `.git/worktrees` is read-only (e.g. sandboxed builds):
            // extract the commit cleanly into TempDir without touching `.git`.
            fs::create_dir_all(&worktree_dir).map_err(|e| format!("mkdir go-src: {e}"))?;
            let archive_out = Command::new("git")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .arg("-C")
                .arg(&root)
                .args(["archive", "--format=tar", commit_short])
                .output()
                .map_err(|e| format!("git archive failed: {e}"))?;
            if !archive_out.status.success() {
                return Err(format!(
                    "git worktree add failed ({}) and git archive failed ({})",
                    String::from_utf8_lossy(&wt_out.stderr).trim(),
                    String::from_utf8_lossy(&archive_out.stderr).trim()
                ));
            }
            let mut tar_cmd = Command::new("tar")
                .args(["-x", "-C"])
                .arg(&worktree_dir)
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn tar: {e}"))?;
            if let Some(mut stdin) = tar_cmd.stdin.take() {
                stdin
                    .write_all(&archive_out.stdout)
                    .map_err(|e| format!("write tar stdin: {e}"))?;
            }
            let tar_out = tar_cmd
                .wait_with_output()
                .map_err(|e| format!("wait tar: {e}"))?;
            if !tar_out.status.success() {
                return Err(format!(
                    "tar extract failed: {}",
                    String::from_utf8_lossy(&tar_out.stderr)
                ));
            }
            None
        };

        let bin_name = if cfg!(windows) {
            "nokey-go.exe"
        } else {
            "nokey-go"
        };
        let bin_path = tmp.path().join(bin_name);
        let build_out = Command::new("go")
            .current_dir(&worktree_dir)
            .env("GOTOOLCHAIN", "local")
            .args(["build", "-o"])
            .arg(&bin_path)
            .arg(".")
            .output()
            .map_err(|e| format!("go build failed: {e}"))?;

        drop(guard);

        if !build_out.status.success() {
            return Err(format!(
                "go build failed: {}",
                String::from_utf8_lossy(&build_out.stderr)
            ));
        }

        Ok(GoBinaryHolder {
            _tmp_dir: Some(tmp),
            bin_path,
        })
    });

    match res {
        Ok(holder) => Some(holder.bin_path.as_path()),
        Err(reason) => {
            if go_oracle_required() {
                panic!(
                    "NOKEY_REQUIRE_GO_ORACLE is set, but Go oracle could not be resolved: {reason}"
                );
            }
            // libtest captures `eprintln!` and drops it for passing tests, so a
            // skip would look like a pass. A direct stderr write is not captured.
            let thread = std::thread::current();
            let test = thread.name().unwrap_or("differential_cli");
            let line = format!("SKIP {test}: {reason}\n");
            let _ = std::io::stderr().write_all(line.as_bytes());
            None
        }
    }
}

#[test]
fn require_go_oracle_flag_parsing() {
    assert!(!is_require_go_oracle_enabled(None));
    assert!(!is_require_go_oracle_enabled(Some("")));
    assert!(!is_require_go_oracle_enabled(Some("   ")));
    assert!(!is_require_go_oracle_enabled(Some("0")));
    assert!(!is_require_go_oracle_enabled(Some(" 0 ")));
    assert!(is_require_go_oracle_enabled(Some("1")));
    assert!(is_require_go_oracle_enabled(Some("true")));
    assert!(is_require_go_oracle_enabled(Some("yes")));
}

struct IsoHome {
    dir: TempDir,
}

impl IsoHome {
    fn new() -> Self {
        Self {
            dir: TempDir::new().expect("create isolated home TempDir"),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn config_dir(&self) -> PathBuf {
        if cfg!(windows) {
            self.dir
                .path()
                .join("AppData")
                .join("Roaming")
                .join("nokey")
        } else {
            self.dir.path().join(".config").join("nokey")
        }
    }

    fn run(&self, bin: &Path, args: &[&str], stdin_data: Option<&[u8]>) -> CmdResult {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        self.apply_env(&mut cmd);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let mut child = cmd.spawn().expect("spawn nokey");
        if let Some(bytes) = stdin_data
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = stdin.write_all(bytes);
        }
        let output = child.wait_with_output().expect("wait nokey");
        CmdResult::from_output(output, self.path())
    }

    fn apply_env(&self, cmd: &mut Command) {
        let home = self.dir.path();
        cmd.env("HOME", home);
        cmd.env("USERPROFILE", home);
        cmd.env("XDG_CONFIG_HOME", home.join(".config"));
        cmd.env("APPDATA", home.join("AppData").join("Roaming"));
        cmd.env("NOKEY_BACKEND", "file");
        cmd.env_remove("NOKEY_CONFIG_DIR");
    }
}

struct CmdResult {
    code: i32,
    stdout: String,
    stderr: String,
}

impl CmdResult {
    fn from_output(output: Output, home: &Path) -> Self {
        let code = output.status.code().unwrap_or(-1);
        let stdout = normalize_home(&String::from_utf8_lossy(&output.stdout), home);
        let stderr = normalize_home(&String::from_utf8_lossy(&output.stderr), home);
        Self {
            code,
            stdout,
            stderr,
        }
    }
}

fn normalize_home(text: &str, home: &Path) -> String {
    let mut out = text.to_string();
    if let Ok(canon) = fs::canonicalize(home) {
        let canon_s = canon.to_string_lossy();
        out = out.replace(canon_s.as_ref(), "<HOME>");
    }
    let raw_s = home.to_string_lossy();
    out.replace(raw_s.as_ref(), "<HOME>")
}

fn json_keys(v: &Value) -> BTreeSet<String> {
    v.as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

#[test]
fn diff_root_help_and_unknown_commands_exit_codes() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();

    for args in [&[][..], &["--help"][..], &["help"][..]] {
        let r = r_home.run(rust_bin(), args, None);
        let g = g_home.run(go_bin, args, None);
        assert_eq!(r.code, 0, "rust args={args:?} stderr={}", r.stderr);
        assert_eq!(g.code, 0, "go args={args:?} stderr={}", g.stderr);
        assert!(r.stderr.is_empty(), "rust stderr={}", r.stderr);
        for cmd_name in [
            "init",
            "set",
            "list",
            "rename",
            "delete",
            "import",
            "export",
            "auth",
            "audit",
            "config",
            "policy",
            "status",
            "keychain",
            "completion",
            "version",
            "exec",
            "proxy",
            "mcp",
            "update",
        ] {
            assert!(
                r.stdout.contains(cmd_name),
                "rust help missing {cmd_name}: {}",
                r.stdout
            );
            assert!(
                g.stdout.contains(cmd_name),
                "go help missing {cmd_name}: {}",
                g.stdout
            );
        }
    }

    for bad_args in [
        &["nonexistent-subcommand"][..],
        &["--nonexistent-global-flag"][..],
        &["list", "--nonexistent-sub-flag"][..],
    ] {
        let r = r_home.run(rust_bin(), bad_args, None);
        let g = g_home.run(go_bin, bad_args, None);
        assert_eq!(r.code, 1, "rust bad_args={bad_args:?} stdout={}", r.stdout);
        assert_eq!(g.code, 1, "go bad_args={bad_args:?} stdout={}", g.stdout);
        assert!(!r.stderr.is_empty(), "rust should print error to stderr");
        assert!(!g.stderr.is_empty(), "go should print error to stderr");
    }
}

#[test]
fn diff_version_and_version_long() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();

    let r_short = r_home.run(rust_bin(), &["version"], None);
    let g_short = g_home.run(go_bin, &["version"], None);
    assert_eq!(r_short.code, 0);
    assert_eq!(g_short.code, 0);
    assert!(r_short.stdout.starts_with("nokey "));
    assert!(g_short.stdout.starts_with("nokey "));
    assert_eq!(r_short.stdout.lines().count(), 1);
    assert_eq!(g_short.stdout.lines().count(), 1);

    let r_long = r_home.run(rust_bin(), &["version", "--long"], None);
    let g_long = g_home.run(go_bin, &["version", "--long"], None);
    assert_eq!(r_long.code, 0);
    assert_eq!(g_long.code, 0);
    for prefix in ["nokey ", "  commit: ", "  built:  ", "  os:     "] {
        assert!(
            r_long.stdout.contains(prefix),
            "rust missing {prefix:?}: {}",
            r_long.stdout
        );
        assert!(
            g_long.stdout.contains(prefix),
            "go missing {prefix:?}: {}",
            g_long.stdout
        );
    }
    assert!(r_long.stdout.contains("  rust:   "));
    assert!(g_long.stdout.contains("  go:     "));

    let r_os = r_long
        .stdout
        .lines()
        .find(|l| l.starts_with("  os:"))
        .unwrap();
    let g_os = g_long
        .stdout
        .lines()
        .find(|l| l.starts_with("  os:"))
        .unwrap();
    assert_eq!(r_os, g_os);
}

#[test]
fn diff_init_and_init_force() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();

    let r1 = r_home.run(rust_bin(), &["init"], None);
    let g1 = g_home.run(go_bin, &["init"], None);
    assert_eq!(r1.code, 0, "stderr={}", r1.stderr);
    assert_eq!(g1.code, 0, "stderr={}", g1.stderr);
    assert_eq!(r1.stdout, g1.stdout);

    for home in [&r_home, &g_home] {
        let cfg = home.config_dir().join("config.yaml");
        let pol = home.config_dir().join("policies.yaml");
        assert!(cfg.is_file());
        assert!(pol.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(home.config_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let cfg_mode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
            let pol_mode = fs::metadata(&pol).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(cfg_mode, 0o600);
            assert_eq!(pol_mode, 0o600);
        }
    }

    // Without --force, custom content is preserved and Skipped is reported.
    fs::write(r_home.config_dir().join("config.yaml"), "# custom-marker\n").unwrap();
    fs::write(g_home.config_dir().join("config.yaml"), "# custom-marker\n").unwrap();

    let r2 = r_home.run(rust_bin(), &["init"], None);
    let g2 = g_home.run(go_bin, &["init"], None);
    assert_eq!(r2.code, 0);
    assert_eq!(g2.code, 0);
    assert_eq!(r2.stdout, g2.stdout);
    assert!(r2.stdout.contains("Skipped"));
    assert_eq!(
        fs::read_to_string(r_home.config_dir().join("config.yaml")).unwrap(),
        "# custom-marker\n"
    );
    assert_eq!(
        fs::read_to_string(g_home.config_dir().join("config.yaml")).unwrap(),
        "# custom-marker\n"
    );

    // With --force, files are overwritten identically.
    let r3 = r_home.run(rust_bin(), &["init", "--force"], None);
    let g3 = g_home.run(go_bin, &["init", "--force"], None);
    assert_eq!(r3.code, 0);
    assert_eq!(g3.code, 0);
    assert_eq!(r3.stdout, g3.stdout);
    assert!(r3.stdout.contains("Created"));
    assert_eq!(
        fs::read_to_string(r_home.config_dir().join("config.yaml")).unwrap(),
        fs::read_to_string(g_home.config_dir().join("config.yaml")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(r_home.config_dir().join("policies.yaml")).unwrap(),
        fs::read_to_string(g_home.config_dir().join("policies.yaml")).unwrap()
    );
}

#[test]
fn diff_config_validate_human_and_json() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };

    // 1. Missing files -> exit 0, valid=true, found=false
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        let r = r_home.run(rust_bin(), &["config", "validate"], None);
        let g = g_home.run(go_bin, &["config", "validate"], None);
        assert_eq!(r.code, 0);
        assert_eq!(g.code, 0);
        assert_eq!(r.stdout, g.stdout);

        let rj = r_home.run(rust_bin(), &["config", "validate", "--json"], None);
        let gj = g_home.run(go_bin, &["config", "validate", "--json"], None);
        assert_eq!(rj.code, 0);
        assert_eq!(gj.code, 0);
        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(json_keys(&rv), json_keys(&gv));
        assert_eq!(rv["config"]["valid"], true);
        assert_eq!(gv["config"]["valid"], true);
        assert_eq!(rv["config"]["found"], false);
        assert_eq!(gv["config"]["found"], false);
        assert_eq!(rv["policy"]["valid"], true);
        assert_eq!(gv["policy"]["valid"], true);
        assert_eq!(rv["policy"]["found"], false);
        assert_eq!(gv["policy"]["found"], false);
    }

    // 2. Starter files -> exit 0, found=true, valid=true
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        assert_eq!(r_home.run(rust_bin(), &["init"], None).code, 0);
        assert_eq!(g_home.run(go_bin, &["init"], None).code, 0);

        let r = r_home.run(rust_bin(), &["config", "validate"], None);
        let g = g_home.run(go_bin, &["config", "validate"], None);
        assert_eq!(r.code, 0);
        assert_eq!(g.code, 0);
        assert_eq!(r.stdout, g.stdout);

        let rj = r_home.run(rust_bin(), &["config", "validate", "--json"], None);
        let gj = g_home.run(go_bin, &["config", "validate", "--json"], None);
        assert_eq!(rj.code, 0);
        assert_eq!(gj.code, 0);
        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(rv, gv);
    }

    // 3. Invalid config cases -> exit 1
    for (label, cfg_yaml) in [
        ("unknown_field", "service_name: test\nunknown_field: true\n"),
        ("removed_oauth", "auth:\n  default_method: oauth\n"),
    ] {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        fs::create_dir_all(r_home.config_dir()).unwrap();
        fs::create_dir_all(g_home.config_dir()).unwrap();
        fs::write(r_home.config_dir().join("config.yaml"), cfg_yaml).unwrap();
        fs::write(g_home.config_dir().join("config.yaml"), cfg_yaml).unwrap();

        let r = r_home.run(rust_bin(), &["config", "validate"], None);
        let g = g_home.run(go_bin, &["config", "validate"], None);
        assert_eq!(r.code, 1, "rust {label} stdout={}", r.stdout);
        assert_eq!(g.code, 1, "go {label} stdout={}", g.stdout);

        let rj = r_home.run(rust_bin(), &["config", "validate", "--json"], None);
        let gj = g_home.run(go_bin, &["config", "validate", "--json"], None);
        assert_eq!(rj.code, 1, "rust json {label}");
        assert_eq!(gj.code, 1, "go json {label}");
        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(rv["config"]["valid"], false);
        assert_eq!(gv["config"]["valid"], false);
        assert_eq!(rv["config"]["found"], true);
        assert_eq!(gv["config"]["found"], true);
        assert!(!rv["config"]["error"].as_str().unwrap_or("").is_empty());
        assert!(!gv["config"]["error"].as_str().unwrap_or("").is_empty());
    }

    // 4. Invalid policy -> exit 1
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        fs::create_dir_all(r_home.config_dir()).unwrap();
        fs::create_dir_all(g_home.config_dir()).unwrap();
        fs::write(r_home.config_dir().join("policies.yaml"), "bogus_key: 1\n").unwrap();
        fs::write(g_home.config_dir().join("policies.yaml"), "bogus_key: 1\n").unwrap();

        let rj = r_home.run(rust_bin(), &["config", "validate", "--json"], None);
        let gj = g_home.run(go_bin, &["config", "validate", "--json"], None);
        assert_eq!(rj.code, 1);
        assert_eq!(gj.code, 1);
        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(rv["config"]["valid"], true);
        assert_eq!(gv["config"]["valid"], true);
        assert_eq!(rv["policy"]["valid"], false);
        assert_eq!(gv["policy"]["valid"], false);
        assert_eq!(rv["policy"]["found"], true);
        assert_eq!(gv["policy"]["found"], true);
    }
}

#[test]
fn diff_completion_shells_and_invalid() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let r = r_home.run(rust_bin(), &["completion", shell], None);
        let g = g_home.run(go_bin, &["completion", shell], None);
        assert_eq!(r.code, 0, "rust {shell} stderr={}", r.stderr);
        assert_eq!(g.code, 0, "go {shell} stderr={}", g.stderr);
        assert!(r.stderr.is_empty(), "rust {shell} stderr={}", r.stderr);
        assert!(!r.stdout.trim().is_empty());
        assert!(!g.stdout.trim().is_empty());
        assert!(r.stdout.contains("nokey"));
        assert!(g.stdout.contains("nokey"));
    }

    for bad in [
        &["completion"][..],
        &["completion", "elvish"][..],
        &["completion", "tcsh"][..],
    ] {
        let r = r_home.run(rust_bin(), bad, None);
        let g = g_home.run(go_bin, bad, None);
        assert_eq!(r.code, 1, "rust {bad:?} stdout={}", r.stdout);
        assert_eq!(g.code, 1, "go {bad:?} stdout={}", g.stdout);
        assert!(!r.stderr.is_empty());
        assert!(!g.stderr.is_empty());
    }
}

#[test]
fn diff_status_human_json_strict() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };

    // 1. Fresh home -> exit 0 even with --strict (WARNs only)
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();

        let r = r_home.run(rust_bin(), &["status"], None);
        let g = g_home.run(go_bin, &["status"], None);
        assert_eq!(r.code, 0, "stderr={}", r.stderr);
        assert_eq!(g.code, 0, "stderr={}", g.stderr);
        for label in [
            "nokey status:",
            "Keyring backend:",
            "PIN authentication:",
            "Auth method:",
            "Config:",
            "Config dir:",
            "Policy:",
            "Audit logging:",
            "Secrets stored:",
            "Problems:",
        ] {
            assert!(
                r.stdout.contains(label),
                "rust missing {label}: {}",
                r.stdout
            );
            assert!(g.stdout.contains(label), "go missing {label}: {}", g.stdout);
        }

        let rj = r_home.run(rust_bin(), &["status", "--json", "--strict"], None);
        let gj = g_home.run(go_bin, &["status", "--json", "--strict"], None);
        assert_eq!(rj.code, 0, "stderr={}", rj.stderr);
        assert_eq!(gj.code, 0, "stderr={}", gj.stderr);

        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(json_keys(&rv), json_keys(&gv));
        for field in [
            "keyring",
            "pin",
            "config",
            "policy",
            "policy_rules",
            "proxy_rules",
            "secrets",
            "audit_enabled",
            "auth_method",
            "config_dir",
            "ca_present",
        ] {
            assert_eq!(rv[field], gv[field], "mismatch on status field {field}");
        }
        let r_levels: Vec<(&str, &str)> = rv["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["name"].as_str().unwrap(), c["level"].as_str().unwrap()))
            .collect();
        let g_levels: Vec<(&str, &str)> = gv["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["name"].as_str().unwrap(), c["level"].as_str().unwrap()))
            .collect();
        assert_eq!(r_levels, g_levels);
    }

    // 2. Unapproved policies.yaml -> --strict exits 1
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        assert_eq!(r_home.run(rust_bin(), &["init"], None).code, 0);
        assert_eq!(g_home.run(go_bin, &["init"], None).code, 0);

        let r = r_home.run(rust_bin(), &["status", "--strict"], None);
        let g = g_home.run(go_bin, &["status", "--strict"], None);
        assert_eq!(r.code, 1);
        assert_eq!(g.code, 1);

        let rj = r_home.run(rust_bin(), &["status", "--json"], None);
        let gj = g_home.run(go_bin, &["status", "--json"], None);
        assert_eq!(rj.code, 0);
        assert_eq!(gj.code, 0);
        let rv: Value = serde_json::from_str(&rj.stdout).unwrap();
        let gv: Value = serde_json::from_str(&gj.stdout).unwrap();
        assert_eq!(rv["policy"], "not approved");
        assert_eq!(gv["policy"], "not approved");
    }

    // 3. Invalid config.yaml -> --strict exits 1 and config check is FAIL
    {
        let r_home = IsoHome::new();
        let g_home = IsoHome::new();
        fs::create_dir_all(r_home.config_dir()).unwrap();
        fs::create_dir_all(g_home.config_dir()).unwrap();
        fs::write(r_home.config_dir().join("config.yaml"), "unknown_x: 1\n").unwrap();
        fs::write(g_home.config_dir().join("config.yaml"), "unknown_x: 1\n").unwrap();

        let r = r_home.run(rust_bin(), &["status", "--strict", "--json"], None);
        let g = g_home.run(go_bin, &["status", "--strict", "--json"], None);
        assert_eq!(r.code, 1);
        assert_eq!(g.code, 1);
        let rv: Value = serde_json::from_str(&r.stdout).unwrap();
        let gv: Value = serde_json::from_str(&g.stdout).unwrap();
        assert_eq!(rv["checks"][1]["level"], "FAIL");
        assert_eq!(gv["checks"][1]["level"], "FAIL");
    }
}

#[test]
fn diff_empty_store_and_disabled_audit_commands() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();

    for args in [
        &["list"][..],
        &["list", "--json"][..],
        &["auth", "status"][..],
        &["audit", "list"][..],
        &["audit", "list", "--json"][..],
    ] {
        let r = r_home.run(rust_bin(), args, None);
        let g = g_home.run(go_bin, args, None);
        assert_eq!(r.code, 0, "rust {args:?} stderr={}", r.stderr);
        assert_eq!(g.code, 0, "go {args:?} stderr={}", g.stderr);
        assert_eq!(r.stdout, g.stdout, "stdout mismatch for {args:?}");
        assert_eq!(r.stderr, g.stderr, "stderr mismatch for {args:?}");
    }

    for args in [&["audit", "export"][..], &["audit", "clear"][..]] {
        let r = r_home.run(rust_bin(), args, None);
        let g = g_home.run(go_bin, args, None);
        assert_eq!(r.code, 1, "rust {args:?}");
        assert_eq!(g.code, 1, "go {args:?}");
        assert!(r.stderr.contains("audit logging is not enabled"));
        assert!(g.stderr.contains("audit logging is not enabled"));
    }
}

#[test]
fn diff_import_dry_run() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();
    let tmp = TempDir::new().unwrap();

    let env_file = tmp.path().join("sample.env");
    fs::write(
        &env_file,
        "# comment\n\
         export QUOTED_DQ=\"hello world\"\n\
         SINGLE_Q='abc=123'\n\
         PLAIN=val\n\
         PATH=/evil\n\
         bad_line_without_equals\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let env_str = env_file.to_str().unwrap();
    let r = r_home.run(rust_bin(), &["import", "--dry-run", env_str], None);
    let g = g_home.run(go_bin, &["import", "--dry-run", env_str], None);
    assert_eq!(r.code, 0, "stderr={}", r.stderr);
    assert_eq!(g.code, 0, "stderr={}", g.stderr);
    assert_eq!(r.stdout, g.stdout);
    assert!(r.stdout.contains("PLAIN"));
    assert!(r.stdout.contains("QUOTED_DQ"));
    assert!(r.stdout.contains("SINGLE_Q"));
    assert!(r.stdout.contains("PATH (would fail:"));

    // Permissive file triggers warning on stderr
    let perm_file = tmp.path().join("open.env");
    fs::write(&perm_file, "FOO=bar\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&perm_file, fs::Permissions::from_mode(0o644)).unwrap();
        let perm_str = perm_file.to_str().unwrap();
        let rp = r_home.run(rust_bin(), &["import", "--dry-run", perm_str], None);
        let gp = g_home.run(go_bin, &["import", "--dry-run", perm_str], None);
        assert_eq!(rp.code, 0);
        assert_eq!(gp.code, 0);
        assert!(rp.stderr.contains("overly permissive permissions"));
        assert!(gp.stderr.contains("overly permissive permissions"));
    }

    // Empty env file fails with exit 1
    let empty_file = tmp.path().join("empty.env");
    fs::write(&empty_file, "# only comments\n\n").unwrap();
    let empty_str = empty_file.to_str().unwrap();
    let re = r_home.run(rust_bin(), &["import", "--dry-run", empty_str], None);
    let ge = g_home.run(go_bin, &["import", "--dry-run", empty_str], None);
    assert_eq!(re.code, 1);
    assert_eq!(ge.code, 1);
}

#[cfg(unix)]
fn run_in_pty(
    home: &IsoHome,
    bin: &Path,
    args: &[&str],
    responses: &[(&str, &str)],
) -> (i32, String) {
    use portable_pty::{CommandBuilder, PtySize, native_pty_system};

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 24,
            cols: 120,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("open pty");

    let mut cmd = CommandBuilder::new(bin);
    for arg in args {
        cmd.arg(arg);
    }
    let home_path = home.path();
    cmd.env("HOME", home_path);
    cmd.env("USERPROFILE", home_path);
    cmd.env("XDG_CONFIG_HOME", home_path.join(".config"));
    cmd.env("APPDATA", home_path.join("AppData").join("Roaming"));
    cmd.env("NOKEY_BACKEND", "file");
    cmd.env_remove("NOKEY_CONFIG_DIR");

    let mut child = pair.slave.spawn_command(cmd).expect("spawn in pty");
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().expect("pty reader");
    let mut writer = pair.master.take_writer().expect("pty writer");

    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let read_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut output = String::new();
    let mut idx = 0usize;
    let deadline = Instant::now() + Duration::from_secs(20);

    loop {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!(
                "PTY command {args:?} timed out at prompt idx {idx}/{}; output so far:\n{output}",
                responses.len()
            );
        }

        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(chunk) => {
                output.push_str(&String::from_utf8_lossy(&chunk));
                while idx < responses.len() && output.contains(responses[idx].0) {
                    writer
                        .write_all(responses[idx].1.as_bytes())
                        .expect("write pty response");
                    writer.flush().expect("flush pty");
                    idx += 1;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    while let Ok(chunk) = rx.try_recv() {
                        output.push_str(&String::from_utf8_lossy(&chunk));
                    }
                    drop(writer);
                    let _ = read_thread.join();
                    let code = i32::try_from(status.exit_code()).unwrap_or(1);
                    return (code, normalize_home(&output, home.path()));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    let status = child.wait().expect("wait pty child");
    drop(writer);
    let _ = read_thread.join();
    let code = i32::try_from(status.exit_code()).unwrap_or(1);
    (code, normalize_home(&output, home.path()))
}

#[cfg(unix)]
#[test]
fn diff_pty_file_backend_and_cross_jwe_interop() {
    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let r_home = IsoHome::new();
    let g_home = IsoHome::new();
    let tmp = TempDir::new().unwrap();

    // 1. PTY `set` on NEW key (no presence gate; prompts for value + file keyring password)
    for (label, home, bin) in [("rust", &r_home, rust_bin()), ("go", &g_home, go_bin)] {
        let (code, out) = run_in_pty(
            home,
            bin,
            &["set", "ALPHA"],
            &[
                ("Enter value for ALPHA:", "alpha-secret-value\r"),
                ("Enter passphrase to unlock", "test-passphrase\r"),
            ],
        );
        assert_eq!(code, 0, "{label} set ALPHA failed:\n{out}");
        assert!(
            out.contains("Secret 'ALPHA' stored successfully"),
            "{label} out:\n{out}"
        );
    }

    // 2. `list` & `list --json` match
    let rl = r_home.run(rust_bin(), &["list", "--json"], None);
    let gl = g_home.run(go_bin, &["list", "--json"], None);
    assert_eq!(rl.code, 0);
    assert_eq!(gl.code, 0);
    assert_eq!(rl.stdout, gl.stdout);

    // 3. PTY `import` on NEW keys
    let env_file = tmp.path().join("new_keys.env");
    fs::write(&env_file, "BETA=beta-val\nGAMMA=\"gamma val\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let env_str = env_file.to_str().unwrap();

    for (label, home, bin) in [("rust", &r_home, rust_bin()), ("go", &g_home, go_bin)] {
        let (code, out) = run_in_pty(
            home,
            bin,
            &["import", env_str],
            &[("Enter passphrase to unlock", "test-passphrase\r")],
        );
        assert_eq!(code, 0, "{label} import failed:\n{out}");
        assert!(
            out.contains("Successfully imported 2 secret(s)"),
            "{label} import out:\n{out}"
        );
    }

    let rl2 = r_home.run(rust_bin(), &["list", "--json"], None);
    let gl2 = g_home.run(go_bin, &["list", "--json"], None);
    assert_eq!(rl2.code, 0);
    assert_eq!(gl2.code, 0);
    assert_eq!(rl2.stdout, gl2.stdout);
    let list_val: Value = serde_json::from_str(&rl2.stdout).unwrap();
    assert_eq!(list_val["count"], 3);

    // 4a. `exec --yes --only NONEXISTENT` fails identically with exit 1
    let re_bad = r_home.run(
        rust_bin(),
        &[
            "exec",
            "--yes",
            "--only",
            "NONEXISTENT",
            "--",
            "/bin/sh",
            "-c",
            "echo nope",
        ],
        None,
    );
    let ge_bad = g_home.run(
        go_bin,
        &[
            "exec",
            "--yes",
            "--only",
            "NONEXISTENT",
            "--",
            "/bin/sh",
            "-c",
            "echo nope",
        ],
        None,
    );
    assert_eq!(re_bad.code, 1);
    assert_eq!(ge_bad.code, 1);
    assert!(re_bad.stderr.contains("secret not found: NONEXISTENT"));
    assert!(ge_bad.stderr.contains("secret not found: NONEXISTENT"));

    // 4b. `exec --yes --except ALPHA,BETA,GAMMA` (0 secrets) -> no presence gate, exits 0
    let re = r_home.run(
        rust_bin(),
        &[
            "exec",
            "--yes",
            "--except",
            "ALPHA,BETA,GAMMA",
            "--",
            "/bin/sh",
            "-c",
            "echo zero-ok",
        ],
        None,
    );
    let ge = g_home.run(
        go_bin,
        &[
            "exec",
            "--yes",
            "--except",
            "ALPHA,BETA,GAMMA",
            "--",
            "/bin/sh",
            "-c",
            "echo zero-ok",
        ],
        None,
    );
    assert_eq!(re.code, 0, "stderr={}", re.stderr);
    assert_eq!(ge.code, 0, "stderr={}", ge.stderr);
    assert!(re.stdout.contains("zero-ok"));
    assert!(ge.stdout.contains("zero-ok"));
    assert!(re.stderr.contains("Warning: no secrets will be injected"));
    assert!(ge.stderr.contains("Warning: no secrets will be injected"));

    // 5. `keychain restore --password-stdin --dry-run` on fresh empty store
    let mut backup_secrets = std::collections::BTreeMap::new();
    backup_secrets.insert("ALPHA".to_string(), "alpha-secret-value".to_string());
    backup_secrets.insert("DELTA".to_string(), "delta-val".to_string());
    let payload = Payload {
        version: CURRENT_VERSION,
        timestamp: Utc::now(),
        secrets: backup_secrets,
    };
    let blob = backup::encrypt(&payload, "backup-pw").unwrap();
    let backup_path = tmp.path().join("backup.nokey-backup");
    backup::write(&backup_path, &blob).unwrap();
    let backup_str = backup_path.to_str().unwrap();

    let fresh_r = IsoHome::new();
    let fresh_g = IsoHome::new();
    let r_dry = fresh_r.run(
        rust_bin(),
        &[
            "keychain",
            "restore",
            "--in",
            backup_str,
            "--password-stdin",
            "--dry-run",
        ],
        Some(b"backup-pw\n"),
    );
    let g_dry = fresh_g.run(
        go_bin,
        &[
            "keychain",
            "restore",
            "--in",
            backup_str,
            "--password-stdin",
            "--dry-run",
        ],
        Some(b"backup-pw\n"),
    );
    assert_eq!(r_dry.code, 0, "stderr={}", r_dry.stderr);
    assert_eq!(g_dry.code, 0, "stderr={}", g_dry.stderr);
    let r_lines: BTreeSet<&str> = r_dry.stdout.lines().collect();
    let g_lines: BTreeSet<&str> = g_dry.stdout.lines().collect();
    assert_eq!(r_lines, g_lines);
    assert!(
        r_dry
            .stdout
            .starts_with("Dry-run: would write 2, already-present 0, conflicts 0\n")
    );

    // 6. Cross-reading JWE files: Rust reads Go's JWE store, and Go reads Rust's JWE store!
    let (r_reads_go_code, r_reads_go_out) = run_in_pty(
        &g_home,
        rust_bin(),
        &["keychain", "restore", "--in", backup_str, "--dry-run"],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    assert_eq!(
        r_reads_go_code, 0,
        "rust reading Go JWE failed:\n{r_reads_go_out}"
    );
    assert!(
        r_reads_go_out.contains("would write 1, already-present 1, conflicts 0"),
        "out:\n{r_reads_go_out}"
    );

    let (g_reads_rust_code, g_reads_rust_out) = run_in_pty(
        &r_home,
        go_bin,
        &["keychain", "restore", "--in", backup_str, "--dry-run"],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    assert_eq!(
        g_reads_rust_code, 0,
        "go reading Rust JWE failed:\n{g_reads_rust_out}"
    );
    assert!(
        g_reads_rust_out.contains("would write 1, already-present 1, conflicts 0"),
        "out:\n{g_reads_rust_out}"
    );

    // 7. Real `restore` into both cross-read stores adds DELTA
    let (r_rest_code, r_rest_out) = run_in_pty(
        &g_home,
        rust_bin(),
        &["keychain", "restore", "--in", backup_str],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    assert_eq!(r_rest_code, 0, "out:\n{r_rest_out}");
    assert!(r_rest_out.contains("Restored 1 secret(s) (skipped 1 already present)"));

    let (g_rest_code, g_rest_out) = run_in_pty(
        &r_home,
        go_bin,
        &["keychain", "restore", "--in", backup_str],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    assert_eq!(g_rest_code, 0, "out:\n{g_rest_out}");
    assert!(g_rest_out.contains("Restored 1 secret(s) (skipped 1 already present)"));

    let rl3 = r_home.run(rust_bin(), &["list", "--json"], None);
    let gl3 = g_home.run(go_bin, &["list", "--json"], None);
    assert_eq!(rl3.stdout, gl3.stdout);
    let list3: Value = serde_json::from_str(&rl3.stdout).unwrap();
    assert_eq!(list3["count"], 4);

    // 8. Conflicting backup aborts on both
    let mut conflict_secrets = std::collections::BTreeMap::new();
    conflict_secrets.insert("ALPHA".to_string(), "DIFFERENT".to_string());
    let conflict_blob = backup::encrypt(
        &Payload {
            version: CURRENT_VERSION,
            timestamp: Utc::now(),
            secrets: conflict_secrets,
        },
        "backup-pw",
    )
    .unwrap();
    let conflict_path = tmp.path().join("conflict.nokey-backup");
    backup::write(&conflict_path, &conflict_blob).unwrap();
    let conflict_str = conflict_path.to_str().unwrap();

    let (rc_code, rc_out) = run_in_pty(
        &r_home,
        rust_bin(),
        &["keychain", "restore", "--in", conflict_str],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    let (gc_code, gc_out) = run_in_pty(
        &g_home,
        go_bin,
        &["keychain", "restore", "--in", conflict_str],
        &[
            ("Restore password:", "backup-pw\r"),
            ("Enter passphrase to unlock", "test-passphrase\r"),
        ],
    );
    assert_eq!(rc_code, 1, "out:\n{rc_out}");
    assert_eq!(gc_code, 1, "out:\n{gc_out}");
    assert!(rc_out.contains("conflicting values"));
    assert!(gc_out.contains("conflicting values"));
}

#[test]
fn diff_phase4_help_completion_and_proxy_ca() {
    let r_home = IsoHome::new();

    // Standalone Rust checks always run even when Go toolchain is unavailable.
    for args in [
        &["proxy", "--help"][..],
        &["proxy", "start", "--help"][..],
        &["proxy", "init-ca", "--help"][..],
        &["proxy", "trust-ca", "--help"][..],
        &["mcp", "--help"][..],
        &["mcp", "serve", "--help"][..],
        &["update", "--help"][..],
        &["exec", "--help"][..],
    ] {
        let r = r_home.run(rust_bin(), args, None);
        assert_eq!(r.code, 0, "rust {args:?} stderr={}", r.stderr);
    }

    let exec_help = r_home.run(rust_bin(), &["exec", "--help"], None);
    assert!(
        exec_help.stdout.contains("--isolate"),
        "exec --help missing --isolate:\n{}",
        exec_help.stdout
    );

    let update_help = r_home.run(rust_bin(), &["update", "--help"], None);
    assert!(update_help.stdout.contains("--check"));
    assert!(update_help.stdout.contains("--force"));

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let comp = r_home.run(rust_bin(), &["completion", shell], None);
        assert_eq!(comp.code, 0);
        let isolate_token = if shell == "fish" {
            "-l isolate"
        } else {
            "--isolate"
        };
        for cmd_name in ["proxy", "mcp", "update", isolate_token] {
            assert!(
                comp.stdout.contains(cmd_name),
                "completion {shell} missing {cmd_name}"
            );
        }
    }

    let r_no_cert = r_home.run(rust_bin(), &["proxy", "trust-ca"], None);
    assert_eq!(r_no_cert.code, 1);
    assert!(r_no_cert.stderr.contains("CA certificate not found"));

    let r_no_rules = r_home.run(rust_bin(), &["proxy", "init-ca"], None);
    assert_eq!(r_no_rules.code, 1);
    assert!(r_no_rules.stderr.contains("no proxy rules"));

    let Some(go_bin) = resolve_go_bin() else {
        return;
    };
    let g_home = IsoHome::new();

    for (args, expected) in [
        (
            &["proxy", "--help"][..],
            &["start", "init-ca", "trust-ca"][..],
        ),
        (&["mcp", "--help"][..], &["serve"][..]),
        (&["update", "--help"][..], &["--check", "--force"][..]),
        (&["exec", "--help"][..], &["--isolate"][..]),
    ] {
        let r = r_home.run(rust_bin(), args, None);
        let g = g_home.run(go_bin, args, None);
        assert_eq!(r.code, 0);
        assert_eq!(g.code, 0);
        for token in expected {
            assert!(r.stdout.contains(token), "rust {args:?} missing {token}");
            assert!(g.stdout.contains(token), "go {args:?} missing {token}");
        }
    }

    let g_no_cert = g_home.run(go_bin, &["proxy", "trust-ca"], None);
    assert_eq!(g_no_cert.code, 1);
    assert!(g_no_cert.stderr.contains("CA certificate not found"));

    let g_no_rules = g_home.run(go_bin, &["proxy", "init-ca"], None);
    assert_eq!(g_no_rules.code, 1);
    assert!(g_no_rules.stderr.contains("no proxy rules"));

    #[cfg(unix)]
    {
        let pol_yaml = "proxy:\n  rules:\n    - hosts: [\"api.example.com\"]\n      headers:\n        Authorization: \"Bearer $API_KEY\"\n";
        let digest = policy::digest(pol_yaml.as_bytes());
        for home in [&r_home, &g_home] {
            fs::create_dir_all(home.config_dir()).unwrap();
            fs::write(home.config_dir().join("policies.yaml"), pol_yaml).unwrap();
            let fp = Arc::new(FileProvider::new(
                home.config_dir().join("keyring"),
                Arc::new(StaticPasswordPrompt::new("test-passphrase")),
            ));
            // Each binary reads only its own approval record. The Rust record
            // goes in first, since storing it retires the one Go reads.
            let store = KeyringStore::with_shared(fp);
            approval::store(&store, &digest, chrono::Utc::now()).unwrap();
            store
                .set_internal(approval::LEGACY_DIGEST_KEY, &digest)
                .unwrap();
        }
        for (label, home, bin) in [("rust", &r_home, rust_bin()), ("go", &g_home, go_bin)] {
            let (code, out) = run_in_pty(
                home,
                bin,
                &["proxy", "init-ca"],
                &[("Enter passphrase to unlock", "test-passphrase\r")],
            );
            assert_eq!(code, 0, "{label} proxy init-ca failed:\n{out}");
            assert!(out.contains("CA certificate:"), "{label} out:\n{out}");
            assert!(out.contains("nokey proxy trust-ca"), "{label} out:\n{out}");
            assert!(home.config_dir().join("ca").join("ca-cert.pem").is_file());
        }

        let r_trust = r_home.run(rust_bin(), &["proxy", "trust-ca"], None);
        let g_trust = g_home.run(go_bin, &["proxy", "trust-ca"], None);
        assert_eq!(r_trust.code, 0);
        assert_eq!(g_trust.code, 0);
        assert_eq!(r_trust.stdout, g_trust.stdout);
        assert!(
            r_trust
                .stdout
                .contains("Configured proxy hosts: api.example.com")
        );

        let r_trust_sys = r_home.run(rust_bin(), &["proxy", "trust-ca", "--system"], None);
        let g_trust_sys = g_home.run(go_bin, &["proxy", "trust-ca", "--system"], None);
        assert_eq!(r_trust_sys.code, 0);
        assert_eq!(g_trust_sys.code, 0);
        assert_eq!(r_trust_sys.stdout, g_trust_sys.stdout);
        assert!(
            r_trust_sys
                .stdout
                .contains("System trust store (not recommended):")
        );
    }
}
