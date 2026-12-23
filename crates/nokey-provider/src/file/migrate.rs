use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::error::ProviderError;

/// Files written by nokey itself into `~/.config/nokey` alongside legacy
/// file-backend secrets. Never moved into `~/.config/nokey/keyring`.
pub const RESERVED_CONFIG_FILES: &[&str] = &[
    "config.yaml",
    "policies.yaml",
    "policies.approved.yaml",
    "audit.log",
    "audit.lock",
    "chain_head.json",
    "session_ticket",
];

fn home_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let var = "USERPROFILE";
    #[cfg(not(target_os = "windows"))]
    let var = "HOME";

    if let Some(val) = std::env::var_os(var)
        && !val.is_empty()
    {
        return Some(PathBuf::from(val));
    }
    std::env::home_dir().filter(|p| !p.as_os_str().is_empty())
}

/// Returns the runtime directory for the encrypted `file` backend
/// (`<home>/.config/nokey/keyring`).
#[must_use]
pub fn default_file_backend_dir() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".config").join("nokey").join("keyring"))
}

/// Returns the legacy directory (`<home>/.config/nokey`) used by older nokey
/// releases before file-backend secrets were isolated into `keyring/`.
#[must_use]
pub fn legacy_file_backend_dir() -> Option<PathBuf> {
    home_dir().map(|h| h.join(".config").join("nokey"))
}

/// Relocates legacy file-backend keyring entries from `old_dir` into `new_dir`,
/// preserving reserved config, audit, policy, and session files, dotfiles, and
/// subdirectories.
///
/// Idempotent: no-ops if `new_dir` already exists, `old_dir` does not exist,
/// or `old_dir` contains no candidate entries.
pub fn migrate_file_backend_dir(old_dir: &Path, new_dir: &Path) -> Result<(), ProviderError> {
    if old_dir == new_dir {
        return Ok(());
    }

    match fs::metadata(new_dir) {
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ProviderError::Backend(format!(
                "stat {}: {e}",
                new_dir.display()
            )));
        }
    }

    let entries = match fs::read_dir(old_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ProviderError::Backend(format!(
                "read {}: {e}",
                old_dir.display()
            )));
        }
    };

    let mut candidates = Vec::new();
    for entry_res in entries {
        let entry = entry_res?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            continue;
        }
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        if RESERVED_CONFIG_FILES.contains(&name.as_ref()) {
            continue;
        }
        candidates.push(name_os);
    }

    if candidates.is_empty() {
        return Ok(());
    }

    create_dir_0700(new_dir)
        .map_err(|e| ProviderError::Backend(format!("create {}: {e}", new_dir.display())))?;

    for name in candidates {
        let src = old_dir.join(&name);
        let dst = new_dir.join(&name);
        safe_move_file(&src, &dst).map_err(|e| {
            ProviderError::Backend(format!("migrate {}: {e}", name.to_string_lossy()))
        })?;
    }

    Ok(())
}

pub(crate) fn create_dir_0700(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Copies `src` to `<dst>.tmp`, `sync_all`s, verifies byte length matches
/// `src`, renames `<dst>.tmp` to `dst`, and only then removes `src`.
pub fn safe_move_file(src: &Path, dst: &Path) -> io::Result<()> {
    let info = fs::metadata(src)?;
    let mut input = File::open(src)?;

    let mut tmp_os = dst.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp = PathBuf::from(tmp_os);

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(info.permissions().mode() & 0o777);
    }
    let mut output = opts.open(&tmp)?;

    let copy_result = (|| -> io::Result<()> {
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        Ok(())
    })();
    drop(output);
    drop(input);

    if let Err(e) = copy_result {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    let tmp_info = match fs::metadata(&tmp) {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    };
    if tmp_info.len() != info.len() {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::other(format!(
            "size mismatch after copy: src={} dst={}",
            info.len(),
            tmp_info.len()
        )));
    }

    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    fs::remove_file(src)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        let Ok(rd) = fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn noop_when_new_dir_exists() {
        let tmp = TempDir::new().unwrap();
        let old = tmp.path();
        let new_dir = old.join("keyring");
        write_file(&old.join("SECRET_A"), "cipher-a");
        fs::create_dir(&new_dir).unwrap();

        migrate_file_backend_dir(old, &new_dir).unwrap();
        assert!(old.join("SECRET_A").exists());
        assert!(dir_names(&new_dir).is_empty());
    }

    #[test]
    fn noop_when_old_dir_missing() {
        let tmp = TempDir::new().unwrap();
        migrate_file_backend_dir(&tmp.path().join("nope"), &tmp.path().join("keyring")).unwrap();
    }

    #[test]
    fn moves_candidates_and_preserves_reserved() {
        let tmp = TempDir::new().unwrap();
        let old = tmp.path();
        let new_dir = old.join("keyring");

        write_file(&old.join("SECRET_A"), "ciphertext-A-payload");
        write_file(&old.join("SECRET_B"), "ciphertext-B");
        write_file(&old.join("config.yaml"), "redact_by_default: false\n");
        write_file(&old.join("policies.yaml"), "approval: never\n");
        write_file(&old.join("policies.approved.yaml"), "approval: never\n");
        write_file(&old.join("audit.log"), "<log>\n");
        write_file(&old.join("audit.lock"), "");
        write_file(&old.join("chain_head.json"), "{}\n");
        write_file(&old.join("session_ticket"), "ticket-bytes");
        write_file(&old.join(".dotfile"), "ignored");
        fs::create_dir(old.join("subdir")).unwrap();

        migrate_file_backend_dir(old, &new_dir).unwrap();

        assert_eq!(dir_names(&new_dir), vec!["SECRET_A", "SECRET_B"]);
        assert!(!old.join("SECRET_A").exists());
        assert!(!old.join("SECRET_B").exists());

        for kept in [
            "config.yaml",
            "policies.yaml",
            "policies.approved.yaml",
            "audit.log",
            "audit.lock",
            "chain_head.json",
            "session_ticket",
            ".dotfile",
            "subdir",
        ] {
            assert!(old.join(kept).exists(), "{kept} should remain in old dir");
        }
        assert_eq!(
            fs::read_to_string(new_dir.join("SECRET_A")).unwrap(),
            "ciphertext-A-payload"
        );
    }

    #[test]
    fn no_candidates_skips_create() {
        let tmp = TempDir::new().unwrap();
        let old = tmp.path();
        let new_dir = old.join("keyring");
        write_file(&old.join("config.yaml"), "x");
        write_file(&old.join("audit.log"), "y");
        write_file(&old.join("audit.lock"), "");

        migrate_file_backend_dir(old, &new_dir).unwrap();
        assert!(!new_dir.exists());
    }

    #[test]
    fn safe_move_file_round_trip() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        write_file(&src, "payload-bytes-1234567890");

        safe_move_file(&src, &dst).unwrap();
        assert!(!src.exists());
        assert_eq!(
            fs::read_to_string(&dst).unwrap(),
            "payload-bytes-1234567890"
        );
    }
}
