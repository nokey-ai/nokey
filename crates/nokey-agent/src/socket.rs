//! Where the broker's sockets are, and who can reach them.

use std::io::ErrorKind;
use std::os::unix::fs::{
    DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};

use tokio::net::UnixListener;

use crate::AgentError;

pub const SOCKET_NAME: &str = "broker.sock";
pub const CA_NAME: &str = "ca.pem";

/// Default parent of the directories of agents with an account of their own.
pub const DEFAULT_UNIX_DIR: &str = "/var/lib/nokey/agents";

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn mode(path: &Path, bits: u32) -> Result<(), AgentError> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).map_err(AgentError::io(
        format!("set permissions of {}", path.display()),
    ))
}

/// Checks that no other account can replace `dir` or anything above it.
fn check_ancestors(dir: &Path) -> Result<(), AgentError> {
    let real = dir
        .canonicalize()
        .map_err(AgentError::io(format!("resolve {}", dir.display())))?;
    for path in real.ancestors() {
        let meta =
            std::fs::metadata(path).map_err(AgentError::io(format!("check {}", path.display())))?;
        if meta.uid() != 0 && meta.uid() != own_uid() {
            return Err(AgentError::msg(format!(
                "{} belongs to another account, which could redirect agents",
                path.display()
            )));
        }
        // In a sticky directory such as /tmp others can't replace our files.
        if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
            return Err(AgentError::msg(format!(
                "{} can be changed by other accounts; run: chmod go-w {}",
                path.display(),
                path.display()
            )));
        }
    }
    Ok(())
}

/// Creates a directory only this account can enter, or checks an existing one.
pub fn private_dir(dir: &Path) -> Result<(), AgentError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(AgentError::io(format!("create {}", dir.display()))(e)),
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(AgentError::io(format!("check {}", dir.display())))?;
    if !meta.is_dir() || meta.uid() != own_uid() {
        return Err(AgentError::msg(format!(
            "{} is not a directory of this account",
            dir.display()
        )));
    }
    mode(dir, 0o700)?;
    check_ancestors(dir)
}

/// Creates the directory that is mounted into an agent's container. It is open
/// to every user ID, because its parent isn't.
pub fn mount_dir(agents_dir: &Path, id: &str) -> Result<PathBuf, AgentError> {
    private_dir(agents_dir)?;
    let dir = agents_dir.join(id);
    private_dir(&dir)?;
    mode(&dir, 0o755)?;
    Ok(dir)
}

/// Checks the directory an administrator made for an agent with an account of
/// its own.
pub fn account_dir(parent: &Path, id: &str) -> Result<PathBuf, AgentError> {
    let dir = parent.join(id);
    let hint = || {
        format!(
            "create it with: sudo install -d -m 0750 -o \"$USER\" -g <group of the agent> {}",
            dir.display()
        )
    };
    let meta = match std::fs::symlink_metadata(&dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(AgentError::msg(format!(
                "{} does not exist; {}",
                dir.display(),
                hint()
            )));
        }
        Err(e) => return Err(AgentError::io(format!("check {}", dir.display()))(e)),
    };
    if !meta.is_dir() || meta.uid() != own_uid() || meta.mode() & 0o027 != 0 {
        return Err(AgentError::msg(format!(
            "{} must belong to you and be closed to all but the agent's group; {}",
            dir.display(),
            hint()
        )));
    }
    check_ancestors(&dir)?;
    Ok(dir)
}

/// Writes the agent's CA certificate and listens, in `dir`.
pub(crate) fn bind(dir: &Path, ca_pem: &[u8]) -> Result<UnixListener, AgentError> {
    let ca = dir.join(CA_NAME);
    let failed = || AgentError::io(format!("write {}", ca.display()));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(failed())?;
    std::io::Write::write_all(&mut tmp, ca_pem).map_err(failed())?;
    tmp.persist(&ca).map_err(|e| failed()(e.error))?;
    mode(&ca, 0o644)?;

    let path = dir.join(SOCKET_NAME);
    match std::fs::symlink_metadata(&path) {
        // Left by a broker that is gone: the caller holds the broker lock.
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&path)
            .map_err(AgentError::io(format!("replace {}", path.display())))?,
        Ok(_) => {
            return Err(AgentError::msg(format!(
                "{} is in the way; move it",
                path.display()
            )));
        }
        Err(_) => {}
    }
    let listener = UnixListener::bind(&path)
        .map_err(AgentError::io(format!("listen on {}", path.display())))?;
    // The directory decides who gets this far, and the handshake who gets in.
    mode(&path, 0o666)?;
    Ok(listener)
}

/// Checks that only one real account can have user ID `uid`.
pub fn check_uid(uid: u32) -> Result<(), AgentError> {
    let read = |path: &str| match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(AgentError::io(format!("read {path}"))(e)),
    };
    check_uid_in(
        uid,
        own_uid(),
        &read("/etc/nsswitch.conf")?,
        &read("/etc/subuid")?,
    )
}

fn check_uid_in(uid: u32, own: u32, nsswitch: &str, subuid: &str) -> Result<(), AgentError> {
    if uid == 0 {
        return Err(AgentError::msg(
            "root can't be an agent, because it can become any user",
        ));
    }
    if uid == own {
        return Err(AgentError::msg(
            "an agent needs an account of its own, not yours",
        ));
    }
    let sources = nsswitch
        .lines()
        .filter_map(|line| line.split('#').next()?.trim().strip_prefix("subid:"))
        .flat_map(str::split_whitespace);
    for source in sources {
        if source != "files" {
            return Err(AgentError::msg(format!(
                "user ID {uid} can't be checked: subordinate user IDs also come from {source:?}; enrol the agent with a key"
            )));
        }
    }
    for line in subuid.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':').skip(1).map(str::parse::<u64>);
        let (Some(Ok(start)), Some(Ok(count)), None) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(AgentError::msg(format!(
                "user ID {uid} can't be checked: /etc/subuid has a line that can't be read"
            )));
        };
        if (start..start.saturating_add(count)).contains(&u64::from(uid)) {
            return Err(AgentError::msg(format!(
                "user ID {uid} is one that containers can take (/etc/subuid); enrol the agent with a key"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ids_that_containers_can_take_are_refused() {
        let subuid = "# comment\nme:100000:65536\n";
        let check = |uid, nss: &str, sub: &str| check_uid_in(uid, 1000, nss, sub).is_ok();
        assert!(check(1001, "", ""));
        assert!(check(1001, "passwd: files sss\nsubid: files\n", subuid));
        assert!(check(99_999, "", subuid));
        assert!(check(165_536, "", subuid));
        assert!(!check(0, "", ""));
        assert!(!check(1000, "", ""));
        assert!(!check(100_000, "", subuid));
        assert!(!check(165_535, "", subuid));
        assert!(!check(1001, "subid: sss\n", ""));
        assert!(!check(1001, "", "me:100000\n"));
    }

    #[test]
    fn a_directory_others_can_change_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        mode(&open, 0o777).unwrap();
        let err = private_dir(&open.join("agents")).unwrap_err().to_string();
        assert!(err.contains("chmod go-w"), "{err}");
        mode(&open, 0o755).unwrap();
        let mount = mount_dir(&open.join("agents"), "a").unwrap();
        let bits = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
        assert_eq!(bits(&mount), 0o755);
        assert_eq!(bits(mount.parent().unwrap()), 0o700);
    }

    #[test]
    fn an_account_directory_must_be_closed_to_others() {
        let dir = tempfile::tempdir().unwrap();
        let err = account_dir(dir.path(), "a").unwrap_err().to_string();
        assert!(err.contains("sudo install -d"), "{err}");
        std::fs::create_dir(dir.path().join("a")).unwrap();
        mode(&dir.path().join("a"), 0o755).unwrap();
        assert!(account_dir(dir.path(), "a").is_err());
        mode(&dir.path().join("a"), 0o750).unwrap();
        account_dir(dir.path(), "a").unwrap();
    }
}
