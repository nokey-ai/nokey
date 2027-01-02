//! Files that stop agents. They can only deny, so writing them needs no
//! approval, and a broker reads them again on every check.
//!
//! - `agents.revoked` lists revoked agents, one `<id> <identity>` a line.
//! - `agents.stale` collects the names of secrets that were changed. A running
//!   broker still holds the old values, so it denies the agents that use them.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

use crate::agent::{Agent, Attestation, check_id, same_identity};
use crate::filelock::FileLockGuard;

const REVOKED_FILE: &str = "agents.revoked";
const STALE_FILE: &str = "agents.stale";
const LOCK_FILE: &str = "agents.lock";

/// Stands for the identity of a revoked agent whose entry was not found.
const UNKNOWN_IDENTITY: &str = "-";

/// A line of `agents.revoked`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revoked {
    pub id: String,
    pub attest: Option<Attestation>,
}

impl Revoked {
    fn covers(&self, agent: &Agent) -> bool {
        self.id == agent.id
            || self
                .attest
                .as_ref()
                .is_some_and(|a| same_identity(a, &agent.attest))
    }

    fn line(&self) -> String {
        let attest = self
            .attest
            .as_ref()
            .map_or(UNKNOWN_IDENTITY.to_string(), ToString::to_string);
        format!("{} {attest}\n", self.id)
    }
}

/// Reports whether any of `lines` revokes `agent`, by its ID or its identity.
#[must_use]
pub fn is_revoked(lines: &[Revoked], agent: &Agent) -> bool {
    lines.iter().any(|line| line.covers(agent))
}

fn bad_line(file: &str, line: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{file} line {line} can't be read"),
    )
}

/// Reads `agents.revoked`. A missing file is empty; a line that does not parse
/// is an error, on which the caller must deny every agent.
pub fn load_revoked(config_dir: &Path) -> io::Result<Vec<Revoked>> {
    let text = match std::fs::read_to_string(config_dir.join(REVOKED_FILE)) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            let bad = || bad_line(REVOKED_FILE, i + 1);
            let (id, attest) = line.split_once(' ').ok_or_else(bad)?;
            check_id(id).map_err(|_| bad())?;
            let attest = match attest {
                UNKNOWN_IDENTITY => None,
                attest => Some(attest.parse().map_err(|_| bad())?),
            };
            Ok(Revoked {
                id: id.to_string(),
                attest,
            })
        })
        .collect()
}

fn lock(config_dir: &Path) -> io::Result<FileLockGuard> {
    let file = open_private(OpenOptions::new().write(true), &config_dir.join(LOCK_FILE))?;
    FileLockGuard::acquire_exclusive(file)
}

fn open_private(opts: &mut OpenOptions, path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.create(true).truncate(false).open(path)
}

/// Replaces the file in one step, so a broker never reads half of it.
fn save_revoked(config_dir: &Path, lines: &[Revoked]) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(config_dir)?;
    for line in lines {
        tmp.write_all(line.line().as_bytes())?;
    }
    tmp.as_file().sync_all()?;
    tmp.persist(config_dir.join(REVOKED_FILE))
        .map_err(|e| e.error)?;
    Ok(())
}

/// Adds an agent to `agents.revoked`.
pub fn revoke(config_dir: &Path, entry: Revoked) -> io::Result<()> {
    let _lock = lock(config_dir)?;
    let mut lines = load_revoked(config_dir)?;
    if !lines.contains(&entry) {
        lines.push(entry);
        save_revoked(config_dir, &lines)?;
    }
    Ok(())
}

/// Removes every line that revokes `agent`. The caller must have asked the
/// person at the machine first.
pub fn unrevoke(config_dir: &Path, agent: &Agent) -> io::Result<()> {
    let _lock = lock(config_dir)?;
    let mut lines = load_revoked(config_dir)?;
    lines.retain(|line| !line.covers(agent));
    save_revoked(config_dir, &lines)
}

/// Directory with one subdirectory per agent, which sandboxes mount.
#[must_use]
pub fn agents_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("agents")
}

/// Appends the names of secrets that are about to change, or just did, to
/// `agents.stale`. Call it both before and after the change: a broker that
/// starts in between then notices too.
///
/// Does nothing where no broker ever ran.
pub fn mark_stale(config_dir: &Path, names: &[String]) -> io::Result<()> {
    if !agents_dir(config_dir).is_dir() {
        return Ok(());
    }
    // No secret can have such a name, and the line would not parse.
    let named = |name: &&String| !name.is_empty() && !name.contains(['\n', '\r']);
    let lines: String = names
        .iter()
        .filter(named)
        .map(|name| format!("{name}\n"))
        .collect();
    let mut file = open_private(
        OpenOptions::new().append(true),
        &config_dir.join(STALE_FILE),
    )?;
    // One write, so that lines of two commands can't mix.
    file.write_all(lines.as_bytes())
}

/// Returns the length of `agents.stale`. A broker notes it before it reads
/// any secret.
pub fn stale_len(config_dir: &Path) -> io::Result<u64> {
    match std::fs::metadata(config_dir.join(STALE_FILE)) {
        Ok(meta) => Ok(meta.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

/// Returns the secrets named after the first `from` bytes of `agents.stale`.
/// A file that got shorter is an error, as is a line that does not parse.
pub fn stale_since(config_dir: &Path, from: u64) -> io::Result<BTreeSet<String>> {
    let len = stale_len(config_dir)?;
    if len < from {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{STALE_FILE} got shorter"),
        ));
    }
    if len == from {
        return Ok(BTreeSet::new());
    }
    let mut file = std::fs::File::open(config_dir.join(STALE_FILE))?;
    file.seek(SeekFrom::Start(from))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    if !text.ends_with('\n') || text.lines().any(str::is_empty) {
        return Err(bad_line(STALE_FILE, text.lines().count()));
    }
    Ok(text.lines().map(ToString::to_string).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, attest: &str) -> Revoked {
        Revoked {
            id: id.to_string(),
            attest: attest.parse().ok(),
        }
    }

    fn agent(id: &str, uid: u32) -> Agent {
        let text = format!(
            "- id: {id}\n  sponsor: a\n  attest: {{ unix: {{ uid: {uid} }} }}\n  expires: 2027-03-22\n  limits: {{ requests_per_hour: 1 }}\n  use: [{{ host: a.example, headers: {{ X-Key: $K }} }}]\n"
        );
        crate::agent::parse_agents(&serde_yaml_ng::from_str(&text).unwrap())
            .unwrap()
            .remove(0)
    }

    #[test]
    fn revoking_covers_the_id_and_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_revoked(dir.path()).unwrap().is_empty());
        revoke(dir.path(), entry("one", "unix:1001")).unwrap();
        revoke(dir.path(), entry("one", "unix:1001")).unwrap();
        revoke(dir.path(), entry("two", "-")).unwrap();
        let lines = load_revoked(dir.path()).unwrap();
        assert_eq!(lines.len(), 2);
        assert!(is_revoked(&lines, &agent("one", 5)));
        assert!(is_revoked(&lines, &agent("renamed", 1001)));
        assert!(is_revoked(&lines, &agent("two", 7)));
        assert!(!is_revoked(&lines, &agent("three", 7)));

        unrevoke(dir.path(), &agent("one", 1001)).unwrap();
        assert_eq!(load_revoked(dir.path()).unwrap(), [entry("two", "-")]);
    }

    #[test]
    fn a_damaged_revocation_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "one\n",
            "one unix:x\n",
            "../x -\n",
            "\n",
            "one key:ES256:x\n",
        ] {
            std::fs::write(dir.path().join(REVOKED_FILE), bad).unwrap();
            assert!(load_revoked(dir.path()).is_err(), "{bad:?}");
            assert!(revoke(dir.path(), entry("two", "-")).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn stale_secrets_are_those_named_since() {
        let dir = tempfile::tempdir().unwrap();
        mark_stale(dir.path(), &["A".into()]).unwrap();
        assert!(!dir.path().join(STALE_FILE).exists());

        std::fs::create_dir(agents_dir(dir.path())).unwrap();
        mark_stale(dir.path(), &["A".into()]).unwrap();
        let from = stale_len(dir.path()).unwrap();
        assert!(stale_since(dir.path(), from).unwrap().is_empty());
        mark_stale(dir.path(), &["B".into(), "C".into()]).unwrap();
        assert_eq!(
            stale_since(dir.path(), from).unwrap(),
            BTreeSet::from(["B".into(), "C".into()])
        );

        std::fs::write(dir.path().join(STALE_FILE), "A\nB").unwrap();
        assert!(stale_since(dir.path(), from).is_err());
        std::fs::remove_file(dir.path().join(STALE_FILE)).unwrap();
        assert!(stale_since(dir.path(), from).is_err());
        assert!(stale_since(dir.path(), 0).unwrap().is_empty());
    }
}
