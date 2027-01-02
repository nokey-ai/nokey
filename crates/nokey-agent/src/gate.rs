//! The checks that can stop an agent at any moment.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;
use nokey_core::agent::Agent;
use nokey_core::agent::deny::{self, Revoked};
use nokey_core::policy;

/// How long the state read from disk may be reused, and how often it is checked
/// again while an exchange is in progress. A change is seen after twice this time
/// at most.
pub(crate) const RECHECK: Duration = Duration::from_secs(1);

/// Why an agent is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Denied {
    /// The agent itself was stopped, which lasts.
    Closed(&'static str),
    Other(String),
}

impl Denied {
    pub(crate) fn text(&self) -> &str {
        match self {
            Self::Closed(text) => text,
            Self::Other(text) => text,
        }
    }
}

struct Snapshot {
    revoked: Vec<Revoked>,
    stale: BTreeSet<String>,
}

#[derive(Default)]
struct State {
    read_at: Option<Instant>,
    last: Option<Result<Snapshot, String>>,
    /// Set for good once the state shows that this broker is out of date.
    outdated: Option<&'static str>,
}

pub(crate) struct Gate {
    config_dir: PathBuf,
    digest: String,
    stale_from: u64,
    state: Mutex<State>,
}

impl Gate {
    pub(crate) fn new(config_dir: PathBuf, digest: String, stale_from: u64) -> Self {
        Self {
            config_dir,
            digest,
            stale_from,
            state: Mutex::default(),
        }
    }

    /// Checks that `agent` may be served now.
    pub(crate) fn check(&self, agent: &Agent) -> Result<(), Denied> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(why) = state.outdated {
            return Err(Denied::Other(why.to_string()));
        }
        if state.read_at.is_none_or(|at| at.elapsed() >= RECHECK) {
            // Taken before reading, so that the result is never older than it says.
            state.read_at = Some(Instant::now());
            state.last = Some(match self.read() {
                Ok(snapshot) => Ok(snapshot),
                Err(Failure::Outdated(why)) => {
                    state.outdated = Some(why);
                    return Err(Denied::Other(why.to_string()));
                }
                Err(Failure::Unreadable(why)) => Err(why),
            });
        }
        let snapshot = match state.last.as_ref().expect("set above") {
            Ok(snapshot) => snapshot,
            Err(why) => return Err(Denied::Other(why.clone())),
        };
        if deny::is_revoked(&snapshot.revoked, agent) {
            return Err(Denied::Closed("this agent is revoked"));
        }
        if agent.expired(Utc::now()) {
            return Err(Denied::Closed("this agent's enrolment has expired"));
        }
        if agent.secrets().iter().any(|s| snapshot.stale.contains(s)) {
            return Err(Denied::Other(
                "a secret of this agent was changed since the broker started".to_string(),
            ));
        }
        Ok(())
    }

    fn read(&self) -> Result<Snapshot, Failure> {
        let unreadable = |e: std::io::Error| {
            Failure::Unreadable(format!("the broker can't read its state: {e}"))
        };
        match std::fs::read(policy::path(&self.config_dir)) {
            Ok(data) if policy::digest(&data) == self.digest => {}
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(unreadable(e)),
            _ => {
                return Err(Failure::Outdated(
                    "the policy was changed since the broker started",
                ));
            }
        }
        if deny::stale_len(&self.config_dir).map_err(unreadable)? < self.stale_from {
            return Err(Failure::Outdated(
                "the broker's record of changed secrets was altered",
            ));
        }
        Ok(Snapshot {
            revoked: deny::load_revoked(&self.config_dir).map_err(unreadable)?,
            stale: deny::stale_since(&self.config_dir, self.stale_from).map_err(unreadable)?,
        })
    }
}

enum Failure {
    Outdated(&'static str),
    Unreadable(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Agent {
        let text = "- id: a\n  sponsor: s\n  attest: { unix: { uid: 1001 } }\n  expires: 2999-01-01\n  limits: { requests_per_hour: 1 }\n  use: [{ host: a.example, headers: { X-Key: $K } }]\n";
        nokey_core::agent::parse_agents(&serde_yaml_ng::from_str(text).unwrap())
            .unwrap()
            .remove(0)
    }

    /// A gate whose cached state is always old.
    fn check(gate: &Gate) -> Result<(), String> {
        gate.state.lock().unwrap().read_at = None;
        gate.check(&agent()).map_err(|d| d.text().to_string())
    }

    fn setup() -> (tempfile::TempDir, Gate) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(deny::agents_dir(dir.path())).unwrap();
        std::fs::write(policy::path(dir.path()), "rules: []\n").unwrap();
        deny::mark_stale(dir.path(), &["K".into()]).unwrap();
        let from = deny::stale_len(dir.path()).unwrap();
        let gate = Gate::new(dir.path().into(), policy::digest(b"rules: []\n"), from);
        (dir, gate)
    }

    #[test]
    fn a_changed_policy_denies_until_restart() {
        let (dir, gate) = setup();
        assert_eq!(check(&gate), Ok(()));
        std::fs::write(policy::path(dir.path()), "rules: [] \n").unwrap();
        assert!(check(&gate).unwrap_err().contains("policy was changed"));
        std::fs::write(policy::path(dir.path()), "rules: []\n").unwrap();
        assert!(check(&gate).unwrap_err().contains("policy was changed"));
    }

    #[test]
    fn a_secret_changed_later_denies_and_an_earlier_one_does_not() {
        let (dir, gate) = setup();
        deny::mark_stale(dir.path(), &["OTHER".into()]).unwrap();
        assert_eq!(check(&gate), Ok(()));
        deny::mark_stale(dir.path(), &["K".into()]).unwrap();
        assert!(check(&gate).unwrap_err().contains("secret"));
        std::fs::write(dir.path().join("agents.stale"), "").unwrap();
        assert!(check(&gate).unwrap_err().contains("altered"));
    }

    #[test]
    fn a_damaged_revocation_file_denies_while_it_is_damaged() {
        let (dir, gate) = setup();
        let file = dir.path().join("agents.revoked");
        std::fs::write(&file, "nonsense\n").unwrap();
        assert!(check(&gate).unwrap_err().contains("can't read"));
        std::fs::write(&file, "b -\n").unwrap();
        assert_eq!(check(&gate), Ok(()));
        std::fs::write(&file, "b unix:1001\n").unwrap();
        assert!(check(&gate).unwrap_err().contains("revoked"));
    }
}
