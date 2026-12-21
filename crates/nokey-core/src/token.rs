use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::RwLock;

use chrono::{DateTime, Duration, Utc};
use rand::TryRng as _;
use rand::rngs::SysRng;
use thiserror::Error;

use crate::policy;

/// Maximum allowed lease TTL in seconds (1 hour).
pub const MAX_TTL_SECS: i64 = 3600;

/// Random byte length of minted token IDs (`64` lowercase hex characters).
pub const TOKEN_BYTES: usize = 32;

/// Errors returned when validating or minting a token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    /// Mint request parameters failed validation.
    #[error("{0}")]
    InvalidRequest(String),
}

/// Reason returned by [`TokenStore::validate`] and [`TokenStore::use_for`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Ok,
    Expired,
    Exhausted,
    NotFound,
    WrongSecret,
    WrongCommand,
}

impl Reason {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
            Self::NotFound => "not_found",
            Self::WrongSecret => "wrong_secret",
            Self::WrongCommand => "wrong_command",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Access lease for one or more secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub id: String,
    pub secrets: Vec<String>,
    /// `0` means unlimited uses (TTL-only).
    pub max_uses: i64,
    pub uses_left: i64,
    pub expires_at: DateTime<Utc>,
    /// Command glob pattern or `"*"` for any command.
    pub minted_for: String,
}

/// Parameters for minting a new access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRequest {
    pub secrets: Vec<String>,
    pub ttl_seconds: i64,
    pub max_uses: i64,
    pub minted_for: String,
}

impl MintRequest {
    /// Validates request parameters before requesting user approval or minting.
    pub fn validate(&self) -> Result<(), TokenError> {
        if self.secrets.is_empty() {
            return Err(TokenError::InvalidRequest(
                "at least one secret is required".to_string(),
            ));
        }
        if self.ttl_seconds <= 0 {
            return Err(TokenError::InvalidRequest(
                "ttl_seconds must be positive".to_string(),
            ));
        }
        if self.ttl_seconds > MAX_TTL_SECS {
            return Err(TokenError::InvalidRequest(format!(
                "ttl_seconds exceeds maximum of {MAX_TTL_SECS}"
            )));
        }
        if self.max_uses < 0 {
            return Err(TokenError::InvalidRequest(
                "max_uses must be non-negative".to_string(),
            ));
        }
        if let Err(err) = policy::path_match(&self.minted_for, "") {
            return Err(TokenError::InvalidRequest(format!(
                "invalid 'for' pattern {:?}: {err}",
                self.minted_for
            )));
        }
        Ok(())
    }
}

/// Outcome of validating or consuming a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationResult {
    pub valid: bool,
    pub reason: Reason,
    /// Set when `reason == Reason::WrongCommand` so callers can explain what the token is scoped to.
    pub minted_for: Option<String>,
}

type ClockFn = Box<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Thread-safe, in-memory, session-scoped token store.
pub struct TokenStore {
    tokens: RwLock<HashMap<String, Token>>,
    now_fn: ClockFn,
}

impl Default for TokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TokenStore {
    /// Creates an empty token store using `Utc::now`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_clock(Utc::now)
    }

    /// Creates an empty token store with an injectable clock for deterministic testing.
    #[must_use]
    pub fn with_clock<F>(now_fn: F) -> Self
    where
        F: Fn() -> DateTime<Utc> + Send + Sync + 'static,
    {
        Self {
            tokens: RwLock::new(HashMap::new()),
            now_fn: Box::new(now_fn),
        }
    }

    /// Mints a new access lease token after validating `req`.
    pub fn mint(&self, req: MintRequest) -> Result<Token, TokenError> {
        req.validate()?;

        let id = generate_id();
        let now = (self.now_fn)();
        let minted_for = if req.minted_for.is_empty() {
            "*".to_string()
        } else {
            req.minted_for
        };

        let tok = Token {
            id: id.clone(),
            secrets: req.secrets,
            max_uses: req.max_uses,
            uses_left: req.max_uses,
            expires_at: now + Duration::seconds(req.ttl_seconds),
            minted_for,
        };

        let mut tokens = self
            .tokens
            .write()
            .expect("token store write lock poisoned");
        self.cleanup_locked(&mut tokens);
        tokens.insert(id, tok.clone());
        Ok(tok)
    }

    /// Checks whether `id` is valid for `secrets` without consuming a use.
    #[must_use]
    pub fn validate(&self, id: &str, secrets: &[String]) -> ValidationResult {
        let tokens = self.tokens.read().expect("token store read lock poisoned");
        self.validate_locked(&tokens, id, secrets)
    }

    /// Validates `id` for running `command` with `secrets` and consumes one use.
    ///
    /// Auto-removes exhausted tokens (`uses_left <= 0` when `max_uses > 0`).
    /// Does not consume a use if validation or command matching fails.
    #[must_use]
    pub fn use_for(&self, id: &str, command: &str, secrets: &[String]) -> ValidationResult {
        let mut tokens = self
            .tokens
            .write()
            .expect("token store write lock poisoned");
        let result = self.validate_locked(&tokens, id, secrets);
        if !result.valid {
            return result;
        }

        let minted_for = tokens
            .get(id)
            .expect("validated token must exist")
            .minted_for
            .clone();
        if !matches_command(&minted_for, command) {
            return ValidationResult {
                valid: false,
                reason: Reason::WrongCommand,
                minted_for: Some(minted_for),
            };
        }

        let should_remove = {
            let tok = tokens.get_mut(id).expect("validated token must exist");
            if tok.max_uses > 0 {
                tok.uses_left -= 1;
                tok.uses_left <= 0
            } else {
                false
            }
        };
        if should_remove {
            tokens.remove(id);
        }

        result
    }

    /// Revokes a token by ID, returning `true` if it existed.
    pub fn revoke(&self, id: &str) -> bool {
        let mut tokens = self
            .tokens
            .write()
            .expect("token store write lock poisoned");
        tokens.remove(id).is_some()
    }

    /// Returns all active (non-expired) tokens after cleaning expired entries.
    #[must_use]
    pub fn list(&self) -> Vec<Token> {
        let mut tokens = self
            .tokens
            .write()
            .expect("token store write lock poisoned");
        self.cleanup_locked(&mut tokens);
        tokens.values().cloned().collect()
    }

    fn validate_locked(
        &self,
        tokens: &HashMap<String, Token>,
        id: &str,
        secrets: &[String],
    ) -> ValidationResult {
        let Some(tok) = tokens.get(id) else {
            return ValidationResult {
                valid: false,
                reason: Reason::NotFound,
                minted_for: None,
            };
        };

        if (self.now_fn)() > tok.expires_at {
            return ValidationResult {
                valid: false,
                reason: Reason::Expired,
                minted_for: None,
            };
        }

        if tok.max_uses > 0 && tok.uses_left <= 0 {
            return ValidationResult {
                valid: false,
                reason: Reason::Exhausted,
                minted_for: None,
            };
        }

        let allowed: HashSet<&str> = tok.secrets.iter().map(String::as_str).collect();
        for sec in secrets {
            if !allowed.contains(sec.as_str()) {
                return ValidationResult {
                    valid: false,
                    reason: Reason::WrongSecret,
                    minted_for: None,
                };
            }
        }

        ValidationResult {
            valid: true,
            reason: Reason::Ok,
            minted_for: None,
        }
    }

    fn cleanup_locked(&self, tokens: &mut HashMap<String, Token>) {
        let now = (self.now_fn)();
        tokens.retain(|_, tok| now <= tok.expires_at);
    }
}

fn matches_command(pattern: &str, command: &str) -> bool {
    policy::match_command(pattern, &policy::command_key(command))
}

fn generate_id() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    SysRng.try_fill_bytes(&mut bytes).expect("OS RNG failed");
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::thread;

    use super::*;

    fn fixed_store(now: DateTime<Utc>) -> TokenStore {
        TokenStore::with_clock(move || now)
    }

    #[test]
    fn mint_and_validation() {
        let now = DateTime::from_timestamp(1_735_689_600, 0).unwrap();
        let store = fixed_store(now);

        let tok = store
            .mint(MintRequest {
                secrets: vec!["GITHUB_TOKEN".into()],
                ttl_seconds: 300,
                max_uses: 5,
                minted_for: "gh".into(),
            })
            .unwrap();
        assert_eq!(tok.id.len(), 64);
        assert_eq!(tok.max_uses, 5);
        assert_eq!(tok.uses_left, 5);
        assert_eq!(tok.minted_for, "gh");
        assert_eq!(tok.expires_at, now + Duration::seconds(300));

        let default_tok = store
            .mint(MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: 60,
                max_uses: 0,
                minted_for: String::new(),
            })
            .unwrap();
        assert_eq!(default_tok.minted_for, "*");

        // Invalid requests
        for bad in [
            MintRequest {
                secrets: vec![],
                ttl_seconds: 60,
                max_uses: 0,
                minted_for: String::new(),
            },
            MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: 0,
                max_uses: 0,
                minted_for: String::new(),
            },
            MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: -1,
                max_uses: 0,
                minted_for: String::new(),
            },
            MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: MAX_TTL_SECS + 1,
                max_uses: 0,
                minted_for: String::new(),
            },
            MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: 60,
                max_uses: -1,
                minted_for: String::new(),
            },
            MintRequest {
                secrets: vec!["S".into()],
                ttl_seconds: 60,
                max_uses: 0,
                minted_for: "[gh".into(),
            },
        ] {
            assert!(bad.validate().is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn use_for_enforces_command_uses_secrets_and_expiry() {
        let clock = Arc::new(AtomicI64::new(1_735_689_600));
        let clock_clone = Arc::clone(&clock);
        let store = TokenStore::with_clock(move || {
            DateTime::from_timestamp(clock_clone.load(Ordering::SeqCst), 0).unwrap()
        });

        let tok = store
            .mint(MintRequest {
                secrets: vec!["A".into()],
                ttl_seconds: 60,
                max_uses: 2,
                minted_for: "gh".into(),
            })
            .unwrap();

        // Wrong command does not consume
        let res = store.use_for(&tok.id, "/tmp/evil/gh", &["A".into()]);
        assert!(!res.valid);
        assert_eq!(res.reason, Reason::WrongCommand);
        assert_eq!(res.minted_for.as_deref(), Some("gh"));
        assert_eq!(store.list().len(), 1);

        // Wrong secret does not consume
        let res = store.use_for(&tok.id, "gh", &["B".into()]);
        assert_eq!(res.reason, Reason::WrongSecret);

        // Valid uses decrement and exhaust
        assert_eq!(
            store.use_for(&tok.id, "gh", &["A".into()]).reason,
            Reason::Ok
        );
        assert_eq!(
            store.use_for(&tok.id, "gh", &["A".into()]).reason,
            Reason::Ok
        );
        assert_eq!(
            store.use_for(&tok.id, "gh", &["A".into()]).reason,
            Reason::NotFound
        );

        // Expiration
        let tok2 = store
            .mint(MintRequest {
                secrets: vec!["A".into()],
                ttl_seconds: 10,
                max_uses: 0,
                minted_for: "*".into(),
            })
            .unwrap();
        assert_eq!(store.validate(&tok2.id, &["A".into()]).reason, Reason::Ok);
        clock.fetch_add(11, Ordering::SeqCst);
        assert_eq!(
            store.validate(&tok2.id, &["A".into()]).reason,
            Reason::Expired
        );
        assert!(store.list().is_empty());
    }

    #[test]
    fn revoke_and_concurrency() {
        let store = Arc::new(TokenStore::new());
        let tok = store
            .mint(MintRequest {
                secrets: vec!["A".into()],
                ttl_seconds: 60,
                max_uses: 0,
                minted_for: "*".into(),
            })
            .unwrap();
        assert!(store.revoke(&tok.id));
        assert!(!store.revoke(&tok.id));
        assert_eq!(
            store.validate(&tok.id, &["A".into()]).reason,
            Reason::NotFound
        );

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            handles.push(thread::spawn(move || {
                for _ in 0..10 {
                    let t = s
                        .mint(MintRequest {
                            secrets: vec!["S".into()],
                            ttl_seconds: 300,
                            max_uses: 2,
                            minted_for: "*".into(),
                        })
                        .unwrap();
                    assert_eq!(s.validate(&t.id, &["S".into()]).reason, Reason::Ok);
                    assert_eq!(s.use_for(&t.id, "cmd", &["S".into()]).reason, Reason::Ok);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(store.list().len(), 80);
    }

    #[test]
    fn token_with_no_uses_left_is_exhausted() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let store = fixed_store(now);
        let tok = store
            .mint(MintRequest {
                secrets: vec!["K".into()],
                ttl_seconds: 60,
                max_uses: 2,
                minted_for: "*".into(),
            })
            .unwrap();
        // Reachable only if a token is ever left at zero uses; it must still be refused.
        store
            .tokens
            .write()
            .unwrap()
            .get_mut(&tok.id)
            .unwrap()
            .uses_left = 0;
        let res = store.validate(&tok.id, &["K".to_string()]);
        assert!(!res.valid);
        assert_eq!(res.reason, Reason::Exhausted);
        let res = store.use_for(&tok.id, "gh", &["K".to_string()]);
        assert_eq!(res.reason, Reason::Exhausted);
        assert_eq!(store.list().len(), 1, "a refused use does not remove it");
    }
}
