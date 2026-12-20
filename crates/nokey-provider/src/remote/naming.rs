//! How a nokey secret name maps to a server path and field.
//!
//! Two schemes were prototyped; the ADR compares them. `Flat` is the
//! recommendation: one name is one path, so a `policies.yaml` pattern that
//! matches a name matches exactly one server object.

use crate::error::ProviderError;

/// Where a secret lives on the server, relative to the KV mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    pub path: String,
    pub field: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameScheme {
    /// `NAME` -> `<prefix>/[<keyring ns>/]NAME`, field `value`.
    Flat,
    /// `group.field` -> `<prefix>/[<keyring ns>/]group`, field `field`;
    /// a name with no dot uses field `value`. Rejected: see the ADR.
    PathField,
}

/// Field that holds the value under [`NameScheme::Flat`].
pub const VALUE_FIELD: &str = "value";

/// Same charset as `nokey_core::trust::validate_secret_name`, without the
/// reserved-env-name rule (that rule is about injection, not storage).
/// Anything else could walk out of the prefix (`..`, `/`) or alias another
/// object (`%2F`).
pub fn check_segment(kind: &str, s: &str) -> Result<(), ProviderError> {
    let mut chars = s.chars();
    let ok_first = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let ok_rest = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if s.len() > 128 || !ok_first || !ok_rest {
        return Err(ProviderError::InvalidKey(format!(
            "{kind} {s:?} is not a valid remote path segment: must match [A-Za-z0-9_][A-Za-z0-9_.\\-]{{0,127}}"
        )));
    }
    Ok(())
}

/// Checks a `/`-separated configured prefix (mount, prefix, namespace).
pub fn check_path(kind: &str, s: &str) -> Result<(), ProviderError> {
    s.split('/').try_for_each(|seg| check_segment(kind, seg))
}

impl NameScheme {
    /// The folder that holds this keyring namespace's secrets.
    pub fn folder(prefix: &str, keyring_ns: Option<&str>) -> Result<String, ProviderError> {
        match keyring_ns.filter(|ns| !ns.is_empty()) {
            Some(ns) => {
                check_segment("namespace", ns)?;
                Ok(format!("{prefix}/{ns}"))
            }
            None => Ok(prefix.to_string()),
        }
    }

    pub fn locate(
        self,
        prefix: &str,
        keyring_ns: Option<&str>,
        name: &str,
    ) -> Result<Location, ProviderError> {
        check_segment("secret name", name)?;
        let folder = Self::folder(prefix, keyring_ns)?;
        Ok(match self {
            Self::Flat => Location {
                path: format!("{folder}/{name}"),
                field: VALUE_FIELD.to_string(),
            },
            Self::PathField => match name.rsplit_once('.') {
                Some((group, field)) if !field.is_empty() => Location {
                    path: format!("{folder}/{group}"),
                    field: field.to_string(),
                },
                _ => Location {
                    path: format!("{folder}/{name}"),
                    field: VALUE_FIELD.to_string(),
                },
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_reject_traversal_and_separators() {
        for bad in ["", "..", ".hidden", "a/b", "a%2Fb", "a b", "-x"] {
            assert!(check_segment("secret name", bad).is_err(), "{bad}");
        }
        for good in ["API_KEY", "db.password-1", "_x"] {
            check_segment("secret name", good).unwrap();
        }
    }

    /// Flat is injective over valid names; PathField is not.
    #[test]
    fn flat_is_injective_path_field_collides() {
        let names = ["db", "db.value", "db.password", "api.v2.key", "api.v2"];
        let mut flat = std::collections::BTreeMap::new();
        let mut pf = std::collections::BTreeMap::new();
        let mut pf_collisions = Vec::new();
        for n in names {
            let f = NameScheme::Flat.locate("nokey", None, n).unwrap();
            assert!(
                flat.insert((f.path, f.field), n).is_none(),
                "flat collision on {n}"
            );
            let p = NameScheme::PathField.locate("nokey", None, n).unwrap();
            if let Some(prev) = pf.insert((p.path, p.field), n) {
                pf_collisions.push((prev, n));
            }
        }
        assert_eq!(pf_collisions, vec![("db", "db.value")]);
    }
}
