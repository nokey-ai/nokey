use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use thiserror::Error;

static PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{NOKEY:([A-Za-z0-9_.\-]+)\}\}").expect("valid regex"));

/// Errors returned when resolving `${{NOKEY:...}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlaceholderError {
    /// One or more referenced secrets were missing from the provided map.
    #[error("secrets not found: {0}")]
    SecretsNotFound(String),
}

/// Returns `true` if `s` contains any `${{NOKEY:...}}` placeholder.
#[must_use]
pub fn contains_placeholder(s: &str) -> bool {
    PLACEHOLDER_RE.is_match(s)
}

/// Scans `args` for `${{NOKEY:SECRET_NAME}}` placeholders and returns the unique
/// secret names in lexicographical sorted order.
#[must_use]
pub fn extract(args: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for arg in args {
        for caps in PLACEHOLDER_RE.captures_iter(arg) {
            if let Some(m) = caps.get(1) {
                seen.insert(m.as_str().to_string());
            }
        }
    }
    seen.into_iter().collect()
}

/// Replaces all `${{NOKEY:SECRET_NAME}}` placeholders in `args` with the
/// corresponding value from `secrets`. Returns an error if any referenced secret
/// is missing from the map.
pub fn resolve(
    args: &[String],
    secrets: &BTreeMap<String, String>,
) -> Result<Vec<String>, PlaceholderError> {
    let mut resolved = Vec::with_capacity(args.len());
    for arg in args {
        let mut missing = Vec::new();
        let replaced = PLACEHOLDER_RE.replace_all(arg, |caps: &Captures| {
            let name = &caps[1];
            match secrets.get(name) {
                Some(val) => val.clone(),
                None => {
                    missing.push(name.to_string());
                    caps[0].to_string()
                }
            }
        });
        if !missing.is_empty() {
            return Err(PlaceholderError::SecretsNotFound(missing.join(", ")));
        }
        resolved.push(replaced.into_owned());
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_placeholder_cases() {
        assert!(contains_placeholder("${{NOKEY:MY_SECRET}}"));
        assert!(contains_placeholder("Bearer ${{NOKEY:TOKEN}}"));
        assert!(contains_placeholder("${{NOKEY:my-api.key_1}}"));
        assert!(!contains_placeholder("plain text"));
        assert!(!contains_placeholder("${{NOKEY:SECRET"));
        assert!(!contains_placeholder("${{OTHER:SECRET}}"));
        assert!(!contains_placeholder("${{NOKEY:}}"));
        assert!(!contains_placeholder(""));
    }

    #[test]
    fn extract_sorted_and_unique() {
        let args = vec![
            "-u".to_string(),
            "${{NOKEY:USER}}:${{NOKEY:PASS}}".to_string(),
            "${{NOKEY:URL}}".to_string(),
            "${{NOKEY:USER}}".to_string(),
        ];
        assert_eq!(extract(&args), vec!["PASS", "URL", "USER"]);
        assert!(extract(&[]).is_empty());
    }

    #[test]
    fn resolve_replaces_and_handles_dollar_and_missing() {
        let mut secrets = BTreeMap::new();
        secrets.insert("TOKEN".to_string(), "sk-$1-$$-${{NOKEY:OTHER}}".to_string());
        secrets.insert("URL".to_string(), "https://api.example.com".to_string());

        let args = vec![
            "-H".to_string(),
            "Authorization: Bearer ${{NOKEY:TOKEN}}".to_string(),
            "--url".to_string(),
            "${{NOKEY:URL}}".to_string(),
        ];
        let out = resolve(&args, &secrets).unwrap();
        assert_eq!(
            out,
            vec![
                "-H",
                "Authorization: Bearer sk-$1-$$-${{NOKEY:OTHER}}",
                "--url",
                "https://api.example.com",
            ]
        );

        let err = resolve(
            &["${{NOKEY:MISSING_A}}-${{NOKEY:MISSING_B}}".to_string()],
            &secrets,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "secrets not found: MISSING_A, MISSING_B");
    }
}
