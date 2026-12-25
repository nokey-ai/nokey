use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::{Captures, Regex, bytes};
use thiserror::Error;

const PLACEHOLDER_PATTERN: &str = r"\$\{\{NOKEY:([A-Za-z0-9_.\-]+)\}\}";

static PLACEHOLDER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PLACEHOLDER_PATTERN).expect("valid regex"));

// `(?-u)` lets the pattern run over bytes that are not valid UTF-8.
static PLACEHOLDER_BYTES_RE: LazyLock<bytes::Regex> = LazyLock::new(|| {
    bytes::Regex::new(&format!("(?-u){PLACEHOLDER_PATTERN}")).expect("valid regex")
});

static FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{NOKEY_FILE:([^{}]+)\}\}").expect("valid regex"));

/// Errors returned when resolving `${{NOKEY:...}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlaceholderError {
    /// One or more referenced secrets were missing from the provided map.
    #[error("secrets not found: {0}")]
    SecretsNotFound(String),
    /// One or more referenced files were missing from the provided map.
    #[error("files not found: {0}")]
    FilesNotFound(String),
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

/// Returns the unique secret names of the `${{NOKEY:SECRET_NAME}}` placeholders
/// in `data`, sorted. `data` need not be valid UTF-8.
#[must_use]
pub fn extract_bytes(data: &[u8]) -> Vec<String> {
    let seen: BTreeSet<String> = PLACEHOLDER_BYTES_RE
        .captures_iter(data)
        .map(|caps| String::from_utf8_lossy(&caps[1]).into_owned())
        .collect();
    seen.into_iter().collect()
}

/// Replaces every `${{NOKEY:SECRET_NAME}}` placeholder in `data` with its value
/// from `secrets` and leaves every other byte as it is, valid UTF-8 or not.
/// Returns an error if a referenced secret is missing from the map.
pub fn resolve_bytes(
    data: &[u8],
    secrets: &BTreeMap<String, String>,
) -> Result<Vec<u8>, PlaceholderError> {
    let mut missing = BTreeSet::new();
    let replaced = PLACEHOLDER_BYTES_RE.replace_all(data, |caps: &bytes::Captures| {
        let name = String::from_utf8_lossy(&caps[1]);
        match secrets.get(name.as_ref()) {
            Some(val) => val.as_bytes().to_vec(),
            None => {
                missing.insert(name.into_owned());
                Vec::new()
            }
        }
    });
    if !missing.is_empty() {
        let names: Vec<String> = missing.into_iter().collect();
        return Err(PlaceholderError::SecretsNotFound(names.join(", ")));
    }
    Ok(replaced.into_owned())
}

/// Returns the unique paths of the `${{NOKEY_FILE:PATH}}` placeholders in
/// `args`, sorted.
#[must_use]
pub fn extract_files(args: &[String]) -> Vec<String> {
    let seen: BTreeSet<String> = args
        .iter()
        .flat_map(|arg| FILE_RE.captures_iter(arg))
        .map(|caps| caps[1].to_string())
        .collect();
    seen.into_iter().collect()
}

/// Replaces every `${{NOKEY_FILE:PATH}}` placeholder in `args` with the value
/// `paths` maps `PATH` to. Returns an error naming the paths missing from the map.
pub fn resolve_files(
    args: &[String],
    paths: &BTreeMap<String, String>,
) -> Result<Vec<String>, PlaceholderError> {
    let mut missing = BTreeSet::new();
    let resolved = args
        .iter()
        .map(|arg| {
            FILE_RE
                .replace_all(arg, |caps: &Captures| match paths.get(&caps[1]) {
                    Some(path) => path.clone(),
                    None => {
                        missing.insert(caps[1].to_string());
                        String::new()
                    }
                })
                .into_owned()
        })
        .collect();
    if !missing.is_empty() {
        let names: Vec<String> = missing.into_iter().collect();
        return Err(PlaceholderError::FilesNotFound(names.join(", ")));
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

    #[test]
    fn bytes_extract_and_resolve_keep_other_bytes() {
        let mut secrets = BTreeMap::new();
        secrets.insert("TOKEN".to_string(), "sk-$1-${{NOKEY:OTHER}}".to_string());

        let data = b"\xff\xfe pass=${{NOKEY:TOKEN}}\x00${{NOKEY:TOKEN}} ${{NOKEY:}} \x80";
        assert_eq!(extract_bytes(data), vec!["TOKEN"]);
        assert_eq!(
            resolve_bytes(data, &secrets).unwrap(),
            b"\xff\xfe pass=sk-$1-${{NOKEY:OTHER}}\x00sk-$1-${{NOKEY:OTHER}} ${{NOKEY:}} \x80"
        );
        assert_eq!(
            resolve_bytes(b"\xff plain", &secrets).unwrap(),
            b"\xff plain"
        );

        let err = resolve_bytes(b"${{NOKEY:B}} ${{NOKEY:A}} ${{NOKEY:B}}", &secrets).unwrap_err();
        assert_eq!(err.to_string(), "secrets not found: A, B");
    }

    #[test]
    fn file_placeholders_extract_and_resolve() {
        let args = vec![
            "--config=${{NOKEY_FILE:/etc/app/b.toml}}".to_string(),
            "${{NOKEY_FILE:/etc/app/a.toml}}".to_string(),
            "${{NOKEY_FILE:/etc/app/b.toml}}".to_string(),
            "${{NOKEY_FILE:}} ${{NOKEY_FILE:/x/${{NOKEY:K}}}} ${{NOKEY:K}}".to_string(),
        ];
        assert_eq!(
            extract_files(&args),
            vec!["/etc/app/a.toml", "/etc/app/b.toml"]
        );
        // A file placeholder is not a secret placeholder, and the other way round.
        assert_eq!(extract(&args), vec!["K"]);

        let mut paths = BTreeMap::new();
        paths.insert("/etc/app/a.toml".to_string(), "/dev/fd/3".to_string());
        let err = resolve_files(&args, &paths).unwrap_err();
        assert_eq!(err.to_string(), "files not found: /etc/app/b.toml");

        paths.insert("/etc/app/b.toml".to_string(), "/dev/fd/4".to_string());
        assert_eq!(
            resolve_files(&args, &paths).unwrap(),
            vec![
                "--config=/dev/fd/4",
                "/dev/fd/3",
                "/dev/fd/4",
                "${{NOKEY_FILE:}} ${{NOKEY_FILE:/x/${{NOKEY:K}}}} ${{NOKEY:K}}",
            ]
        );
    }
}
