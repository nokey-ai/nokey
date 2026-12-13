use std::collections::{BTreeMap, HashSet};

use thiserror::Error;

/// Errors returned when filtering environment variables or secret lists.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvError {
    /// Both `only` and `except` filters were provided simultaneously.
    #[error("{0}")]
    ConflictingFilters(String),

    /// A secret requested in the `only` filter was not present.
    #[error("secret not found: {0}")]
    SecretNotFound(String),
}

/// Environment variables that make a program load, run, or look up other code,
/// read its configuration from elsewhere, or send its traffic elsewhere.
///
/// Matched case-insensitively. Contains all 64 names from Go `internal/env/reserved.go`.
pub const RESERVED_NAMES: &[&str] = &[
    // shells and loaders (12)
    "PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    // helpers programs start (13)
    "PAGER",
    "EDITOR",
    "VISUAL",
    "SSH_ASKPASS",
    "LESSOPEN",
    "LESSCLOSE",
    "MAKEFLAGS",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_PAGER",
    "GIT_DIR",
    "GIT_TEMPLATE_DIR",
    // language runtimes and toolchains (10)
    "NODE_OPTIONS",
    "NODE_PATH",
    "GOFLAGS",
    "GOTOOLCHAIN",
    "CLASSPATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "PERLLIB",
    "TCLLIBPATH",
    "RUSTC_WRAPPER",
    // configuration read from elsewhere (13)
    "XDG_CONFIG_HOME",
    "CURL_HOME",
    "WGETRC",
    "HOME",
    "NETRC",
    "GNUPGHOME",
    "KUBECONFIG",
    "DOCKER_CONFIG",
    "GH_CONFIG_DIR",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "CLOUDSDK_CONFIG",
    "AZURE_CONFIG_DIR",
    // traffic sent elsewhere, or trusted when it shouldn't be (16)
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "GH_HOST",
    "DOCKER_HOST",
    "AWS_ENDPOINT_URL",
    "AWS_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "GIT_SSL_NO_VERIFY",
    "NODE_TLS_REJECT_UNAUTHORIZED",
];

/// Case-insensitive environment variable prefixes reserved for runtime/loader/toolchain control.
///
/// Contains all 14 prefixes from Go `internal/env/reserved.go`.
pub const RESERVED_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PERL5",
    "RUBY",
    "LUA_",
    "GIT_SSH",
    "GIT_CONFIG",
    "DOTNET_",
    "NPM_CONFIG_",
    "GEM_",
    "BUNDLE_",
    "PIP_",
    "CARGO_",
];

/// Credential-shaped suffixes that remain usable even under a reserved prefix
/// (e.g., `CARGO_REGISTRY_TOKEN`, `NPM_CONFIG__AUTH`).
pub const CREDENTIAL_SUFFIXES: &[&str] = &["_TOKEN", "_KEY", "_SECRET", "_PASSWORD", "_AUTH"];

/// Reports whether `name` is a variable a caller may not set in a command's environment.
#[must_use]
pub fn reserved(name: &str) -> bool {
    let upper = name.to_uppercase();
    if RESERVED_NAMES.contains(&upper.as_str()) {
        return true;
    }
    RESERVED_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

/// Reports whether a secret may not have `name`, because injecting it as an environment
/// variable would set a [`reserved`] variable. Credential-shaped names ending with any of
/// [`CREDENTIAL_SUFFIXES`] are allowed even under a reserved prefix.
#[must_use]
pub fn reserved_secret_name(name: &str) -> bool {
    let upper = name.to_uppercase();
    if CREDENTIAL_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
    {
        return false;
    }
    reserved(name)
}

/// Extracts the variable name from an environment entry (`KEY=value`),
/// returning the entire string if no `'='` is present.
#[must_use]
pub fn get_env_key(env_var: &str) -> &str {
    env_var.split_once('=').map_or(env_var, |(k, _)| k)
}

/// Merges `secrets` into `current_env`. Secrets take precedence over existing
/// environment variables with the same key.
#[must_use]
pub fn merge_environment(
    current_env: &[String],
    secrets: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut env = Vec::with_capacity(current_env.len() + secrets.len());
    for env_var in current_env {
        let key = get_env_key(env_var);
        if !secrets.contains_key(key) {
            env.push(env_var.clone());
        }
    }
    for (key, value) in secrets {
        env.push(format!("{key}={value}"));
    }
    env
}

/// Filters `all_secrets` using comma-separated `only` or `except` lists.
pub fn filter_secrets(
    all_secrets: &BTreeMap<String, String>,
    only: &str,
    except: &str,
) -> Result<BTreeMap<String, String>, EnvError> {
    if !only.is_empty() && !except.is_empty() {
        return Err(EnvError::ConflictingFilters(
            "cannot use both --only and --except flags".to_string(),
        ));
    }

    if !only.is_empty() {
        let only_list = parse_comma_separated(only);
        let mut filtered = BTreeMap::new();
        for key in only_list {
            let value = all_secrets
                .get(&key)
                .ok_or_else(|| EnvError::SecretNotFound(key.clone()))?;
            filtered.insert(key, value.clone());
        }
        return Ok(filtered);
    }

    if !except.is_empty() {
        let except_set: HashSet<String> = parse_comma_separated(except).into_iter().collect();
        let filtered = all_secrets
            .iter()
            .filter(|(k, _)| !except_set.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        return Ok(filtered);
    }

    Ok(all_secrets.clone())
}

/// Filters a list of secret names by `only`/`except` without loading secret values.
pub fn filter_names(
    all_names: &[String],
    only: &str,
    except: &str,
) -> Result<Vec<String>, EnvError> {
    if !only.is_empty() && !except.is_empty() {
        return Err(EnvError::ConflictingFilters(
            "cannot use both 'only' and 'except'".to_string(),
        ));
    }

    if !only.is_empty() {
        let all_set: HashSet<&str> = all_names.iter().map(String::as_str).collect();
        let only_list = parse_comma_separated(only);
        let mut out = Vec::with_capacity(only_list.len());
        for name in only_list {
            if !all_set.contains(name.as_str()) {
                return Err(EnvError::SecretNotFound(name));
            }
            out.push(name);
        }
        return Ok(out);
    }

    if !except.is_empty() {
        let except_set: HashSet<String> = parse_comma_separated(except).into_iter().collect();
        let out = all_names
            .iter()
            .filter(|name| !except_set.contains(name.as_str()))
            .cloned()
            .collect();
        return Ok(out);
    }

    Ok(all_names.to_vec())
}

/// Parses a comma-separated string into trimmed, non-empty segments.
#[must_use]
pub fn parse_comma_separated(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    s.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_counts_match_go() {
        assert_eq!(RESERVED_NAMES.len(), 64);
        assert_eq!(RESERVED_PREFIXES.len(), 14);
        assert_eq!(CREDENTIAL_SUFFIXES.len(), 5);
    }

    #[test]
    fn reserved_and_reserved_secret_name() {
        for name in [
            "PATH",
            "path",
            "BASH_ENV",
            "LD_PRELOAD",
            "ld_library_path",
            "DYLD_INSERT_LIBRARIES",
            "HTTPS_PROXY",
            "PIP_INDEX_URL",
            "GIT_ASKPASS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "CARGO_HOME",
        ] {
            assert!(reserved(name), "expected reserved({name}) == true");
            assert!(
                reserved_secret_name(name),
                "expected reserved_secret_name({name}) == true"
            );
        }

        for cred in [
            "CARGO_REGISTRY_TOKEN",
            "GEM_HOST_API_KEY",
            "NPM_CONFIG__AUTH",
            "PYTHON_SDK_SECRET",
            "PIP_AUTH_PASSWORD",
            "GITHUB_TOKEN",
        ] {
            assert!(
                !reserved_secret_name(cred),
                "expected reserved_secret_name({cred}) == false"
            );
        }
        assert!(!reserved("GITHUB_TOKEN"));
        assert!(!reserved("OPENAI_API_KEY"));
    }

    #[test]
    fn get_env_key_and_merge() {
        assert_eq!(get_env_key("FOO=bar=baz"), "FOO");
        assert_eq!(get_env_key("NOEQUALS"), "NOEQUALS");
        assert_eq!(get_env_key("=val"), "");

        let current = vec![
            "PATH=/usr/bin".to_string(),
            "API_KEY=old".to_string(),
            "HOME=/home/u".to_string(),
        ];
        let mut secrets = BTreeMap::new();
        secrets.insert("API_KEY".to_string(), "new".to_string());
        secrets.insert("DB_PASS".to_string(), "s3cr3t".to_string());

        let merged = merge_environment(&current, &secrets);
        assert_eq!(
            merged,
            vec![
                "PATH=/usr/bin",
                "HOME=/home/u",
                "API_KEY=new",
                "DB_PASS=s3cr3t",
            ]
        );
    }

    #[test]
    fn filter_secrets_and_names() {
        let mut all = BTreeMap::new();
        all.insert("A".to_string(), "1".to_string());
        all.insert("B".to_string(), "2".to_string());
        all.insert("C".to_string(), "3".to_string());

        assert!(filter_secrets(&all, "A", "B").is_err());
        assert_eq!(filter_secrets(&all, "", "").unwrap(), all);

        let only = filter_secrets(&all, " A , C , ", "").unwrap();
        assert_eq!(only.len(), 2);
        assert_eq!(only["A"], "1");
        assert_eq!(only["C"], "3");

        let except = filter_secrets(&all, "", "B").unwrap();
        assert_eq!(except.len(), 2);
        assert!(!except.contains_key("B"));

        assert_eq!(
            filter_secrets(&all, "MISSING", ""),
            Err(EnvError::SecretNotFound("MISSING".to_string()))
        );

        let names = vec!["A".to_string(), "B".to_string(), "C".to_string()];
        assert!(filter_names(&names, "A", "B").is_err());
        assert_eq!(filter_names(&names, "C, A", "").unwrap(), vec!["C", "A"]);
        assert_eq!(filter_names(&names, "", "B").unwrap(), vec!["A", "C"]);
        assert_eq!(
            filter_names(&names, "MISSING", ""),
            Err(EnvError::SecretNotFound("MISSING".to_string()))
        );
    }

    #[test]
    fn parse_comma_separated_trims_and_skips_empty() {
        assert!(parse_comma_separated("").is_empty());
        assert_eq!(parse_comma_separated(" a , , b,c "), vec!["a", "b", "c"]);
    }
}
