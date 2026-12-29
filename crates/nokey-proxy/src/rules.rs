use std::collections::{BTreeMap, HashSet};

use nokey_core::policy::ProxyRule;
use nokey_core::sensitive::Zeroizing;

use crate::error::ProxyError;

/// Returns the proxy rules that cover `host` on `port`: a matching host pattern
/// and `port` among the rule's `ports` (`443` when `ports` is empty).
#[must_use]
pub fn match_rules(host: &str, port: i32, rules: &[ProxyRule]) -> Vec<ProxyRule> {
    rules
        .iter()
        .filter(|rule| rule.matches_host(host) && rule.allows_port(port))
        .cloned()
        .collect()
}

/// Keeps the rules whose `methods` and `paths` cover the request.
///
/// `method` is `None` when the request asks the server to treat it as another
/// method, and `raw_path` is the path as sent, without the query string. A rule
/// that limits methods or paths does not cover a request whose method or path
/// the server could read differently from the proxy.
#[must_use]
pub fn scope_rules(rules: Vec<ProxyRule>, method: Option<&str>, raw_path: &str) -> Vec<ProxyRule> {
    let path = canonical_path(raw_path);
    rules
        .into_iter()
        .filter(|rule| {
            (rule.methods.is_empty() || method.is_some_and(|m| rule.allows_method(m)))
                && (rule.paths.is_empty() || path.as_deref().is_some_and(|p| rule.allows_path(p)))
        })
        .collect()
}

/// Returns the percent-decoded form of a request path, or `None` if servers
/// could disagree about which resource it names.
///
/// Refused: malformed or non-UTF-8 percent-encoding, an encoded `/` or `%`
/// (which a second decode would turn into something else), backslashes and
/// control characters, and empty, `.` or `..` segments, also when followed by
/// `;parameters`, which some servers strip before resolving the path.
#[must_use]
pub fn canonical_path(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let byte = if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) || matches!(byte, b'/' | b'%') {
                return None;
            }
            i += 3;
            byte
        } else {
            i += 1;
            bytes[i - 1]
        };
        if byte == b'\\' || byte.is_ascii_control() {
            return None;
        }
        decoded.push(byte);
    }
    let path = String::from_utf8(decoded).ok()?;

    let mut segments = path[1..].split('/').peekable();
    while let Some(segment) = segments.next() {
        let name = segment.split(';').next().unwrap_or(segment);
        let trailing_slash = segment.is_empty() && segments.peek().is_none();
        if matches!(name, "." | "..") || (name.is_empty() && !trailing_slash) {
            return None;
        }
    }
    Some(path)
}

/// Replaces `$SECRET_NAME` references in the rule's header values with actual
/// secret values. `$$` is treated as a literal `$`.
///
/// Returns an error if a referenced secret is not present in `secrets`.
pub fn resolve_headers(
    rule: &ProxyRule,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<BTreeMap<String, Zeroizing<String>>, ProxyError> {
    resolve_headers_with(rule, secrets, |_| {})
}

pub(crate) fn resolve_headers_with<'a>(
    rule: &ProxyRule,
    secrets: &'a BTreeMap<String, Zeroizing<String>>,
    mut on_secret: impl FnMut(&'a str),
) -> Result<BTreeMap<String, Zeroizing<String>>, ProxyError> {
    let mut resolved = BTreeMap::new();
    for (name, tmpl) in &rule.headers {
        let val = resolve_template_with(tmpl, secrets, &mut on_secret)
            .map_err(|e| ProxyError::Rules(format!("header {name:?}: {e}")))?;
        resolved.insert(name.clone(), val);
    }
    Ok(resolved)
}

/// Replaces `$SECRET_NAME` references in `tmpl` with secret values.
///
/// Matches Go's exact scanner:
/// - `$$` -> literal `$`
/// - `$<ident>` where `<ident>` matches `[A-Za-z_][A-Za-z0-9_]*` -> lookup in `secrets`
/// - bare `$` not followed by `[A-Za-z_]` -> kept literally
pub fn resolve_template(
    tmpl: &str,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<Zeroizing<String>, ProxyError> {
    resolve_template_with(tmpl, secrets, &mut |_| {})
}

fn resolve_template_with<'a>(
    tmpl: &str,
    secrets: &'a BTreeMap<String, Zeroizing<String>>,
    on_secret: &mut impl FnMut(&'a str),
) -> Result<Zeroizing<String>, ProxyError> {
    let bytes = tmpl.as_bytes();
    let mut out = Zeroizing::new(String::with_capacity(tmpl.len()));
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'$' {
            let ch = tmpl[i..]
                .chars()
                .next()
                .expect("valid UTF-8 at char boundary");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Check for $$
        if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            out.push('$');
            i += 2;
            continue;
        }
        // Extract secret name: [A-Za-z_][A-Za-z0-9_]*
        let mut j = i + 1;
        if j < bytes.len() && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
            j += 1;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let name = &tmpl[i + 1..j];
            let val = secrets
                .get(name)
                .ok_or_else(|| ProxyError::Rules(format!("secret {name:?} not found")))?;
            on_secret(val.as_str());
            out.push_str(val.as_str());
            i = j;
        } else {
            // Bare $ not followed by a valid identifier — keep as-is.
            out.push('$');
            i += 1;
        }
    }

    Ok(out)
}

/// Returns a deduplicated list of secret names referenced across `rules` in
/// first-seen order.
#[must_use]
pub fn collect_secret_names(rules: &[ProxyRule]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    for rule in rules {
        for name in &rule.secrets {
            if seen.insert(name.as_str()) {
                names.push(name.clone());
            }
        }
    }
    names
}

/// Returns the host patterns of `rules`, which are the hosts the proxy CA must
/// be able to sign for.
#[must_use]
pub fn rule_hosts(rules: &[ProxyRule]) -> Vec<String> {
    let mut hosts = Vec::new();
    for rule in rules {
        hosts.extend(rule.hosts.iter().cloned());
    }
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_secrets(pairs: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string())))
            .collect()
    }

    #[test]
    fn test_match_rules() {
        let rules = vec![
            ProxyRule {
                hosts: vec!["api.openai.com".into()],
                headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
                ..Default::default()
            },
            ProxyRule {
                hosts: vec!["*.example.com".into()],
                headers: BTreeMap::from([("x-api-key".into(), "$KEY".into())]),
                ..Default::default()
            },
            ProxyRule {
                hosts: vec!["api.github.com".into()],
                headers: BTreeMap::from([("Authorization".into(), "token $GH".into())]),
                ..Default::default()
            },
        ];

        for (host, want) in [
            ("api.openai.com", 1),
            ("api.example.com", 1),
            ("other.example.com", 1),
            ("example.com", 0),
            ("api.github.com", 1),
            ("unknown.other.com", 0),
        ] {
            assert_eq!(match_rules(host, 443, &rules).len(), want, "host={host}");
        }
    }

    #[test]
    fn test_match_rules_ports() {
        let rules = vec![
            ProxyRule {
                hosts: vec!["api.example.com".into()],
                headers: BTreeMap::from([("x".into(), "$K".into())]),
                ..Default::default()
            },
            ProxyRule {
                hosts: vec!["dev.example.com".into()],
                headers: BTreeMap::from([("x".into(), "$K".into())]),
                ports: vec![8443],
                ..Default::default()
            },
        ];

        for (host, port, want) in [
            ("api.example.com", 443, 1),
            ("api.example.com", 8443, 0),
            ("dev.example.com", 8443, 1),
            ("dev.example.com", 443, 0),
        ] {
            assert_eq!(match_rules(host, port, &rules).len(), want, "{host}:{port}");
        }
    }

    #[test]
    fn test_canonical_path() {
        for (raw, want) in [
            ("/", "/"),
            ("/v1/models", "/v1/models"),
            ("/v1/models/", "/v1/models/"),
            ("/v1/%6dodels", "/v1/models"),
            ("/v1/caf%C3%A9", "/v1/café"),
            ("/v1/a;v=1/b", "/v1/a;v=1/b"),
            ("/v1/.hidden/a..b", "/v1/.hidden/a..b"),
        ] {
            assert_eq!(canonical_path(raw).as_deref(), Some(want), "{raw}");
        }

        for raw in [
            "",
            "*",
            "v1/models",
            "/v1/models/../admin",
            "/v1/models/./x",
            "/v1/models/..",
            "/v1/models/%2e%2e/admin",
            "/v1/models/%2E%2e/admin",
            "/v1/models/.%2e/admin",
            "/v1/models/..%2fadmin",
            "/v1/models/..%2Fadmin",
            "/v1/models/%252e%252e/admin",
            "/v1/models/..;/admin",
            "/v1/models/..;x=1/admin",
            "/v1/models/;x/admin",
            "/v1/models\\..\\admin",
            "/v1/models/..%5cadmin",
            "//v1/models",
            "/v1//models",
            "/v1/models/%2f",
            "/v1/models/%00",
            "/v1/models/%0d%0a",
            "/v1/models/%zz",
            "/v1/models/%+f",
            "/v1/models/%4",
            "/v1/models/%",
            "/v1/models/%ff",
        ] {
            assert_eq!(canonical_path(raw), None, "{raw}");
        }
    }

    #[test]
    fn test_scope_rules() {
        let scoped = ProxyRule {
            methods: vec!["GET".into()],
            paths: vec!["/v1/models/**".into()],
            ..Default::default()
        };
        let covers = |method, path| !scope_rules(vec![scoped.clone()], method, path).is_empty();

        assert!(covers(Some("GET"), "/v1/models"));
        assert!(covers(Some("GET"), "/v1/models/gpt"));
        assert!(covers(Some("GET"), "/v1/%6dodels/gpt"));

        assert!(!covers(Some("POST"), "/v1/models"));
        assert!(!covers(Some("get"), "/v1/models"));
        assert!(!covers(None, "/v1/models"));
        for path in [
            "/v1/admin",
            "/V1/MODELS",
            "/v1/models/../admin",
            "/v1/models/%2e%2e/admin",
            "/v1/models/..%2fadmin",
            "/v1/models/..;/admin",
            "/v1/models//x",
            "//v1/models",
        ] {
            assert!(!covers(Some("GET"), path), "{path}");
        }

        // A rule with no limits covers every request, as it always has.
        let open = scope_rules(vec![ProxyRule::default()], None, "/a/../b//c%zz");
        assert_eq!(open.len(), 1);

        // Only the rules that cover the request are kept.
        let kept = scope_rules(
            vec![scoped.clone(), ProxyRule::default()],
            Some("POST"),
            "/v1/models",
        );
        assert_eq!(kept, vec![ProxyRule::default()]);
    }

    #[test]
    fn test_resolve_headers() {
        let secrets = make_secrets(&[("TOKEN", "sk-123"), ("API_KEY", "key-456")]);

        let rule1 = ProxyRule {
            headers: BTreeMap::from([("Authorization".into(), "Bearer $TOKEN".into())]),
            ..Default::default()
        };
        assert_eq!(
            resolve_headers(&rule1, &secrets).unwrap()["Authorization"].as_str(),
            "Bearer sk-123"
        );

        let rule2 = ProxyRule {
            headers: BTreeMap::from([("X-Auth".into(), "$TOKEN:$API_KEY".into())]),
            ..Default::default()
        };
        assert_eq!(
            resolve_headers(&rule2, &secrets).unwrap()["X-Auth"].as_str(),
            "sk-123:key-456"
        );

        let rule3 = ProxyRule {
            headers: BTreeMap::from([("X-Price".into(), "$$100".into())]),
            ..Default::default()
        };
        assert_eq!(
            resolve_headers(&rule3, &secrets).unwrap()["X-Price"].as_str(),
            "$100"
        );

        let rule4 = ProxyRule {
            headers: BTreeMap::from([("Accept".into(), "application/json".into())]),
            ..Default::default()
        };
        assert_eq!(
            resolve_headers(&rule4, &secrets).unwrap()["Accept"].as_str(),
            "application/json"
        );

        let rule5 = ProxyRule {
            headers: BTreeMap::from([("Authorization".into(), "Bearer $MISSING".into())]),
            ..Default::default()
        };
        assert!(resolve_headers(&rule5, &secrets).is_err());

        let rule6 = ProxyRule {
            headers: BTreeMap::from([("X-Val".into(), "$$$TOKEN".into())]),
            ..Default::default()
        };
        assert_eq!(
            resolve_headers(&rule6, &secrets).unwrap()["X-Val"].as_str(),
            "$sk-123"
        );
    }

    #[test]
    fn test_resolve_template_bare_dollar() {
        let secrets = make_secrets(&[("A", "val")]);
        for (input, want) in [
            ("price is $", "price is $"),
            ("cost $5", "cost $5"),
            ("$A and $", "val and $"),
            ("$été $A", "$été val"),
        ] {
            let got = resolve_template(input, &secrets).unwrap();
            assert_eq!(got.as_str(), want, "input={input}");
        }
    }

    #[test]
    fn test_collect_secret_names() {
        let rules = vec![
            ProxyRule {
                secrets: vec!["TOKEN".into(), "KEY".into()],
                ..Default::default()
            },
            ProxyRule {
                secrets: vec!["KEY".into(), "OTHER".into()],
                ..Default::default()
            },
        ];
        let names = collect_secret_names(&rules);
        assert_eq!(names, vec!["TOKEN", "KEY", "OTHER"]);
    }
}
