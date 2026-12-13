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

/// Replaces `$SECRET_NAME` references in the rule's header values with actual
/// secret values. `$$` is treated as a literal `$`.
///
/// Returns an error if a referenced secret is not present in `secrets`.
pub fn resolve_headers(
    rule: &ProxyRule,
    secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<BTreeMap<String, Zeroizing<String>>, ProxyError> {
    let mut resolved = BTreeMap::new();
    for (name, tmpl) in &rule.headers {
        let val = resolve_template(tmpl, secrets)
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
