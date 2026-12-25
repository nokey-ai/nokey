use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tempfile::TempDir;

use nokey_core::policy::Invocation;
use nokey_core::{config, policy};

#[derive(Debug, Deserialize)]
struct Manifest {
    configs: Vec<ConfigCase>,
    policies: Vec<PolicyCase>,
}

#[derive(Debug, Deserialize)]
struct ConfigCase {
    file: String,
    load_ok: bool,
    load_strict_ok: bool,
    service_name: String,
    default_backend: Option<String>,
    max_entries: i64,
    retention_days: i64,
    dedicated: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PolicyCase {
    file: String,
    digest_sha256: String,
    load_ok: bool,
    load_strict_ok: bool,
    rule_count: usize,
    proxy_rule_count: usize,
}

fn compat_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/compat/config_policy")
}

fn read_fixture_lf(path: &Path) -> Vec<u8> {
    std::fs::read_to_string(path)
        .expect("read compat fixture")
        .replace("\r\n", "\n")
        .into_bytes()
}

#[test]
fn compat_configs_match_go_manifest() {
    let dir = compat_dir();
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");

    assert!(!manifest.configs.is_empty());

    for case in &manifest.configs {
        let yaml_bytes = read_fixture_lf(&dir.join(&case.file));
        let tmp = TempDir::new().unwrap();
        std::fs::write(config::config_path_in(tmp.path()), &yaml_bytes).unwrap();

        let load_res = config::load_from_dir(tmp.path());
        assert_eq!(
            load_res.is_ok(),
            case.load_ok,
            "config load mismatch for {}: {:?}",
            case.file,
            load_res
        );
        if let Ok(cfg) = load_res {
            assert_eq!(cfg.service_name, case.service_name, "{}", case.file);
            assert_eq!(cfg.audit.max_entries, case.max_entries, "{}", case.file);
            assert_eq!(
                cfg.audit.retention_days, case.retention_days,
                "{}",
                case.file
            );
            if let Some(ref backend) = case.default_backend {
                assert_eq!(&cfg.default_backend, backend, "{}", case.file);
            }
            if let Some(dedicated) = case.dedicated {
                assert_eq!(cfg.keyring.dedicated, Some(dedicated), "{}", case.file);
            }
        }

        let strict_res = config::load_strict_from_dir(tmp.path());
        assert_eq!(
            strict_res.is_ok(),
            case.load_strict_ok,
            "config load_strict mismatch for {}: {:?}",
            case.file,
            strict_res
        );

        if case.file == "config_unknown_field.yaml" {
            let err = strict_res.as_ref().unwrap_err().to_string();
            assert!(err.contains("unknown_top_level"), "err = {err}");
        } else if case.file == "config_oauth_removed.yaml" {
            let err = strict_res.as_ref().unwrap_err().to_string();
            assert!(err.contains("was removed in nokey v0.9.0"), "err = {err}");
        }
    }
}

#[test]
fn compat_policies_match_go_manifest() {
    let dir = compat_dir();
    let manifest_bytes = std::fs::read(dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");

    assert!(!manifest.policies.is_empty());

    for case in &manifest.policies {
        let yaml_bytes = read_fixture_lf(&dir.join(&case.file));
        let computed_digest = policy::digest(&yaml_bytes);
        assert_eq!(
            computed_digest, case.digest_sha256,
            "digest mismatch for {}",
            case.file
        );

        let tmp = TempDir::new().unwrap();
        std::fs::write(policy::path(tmp.path()), &yaml_bytes).unwrap();

        let load_res = policy::load(tmp.path());
        assert_eq!(
            load_res.is_ok(),
            case.load_ok,
            "policy load mismatch for {}: {:?}",
            case.file,
            load_res
        );
        if let Ok(Some(pol)) = load_res {
            assert_eq!(pol.rules.len(), case.rule_count, "{}", case.file);
            assert_eq!(
                pol.proxy_rules().len(),
                case.proxy_rule_count,
                "{}",
                case.file
            );
        }

        let strict_res = policy::load_strict(tmp.path());
        assert_eq!(
            strict_res.is_ok(),
            case.load_strict_ok,
            "policy load_strict mismatch for {}: {:?}",
            case.file,
            strict_res
        );

        if case.file == "policies_unknown_field.yaml" {
            let err = strict_res.unwrap_err().to_string();
            assert!(err.contains("unknown_rule_key"), "err = {err}");
        }

        // Verify load_approved enforces digest parity
        let wrong_digest_res = policy::load_approved(tmp.path(), "0000");
        assert!(matches!(
            wrong_digest_res,
            Err(policy::PolicyError::NotApproved { removed: false, .. })
        ));

        let approved_res = policy::load_approved(tmp.path(), &case.digest_sha256);
        assert_eq!(approved_res.is_ok(), case.load_ok, "{}", case.file);
    }

    // Verify specific extracted secrets on proxy fixtures
    let proxy_bytes = std::fs::read(dir.join("policies_proxy.yaml")).unwrap();
    let proxy_pol = policy::parse_strict(&proxy_bytes).unwrap();
    let rules = proxy_pol.proxy_rules();
    assert_eq!(rules[0].secrets, vec!["OPENAI_API_KEY"]);
    assert_eq!(rules[1].secrets, vec!["EXAMPLE_KEY"]);
    assert!(rules[1].matches_host("sub.example.com"));
    assert!(rules[1].allows_port(8443));
    assert!(!rules[1].allows_port(80));

    // Verify full policy rules evaluation
    let full_bytes = std::fs::read(dir.join("policies_full.yaml")).unwrap();
    let full_pol = policy::parse_strict(&full_bytes).unwrap();
    assert!(
        full_pol
            .check(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()])
            .is_ok()
    );
    assert!(!full_pol.requires_approval(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
    assert!(full_pol.requires_token(&Invocation::new("gh", &[], ""), &["GITHUB_TOKEN".into()]));
    #[cfg(unix)]
    {
        assert!(
            full_pol
                .check(
                    &Invocation::new("/usr/local/bin/aws", &[], ""),
                    &["AWS_SECRET_ACCESS_KEY".into()]
                )
                .is_ok()
        );
        assert!(full_pol.requires_approval(
            &Invocation::new("/usr/local/bin/aws", &[], ""),
            &["AWS_SECRET_ACCESS_KEY".into()]
        ));
    }

    let mut env_secrets = BTreeMap::new();
    env_secrets.insert("GITHUB_TOKEN".to_string(), "tok".to_string());
    assert_eq!(env_secrets.len(), 1);
}
