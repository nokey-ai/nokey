//! Error, fail-closed and malformed-input paths of the policy, token, config and
//! backup modules that the compatibility suites do not reach.

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use tempfile::TempDir;

use nokey_core::policy::{
    self, ApprovalMode, Denial, Invocation, Policy, PolicyError, PolicyStore, ProxyPolicy,
    ProxyRule,
};
use nokey_core::token::{MintRequest, Reason, TokenStore};
use nokey_core::{backup, config};

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn write_policy(dir: &Path, yaml: &str) -> String {
    std::fs::write(policy::path(dir), yaml).unwrap();
    policy::digest(yaml.as_bytes())
}

// ---------------------------------------------------------------- policy

#[test]
fn denial_message_and_hint_name_the_command_and_secret() {
    let d = Denial {
        command: "curl".to_string(),
        secret: "API_KEY".to_string(),
        scoped: false,
    };
    assert_eq!(
        PolicyError::Denied(d.clone()).to_string(),
        "policy denied: command \"curl\" is not allowed to access secret \"API_KEY\""
    );
    let hint = d.hint("/etc/nokey/policies.yaml");
    // The hint goes to an agent, so it must not say how to widen access.
    assert_eq!(
        hint,
        "Only the user can change this, in /etc/nokey/policies.yaml. Tell them what was denied and why you need it; do not edit the file yourself."
    );
    assert!(
        d.hint("")
            .contains("policies.yaml in the nokey config directory.")
    );
}

#[test]
fn policy_check_denies_the_first_unmatched_secret() {
    let pol = policy::parse(b"rules:\n  - commands: [gh]\n    secrets: [GH_*]\n").unwrap();
    pol.check(&Invocation::new("gh", &[], ""), &strings(&["GH_TOKEN"]))
        .unwrap();
    pol.check(&Invocation::new("anything", &[], ""), &[])
        .unwrap();
    match pol.check(
        &Invocation::new("gh", &[], ""),
        &strings(&["GH_TOKEN", "AWS_KEY"]),
    ) {
        Err(PolicyError::Denied(d)) => {
            assert_eq!(d.command, "gh");
            assert_eq!(d.secret, "AWS_KEY");
        }
        other => panic!("expected denial, got {other:?}"),
    }
    assert!(!pol.requires_token(&Invocation::new("gh", &[], ""), &[]));
    assert!(!pol.requires_approval(&Invocation::new("gh", &[], ""), &[]));
}

#[test]
fn unapproved_and_removed_policies_fail_closed() {
    let dir = TempDir::new().unwrap();
    let p = policy::path(dir.path());

    let err = policy::load_approved(dir.path(), "deadbeef").unwrap_err();
    assert!(
        matches!(&err, PolicyError::NotApproved { path, removed: true } if *path == p),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .contains("was removed after it was approved; restore it"),
        "{err}"
    );
    assert!(policy::load_approved(dir.path(), "").unwrap().is_none());

    let digest = write_policy(dir.path(), "rules:\n  - commands: [gh]\n    secrets: [K]\n");
    let err = policy::load_approved(dir.path(), "").unwrap_err();
    assert!(
        matches!(err, PolicyError::NotApproved { removed: false, .. }),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .contains("has not been approved in its current form"),
        "{err}"
    );
    let pol = policy::load_approved(dir.path(), &digest).unwrap().unwrap();
    assert_eq!(pol.rules[0].commands, ["gh"]);
}

#[test]
fn policy_path_that_is_a_directory_is_an_io_error() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(policy::path(dir.path())).unwrap();
    for res in [
        policy::load(dir.path()),
        policy::load_approved(dir.path(), "x"),
        policy::load_strict(dir.path()),
    ] {
        let err = res.unwrap_err();
        assert!(matches!(err, PolicyError::Io(_)), "{err:?}");
        assert!(err.to_string().starts_with("failed to read policy file: "));
    }
}

#[test]
fn approval_mode_parses_serializes_and_rejects_unknown_values() {
    assert_eq!(ApprovalMode::Unset.as_str(), "");
    assert_eq!(ApprovalMode::Always.to_string(), "always");
    assert_eq!(ApprovalMode::Never.to_string(), "never");

    let pol = policy::parse(
        b"approval: never\nrules:\n  - commands: [gh]\n    secrets: [K]\n    approval: always\n  - commands: [git]\n    secrets: [K]\n    approval: ''\n  - commands: [ls]\n    secrets: [K]\n    approval: null\n",
    )
    .unwrap();
    assert_eq!(pol.approval, ApprovalMode::Never);
    let modes: Vec<ApprovalMode> = pol.rules.iter().map(|r| r.approval).collect();
    assert_eq!(
        modes,
        [
            ApprovalMode::Always,
            ApprovalMode::Unset,
            ApprovalMode::Unset
        ]
    );

    let yaml = serde_yaml_ng::to_string(&pol).unwrap();
    assert!(yaml.contains("approval: never"), "{yaml}");
    assert!(yaml.contains("approval: always"), "{yaml}");
    let back = policy::parse(yaml.as_bytes()).unwrap();
    assert_eq!(back, pol);

    let err = policy::parse(b"approval: sometimes\n").unwrap_err();
    assert!(
        matches!(&err, PolicyError::Parse(m) if m.contains("invalid approval mode \"sometimes\""))
    );
}

#[test]
fn invalid_utf8_policy_is_a_parse_error() {
    for res in [
        policy::parse(b"\xff\xfe"),
        policy::parse_strict(b"\xff\xfe"),
    ] {
        let err = res.unwrap_err();
        assert!(
            matches!(&err, PolicyError::Parse(m) if m.starts_with("invalid UTF-8")),
            "{err:?}"
        );
    }
}

#[test]
fn rule_and_proxy_validation_errors() {
    let cases: &[(&str, &str)] = &[
        (
            "rules:\n  - secrets: [K]\n",
            "policy rule 0: commands must not be empty",
        ),
        (
            "rules:\n  - commands: [gh]\n    secrets: [K]\n  - commands: [gh]\n",
            "policy rule 1: secrets must not be empty",
        ),
        (
            "proxy:\n  approval: always\n",
            "proxy global: approval: always",
        ),
        (
            "proxy:\n  rules:\n    - headers: {A: $K}\n",
            "proxy rule 0: hosts must not be empty",
        ),
        (
            "proxy:\n  rules:\n    - hosts: [h]\n",
            "proxy rule 0: headers must not be empty",
        ),
        (
            "proxy:\n  rules:\n    - hosts: [h]\n      headers: {A: $K}\n      approval: always\n",
            "proxy rule 0: approval: always is not supported",
        ),
        (
            "proxy:\n  rules:\n    - hosts: [h]\n      headers: {A: $K}\n      ports: [0]\n",
            "proxy rule 0: port 0 is out of range (1-65535)",
        ),
        (
            "proxy:\n  rules:\n    - hosts: [h]\n      headers: {A: $K}\n      ports: [65536]\n",
            "proxy rule 0: port 65536 is out of range",
        ),
        (
            "proxy:\n  rules:\n    - hosts: [h]\n      headers: {A: 'cost $$5'}\n",
            "proxy rule 0: headers must reference at least one secret",
        ),
    ];
    for (yaml, want) in cases {
        for res in [
            policy::parse(yaml.as_bytes()),
            policy::parse_strict(yaml.as_bytes()),
        ] {
            let err = res.unwrap_err();
            assert!(
                matches!(&err, PolicyError::Validation(m) if m.contains(want)),
                "{yaml:?}: want {want:?}, got {err:?}"
            );
        }
    }
}

#[test]
fn proxy_rules_collect_unique_secret_refs_and_default_to_443() {
    let mut pp = ProxyPolicy {
        approval: ApprovalMode::Never,
        rules: vec![ProxyRule {
            hosts: strings(&["api.example.com"]),
            headers: [
                ("Authorization".to_string(), "Bearer $TOKEN".to_string()),
                ("X-Both".to_string(), "$TOKEN:$OTHER $$LITERAL".to_string()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        }],
    };
    policy::validate_proxy_rules(&mut pp).unwrap();
    let rule = &pp.rules[0];
    assert_eq!(rule.secrets, ["TOKEN", "OTHER"]);
    assert!(rule.allows_port(443));
    assert!(!rule.allows_port(8443));

    let ported = ProxyRule {
        ports: vec![8443],
        ..rule.clone()
    };
    assert!(ported.allows_port(8443));
    assert!(!ported.allows_port(443));

    let pol = Policy::default();
    assert!(pol.proxy_rules().is_empty());
}

#[test]
fn path_match_handles_multibyte_characters() {
    assert!(policy::path_match("[€]", "€").unwrap());
    assert!(!policy::path_match("[€]", "$").unwrap());
    assert!(policy::path_match("?", "😀").unwrap());
    assert!(policy::path_match("a[à-ä]z", "aäz").unwrap());
    assert!(policy::path_match("*😀", "x😀").unwrap());
}

#[test]
fn policy_store_starts_empty_when_unapproved_and_fails_on_digest_errors() {
    let dir = TempDir::new().unwrap();
    write_policy(dir.path(), "rules:\n  - commands: [gh]\n    secrets: [K]\n");

    let store = PolicyStore::new(dir.path(), || Ok::<_, String>("wrong".to_string())).unwrap();
    assert!(store.get().is_none());
    // Still unapproved and unchanged: no repeated error, still no policy.
    assert!(store.maybe_reload().is_ok());
    assert!(store.current().is_none());

    let err = match PolicyStore::new(dir.path(), || Err::<String, _>("keychain locked")) {
        Ok(_) => panic!("digest read error must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(&err, PolicyError::ApprovedDigest(m) if m == "keychain locked"),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "failed to read the approved policy digest: keychain locked"
    );
}

#[test]
fn policy_store_skips_reload_when_nothing_changed() {
    let dir = TempDir::new().unwrap();
    let digest = write_policy(dir.path(), "rules:\n  - commands: [gh]\n    secrets: [K]\n");
    let store = PolicyStore::new(dir.path(), move || Ok::<_, String>(digest.clone())).unwrap();
    let first = store.current().unwrap();
    let second = store.current().unwrap();
    assert!(
        std::sync::Arc::ptr_eq(&first, &second),
        "policy was reloaded"
    );
    store.maybe_reload().unwrap();
}

#[cfg(unix)]
#[test]
fn policy_store_reports_stat_errors() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("cfg");
    std::fs::create_dir(&cfg).unwrap();
    let store = PolicyStore::new(&cfg, || Ok::<_, String>(String::new())).unwrap();
    assert!(store.current().is_none());

    // The config dir turns into a file: stat fails with something other than NotFound.
    std::fs::remove_dir(&cfg).unwrap();
    std::fs::write(&cfg, b"x").unwrap();
    let err = store.maybe_reload().unwrap_err();
    assert!(matches!(err, PolicyError::Io(_)), "{err:?}");
    assert!(store.current().is_none());

    let err = match PolicyStore::new(&cfg, || Ok::<_, String>(String::new())) {
        Ok(_) => panic!("unreadable policy path must fail"),
        Err(e) => e,
    };
    assert!(matches!(err, PolicyError::Io(_)), "{err:?}");
}

#[test]
fn trailing_escape_in_a_class_is_a_bad_pattern() {
    assert!(policy::path_match("[\\", "a").is_err());
    assert!(policy::path_match("[a-\\", "a").is_err());
    assert!(!policy::match_command("[\\", "a"));
}

// ---------------------------------------------------------------- token

#[test]
fn unlimited_token_is_not_consumed() {
    let store = TokenStore::new();
    let tok = store
        .mint(MintRequest {
            secrets: strings(&["K"]),
            ttl_seconds: 60,
            max_uses: 0,
            minted_for: "gh".to_string(),
        })
        .unwrap();
    for _ in 0..3 {
        assert!(store.use_for(&tok.id, "gh", &strings(&["K"])).valid);
    }
    assert_eq!(store.list()[0].uses_left, 0);
}

#[test]
fn reason_strings_are_stable() {
    let all = [
        (Reason::Ok, "ok"),
        (Reason::Expired, "expired"),
        (Reason::Exhausted, "exhausted"),
        (Reason::NotFound, "not_found"),
        (Reason::WrongSecret, "wrong_secret"),
        (Reason::WrongCommand, "wrong_command"),
    ];
    for (reason, s) in all {
        assert_eq!(reason.as_str(), s);
        assert_eq!(reason.to_string(), s);
    }
}

#[test]
fn revoked_token_is_not_found() {
    let store = TokenStore::default();
    let tok = store
        .mint(MintRequest {
            secrets: strings(&["K"]),
            ttl_seconds: 60,
            max_uses: 0,
            minted_for: String::new(),
        })
        .unwrap();
    assert!(store.validate(&tok.id, &strings(&["K"])).valid);
    assert!(store.revoke(&tok.id));
    assert!(!store.revoke(&tok.id));
    let res = store.use_for(&tok.id, "gh", &strings(&["K"]));
    assert!(!res.valid);
    assert_eq!(res.reason, Reason::NotFound);
    assert!(store.list().is_empty());
}

#[test]
fn single_use_token_is_gone_after_one_use() {
    let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let store = TokenStore::with_clock(move || now);
    let tok = store
        .mint(MintRequest {
            secrets: strings(&["K"]),
            ttl_seconds: 60,
            max_uses: 1,
            minted_for: "gh".to_string(),
        })
        .unwrap();
    assert_eq!(tok.expires_at, now + Duration::seconds(60));
    assert!(store.use_for(&tok.id, "gh", &strings(&["K"])).valid);
    let again = store.use_for(&tok.id, "gh", &strings(&["K"]));
    assert_eq!(again.reason, Reason::NotFound);
}

// ---------------------------------------------------------------- config

#[test]
fn config_dir_is_derived_from_the_home_directory() {
    // Only computes the path; nothing under it is read or created.
    let dir = config::config_dir().unwrap();
    #[cfg(not(windows))]
    assert!(dir.ends_with(".config/nokey"), "{}", dir.display());
    assert_eq!(config::config_path().unwrap(), dir.join("config.yaml"));
}

#[test]
fn config_path_that_is_a_directory_is_an_io_error() {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir(config::config_path_in(dir.path())).unwrap();
    for res in [
        config::load_from_dir(dir.path()),
        config::load_strict_from_dir(dir.path()),
    ] {
        let err = res.unwrap_err();
        assert!(matches!(err, config::ConfigError::Io(_)), "{err:?}");
        assert!(err.to_string().starts_with("failed to read config file: "));
    }
}

#[test]
fn strict_config_rejects_removed_and_unknown_auth_methods() {
    for method in ["oauth", "both"] {
        let yaml = format!("auth:\n  default_method: {method}\n");
        let err = config::parse_strict(yaml.as_bytes()).unwrap_err();
        assert!(
            matches!(&err, config::ConfigError::Validation(m) if m.contains("was removed in nokey v0.9.0")),
            "{method}: {err:?}"
        );
        // The lenient parser keeps loading so older configs still start.
        assert_eq!(
            config::parse(yaml.as_bytes()).unwrap().auth.default_method,
            method
        );
    }
    let err = config::parse_strict(b"auth:\n  default_method: totp\n").unwrap_err();
    assert!(
        matches!(&err, config::ConfigError::Validation(m) if m.contains("\"totp\" is invalid")),
        "{err:?}"
    );
    for ok in ["pin", "none"] {
        let yaml = format!("auth:\n  default_method: {ok}\n");
        assert_eq!(
            config::parse_strict(yaml.as_bytes())
                .unwrap()
                .auth
                .default_method,
            ok
        );
    }
    let err = config::parse_strict(b"# only a comment\n\n").unwrap_err();
    assert!(
        matches!(&err, config::ConfigError::Parse(m) if m == "EOF"),
        "{err:?}"
    );
    let err = config::parse_strict(b"\xff").unwrap_err();
    assert!(matches!(&err, config::ConfigError::Parse(m) if m.starts_with("invalid UTF-8")));
}

// ---------------------------------------------------------------- backup

#[test]
fn backup_read_and_write_report_io_failures() {
    let dir = TempDir::new().unwrap();
    let err = backup::read(&dir.path().join("missing.enc")).unwrap_err();
    assert!(
        matches!(
            err,
            backup::BackupError::Io {
                context: "read",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().starts_with("backup: read: "));

    let file = dir.path().join("plain-file");
    std::fs::write(&file, b"x").unwrap();
    let err = backup::write(&file.join("b.enc"), b"blob").unwrap_err();
    assert!(
        matches!(
            err,
            backup::BackupError::Io {
                context: "create dir",
                ..
            }
        ),
        "{err:?}"
    );

    let target = dir.path().join("occupied");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("inside"), b"x").unwrap();
    let err = backup::write(&target, b"blob").unwrap_err();
    assert!(
        matches!(
            err,
            backup::BackupError::Io {
                context: "rename",
                ..
            }
        ),
        "{err:?}"
    );
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".backup-"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
}

#[test]
fn backup_write_then_read_round_trips_bytes() {
    let dir = TempDir::new().unwrap();
    let path = backup::default_path(dir.path(), Utc::now());
    backup::write(&path, b"\x00\x01sealed").unwrap();
    assert_eq!(backup::read(&path).unwrap(), b"\x00\x01sealed");
}
