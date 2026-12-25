use proptest::prelude::*;

use nokey_core::policy::{Invocation, command_key, match_command, parse, parse_strict, path_match};

fn yaml_or_bytes_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..256),
        prop_oneof![
            Just(b"".to_vec()),
            Just(b"rules: []\n".to_vec()),
            Just(b"rules: {}\n".to_vec()),
            Just(b"unknown_key: 1\nrules: []\n".to_vec()),
            Just(b"rules:\n  - commands: [\"curl*\"]\n    secrets: [\"API_*\"]\n    approval: always\n".to_vec()),
            Just(b"approval: never\nrules:\n  - commands: [\"[\"]\n    secrets: [\"*\"]\n    token_required: true\n".to_vec()),
            Just(b"proxy:\n  rules:\n    - hosts: [\"*.example.com\"]\n      headers:\n        Authorization: \"Bearer $TOKEN $$\"\n".to_vec()),
            Just(b"a: &a [*a]\n".to_vec()),
        ],
    ]
}

fn glob_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("*".to_string()),
            Just("?".to_string()),
            Just("[".to_string()),
            Just("]".to_string()),
            Just("^".to_string()),
            Just("-".to_string()),
            Just("\\".to_string()),
            Just("/".to_string()),
            "[a-zA-Z0-9_./\\\\*?!\\[\\]^\\-]{0,8}",
        ],
        0..=4,
    )
    .prop_map(|parts| parts.join(""))
}

proptest! {
    #[test]
    fn fuzz_parse_and_parse_strict_invariants(data in yaml_or_bytes_strategy()) {
        let parse_res = parse(&data);
        let strict_res = parse_strict(&data);

        // parse_strict must never accept what parse rejects
        if strict_res.is_ok() {
            prop_assert!(parse_res.is_ok(), "parse_strict accepted what parse rejected");
        }

        if let Ok(pol) = parse_res {
            for rule in pol.proxy_rules() {
                prop_assert!(!rule.secrets.is_empty());
            }
            let secrets = vec!["API_KEY".to_string()];
            let _ = pol.check(&Invocation::new("curl", &[], ""), &secrets);
            let _ = pol.requires_approval(&Invocation::new("curl", &[], ""), &secrets);
            let _ = pol.requires_token(&Invocation::new("curl", &[], ""), &secrets);
        }
    }

    #[test]
    fn fuzz_path_match_and_command_key_never_panic(
        pattern in glob_strategy(),
        name in glob_strategy(),
    ) {
        let _ = path_match(&pattern, &name);
        let key = command_key(&name);
        let _ = match_command(&pattern, &key);
    }
}
