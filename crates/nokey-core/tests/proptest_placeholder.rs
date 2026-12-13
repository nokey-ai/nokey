use std::collections::{BTreeMap, HashSet};

use proptest::prelude::*;

use nokey_core::placeholder::{contains_placeholder, extract, resolve};

fn arg_strategy() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("${{NOKEY:API_TOKEN}}".to_string()),
        Just("${{NOKEY:a.b-c_d}}".to_string()),
        Just("${{NOKEY:}}".to_string()),
        Just("${{nokey:lower}}".to_string()),
        Just("${{NOKEY:SINGLE}".to_string()),
        Just("$${{NOKEY:X}}}".to_string()),
        "[A-Za-z0-9_.\\-]{1,12}".prop_map(|name| format!("${{{{NOKEY:{name}}}}}")),
        ".{0,20}",
    ];
    prop::collection::vec(token, 0..=4).prop_map(|parts| parts.join(""))
}

proptest! {
    #[test]
    fn fuzz_extract_and_resolve_invariants(
        arg0 in arg_strategy(),
        arg1 in arg_strategy(),
        arg2 in arg_strategy(),
        secret_val in ".*",
    ) {
        let args = vec![arg0.clone(), arg1.clone(), arg2.clone()];
        let names = extract(&args);

        // Strictly sorted and unique
        for pair in names.windows(2) {
            prop_assert!(pair[0] < pair[1], "not strictly sorted: {:?}", names);
        }
        let uniq: HashSet<&String> = names.iter().collect();
        prop_assert_eq!(uniq.len(), names.len());

        let joined = args.join("\x00");
        let mut secrets = BTreeMap::new();
        for name in &names {
            prop_assert!(!name.is_empty());
            let needle = format!("${{{{NOKEY:{name}}}}}");
            prop_assert!(joined.contains(&needle), "missing {} in {:?}", needle, joined);
            secrets.insert(name.clone(), secret_val.clone());
        }

        let any_contains = contains_placeholder(&arg0)
            || contains_placeholder(&arg1)
            || contains_placeholder(&arg2);
        prop_assert_eq!(any_contains, !names.is_empty());

        let resolved = resolve(&args, &secrets);
        prop_assert!(resolved.is_ok(), "resolve failed when all extracted names provided: {:?}", resolved);
    }
}
