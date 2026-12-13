use std::collections::BTreeMap;

use nokey_core::policy::{ProxyPolicy, ProxyRule, validate_proxy_rules};
use nokey_core::sensitive::Zeroizing;
use nokey_proxy::resolve_template;
use proptest::prelude::*;

fn check_template_matches_policy(header: &str) -> Result<(), TestCaseError> {
    let mut pp = ProxyPolicy {
        rules: vec![ProxyRule {
            hosts: vec!["example.com".to_string()],
            headers: BTreeMap::from([("X".to_string(), header.to_string())]),
            ..Default::default()
        }],
        ..Default::default()
    };

    let names = match validate_proxy_rules(&mut pp) {
        Ok(()) => pp.rules[0].secrets.clone(),
        Err(_) => Vec::new(),
    };

    let secrets: BTreeMap<String, Zeroizing<String>> = names
        .iter()
        .map(|n| (n.clone(), Zeroizing::new("v".to_string())))
        .collect();

    prop_assert!(
        resolve_template(header, &secrets).is_ok(),
        "resolve_template needed a secret policy did not extract from {:?} (policy saw {:?})",
        header,
        names
    );

    // Every extracted name must actually be looked up by resolve_template.
    for name in &names {
        let mut without = secrets.clone();
        without.remove(name);
        prop_assert!(
            resolve_template(header, &without).is_err(),
            "policy extracted {:?} from {:?} but resolve_template never used it",
            name,
            header
        );
    }

    Ok(())
}

#[test]
fn resolve_template_matches_policy_seeds() {
    let seeds = [
        "Bearer $API_TOKEN",
        "$A$B $_c1 $$D $$$E",
        "$ $1 $- trailing $",
        "price: $$5 for $ITEM_9x",
        "$été $Z\x00$Y",
    ];
    for seed in seeds {
        check_template_matches_policy(seed).unwrap();
    }
}

fn dollar_heavy_string() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just("$".to_string()),
        Just("$$".to_string()),
        Just("$$$".to_string()),
        Just("_".to_string()),
        Just("0".to_string()),
        Just("-".to_string()),
        Just(" ".to_string()),
        Just("\x00".to_string()),
        Just("é".to_string()),
        "[A-Za-z_][A-Za-z0-9_]{0,6}",
        any::<String>(),
    ];
    prop::collection::vec(token, 0..10).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn proptest_resolve_template_matches_policy(header in dollar_heavy_string()) {
        check_template_matches_policy(&header)?;
    }
}
