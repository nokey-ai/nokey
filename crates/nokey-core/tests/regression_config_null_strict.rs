use nokey_core::config::{self, Config};
use tempfile::TempDir;

#[test]
fn null_scalar_fields_preserve_defaults_matching_go() {
    // Go `yaml.v3` leaves default values intact when YAML scalar fields are `null`.
    // `serde_yaml_ng` must not turn `service_name: null` into `"null"` or fail on `null` ints.
    let cfg =
        config::parse(b"service_name: null\naudit:\n  max_entries: null\n  retention_days: null\n")
            .expect("null scalar fields should parse cleanly matching Go yaml.v3");
    assert_eq!(cfg.service_name, "nokey");
    assert_eq!(cfg.audit.max_entries, 1000);
    assert_eq!(cfg.audit.retention_days, 90);

    let strict_cfg = config::parse_strict(
        b"service_name: null\naudit:\n  max_entries: null\n  retention_days: null\n",
    )
    .expect("strict parser should also preserve defaults on null scalar fields");
    assert_eq!(strict_cfg.service_name, "nokey");
    assert_eq!(strict_cfg.audit.max_entries, 1000);
    assert_eq!(strict_cfg.audit.retention_days, 90);
}

#[test]
fn load_strict_empty_and_null_document_match_go() {
    // Go `yaml.NewDecoder.Decode` returns EOF on empty/whitespace-only files,
    // and returns defaults on an explicit YAML `null` / `~` document.
    for empty in ["", "   \n# comment only\n"] {
        let dir = TempDir::new().unwrap();
        std::fs::write(config::config_path_in(dir.path()), empty).unwrap();
        assert!(
            config::load_strict_from_dir(dir.path()).is_err(),
            "load_strict should reject empty/comment-only config {empty:?} like Go yaml.NewDecoder"
        );
    }

    for null_doc in ["null\n", "~\n"] {
        let cfg = config::parse_strict(null_doc.as_bytes())
            .expect("strict parser should treat explicit YAML null document as Config::default()");
        assert_eq!(cfg, Config::default());
    }
}
