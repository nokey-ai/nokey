# Files

- [CLI command reference](cli-commands.md) - Every nokey CLI command in crates/nokey-cli, grouped by job, with its flags, aliases, and security gates (human-presence dialog, PIN, policy). Also covers the global --backend flag and NOKEY_BACKEND.
- [Configuration](configuration.md) - The config.yaml schema and defaults in nokey-core::config, the optional remote block, lenient versus strict loading and what a file that does not load does, which settings an edit can only tighten, the config directory on each OS, and which nokey state lives on disk versus in the OS keyring.
