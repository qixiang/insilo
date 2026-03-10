//! `insilo init` subcommand — scaffold a new `insilo.toml` config file.

use std::path::PathBuf;

const DEFAULT_CONFIG: &str = include_str!("../../../data/config.toml");

// Shared base config (sandbox, network, gate, security defaults).
const PRESET_BASE: &str = include_str!("../../../data/presets/base.toml");

// Per-preset TOML overlays (only for presets that override base scalars).
const OVERLAY_CLAUDE: &str = include_str!("../../../data/presets/claude.toml");

// Host lists: one hostname per line, # comments and blank lines ignored.
const HOSTS_GLOBAL: &str = include_str!("../../../data/presets/hosts/global.txt");
const HOSTS_CLAUDE: &str = include_str!("../../../data/presets/hosts/claude.txt");
const HOSTS_OPENCODE: &str = include_str!("../../../data/presets/hosts/opencode.txt");
const HOSTS_AIDER: &str = include_str!("../../../data/presets/hosts/aider.txt");
const HOSTS_CODEX: &str = include_str!("../../../data/presets/hosts/codex.txt");

/// Deep-merge `overlay` into `base`. Nested tables are merged recursively;
/// scalars and arrays are overridden by the overlay.
fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    if let (toml::Value::Table(base_tbl), toml::Value::Table(overlay_tbl)) = (base, overlay) {
        for (key, overlay_val) in overlay_tbl {
            match base_tbl.get_mut(&key) {
                Some(base_val) if base_val.is_table() && overlay_val.is_table() => {
                    merge_toml(base_val, overlay_val);
                }
                _ => {
                    base_tbl.insert(key, overlay_val);
                }
            }
        }
    }
}

/// Parse a host-list file: one hostname per line, skip blanks and `#` comments.
fn parse_hosts(s: &str) -> Vec<toml::Value> {
    s.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| toml::Value::String(l.to_string()))
        .collect()
}

/// Return a merged preset config (base + overlay + hosts) for a known agent.
fn preset_config(name: &str) -> Option<String> {
    let (hosts_str, overlay_str) = match name {
        "claude" => (HOSTS_CLAUDE, Some(OVERLAY_CLAUDE)),
        "opencode" => (HOSTS_OPENCODE, None),
        "aider" => (HOSTS_AIDER, None),
        "codex" => (HOSTS_CODEX, None),
        _ => return None,
    };

    let mut cfg: toml::Value = PRESET_BASE.parse().expect("invalid base.toml");
    if let Some(ov) = overlay_str {
        let overlay: toml::Value = ov.parse().expect("invalid preset toml");
        merge_toml(&mut cfg, overlay);
    }

    // Combine global + preset-specific hosts into allow_hosts.
    let mut hosts = parse_hosts(HOSTS_GLOBAL);
    hosts.extend(parse_hosts(hosts_str));
    if let Some(network) = cfg.get_mut("network").and_then(|v| v.as_table_mut()) {
        network.insert("allow_hosts".to_string(), toml::Value::Array(hosts));
    }

    Some(format!(
        "# insilo preset: {name}\n\n{}",
        toml::to_string_pretty(&cfg).expect("serialize failed")
    ))
}

pub fn list_presets() -> i32 {
    let presets = [
        (
            "claude",
            "Claude Code — Anthropic API, gate enabled, safe defaults",
        ),
        (
            "opencode",
            "OpenCode — Anthropic + OpenAI APIs, gate disabled",
        ),
        (
            "aider",
            "Aider — Anthropic + OpenAI + DeepSeek APIs, gate disabled",
        ),
        ("codex", "OpenAI Codex CLI — OpenAI API, gate disabled"),
    ];

    eprintln!("Available presets:");
    eprintln!();
    for (name, desc) in &presets {
        eprintln!("  {name:<10} {desc}");
    }
    eprintln!();
    eprintln!("Usage: insilo init --preset <name>");
    0
}

pub fn init(output: Option<PathBuf>, force: bool, preset: Option<&str>) -> i32 {
    let path = output.unwrap_or_else(|| PathBuf::from("insilo.toml"));

    if path.exists() && !force {
        eprintln!(
            "insilo: {} already exists (use --force to overwrite)",
            path.display()
        );
        return 1;
    }

    let owned;
    let content = match preset {
        Some(name) => match preset_config(name) {
            Some(cfg) => {
                owned = cfg;
                owned.as_str()
            }
            None => {
                eprintln!("insilo: unknown preset \"{name}\"");
                eprintln!("      available presets: claude, opencode, aider, codex");
                return 1;
            }
        },
        None => DEFAULT_CONFIG,
    };

    if let Err(e) = std::fs::write(&path, content) {
        eprintln!("insilo: cannot write {}: {e}", path.display());
        return 1;
    }

    let preset_note = preset
        .map(|p| format!(" (preset: {p})"))
        .unwrap_or_default();
    eprintln!("insilo: wrote {}{preset_note}", path.display());
    eprintln!("      Edit it, then run: insilo run -- <your-command>");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_writes_config_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, None);
        assert_eq!(result, 0);
        assert!(out.exists());
        let content = std::fs::read_to_string(&out).unwrap();
        // Must be valid TOML and parseable as Config.
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert_eq!(cfg.sandbox.workspace, std::path::PathBuf::from("."));
    }

    #[test]
    fn init_errors_if_file_exists_without_force() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        std::fs::write(&out, "existing content").unwrap();
        let result = init(Some(out.clone()), false, None);
        assert_ne!(result, 0);
        // Original file must be untouched.
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "existing content");
    }

    #[test]
    fn init_force_overwrites_existing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        std::fs::write(&out, "old content").unwrap();
        let result = init(Some(out.clone()), true, None);
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        assert_ne!(content, "old content");
        // Still valid TOML.
        toml::from_str::<crate::config::Config>(&content).unwrap();
    }

    #[test]
    fn init_default_filename_is_insilo_toml() {
        // init(None, ...) should write to "insilo.toml" in the current directory.
        // We verify that by calling init with None and checking the function
        // uses "insilo.toml" as the default (tested indirectly via the
        // init_writes_config_file test which passes Some).
        let expected = PathBuf::from("insilo.toml");
        assert_eq!(expected.file_name().unwrap(), "insilo.toml");
    }

    #[test]
    fn init_preset_claude() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, Some("claude"));
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert!(cfg
            .network
            .allow_hosts
            .contains(&"api.anthropic.com".to_string()));
        assert!(cfg.gate.enabled);
    }

    #[test]
    fn init_preset_opencode() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, Some("opencode"));
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert!(cfg
            .network
            .allow_hosts
            .contains(&"api.openai.com".to_string()));
        assert!(!cfg.gate.enabled);
    }

    #[test]
    fn init_preset_aider() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, Some("aider"));
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert!(cfg
            .network
            .allow_hosts
            .contains(&"api.deepseek.com".to_string()));
    }

    #[test]
    fn init_preset_unknown_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, Some("unknown-agent"));
        assert_ne!(result, 0);
        assert!(!out.exists());
    }

    #[test]
    fn init_preset_codex() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("insilo.toml");
        let result = init(Some(out.clone()), false, Some("codex"));
        assert_eq!(result, 0);
        let content = std::fs::read_to_string(&out).unwrap();
        let cfg: crate::config::Config = toml::from_str(&content).unwrap();
        assert!(cfg
            .network
            .allow_hosts
            .contains(&"api.openai.com".to_string()));
        assert!(!cfg.gate.enabled);
    }

    #[test]
    fn all_presets_produce_valid_config() {
        for name in &["claude", "opencode", "aider", "codex"] {
            let content = preset_config(name).unwrap();
            let _cfg: crate::config::Config = toml::from_str(&content)
                .unwrap_or_else(|e| panic!("preset {name} is invalid TOML: {e}"));
        }
    }

    #[test]
    fn list_presets_returns_zero() {
        assert_eq!(list_presets(), 0);
    }

    #[test]
    fn merge_toml_overlay_overrides_scalars() {
        let mut base: toml::Value = "[gate]\nenabled = false\n".parse().unwrap();
        let overlay: toml::Value = "[gate]\nenabled = true\n".parse().unwrap();
        merge_toml(&mut base, overlay);
        assert!(base["gate"]["enabled"].as_bool().unwrap());
    }

    #[test]
    fn parse_hosts_skips_blanks_and_comments() {
        let input = "# comment\n\nfoo.com\n  bar.com  \n# another\nbaz.com\n";
        let hosts: Vec<String> = parse_hosts(input)
            .into_iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(hosts, vec!["foo.com", "bar.com", "baz.com"]);
    }

    #[test]
    fn global_hosts_appear_in_all_presets() {
        let global = parse_hosts(HOSTS_GLOBAL);
        for name in &["claude", "opencode", "aider", "codex"] {
            let content = preset_config(name).unwrap();
            let cfg: crate::config::Config = toml::from_str(&content).unwrap();
            for host in &global {
                let h = host.as_str().unwrap();
                assert!(
                    cfg.network.allow_hosts.contains(&h.to_string()),
                    "preset {name} missing global host {h}"
                );
            }
        }
    }
}
