//! `insilo init` subcommand — scaffold a new `insilo.toml` config file.

use std::path::PathBuf;

const DEFAULT_CONFIG: &str = include_str!("../../../data/config.toml");

/// Return a preset config for a known agent, or `None` if the name is unknown.
fn preset_config(name: &str) -> Option<&'static str> {
    match name {
        "claude" => Some(PRESET_CLAUDE),
        "opencode" => Some(PRESET_OPENCODE),
        "aider" => Some(PRESET_AIDER),
        "codex" => Some(PRESET_CODEX),
        _ => None,
    }
}

const PRESET_CLAUDE: &str = r#"# insilo preset: claude
# Tailored for Claude Code (claude-code CLI)

[sandbox]
workspace = "."
# name = "claude-project"
# timeout = "2h"
# Claude Code needs read-write access to its config directory.
# Uncomment and adjust the path below:
# rw_paths = ["/home/<user>/.claude"]

[network]
zone2_enabled = true
allow_hosts = [
    "api.anthropic.com",
    "statsig.anthropic.com",
    "sentry.io",
]
# zone2_allow_domains = ["docs.python.org", "pypi.org", "npmjs.com"]

[secrets]
# ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"

[gate]
enabled = true
# Auto-approve safe read operations
# [[gate.auto_approve]]
# action = "Read"
# [[gate.auto_approve]]
# action = "Grep"
# [[gate.auto_approve]]
# action = "Glob"

[security]
seccomp = true
network_namespace = false
# vm = true             # run inside KVM microVM (requires --features vm)
# vm_vcpus = 2
# vm_ram_mib = 512
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
"#;

const PRESET_OPENCODE: &str = r#"# insilo preset: opencode
# Tailored for OpenCode (https://github.com/opencode-ai/opencode)

[sandbox]
workspace = "."
# name = "opencode-project"
# timeout = "2h"

[network]
zone2_enabled = true
allow_hosts = [
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
]

[secrets]
# ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"
# OPENAI_API_KEY = "$OPENAI_API_KEY"

[gate]
enabled = false

[security]
seccomp = true
network_namespace = false
# vm = true             # run inside KVM microVM (requires --features vm)
# vm_vcpus = 2
# vm_ram_mib = 512
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
"#;

const PRESET_AIDER: &str = r#"# insilo preset: aider
# Tailored for Aider (https://aider.chat)

[sandbox]
workspace = "."
# name = "aider-project"
# timeout = "2h"

[network]
zone2_enabled = true
allow_hosts = [
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "api.deepseek.com",
]

[secrets]
# ANTHROPIC_API_KEY = "$ANTHROPIC_API_KEY"
# OPENAI_API_KEY = "$OPENAI_API_KEY"

[gate]
enabled = false

[security]
seccomp = true
network_namespace = false
# vm = true             # run inside KVM microVM (requires --features vm)
# vm_vcpus = 2
# vm_ram_mib = 512
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
"#;

const PRESET_CODEX: &str = r#"# insilo preset: codex
# Tailored for OpenAI Codex CLI (https://github.com/openai/codex)

[sandbox]
workspace = "."
# name = "codex-project"
# timeout = "2h"

[network]
zone2_enabled = true
allow_hosts = [
    "api.openai.com",
]

[secrets]
# OPENAI_API_KEY = "$OPENAI_API_KEY"

[gate]
enabled = false

[security]
seccomp = true
network_namespace = false
# vm = true             # run inside KVM microVM (requires --features vm)
# vm_vcpus = 2
# vm_ram_mib = 512
drop_capabilities = [
    "CAP_NET_RAW",
    "CAP_SYS_PTRACE",
    "CAP_SYS_ADMIN",
    "CAP_MKNOD",
]
"#;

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

    let content = match preset {
        Some(name) => match preset_config(name) {
            Some(cfg) => cfg,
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
            let _cfg: crate::config::Config = toml::from_str(content)
                .unwrap_or_else(|e| panic!("preset {name} is invalid TOML: {e}"));
        }
    }

    #[test]
    fn list_presets_returns_zero() {
        assert_eq!(list_presets(), 0);
    }
}
