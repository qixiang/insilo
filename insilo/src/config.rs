use std::{collections::HashMap, path::PathBuf};

use serde::{Deserialize, Serialize};

const DEFAULT_CONFIG: &str = include_str!("../../data/config.toml");

fn default_true() -> bool {
    true
}

fn default_workspace() -> PathBuf {
    PathBuf::from(".")
}

fn default_drop_capabilities() -> Vec<String> {
    vec![
        "CAP_NET_RAW".to_string(),
        "CAP_SYS_PTRACE".to_string(),
        "CAP_SYS_ADMIN".to_string(),
        "CAP_MKNOD".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub sandbox: SandboxSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub secrets: HashMap<String, String>,
    #[serde(default)]
    pub security: SecuritySection,
    #[serde(default)]
    pub gate: GateSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSection {
    /// Directory the agent gets read-write access to.
    #[serde(default = "default_workspace")]
    pub workspace: PathBuf,
    /// Optional session name shown in banner and logs.
    /// CLI `--name` overrides this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Auto-terminate the sandbox after this duration (e.g. "30m", "2h", "90s").
    /// `None` (the default) means no timeout.  The CLI `--timeout` flag
    /// overrides this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    /// Additional directories the agent gets read-only access to.
    /// CLI `--read-only` appends to this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only_paths: Vec<PathBuf>,
    /// Additional directories the agent gets read-write access to.
    /// CLI `--write` appends to this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rw_paths: Vec<PathBuf>,
    /// Environment variables to inherit from the host.
    /// CLI `--inherit-env` appends to this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherit_env: Vec<String>,
    /// Extra environment variables to set in the sandbox (KEY = "VALUE").
    /// CLI `--env` appends to / overrides these.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
}

impl Default for SandboxSection {
    fn default() -> Self {
        Self {
            workspace: PathBuf::from("."),
            name: None,
            timeout: None,
            read_only_paths: Vec::new(),
            rw_paths: Vec::new(),
            inherit_env: Vec::new(),
            env: std::collections::BTreeMap::new(),
        }
    }
}

/// Path-level restriction for a Zone 1 host.
///
/// When `paths` is non-empty, only requests whose path begins with one of the
/// listed prefixes are forwarded.  Requests to the host on any other path are
/// blocked (403).  Hosts in `allow_hosts` with no `Zone1PathRule` allow all
/// paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Zone1PathRule {
    /// Zone 1 hostname this rule applies to (exact match, no wildcards).
    pub host: String,
    /// Allowed path prefixes (e.g. `"/v1/messages"`).  An empty list is
    /// treated as "all paths allowed" — same as having no rule for the host.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkSection {
    /// Allow Zone 2 (GET-only public web) traffic.
    #[serde(default = "default_true")]
    pub zone2_enabled: bool,
    /// Zone 1 hostnames (full access + secret injection).
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Explicitly blocked hostnames.  A host on this list is always classified
    /// as Zone 3 (blocked), even if it appears in `allow_hosts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_hosts: Vec<String>,
    /// Optional path-level restrictions for Zone 1 hosts.
    ///
    /// Each entry names a Zone 1 host and a list of allowed path prefixes.
    /// Requests to that host on any other path receive 403.  Hosts without an
    /// entry here allow all paths.
    #[serde(default)]
    pub zone1_path_rules: Vec<Zone1PathRule>,
    /// Zone 2 domain allowlist.  When non-empty, Zone 2 (public web) traffic
    /// is restricted to these hostnames (exact or subdomain match).  Any
    /// public host not on the list is blocked (treated as Zone 3).
    /// When empty (the default), any public hostname is allowed in Zone 2.
    #[serde(default)]
    pub zone2_allow_domains: Vec<String>,
    /// Maximum number of Zone 2 requests allowed per session.
    /// Requests beyond this limit receive 429 Too Many Requests.
    /// `None` (the default) imposes no limit.
    #[serde(default)]
    pub zone2_max_requests: Option<u64>,
    /// Maximum cumulative Zone 2 response bytes allowed per session.
    /// Once this threshold is exceeded, further Zone 2 requests receive 429.
    /// `None` (the default) imposes no limit.
    #[serde(default)]
    pub zone2_max_bytes: Option<u64>,
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            zone2_enabled: true,
            allow_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            zone1_path_rules: Vec::new(),
            zone2_allow_domains: Vec::new(),
            zone2_max_requests: None,
            zone2_max_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySection {
    #[serde(default = "default_true")]
    pub seccomp: bool,
    /// Seccomp profile: "denylist" (default), "allowlist", or "none".
    /// - denylist: block only known-dangerous syscalls, allow everything else.
    /// - allowlist: allow only explicitly listed syscalls, block everything else.
    /// - none: disable seccomp filtering entirely.
    #[serde(default)]
    pub seccomp_profile: Option<String>,
    /// Extra syscall names to allow (removes from denylist, adds to allowlist).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seccomp_allow: Vec<String>,
    /// Extra syscall names to deny (adds to denylist, removes from allowlist).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seccomp_deny: Vec<String>,
    /// Enable network namespace isolation.
    ///
    /// When `true`, the child is placed in a `CLONE_NEWUSER | CLONE_NEWNET`
    /// namespace.  A veth pair is created so the proxy and DNS filter are
    /// reachable, and nftables DNAT rules force *all* outbound traffic through
    /// them — even processes that ignore `HTTP_PROXY`.
    ///
    /// Requires `CAP_NET_ADMIN` in the host network namespace (or root).
    /// Set to `false` (the default) for proxy-only behaviour.
    #[serde(default)]
    pub network_namespace: bool,
    #[serde(default = "default_drop_capabilities")]
    pub drop_capabilities: Vec<String>,
    /// Enable libkrun microVM isolation.
    ///
    /// When `true`, the sandboxed command runs inside a hardware-virtualised
    /// microVM using KVM.  This provides stronger isolation than namespaces
    /// (separate kernel, separate address space).
    ///
    /// Requires `/dev/kvm` access and insilo compiled with `--features vm`.
    /// When both `vm` and `network_namespace` are set, the VMM process is
    /// additionally placed in a network namespace for defence-in-depth.
    #[serde(default)]
    pub vm: bool,
    /// Number of virtual CPUs for the microVM (1–16, default 2).
    #[serde(default = "default_vm_vcpus")]
    pub vm_vcpus: u32,
    /// RAM in MiB for the microVM (default 512).
    #[serde(default = "default_vm_ram_mib")]
    pub vm_ram_mib: u32,
}

fn default_vm_vcpus() -> u32 {
    2
}
fn default_vm_ram_mib() -> u32 {
    512
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            seccomp: true,
            seccomp_profile: None,
            seccomp_allow: Vec::new(),
            seccomp_deny: Vec::new(),
            network_namespace: false,
            drop_capabilities: vec![
                "CAP_NET_RAW".to_string(),
                "CAP_SYS_PTRACE".to_string(),
                "CAP_SYS_ADMIN".to_string(),
                "CAP_MKNOD".to_string(),
            ],
            vm: false,
            vm_vcpus: 2,
            vm_ram_mib: 512,
        }
    }
}

/// A single auto-approve rule.  Requests whose `action` matches exactly (and
/// whose `details` contains `pattern`, if set) are approved automatically
/// without human review.  They are still written to the audit log with
/// `"auto": true` so they remain visible.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateAutoApproveRule {
    /// Exact action name to match (e.g. `"read_file"`).
    pub action: String,
    /// Optional substring that must appear somewhere in the details string.
    /// When absent, any details string is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct GateSection {
    /// When true, `insilo run` writes a `.mcp.json` in the workspace so Claude Code
    /// automatically loads `insilo-gate` as an MCP server.  The gate prompts the
    /// operator to approve or deny every tool call the agent makes.
    #[serde(default)]
    pub enabled: bool,
    /// Automatically deny requests that have been waiting longer than this many
    /// seconds.  `None` (the default) waits indefinitely.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Rules for auto-approving requests without human input.  Each rule
    /// specifies an `action` (exact match) and an optional `pattern`
    /// (substring match on details).  Matched requests are logged with
    /// `"auto": true` and immediately approved.
    #[serde(default)]
    pub auto_approve: Vec<GateAutoApproveRule>,
    /// Maximum number of gate calls allowed per minute across the whole session.
    /// Calls that exceed this rate are denied immediately (logged with
    /// `"rate_limited": true`) without queuing for human review.
    /// Auto-approved calls do not count toward this limit.
    /// `None` (the default) imposes no rate limit.
    #[serde(default)]
    pub max_calls_per_minute: Option<u32>,
    /// Rules for auto-denying requests without human input.  Each rule
    /// specifies an `action` (exact match) and an optional `pattern`
    /// (substring match on details).  Matched requests are logged with
    /// `"auto_deny": true` and immediately denied.
    ///
    /// Auto-deny is checked *after* auto-approve but *before* rate limiting,
    /// so a request that matches both an approve and a deny rule is approved.
    #[serde(default)]
    pub auto_deny: Vec<GateAutoApproveRule>,
    /// Explicit allowlist of MCP tool names the agent is permitted to use.
    ///
    /// When non-empty, any tool call whose action is **not** in this list is
    /// immediately denied with `"not_allowed": true` in the audit log —
    /// bypassing the TUI, auto-approve/deny rules, and rate limiting.
    /// When empty (the default) all tools are allowed through to the normal
    /// gate flow.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

/// Where a config was loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigSource {
    /// Explicit path given via `--config`.
    Explicit(PathBuf),
    /// Found by walking up from the current directory.
    Discovered(PathBuf),
    /// No file found — using built-in defaults.
    Defaults,
}

impl std::fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Explicit(p) => write!(f, "{}", p.display()),
            Self::Discovered(p) => write!(f, "{}", p.display()),
            Self::Defaults => write!(f, "(built-in defaults)"),
        }
    }
}

/// Walk up from the current directory looking for `insilo.toml`.
///
/// Checks `INSILO_CONFIG` env var first, then walks up directories.
/// Returns the first path found, or `None` if no config file exists
/// in any ancestor directory.
pub fn find_config() -> Option<PathBuf> {
    // Check INSILO_CONFIG env var first.
    if let Ok(env_path) = std::env::var("INSILO_CONFIG") {
        let p = PathBuf::from(&env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let mut dir = std::env::current_dir().ok()?;
    loop {
        let candidate = dir.join("insilo.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

/// Return the global config path: `~/.config/insilo/config.toml`.
///
/// Checks `INSILO_GLOBAL_CONFIG` env var first, then the XDG-standard path.
/// Returns `None` if the file does not exist.
pub fn find_global_config() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("INSILO_GLOBAL_CONFIG") {
        let p = PathBuf::from(&env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    let config_dir = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
            PathBuf::from(home).join(".config")
        });
    let path = config_dir.join("insilo").join("config.toml");
    if path.is_file() {
        Some(path)
    } else {
        None
    }
}

/// Deep-merge two TOML tables.  `overlay` keys override `base` keys.
/// Both tables must be `toml::Value::Table`.
fn merge_toml_tables(base: &mut toml::Value, overlay: toml::Value) {
    if let (toml::Value::Table(base_tbl), toml::Value::Table(overlay_tbl)) =
        (base, overlay)
    {
        for (key, overlay_val) in overlay_tbl {
            match base_tbl.get_mut(&key) {
                Some(base_val) if base_val.is_table() && overlay_val.is_table() => {
                    // Recurse into nested tables (e.g. [sandbox], [network]).
                    merge_toml_tables(base_val, overlay_val);
                }
                _ => {
                    // Scalar, array, or new key — overlay wins.
                    base_tbl.insert(key, overlay_val);
                }
            }
        }
    }
}

/// Resolve a workspace path for log/clean/proxy/gate commands.
///
/// When the user passes `--workspace .` (the default), this function
/// tries to auto-discover `insilo.toml` and use its `sandbox.workspace`.
/// If the user passed an explicit non-`.` workspace or no config is
/// found, the original path is returned unchanged.
pub fn resolve_workspace(ws: &std::path::Path) -> PathBuf {
    // Only auto-resolve when the user hasn't specified a custom workspace.
    if ws != std::path::Path::new(".") {
        return ws.to_path_buf();
    }
    if let Some(config_path) = find_config() {
        if let Ok(cfg) = Config::load(Some(&config_path)) {
            if cfg.sandbox.workspace != std::path::Path::new(".") {
                return cfg.sandbox.workspace;
            }
        }
    }
    ws.to_path_buf()
}

impl Config {
    /// Load config from a file, falling back to built-in defaults.
    pub fn load(path: Option<&PathBuf>) -> anyhow::Result<Self> {
        Self::load_with_source(path).map(|(cfg, _, _)| cfg)
    }

    /// Load config and report where it came from.
    ///
    /// Returns `(config, project_source, global_path)`.
    /// When a global config (`~/.config/insilo/config.toml`) exists, it is
    /// loaded first and the project config is merged on top: project keys
    /// override global keys, nested tables are deep-merged.
    pub fn load_with_source(
        path: Option<&PathBuf>,
    ) -> anyhow::Result<(Self, ConfigSource, Option<PathBuf>)> {
        // Load global config as a raw TOML table (if it exists).
        let (mut base, global_path) = match find_global_config() {
            Some(gp) => {
                let content = std::fs::read_to_string(&gp)
                    .map_err(|e| anyhow::anyhow!("cannot read global config {:?}: {e}", gp))?;
                let val: toml::Value = content
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid global config {:?}: {e}", gp))?;
                (val, Some(gp))
            }
            None => (toml::Value::Table(toml::map::Map::new()), None),
        };

        // Load project config as a raw TOML table.
        let (project_source, project_val) = match path {
            Some(p) => {
                let content = std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("cannot read config {:?}: {e}", p))?;
                let val: toml::Value = content
                    .parse()
                    .map_err(|e| anyhow::anyhow!("invalid config {:?}: {e}", p))?;
                (ConfigSource::Explicit(p.clone()), Some(val))
            }
            None => {
                if let Some(found) = find_config() {
                    let content = std::fs::read_to_string(&found)
                        .map_err(|e| anyhow::anyhow!("cannot read config {:?}: {e}", found))?;
                    let val: toml::Value = content
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid config {:?}: {e}", found))?;
                    (ConfigSource::Discovered(found), Some(val))
                } else if global_path.is_some() {
                    // No project config but global exists — use global only.
                    (ConfigSource::Defaults, None)
                } else {
                    return Ok((Self::default_config(), ConfigSource::Defaults, None));
                }
            }
        };

        // Merge: project on top of global.
        if let Some(pv) = project_val {
            merge_toml_tables(&mut base, pv);
        }

        let mut cfg: Config = base
            .try_into()
            .map_err(|e| anyhow::anyhow!("invalid merged config: {e}"))?;
        cfg.expand_tildes();
        Ok((cfg, project_source, global_path))
    }

    /// Parse the built-in default config (always succeeds).
    pub fn default_config() -> Self {
        toml::from_str(DEFAULT_CONFIG).expect("built-in config.toml is invalid")
    }

    /// Expand leading `~` in all path fields (`workspace`, `read_only_paths`,
    /// `rw_paths`) and `[sandbox.env]` values to the user's home directory.
    fn expand_tildes(&mut self) {
        self.sandbox.workspace = expand_tilde(&self.sandbox.workspace);
        for p in &mut self.sandbox.read_only_paths {
            *p = expand_tilde(p);
        }
        for p in &mut self.sandbox.rw_paths {
            *p = expand_tilde(p);
        }
        for val in self.sandbox.env.values_mut() {
            *val = expand_tilde_str(val);
        }
    }

    /// Return the config serialised back to TOML.
    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("Config serialisation failed")
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::default_config()
    }
}

/// Expand a leading `~` or `~/` in a path to the user's home directory.
///
/// Returns the path unchanged if it doesn't start with `~` or if `$HOME`
/// is not set.
fn expand_tilde(p: &std::path::Path) -> PathBuf {
    let s = p.to_string_lossy();
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    p.to_path_buf()
}

/// Expand leading `~` or `~/` in a string value (for env vars).
fn expand_tilde_str(s: &str) -> String {
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return home;
        }
    } else if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_parses() {
        let cfg = Config::default_config();
        assert_eq!(cfg.sandbox.workspace, PathBuf::from("."));
        assert!(cfg.network.zone2_enabled);
        assert!(cfg.network.allow_hosts.is_empty());
        assert!(cfg.security.seccomp);
        assert!(cfg
            .security
            .drop_capabilities
            .contains(&"CAP_NET_RAW".to_string()));
        assert!(!cfg.gate.enabled);
    }

    #[test]
    fn gate_section_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\n[gate]\nenabled = true\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert!(cfg.gate.enabled);
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert!(cfg2.gate.enabled);
    }

    #[test]
    fn gate_auto_approve_round_trips() {
        let toml_str = concat!(
            "[sandbox]\nworkspace = \".\"\n[gate]\nenabled = true\n",
            "[[gate.auto_approve]]\naction = \"read_file\"\n",
            "[[gate.auto_approve]]\naction = \"bash\"\npattern = \"ls\"\n",
        );
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.gate.auto_approve.len(), 2);
        assert_eq!(cfg.gate.auto_approve[0].action, "read_file");
        assert!(cfg.gate.auto_approve[0].pattern.is_none());
        assert_eq!(cfg.gate.auto_approve[1].action, "bash");
        assert_eq!(cfg.gate.auto_approve[1].pattern.as_deref(), Some("ls"));
        // Round-trip through TOML.
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.gate.auto_approve.len(), 2);
    }

    #[test]
    fn round_trip() {
        let cfg = Config::default_config();
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.workspace, cfg.sandbox.workspace);
        assert_eq!(cfg2.network.zone2_enabled, cfg.network.zone2_enabled);
    }

    #[test]
    fn unknown_field_rejected() {
        let bad = "[sandbox]\nworkspace = \".\"\nunknown_field = true\n";
        assert!(toml::from_str::<Config>(bad).is_err());
    }

    #[test]
    fn secret_keys_round_trip() {
        let toml_str =
            "[sandbox]\nworkspace = \".\"\n[secrets]\nANTHROPIC_API_KEY = \"sk-ant-test\"\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            cfg.secrets.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-ant-test")
        );
        // Secrets must survive a TOML round-trip.
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(
            cfg2.secrets.get("ANTHROPIC_API_KEY"),
            cfg.secrets.get("ANTHROPIC_API_KEY")
        );
    }

    #[test]
    fn zone2_allow_domains_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\n[network]\nzone2_enabled = true\nallow_hosts = []\nzone2_allow_domains = [\"pypi.org\", \"github.com\"]\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            cfg.network.zone2_allow_domains,
            vec!["pypi.org", "github.com"]
        );
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(
            cfg2.network.zone2_allow_domains,
            cfg.network.zone2_allow_domains
        );
    }

    #[test]
    fn sandbox_read_only_paths_round_trips() {
        let toml_str =
            "[sandbox]\nworkspace = \".\"\nread_only_paths = [\"/opt/docs\", \"/home/user/ref\"]\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            cfg.sandbox.read_only_paths,
            vec![PathBuf::from("/opt/docs"), PathBuf::from("/home/user/ref")]
        );
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.read_only_paths, cfg.sandbox.read_only_paths);
    }

    #[test]
    fn sandbox_rw_paths_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\nrw_paths = [\"/tmp/output\"]\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.sandbox.rw_paths, vec![PathBuf::from("/tmp/output")]);
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.rw_paths, cfg.sandbox.rw_paths);
    }

    #[test]
    fn sandbox_paths_default_to_empty() {
        let cfg = Config::default_config();
        assert!(cfg.sandbox.read_only_paths.is_empty());
        assert!(cfg.sandbox.rw_paths.is_empty());
    }

    #[test]
    fn zone2_allow_domains_defaults_to_empty() {
        let cfg = Config::default_config();
        assert!(cfg.network.zone2_allow_domains.is_empty());
    }

    #[test]
    fn workspace_path_preserved() {
        let toml_str = "[sandbox]\nworkspace = \"/tmp/myproject\"\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.sandbox.workspace, PathBuf::from("/tmp/myproject"));
    }

    #[test]
    fn zone1_path_rules_round_trips() {
        let toml_str = concat!(
            "[sandbox]\nworkspace = \".\"\n[network]\nzone2_enabled = true\nallow_hosts = [\"api.anthropic.com\"]\n",
            "[[network.zone1_path_rules]]\nhost = \"api.anthropic.com\"\npaths = [\"/v1/messages\", \"/v1/models\"]\n",
        );
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.network.zone1_path_rules.len(), 1);
        assert_eq!(cfg.network.zone1_path_rules[0].host, "api.anthropic.com");
        assert_eq!(
            cfg.network.zone1_path_rules[0].paths,
            vec!["/v1/messages", "/v1/models"]
        );
        // Round-trip.
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.network.zone1_path_rules.len(), 1);
        assert_eq!(
            cfg2.network.zone1_path_rules[0].paths,
            cfg.network.zone1_path_rules[0].paths
        );
    }

    #[test]
    fn zone1_path_rules_defaults_to_empty() {
        let cfg = Config::default_config();
        assert!(cfg.network.zone1_path_rules.is_empty());
    }

    #[test]
    fn sandbox_name_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\nname = \"my-project\"\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.sandbox.name.as_deref(), Some("my-project"));
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.name, cfg.sandbox.name);
    }

    #[test]
    fn sandbox_name_defaults_to_none() {
        let cfg = Config::default_config();
        assert!(cfg.sandbox.name.is_none());
    }

    #[test]
    fn sandbox_inherit_env_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\ninherit_env = [\"LANG\", \"TERM\"]\n";
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.sandbox.inherit_env, vec!["LANG", "TERM"]);
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.inherit_env, cfg.sandbox.inherit_env);
    }

    #[test]
    fn sandbox_inherit_env_defaults_to_empty() {
        let cfg = Config::default_config();
        assert!(cfg.sandbox.inherit_env.is_empty());
    }

    #[test]
    fn gate_auto_deny_round_trips() {
        let toml_str = concat!(
            "[sandbox]\nworkspace = \".\"\n[gate]\nenabled = true\n",
            "[[gate.auto_deny]]\naction = \"file_delete\"\n",
            "[[gate.auto_deny]]\naction = \"bash\"\npattern = \"rm -rf\"\n",
        );
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.gate.auto_deny.len(), 2);
        assert_eq!(cfg.gate.auto_deny[0].action, "file_delete");
        assert!(cfg.gate.auto_deny[0].pattern.is_none());
        assert_eq!(cfg.gate.auto_deny[1].action, "bash");
        assert_eq!(cfg.gate.auto_deny[1].pattern.as_deref(), Some("rm -rf"));
        // Round-trip through TOML.
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.gate.auto_deny.len(), 2);
    }

    #[test]
    fn minimal_config_parses() {
        // Only workspace — all other fields use defaults.
        let cfg: Config = toml::from_str("[sandbox]\nworkspace = \".\"\n").unwrap();
        assert!(cfg.network.zone2_enabled);
        assert!(cfg.network.allow_hosts.is_empty());
        assert!(cfg.security.seccomp);
        assert!(!cfg.security.network_namespace);
        assert_eq!(cfg.security.drop_capabilities.len(), 4);
        assert!(!cfg.gate.enabled);
    }

    #[test]
    fn partial_network_section_parses() {
        // [network] with only allow_hosts — zone2_enabled should default to true.
        let cfg: Config = toml::from_str(
            "[sandbox]\nworkspace = \".\"\n[network]\nallow_hosts = [\"api.example.com\"]\n",
        )
        .unwrap();
        assert!(cfg.network.zone2_enabled);
        assert_eq!(cfg.network.allow_hosts, vec!["api.example.com"]);
    }

    #[test]
    fn partial_security_section_parses() {
        // [security] with only seccomp — other fields should default.
        let cfg: Config =
            toml::from_str("[sandbox]\nworkspace = \".\"\n[security]\nseccomp = false\n").unwrap();
        assert!(!cfg.security.seccomp);
        assert!(!cfg.security.network_namespace);
        assert_eq!(cfg.security.drop_capabilities.len(), 4);
    }

    #[test]
    fn seccomp_profile_round_trips() {
        let toml_str = concat!(
            "[sandbox]\nworkspace = \".\"\n",
            "[security]\nseccomp = true\n",
            "seccomp_profile = \"allowlist\"\n",
            "seccomp_allow = [\"ptrace\", \"personality\"]\n",
            "seccomp_deny = [\"socket\"]\n",
        );
        let cfg: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.security.seccomp_profile.as_deref(), Some("allowlist"));
        assert_eq!(cfg.security.seccomp_allow, vec!["ptrace", "personality"]);
        assert_eq!(cfg.security.seccomp_deny, vec!["socket"]);
        let s = cfg.to_toml();
        let cfg2: Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.security.seccomp_profile, cfg.security.seccomp_profile);
        assert_eq!(cfg2.security.seccomp_allow, cfg.security.seccomp_allow);
        assert_eq!(cfg2.security.seccomp_deny, cfg.security.seccomp_deny);
    }

    #[test]
    fn seccomp_profile_defaults_to_none() {
        let cfg = Config::default_config();
        assert!(cfg.security.seccomp_profile.is_none());
        assert!(cfg.security.seccomp_allow.is_empty());
        assert!(cfg.security.seccomp_deny.is_empty());
    }

    #[test]
    fn empty_config_uses_all_defaults() {
        // Completely empty TOML — everything should use defaults.
        let cfg: Config = toml::from_str("").unwrap();
        assert_eq!(cfg.sandbox.workspace, PathBuf::from("."));
        assert!(cfg.network.zone2_enabled);
        assert!(cfg.security.seccomp);
    }

    #[test]
    fn load_with_source_explicit() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let (_, source, _) = Config::load_with_source(Some(&cfg_path)).unwrap();
        assert_eq!(source, ConfigSource::Explicit(cfg_path));
    }

    #[test]
    fn load_with_source_missing_explicit_errors() {
        let path = PathBuf::from("/nonexistent/insilo.toml");
        assert!(Config::load_with_source(Some(&path)).is_err());
    }

    #[test]
    fn config_source_display() {
        assert_eq!(ConfigSource::Defaults.to_string(), "(built-in defaults)");
        let p = PathBuf::from("/tmp/insilo.toml");
        assert!(ConfigSource::Explicit(p.clone())
            .to_string()
            .contains("/tmp/insilo.toml"));
        assert!(ConfigSource::Discovered(p)
            .to_string()
            .contains("/tmp/insilo.toml"));
    }

    /// Mutex to serialize tests that mutate global state (cwd, env vars).
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn find_config_from_subdir() {
        let _lock = ENV_MUTEX.lock().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("insilo.toml");
        std::fs::write(&cfg, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let subdir = tmp.path().join("a").join("b").join("c");
        std::fs::create_dir_all(&subdir).unwrap();

        // Clear INSILO_CONFIG to test directory walk only.
        let orig_env = std::env::var("INSILO_CONFIG").ok();
        std::env::remove_var("INSILO_CONFIG");

        let orig_cwd = std::env::current_dir().unwrap();
        std::env::set_current_dir(&subdir).unwrap();
        let found = find_config();
        std::env::set_current_dir(orig_cwd).unwrap();

        // Restore INSILO_CONFIG.
        if let Some(v) = orig_env {
            std::env::set_var("INSILO_CONFIG", v);
        }

        assert_eq!(found, Some(cfg));
    }

    #[test]
    fn find_config_via_env_var() {
        let _lock = ENV_MUTEX.lock().unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("custom.toml");
        std::fs::write(&cfg, "[sandbox]\nworkspace = \".\"\n").unwrap();

        let orig = std::env::var("INSILO_CONFIG").ok();
        std::env::set_var("INSILO_CONFIG", &cfg);
        let found = find_config();
        match orig {
            Some(v) => std::env::set_var("INSILO_CONFIG", v),
            None => std::env::remove_var("INSILO_CONFIG"),
        }

        assert_eq!(found, Some(cfg));
    }

    #[test]
    fn resolve_workspace_explicit_path_unchanged() {
        let ws = PathBuf::from("/tmp/my-workspace");
        assert_eq!(resolve_workspace(&ws), ws);
    }

    #[test]
    fn resolve_workspace_dot_without_config_stays_dot() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let orig = std::env::var("INSILO_CONFIG").ok();
        std::env::remove_var("INSILO_CONFIG");

        // Run from a temp dir with no insilo.toml in ancestors
        let tmp = tempfile::tempdir().unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(tmp.path()).unwrap();

        let result = resolve_workspace(std::path::Path::new("."));
        std::env::set_current_dir(prev).unwrap();
        if let Some(v) = orig {
            std::env::set_var("INSILO_CONFIG", v);
        }
        assert_eq!(result, PathBuf::from("."));
    }

    #[test]
    fn merge_toml_tables_project_overrides_scalar() {
        let mut base: toml::Value =
            "[sandbox]\nworkspace = \".\"\n[security]\nseccomp = false\n"
                .parse()
                .unwrap();
        let overlay: toml::Value = "[security]\nseccomp = true\n".parse().unwrap();
        merge_toml_tables(&mut base, overlay);
        let cfg: Config = base.try_into().unwrap();
        assert!(cfg.security.seccomp);
    }

    #[test]
    fn merge_toml_tables_project_overrides_list() {
        let mut base: toml::Value =
            "[sandbox]\nworkspace = \".\"\nread_only_paths = [\"/opt/docs\"]\n"
                .parse()
                .unwrap();
        let overlay: toml::Value =
            "[sandbox]\nread_only_paths = [\"/local/.cargo\"]\n".parse().unwrap();
        merge_toml_tables(&mut base, overlay);
        let cfg: Config = base.try_into().unwrap();
        // Project list replaces global list (not appended).
        assert_eq!(cfg.sandbox.read_only_paths, vec![PathBuf::from("/local/.cargo")]);
    }

    #[test]
    fn merge_toml_tables_global_only_fields_preserved() {
        let mut base: toml::Value =
            "[sandbox]\nworkspace = \".\"\nread_only_paths = [\"/opt/docs\"]\n[security]\nseccomp_profile = \"allowlist\"\n"
                .parse()
                .unwrap();
        let overlay: toml::Value =
            "[sandbox]\nworkspace = \"/tmp/project\"\n".parse().unwrap();
        merge_toml_tables(&mut base, overlay);
        let cfg: Config = base.try_into().unwrap();
        // Project overrides workspace.
        assert_eq!(cfg.sandbox.workspace, PathBuf::from("/tmp/project"));
        // Global-only fields preserved.
        assert_eq!(cfg.sandbox.read_only_paths, vec![PathBuf::from("/opt/docs")]);
        assert_eq!(cfg.security.seccomp_profile.as_deref(), Some("allowlist"));
    }

    #[test]
    fn global_config_merged_with_project() {
        let _lock = ENV_MUTEX.lock().unwrap();

        // Create a global config.
        let global_dir = tempfile::tempdir().unwrap();
        let global_cfg = global_dir.path().join("config.toml");
        std::fs::write(
            &global_cfg,
            "[sandbox]\nworkspace = \".\"\nread_only_paths = [\"/opt/global\"]\n",
        )
        .unwrap();

        // Create a project config.
        let project_dir = tempfile::tempdir().unwrap();
        let project_cfg = project_dir.path().join("insilo.toml");
        std::fs::write(
            &project_cfg,
            "[sandbox]\nworkspace = \"/tmp/project\"\n",
        )
        .unwrap();

        // Point env vars at our test files.
        let orig_global = std::env::var("INSILO_GLOBAL_CONFIG").ok();
        let orig_config = std::env::var("INSILO_CONFIG").ok();
        std::env::set_var("INSILO_GLOBAL_CONFIG", &global_cfg);
        std::env::remove_var("INSILO_CONFIG");

        let (cfg, source, global_path) =
            Config::load_with_source(Some(&project_cfg)).unwrap();

        // Restore env.
        match orig_global {
            Some(v) => std::env::set_var("INSILO_GLOBAL_CONFIG", v),
            None => std::env::remove_var("INSILO_GLOBAL_CONFIG"),
        }
        match orig_config {
            Some(v) => std::env::set_var("INSILO_CONFIG", v),
            None => std::env::remove_var("INSILO_CONFIG"),
        }

        // Project workspace wins.
        assert_eq!(cfg.sandbox.workspace, PathBuf::from("/tmp/project"));
        // Global read_only_paths preserved (not in project config).
        assert_eq!(
            cfg.sandbox.read_only_paths,
            vec![PathBuf::from("/opt/global")]
        );
        assert_eq!(source, ConfigSource::Explicit(project_cfg));
        assert_eq!(global_path, Some(global_cfg));
    }

    #[test]
    fn expand_tilde_home() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let orig = std::env::var("HOME").ok();
        std::env::set_var("HOME", "/home/testuser");

        assert_eq!(
            expand_tilde(std::path::Path::new("~/.config/gcloud")),
            PathBuf::from("/home/testuser/.config/gcloud")
        );
        assert_eq!(
            expand_tilde(std::path::Path::new("~/docs")),
            PathBuf::from("/home/testuser/docs")
        );
        assert_eq!(
            expand_tilde(std::path::Path::new("~")),
            PathBuf::from("/home/testuser")
        );

        match orig {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
    }

    #[test]
    fn expand_tilde_no_tilde_unchanged() {
        assert_eq!(
            expand_tilde(std::path::Path::new("/opt/docs")),
            PathBuf::from("/opt/docs")
        );
        assert_eq!(
            expand_tilde(std::path::Path::new("relative/path")),
            PathBuf::from("relative/path")
        );
    }

    #[test]
    fn expand_tildes_in_config() {
        let _lock = ENV_MUTEX.lock().unwrap();
        let orig = std::env::var("HOME").ok();
        std::env::set_var("HOME", "/home/testuser");

        let toml_str = concat!(
            "[sandbox]\n",
            "workspace = \".\"\n",
            "read_only_paths = [\"~/.config/gcloud\"]\n",
            "rw_paths = [\"~/output\"]\n",
        );
        let mut cfg: Config = toml::from_str(toml_str).unwrap();
        cfg.expand_tildes();
        assert_eq!(
            cfg.sandbox.read_only_paths,
            vec![PathBuf::from("/home/testuser/.config/gcloud")]
        );
        assert_eq!(
            cfg.sandbox.rw_paths,
            vec![PathBuf::from("/home/testuser/output")]
        );

        match orig {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
    }
}
