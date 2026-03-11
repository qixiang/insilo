use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "insilo",
    about = "AI Agent Sandbox — isolate AI agent processes",
    version = env!("INSILO_VERSION")
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a command inside the sandbox
    Run(Box<RunArgs>),
    /// Write a default insilo.toml to the current directory (or specified path)
    Init(InitArgs),
    /// Show or validate configuration
    Config(ConfigArgs),
    /// Unified log view (merges proxy + gate logs chronologically)
    Log(LogArgs),
    /// Gate management (audit log, etc.)
    Gate(GateArgs),
    /// Proxy access log management
    Proxy(ProxyArgs),
    /// Check system requirements (kernel, capabilities, required binaries)
    Doctor(DoctorArgs),
    /// Remove runtime files (logs, .mcp.json) from a workspace
    Clean(CleanArgs),
    /// Generate shell completions and print to stdout
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(clap::Args, Debug)]
pub struct CleanArgs {
    /// Workspace directory to clean (default: .)
    #[arg(short, long, value_name = "DIR", default_value = ".")]
    pub workspace: std::path::PathBuf,

    /// Show what would be removed without actually deleting
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(clap::Args, Debug)]
pub struct LogArgs {
    /// Workspace directory containing log files (default: .)
    #[arg(short, long, value_name = "DIR", default_value = ".")]
    pub workspace: std::path::PathBuf,

    /// Show only the last N entries
    #[arg(short = 'n', long, value_name = "N")]
    pub last: Option<usize>,

    /// Show only entries from the last DURATION (e.g. 5m, 1h, 90s)
    #[arg(long, value_name = "DURATION")]
    pub since: Option<String>,

    /// Filter by source: proxy or gate
    #[arg(long, value_name = "proxy|gate")]
    pub source: Option<String>,

    /// Show only blocked/denied entries (proxy blocked + gate denied)
    #[arg(long)]
    pub blocked: bool,

    /// Filter proxy entries whose host contains PATTERN (gate entries are excluded)
    #[arg(long, value_name = "PATTERN")]
    pub host: Option<String>,

    /// Filter gate entries whose action matches PATTERN (proxy entries are excluded)
    #[arg(long, value_name = "PATTERN")]
    pub action: Option<String>,

    /// Full-text search across all entry fields (substring match)
    #[arg(long, value_name = "PATTERN")]
    pub grep: Option<String>,

    /// Follow new entries as they are appended (like tail -f)
    #[arg(short, long)]
    pub follow: bool,

    /// Output raw JSONL instead of pretty-printing
    #[arg(long)]
    pub json: bool,

    /// Print only the count of matching entries
    #[arg(long, short = 'c')]
    pub count: bool,

    /// Show combined session statistics instead of individual entries
    #[arg(long)]
    pub stats: bool,

    /// Show a visual timeline of activity (requests per minute)
    #[arg(long)]
    pub timeline: bool,

    /// Filter entries by session PID (from a specific insilo run instance)
    #[arg(long, value_name = "PID")]
    pub session: Option<u32>,
}

#[derive(clap::Args, Debug)]
pub struct DoctorArgs {
    /// Config file path (checks workspace path when provided)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<std::path::PathBuf>,

    /// Output results as JSON (for CI/scripting)
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Args, Debug)]
pub struct RunArgs {
    /// Config file path.  Default: walks up from cwd to find insilo.toml,
    /// or uses INSILO_CONFIG env var, or falls back to built-in defaults.
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<std::path::PathBuf>,

    /// Override sandbox.workspace (agent read-write directory)
    #[arg(long, value_name = "DIR")]
    pub workspace: Option<std::path::PathBuf>,

    /// Add a Zone 1 host (full access + secret injection).  May be repeated.
    /// Appends to network.allow_hosts from the config file.
    #[arg(long, value_name = "HOST", action = clap::ArgAction::Append)]
    pub allow: Vec<String>,

    /// Restrict a Zone 1 host to specific path prefixes.
    /// Format: HOST:/path1,/path2  (e.g. api.anthropic.com:/v1/messages,/v1/models).
    /// May be repeated.  Merges with zone1_path_rules from the config file.
    #[arg(long, value_name = "HOST:PATHS", action = clap::ArgAction::Append)]
    pub zone1_path_rule: Vec<String>,

    /// Block a host explicitly (always Zone 3, overrides allow_hosts).
    /// May be repeated.  Appends to network.blocked_hosts from the config file.
    #[arg(long, value_name = "HOST", action = clap::ArgAction::Append)]
    pub deny: Vec<String>,

    /// Restrict Zone 2 to specific domains (exact or subdomain match).
    /// May be repeated.  Appends to network.zone2_allow_domains from the
    /// config file.  Unlisted public hosts are blocked.
    #[arg(long, value_name = "DOMAIN", action = clap::ArgAction::Append)]
    pub zone2_allow: Vec<String>,

    /// Max number of Zone 2 HTTP requests per session.  Overrides
    /// network.zone2_max_requests from the config file.
    #[arg(long, value_name = "N")]
    pub zone2_max_requests: Option<u64>,

    /// Max cumulative Zone 2 response bytes per session.  Overrides
    /// network.zone2_max_bytes from the config file.
    #[arg(long, value_name = "BYTES")]
    pub zone2_max_bytes: Option<u64>,

    /// Disable Zone 2 (public web GET/HEAD) traffic for this session
    #[arg(long)]
    pub no_zone2: bool,

    /// Enable the MCP gate for this session (writes .mcp.json to workspace;
    /// requires insilo-gate on PATH or alongside the insilo binary)
    #[arg(long, conflicts_with = "no_gate")]
    pub gate: bool,

    /// Disable the MCP gate for this session (overrides gate.enabled = true
    /// in the config file)
    #[arg(long, conflicts_with = "gate")]
    pub no_gate: bool,

    /// Don't auto-open the gate TUI window; print the connect command instead.
    /// Use `insilo gate connect` to open it manually later.
    #[arg(long)]
    pub no_gate_tui: bool,

    /// Disable seccomp-BPF syscall filtering for this session (for debugging)
    #[arg(long)]
    pub no_seccomp: bool,

    /// Disable Landlock filesystem isolation for this session (for debugging)
    #[arg(long)]
    pub no_landlock: bool,

    /// Enable network namespace isolation (forces all traffic through proxy
    /// via nftables DNAT).  Overrides security.network_namespace in config.
    #[arg(long, conflicts_with = "no_network_namespace")]
    pub network_namespace: bool,

    /// Disable network namespace isolation for this session (overrides
    /// security.network_namespace = true in the config file)
    #[arg(long, conflicts_with = "network_namespace")]
    pub no_network_namespace: bool,

    /// Run the sandboxed command inside a libkrun microVM (requires KVM
    /// and insilo compiled with --features vm).
    #[arg(long)]
    pub vm: bool,

    /// Number of virtual CPUs for the microVM (default: 2, max: 16)
    #[arg(long, value_name = "N", default_value = None)]
    pub vm_cpus: Option<u32>,

    /// RAM in MiB for the microVM (default: 512)
    #[arg(long, value_name = "MIB", default_value = None)]
    pub vm_ram: Option<u32>,

    /// Name this session (shown in banner and session summary)
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Suppress the startup banner (useful for scripts and CI)
    #[arg(long)]
    pub quiet: bool,

    /// Auto-terminate the sandbox after DURATION (e.g. 30m, 2h, 90s).
    /// The child process is killed with SIGTERM, then SIGKILL after 5s.
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,

    /// Show the effective configuration after CLI overrides and exit
    /// without running the command.  Useful for verifying config.
    #[arg(long)]
    pub dry_run: bool,

    /// Load secrets from a .env file (KEY=VALUE per line).  Blank lines and
    /// lines starting with '#' are ignored.  May be combined with --secret.
    /// Env-file values are overridden by --secret for the same key.
    #[arg(long, value_name = "FILE")]
    pub env_file: Option<std::path::PathBuf>,

    /// Inject a secret: KEY=VALUE.  The real value is never passed to the
    /// agent; the proxy substitutes it for Zone 1 requests only.  May be
    /// repeated.  CLI secrets override same-named keys in the config file.
    #[arg(long, value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
    pub secret: Vec<String>,

    /// Pass an environment variable to the child: KEY=VALUE.  Unlike --secret,
    /// the value is passed directly (not through the proxy).  May be repeated.
    #[arg(long = "env", value_name = "KEY=VALUE", action = clap::ArgAction::Append)]
    pub extra_env: Vec<String>,

    /// Pass a host environment variable to the child process by name.
    /// The value is read from the current environment.  May be repeated.
    /// Example: --inherit-env LANG --inherit-env TERM
    #[arg(long = "inherit-env", value_name = "VAR", action = clap::ArgAction::Append)]
    pub inherit_env: Vec<String>,

    /// Grant read-only access to an additional path (added to Landlock
    /// allowlist).  May be repeated.  Useful for reference repos, docs, etc.
    #[arg(long, value_name = "PATH", action = clap::ArgAction::Append)]
    pub read_only: Vec<std::path::PathBuf>,

    /// Grant read-write access to an additional path (added to Landlock
    /// allowlist).  May be repeated.  Useful for output dirs, caches, etc.
    #[arg(long = "write", value_name = "PATH", action = clap::ArgAction::Append)]
    pub extra_rw: Vec<std::path::PathBuf>,

    /// Write the child process PID to a file (useful for external monitoring)
    #[arg(long, value_name = "FILE")]
    pub pid_file: Option<std::path::PathBuf>,

    /// Command and arguments to run inside the sandbox
    #[arg(trailing_var_arg = true, required = true)]
    pub cmd: Vec<String>,
}

#[derive(clap::Args, Debug)]
pub struct InitArgs {
    /// Output path for the config file (default: ./insilo.toml)
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<std::path::PathBuf>,

    /// Overwrite if the file already exists
    #[arg(long)]
    pub force: bool,

    /// Use a preset config tailored for a specific agent (claude, opencode, aider)
    #[arg(long, value_name = "AGENT")]
    pub preset: Option<String>,

    /// List available presets and exit
    #[arg(long)]
    pub list: bool,
}

#[derive(clap::Args, Debug)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub subcommand: ConfigSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    /// Print the effective configuration (defaults merged with config file)
    Show {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,
    },
    /// Validate the configuration and report any errors or warnings
    Validate {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,

        /// Output validation results as JSON (for CI/scripting)
        #[arg(long)]
        json: bool,
    },
    /// Show differences between the effective config and built-in defaults
    Diff {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,
    },
    /// Explain the security posture of the configuration in plain language
    Explain {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,
    },
    /// Show which zone a host would be classified as
    CheckHost {
        /// Config file path
        #[arg(short, long, value_name = "FILE")]
        config: Option<std::path::PathBuf>,

        /// Hostname(s) to classify
        #[arg(required = true)]
        hosts: Vec<String>,
    },
}

#[derive(clap::Args, Debug)]
pub struct GateArgs {
    #[command(subcommand)]
    pub subcommand: GateSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum GateSubcommand {
    /// Pretty-print the gate audit log (workspace/insilo-gate.jsonl)
    Log {
        /// Workspace directory containing insilo-gate.jsonl (default: .)
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        workspace: std::path::PathBuf,

        /// Show only the last N entries
        #[arg(short = 'n', long, value_name = "N")]
        last: Option<usize>,

        /// Follow new entries as they are appended (like tail -f)
        #[arg(short, long)]
        follow: bool,

        /// Filter by decision: approved, denied, auto, auto_deny, rate_limited, tui_exited, not_allowed
        #[arg(short, long, value_name = "DECISION")]
        decision: Option<String>,

        /// Filter entries whose action contains this substring
        #[arg(short, long, value_name = "PATTERN")]
        action: Option<String>,

        /// Show only entries from the last DURATION (e.g. 5m, 1h, 90s)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,

        /// Output raw JSONL instead of pretty-printing (useful for piping to jq)
        #[arg(long)]
        json: bool,

        /// Print only the count of matching entries (combine with filters)
        #[arg(long, short = 'c')]
        count: bool,

        /// Filter entries by session PID (from a specific insilo run instance)
        #[arg(long, value_name = "PID")]
        session: Option<u32>,
    },

    /// Open the gate TUI in a new terminal window (connect to a running session)
    Connect {
        /// Workspace directory containing the socket file (default: .)
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        workspace: std::path::PathBuf,
    },

    /// Print a summary of gate decisions (counts, top actions, time span)
    Stats {
        /// Workspace directory containing insilo-gate.jsonl (default: .)
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        workspace: std::path::PathBuf,

        /// Limit stats to entries from the last DURATION (e.g. 5m, 1h, 90s)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,

        /// Output stats as a single JSON object (useful for scripting)
        #[arg(long)]
        json: bool,

        /// Filter entries by session PID (from a specific insilo run instance)
        #[arg(long, value_name = "PID")]
        session: Option<u32>,
    },
}

#[derive(clap::Args, Debug)]
pub struct ProxyArgs {
    #[command(subcommand)]
    pub subcommand: ProxySubcommand,
}

#[derive(Subcommand, Debug)]
pub enum ProxySubcommand {
    /// Pretty-print the proxy access log (workspace/insilo-proxy.jsonl)
    Log {
        /// Workspace directory containing insilo-proxy.jsonl (default: .)
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        workspace: std::path::PathBuf,

        /// Show only the last N entries
        #[arg(short = 'n', long, value_name = "N")]
        last: Option<usize>,

        /// Filter by zone (1, 2, or 3)
        #[arg(short, long, value_name = "1|2|3")]
        zone: Option<u8>,

        /// Show only blocked entries
        #[arg(long)]
        blocked: bool,

        /// Filter entries whose host contains this substring
        #[arg(long, value_name = "PATTERN")]
        host: Option<String>,

        /// Filter entries whose path contains this substring
        #[arg(long, value_name = "PATTERN")]
        path: Option<String>,

        /// Filter entries by HTTP method (GET, POST, …)
        #[arg(short, long, value_name = "METHOD")]
        method: Option<String>,

        /// Filter entries by HTTP status code (exact match, e.g. 200, 404, 5xx via prefix)
        #[arg(long, value_name = "STATUS")]
        status: Option<String>,

        /// Filter blocked entries by reason (zone3_blocked, method_not_allowed,
        /// path_not_allowed, rate_limited).  Implies --blocked.
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,

        /// Show only entries from the last DURATION (e.g. 5m, 1h, 90s)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,

        /// Follow new entries as they are appended (like tail -f)
        #[arg(short, long)]
        follow: bool,

        /// Output raw JSONL instead of pretty-printing (useful for piping to jq)
        #[arg(long)]
        json: bool,

        /// Print only the count of matching entries (combine with filters)
        #[arg(long, short = 'c')]
        count: bool,

        /// Filter entries by session PID (from a specific insilo run instance)
        #[arg(long, value_name = "PID")]
        session: Option<u32>,
    },
    /// Print a summary of proxy traffic (counts, zones, top hosts, bytes, time span)
    Stats {
        /// Workspace directory containing insilo-proxy.jsonl (default: .)
        #[arg(short, long, value_name = "DIR", default_value = ".")]
        workspace: std::path::PathBuf,

        /// Limit stats to entries from the last DURATION (e.g. 5m, 1h, 90s)
        #[arg(long, value_name = "DURATION")]
        since: Option<String>,

        /// Output stats as a single JSON object (useful for scripting)
        #[arg(long)]
        json: bool,

        /// Filter entries by session PID (from a specific insilo run instance)
        #[arg(long, value_name = "PID")]
        session: Option<u32>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_log_defaults() {
        let cli = Cli::parse_from(["insilo", "log"]);
        match cli.command {
            Command::Log(args) => {
                assert_eq!(args.workspace, std::path::PathBuf::from("."));
                assert!(args.last.is_none());
                assert!(args.since.is_none());
                assert!(args.source.is_none());
                assert!(!args.blocked);
                assert!(!args.follow);
                assert!(!args.json);
                assert!(!args.count);
                assert!(!args.stats);
                assert!(!args.timeline);
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_timeline_flag() {
        let cli = Cli::parse_from(["insilo", "log", "--timeline"]);
        match cli.command {
            Command::Log(args) => {
                assert!(args.timeline);
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_stats_flag() {
        let cli = Cli::parse_from(["insilo", "log", "--stats"]);
        match cli.command {
            Command::Log(args) => {
                assert!(args.stats);
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_blocked_flag() {
        let cli = Cli::parse_from(["insilo", "log", "--blocked"]);
        match cli.command {
            Command::Log(args) => {
                assert!(args.blocked);
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_host_filter() {
        let cli = Cli::parse_from(["insilo", "log", "--host", "anthropic"]);
        match cli.command {
            Command::Log(args) => {
                assert_eq!(args.host.as_deref(), Some("anthropic"));
                assert!(args.action.is_none());
                assert!(args.grep.is_none());
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_action_filter() {
        let cli = Cli::parse_from(["insilo", "log", "--action", "bash"]);
        match cli.command {
            Command::Log(args) => {
                assert_eq!(args.action.as_deref(), Some("bash"));
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_grep_filter() {
        let cli = Cli::parse_from(["insilo", "log", "--grep", "error"]);
        match cli.command {
            Command::Log(args) => {
                assert_eq!(args.grep.as_deref(), Some("error"));
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_log_with_options() {
        let cli = Cli::parse_from([
            "insilo",
            "log",
            "--workspace",
            "/tmp/ws",
            "--last",
            "10",
            "--source",
            "proxy",
            "--since",
            "5m",
            "--json",
            "--count",
        ]);
        match cli.command {
            Command::Log(args) => {
                assert_eq!(args.workspace, std::path::PathBuf::from("/tmp/ws"));
                assert_eq!(args.last, Some(10));
                assert_eq!(args.source.as_deref(), Some("proxy"));
                assert_eq!(args.since.as_deref(), Some("5m"));
                assert!(args.json);
                assert!(args.count);
            }
            _ => panic!("expected Log"),
        }
    }

    #[test]
    fn parse_run_subcommand() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo", "hello"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.cmd, vec!["echo", "hello"]);
                assert!(args.config.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_config() {
        let cli = Cli::parse_from(["insilo", "run", "--config", "insilo.toml", "--", "sh"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.cmd, vec!["sh"]);
                assert_eq!(args.config.unwrap().to_str().unwrap(), "insilo.toml");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_secret() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--secret",
            "ANTHROPIC_API_KEY=sk-ant-test",
            "--secret",
            "OPENAI_API_KEY=sk-openai-test",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.cmd, vec!["claude"]);
                assert_eq!(
                    args.secret,
                    vec![
                        "ANTHROPIC_API_KEY=sk-ant-test",
                        "OPENAI_API_KEY=sk-openai-test"
                    ]
                );
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_no_secrets_is_empty() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo", "hello"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.secret.is_empty());
                assert!(args.allow.is_empty());
                assert!(!args.no_zone2);
                assert!(!args.gate);
                assert!(args.workspace.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_gate_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--gate", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.gate);
                assert_eq!(args.cmd, vec!["claude"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_allow_and_no_zone2() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--allow",
            "api.anthropic.com",
            "--allow",
            "api.openai.com",
            "--no-zone2",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.allow, vec!["api.anthropic.com", "api.openai.com"]);
                assert!(args.no_zone2);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_zone2_allow() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--zone2-allow",
            "pypi.org",
            "--zone2-allow",
            "docs.python.org",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.zone2_allow, vec!["pypi.org", "docs.python.org"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_no_seccomp_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--no-seccomp", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.no_seccomp);
                assert!(!args.no_landlock);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_no_landlock_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--no-landlock", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(!args.no_seccomp);
                assert!(args.no_landlock);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_vm_flags() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--vm",
            "--vm-cpus",
            "4",
            "--vm-ram",
            "1024",
            "--",
            "echo",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.vm);
                assert_eq!(args.vm_cpus, Some(4));
                assert_eq!(args.vm_ram, Some(1024));
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_network_namespace_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--network-namespace", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.network_namespace);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_no_gate_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--no-gate", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.no_gate);
                assert!(!args.gate);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_no_network_namespace_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--no-network-namespace", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.no_network_namespace);
                assert!(!args.network_namespace);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_env_flag() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--env",
            "EDITOR=nano",
            "--env",
            "PAGER=less",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.extra_env, vec!["EDITOR=nano", "PAGER=less"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_inherit_env_flag() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--inherit-env",
            "LANG",
            "--inherit-env",
            "TERM",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.inherit_env, vec!["LANG", "TERM"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_pid_file() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--pid-file",
            "/tmp/insilo.pid",
            "--",
            "echo",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.pid_file.unwrap().to_str().unwrap(), "/tmp/insilo.pid");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_with_workspace() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--workspace",
            "/tmp/myproject",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.workspace.unwrap().to_str().unwrap(), "/tmp/myproject");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_init_defaults() {
        let cli = Cli::parse_from(["insilo", "init"]);
        match cli.command {
            Command::Init(args) => {
                assert!(args.output.is_none());
                assert!(!args.force);
                assert!(args.preset.is_none());
                assert!(!args.list);
            }
            _ => panic!("expected Init"),
        }
    }

    #[test]
    fn parse_init_with_output_and_force() {
        let cli = Cli::parse_from(["insilo", "init", "--output", "/tmp/insilo.toml", "--force"]);
        match cli.command {
            Command::Init(args) => {
                assert_eq!(args.output.unwrap().to_str().unwrap(), "/tmp/insilo.toml");
                assert!(args.force);
            }
            _ => panic!("expected Init"),
        }
    }

    #[test]
    fn parse_init_with_preset() {
        let cli = Cli::parse_from(["insilo", "init", "--preset", "claude"]);
        match cli.command {
            Command::Init(args) => {
                assert_eq!(args.preset.as_deref(), Some("claude"));
            }
            _ => panic!("expected Init"),
        }
    }

    #[test]
    fn parse_init_list() {
        let cli = Cli::parse_from(["insilo", "init", "--list"]);
        match cli.command {
            Command::Init(args) => {
                assert!(args.list);
            }
            _ => panic!("expected Init"),
        }
    }

    #[test]
    fn parse_config_show() {
        let cli = Cli::parse_from(["insilo", "config", "show"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Show { config } => assert!(config.is_none()),
                other => panic!("expected Show, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_validate() {
        let cli = Cli::parse_from(["insilo", "config", "validate"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Validate { config, json } => {
                    assert!(config.is_none());
                    assert!(!json);
                }
                other => panic!("expected Validate, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_validate_with_file() {
        let cli = Cli::parse_from([
            "insilo",
            "config",
            "validate",
            "--config",
            "/tmp/insilo.toml",
        ]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Validate { config, json } => {
                    assert_eq!(config.unwrap().to_str().unwrap(), "/tmp/insilo.toml");
                    assert!(!json);
                }
                other => panic!("expected Validate, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_validate_json() {
        let cli = Cli::parse_from(["insilo", "config", "validate", "--json"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Validate { config, json } => {
                    assert!(config.is_none());
                    assert!(json);
                }
                other => panic!("expected Validate, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_diff() {
        let cli = Cli::parse_from(["insilo", "config", "diff"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Diff { config } => assert!(config.is_none()),
                other => panic!("expected Diff, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_explain() {
        let cli = Cli::parse_from(["insilo", "config", "explain"]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::Explain { config } => assert!(config.is_none()),
                other => panic!("expected Explain, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_config_check_host() {
        let cli = Cli::parse_from([
            "insilo",
            "config",
            "check-host",
            "api.anthropic.com",
            "google.com",
        ]);
        match cli.command {
            Command::Config(a) => match a.subcommand {
                ConfigSubcommand::CheckHost { config, hosts } => {
                    assert!(config.is_none());
                    assert_eq!(hosts, vec!["api.anthropic.com", "google.com"]);
                }
                other => panic!("expected CheckHost, got {other:?}"),
            },
            _ => panic!("expected Config"),
        }
    }

    #[test]
    fn parse_gate_log_defaults() {
        let cli = Cli::parse_from(["insilo", "gate", "log"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log {
                    workspace,
                    last,
                    follow,
                    decision,
                    action,
                    since,
                    json,
                    count,
                    session,
                } => {
                    assert_eq!(workspace, std::path::PathBuf::from("."));
                    assert!(last.is_none());
                    assert!(!follow);
                    assert!(decision.is_none());
                    assert!(action.is_none());
                    assert!(since.is_none());
                    assert!(!json);
                    assert!(!count);
                    assert!(session.is_none());
                }
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_gate_log_with_options() {
        let cli = Cli::parse_from([
            "insilo",
            "gate",
            "log",
            "--workspace",
            "/tmp/ws",
            "--last",
            "20",
            "--follow",
        ]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log {
                    workspace,
                    last,
                    follow,
                    ..
                } => {
                    assert_eq!(workspace, std::path::PathBuf::from("/tmp/ws"));
                    assert_eq!(last, Some(20));
                    assert!(follow);
                }
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_gate_log_filters() {
        let cli = Cli::parse_from([
            "insilo",
            "gate",
            "log",
            "--decision",
            "denied",
            "--action",
            "bash",
        ]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log {
                    decision, action, ..
                } => {
                    assert_eq!(decision.as_deref(), Some("denied"));
                    assert_eq!(action.as_deref(), Some("bash"));
                }
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_gate_log_since() {
        let cli = Cli::parse_from(["insilo", "gate", "log", "--since", "5m"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log { since, .. } => {
                    assert_eq!(since.as_deref(), Some("5m"));
                }
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_proxy_log_since() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--since", "1h"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { since, .. } => {
                    assert_eq!(since.as_deref(), Some("1h"));
                }
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_gate_stats() {
        let cli = Cli::parse_from(["insilo", "gate", "stats"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Stats {
                    workspace,
                    since,
                    json,
                    session,
                } => {
                    assert_eq!(workspace, std::path::PathBuf::from("."));
                    assert!(since.is_none());
                    assert!(!json);
                    assert!(session.is_none());
                }
                _ => panic!("expected Stats"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_proxy_log_defaults() {
        let cli = Cli::parse_from(["insilo", "proxy", "log"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log {
                    workspace,
                    last,
                    zone,
                    blocked,
                    host,
                    path,
                    method,
                    status,
                    reason,
                    since,
                    follow,
                    json,
                    count,
                    session,
                } => {
                    assert_eq!(workspace, std::path::PathBuf::from("."));
                    assert!(last.is_none());
                    assert!(zone.is_none());
                    assert!(!blocked);
                    assert!(host.is_none());
                    assert!(path.is_none());
                    assert!(method.is_none());
                    assert!(status.is_none());
                    assert!(reason.is_none());
                    assert!(since.is_none());
                    assert!(!follow);
                    assert!(!json);
                    assert!(!count);
                    assert!(session.is_none());
                }
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_proxy_log_with_options() {
        let cli = Cli::parse_from([
            "insilo",
            "proxy",
            "log",
            "--zone",
            "1",
            "--last",
            "5",
            "--blocked",
        ]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log {
                    zone,
                    last,
                    blocked,
                    ..
                } => {
                    assert_eq!(zone, Some(1u8));
                    assert_eq!(last, Some(5));
                    assert!(blocked);
                }
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_proxy_log_host_filter() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--host", "anthropic"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { host, .. } => {
                    assert_eq!(host.as_deref(), Some("anthropic"));
                }
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_proxy_log_follow() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--follow"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { follow, .. } => assert!(follow),
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_proxy_stats() {
        let cli = Cli::parse_from(["insilo", "proxy", "stats"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Stats {
                    workspace,
                    since,
                    json,
                    session,
                } => {
                    assert_eq!(workspace, std::path::PathBuf::from("."));
                    assert!(since.is_none());
                    assert!(!json);
                    assert!(session.is_none());
                }
                other => panic!("expected Stats, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_doctor_no_args() {
        let cli = Cli::parse_from(["insilo", "doctor"]);
        match cli.command {
            Command::Doctor(a) => assert!(a.config.is_none()),
            _ => panic!("expected Doctor"),
        }
    }

    #[test]
    fn parse_doctor_with_config() {
        let cli = Cli::parse_from(["insilo", "doctor", "--config", "/tmp/insilo.toml"]);
        match cli.command {
            Command::Doctor(a) => {
                assert_eq!(a.config.unwrap().to_str().unwrap(), "/tmp/insilo.toml");
            }
            _ => panic!("expected Doctor"),
        }
    }

    #[test]
    fn parse_doctor_json() {
        let cli = Cli::parse_from(["insilo", "doctor", "--json"]);
        match cli.command {
            Command::Doctor(a) => assert!(a.json),
            _ => panic!("expected Doctor"),
        }
    }

    #[test]
    fn parse_run_with_env_file() {
        let cli = Cli::parse_from(["insilo", "run", "--env-file", "/tmp/.env", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.env_file.unwrap().to_str().unwrap(), "/tmp/.env");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_proxy_log_status_filter() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--status", "4xx"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { status, .. } => {
                    assert_eq!(status.as_deref(), Some("4xx"));
                }
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_run_quiet_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--quiet", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.quiet);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_timeout_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--timeout", "30m", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.timeout.as_deref(), Some("30m"));
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_proxy_log_json_flag() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--json"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { json, .. } => assert!(json),
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_gate_log_json_flag() {
        let cli = Cli::parse_from(["insilo", "gate", "log", "--json"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log { json, .. } => assert!(json),
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_gate_log_count_flag() {
        let cli = Cli::parse_from(["insilo", "gate", "log", "--count"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Log { count, .. } => assert!(count),
                _ => panic!("expected Log"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_proxy_stats_since_flag() {
        let cli = Cli::parse_from(["insilo", "proxy", "stats", "--since", "30m"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Stats { since, .. } => {
                    assert_eq!(since.as_deref(), Some("30m"));
                }
                other => panic!("expected Stats, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_gate_stats_since_flag() {
        let cli = Cli::parse_from(["insilo", "gate", "stats", "--since", "2h"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Stats { since, .. } => {
                    assert_eq!(since.as_deref(), Some("2h"));
                }
                _ => panic!("expected Stats"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_proxy_stats_json_flag() {
        let cli = Cli::parse_from(["insilo", "proxy", "stats", "--json"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Stats { json, .. } => assert!(json),
                other => panic!("expected Stats, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_gate_stats_json_flag() {
        let cli = Cli::parse_from(["insilo", "gate", "stats", "--json"]);
        match cli.command {
            Command::Gate(a) => match a.subcommand {
                GateSubcommand::Stats { json, .. } => assert!(json),
                _ => panic!("expected Stats"),
            },
            _ => panic!("expected Gate"),
        }
    }

    #[test]
    fn parse_proxy_log_count_flag() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--count"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { count, .. } => assert!(count),
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_proxy_log_count_short_flag() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "-c"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { count, .. } => assert!(count),
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_run_dry_run_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--dry-run", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.dry_run);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_dry_run_default_is_false() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo", "hi"]);
        match cli.command {
            Command::Run(args) => {
                assert!(!args.dry_run);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_timeout_absent_is_none() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo", "hi"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.timeout.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_read_only_flag() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--read-only",
            "/usr/share/docs",
            "--read-only",
            "/opt/reference",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(
                    args.read_only,
                    vec![
                        std::path::PathBuf::from("/usr/share/docs"),
                        std::path::PathBuf::from("/opt/reference"),
                    ]
                );
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_zone1_path_rule() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--zone1-path-rule",
            "api.anthropic.com:/v1/messages,/v1/models",
            "--zone1-path-rule",
            "api.openai.com:/v1/chat/completions",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.zone1_path_rule.len(), 2);
                assert_eq!(
                    args.zone1_path_rule[0],
                    "api.anthropic.com:/v1/messages,/v1/models"
                );
                assert_eq!(
                    args.zone1_path_rule[1],
                    "api.openai.com:/v1/chat/completions"
                );
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_deny_flag() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--deny",
            "evil.com",
            "--deny",
            "sketchy.io",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.deny, vec!["evil.com", "sketchy.io"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_deny_default_empty() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.deny.is_empty());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_write_flag() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--write",
            "/tmp/output",
            "--write",
            "/var/cache/myapp",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(
                    args.extra_rw,
                    vec![
                        std::path::PathBuf::from("/tmp/output"),
                        std::path::PathBuf::from("/var/cache/myapp"),
                    ]
                );
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_write_default_empty() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.extra_rw.is_empty());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_read_only_default_empty() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.read_only.is_empty());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_clean_defaults() {
        let cli = Cli::parse_from(["insilo", "clean"]);
        match cli.command {
            Command::Clean(args) => {
                assert_eq!(args.workspace, std::path::PathBuf::from("."));
                assert!(!args.dry_run);
            }
            _ => panic!("expected Clean"),
        }
    }

    #[test]
    fn parse_clean_with_options() {
        let cli = Cli::parse_from(["insilo", "clean", "--workspace", "/tmp/ws", "--dry-run"]);
        match cli.command {
            Command::Clean(args) => {
                assert_eq!(args.workspace, std::path::PathBuf::from("/tmp/ws"));
                assert!(args.dry_run);
            }
            _ => panic!("expected Clean"),
        }
    }

    #[test]
    fn parse_completions_bash() {
        let cli = Cli::parse_from(["insilo", "completions", "bash"]);
        match cli.command {
            Command::Completions { shell } => {
                assert_eq!(shell, clap_complete::Shell::Bash);
            }
            _ => panic!("expected Completions"),
        }
    }

    #[test]
    fn parse_completions_zsh() {
        let cli = Cli::parse_from(["insilo", "completions", "zsh"]);
        match cli.command {
            Command::Completions { shell } => {
                assert_eq!(shell, clap_complete::Shell::Zsh);
            }
            _ => panic!("expected Completions"),
        }
    }

    #[test]
    fn parse_proxy_log_reason_filter() {
        let cli = Cli::parse_from(["insilo", "proxy", "log", "--reason", "zone3_blocked"]);
        match cli.command {
            Command::Proxy(a) => match a.subcommand {
                ProxySubcommand::Log { reason, .. } => {
                    assert_eq!(reason, Some("zone3_blocked".to_string()));
                }
                other => panic!("expected Log, got {other:?}"),
            },
            _ => panic!("expected Proxy"),
        }
    }

    #[test]
    fn parse_run_name_flag() {
        let cli = Cli::parse_from(["insilo", "run", "--name", "my-project", "--", "claude"]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.name.as_deref(), Some("my-project"));
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_name_default_none() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.name.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_zone2_max_requests() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--zone2-max-requests",
            "100",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.zone2_max_requests, Some(100));
                assert!(args.zone2_max_bytes.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_zone2_max_bytes() {
        let cli = Cli::parse_from([
            "insilo",
            "run",
            "--zone2-max-bytes",
            "52428800",
            "--",
            "claude",
        ]);
        match cli.command {
            Command::Run(args) => {
                assert_eq!(args.zone2_max_bytes, Some(52428800));
                assert!(args.zone2_max_requests.is_none());
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_run_zone2_limits_default_none() {
        let cli = Cli::parse_from(["insilo", "run", "--", "echo"]);
        match cli.command {
            Command::Run(args) => {
                assert!(args.zone2_max_requests.is_none());
                assert!(args.zone2_max_bytes.is_none());
            }
            _ => panic!("expected Run"),
        }
    }
}
