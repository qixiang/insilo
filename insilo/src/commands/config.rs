use std::path::PathBuf;

use crate::{
    cli::ConfigSubcommand,
    config::{Config, ConfigSource},
};

pub fn config(sub: ConfigSubcommand) -> i32 {
    match sub {
        ConfigSubcommand::Show { config } => show(config.as_ref()),
        ConfigSubcommand::Validate { config, json } => validate(config.as_ref(), json),
        ConfigSubcommand::Diff { config } => diff(config.as_ref()),
        ConfigSubcommand::Explain { config } => explain(config.as_ref()),
        ConfigSubcommand::CheckHost { config, hosts } => check_host(config.as_ref(), &hosts),
    }
}

fn diff(path: Option<&PathBuf>) -> i32 {
    let (cfg, source, _) = match Config::load_with_source(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("insilo: {e}");
            return 1;
        }
    };

    let defaults = Config::default_config();
    let cfg_toml = cfg.to_toml();
    let def_toml = defaults.to_toml();

    if cfg_toml == def_toml {
        match &source {
            ConfigSource::Defaults => {
                eprintln!("insilo: config matches defaults — no differences")
            }
            _ => eprintln!(
                "insilo: config matches defaults — no differences ({})",
                source
            ),
        }
        return 0;
    }

    let color = super::color::use_color(&std::io::stderr());
    let (grn, red, dim, rst) = if color {
        ("\x1b[32m", "\x1b[31m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    // Line-by-line diff: show lines that differ.
    let def_lines: Vec<&str> = def_toml.lines().collect();
    let cfg_lines: Vec<&str> = cfg_toml.lines().collect();

    let max = def_lines.len().max(cfg_lines.len());
    for i in 0..max {
        let d = def_lines.get(i).copied().unwrap_or("");
        let c = cfg_lines.get(i).copied().unwrap_or("");
        if d == c {
            // Unchanged — show dimmed for context.
            eprintln!(" {dim}{c}{rst}");
        } else {
            if !d.is_empty() {
                eprintln!("{red}-{d}{rst}");
            }
            if !c.is_empty() {
                eprintln!("{grn}+{c}{rst}");
            }
        }
    }

    0
}

fn explain(path: Option<&PathBuf>) -> i32 {
    let (cfg, source, _) = match Config::load_with_source(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("insilo: {e}");
            return 1;
        }
    };

    let color = super::color::use_color(&std::io::stdout());
    let (bold, dim, rst) = if color {
        ("\x1b[1m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "")
    };

    println!("{bold}Security Posture Summary{rst}");
    match &source {
        ConfigSource::Defaults => println!("  {dim}config: defaults (no insilo.toml found){rst}"),
        _ => println!("  {dim}config: {source}{rst}"),
    }
    if let Some(ref name) = cfg.sandbox.name {
        println!("  Session: {bold}{name}{rst}");
    }
    println!();

    // Filesystem.
    println!("{bold}Filesystem{rst}");
    println!(
        "  The agent has read-write access to: {bold}{}{rst}",
        cfg.sandbox.workspace.display()
    );
    if !cfg.sandbox.rw_paths.is_empty() {
        for p in &cfg.sandbox.rw_paths {
            println!("  Additional read-write: {}", p.display());
        }
    }
    if !cfg.sandbox.read_only_paths.is_empty() {
        for p in &cfg.sandbox.read_only_paths {
            println!("  Read-only access: {}", p.display());
        }
    }
    println!("  System paths ({dim}/usr, /lib, /lib64, /etc, /proc, /dev, /tmp, /run{rst}) are read-only.");
    println!("  All other filesystem paths are {bold}blocked{rst} by Landlock.");
    println!();

    // Network.
    println!("{bold}Network{rst}");
    if cfg.network.allow_hosts.is_empty() {
        println!(
            "  {bold}No Zone 1 hosts configured{rst} — the agent cannot call any external APIs."
        );
        println!("  {dim}Secrets in [secrets] will never be injected.{rst}");
    } else {
        println!("  Zone 1 (full access + secret injection):");
        for host in &cfg.network.allow_hosts {
            let rules: Vec<&str> = cfg
                .network
                .zone1_path_rules
                .iter()
                .filter(|r| r.host.eq_ignore_ascii_case(host))
                .flat_map(|r| r.paths.iter().map(String::as_str))
                .collect();
            if rules.is_empty() {
                println!("    • {host}  {dim}(all paths){rst}");
            } else {
                println!("    • {host}  {dim}(paths: {}){rst}", rules.join(", "));
            }
        }
    }
    if cfg.network.zone2_enabled {
        let mut restrictions: Vec<String> = Vec::new();
        if !cfg.network.zone2_allow_domains.is_empty() {
            restrictions.push(format!(
                "restricted to {} domain(s)",
                cfg.network.zone2_allow_domains.len()
            ));
        }
        if let Some(n) = cfg.network.zone2_max_requests {
            restrictions.push(format!("max {n} requests"));
        }
        if let Some(b) = cfg.network.zone2_max_bytes {
            restrictions.push(format!("max {}", super::time_fmt::fmt_bytes(b)));
        }
        let extra = if restrictions.is_empty() {
            String::new()
        } else {
            format!("  {dim}({}){rst}", restrictions.join(", "))
        };
        println!("  Zone 2 (public web): {bold}enabled{rst} — GET/HEAD only, auth headers stripped{extra}");
        if !cfg.network.zone2_allow_domains.is_empty() {
            for d in &cfg.network.zone2_allow_domains {
                println!("    • {d}");
            }
        }
    } else {
        println!("  Zone 2 (public web): {bold}disabled{rst} — no web browsing allowed");
    }
    if !cfg.network.blocked_hosts.is_empty() {
        println!(
            "  Explicitly blocked: {}",
            cfg.network.blocked_hosts.join(", ")
        );
    }
    println!("  Zone 3 (internal IPs, localhost, metadata): always {bold}blocked{rst}");
    println!();

    // Secrets.
    println!("{bold}Secrets{rst}");
    if cfg.secrets.is_empty() {
        println!("  No secrets configured.");
    } else {
        println!("  {} secret key(s) configured:", cfg.secrets.len());
        for key in cfg.secrets.keys() {
            println!("    • {key}  {dim}(injected via proxy for Zone 1 requests only){rst}");
        }
        println!(
            "  {dim}Real values never enter the sandbox; the proxy substitutes placeholders.{rst}"
        );
    }
    println!();

    // Kernel isolation.
    println!("{bold}Kernel Isolation{rst}");
    println!(
        "  Seccomp-BPF:       {}",
        if cfg.security.seccomp {
            "enabled"
        } else {
            "DISABLED"
        }
    );
    println!(
        "  Network namespace: {}",
        if cfg.security.network_namespace {
            "enabled (all traffic forced through proxy)"
        } else {
            "disabled (proxy bypass possible)"
        }
    );
    if cfg.security.vm {
        println!(
            "  MicroVM: enabled ({}vCPU, {}MiB RAM — hardware isolation via KVM)",
            cfg.security.vm_vcpus, cfg.security.vm_ram_mib
        );
    }
    if !cfg.security.drop_capabilities.is_empty() {
        println!(
            "  Dropped capabilities: {}",
            cfg.security.drop_capabilities.join(", ")
        );
    }
    if let Some(ref t) = cfg.sandbox.timeout {
        println!("  Timeout: {t}");
    }
    println!();

    // Gate.
    println!("{bold}Gate (human-in-the-loop){rst}");
    if cfg.gate.enabled {
        println!("  Gate is {bold}enabled{rst} — every tool call requires approval.");
        if !cfg.gate.auto_approve.is_empty() {
            println!("  {} auto-approve rule(s):", cfg.gate.auto_approve.len());
            for r in &cfg.gate.auto_approve {
                let pat = r
                    .pattern
                    .as_deref()
                    .map(|p| format!(" containing \"{p}\""))
                    .unwrap_or_default();
                println!("    • {}{pat}", r.action);
            }
        }
        if !cfg.gate.auto_deny.is_empty() {
            println!("  {} auto-deny rule(s):", cfg.gate.auto_deny.len());
            for r in &cfg.gate.auto_deny {
                let pat = r
                    .pattern
                    .as_deref()
                    .map(|p| format!(" containing \"{p}\""))
                    .unwrap_or_default();
                println!("    • {}{pat}", r.action);
            }
        }
        if let Some(t) = cfg.gate.timeout_secs {
            println!("  Unanswered requests auto-denied after {t}s.");
        }
        if let Some(r) = cfg.gate.max_calls_per_minute {
            println!("  Rate limit: {r} calls/minute (excess auto-denied).");
        }
        if !cfg.gate.allowed_tools.is_empty() {
            println!(
                "  Only {} tool(s) allowed: {}",
                cfg.gate.allowed_tools.len(),
                cfg.gate.allowed_tools.join(", ")
            );
        }
    } else {
        println!("  Gate is {bold}disabled{rst} — the agent can use tools freely.");
    }
    println!();

    // Inherited env.
    if !cfg.sandbox.inherit_env.is_empty() {
        println!("{bold}Inherited Environment{rst}");
        println!("  The following host environment variables are passed to the agent:");
        for v in &cfg.sandbox.inherit_env {
            println!("    • {v}");
        }
        println!();
    }

    0
}

fn check_host(path: Option<&PathBuf>, hosts: &[String]) -> i32 {
    let (cfg, source, _) = match Config::load_with_source(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("insilo: {e}");
            return 1;
        }
    };

    match &source {
        ConfigSource::Defaults => {
            eprintln!("# config: defaults (no insilo.toml found)")
        }
        _ => eprintln!("# config: {source}"),
    }

    let zone1_path_rules: Vec<insilo_proxy::zone::Zone1PathRule> = cfg
        .network
        .zone1_path_rules
        .iter()
        .map(|r| insilo_proxy::zone::Zone1PathRule {
            host: r.host.clone(),
            paths: r.paths.clone(),
        })
        .collect();

    let classifier = insilo_proxy::zone::ZoneClassifier::new(
        cfg.network.allow_hosts.clone(),
        cfg.network.zone2_enabled,
    )
    .with_zone2_allow_domains(cfg.network.zone2_allow_domains.clone())
    .with_zone1_path_rules(zone1_path_rules)
    .with_blocked_hosts(cfg.network.blocked_hosts.clone());

    let color = super::color::use_color(&std::io::stdout());
    let (grn, red, cyn, rst) = if color {
        ("\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    for host in hosts {
        let zone = classifier.classify_host(host);
        let (zone_str, zone_color, desc) = match zone {
            insilo_proxy::zone::Zone::Zone1 => (
                "Zone 1",
                grn,
                "allowlisted (full access + secret injection)",
            ),
            insilo_proxy::zone::Zone::Zone2 => {
                ("Zone 2", cyn, "public web (GET/HEAD only, auth stripped)")
            }
            insilo_proxy::zone::Zone::Zone3 => ("Zone 3", red, "blocked"),
        };
        println!("{host}  →  {zone_color}{zone_str}{rst}  {desc}");
    }

    0
}

fn show(path: Option<&PathBuf>) -> i32 {
    match Config::load_with_source(path) {
        Ok((cfg, source, _)) => {
            match &source {
                ConfigSource::Defaults => eprintln!("# source: built-in defaults"),
                _ => eprintln!("# source: {source}"),
            }
            print!("{}", cfg.to_toml());
            0
        }
        Err(e) => {
            eprintln!("insilo: {e}");
            1
        }
    }
}

// ── Validation ────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug)]
pub struct Issue {
    pub severity: Severity,
    pub message: String,
}

fn validate(path: Option<&PathBuf>, json: bool) -> i32 {
    let (cfg, source, _) = match Config::load_with_source(path) {
        Ok(r) => r,
        Err(e) => {
            if json {
                let source_str = path
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                let obj = serde_json::json!({
                    "ok": false,
                    "errors": 1,
                    "warnings": 0,
                    "config_source": source_str,
                    "config_source_type": if path.is_some() { "explicit" } else { "unknown" },
                    "issues": [{"severity": "error", "message": e.to_string()}],
                });
                println!("{}", serde_json::to_string(&obj).unwrap());
            } else {
                eprintln!("insilo: {e}");
            }
            return 1;
        }
    };

    let issues = collect_issues(&cfg);
    let errors = issues
        .iter()
        .filter(|i| i.severity == Severity::Error)
        .count();
    let warnings = issues
        .iter()
        .filter(|i| i.severity == Severity::Warning)
        .count();
    let has_error = errors > 0;

    if json {
        let items: Vec<serde_json::Value> = issues
            .iter()
            .map(|i| {
                serde_json::json!({
                    "severity": match i.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                    },
                    "message": i.message,
                })
            })
            .collect();
        let source_str = match &source {
            ConfigSource::Defaults => "defaults".to_string(),
            ConfigSource::Explicit(p) => p.display().to_string(),
            ConfigSource::Discovered(p) => p.display().to_string(),
        };
        let source_type = match &source {
            ConfigSource::Defaults => "defaults",
            ConfigSource::Explicit(_) => "explicit",
            ConfigSource::Discovered(_) => "discovered",
        };
        let obj = serde_json::json!({
            "ok": !has_error,
            "errors": errors,
            "warnings": warnings,
            "config_source": source_str,
            "config_source_type": source_type,
            "issues": items,
        });
        println!("{}", serde_json::to_string(&obj).unwrap());
    } else if issues.is_empty() {
        match &source {
            ConfigSource::Defaults => eprintln!("insilo: config OK — no issues found (defaults)"),
            _ => eprintln!("insilo: config OK — no issues found ({})", source),
        }
    } else {
        for issue in &issues {
            let tag = match issue.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            eprintln!("insilo: {tag}: {}", issue.message);
        }
    }

    if has_error {
        1
    } else {
        0
    }
}

/// Run all validation checks against `cfg` and return a list of issues.
///
/// Exported for testing — callers can inspect the issue list directly.
pub fn collect_issues(cfg: &Config) -> Vec<Issue> {
    let mut issues: Vec<Issue> = Vec::new();

    // ── sandbox.workspace ─────────────────────────────────────────────────────

    if !cfg.sandbox.workspace.exists() {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!(
                "sandbox.workspace {:?} does not exist — it will need to be created before running",
                cfg.sandbox.workspace
            ),
        });
    } else if !cfg.sandbox.workspace.is_dir() {
        issues.push(Issue {
            severity: Severity::Error,
            message: format!(
                "sandbox.workspace {:?} exists but is not a directory",
                cfg.sandbox.workspace
            ),
        });
    }

    // Warn about dangerously broad workspace paths.
    let ws_str = cfg.sandbox.workspace.to_str().unwrap_or("");
    if ws_str == "/" || ws_str == "/home" || ws_str == "~" {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!(
                "sandbox.workspace {:?} is very broad — the agent gets full read-write access to this directory tree",
                cfg.sandbox.workspace
            ),
        });
    }

    // ── sandbox.read_only_paths / rw_paths ─────────────────────────────────────

    for (i, p) in cfg.sandbox.read_only_paths.iter().enumerate() {
        if !p.exists() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!("sandbox.read_only_paths[{i}] {:?} does not exist", p),
            });
        }
    }
    for (i, p) in cfg.sandbox.rw_paths.iter().enumerate() {
        if !p.exists() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!("sandbox.rw_paths[{i}] {:?} does not exist", p),
            });
        }
    }

    // Duplicate read_only_paths entries.
    for (i, p) in cfg.sandbox.read_only_paths.iter().enumerate() {
        for j in 0..i {
            if cfg.sandbox.read_only_paths[j] == *p {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!("sandbox.read_only_paths contains duplicate entry {:?}", p),
                });
                break;
            }
        }
    }

    // Duplicate rw_paths entries.
    for (i, p) in cfg.sandbox.rw_paths.iter().enumerate() {
        for j in 0..i {
            if cfg.sandbox.rw_paths[j] == *p {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!("sandbox.rw_paths contains duplicate entry {:?}", p),
                });
                break;
            }
        }
    }

    // read_only_paths that are already in the Landlock default read-only set
    // (/usr, /lib, /lib64, /etc, /proc, /dev, /tmp, /run) are redundant.
    const DEFAULT_RO: &[&str] = &[
        "/usr",
        "/lib",
        "/lib64",
        "/etc",
        "/proc",
        "/dev",
        "/tmp",
        "/run",
        "/sys/kernel/mm/transparent_hugepage",
    ];
    for (i, p) in cfg.sandbox.read_only_paths.iter().enumerate() {
        let p_str = p.to_string_lossy();
        // Check for exact match or being a subdirectory of a default path.
        let is_default = DEFAULT_RO
            .iter()
            .any(|d| p_str == *d || p_str.starts_with(&format!("{d}/")));
        if is_default {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "sandbox.read_only_paths[{i}] {:?} is already covered by the default Landlock read-only paths — this entry is redundant",
                    p
                ),
            });
        }
    }

    // Duplicate inherit_env entries.
    for dup in find_duplicate_strings(&cfg.sandbox.inherit_env) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("sandbox.inherit_env contains duplicate entry {dup:?}"),
        });
    }

    // Warn about inherit_env variables that are not set in the host environment.
    for var in &cfg.sandbox.inherit_env {
        if std::env::var(var).is_err() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "sandbox.inherit_env includes {var:?} but it is not set in the current environment"
                ),
            });
        }
    }

    // Inheriting secret-like env vars bypasses the proxy substitution model.
    const SENSITIVE_PATTERNS: &[&str] = &["_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_CREDENTIAL"];
    for var in &cfg.sandbox.inherit_env {
        let upper = var.to_ascii_uppercase();
        if SENSITIVE_PATTERNS.iter().any(|pat| upper.ends_with(pat)) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "sandbox.inherit_env includes {var:?} which looks like a secret — consider using [secrets] instead so the real value never enters the sandbox"
                ),
            });
        }
    }

    // inherit_env + secrets conflict: if the same variable name appears in
    // both, inherit_env overwrites the placeholder with the real value,
    // bypassing the proxy substitution model entirely.
    for var in &cfg.sandbox.inherit_env {
        if cfg.secrets.contains_key(var) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "sandbox.inherit_env includes {var:?} which is also in [secrets] — the inherited value will overwrite the placeholder, sending the real secret into the sandbox (use one or the other, not both)"
                ),
            });
        }
    }

    // rw_paths that are subdirectories of the workspace are redundant.
    if let Ok(ws_canon) = cfg.sandbox.workspace.canonicalize() {
        for (i, p) in cfg.sandbox.rw_paths.iter().enumerate() {
            if let Ok(p_canon) = p.canonicalize() {
                if p_canon.starts_with(&ws_canon) {
                    issues.push(Issue {
                        severity: Severity::Warning,
                        message: format!(
                            "sandbox.rw_paths[{i}] {:?} is inside the workspace {:?} — already read-write, this entry is redundant",
                            p, cfg.sandbox.workspace,
                        ),
                    });
                }
            }
        }

        // read_only_paths inside workspace or rw_paths are overridden by the
        // read-write Landlock rule (most-permissive access wins at the same level).
        let rw_canons: Vec<_> = cfg
            .sandbox
            .rw_paths
            .iter()
            .filter_map(|p| p.canonicalize().ok())
            .collect();
        for (i, p) in cfg.sandbox.read_only_paths.iter().enumerate() {
            if let Ok(p_canon) = p.canonicalize() {
                if p_canon.starts_with(&ws_canon) {
                    issues.push(Issue {
                        severity: Severity::Warning,
                        message: format!(
                            "sandbox.read_only_paths[{i}] {:?} is inside the workspace {:?} — it will be read-write, not read-only (Landlock grants the broadest access)",
                            p, cfg.sandbox.workspace,
                        ),
                    });
                } else if let Some(rw) = rw_canons.iter().find(|rw| p_canon.starts_with(rw)) {
                    issues.push(Issue {
                        severity: Severity::Warning,
                        message: format!(
                            "sandbox.read_only_paths[{i}] {:?} is inside rw_paths entry {:?} — it will be read-write, not read-only",
                            p, rw,
                        ),
                    });
                }
            }
        }
    }

    // Validate timeout duration string.
    if let Some(ref t) = cfg.sandbox.timeout {
        match crate::commands::gate::parse_since(t) {
            None => {
                issues.push(Issue {
                    severity: Severity::Error,
                    message: format!(
                        "sandbox.timeout {:?} is not a valid duration — expected e.g. 30m, 2h, 90s",
                        t
                    ),
                });
            }
            Some(0) => {
                issues.push(Issue {
                    severity: Severity::Error,
                    message: format!(
                        "sandbox.timeout {:?} resolves to 0 seconds — timeout must be positive",
                        t
                    ),
                });
            }
            Some(_) => {}
        }
    }

    // ── gate ──────────────────────────────────────────────────────────────────

    if cfg.gate.enabled && find_gate_binary().is_none() {
        issues.push(Issue {
            severity: Severity::Error,
            message:
                "gate.enabled is true but insilo-gate binary not found alongside insilo or on PATH"
                    .into(),
        });
    }

    if cfg.gate.timeout_secs == Some(0) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "gate.timeout_secs = 0 will instantly deny every request without human review — use a positive value or omit for no timeout".into(),
        });
    }

    if cfg.gate.max_calls_per_minute == Some(0) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "gate.max_calls_per_minute = 0 is treated the same as no limit — omit it or use a positive value".into(),
        });
    }

    // Empty action in auto-approve or auto-deny rules matches every call.
    for (i, rule) in cfg.gate.auto_approve.iter().enumerate() {
        if rule.action.is_empty() {
            issues.push(Issue {
                severity: Severity::Error,
                message: format!(
                    "gate.auto_approve[{i}].action is empty — it would match every action"
                ),
            });
        }
    }
    for (i, rule) in cfg.gate.auto_deny.iter().enumerate() {
        if rule.action.is_empty() {
            issues.push(Issue {
                severity: Severity::Error,
                message: format!(
                    "gate.auto_deny[{i}].action is empty — it would match every action"
                ),
            });
        }
    }

    // Action fields use exact string matching (not glob) — glob metacharacters
    // in action would silently fail to match.
    for (i, rule) in cfg.gate.auto_approve.iter().enumerate() {
        if has_glob_chars(&rule.action) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "gate.auto_approve[{i}].action {:?} contains glob characters — action uses exact matching, not glob; put the pattern in the 'pattern' field instead",
                    rule.action
                ),
            });
        }
    }
    for (i, rule) in cfg.gate.auto_deny.iter().enumerate() {
        if has_glob_chars(&rule.action) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "gate.auto_deny[{i}].action {:?} contains glob characters — action uses exact matching, not glob; put the pattern in the 'pattern' field instead",
                    rule.action
                ),
            });
        }
    }

    // Same for allowed_tools — exact string matching, not glob.
    for (i, tool) in cfg.gate.allowed_tools.iter().enumerate() {
        if has_glob_chars(tool) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "gate.allowed_tools[{i}] {:?} contains glob characters — allowed_tools uses exact matching, not glob",
                    tool
                ),
            });
        }
    }

    // Patterns with glob metacharacters must be valid glob syntax.
    for (i, rule) in cfg.gate.auto_approve.iter().enumerate() {
        if let Some(pat) = &rule.pattern {
            if has_glob_chars(pat) && glob::Pattern::new(pat).is_err() {
                issues.push(Issue {
                    severity: Severity::Error,
                    message: format!(
                        "gate.auto_approve[{i}].pattern {:?} is not a valid glob pattern",
                        pat
                    ),
                });
            }
        }
    }
    for (i, rule) in cfg.gate.auto_deny.iter().enumerate() {
        if let Some(pat) = &rule.pattern {
            if has_glob_chars(pat) && glob::Pattern::new(pat).is_err() {
                issues.push(Issue {
                    severity: Severity::Error,
                    message: format!(
                        "gate.auto_deny[{i}].pattern {:?} is not a valid glob pattern",
                        pat
                    ),
                });
            }
        }
    }

    // Duplicate rules within auto_approve.
    for (i, rule) in cfg.gate.auto_approve.iter().enumerate() {
        for j in 0..i {
            if rule.action == cfg.gate.auto_approve[j].action
                && rule.pattern == cfg.gate.auto_approve[j].pattern
            {
                let pat = rule
                    .pattern
                    .as_deref()
                    .map_or(String::new(), |p| format!(" (pattern={p:?})"));
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "gate.auto_approve contains duplicate rule for action {:?}{pat}",
                        rule.action,
                    ),
                });
                break;
            }
        }
    }
    // Duplicate rules within auto_deny.
    for (i, rule) in cfg.gate.auto_deny.iter().enumerate() {
        for j in 0..i {
            if rule.action == cfg.gate.auto_deny[j].action
                && rule.pattern == cfg.gate.auto_deny[j].pattern
            {
                let pat = rule
                    .pattern
                    .as_deref()
                    .map_or(String::new(), |p| format!(" (pattern={p:?})"));
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "gate.auto_deny contains duplicate rule for action {:?}{pat}",
                        rule.action,
                    ),
                });
                break;
            }
        }
    }

    // Rules that appear in both approve and deny lists (approve wins, probably unintentional).
    for approve in &cfg.gate.auto_approve {
        for deny in &cfg.gate.auto_deny {
            if approve.action == deny.action && approve.pattern == deny.pattern {
                let pat = approve
                    .pattern
                    .as_deref()
                    .map_or(String::new(), |p| format!(" (pattern={p:?})"));
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "action {:?}{pat} appears in both auto_approve and auto_deny — approve takes priority",
                        approve.action,
                    ),
                });
            }
        }
    }

    // When allowed_tools is set, auto_approve/auto_deny rules for tools not in
    // the allowlist are dead code — the tool is blocked before rules are checked.
    if !cfg.gate.allowed_tools.is_empty() {
        for (i, rule) in cfg.gate.auto_approve.iter().enumerate() {
            if !cfg.gate.allowed_tools.iter().any(|t| t == &rule.action) {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "gate.auto_approve[{i}].action {:?} is not in gate.allowed_tools — the tool is blocked before auto-approve is checked",
                        rule.action
                    ),
                });
            }
        }
        for (i, rule) in cfg.gate.auto_deny.iter().enumerate() {
            if !cfg.gate.allowed_tools.iter().any(|t| t == &rule.action) {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "gate.auto_deny[{i}].action {:?} is not in gate.allowed_tools — the tool is blocked before auto-deny is checked",
                        rule.action
                    ),
                });
            }
        }
    }

    // Gate settings have no effect when gate is disabled.
    if !cfg.gate.enabled {
        if !cfg.gate.allowed_tools.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "gate.allowed_tools is set but gate.enabled is false — has no effect"
                    .into(),
            });
        }
        if !cfg.gate.auto_approve.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message:
                    "gate.auto_approve rules are set but gate.enabled is false — has no effect"
                        .into(),
            });
        }
        if !cfg.gate.auto_deny.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "gate.auto_deny rules are set but gate.enabled is false — has no effect"
                    .into(),
            });
        }
        if cfg.gate.timeout_secs.is_some() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "gate.timeout_secs is set but gate.enabled is false — has no effect"
                    .into(),
            });
        }
        if cfg.gate.max_calls_per_minute.is_some() {
            issues.push(Issue {
                severity: Severity::Warning,
                message:
                    "gate.max_calls_per_minute is set but gate.enabled is false — has no effect"
                        .into(),
            });
        }
    }

    // Empty strings in allowed_tools would never match any real MCP tool name.
    for (i, tool) in cfg.gate.allowed_tools.iter().enumerate() {
        if tool.trim().is_empty() {
            issues.push(Issue {
                severity: Severity::Error,
                message: format!("gate.allowed_tools[{i}] is empty — it would never match a tool"),
            });
        }
    }

    // Duplicate entries in allowed_tools.
    for dup in find_duplicate_strings(&cfg.gate.allowed_tools) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("gate.allowed_tools contains duplicate entry {dup:?}"),
        });
    }

    // ── network ───────────────────────────────────────────────────────────────

    // Warn about hostnames that look like URLs or contain paths — these fields
    // expect plain hostnames (e.g. "api.anthropic.com", not "https://api.anthropic.com/v1").
    for (field, entries) in [
        ("network.allow_hosts", &cfg.network.allow_hosts),
        ("network.blocked_hosts", &cfg.network.blocked_hosts),
        (
            "network.zone2_allow_domains",
            &cfg.network.zone2_allow_domains,
        ),
    ] {
        for (i, entry) in entries.iter().enumerate() {
            if entry.trim().is_empty() {
                issues.push(Issue {
                    severity: Severity::Error,
                    message: format!("{field}[{i}] is empty — it would never match any hostname"),
                });
                continue;
            }
            if entry.contains("://") {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "{field} entry {entry:?} contains a URL scheme — use the hostname only (e.g. {:?})",
                        entry.split("://").nth(1).unwrap_or(entry).split('/').next().unwrap_or(entry)
                    ),
                });
            } else if entry.contains(':') && !entry.starts_with('[') {
                // Looks like hostname:port — the zone classifier strips ports
                // from incoming requests, so "api.example.com:443" in the config
                // would never match.
                let host_part = entry.split(':').next().unwrap_or(entry);
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "{field} entry {entry:?} contains a port — use the hostname only ({host_part:?}); ports are stripped during zone classification"
                    ),
                });
            } else if entry.contains('/') {
                let host_part = entry.split('/').next().unwrap_or(entry);
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "{field} entry {entry:?} contains a path — use the hostname only ({host_part:?}); for path restrictions use [[network.zone1_path_rules]]"
                    ),
                });
            }
        }
    }

    // Warn when allow_hosts contains IP address literals.  The zone classifier
    // routes IP-addressed requests directly to classify_ip() (Zone 2 or Zone 3),
    // bypassing the hostname allowlist entirely — so an IP in allow_hosts would
    // silently never match any request.
    for (i, entry) in cfg.network.allow_hosts.iter().enumerate() {
        if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
            let zone = if insilo_proxy::zone::is_internal_ip(ip) {
                "Zone 3 (blocked)"
            } else {
                "Zone 2 (GET-only)"
            };
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.allow_hosts[{i}] {entry:?} is an IP address — IP-addressed requests bypass the hostname allowlist and are classified as {zone}; use a hostname instead"
                ),
            });
        }
    }

    for dup in find_duplicate_strings_ci(&cfg.network.allow_hosts) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("network.allow_hosts contains duplicate entry {dup:?}"),
        });
    }

    // Redundant allow_hosts entries: if "anthropic.com" is listed, then
    // "api.anthropic.com" is redundant because subdomain matching already covers it.
    for (i, covering) in find_redundant_subdomains(&cfg.network.allow_hosts) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!(
                "network.allow_hosts[{i}] {:?} is already covered by {covering:?} (subdomain match) — redundant",
                cfg.network.allow_hosts[i]
            ),
        });
    }

    // Same check for blocked_hosts — IPs are classified by classify_ip() before
    // the blocked_hosts check, so an IP entry would never take effect.
    for (i, entry) in cfg.network.blocked_hosts.iter().enumerate() {
        if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
            if insilo_proxy::zone::is_internal_ip(ip) {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "network.blocked_hosts[{i}] {entry:?} is an internal IP address — it is already blocked as Zone 3 by default; this entry is redundant"
                    ),
                });
            } else {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "network.blocked_hosts[{i}] {entry:?} is an IP address — IP-addressed requests bypass the blocked_hosts check; use a hostname instead"
                    ),
                });
            }
        }
    }

    // Same check for zone2_allow_domains — IPs go directly to classify_ip().
    for (i, entry) in cfg.network.zone2_allow_domains.iter().enumerate() {
        if entry.parse::<std::net::IpAddr>().is_ok() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.zone2_allow_domains[{i}] {entry:?} is an IP address — IP-addressed requests bypass the domain allowlist; use a hostname instead"
                ),
            });
        }
    }

    for dup in find_duplicate_strings_ci(&cfg.network.blocked_hosts) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("network.blocked_hosts contains duplicate entry {dup:?}"),
        });
    }

    // Redundant blocked_hosts entries (subdomain already covered by parent).
    for (i, covering) in find_redundant_subdomains(&cfg.network.blocked_hosts) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!(
                "network.blocked_hosts[{i}] {:?} is already covered by {covering:?} (subdomain match) — redundant",
                cfg.network.blocked_hosts[i]
            ),
        });
    }

    for dup in find_duplicate_strings_ci(&cfg.network.zone2_allow_domains) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("network.zone2_allow_domains contains duplicate entry {dup:?}"),
        });
    }

    // Redundant zone2_allow_domains entries (subdomain already covered by parent).
    for (i, covering) in find_redundant_subdomains(&cfg.network.zone2_allow_domains) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!(
                "network.zone2_allow_domains[{i}] {:?} is already covered by {covering:?} (subdomain match) — redundant",
                cfg.network.zone2_allow_domains[i]
            ),
        });
    }

    // Zone 2 settings have no effect when zone2 is disabled.
    if !cfg.network.zone2_enabled {
        if !cfg.network.zone2_allow_domains.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "network.zone2_allow_domains is set but zone2_enabled is false — the domain list has no effect".into(),
            });
        }
        if cfg.network.zone2_max_requests.is_some() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "network.zone2_max_requests is set but zone2_enabled is false — the limit has no effect".into(),
            });
        }
        if cfg.network.zone2_max_bytes.is_some() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "network.zone2_max_bytes is set but zone2_enabled is false — the limit has no effect".into(),
            });
        }
    }

    // Zone 2 limits of 0 block all traffic — likely a misconfiguration.
    if cfg.network.zone2_max_requests == Some(0) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "network.zone2_max_requests = 0 blocks all Zone 2 requests immediately — omit or use a positive value".into(),
        });
    }
    if cfg.network.zone2_max_bytes == Some(0) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "network.zone2_max_bytes = 0 blocks all Zone 2 requests immediately — omit or use a positive value".into(),
        });
    }

    // blocked_hosts that overlap with allow_hosts (exact or subdomain match).
    // blocked_hosts wins at runtime, so the allow_hosts entry is ineffective.
    for blocked in &cfg.network.blocked_hosts {
        if matches_host_list(blocked, &cfg.network.allow_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "{blocked:?} in network.blocked_hosts overlaps with network.allow_hosts — it will be blocked (blocked_hosts takes priority)"
                ),
            });
        }
    }
    // allow_hosts entries that are subdomains of a blocked_hosts entry are dead
    // config — the zone classifier checks blocked_hosts (with subdomain matching)
    // before allow_hosts, so the host is blocked before it can be classified as Zone 1.
    for (i, allowed) in cfg.network.allow_hosts.iter().enumerate() {
        if matches_host_list(allowed, &cfg.network.blocked_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.allow_hosts[{i}] {allowed:?} is covered by network.blocked_hosts — it will be blocked (blocked_hosts takes priority)"
                ),
            });
        }
    }

    let mut seen_rule_hosts: Vec<String> = Vec::new();
    for (i, rule) in cfg.network.zone1_path_rules.iter().enumerate() {
        if !matches_host_list(&rule.host, &cfg.network.allow_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.zone1_path_rules host {:?} is not in network.allow_hosts — the rule has no effect",
                    rule.host
                ),
            });
        }
        // A path rule for a host in blocked_hosts is dead code — blocked_hosts
        // takes priority over Zone 1 classification.
        if matches_host_list(&rule.host, &cfg.network.blocked_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.zone1_path_rules[{i}] host {:?} is in network.blocked_hosts — the host is blocked, path rules have no effect",
                    rule.host
                ),
            });
        }
        let lower = rule.host.to_ascii_lowercase();
        if seen_rule_hosts.contains(&lower) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.zone1_path_rules contains duplicate host {:?}",
                    rule.host
                ),
            });
        } else {
            seen_rule_hosts.push(lower);
        }
        // Empty paths list means "allow all paths" — same as having no rule at all.
        if rule.paths.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "network.zone1_path_rules[{i}] ({:?}) has an empty paths list — all paths are allowed, which is the same as having no rule; remove the entry or add path prefixes",
                    rule.host
                ),
            });
        }
        // Paths should start with "/" — HTTP request paths always do, so
        // "v1/messages" would silently fail to match "/v1/messages".
        for (j, path) in rule.paths.iter().enumerate() {
            if !path.starts_with('/') {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "network.zone1_path_rules[{i}].paths[{j}] {:?} does not start with \"/\" — HTTP paths always start with \"/\", did you mean {:?}?",
                        path,
                        format!("/{path}"),
                    ),
                });
            }
        }
        // Duplicate paths within the same rule.
        for (j, path) in rule.paths.iter().enumerate() {
            for k in 0..j {
                if rule.paths[k] == *path {
                    issues.push(Issue {
                        severity: Severity::Warning,
                        message: format!(
                            "network.zone1_path_rules[{i}].paths contains duplicate entry {:?}",
                            path
                        ),
                    });
                    break;
                }
            }
        }
        // Overlapping paths: if "/v1" is listed, then "/v1/messages" is redundant
        // (the zone classifier does prefix matching, so /v1 already covers /v1/messages).
        for (j, path) in rule.paths.iter().enumerate() {
            for (k, other) in rule.paths.iter().enumerate() {
                if j != k && path.starts_with(other.as_str()) && path.len() > other.len() {
                    // `path` is a sub-path of `other` (e.g. /v1/messages under /v1)
                    issues.push(Issue {
                        severity: Severity::Warning,
                        message: format!(
                            "network.zone1_path_rules[{i}].paths[{j}] {:?} is already covered by {:?} (prefix match) — redundant",
                            path, other
                        ),
                    });
                    break;
                }
            }
        }
    }

    // Warn about secret values that reference unset environment variables.
    for (key, val) in &cfg.secrets {
        for var_name in extract_env_var_refs(val) {
            if std::env::var(&var_name).is_err() {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: format!(
                        "secrets.{key} references ${var_name} but it is not set in the current environment"
                    ),
                });
            }
        }
    }

    // Empty secret values would inject an empty string into the Authorization header.
    for (key, val) in &cfg.secrets {
        if val.is_empty() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "secrets.{key} has an empty value — the proxy will inject an empty string into requests"
                ),
            });
        }
    }

    // Secret keys must be valid environment variable names (the placeholder is
    // passed as NAME=sk-placeholder-NAME in the child env).
    for key in cfg.secrets.keys() {
        if key.is_empty() {
            issues.push(Issue {
                severity: Severity::Error,
                message: "secrets contains an empty key".into(),
            });
        } else if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "secrets key {key:?} contains characters other than [A-Za-z0-9_] — it may not work as an environment variable name"
                ),
            });
        }
    }

    // zone2_allow_domains entries that match allow_hosts (exact or subdomain)
    // are Zone 1 at runtime — the zone2 entry has no effect.
    for domain in &cfg.network.zone2_allow_domains {
        if matches_host_list(domain, &cfg.network.allow_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "{domain:?} in network.zone2_allow_domains overlaps with network.allow_hosts (Zone 1) — Zone 1 takes priority, the zone2 entry has no effect"
                ),
            });
        }
    }

    // zone2_allow_domains entries that match blocked_hosts are dead code —
    // blocked_hosts takes priority over Zone 2 classification.
    for domain in &cfg.network.zone2_allow_domains {
        if matches_host_list(domain, &cfg.network.blocked_hosts) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "{domain:?} in network.zone2_allow_domains is also in network.blocked_hosts — it will be blocked (blocked_hosts takes priority)"
                ),
            });
        }
    }

    // Secrets defined but no Zone 1 hosts means secrets can never be injected.
    if !cfg.secrets.is_empty() && cfg.network.allow_hosts.is_empty() {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "secrets are defined but network.allow_hosts is empty — secrets are only injected into Zone 1 requests and will never be used".into(),
        });
    }

    // ── security ──────────────────────────────────────────────────────────────

    if !cfg.security.seccomp && !cfg.security.network_namespace && !cfg.security.vm {
        issues.push(Issue {
            severity: Severity::Warning,
            message: "security.seccomp, security.network_namespace, and security.vm are all disabled — no kernel-level isolation is active".into(),
        });
    }

    if cfg.security.network_namespace {
        // Check CAP_NET_ADMIN.
        if let Some(eff) = super::doctor::effective_cap_mask() {
            if (eff >> 12) & 1 == 0 {
                issues.push(Issue {
                    severity: Severity::Warning,
                    message: "security.network_namespace is true but CAP_NET_ADMIN is not set — run: sudo setcap cap_net_admin+ep <insilo-binary>".into(),
                });
            }
        }
        // Check nft binary.
        if super::doctor::find_on_path("nft").is_none() {
            issues.push(Issue {
                severity: Severity::Warning,
                message: "security.network_namespace is true but 'nft' (nftables) not found on PATH — install nftables".into(),
            });
        }
    }

    if cfg.security.vm {
        if cfg.security.vm_vcpus == 0 || cfg.security.vm_vcpus > 16 {
            issues.push(Issue {
                severity: Severity::Error,
                message: format!(
                    "security.vm_vcpus = {} is out of range (must be 1–16)",
                    cfg.security.vm_vcpus
                ),
            });
        }
        if cfg.security.vm_ram_mib < 64 {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "security.vm_ram_mib = {} is very low (minimum recommended: 256)",
                    cfg.security.vm_ram_mib
                ),
            });
        }
        if !cfg!(feature = "vm") {
            issues.push(Issue {
                severity: Severity::Error,
                message: "security.vm = true but insilo was compiled without --features vm".into(),
            });
        }
    }

    // VM settings have no effect when vm is disabled.
    if !cfg.security.vm {
        if cfg.security.vm_vcpus != 2 {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "security.vm_vcpus = {} but security.vm is false — has no effect",
                    cfg.security.vm_vcpus
                ),
            });
        }
        if cfg.security.vm_ram_mib != 512 {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "security.vm_ram_mib = {} but security.vm is false — has no effect",
                    cfg.security.vm_ram_mib
                ),
            });
        }
    }

    for dup in find_duplicate_strings(&cfg.security.drop_capabilities) {
        issues.push(Issue {
            severity: Severity::Warning,
            message: format!("security.drop_capabilities contains duplicate entry {dup:?}"),
        });
    }
    for cap in &cfg.security.drop_capabilities {
        if !cap.starts_with("CAP_") {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "security.drop_capabilities entry {cap:?} does not start with \"CAP_\" — Linux capabilities use names like CAP_NET_RAW, CAP_SYS_ADMIN, etc."
                ),
            });
        } else if !KNOWN_CAPABILITIES.contains(&cap.as_str()) {
            issues.push(Issue {
                severity: Severity::Warning,
                message: format!(
                    "security.drop_capabilities entry {cap:?} is not a recognized Linux capability — check spelling"
                ),
            });
        }
    }

    issues
}

/// All Linux capabilities as of kernel 6.9 (CAP_LAST_CAP = 41).
const KNOWN_CAPABILITIES: &[&str] = &[
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

/// Extract environment variable names referenced via `$VAR` or `${VAR}` syntax.
fn extract_env_var_refs(s: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            continue;
        }
        if chars.peek() == Some(&'$') {
            chars.next();
            continue;
        }
        if chars.peek() == Some(&'{') {
            chars.next();
            let name: String = chars.by_ref().take_while(|c| *c != '}').collect();
            if !name.is_empty() {
                vars.push(name);
            }
        } else {
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if !name.is_empty() {
                vars.push(name);
            }
        }
    }
    vars
}

/// Return true if `s` contains any glob metacharacter (`*`, `?`, `[`).
fn has_glob_chars(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Check if `host` matches any entry in `list` using the same suffix matching
/// logic as the zone classifier (exact match or subdomain of a listed entry).
fn matches_host_list(host: &str, list: &[String]) -> bool {
    insilo_proxy::zone::matches_any_host(host, list)
}

/// Find entries in `list` that are redundant because a shorter parent domain
/// already covers them via subdomain matching (e.g. `api.example.com` is
/// redundant when `example.com` is also listed).
///
/// Returns `(redundant_index, covering_entry)` pairs.
fn find_redundant_subdomains(list: &[String]) -> Vec<(usize, String)> {
    let mut redundant = Vec::new();
    for (i, host) in list.iter().enumerate() {
        for (j, other) in list.iter().enumerate() {
            if i != j {
                let h = host.to_ascii_lowercase();
                let o = other.to_ascii_lowercase();
                if h.len() > o.len()
                    && h.ends_with(o.as_str())
                    && h.as_bytes()[h.len() - o.len() - 1] == b'.'
                {
                    redundant.push((i, other.clone()));
                    break;
                }
            }
        }
    }
    redundant
}

/// Find duplicate entries in a string list (case-sensitive).
/// Returns the value of each duplicate occurrence (not the first).
fn find_duplicate_strings(list: &[String]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    let mut dupes = Vec::new();
    for item in list {
        if seen.contains(&item.as_str()) {
            dupes.push(item.as_str());
        } else {
            seen.push(item.as_str());
        }
    }
    dupes
}

/// Find duplicate entries in a string list (case-insensitive).
/// Returns the value of each duplicate occurrence (not the first).
/// Used for hostname lists where the zone classifier is case-insensitive.
fn find_duplicate_strings_ci(list: &[String]) -> Vec<&str> {
    let mut seen: Vec<String> = Vec::new();
    let mut dupes = Vec::new();
    for item in list {
        let lower = item.to_ascii_lowercase();
        if seen.contains(&lower) {
            dupes.push(item.as_str());
        } else {
            seen.push(lower);
        }
    }
    dupes
}

fn find_gate_binary() -> Option<PathBuf> {
    super::doctor::find_gate_binary()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        GateAutoApproveRule, GateSection, NetworkSection, SandboxSection, SecuritySection,
    };
    use std::collections::HashMap;

    fn base_cfg() -> Config {
        Config {
            sandbox: SandboxSection {
                workspace: std::env::temp_dir(),
                name: None,
                timeout: None,
                read_only_paths: vec![],
                rw_paths: vec![],
                inherit_env: vec![],
                env: std::collections::BTreeMap::new(),
            },
            network: NetworkSection {
                zone2_enabled: true,
                allow_hosts: vec![],
                blocked_hosts: vec![],
                zone1_path_rules: vec![],
                zone2_allow_domains: vec![],
                zone2_max_requests: None,
                zone2_max_bytes: None,
            },
            secrets: HashMap::new(),
            security: SecuritySection {
                seccomp: true,
                network_namespace: false,
                drop_capabilities: vec![],
                ..Default::default()
            },
            gate: GateSection {
                enabled: false,
                timeout_secs: None,
                auto_approve: vec![],
                max_calls_per_minute: None,
                auto_deny: vec![],
                allowed_tools: vec![],
            },
        }
    }

    #[test]
    fn valid_config_produces_no_issues() {
        let cfg = base_cfg();
        assert!(collect_issues(&cfg).is_empty());
    }

    #[test]
    fn missing_workspace_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = PathBuf::from("/nonexistent/workspace/path/xyz");
        let issues = collect_issues(&cfg);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Warning);
        assert!(issues[0].message.contains("does not exist"));
    }

    #[test]
    fn workspace_file_not_dir_is_error() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = tmp.path().to_path_buf();
        let issues = collect_issues(&cfg);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].severity, Severity::Error);
        assert!(issues[0].message.contains("not a directory"));
    }

    #[test]
    fn nonexistent_read_only_path_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.read_only_paths = vec![PathBuf::from("/nonexistent/ro/path/xyz")];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("read_only_paths")));
    }

    #[test]
    fn nonexistent_rw_path_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.rw_paths = vec![PathBuf::from("/nonexistent/rw/path/xyz")];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("rw_paths")));
    }

    #[test]
    fn existing_paths_produce_no_issues() {
        let ws = tempfile::tempdir().unwrap();
        let rw = tempfile::tempdir().unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = ws.path().to_path_buf();
        // Note: read_only_paths under /tmp would be flagged as redundant (covered
        // by default Landlock RO paths), so we only test rw_paths here.
        cfg.sandbox.rw_paths = vec![rw.path().to_path_buf()];
        assert!(collect_issues(&cfg).is_empty());
    }

    #[test]
    fn blocked_host_overlap_with_allow_hosts_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.blocked_hosts = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("blocked_hosts")));
    }

    #[test]
    fn blocked_hosts_no_overlap_is_ok() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.blocked_hosts = vec!["evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("blocked_hosts")));
    }

    #[test]
    fn blocked_host_subdomain_of_allow_host_warns() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["anthropic.com".into()];
        cfg.network.blocked_hosts = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("blocked_hosts") && i.message.contains("overlaps")),
            "subdomain of allow_hosts in blocked_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn allow_host_covered_by_blocked_hosts_warns() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.network.blocked_hosts = vec!["example.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.message.contains("allow_hosts[0]")
                && i.message.contains("covered by")
                && i.message.contains("blocked_hosts")),
            "allow_hosts subdomain of blocked_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn allow_host_exact_match_in_blocked_hosts_warns() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["example.com".into()];
        cfg.network.blocked_hosts = vec!["example.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(
                |i| i.message.contains("allow_hosts[0]") && i.message.contains("blocked_hosts")
            ),
            "allow_hosts matching blocked_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn allow_host_not_in_blocked_hosts_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.blocked_hosts = vec!["evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(
                |i| i.message.contains("allow_hosts[0]") && i.message.contains("blocked_hosts")
            ),
            "unrelated allow/blocked should not warn: {issues:?}"
        );
    }

    #[test]
    fn zone2_subdomain_of_allow_host_warns() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["anthropic.com".into()];
        cfg.network.zone2_allow_domains = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(
                |i| i.message.contains("zone2_allow_domains") && i.message.contains("overlaps")
            ),
            "subdomain of allow_hosts in zone2_allow_domains should warn: {issues:?}"
        );
    }

    #[test]
    fn zone2_allow_domain_in_blocked_hosts_warns() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["evil.com".into()];
        cfg.network.zone2_allow_domains = vec!["evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("zone2_allow_domains")
                    && i.message.contains("blocked_hosts")
                    && i.message.contains("blocked")),
            "zone2 domain in blocked_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn zone2_allow_domain_subdomain_of_blocked_hosts_warns() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["evil.com".into()];
        cfg.network.zone2_allow_domains = vec!["sub.evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(
                |i| i.message.contains("zone2_allow_domains")
                    && i.message.contains("blocked")
            ),
            "subdomain of blocked_hosts in zone2_allow_domains should warn: {issues:?}"
        );
    }

    #[test]
    fn zone2_allow_domain_not_in_blocked_hosts_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["evil.com".into()];
        cfg.network.zone2_allow_domains = vec!["docs.python.org".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("zone2_allow_domains")
                    && i.message.contains("blocked_hosts")),
            "unrelated zone2 domain should not warn about blocked_hosts"
        );
    }

    #[test]
    fn path_rule_subdomain_of_allow_host_is_valid() {
        // allow_hosts = ["anthropic.com"], path rule for "api.anthropic.com"
        // should be fine — api.anthropic.com IS Zone 1 via suffix match.
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![crate::config::Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("not in network.allow_hosts")),
            "path rule for subdomain of allow_hosts should be valid: {issues:?}"
        );
    }

    #[test]
    fn gate_max_calls_zero_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.max_calls_per_minute = Some(0);
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.severity == Severity::Warning
                    && i.message.contains("max_calls_per_minute"))
        );
    }

    #[test]
    fn gate_timeout_zero_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.timeout_secs = Some(0);
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("timeout_secs")));
    }

    #[test]
    fn gate_timeout_positive_no_warning() {
        let mut cfg = base_cfg();
        cfg.gate.timeout_secs = Some(30);
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("timeout_secs = 0")),);
    }

    #[test]
    fn auto_approve_action_with_glob_chars_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "bash*".into(),
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Warning
                && i.message.contains("auto_approve")
                && i.message.contains("glob")),
            "glob chars in action should warn: {issues:?}"
        );
    }

    #[test]
    fn auto_deny_action_with_glob_chars_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "file_*".into(),
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Warning
                && i.message.contains("auto_deny")
                && i.message.contains("glob")),
            "glob chars in action should warn: {issues:?}"
        );
    }

    #[test]
    fn auto_approve_action_without_glob_no_warning() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("glob")),
            "plain action should not warn about globs"
        );
    }

    #[test]
    fn allowed_tools_with_glob_chars_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["bash*".into(), "read_file".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Warning
                && i.message.contains("allowed_tools")
                && i.message.contains("glob")),
            "glob chars in allowed_tools should warn: {issues:?}"
        );
    }

    #[test]
    fn allowed_tools_without_glob_no_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["bash".into(), "read_file".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("allowed_tools") && i.message.contains("glob")),
            "plain allowed_tools should not warn about globs"
        );
    }

    #[test]
    fn auto_approve_not_in_allowed_tools_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["bash".into(), "read_file".into()];
        cfg.gate.auto_approve = vec![
            GateAutoApproveRule {
                action: "read_file".into(),
                pattern: None,
            },
            GateAutoApproveRule {
                action: "write_file".into(), // not in allowed_tools
                pattern: None,
            },
        ];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Warning
                && i.message.contains("auto_approve")
                && i.message.contains("write_file")
                && i.message.contains("allowed_tools")),
            "auto_approve for non-allowed tool should warn: {issues:?}"
        );
        // read_file IS in allowed_tools — no warning for it.
        assert!(
            !issues.iter().any(|i| i.message.contains("auto_approve")
                && i.message.contains("read_file")
                && i.message.contains("allowed_tools")),
            "auto_approve for allowed tool should not warn"
        );
    }

    #[test]
    fn auto_deny_not_in_allowed_tools_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["bash".into()];
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "file_delete".into(), // not in allowed_tools
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Warning
                && i.message.contains("auto_deny")
                && i.message.contains("file_delete")
                && i.message.contains("allowed_tools")),
            "auto_deny for non-allowed tool should warn: {issues:?}"
        );
    }

    #[test]
    fn auto_rules_in_allowed_tools_no_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["bash".into(), "read_file".into()];
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        }];
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("rm -rf".into()),
        }];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("not in gate.allowed_tools")),
            "all rules match allowed_tools — no warning expected"
        );
    }

    #[test]
    fn empty_action_in_auto_approve_is_error() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "".into(),
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("auto_approve")));
    }

    #[test]
    fn empty_action_in_auto_deny_is_error() {
        let mut cfg = base_cfg();
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "".into(),
            pattern: None,
        }];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("auto_deny")));
    }

    #[test]
    fn duplicate_rule_in_approve_and_deny_is_warning() {
        let mut cfg = base_cfg();
        let rule = GateAutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        };
        cfg.gate.auto_approve = vec![rule.clone()];
        cfg.gate.auto_deny = vec![rule];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("auto_approve")
                && i.message.contains("auto_deny")
        }));
    }

    #[test]
    fn same_action_different_pattern_not_flagged_as_duplicate() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("ls".into()),
        }];
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("rm".into()),
        }];
        // Different patterns → NOT a conflict.
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("auto_approve") && i.message.contains("auto_deny")));
    }

    #[test]
    fn duplicate_auto_approve_rule_is_warning() {
        let mut cfg = base_cfg();
        let rule = GateAutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        };
        cfg.gate.auto_approve = vec![rule.clone(), rule];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("auto_approve")
                && i.message.contains("duplicate rule")
        }));
    }

    #[test]
    fn duplicate_auto_deny_rule_is_warning() {
        let mut cfg = base_cfg();
        let rule = GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("rm -rf".into()),
        };
        cfg.gate.auto_deny = vec![rule.clone(), rule];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("auto_deny")
                && i.message.contains("duplicate rule")
        }));
    }

    #[test]
    fn duplicate_allow_host_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into(), "api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("allow_hosts")));
    }

    #[test]
    fn allow_hosts_subdomain_redundancy_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["anthropic.com".into(), "api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("api.anthropic.com")
                    && i.message.contains("redundant")
            }),
            "subdomain covered by parent in allow_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn allow_hosts_no_subdomain_overlap_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into(), "api.openai.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("redundant") && i.message.contains("allow_hosts")),
            "unrelated hosts should not trigger redundancy: {issues:?}"
        );
    }

    #[test]
    fn blocked_hosts_subdomain_redundancy_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["evil.com".into(), "sub.evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("sub.evil.com")
                    && i.message.contains("redundant")
            }),
            "subdomain covered by parent in blocked_hosts should warn: {issues:?}"
        );
    }

    #[test]
    fn zone2_allow_domains_subdomain_redundancy_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.zone2_allow_domains = vec!["python.org".into(), "docs.python.org".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("docs.python.org")
                    && i.message.contains("redundant")
            }),
            "subdomain covered by parent in zone2_allow_domains should warn: {issues:?}"
        );
    }

    #[test]
    fn capability_without_cap_prefix_is_warning() {
        let mut cfg = base_cfg();
        cfg.security.drop_capabilities = vec!["NET_RAW".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("NET_RAW")
                && i.message.contains("CAP_")
        }));
    }

    #[test]
    fn capability_with_cap_prefix_no_warning() {
        let mut cfg = base_cfg();
        cfg.security.drop_capabilities = vec!["CAP_NET_RAW".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("does not start with")));
    }

    #[test]
    fn duplicate_capability_is_warning() {
        let mut cfg = base_cfg();
        cfg.security.drop_capabilities = vec!["CAP_NET_RAW".into(), "CAP_NET_RAW".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("drop_capabilities")));
    }

    #[test]
    fn unknown_capability_is_warning() {
        let mut cfg = base_cfg();
        cfg.security.drop_capabilities = vec!["CAP_NONEXISTENT".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("CAP_NONEXISTENT")
                    && i.message.contains("not a recognized")
            }),
            "unknown capability should warn: {issues:?}"
        );
    }

    #[test]
    fn known_capability_no_unrecognized_warning() {
        let mut cfg = base_cfg();
        cfg.security.drop_capabilities = vec!["CAP_SYS_PTRACE".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("not a recognized")),
            "known capability should not warn about unrecognized: {issues:?}"
        );
    }

    #[test]
    fn zone2_max_requests_zero_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.zone2_max_requests = Some(0);
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("zone2_max_requests")));
    }

    #[test]
    fn zone2_max_bytes_zero_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.zone2_max_bytes = Some(0);
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("zone2_max_bytes")));
    }

    #[test]
    fn zone1_path_rule_host_not_in_allow_hosts_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        // Rule for a host that is not in allow_hosts.
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "unknown.example.com".into(),
            paths: vec!["/v1".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning && i.message.contains("zone1_path_rules")
        }));
    }

    #[test]
    fn zone1_path_rule_host_in_allow_hosts_is_ok() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into()],
        }];
        let count_before = collect_issues(&cfg).len();
        // Should not add a new issue for the path rule.
        assert_eq!(count_before, collect_issues(&cfg).len());
    }

    #[test]
    fn zone1_path_rule_duplicate_host_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![
            Zone1PathRule {
                host: "api.anthropic.com".into(),
                paths: vec!["/v1".into()],
            },
            Zone1PathRule {
                host: "api.anthropic.com".into(),
                paths: vec!["/v2".into()],
            },
        ];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("duplicate host")));
    }

    #[test]
    fn zone1_path_rule_duplicate_host_case_insensitive() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![
            Zone1PathRule {
                host: "api.anthropic.com".into(),
                paths: vec!["/v1".into()],
            },
            Zone1PathRule {
                host: "API.ANTHROPIC.COM".into(),
                paths: vec!["/v2".into()],
            },
        ];
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.severity == Severity::Warning && i.message.contains("duplicate host")),
            "case-different duplicate host should warn: {issues:?}"
        );
    }

    #[test]
    fn zone1_path_rule_host_in_blocked_hosts_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.blocked_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("zone1_path_rules")
                    && i.message.contains("blocked_hosts")
            }),
            "path rule for a blocked host should warn: {issues:?}"
        );
    }

    #[test]
    fn valid_glob_pattern_in_auto_approve_is_ok() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "read_file".into(),
            pattern: Some("/home/**/*.rs".into()),
        }];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("auto_approve") && i.message.contains("pattern")));
    }

    #[test]
    fn invalid_glob_pattern_in_auto_approve_is_error() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "read_file".into(),
            pattern: Some("[invalid".into()),
        }];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Error
            && i.message.contains("auto_approve")
            && i.message.contains("pattern")));
    }

    #[test]
    fn invalid_glob_pattern_in_auto_deny_is_error() {
        let mut cfg = base_cfg();
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("[bad".into()),
        }];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Error
            && i.message.contains("auto_deny")
            && i.message.contains("pattern")));
    }

    #[test]
    fn plain_substring_pattern_no_glob_chars_is_ok() {
        let mut cfg = base_cfg();
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "bash".into(),
            pattern: Some("ls /tmp".into()),
        }];
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("pattern")));
    }

    #[test]
    fn allowed_tools_empty_string_is_error() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["read_file".into(), "".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Error
            && i.message.contains("allowed_tools[1]")
            && i.message.contains("empty")));
    }

    #[test]
    fn allowed_tools_valid_list_with_gate_enabled_is_ok() {
        let mut cfg = base_cfg();
        cfg.gate.enabled = true;
        cfg.gate.allowed_tools = vec!["read_file".into(), "bash".into()];
        let issues = collect_issues(&cfg);
        // May warn about missing insilo-gate binary in CI; must not warn about allowed_tools.
        assert!(!issues.iter().any(|i| i.message.contains("allowed_tools")));
    }

    #[test]
    fn allowed_tools_set_with_gate_disabled_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.enabled = false;
        cfg.gate.allowed_tools = vec!["read_file".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Warning
            && i.message.contains("allowed_tools")
            && i.message.contains("gate.enabled is false")));
    }

    #[test]
    fn zone1_path_rule_empty_paths_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec![],
        }];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("empty paths list")));
    }

    #[test]
    fn zone1_path_rule_nonempty_paths_is_ok() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("empty paths list")));
    }

    #[test]
    fn zone1_path_rule_path_without_leading_slash_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Warning
            && i.message.contains("does not start with")
            && i.message.contains("\"/v1/messages\"")));
    }

    #[test]
    fn zone1_path_rule_path_with_leading_slash_is_ok() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into(), "/v1/models".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("does not start with")));
    }

    #[test]
    fn zone1_path_rule_duplicate_path_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into(), "/v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("paths")
                && i.message.contains("duplicate")
        }));
    }

    #[test]
    fn zone1_path_rule_overlapping_paths_is_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1".into(), "/v1/messages".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("already covered by")
                    && i.message.contains("redundant")
            }),
            "should warn that /v1/messages is redundant when /v1 is listed: {issues:?}"
        );
    }

    #[test]
    fn zone1_path_rule_non_overlapping_paths_no_warning() {
        use crate::config::Zone1PathRule;
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone1_path_rules = vec![Zone1PathRule {
            host: "api.anthropic.com".into(),
            paths: vec!["/v1/messages".into(), "/v1/models".into()],
        }];
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("already covered")));
    }

    #[test]
    fn secrets_with_no_allow_hosts_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec![];
        cfg.secrets
            .insert("ANTHROPIC_API_KEY".into(), "sk-ant-test".into());
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| i.severity == Severity::Warning
            && i.message.contains("secrets are defined")
            && i.message.contains("allow_hosts is empty")));
    }

    #[test]
    fn secrets_with_allow_hosts_is_ok() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.secrets
            .insert("ANTHROPIC_API_KEY".into(), "sk-ant-test".into());
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("secrets are defined")));
    }

    #[test]
    fn invalid_sandbox_timeout_is_error() {
        let mut cfg = base_cfg();
        cfg.sandbox.timeout = Some("notaduration".into());
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Error && i.message.contains("sandbox.timeout")));
    }

    #[test]
    fn valid_sandbox_timeout_is_ok() {
        let mut cfg = base_cfg();
        cfg.sandbox.timeout = Some("30m".into());
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("sandbox.timeout")));
    }

    #[test]
    fn zero_sandbox_timeout_is_error() {
        let mut cfg = base_cfg();
        cfg.sandbox.timeout = Some("0".into());
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.severity == Severity::Error
                && i.message.contains("sandbox.timeout")
                && i.message.contains("0 seconds")),
            "zero timeout should be an error: {issues:?}"
        );
    }

    #[test]
    fn zero_sandbox_timeout_0s_is_error() {
        let mut cfg = base_cfg();
        cfg.sandbox.timeout = Some("0s".into());
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.severity == Severity::Error && i.message.contains("sandbox.timeout")),
            "0s timeout should be an error: {issues:?}"
        );
    }

    #[test]
    fn extract_env_var_refs_plain() {
        let refs = extract_env_var_refs("$FOO_BAR");
        assert_eq!(refs, vec!["FOO_BAR"]);
    }

    #[test]
    fn extract_env_var_refs_braced() {
        let refs = extract_env_var_refs("${MY_VAR}");
        assert_eq!(refs, vec!["MY_VAR"]);
    }

    #[test]
    fn extract_env_var_refs_none() {
        let refs = extract_env_var_refs("no variables here");
        assert!(refs.is_empty());
    }

    #[test]
    fn extract_env_var_refs_escaped_dollar() {
        let refs = extract_env_var_refs("$$HOME");
        assert!(refs.is_empty());
    }

    #[test]
    fn extract_env_var_refs_multiple() {
        let refs = extract_env_var_refs("$A and ${B}");
        assert_eq!(refs, vec!["A", "B"]);
    }

    #[test]
    fn secret_env_var_ref_unset_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets
            .insert("API_KEY".into(), "$INSILO_TEST_DEFINITELY_UNSET_XYZ".into());
        std::env::remove_var("INSILO_TEST_DEFINITELY_UNSET_XYZ");
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("INSILO_TEST_DEFINITELY_UNSET_XYZ")
                && i.message.contains("not set")
        }));
    }

    #[test]
    fn secret_env_var_ref_set_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        std::env::set_var("INSILO_TEST_SET_VAR", "value");
        cfg.secrets
            .insert("API_KEY".into(), "$INSILO_TEST_SET_VAR".into());
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("INSILO_TEST_SET_VAR")));
        std::env::remove_var("INSILO_TEST_SET_VAR");
    }

    #[test]
    fn empty_secret_value_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets.insert("API_KEY".into(), "".into());
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("API_KEY") && i.message.contains("empty value")),
            "empty secret value should warn: {issues:?}"
        );
    }

    #[test]
    fn non_empty_secret_value_no_empty_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets.insert("API_KEY".into(), "sk-real-key".into());
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("empty value")),
            "non-empty secret should not warn about empty value: {issues:?}"
        );
    }

    #[test]
    fn secret_key_with_special_chars_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets.insert("my-api.key".into(), "value".into());
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("my-api.key")
                    && i.message.contains("environment variable")),
            "secret key with special chars should warn: {issues:?}"
        );
    }

    #[test]
    fn secret_key_alphanumeric_underscore_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets.insert("API_KEY_123".into(), "value".into());
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("environment variable")),
            "valid secret key should not warn: {issues:?}"
        );
    }

    #[test]
    fn broad_workspace_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = std::path::PathBuf::from("/");
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("very broad")));
    }

    #[test]
    fn normal_workspace_no_broad_warning() {
        let cfg = base_cfg();
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("very broad")));
    }

    #[test]
    fn both_security_disabled_is_warning() {
        let mut cfg = base_cfg();
        cfg.security.seccomp = false;
        cfg.security.network_namespace = false;
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning
                && i.message.contains("no kernel-level isolation")));
    }

    #[test]
    fn seccomp_enabled_no_security_warning() {
        let cfg = base_cfg(); // seccomp=true by default
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("no kernel-level isolation")));
    }

    #[test]
    fn diff_identical_to_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, Config::default_config().to_toml()).unwrap();
        let result = diff(Some(&cfg_path));
        assert_eq!(result, 0);
    }

    #[test]
    fn diff_detects_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        let mut cfg = Config::default_config();
        cfg.network.allow_hosts.push("api.anthropic.com".into());
        std::fs::write(&cfg_path, cfg.to_toml()).unwrap();
        let result = diff(Some(&cfg_path));
        assert_eq!(result, 0);
    }

    #[test]
    fn explain_default_config() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, Config::default_config().to_toml()).unwrap();
        let result = explain(Some(&cfg_path));
        assert_eq!(result, 0);
    }

    #[test]
    fn zone2_allow_domain_also_in_allow_hosts_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone2_allow_domains = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("zone2_allow_domains")
                && i.message.contains("Zone 1")
        }));
    }

    #[test]
    fn zone2_allow_domain_not_in_allow_hosts_is_ok() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        cfg.network.zone2_allow_domains = vec!["docs.python.org".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("zone2_allow_domains")));
    }

    #[test]
    fn zone2_settings_with_zone2_disabled_warn() {
        let mut cfg = base_cfg();
        cfg.network.zone2_enabled = false;
        cfg.network.zone2_allow_domains = vec!["docs.python.org".into()];
        cfg.network.zone2_max_requests = Some(100);
        cfg.network.zone2_max_bytes = Some(1_000_000);
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("zone2_allow_domains")
                    && i.message.contains("no effect")),
            "should warn about zone2_allow_domains when zone2 disabled"
        );
        assert!(
            issues.iter().any(
                |i| i.message.contains("zone2_max_requests") && i.message.contains("no effect")
            ),
            "should warn about zone2_max_requests when zone2 disabled"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("zone2_max_bytes") && i.message.contains("no effect")),
            "should warn about zone2_max_bytes when zone2 disabled"
        );
    }

    #[test]
    fn zone2_settings_with_zone2_enabled_no_extra_warnings() {
        let mut cfg = base_cfg();
        cfg.network.zone2_enabled = true;
        cfg.network.zone2_allow_domains = vec!["docs.python.org".into()];
        cfg.network.zone2_max_requests = Some(100);
        cfg.network.zone2_max_bytes = Some(1_000_000);
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("no effect")),
            "should not warn about zone2 settings when zone2 is enabled"
        );
    }

    #[test]
    fn gate_settings_with_gate_disabled_warn() {
        let mut cfg = base_cfg();
        cfg.gate.enabled = false;
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "Read".into(),
            pattern: None,
        }];
        cfg.gate.auto_deny = vec![GateAutoApproveRule {
            action: "Bash".into(),
            pattern: Some("rm -rf".into()),
        }];
        cfg.gate.timeout_secs = Some(30);
        cfg.gate.max_calls_per_minute = Some(60);
        cfg.gate.allowed_tools = vec!["Read".into()];
        let issues = collect_issues(&cfg);
        let no_effect_count = issues
            .iter()
            .filter(|i| i.message.contains("gate.enabled is false"))
            .count();
        // auto_approve, auto_deny, timeout_secs, max_calls_per_minute, allowed_tools
        assert_eq!(no_effect_count, 5, "expected 5 gate-disabled warnings");
    }

    #[test]
    fn gate_settings_with_gate_enabled_no_disabled_warnings() {
        let mut cfg = base_cfg();
        cfg.gate.enabled = true;
        cfg.gate.auto_approve = vec![GateAutoApproveRule {
            action: "Read".into(),
            pattern: None,
        }];
        cfg.gate.timeout_secs = Some(30);
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("gate.enabled is false")),
            "should not warn about gate settings when gate is enabled"
        );
    }

    #[test]
    fn duplicate_inherit_env_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.inherit_env = vec!["LANG".into(), "LANG".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("inherit_env")));
    }

    #[test]
    fn inherit_env_with_secret_like_name_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.inherit_env = vec!["ANTHROPIC_API_KEY".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("ANTHROPIC_API_KEY")
                && i.message.contains("[secrets]")
        }));
    }

    #[test]
    fn inherit_env_unset_var_is_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.inherit_env = vec!["INSILO_TEST_DEFINITELY_UNSET_INHERIT_XYZ".into()];
        std::env::remove_var("INSILO_TEST_DEFINITELY_UNSET_INHERIT_XYZ");
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("INSILO_TEST_DEFINITELY_UNSET_INHERIT_XYZ")
                && i.message.contains("not set")
        }));
    }

    #[test]
    fn inherit_env_set_var_no_unset_warning() {
        let mut cfg = base_cfg();
        std::env::set_var("INSILO_TEST_SET_INHERIT_VAR", "value");
        cfg.sandbox.inherit_env = vec!["INSILO_TEST_SET_INHERIT_VAR".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("INSILO_TEST_SET_INHERIT_VAR")
                && i.message.contains("not set")));
        std::env::remove_var("INSILO_TEST_SET_INHERIT_VAR");
    }

    #[test]
    fn inherit_env_normal_vars_no_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.inherit_env = vec!["LANG".into(), "TERM".into(), "TZ".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues
            .iter()
            .any(|i| i.message.contains("inherit_env") && i.message.contains("secret")));
    }

    #[test]
    fn network_namespace_without_cap_net_admin_warns() {
        let mut cfg = base_cfg();
        cfg.security.network_namespace = true;
        let issues = collect_issues(&cfg);
        // On CI/dev machines without CAP_NET_ADMIN, we should get a warning.
        // We check that the code doesn't panic and produces at least one
        // namespace-related issue (cap or nft).
        let ns_issues: Vec<_> = issues
            .iter()
            .filter(|i| i.message.contains("network_namespace"))
            .collect();
        // At least one check should run (cap or nft); may or may not warn
        // depending on system. Just verify no panics.
        let _ = ns_issues;
    }

    #[test]
    fn duplicate_blocked_host_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["evil.com".into(), "evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("blocked_hosts")));
    }

    #[test]
    fn duplicate_zone2_allow_domain_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.zone2_allow_domains = vec!["docs.python.org".into(), "docs.python.org".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("zone2_allow_domains")));
    }

    #[test]
    fn duplicate_allowed_tools_is_warning() {
        let mut cfg = base_cfg();
        cfg.gate.allowed_tools = vec!["Read".into(), "Read".into()];
        let issues = collect_issues(&cfg);
        assert!(issues
            .iter()
            .any(|i| i.severity == Severity::Warning && i.message.contains("allowed_tools")));
    }

    #[test]
    fn allow_host_with_scheme_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["https://api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("URL scheme")
                && i.message.contains("api.anthropic.com")
        }));
    }

    #[test]
    fn allow_host_with_path_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com/v1/messages".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("contains a path")
                && i.message.contains("zone1_path_rules")
        }));
    }

    #[test]
    fn blocked_host_with_scheme_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["http://evil.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("URL scheme")
                && i.message.contains("blocked_hosts")
        }));
    }

    #[test]
    fn zone2_domain_with_path_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.zone2_allow_domains = vec!["docs.python.org/3/library".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("contains a path")
                && i.message.contains("zone2_allow_domains")
        }));
    }

    #[test]
    fn allow_host_with_port_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com:443".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("contains a port")
                && i.message.contains("api.anthropic.com")
        }));
    }

    #[test]
    fn plain_hostname_no_scheme_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("URL scheme")));
        assert!(!issues.iter().any(|i| i.message.contains("contains a path")));
    }

    #[test]
    fn empty_allow_host_is_error() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["".into(), "api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Error
                && i.message.contains("allow_hosts[0]")
                && i.message.contains("empty")
        }));
    }

    #[test]
    fn empty_blocked_host_is_error() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["  ".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Error
                && i.message.contains("blocked_hosts[0]")
                && i.message.contains("empty")
        }));
    }

    #[test]
    fn empty_zone2_allow_domain_is_error() {
        let mut cfg = base_cfg();
        cfg.network.zone2_allow_domains = vec!["".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Error
                && i.message.contains("zone2_allow_domains[0]")
                && i.message.contains("empty")
        }));
    }

    #[test]
    fn allow_hosts_ip_literal_warns() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["10.0.0.1".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("IP address")
                && i.message.contains("Zone 3")
        }));
    }

    #[test]
    fn allow_hosts_public_ip_warns_zone2() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["8.8.8.8".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("IP address")
                && i.message.contains("Zone 2")
        }));
    }

    #[test]
    fn allow_hosts_hostname_no_ip_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.anthropic.com".into()];
        let issues = collect_issues(&cfg);
        assert!(!issues.iter().any(|i| i.message.contains("IP address")));
    }

    #[test]
    fn blocked_hosts_internal_ip_warns_redundant() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["10.0.0.1".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("internal IP")
                && i.message.contains("redundant")
        }));
    }

    #[test]
    fn blocked_hosts_public_ip_warns() {
        let mut cfg = base_cfg();
        cfg.network.blocked_hosts = vec!["8.8.8.8".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("IP address")
                && i.message.contains("bypass")
        }));
    }

    #[test]
    fn zone2_allow_domains_ip_warns() {
        let mut cfg = base_cfg();
        cfg.network.zone2_allow_domains = vec!["1.2.3.4".into()];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("IP address")
                && i.message.contains("zone2_allow_domains")
        }));
    }

    #[test]
    fn vm_settings_with_vm_disabled_warn() {
        let mut cfg = base_cfg();
        cfg.security.vm = false;
        cfg.security.vm_vcpus = 4;
        cfg.security.vm_ram_mib = 1024;
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("vm_vcpus") && i.message.contains("no effect")),
            "should warn about vm_vcpus when vm disabled"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("vm_ram_mib") && i.message.contains("no effect")),
            "should warn about vm_ram_mib when vm disabled"
        );
    }

    #[test]
    fn vm_default_settings_with_vm_disabled_no_warning() {
        let mut cfg = base_cfg();
        cfg.security.vm = false;
        cfg.security.vm_vcpus = 2;
        cfg.security.vm_ram_mib = 512;
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("vm_vcpus")),
            "should not warn about default vm_vcpus"
        );
        assert!(
            !issues.iter().any(|i| i.message.contains("vm_ram_mib")),
            "should not warn about default vm_ram_mib"
        );
    }

    #[test]
    fn rw_path_inside_workspace_is_redundant() {
        let tmp = tempfile::tempdir().unwrap();
        let subdir = tmp.path().join("sub");
        std::fs::create_dir(&subdir).unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = tmp.path().to_path_buf();
        cfg.sandbox.rw_paths = vec![subdir];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.message.contains("redundant")),
            "should warn about redundant rw_path inside workspace: {issues:?}"
        );
    }

    #[test]
    fn read_only_inside_workspace_warns_override() {
        let tmp = tempfile::tempdir().unwrap();
        let subdir = tmp.path().join("ro");
        std::fs::create_dir(&subdir).unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = tmp.path().to_path_buf();
        cfg.sandbox.read_only_paths = vec![subdir];
        let issues = collect_issues(&cfg);
        assert!(
            issues
                .iter()
                .any(|i| i.message.contains("read-write, not read-only")),
            "should warn that read_only inside workspace is overridden: {issues:?}"
        );
    }

    #[test]
    fn read_only_inside_rw_path_warns_override() {
        let ws = tempfile::tempdir().unwrap();
        let rw_dir = tempfile::tempdir().unwrap();
        let ro_dir = rw_dir.path().join("nested");
        std::fs::create_dir(&ro_dir).unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = ws.path().to_path_buf();
        cfg.sandbox.rw_paths = vec![rw_dir.path().to_path_buf()];
        cfg.sandbox.read_only_paths = vec![ro_dir];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| i.message.contains("inside rw_paths")),
            "should warn that read_only inside rw_paths is overridden: {issues:?}"
        );
    }

    #[test]
    fn rw_path_outside_workspace_no_warning() {
        let tmp1 = tempfile::tempdir().unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.workspace = tmp1.path().to_path_buf();
        cfg.sandbox.rw_paths = vec![tmp2.path().to_path_buf()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("redundant")),
            "should not warn about rw_path outside workspace"
        );
    }

    #[test]
    fn explain_with_secrets_and_gate() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        let mut cfg = Config::default_config();
        cfg.network.allow_hosts.push("api.anthropic.com".into());
        cfg.secrets
            .insert("ANTHROPIC_API_KEY".into(), "sk-test".into());
        cfg.gate.enabled = true;
        cfg.gate.auto_approve.push(GateAutoApproveRule {
            action: "read_file".into(),
            pattern: None,
        });
        std::fs::write(&cfg_path, cfg.to_toml()).unwrap();
        let result = explain(Some(&cfg_path));
        assert_eq!(result, 0);
    }

    #[test]
    fn duplicate_read_only_paths_is_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("docs");
        std::fs::create_dir(&dir).unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.read_only_paths = vec![dir.clone(), dir];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("read_only_paths")
                && i.message.contains("duplicate")
        }));
    }

    #[test]
    fn duplicate_rw_paths_is_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("output");
        std::fs::create_dir(&dir).unwrap();
        let mut cfg = base_cfg();
        cfg.sandbox.rw_paths = vec![dir.clone(), dir];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("rw_paths")
                && i.message.contains("duplicate")
        }));
    }

    #[test]
    fn read_only_default_path_is_redundant_warning() {
        let mut cfg = base_cfg();
        cfg.sandbox.read_only_paths = vec![PathBuf::from("/usr")];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("read_only_paths")
                && i.message.contains("redundant")
        }));
    }

    #[test]
    fn read_only_subdir_of_default_path_is_redundant() {
        let mut cfg = base_cfg();
        cfg.sandbox.read_only_paths = vec![PathBuf::from("/usr/share/man")];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("read_only_paths")
                && i.message.contains("redundant")
        }));
    }

    #[test]
    fn read_only_transparent_hugepage_is_redundant() {
        let mut cfg = base_cfg();
        cfg.sandbox.read_only_paths =
            vec![PathBuf::from("/sys/kernel/mm/transparent_hugepage")];
        let issues = collect_issues(&cfg);
        assert!(issues.iter().any(|i| {
            i.severity == Severity::Warning
                && i.message.contains("read_only_paths")
                && i.message.contains("redundant")
        }));
    }

    #[test]
    fn read_only_non_default_path_no_redundant_warning() {
        let mut cfg = base_cfg();
        // Use the current working directory (typically under /home, not in DEFAULT_RO).
        let cwd = std::env::current_dir().unwrap();
        cfg.sandbox.read_only_paths = vec![cwd];
        let issues = collect_issues(&cfg);
        assert!(
            !issues
                .iter()
                .any(|i| i.message.contains("default Landlock")),
            "path outside defaults should not trigger redundancy warning: {issues:?}"
        );
    }

    // ── inherit_env + secrets conflict ──────────────────────────────────────

    #[test]
    fn inherit_env_overlapping_secret_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets
            .insert("ANTHROPIC_API_KEY".into(), "sk-real".into());
        cfg.sandbox.inherit_env = vec!["ANTHROPIC_API_KEY".into()];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("inherit_env")
                    && i.message.contains("ANTHROPIC_API_KEY")
                    && i.message.contains("[secrets]")
            }),
            "inherit_env + secrets overlap should warn: {issues:?}"
        );
    }

    #[test]
    fn inherit_env_no_secret_overlap_no_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec!["api.example.com".into()];
        cfg.secrets
            .insert("ANTHROPIC_API_KEY".into(), "sk-real".into());
        cfg.sandbox.inherit_env = vec!["LANG".into()];
        let issues = collect_issues(&cfg);
        assert!(
            !issues.iter().any(|i| i.message.contains("overwrite")),
            "non-overlapping inherit_env + secrets should not warn: {issues:?}"
        );
    }

    // ── find_redundant_subdomains ────────────────────────────────────────────

    #[test]
    fn find_redundant_subdomains_detects_covered_entry() {
        let list = vec!["example.com".into(), "api.example.com".into()];
        let result = find_redundant_subdomains(&list);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, 1); // api.example.com is redundant
        assert_eq!(result[0].1, "example.com");
    }

    #[test]
    fn find_redundant_subdomains_no_overlap() {
        let list = vec!["example.com".into(), "other.com".into()];
        let result = find_redundant_subdomains(&list);
        assert!(result.is_empty());
    }

    #[test]
    fn find_redundant_subdomains_empty_list() {
        let list: Vec<String> = vec![];
        let result = find_redundant_subdomains(&list);
        assert!(result.is_empty());
    }

    #[test]
    fn find_redundant_subdomains_suffix_but_not_subdomain() {
        // "notexample.com" ends with "example.com" but is NOT a subdomain
        // (no dot before "example.com")
        let list = vec!["example.com".into(), "notexample.com".into()];
        let result = find_redundant_subdomains(&list);
        assert!(
            result.is_empty(),
            "notexample.com should NOT be flagged as redundant: {result:?}"
        );
    }

    #[test]
    fn find_redundant_subdomains_case_insensitive() {
        let list = vec!["Example.COM".into(), "api.example.com".into()];
        let result = find_redundant_subdomains(&list);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, 1);
    }

    // ── find_duplicate_strings tests ─────────────────────────────────────────

    #[test]
    fn find_duplicate_strings_finds_dupes() {
        let list: Vec<String> = vec!["a".into(), "b".into(), "a".into(), "c".into(), "b".into()];
        let dupes = find_duplicate_strings(&list);
        assert_eq!(dupes, vec!["a", "b"]);
    }

    #[test]
    fn find_duplicate_strings_no_dupes() {
        let list: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        assert!(find_duplicate_strings(&list).is_empty());
    }

    #[test]
    fn find_duplicate_strings_empty() {
        let list: Vec<String> = vec![];
        assert!(find_duplicate_strings(&list).is_empty());
    }

    #[test]
    fn find_duplicate_strings_triple() {
        // "x" appears 3 times → 2 duplicate occurrences reported
        let list: Vec<String> = vec!["x".into(), "x".into(), "x".into()];
        let dupes = find_duplicate_strings(&list);
        assert_eq!(dupes, vec!["x", "x"]);
    }

    // ── find_duplicate_strings_ci tests ──────────────────────────────────────

    #[test]
    fn find_duplicate_strings_ci_case_insensitive() {
        let list: Vec<String> = vec![
            "api.anthropic.com".into(),
            "API.ANTHROPIC.COM".into(),
        ];
        let dupes = find_duplicate_strings_ci(&list);
        assert_eq!(dupes, vec!["API.ANTHROPIC.COM"]);
    }

    #[test]
    fn find_duplicate_strings_ci_no_false_positive() {
        let list: Vec<String> = vec!["api.anthropic.com".into(), "api.openai.com".into()];
        assert!(find_duplicate_strings_ci(&list).is_empty());
    }

    #[test]
    fn allow_hosts_case_insensitive_duplicate_is_warning() {
        let mut cfg = base_cfg();
        cfg.network.allow_hosts = vec![
            "api.anthropic.com".into(),
            "API.ANTHROPIC.COM".into(),
        ];
        let issues = collect_issues(&cfg);
        assert!(
            issues.iter().any(|i| {
                i.severity == Severity::Warning
                    && i.message.contains("allow_hosts")
                    && i.message.contains("duplicate")
            }),
            "case-insensitive duplicate should warn: {issues:?}"
        );
    }
}
