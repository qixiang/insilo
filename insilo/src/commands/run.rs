use std::{
    io::Write as _,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use insilo_proxy::{
    access_log::AccessLog,
    ca::CaConfig,
    dns::{serve_on_socket, DnsFilter},
    proxy::{serve_on_listener, ReloadHandle},
    secret::SecretVault,
    zone::{Zone1PathRule as ProxyZone1PathRule, ZoneClassifier},
    Zone2Limiter,
};
use insilo_sandbox::{
    landlock::{apply as landlock_apply, LandlockConfig},
    namespace::{
        drop_all_capabilities, enter_user_net_ns, sync_signal, sync_wait, write_uid_gid_maps,
        SyncPipe,
    },
    netns::NetnsSetup,
    seccomp::{apply as seccomp_apply, SeccompConfig, SeccompProfile},
    vm::{enter_vm, VmConfig},
};
use tempfile::NamedTempFile;
use tracing::{debug, info, warn};

// ── MCP gate helpers ──────────────────────────────────────────────────────────

/// Locate the `insilo-gate` binary: check the directory of the running executable
/// first, then fall back to PATH.
fn find_gate_binary() -> anyhow::Result<PathBuf> {
    super::doctor::find_gate_binary()
        .ok_or_else(|| anyhow::anyhow!("insilo-gate binary not found alongside insilo or on PATH"))
}

// ── Terminal detection (for remote gate TUI) ────────────────────────────────

/// (binary_name, args_before_command)
const TERMINAL_CANDIDATES: &[(&str, &[&str])] = &[
    ("kitty", &["--title", "insilo-gate", "--"]),
    ("alacritty", &["--title", "insilo-gate", "-e"]),
    ("wezterm", &["start", "--"]),
    ("foot", &["--title", "insilo-gate", "--"]),
    ("gnome-terminal", &["--title", "insilo-gate", "--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["--title", "insilo-gate", "-e"]),
    ("xterm", &["-title", "insilo-gate", "-e"]),
];

fn find_terminal() -> Option<(String, Vec<String>)> {
    for var in ["INSILO_TERMINAL", "TERMINAL"] {
        if let Ok(term) = std::env::var(var) {
            if command_exists(&term) {
                return Some((term, vec!["-e".to_string()]));
            }
        }
    }
    for (name, args) in TERMINAL_CANDIDATES {
        if command_exists(name) {
            return Some((
                name.to_string(),
                args.iter().map(|s| s.to_string()).collect(),
            ));
        }
    }
    None
}

fn command_exists(name: &str) -> bool {
    std::process::Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// RAII guard that writes `.mcp.json` to the workspace and removes it on drop.
///
/// If `.mcp.json` already exists the guard is a no-op (prints a warning if
/// `insilo-gate` is missing from the file so the user can add it manually).
///
/// When a terminal emulator is available, the guard also spawns the gate TUI
/// in a separate window **outside** the sandbox so the terminal can read its
/// own config files without Landlock interference.
struct McpJsonGuard {
    /// `Some(path)` if we created the file and must delete it on drop.
    created: Option<PathBuf>,
    /// Path to the gate JSONL audit log (for session summary).
    log_path: PathBuf,
    /// Byte offset at session start — only entries after this are from this session.
    log_start_offset: u64,
    /// Temp dir holding the Unix socket (kept alive until drop).
    sock_dir: Option<tempfile::TempDir>,
    /// Socket ref file in workspace (cleaned up on drop).
    sock_ref: Option<PathBuf>,
    /// Terminal child process (killed on drop if still running).
    _term_child: Option<std::process::Child>,
    /// Connect hint to print after the startup banner.
    connect_hint: Option<String>,
}

impl McpJsonGuard {
    fn setup(
        workspace: &Path,
        gate_binary: &Path,
        timeout_secs: Option<u64>,
        auto_rules: &[crate::config::GateAutoApproveRule],
        max_calls_per_minute: Option<u32>,
        auto_deny_rules: &[crate::config::GateAutoApproveRule],
        allowed_tools: &[String],
        no_tui: bool,
    ) -> anyhow::Result<Self> {
        let workspace_canon = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        let path = workspace_canon.join(".mcp.json");
        let log_path = workspace_canon.join("insilo-gate.jsonl");

        // Record current log size so we can read only this session's entries later.
        let log_start_offset = std::fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);

        // Track whether we created .mcp.json (and should delete it on drop).
        let mcp_created = if path.exists() {
            let content = std::fs::read_to_string(&path).unwrap_or_default();
            if !content.contains("insilo-gate") {
                warn!(
                    "gate: .mcp.json already exists but lacks an insilo-gate entry; \
                     add it with: claude mcp add insilo-gate -- {}",
                    gate_binary.display()
                );
            }
            false
        } else {
            true
        };

        // Create a Unix socket for the remote gate TUI.  The socket is always
        // created (even when .mcp.json already exists from another instance)
        // so each session gets its own TUI and `insilo gate connect` can attach.
        let mut sock_dir = None;
        let mut sock_ref = None;
        let mut term_child = None;
        let mut tui_socket_path = None;

        if let Ok(dir) = tempfile::tempdir() {
            let sock_path = dir.path().join("gate.sock");

            // Write socket path + metadata to workspace so `insilo gate connect`
            // can find it.  Each instance gets its own ref file keyed by PID.
            let pid = std::process::id();
            let sock_ref_path = workspace_canon.join(format!(".insilo-gate.{pid}.sock"));
            let ref_content = format!("{}\n", sock_path.display());
            if let Err(e) = std::fs::write(&sock_ref_path, ref_content) {
                warn!("gate: could not write socket ref file: {e}");
            } else {
                sock_ref = Some(sock_ref_path);
            }

            if !no_tui {
                if let Some((term_bin, term_args)) = find_terminal() {
                    let mut cmd = std::process::Command::new(&term_bin);
                    for arg in &term_args {
                        cmd.arg(arg);
                    }
                    cmd.arg(gate_binary)
                        .arg("--tui-connect")
                        .arg(&sock_path);
                    if let Some(secs) = timeout_secs {
                        cmd.arg("--timeout").arg(secs.to_string());
                    }
                    match cmd
                        .stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                    {
                        Ok(child) => {
                            info!(
                                terminal = %term_bin,
                                pid = child.id(),
                                socket = %sock_path.display(),
                                "gate: TUI opened in separate terminal"
                            );
                            term_child = Some(child);
                        }
                        Err(e) => {
                            warn!("gate: failed to spawn terminal {term_bin}: {e}");
                        }
                    }
                }
            }

            tui_socket_path = Some(sock_path);
            sock_dir = Some(dir);
        }

        // Build the env block for the MCP server entry.
        // INSILO_GATE_LOG             — where the gate appends its JSONL audit log.
        // INSILO_GATE_TIMEOUT_SECS    — auto-deny after N seconds (omitted = wait forever).
        // INSILO_GATE_AUTO_RULES      — JSON array of {action, pattern?} auto-approve rules.
        // INSILO_GATE_RATE_LIMIT      — max non-auto calls per minute.
        // INSILO_GATE_AUTO_DENY_RULES — JSON array of {action, pattern?} auto-deny rules.
        // INSILO_GATE_ALLOWED_TOOLS   — JSON array of allowed tool names (empty = all allowed).
        // INSILO_GATE_TUI_SOCKET      — Unix socket path for remote TUI (spawned by insilo run).
        let mut env = serde_json::Map::new();
        env.insert(
            "INSILO_GATE_LOG".into(),
            serde_json::Value::String(log_path.display().to_string()),
        );
        if let Some(secs) = timeout_secs {
            env.insert(
                "INSILO_GATE_TIMEOUT_SECS".into(),
                serde_json::Value::String(secs.to_string()),
            );
        }
        if !auto_rules.is_empty() {
            env.insert(
                "INSILO_GATE_AUTO_RULES".into(),
                serde_json::Value::String(serde_json::to_string(auto_rules)?),
            );
        }
        if let Some(limit) = max_calls_per_minute {
            env.insert(
                "INSILO_GATE_RATE_LIMIT".into(),
                serde_json::Value::String(limit.to_string()),
            );
        }
        if !auto_deny_rules.is_empty() {
            env.insert(
                "INSILO_GATE_AUTO_DENY_RULES".into(),
                serde_json::Value::String(serde_json::to_string(auto_deny_rules)?),
            );
        }
        if !allowed_tools.is_empty() {
            env.insert(
                "INSILO_GATE_ALLOWED_TOOLS".into(),
                serde_json::Value::String(serde_json::to_string(allowed_tools)?),
            );
        }
        env.insert(
            "INSILO_GATE_PID".into(),
            serde_json::Value::String(std::process::id().to_string()),
        );
        if let Some(ref sock_path) = tui_socket_path {
            env.insert(
                "INSILO_GATE_TUI_SOCKET".into(),
                serde_json::Value::String(sock_path.display().to_string()),
            );
        }

        if mcp_created {
            let mcp = serde_json::json!({
                "mcpServers": {
                    "insilo-gate": {
                        "command": gate_binary.display().to_string(),
                        "args": [],
                        "env": serde_json::Value::Object(env),
                    }
                }
            });
            let json_str = serde_json::to_string_pretty(&mcp)?;
            std::fs::write(&path, format!("{json_str}\n"))?;
            info!(path = %path.display(), log = %log_path.display(), "gate: wrote .mcp.json");
        }

        let connect_hint = if tui_socket_path.is_some() {
            let pid = std::process::id();
            Some(format!(
                "  gate (pid {pid}): to {}open the TUI: insilo gate connect -w {}",
                if term_child.is_some() { "re" } else { "" },
                workspace_canon.display()
            ))
        } else {
            None
        };

        Ok(Self {
            created: if mcp_created { Some(path) } else { None },
            log_path,
            log_start_offset,
            sock_dir,
            sock_ref,
            _term_child: term_child,
            connect_hint,
        })
    }

    /// Print a one-line gate session summary to stderr.
    ///
    /// Reads only the log entries written *during this session* (i.e. after the
    /// byte offset captured at setup time) so previous sessions don't inflate the
    /// counts.
    fn print_session_summary(&self) {
        let Some((total, approved, auto_approved, auto_denied)) =
            session_counts(&self.log_path, self.log_start_offset)
        else {
            return;
        };
        let denied = total - approved;
        let auto_str = if auto_approved > 0 {
            format!(" ({auto_approved} auto)")
        } else {
            String::new()
        };
        let denied_str = if auto_denied > 0 {
            format!(" ({auto_denied} auto-denied)")
        } else {
            String::new()
        };
        eprintln!(
            "Gate session:  {} requests · {} approved{} · {} denied{}",
            total, approved, auto_str, denied, denied_str
        );
    }
}

impl Drop for McpJsonGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.created {
            if let Err(e) = std::fs::remove_file(path) {
                warn!("gate: could not remove .mcp.json: {e}");
            }
        }
        if let Some(path) = &self.sock_ref {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Read gate log entries written after `start_offset` bytes and count them.
///
/// Returns `Some((total, approved, auto_approved, auto_denied))` or `None` if
/// the log is absent, unreadable, or contains no entries past the given offset.
fn session_counts(
    log_path: &std::path::Path,
    start_offset: u64,
) -> Option<(usize, usize, usize, usize)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = std::fs::File::open(log_path).ok()?;
    f.seek(SeekFrom::Start(start_offset)).ok()?;
    let mut buf = String::new();
    f.read_to_string(&mut buf).ok()?;

    let entries: Vec<serde_json::Value> = buf
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();

    if entries.is_empty() {
        return None;
    }

    let total = entries.len();
    let approved = entries
        .iter()
        .filter(|e| e["decision"] == "approved")
        .count();
    let auto_approved = entries
        .iter()
        .filter(|e| e["auto"].as_bool() == Some(true))
        .count();
    let auto_denied = entries
        .iter()
        .filter(|e| e["auto_deny"].as_bool() == Some(true))
        .count();
    Some((total, approved, auto_approved, auto_denied))
}

use crate::{cli::RunArgs, config::Config};

pub fn run(args: RunArgs) -> i32 {
    match run_inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("insilo: {e}");
            1
        }
    }
}

/// Ensure the sandbox workspace exists and is a directory.
///
/// If it does not exist, it is created (including parents).  If it exists but
/// is not a directory an error is returned.
fn validate_or_create_workspace(ws: &std::path::Path) -> anyhow::Result<()> {
    if ws.exists() {
        if !ws.is_dir() {
            anyhow::bail!("sandbox.workspace {:?} exists but is not a directory", ws);
        }
    } else {
        eprintln!("insilo: workspace {:?} does not exist — creating it", ws);
        std::fs::create_dir_all(ws)
            .map_err(|e| anyhow::anyhow!("cannot create workspace {:?}: {e}", ws))?;
    }
    Ok(())
}

/// Parse a `--zone1-path-rule` value like `api.anthropic.com:/v1/messages,/v1/models`.
fn parse_zone1_path_rule(raw: &str) -> anyhow::Result<(String, Vec<String>)> {
    let Some((host, paths_str)) = raw.split_once(':') else {
        anyhow::bail!("invalid --zone1-path-rule format: {raw:?} — expected HOST:/path1,/path2");
    };
    let host = host.trim().to_string();
    if host.is_empty() {
        anyhow::bail!("--zone1-path-rule: host portion is empty");
    }
    let paths: Vec<String> = paths_str
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect();
    if paths.is_empty() {
        anyhow::bail!("--zone1-path-rule {host}: no paths provided after colon");
    }
    Ok((host, paths))
}

/// Strip surrounding single or double quotes from an env-file value.
///
/// Many `.env` files use `KEY="value"` or `KEY='value'` — we strip the
/// outer quotes so the value is stored without them (matching dotenv
/// convention).  Values without matching quotes are returned unchanged.
fn strip_env_quotes(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    s.to_string()
}

/// Expand `$VAR_NAME` and `${VAR_NAME}` references in a string using
/// environment variables.  Unset variables are replaced with empty string.
/// A literal `$` can be escaped as `$$`.
fn expand_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '$' {
            result.push(ch);
            continue;
        }
        // $$ → literal $
        if chars.peek() == Some(&'$') {
            chars.next();
            result.push('$');
            continue;
        }
        // ${VAR_NAME}
        if chars.peek() == Some(&'{') {
            chars.next(); // consume '{'
            let var_name: String = chars.by_ref().take_while(|c| *c != '}').collect();
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(&var_name) {
                    result.push_str(&val);
                }
            }
            continue;
        }
        // $VAR_NAME (alphanumeric + underscore)
        let mut var_name = String::new();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_alphanumeric() || c == '_' {
                var_name.push(c);
                chars.next();
            } else {
                break;
            }
        }
        if !var_name.is_empty() {
            if let Ok(val) = std::env::var(&var_name) {
                result.push_str(&val);
            }
        }
    }

    result
}

fn run_inner(args: RunArgs) -> anyhow::Result<i32> {
    use crate::config::ConfigSource;

    let (mut cfg, config_source, global_config_path) =
        Config::load_with_source(args.config.as_ref())?;
    if let Some(ref gp) = global_config_path {
        info!("using global config: {}", gp.display());
    }
    if let ConfigSource::Discovered(ref p) = config_source {
        info!("using config: {}", p.display());
    }

    // Apply CLI overrides to config.
    if let Some(ws) = args.workspace {
        cfg.sandbox.workspace = ws;
    }
    for host in &args.allow {
        if !cfg.network.allow_hosts.contains(host) {
            cfg.network.allow_hosts.push(host.clone());
        }
    }
    for raw in &args.zone1_path_rule {
        let (host, paths) = parse_zone1_path_rule(raw)?;
        // Merge: if a rule for this host already exists, extend its paths.
        if let Some(existing) = cfg
            .network
            .zone1_path_rules
            .iter_mut()
            .find(|r| r.host.eq_ignore_ascii_case(&host))
        {
            for p in &paths {
                if !existing.paths.contains(p) {
                    existing.paths.push(p.clone());
                }
            }
        } else {
            cfg.network
                .zone1_path_rules
                .push(crate::config::Zone1PathRule { host, paths });
        }
    }
    for domain in &args.zone2_allow {
        if !cfg.network.zone2_allow_domains.contains(domain) {
            cfg.network.zone2_allow_domains.push(domain.clone());
        }
    }
    for host in &args.deny {
        if !cfg.network.blocked_hosts.contains(host) {
            cfg.network.blocked_hosts.push(host.clone());
        }
    }
    if let Some(n) = args.zone2_max_requests {
        cfg.network.zone2_max_requests = Some(n);
    }
    if let Some(n) = args.zone2_max_bytes {
        cfg.network.zone2_max_bytes = Some(n);
    }
    if args.no_zone2 {
        cfg.network.zone2_enabled = false;
    }
    if args.gate {
        cfg.gate.enabled = true;
    }
    if args.no_gate {
        cfg.gate.enabled = false;
    }
    if args.no_seccomp {
        cfg.security.seccomp = false;
    }
    if args.network_namespace {
        cfg.security.network_namespace = true;
    }
    if args.no_network_namespace {
        cfg.security.network_namespace = false;
    }
    if args.vm {
        cfg.security.vm = true;
    }
    if let Some(cpus) = args.vm_cpus {
        cfg.security.vm_vcpus = cpus;
    }
    if let Some(ram) = args.vm_ram {
        cfg.security.vm_ram_mib = ram;
    }
    // Load --env-file before --secret so --secret can override individual keys.
    if let Some(env_path) = &args.env_file {
        let content = std::fs::read_to_string(env_path)
            .map_err(|e| anyhow::anyhow!("cannot read --env-file {:?}: {e}", env_path))?;
        for (lineno, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (key, val) = trimmed.split_once('=').ok_or_else(|| {
                anyhow::anyhow!(
                    "--env-file {:?} line {}: {:?} is not KEY=VALUE",
                    env_path,
                    lineno + 1,
                    trimmed
                )
            })?;
            cfg.secrets
                .insert(key.trim().to_string(), strip_env_quotes(val));
        }
    }
    for kv in &args.secret {
        let (key, val) = kv
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--secret {:?} must be KEY=VALUE", kv))?;
        cfg.secrets.insert(key.to_string(), val.to_string());
    }

    // Expand environment variable references in secret values.
    // Supports $VAR_NAME and ${VAR_NAME} syntax.
    for val in cfg.secrets.values_mut() {
        *val = expand_env_vars(val);
    }

    // Merge config + CLI read-only paths and validate all exist.
    let read_only_resolved: Vec<PathBuf> = cfg
        .sandbox
        .read_only_paths
        .iter()
        .chain(args.read_only.iter())
        .map(|p| {
            let resolved = p.canonicalize().unwrap_or_else(|_| p.clone());
            if !resolved.exists() {
                Err(anyhow::anyhow!("read-only path {:?} does not exist", p))
            } else {
                Ok(resolved)
            }
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    // Merge config + CLI read-write paths and validate all exist.
    let mut extra_rw_resolved: Vec<PathBuf> = cfg
        .sandbox
        .rw_paths
        .iter()
        .chain(args.extra_rw.iter())
        .map(|p| {
            let resolved = p.canonicalize().unwrap_or_else(|_| p.clone());
            if !resolved.exists() {
                Err(anyhow::anyhow!("read-write path {:?} does not exist", p))
            } else {
                Ok(resolved)
            }
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    // ── Pre-flight config warnings ──────────────────────────────────────────
    if !args.quiet {
        let issues = crate::commands::config::collect_issues(&cfg);
        for issue in &issues {
            match issue.severity {
                crate::commands::config::Severity::Warning => {
                    warn!("{}", issue.message);
                }
                crate::commands::config::Severity::Error => {
                    warn!("config error: {}", issue.message);
                }
            }
        }
    }

    // ── Dry-run: print effective config and exit ───────────────────────────
    if args.dry_run {
        // Mask secret values for display.
        let mut display_cfg = cfg.clone();
        for val in display_cfg.secrets.values_mut() {
            let len = val.len();
            if len > 4 {
                let end = val
                    .char_indices()
                    .nth(4)
                    .map(|(i, _)| i)
                    .unwrap_or(val.len());
                *val = format!("{}…({len} chars)", &val[..end]);
            } else {
                *val = format!("…({len} chars)");
            }
        }
        eprintln!("# Effective configuration (--dry-run)");
        match &config_source {
            ConfigSource::Explicit(p) => eprintln!("# Config: {}", p.display()),
            ConfigSource::Discovered(p) => {
                eprintln!("# Config: {} (auto-discovered)", p.display())
            }
            ConfigSource::Defaults => eprintln!("# Config: defaults (no insilo.toml found)"),
        }
        eprintln!("# Command: {}", args.cmd.join(" "));
        if let Some(ref t) = args.timeout {
            eprintln!("# Timeout: {t} (from --timeout)");
        } else if let Some(ref t) = display_cfg.sandbox.timeout {
            eprintln!("# Timeout: {t} (from config)");
        }
        if args.no_landlock {
            eprintln!("# Landlock: disabled (--no-landlock)");
        }
        if args.no_seccomp {
            eprintln!("# Seccomp: disabled (--no-seccomp)");
        }
        eprintln!();
        print!("{}", display_cfg.to_toml());

        // Show key env vars that would be set on the child.
        eprintln!();
        eprintln!("# Environment variables set on child:");
        eprintln!("#   HTTP_PROXY=http://127.0.0.1:<port>");
        eprintln!("#   HTTPS_PROXY=http://127.0.0.1:<port>");
        eprintln!("#   http_proxy=http://127.0.0.1:<port>");
        eprintln!("#   https_proxy=http://127.0.0.1:<port>");
        eprintln!("#   SSL_CERT_FILE=<ephemeral CA cert>");
        eprintln!("#   NODE_EXTRA_CA_CERTS=<ephemeral CA cert>");
        eprintln!("#   REQUESTS_CA_BUNDLE=<ephemeral CA cert>");
        if !cfg.secrets.is_empty() {
            for key in cfg.secrets.keys() {
                eprintln!("#   {key}=sk-placeholder-{key}");
            }
        }
        if !args.extra_env.is_empty() {
            for kv in &args.extra_env {
                eprintln!("#   {kv}");
            }
        }
        let mut inherit_vars: Vec<&str> =
            cfg.sandbox.inherit_env.iter().map(String::as_str).collect();
        for v in &args.inherit_env {
            if !inherit_vars.contains(&v.as_str()) {
                inherit_vars.push(v);
            }
        }
        for var_name in &inherit_vars {
            let val = std::env::var(var_name).unwrap_or_else(|_| "(not set)".into());
            eprintln!("#   {var_name}={val}  (inherited)");
        }

        return Ok(0);
    }

    let (program, rest) = args
        .cmd
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("no command specified"))?;

    // ── Workspace validation / auto-creation ─────────────────────────────────
    validate_or_create_workspace(&cfg.sandbox.workspace)?;

    // ── Pre-fork: everything here runs single-threaded ──────────────────────

    // Ephemeral CA — written to a tempfile so the child can find it via SSL_CERT_FILE.
    let ca = Arc::new(CaConfig::generate()?);
    let mut ca_file = NamedTempFile::new()?;
    // Write PEM (not DER) — SSL_CERT_FILE and equivalents expect PEM format.
    ca_file.write_all(ca.ca_cert_pem().as_bytes())?;
    ca_file.flush()?;
    let ca_path = ca_file.path().to_path_buf();

    let vault = Arc::new(SecretVault::from_config(&cfg.secrets));

    let zone1_path_rules: Vec<ProxyZone1PathRule> = cfg
        .network
        .zone1_path_rules
        .iter()
        .map(|r| ProxyZone1PathRule {
            host: r.host.clone(),
            paths: r.paths.clone(),
        })
        .collect();

    let classifier =
        ZoneClassifier::new(cfg.network.allow_hosts.clone(), cfg.network.zone2_enabled)
            .with_zone2_allow_domains(cfg.network.zone2_allow_domains.clone())
            .with_zone1_path_rules(zone1_path_rules)
            .with_blocked_hosts(cfg.network.blocked_hosts.clone());

    let namespace_enabled = cfg.security.network_namespace;
    let vm_enabled = cfg.security.vm;

    // Pre-flight checks for VM mode.
    if vm_enabled {
        if !cfg!(feature = "vm") {
            anyhow::bail!(
                "security.vm = true but insilo was compiled without --features vm\n\
                 rebuild with: cargo build --release --features vm"
            );
        }
        if !std::path::Path::new("/dev/kvm").exists() {
            anyhow::bail!(
                "security.vm = true but /dev/kvm is not available\n\
                 ensure KVM is enabled: modprobe kvm_intel  (or kvm_amd)"
            );
        }
        if std::fs::File::open("/dev/kvm").is_err() {
            anyhow::bail!(
                "security.vm = true but /dev/kvm is not accessible\n\
                 add your user to the kvm group: sudo usermod -aG kvm $USER"
            );
        }
        if cfg.security.vm_vcpus == 0 || cfg.security.vm_vcpus > 16 {
            anyhow::bail!(
                "vm_vcpus = {} is out of range (must be 1–16)",
                cfg.security.vm_vcpus
            );
        }
    }

    // Bind proxy (TCP) and DNS (UDP) sockets before fork.
    // Network namespace / microVM: bind on 0.0.0.0 so the proxy is reachable from the child
    // namespace / VM via the veth host IP (10.9.0.1).
    // Default mode: bind on loopback only.
    let bind_host = if namespace_enabled || vm_enabled {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };

    let proxy_std = {
        let l = std::net::TcpListener::bind(format!("{bind_host}:0"))?;
        l.set_nonblocking(true)?;
        l
    };
    let proxy_port = proxy_std.local_addr()?.port();

    let dns_std = {
        let s = std::net::UdpSocket::bind(format!("{bind_host}:0"))?;
        s.set_nonblocking(true)?;
        s
    };
    let dns_port = dns_std.local_addr()?.port();

    // Proxy URL exposed to the child.
    let proxy_url = if namespace_enabled || vm_enabled {
        // Child reaches proxy via veth host IP after namespace / VM setup.
        format!("http://10.9.0.1:{proxy_port}")
    } else {
        format!("http://127.0.0.1:{proxy_port}")
    };

    // ── Gate setup ──────────────────────────────────────────────────────────
    //
    // When enabled, locate the insilo-gate binary, write .mcp.json to the
    // workspace (so Claude Code auto-loads the gate as an MCP server), and
    // add the binary's parent directory to the Landlock allowlist so the
    // sandboxed agent can exec() it.

    let mut extra_ro_paths: Vec<PathBuf> = read_only_resolved;
    let _mcp_guard; // held until run_inner returns (after child exits)

    if cfg.gate.enabled {
        let gate_bin = find_gate_binary()?;
        if let Some(parent) = gate_bin.parent() {
            extra_ro_paths.push(parent.to_path_buf());
        }
        let guard = McpJsonGuard::setup(
            &cfg.sandbox.workspace,
            &gate_bin,
            cfg.gate.timeout_secs,
            &cfg.gate.auto_approve,
            cfg.gate.max_calls_per_minute,
            &cfg.gate.auto_deny,
            &cfg.gate.allowed_tools,
            args.no_gate_tui,
        )?;
        // Allow the sandboxed gate process to bind/connect the Unix socket.
        if let Some(ref dir) = guard.sock_dir {
            extra_rw_resolved.push(dir.path().to_path_buf());
        }
        _mcp_guard = Some(guard);
        info!(binary = %gate_bin.display(), "gate: enabled");
    } else {
        _mcp_guard = None;
    }

    // Parse --timeout (CLI overrides config).
    let timeout_str = args.timeout.as_deref().or(cfg.sandbox.timeout.as_deref());
    let timeout_duration = if let Some(t) = timeout_str {
        let secs = crate::commands::gate::parse_since(t).ok_or_else(|| {
            anyhow::anyhow!("invalid timeout {:?} — expected e.g. 30m, 2h, 90s", t)
        })?;
        if secs == 0 {
            anyhow::bail!("timeout must be > 0");
        }
        Some(std::time::Duration::from_secs(secs))
    } else {
        None
    };

    info!(
        proxy_port,
        dns_port,
        workspace = %cfg.sandbox.workspace.display(),
        seccomp   = cfg.security.seccomp,
        zone2     = cfg.network.zone2_enabled,
        namespace = namespace_enabled,
        gate      = cfg.gate.enabled,
        "starting sandbox"
    );

    let landlock_enabled = !args.no_landlock;

    if !args.quiet {
        let session_name = args.name.as_deref().or(cfg.sandbox.name.as_deref());
        print_startup_banner(
            &cfg,
            proxy_port,
            dns_port,
            timeout_duration,
            landlock_enabled,
            session_name,
            &args.cmd,
            Some(&config_source),
            global_config_path.as_ref(),
        );
        if let Some(ref guard) = _mcp_guard {
            if let Some(ref hint) = guard.connect_hint {
                eprintln!("{hint}");
            }
        }
    }

    // ── Resolve program binary for Landlock ──────────────────────────────────
    // When the program lives outside the default Landlock read-only paths
    // (e.g. ~/.local/bin/claude), the child can't exec() it.  Resolve the
    // binary's absolute path (and symlink target) and add their parent
    // directories to the read-only allowlist.
    if landlock_enabled {
        let bin_path = if Path::new(program).is_absolute() {
            Some(PathBuf::from(program))
        } else {
            super::doctor::find_on_path(program)
        };
        if let Some(bp) = bin_path {
            if let Some(parent) = bp.parent() {
                extra_ro_paths.push(parent.to_path_buf());
            }
            if let Ok(canonical) = bp.canonicalize() {
                if canonical != bp {
                    if let Some(parent) = canonical.parent() {
                        extra_ro_paths.push(parent.to_path_buf());
                    }
                }
            }
        }
    }

    // ── Build child Command ─────────────────────────────────────────────────

    let mut cmd = std::process::Command::new(program);
    cmd.args(rest);

    cmd.env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url);

    cmd.env("SSL_CERT_FILE", &ca_path)
        .env("NODE_EXTRA_CA_CERTS", &ca_path)
        .env("REQUESTS_CA_BUNDLE", &ca_path);

    for (name, placeholder) in vault.child_env() {
        cmd.env(name, placeholder);
    }

    // [sandbox.env] KEY = "VALUE": set env vars from config.
    for (key, val) in &cfg.sandbox.env {
        cmd.env(key, val);
    }

    // --env KEY=VALUE: pass non-secret env vars directly to the child (overrides config).
    for kv in &args.extra_env {
        if let Some((key, val)) = kv.split_once('=') {
            cmd.env(key, val);
        } else {
            anyhow::bail!("--env value {:?} must be KEY=VALUE", kv);
        }
    }

    // Inherit env vars from config + CLI (deduplicated).
    let mut inherit_vars: Vec<&str> = cfg.sandbox.inherit_env.iter().map(String::as_str).collect();
    for v in &args.inherit_env {
        if !inherit_vars.contains(&v.as_str()) {
            inherit_vars.push(v);
        }
    }
    for var_name in &inherit_vars {
        if let Ok(val) = std::env::var(var_name) {
            cmd.env(var_name, val);
        } else {
            warn!("inherit-env {var_name}: not set in host environment, skipping");
        }
    }

    let workspace = cfg.sandbox.workspace.clone();

    // Build SeccompConfig from the config file.
    let seccomp_cfg = {
        let profile = if !cfg.security.seccomp {
            SeccompProfile::None
        } else {
            match cfg.security.seccomp_profile.as_deref() {
                Some("allowlist") => SeccompProfile::Allowlist,
                Some("none") => SeccompProfile::None,
                Some("denylist") | None => SeccompProfile::Denylist,
                Some(other) => {
                    warn!("unknown seccomp_profile {other:?}, falling back to denylist");
                    SeccompProfile::Denylist
                }
            }
        };
        SeccompConfig {
            profile,
            extra_allow: cfg.security.seccomp_allow.clone(),
            extra_deny: cfg.security.seccomp_deny.clone(),
        }
    };

    // Record proxy log byte offset now (before workspace is moved into run fn).
    let proxy_log_path = workspace.join("insilo-proxy.jsonl");
    let proxy_log_start = std::fs::metadata(&proxy_log_path)
        .map(|m| m.len())
        .unwrap_or(0);

    // Zone 2 session rate limiter (None when both limits are unset).
    let zone2_limiter: Option<Arc<Zone2Limiter>> =
        if cfg.network.zone2_max_requests.is_some() || cfg.network.zone2_max_bytes.is_some() {
            Some(Arc::new(Zone2Limiter::new(
                cfg.network.zone2_max_requests,
                cfg.network.zone2_max_bytes,
            )))
        } else {
            None
        };

    let session_start = std::time::Instant::now();

    let exit_code = if vm_enabled {
        run_with_vm(
            cmd,
            &cfg,
            namespace_enabled,
            seccomp_cfg.clone(),
            landlock_enabled,
            workspace,
            proxy_port,
            dns_port,
            proxy_std,
            dns_std,
            classifier,
            vault,
            ca.clone(),
            extra_ro_paths,
            extra_rw_resolved,
            ca_file,
            zone2_limiter,
            timeout_duration,
            args.pid_file.as_deref(),
            args.config.clone(),
        )
    } else if namespace_enabled {
        run_with_namespace(
            cmd,
            seccomp_cfg.clone(),
            landlock_enabled,
            workspace,
            NetnsSetup::new(proxy_port, dns_port),
            proxy_std,
            dns_std,
            classifier,
            vault,
            ca.clone(),
            extra_ro_paths,
            extra_rw_resolved,
            ca_file,
            zone2_limiter,
            timeout_duration,
            args.pid_file.as_deref(),
            args.config.clone(),
        )
    } else {
        run_default(
            cmd,
            workspace,
            seccomp_cfg.clone(),
            landlock_enabled,
            proxy_std,
            dns_std,
            classifier,
            vault,
            ca,
            extra_ro_paths,
            extra_rw_resolved,
            ca_file,
            zone2_limiter,
            timeout_duration,
            args.pid_file.as_deref(),
            args.config.clone(),
        )
    };

    let elapsed = session_start.elapsed();

    // Resolve the exit code (print error if the sandbox failed).
    let code = match &exit_code {
        Ok(c) => *c,
        Err(_) => 1,
    };

    if !args.quiet {
        // Print gate session summary after the agent exits.
        if let Some(guard) = &_mcp_guard {
            guard.print_session_summary();
        }

        // Print proxy session summary (always — proxy is always running).
        print_proxy_session_summary(&proxy_log_path, proxy_log_start);

        // Print session duration and exit code.
        print_exit_summary(code, elapsed);
    }

    // Clean up PID file.
    if let Some(ref pf) = args.pid_file {
        let _ = std::fs::remove_file(pf);
    }

    exit_code
}

/// Print a one-line proxy session summary to stderr.
///
/// Reads only the log entries written after `start_offset` bytes so previous
/// sessions don't inflate the counts.  Silently returns if the log is absent,
/// empty, or unreadable.
fn print_proxy_session_summary(log_path: &std::path::Path, start_offset: u64) {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut f) = std::fs::File::open(log_path) else {
        return;
    };
    f.seek(SeekFrom::Start(start_offset)).ok();
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_err() {
        return;
    }

    let entries: Vec<serde_json::Value> = buf
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();

    if entries.is_empty() {
        return;
    }

    let total = entries.len();
    let zone1 = entries
        .iter()
        .filter(|e| e["zone"].as_u64() == Some(1))
        .count();
    let zone2 = entries
        .iter()
        .filter(|e| e["zone"].as_u64() == Some(2))
        .count();
    let zone3 = entries
        .iter()
        .filter(|e| e["zone"].as_u64() == Some(3))
        .count();
    let blocked = entries
        .iter()
        .filter(|e| e["blocked"].as_bool() == Some(true))
        .count();
    let total_bytes: u64 = entries.iter().filter_map(|e| e["bytes"].as_u64()).sum();
    let bytes_str = super::time_fmt::fmt_bytes(total_bytes);

    eprintln!(
        "Proxy session: {} requests · Z1:{zone1} Z2:{zone2} Z3:{zone3} blocked:{blocked} · {bytes_str}",
        total
    );

    // Show block reason breakdown if there were blocked requests.
    if blocked > 0 {
        use std::collections::HashMap;
        let mut reasons: HashMap<&str, usize> = HashMap::new();
        for e in &entries {
            if e["blocked"].as_bool() == Some(true) {
                let r = e["reason"].as_str().unwrap_or("unknown");
                *reasons.entry(r).or_default() += 1;
            }
        }
        let mut reason_vec: Vec<(&&str, &usize)> = reasons.iter().collect();
        reason_vec.sort_by(|a, b| b.1.cmp(a.1));
        let parts: Vec<String> = reason_vec.iter().map(|(r, c)| format!("{r}:{c}")).collect();
        eprintln!("  blocked: {}", parts.join(" · "));
    }
}

fn print_exit_summary(exit_code: i32, elapsed: std::time::Duration) {
    let color = super::color::use_color(&std::io::stderr());
    let (bold, dim, grn, red, rst) = if color {
        ("\x1b[1m", "\x1b[2m", "\x1b[32m", "\x1b[31m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };

    let dur = super::time_fmt::fmt_duration_secs(elapsed.as_secs());

    let code_str = if exit_code == 0 {
        format!("{grn}0{rst}")
    } else {
        format!("{red}{exit_code}{rst}")
    };

    eprintln!("{bold}insilo{rst} session ended  {dim}exit {rst}{code_str}  {dim}duration {dur}{rst}");
}

/// Print a startup banner to stderr summarising the active sandbox configuration.
#[allow(clippy::too_many_arguments)]
fn print_startup_banner(
    cfg: &Config,
    proxy_port: u16,
    dns_port: u16,
    timeout: Option<std::time::Duration>,
    landlock_enabled: bool,
    session_name: Option<&str>,
    cmd: &[String],
    config_source: Option<&crate::config::ConfigSource>,
    global_config_path: Option<&PathBuf>,
) {
    use std::io::Write;

    let color = super::color::use_color(&std::io::stderr());
    let mut err = std::io::stderr().lock();

    let (bold, dim, grn, red, cyn, rst) = if color {
        (
            "\x1b[1m", "\x1b[2m", "\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[0m",
        )
    } else {
        ("", "", "", "", "", "")
    };

    let on = format!("{grn}enabled{rst}");
    let off = format!("{red}disabled{rst}");

    let ws = cfg
        .sandbox
        .workspace
        .canonicalize()
        .unwrap_or_else(|_| cfg.sandbox.workspace.clone());

    let name_str = session_name
        .map(|n| format!("  {cyn}{n}{rst}"))
        .unwrap_or_default();
    let _ = writeln!(
        err,
        "{bold}insilo sandbox{rst}{name_str}  {dim}proxy :{proxy_port}  dns :{dns_port}{rst}"
    );
    if let Some(src) = config_source {
        match src {
            crate::config::ConfigSource::Explicit(p)
            | crate::config::ConfigSource::Discovered(p) => {
                let _ = writeln!(err, "  {dim}config {}{rst}", p.display());
            }
            crate::config::ConfigSource::Defaults => {
                let _ = writeln!(
                    err,
                    "  {dim}config (defaults — run 'insilo init' to create insilo.toml){rst}"
                );
            }
        }
    }
    if let Some(gp) = global_config_path {
        let _ = writeln!(err, "  {dim}global {}{rst}", gp.display());
    }

    // Command being sandboxed.
    let cmd_display = cmd
        .iter()
        .map(|a| {
            if a.contains(' ') || a.contains('"') || a.contains('\'') || a.is_empty() {
                format!("{a:?}")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let _ = writeln!(err, "  {dim}${rst} {cmd_display}");

    let _ = writeln!(err, "  workspace  {}", ws.display());

    // Extra Landlock paths (from config + CLI).
    if !cfg.sandbox.read_only_paths.is_empty() {
        let paths: Vec<String> = cfg
            .sandbox
            .read_only_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let _ = writeln!(err, "  {dim}read-only  {}{rst}", paths.join(", "));
    }
    if !cfg.sandbox.rw_paths.is_empty() {
        let paths: Vec<String> = cfg
            .sandbox
            .rw_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let _ = writeln!(err, "  {dim}read-write {}{rst}", paths.join(", "));
    }

    // Zone 1 — compact host list (truncate at 3).
    if cfg.network.allow_hosts.is_empty() {
        let _ = writeln!(
            err,
            "  {cyn}zone 1{rst}     {dim}(no hosts — all external APIs blocked){rst}"
        );
    } else {
        let n = cfg.network.allow_hosts.len();
        let visible: Vec<&str> = cfg
            .network
            .allow_hosts
            .iter()
            .map(String::as_str)
            .take(3)
            .collect();
        let hosts_str = visible.join(", ");
        let suffix = if n > 3 {
            format!(" {dim}+{} more{rst}", n - 3)
        } else {
            String::new()
        };
        let _ = writeln!(
            err,
            "  {cyn}zone 1{rst}     {grn}{hosts_str}{rst}{suffix}  {dim}({n} host{}){rst}",
            if n == 1 { "" } else { "s" }
        );
    }

    // Zone 1 path rules — show per-host path restrictions when configured.
    for rule in &cfg.network.zone1_path_rules {
        if !rule.paths.is_empty() {
            let paths_str = rule.paths.join(", ");
            let _ = writeln!(
                err,
                "  {cyn}  paths{rst}     {dim}{}{rst}  →  {paths_str}",
                rule.host
            );
        }
    }

    // Zone 2 — GET/HEAD only public web.
    if cfg.network.zone2_enabled {
        let mut z2_extras: Vec<String> = Vec::new();
        if !cfg.network.zone2_allow_domains.is_empty() {
            let n = cfg.network.zone2_allow_domains.len();
            let visible: Vec<&str> = cfg
                .network
                .zone2_allow_domains
                .iter()
                .map(String::as_str)
                .take(3)
                .collect();
            let suffix = if n > 3 {
                format!("+{} more", n - 3)
            } else {
                String::new()
            };
            let list = if suffix.is_empty() {
                visible.join(", ")
            } else {
                format!("{}, {suffix}", visible.join(", "))
            };
            z2_extras.push(format!("allowlist: {list}"));
        }
        if let Some(n) = cfg.network.zone2_max_requests {
            z2_extras.push(format!("max {n} requests"));
        }
        if let Some(b) = cfg.network.zone2_max_bytes {
            z2_extras.push(format!("max {}", super::time_fmt::fmt_bytes(b)));
        }
        let z2_extra = if z2_extras.is_empty() {
            String::new()
        } else {
            format!("  {dim}({}){rst}", z2_extras.join(", "))
        };
        let _ = writeln!(
            err,
            "  {cyn}zone 2{rst}     {on}  {dim}(GET/HEAD only, auth stripped){rst}{z2_extra}"
        );
    } else {
        let _ = writeln!(err, "  {cyn}zone 2{rst}     {off}");
    }

    // Zone 3 is always blocked — mention it so users know it's not an omission.
    let _ = writeln!(
        err,
        "  {cyn}zone 3{rst}     {red}blocked{rst}  {dim}(internal IPs, localhost){rst}"
    );
    if !cfg.network.blocked_hosts.is_empty() {
        let n = cfg.network.blocked_hosts.len();
        let visible: Vec<&str> = cfg
            .network
            .blocked_hosts
            .iter()
            .map(String::as_str)
            .take(5)
            .collect();
        let hosts_str = visible.join(", ");
        let suffix = if n > 5 {
            format!(" +{} more", n - 5)
        } else {
            String::new()
        };
        let _ = writeln!(err, "  {red}deny{rst}       {hosts_str}{suffix}");
    }

    // Security features.
    let ns_str = if cfg.security.network_namespace {
        on.as_str()
    } else {
        off.as_str()
    };
    let sc_str = if cfg.security.vm {
        // In VM mode, seccomp is not applied to the VMM process — the VM
        // itself provides kernel-level isolation.
        dim
    } else if cfg.security.seccomp {
        on.as_str()
    } else {
        off.as_str()
    };
    let timeout_str = if let Some(dur) = timeout {
        format!(
            "    timeout  {}",
            super::time_fmt::fmt_duration_secs(dur.as_secs())
        )
    } else {
        String::new()
    };
    let ll_str = if landlock_enabled {
        on.as_str()
    } else {
        off.as_str()
    };
    let vm_str = if cfg.security.vm {
        format!(
            "    vm  {} ({}cpu/{}M)",
            on, cfg.security.vm_vcpus, cfg.security.vm_ram_mib
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        err,
        "  namespace  {ns_str}    seccomp  {sc_str}    landlock  {ll_str}{vm_str}{timeout_str}"
    );

    // Gate.
    if cfg.gate.enabled {
        let mut extras: Vec<String> = Vec::new();
        if let Some(t) = cfg.gate.timeout_secs {
            extras.push(format!("timeout {t}s"));
        }
        if !cfg.gate.auto_approve.is_empty() {
            extras.push(format!("{} auto-approve", cfg.gate.auto_approve.len()));
        }
        if !cfg.gate.auto_deny.is_empty() {
            extras.push(format!("{} auto-deny", cfg.gate.auto_deny.len()));
        }
        if let Some(r) = cfg.gate.max_calls_per_minute {
            extras.push(format!("rate {r}/min"));
        }
        if !cfg.gate.allowed_tools.is_empty() {
            extras.push(format!("{} allowed tools", cfg.gate.allowed_tools.len()));
        }
        let extra_str = if extras.is_empty() {
            String::new()
        } else {
            format!("  {dim}({}){rst}", extras.join(", "))
        };
        let _ = writeln!(err, "  gate       {on}{extra_str}");
    } else {
        let _ = writeln!(err, "  gate       {off}");
    }

    // Secrets and inherited env.
    let n_secrets = cfg.secrets.len();
    if n_secrets > 0 {
        let keys: Vec<&str> = cfg.secrets.keys().map(String::as_str).take(3).collect();
        let keys_str = keys.join(", ");
        let suffix = if n_secrets > 3 {
            format!(" +{} more", n_secrets - 3)
        } else {
            String::new()
        };
        let _ = writeln!(
            err,
            "  secrets    {dim}{keys_str}{suffix}  ({n_secrets} key{}){rst}",
            if n_secrets == 1 { "" } else { "s" }
        );
    }
    if !cfg.sandbox.inherit_env.is_empty() {
        let vars = cfg.sandbox.inherit_env.join(", ");
        let _ = writeln!(err, "  {dim}inherit   {vars}{rst}");
    }
}

// ── Default: Command::spawn() + pre_exec (Landlock + seccomp, no namespace) ─

#[allow(clippy::too_many_arguments)]
fn run_default(
    mut cmd: std::process::Command,
    workspace: std::path::PathBuf,
    seccomp_cfg: SeccompConfig,
    landlock_enabled: bool,
    proxy_std: std::net::TcpListener,
    dns_std: std::net::UdpSocket,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
    ca: Arc<CaConfig>,
    extra_ro_paths: Vec<PathBuf>,
    extra_rw_paths: Vec<PathBuf>,
    ca_file: NamedTempFile,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
    timeout: Option<std::time::Duration>,
    pid_file: Option<&std::path::Path>,
    config_path: Option<PathBuf>,
) -> anyhow::Result<i32> {
    let mut ll_cfg = LandlockConfig::new(&workspace);
    ll_cfg.read_only_paths.extend(extra_ro_paths);
    ll_cfg.rw_paths.extend(extra_rw_paths);

    // SAFETY: pre_exec runs in the child after fork(), before exec().
    // Single-threaded at this point — safe for Landlock and seccomp.
    unsafe {
        cmd.pre_exec(move || {
            if landlock_enabled {
                landlock_apply(&ll_cfg).map_err(|e| std::io::Error::other(e.to_string()))?;
            }
            if !matches!(seccomp_cfg.profile, SeccompProfile::None) {
                seccomp_apply(&seccomp_cfg).map_err(|e| std::io::Error::other(e.to_string()))?;
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| {
        let prog = cmd.get_program().to_string_lossy().to_string();
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!("command {prog:?} not found — is it installed and on PATH?")
        } else {
            anyhow::anyhow!("failed to spawn {prog:?}: {e}")
        }
    })?;

    // Ignore SIGINT in the parent so Ctrl+C goes to the child (same
    // process group) and we stay alive to run cleanup.
    ignore_sigint();

    if let Some(pf) = pid_file {
        if let Err(e) = std::fs::write(pf, child.id().to_string()) {
            warn!("failed to write PID file {:?}: {e}", pf);
        }
    }

    let access_log = AccessLog::open(&workspace.join("insilo-proxy.jsonl"))
        .map_err(|e| warn!("proxy access log open failed: {e}"))
        .ok();

    let mut child = child;
    let child_id = child.id();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let exit_code = rt.block_on(run_parent_async(
        proxy_std,
        dns_std,
        classifier,
        vault,
        ca,
        access_log,
        zone2_limiter,
        child_id,
        move || Ok(exit_status_to_code(child.wait()?)),
        timeout,
        "sandbox",
        config_path,
    ))?;

    drop(ca_file);
    Ok(exit_code)
}

/// Ignore SIGINT in the parent process so Ctrl+C doesn't kill us before cleanup.
///
/// The child process (in the same process group in default mode, or forwarded
/// in namespace/microVM mode) still receives the signal.  When the child exits, waitpid()
/// returns and the parent runs cleanup (exit summary, MCP guard drop, PID file
/// removal) before exiting with the child's exit code.
fn ignore_sigint() {
    unsafe {
        nix::libc::signal(nix::libc::SIGINT, nix::libc::SIG_IGN);
    }
    debug!("SIGINT ignored in parent (child handles Ctrl+C)");
}

/// Convert a `std::process::ExitStatus` to an exit code.
///
/// - Normal exit: use the exit code directly.
/// - Killed by signal: return 128 + signal number (standard Unix convention).
fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        debug!(signal = sig, "child killed by signal");
        128 + sig
    } else {
        1
    }
}

/// Convert a nix `WaitStatus` to an exit code.
///
/// - Normal exit: use the exit code directly.
/// - Killed by signal: return 128 + signal number (standard Unix convention).
fn wait_status_to_code(status: nix::sys::wait::WaitStatus) -> i32 {
    match status {
        nix::sys::wait::WaitStatus::Exited(_, code) => code,
        nix::sys::wait::WaitStatus::Signaled(_, sig, _) => {
            debug!(signal = ?sig, "child killed by signal");
            128 + sig as i32
        }
        other => {
            warn!(status = ?other, "unexpected child wait status");
            1
        }
    }
}

/// Send SIGTERM to a child process, wait 5 seconds, then SIGKILL if still alive.
fn kill_child_graceful(pid: u32) {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;

    let nix_pid = Pid::from_raw(pid as i32);
    let _ = kill(nix_pid, Signal::SIGTERM);

    // Give the child 5s to exit gracefully.
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        // Check if process still exists (signal 0 = probe).
        if kill(nix_pid, None).is_err() {
            return; // Already gone.
        }
    }
    eprintln!("insilo: child did not exit after SIGTERM, sending SIGKILL");
    let _ = kill(nix_pid, Signal::SIGKILL);
}

/// Parent-side async logic shared across all isolation modes.
///
/// Starts the proxy and DNS servers, forwards SIGTERM to the child, waits for
/// the child (with optional timeout), and returns the exit code.
#[allow(clippy::too_many_arguments)]
async fn run_parent_async(
    proxy_std: std::net::TcpListener,
    dns_std: std::net::UdpSocket,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
    ca: Arc<CaConfig>,
    access_log: Option<insilo_proxy::access_log::AccessLog>,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
    child_pid: u32,
    wait_fn: impl FnOnce() -> anyhow::Result<i32> + Send + 'static,
    timeout: Option<std::time::Duration>,
    timeout_label: &str,
    config_path: Option<PathBuf>,
) -> anyhow::Result<i32> {
    let proxy_listener = tokio::net::TcpListener::from_std(proxy_std)?;
    let dns_socket = tokio::net::UdpSocket::from_std(dns_std)?;

    let reload_handle = serve_on_listener(
        proxy_listener,
        classifier,
        vault,
        ca,
        access_log,
        zone2_limiter,
    );
    serve_on_socket(
        dns_socket,
        DnsFilter::new(reload_handle.classifier_handle()),
    );

    // ── SIGUSR1: hot-reload config ───────────────────────────────────────────
    // We use SIGUSR1 instead of SIGHUP because SIGHUP propagates to the child
    // process group and corrupts TUI applications (e.g. Claude Code interprets
    // SIGHUP as "terminal disconnected").
    {
        let handle = reload_handle.clone();
        let cfg_path = config_path.clone();
        tokio::spawn(async move {
            let mut sig = match tokio::signal::unix::signal(
                tokio::signal::unix::SignalKind::user_defined1(),
            ) {
                Ok(s) => s,
                Err(e) => {
                    warn!("cannot register SIGUSR1 handler: {e}");
                    return;
                }
            };
            loop {
                sig.recv().await;
                reload_config(&handle, cfg_path.as_deref());
            }
        });
    }

    let sigterm_child = child_pid;
    tokio::spawn(async move {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
            debug!("SIGTERM received, forwarding to child {sigterm_child}");
            kill_child_graceful(sigterm_child);
        }
    });

    let wait_handle = tokio::task::spawn_blocking(wait_fn);

    if let Some(dur) = timeout {
        tokio::select! {
            result = wait_handle => {
                let code = result??;
                Ok(code)
            }
            _ = tokio::time::sleep(dur) => {
                eprintln!("insilo: --timeout reached, terminating {timeout_label}");
                kill_child_graceful(child_pid);
                Ok(124)
            }
        }
    } else {
        let code = wait_handle.await??;
        Ok(code)
    }
}

/// Re-read the config and hot-swap the proxy's classifier and vault.
fn reload_config(handle: &ReloadHandle, config_path: Option<&std::path::Path>) {
    let path_buf = config_path.map(PathBuf::from);
    let cfg = match crate::config::Config::load(path_buf.as_ref()) {
        Ok(c) => c,
        Err(e) => {
            warn!("config reload failed: {e}");
            return;
        }
    };

    let zone1_path_rules: Vec<ProxyZone1PathRule> = cfg
        .network
        .zone1_path_rules
        .iter()
        .map(|r| ProxyZone1PathRule {
            host: r.host.clone(),
            paths: r.paths.clone(),
        })
        .collect();

    let new_classifier =
        ZoneClassifier::new(cfg.network.allow_hosts.clone(), cfg.network.zone2_enabled)
            .with_zone2_allow_domains(cfg.network.zone2_allow_domains.clone())
            .with_zone1_path_rules(zone1_path_rules)
            .with_blocked_hosts(cfg.network.blocked_hosts.clone());

    handle.swap_classifier(new_classifier);

    let new_vault = SecretVault::from_config(&cfg.secrets);
    handle.swap_vault(new_vault);

    info!(
        zone1_hosts = cfg.network.allow_hosts.len(),
        secrets = cfg.secrets.len(),
        "config reloaded (SIGUSR1)",
    );
}

// ── Network namespace: nix::fork() directly to avoid deadlock ──────────────────────────
//
// Command::spawn() uses an internal error pipe: the parent blocks inside
// spawn() waiting for the child to exec() (so it can detect exec errors).
// If we call sync_wait() inside pre_exec, the child blocks waiting for the
// parent, which is itself blocked waiting for the child — deadlock.
//
// Solution: use nix::fork() directly.  The parent returns immediately after
// the fork and can proceed with uid/gid map writing and veth setup.  The
// child uses cmd.exec() (exec-in-place, no second fork) after the network
// namespace is fully configured.

#[allow(clippy::too_many_arguments)]
fn run_with_namespace(
    mut cmd: std::process::Command,
    seccomp_cfg: SeccompConfig,
    landlock_enabled: bool,
    workspace: std::path::PathBuf,
    ns: NetnsSetup,
    proxy_std: std::net::TcpListener,
    dns_std: std::net::UdpSocket,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
    ca: Arc<CaConfig>,
    extra_ro_paths: Vec<PathBuf>,
    extra_rw_paths: Vec<PathBuf>,
    ca_file: NamedTempFile,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
    timeout: Option<std::time::Duration>,
    pid_file: Option<&std::path::Path>,
    config_path: Option<PathBuf>,
) -> anyhow::Result<i32> {
    use nix::unistd::{fork, ForkResult};

    // Two sync pipes:
    //   child_rdy: child → parent (child has called unshare, parent can write uid/gid maps)
    //   parent_rdy: parent → child (parent has set up veth, child can configure networking)
    let child_rdy = SyncPipe::new()?;
    let parent_rdy = SyncPipe::new()?;

    // SAFETY: fork() is safe here — we are single-threaded (tokio not yet started).
    let fork_result = unsafe { fork() }.map_err(|e| anyhow::anyhow!("fork failed: {e}"))?;

    match fork_result {
        // ── Child ──────────────────────────────────────────────────────────
        ForkResult::Child => {
            // Close the ends we don't need.
            drop(child_rdy.child_read); // child writes to parent_write
            drop(parent_rdy.parent_write); // child reads from child_read

            // Drop all capabilities BEFORE unshare(CLONE_NEWUSER).
            //
            // When a process with file capabilities calls unshare(CLONE_NEWUSER),
            // the kernel marks its kuid as INVALID_UID until the uid_map is
            // written, causing /proc/{pid}/uid_map to be owned by root (uid=0).
            // The pristine writer (euid=<real_uid>) then cannot open that file
            // with O_WRONLY.  Dropping caps first keeps euid valid so the proc
            // file is owned by the real UID.
            //
            // After write_uid_gid_maps() maps "0 <real_uid> 1", this child is
            // NS-UID 0 and exec'd programs gain full capabilities inside the
            // user namespace via the root override.
            drop_all_capabilities();

            // Enter isolated user + network namespace.
            if let Err(e) = enter_user_net_ns() {
                eprintln!("insilo: enter_user_net_ns: {e}");
                std::process::exit(1);
            }

            // Signal the parent that unshare is done (parent can now write uid/gid maps).
            if let Err(e) = sync_signal(&child_rdy.parent_write) {
                eprintln!("insilo: child ready signal: {e}");
                std::process::exit(1);
            }
            drop(child_rdy.parent_write);

            // Wait for the parent to finish uid/gid maps + veth setup.
            if let Err(e) = sync_wait(&parent_rdy.child_read) {
                eprintln!("insilo: parent ready wait: {e}");
                std::process::exit(1);
            }
            drop(parent_rdy.child_read);

            // Configure child-side networking (IP, routes, nftables DNAT).
            if let Err(e) = ns.setup_child_side() {
                eprintln!("insilo: setup_child_side: {e}");
                std::process::exit(1);
            }

            // Landlock filesystem isolation.
            if landlock_enabled {
                let mut ll_cfg = LandlockConfig::new(&workspace);
                ll_cfg.read_only_paths.extend(extra_ro_paths);
                ll_cfg.rw_paths.extend(extra_rw_paths);
                if let Err(e) = landlock_apply(&ll_cfg) {
                    eprintln!("insilo: landlock: {e}");
                    std::process::exit(1);
                }
            }

            // Seccomp syscall filter (applied last — most restrictive).
            if !matches!(seccomp_cfg.profile, SeccompProfile::None) {
                if let Err(e) = seccomp_apply(&seccomp_cfg) {
                    eprintln!("insilo: seccomp: {e}");
                    std::process::exit(1);
                }
            }

            // Replace this process with the sandboxed command.
            // cmd.exec() only returns if exec itself fails.
            let err = cmd.exec();
            let prog = cmd.get_program().to_string_lossy();
            if err.kind() == std::io::ErrorKind::NotFound {
                eprintln!("insilo: command {prog:?} not found — is it installed and on PATH?");
            } else {
                eprintln!("insilo: exec {prog:?} failed: {err}");
            }
            std::process::exit(1)
            // ^ type `!` coerces to anyhow::Result<i32> so the match arm type-checks
        }

        // ── Parent ─────────────────────────────────────────────────────────
        ForkResult::Parent {
            child: child_pid_nix,
        } => {
            let child_pid = child_pid_nix.as_raw() as u32;

            // Ignore SIGINT in the parent so Ctrl+C goes to the child and
            // we stay alive to run cleanup (exit summary, MCP guard, PID file).
            ignore_sigint();

            if let Some(pf) = pid_file {
                if let Err(e) = std::fs::write(pf, child_pid.to_string()) {
                    warn!("failed to write PID file {:?}: {e}", pf);
                }
            }

            // Close the ends we don't need.
            drop(child_rdy.parent_write); // parent reads from child_read
            drop(parent_rdy.child_read); // parent writes to parent_write

            // Wait for child to signal it has called unshare().
            sync_wait(&child_rdy.child_read)
                .map_err(|e| anyhow::anyhow!("child ready wait: {e}"))?;
            drop(child_rdy.child_read);

            // Write uid/gid maps so the child is root in its namespace.
            if let Err(e) = write_uid_gid_maps(child_pid) {
                warn!("uid/gid map write failed: {e}");
            }

            // Create veth pair + configure host end (requires CAP_NET_ADMIN).
            if let Err(e) = ns.setup_parent_side(child_pid) {
                warn!(
                    "veth setup failed — child will exit (fallback: remove \
                     network_namespace=true or grant CAP_NET_ADMIN): {e}"
                );
            }

            // Signal child to proceed with networking setup.
            sync_signal(&parent_rdy.parent_write)
                .map_err(|e| anyhow::anyhow!("parent ready signal: {e}"))?;
            drop(parent_rdy.parent_write);

            let access_log = AccessLog::open(&workspace.join("insilo-proxy.jsonl"))
                .map_err(|e| warn!("proxy access log open failed: {e}"))
                .ok();

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;

            let exit_code = rt.block_on(run_parent_async(
                proxy_std,
                dns_std,
                classifier,
                vault,
                ca,
                access_log,
                zone2_limiter,
                child_pid,
                move || Ok(wait_status_to_code(nix::sys::wait::waitpid(child_pid_nix, None)?)),
                timeout,
                "sandbox",
                config_path,
            ))?;

            // Clean up the host-side veth interface.
            ns.teardown_parent_side();

            drop(ca_file);
            Ok(exit_code)
        }
    }
}

// ── MicroVM: libkrun ─────────────────────────────────────────────────
//
// Fork the process.  The child configures a libkrun VM context and calls
// krun_start_enter(), which replaces the process with the VMM.  The parent
// runs the proxy and DNS filter as usual.
//
// When `namespace_enabled` is also true, the child enters a network namespace
// before entering the VM, providing defence-in-depth: the VMM process itself
// is network-isolated, and nftables DNAT forces all traffic through the proxy.

#[allow(clippy::too_many_arguments)]
fn run_with_vm(
    cmd: std::process::Command,
    cfg: &crate::config::Config,
    namespace_enabled: bool,
    seccomp_cfg: SeccompConfig,
    landlock_enabled: bool,
    workspace: std::path::PathBuf,
    proxy_port: u16,
    dns_port: u16,
    proxy_std: std::net::TcpListener,
    dns_std: std::net::UdpSocket,
    classifier: ZoneClassifier,
    vault: Arc<SecretVault>,
    ca: Arc<CaConfig>,
    extra_ro_paths: Vec<PathBuf>,
    extra_rw_paths: Vec<PathBuf>,
    ca_file: NamedTempFile,
    zone2_limiter: Option<Arc<Zone2Limiter>>,
    timeout: Option<std::time::Duration>,
    pid_file: Option<&std::path::Path>,
    config_path: Option<PathBuf>,
) -> anyhow::Result<i32> {
    use nix::unistd::{fork, ForkResult};

    // Optional network namespace setup for defence-in-depth.
    let ns = if namespace_enabled {
        Some(NetnsSetup::new(proxy_port, dns_port))
    } else {
        None
    };

    let child_rdy = SyncPipe::new()?;
    let parent_rdy = SyncPipe::new()?;

    // Build the VM environment from the Command's env settings.
    // We extract what was set on the Command and pass it to the VM config.
    let vm_env: Vec<(String, String)> = collect_cmd_env(&cmd);

    // SAFETY: fork() is safe here — we are single-threaded (tokio not yet started).
    let fork_result = unsafe { fork() }.map_err(|e| anyhow::anyhow!("fork failed: {e}"))?;

    match fork_result {
        // ── Child: becomes the VM ────────────────────────────────────────
        ForkResult::Child => {
            drop(child_rdy.child_read);
            drop(parent_rdy.parent_write);

            // Optional: enter network namespace for defence-in-depth.
            if ns.is_some() {
                drop_all_capabilities();

                if let Err(e) = enter_user_net_ns() {
                    eprintln!("insilo: enter_user_net_ns (VM): {e}");
                    std::process::exit(1);
                }
            }

            // Signal parent that unshare (if any) is done.
            if let Err(e) = sync_signal(&child_rdy.parent_write) {
                eprintln!("insilo: child ready signal: {e}");
                std::process::exit(1);
            }
            drop(child_rdy.parent_write);

            // Wait for parent to finish setup.
            if let Err(e) = sync_wait(&parent_rdy.child_read) {
                eprintln!("insilo: parent ready wait: {e}");
                std::process::exit(1);
            }
            drop(parent_rdy.child_read);

            // If namespace mode, configure child-side networking.
            if let Some(ref ns_setup) = ns {
                if let Err(e) = ns_setup.setup_child_side() {
                    eprintln!("insilo: setup_child_side (VM): {e}");
                    std::process::exit(1);
                }
            }

            // Build VM config.
            let program = cmd.get_program().to_string_lossy().to_string();
            let args: Vec<String> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().to_string())
                .collect();

            let vm_cfg = VmConfig {
                root_path: std::path::PathBuf::from("/"),
                workspace: workspace.clone(),
                vcpus: cfg.security.vm_vcpus,
                ram_mib: cfg.security.vm_ram_mib,
                exec_path: program,
                args,
                env: vm_env,
                workdir: workspace.to_string_lossy().to_string(),
            };

            // Apply Landlock before entering VM (restricts what the VMM can expose
            // via virtiofs — defence-in-depth).
            if landlock_enabled {
                let mut ll_cfg = LandlockConfig::new(&workspace);
                ll_cfg.read_only_paths.extend(extra_ro_paths);
                ll_cfg.rw_paths.extend(extra_rw_paths);
                if let Err(e) = landlock_apply(&ll_cfg) {
                    eprintln!("insilo: landlock (VM): {e}");
                    std::process::exit(1);
                }
            }

            // NOTE: seccomp is NOT applied to the VMM process.
            // The VMM needs ioctl(KVM_*) and other syscalls to manage the
            // microVM.  The VM itself provides stronger isolation than seccomp
            // — a separate kernel with its own syscall boundary.
            if !matches!(seccomp_cfg.profile, SeccompProfile::None) {
                info!("seccomp skipped for VMM process (VM provides kernel-level isolation)");
            }

            // Enter the VM — this replaces the process and never returns.
            match enter_vm(&vm_cfg) {
                Ok(infallible) => match infallible {},
                Err(e) => {
                    eprintln!("insilo: VM failed: {e}");
                    std::process::exit(1);
                }
            }
        }

        // ── Parent: proxy + DNS + wait ───────────────────────────────────
        ForkResult::Parent {
            child: child_pid_nix,
        } => {
            let child_pid = child_pid_nix.as_raw() as u32;

            // Ignore SIGINT in the parent so Ctrl+C goes to the child and
            // we stay alive to run cleanup.
            ignore_sigint();

            if let Some(pf) = pid_file {
                if let Err(e) = std::fs::write(pf, child_pid.to_string()) {
                    warn!("failed to write PID file {:?}: {e}", pf);
                }
            }

            drop(child_rdy.parent_write);
            drop(parent_rdy.child_read);

            // Wait for child to signal unshare done.
            sync_wait(&child_rdy.child_read)
                .map_err(|e| anyhow::anyhow!("child ready wait: {e}"))?;
            drop(child_rdy.child_read);

            // If namespace mode, set up veth + uid/gid maps.
            if let Some(ref ns_setup) = ns {
                if let Err(e) = write_uid_gid_maps(child_pid) {
                    warn!("uid/gid map write failed (VM): {e}");
                }
                if let Err(e) = ns_setup.setup_parent_side(child_pid) {
                    warn!("veth setup failed (VM): {e}");
                }
            }

            // Signal child to proceed.
            sync_signal(&parent_rdy.parent_write)
                .map_err(|e| anyhow::anyhow!("parent ready signal: {e}"))?;
            drop(parent_rdy.parent_write);

            let access_log = AccessLog::open(&workspace.join("insilo-proxy.jsonl"))
                .map_err(|e| warn!("proxy access log open failed: {e}"))
                .ok();

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;

            let exit_code = rt.block_on(run_parent_async(
                proxy_std,
                dns_std,
                classifier,
                vault,
                ca,
                access_log,
                zone2_limiter,
                child_pid,
                move || Ok(wait_status_to_code(nix::sys::wait::waitpid(child_pid_nix, None)?)),
                timeout,
                "VM",
                config_path,
            ))?;

            // Clean up namespace resources if used.
            if let Some(ref ns_setup) = ns {
                ns_setup.teardown_parent_side();
            }

            drop(ca_file);
            Ok(exit_code)
        }
    }
}

/// Extract environment variables that were set on a `Command` via `.env()`.
///
/// Uses the `get_envs()` API to read the key-value pairs that were explicitly
/// configured (not inherited from the parent process).
fn collect_cmd_env(cmd: &std::process::Command) -> Vec<(String, String)> {
    cmd.get_envs()
        .filter_map(|(k, v)| {
            v.map(|val| {
                (
                    k.to_string_lossy().to_string(),
                    val.to_string_lossy().to_string(),
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_log(path: &std::path::Path, entries: &[serde_json::Value]) {
        let mut f = std::fs::File::create(path).unwrap();
        for e in entries {
            writeln!(f, "{}", serde_json::to_string(e).unwrap()).unwrap();
        }
    }

    #[test]
    fn session_counts_empty_log_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("gate.jsonl");
        std::fs::write(&log, "").unwrap();
        assert!(session_counts(&log, 0).is_none());
    }

    #[test]
    fn session_counts_full_log() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("gate.jsonl");
        write_log(
            &log,
            &[
                serde_json::json!({"ts":1,"action":"bash","details":"ls","decision":"approved","wait_ms":10}),
                serde_json::json!({"ts":2,"action":"bash","details":"rm -rf /","decision":"denied","wait_ms":5000}),
                serde_json::json!({"ts":3,"action":"read_file","details":"/ws/main.rs","decision":"approved","wait_ms":0,"auto":true}),
                serde_json::json!({"ts":4,"action":"file_delete","details":"/etc/x","decision":"denied","wait_ms":0,"auto_deny":true}),
            ],
        );
        let (total, approved, auto_approved, auto_denied) = session_counts(&log, 0).unwrap();
        assert_eq!(total, 4);
        assert_eq!(approved, 2);
        assert_eq!(auto_approved, 1);
        assert_eq!(auto_denied, 1);
    }

    #[test]
    fn session_counts_respects_start_offset() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("gate.jsonl");

        // Write a "previous session" entry.
        let prev = serde_json::json!({"ts":1,"action":"bash","details":"old","decision":"denied","wait_ms":0});
        let prev_line = serde_json::to_string(&prev).unwrap() + "\n";
        std::fs::write(&log, &prev_line).unwrap();
        let offset = prev_line.len() as u64; // session starts here

        // Append the "current session" entries.
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        writeln!(f, "{}", serde_json::to_string(&serde_json::json!({"ts":2,"action":"bash","details":"ls","decision":"approved","wait_ms":50})).unwrap()).unwrap();
        writeln!(f, "{}", serde_json::to_string(&serde_json::json!({"ts":3,"action":"read_file","details":"/f","decision":"approved","wait_ms":0,"auto":true})).unwrap()).unwrap();
        drop(f);

        let (total, approved, auto_approved, auto_denied) = session_counts(&log, offset).unwrap();
        assert_eq!(total, 2, "only current-session entries");
        assert_eq!(approved, 2);
        assert_eq!(auto_approved, 1);
        assert_eq!(auto_denied, 0);
    }

    #[test]
    fn session_counts_missing_file_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(session_counts(&tmp.path().join("no_such.jsonl"), 0).is_none());
    }

    // ── proxy session summary helpers ─────────────────────────────────────────

    #[test]
    fn proxy_summary_missing_file_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        // Must not panic or return an error.
        print_proxy_session_summary(&tmp.path().join("no_such.jsonl"), 0);
    }

    #[test]
    fn proxy_summary_empty_log_is_silent() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("insilo-proxy.jsonl");
        std::fs::write(&log, "").unwrap();
        print_proxy_session_summary(&log, 0);
    }

    #[test]
    fn proxy_summary_respects_start_offset() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("insilo-proxy.jsonl");
        // Write a "previous session" entry.
        let prev = serde_json::json!({"ts":1,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1/messages","status":200,"bytes":512,"duration_ms":100});
        let prev_line = serde_json::to_string(&prev).unwrap() + "\n";
        std::fs::write(&log, &prev_line).unwrap();
        let offset = prev_line.len() as u64;
        // Only the previous entry exists — nothing past offset, so no output.
        // Just confirm it doesn't panic.
        print_proxy_session_summary(&log, offset);
    }

    #[test]
    fn proxy_summary_counts_correctly() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("insilo-proxy.jsonl");
        write_log(
            &log,
            &[
                serde_json::json!({"ts":1,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1","status":200,"bytes":512,"duration_ms":100}),
                serde_json::json!({"ts":2,"zone":2,"method":"GET","host":"example.com","path":"/","status":200,"bytes":1024,"duration_ms":88}),
                serde_json::json!({"ts":3,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"duration_ms":1}),
            ],
        );
        // Confirm it runs without panicking and processes all zones.
        print_proxy_session_summary(&log, 0);
    }

    #[test]
    fn proxy_summary_shows_block_reasons() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("insilo-proxy.jsonl");
        write_log(
            &log,
            &[
                serde_json::json!({"ts":1,"zone":1,"method":"GET","host":"api.a.com","path":"/v1","status":200,"bytes":100,"duration_ms":10}),
                serde_json::json!({"ts":2,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}),
                serde_json::json!({"ts":3,"zone":2,"method":"POST","host":"pub.com","path":"/","blocked":true,"reason":"method_not_allowed","duration_ms":1}),
                serde_json::json!({"ts":4,"zone":3,"method":"GET","host":"evil.com","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}),
            ],
        );
        // Should print both the main line and the block reason breakdown.
        print_proxy_session_summary(&log, 0);
    }

    // ── startup banner ────────────────────────────────────────────────────────

    fn make_cfg(
        zone2: bool,
        allow_hosts: Vec<&str>,
        namespace: bool,
        seccomp: bool,
        gate: bool,
    ) -> Config {
        use crate::config::{GateSection, NetworkSection, SandboxSection, SecuritySection};
        Config {
            sandbox: SandboxSection {
                workspace: std::path::PathBuf::from("."),
                name: None,
                timeout: None,
                read_only_paths: vec![],
                rw_paths: vec![],
                inherit_env: vec![],
                env: std::collections::BTreeMap::new(),
            },
            network: NetworkSection {
                zone2_enabled: zone2,
                allow_hosts: allow_hosts.into_iter().map(String::from).collect(),
                blocked_hosts: vec![],
                zone1_path_rules: vec![],
                zone2_allow_domains: vec![],
                zone2_max_requests: None,
                zone2_max_bytes: None,
            },
            secrets: Default::default(),
            security: SecuritySection {
                seccomp,
                network_namespace: namespace,
                drop_capabilities: vec![],
                ..Default::default()
            },
            gate: GateSection {
                enabled: gate,
                ..Default::default()
            },
        }
    }

    #[test]
    fn startup_banner_default_config_does_not_panic() {
        let cfg = Config::default_config();
        print_startup_banner(
            &cfg,
            8080,
            5353,
            None,
            true,
            None,
            &["echo".into(), "hello".into()],
            None,
            None,
        );
    }

    #[test]
    fn startup_banner_no_zone1_hosts() {
        let cfg = make_cfg(true, vec![], false, false, false);
        print_startup_banner(&cfg, 1234, 5678, None, true, None, &["test".into()], None, None);
    }

    #[test]
    fn startup_banner_many_zone1_hosts() {
        let cfg = make_cfg(
            true,
            vec!["a.com", "b.com", "c.com", "d.com", "e.com"],
            false,
            false,
            false,
        );
        print_startup_banner(&cfg, 1234, 5678, None, true, None, &["test".into()], None, None);
    }

    #[test]
    fn startup_banner_gate_with_all_options() {
        use crate::config::{
            GateAutoApproveRule, GateSection, NetworkSection, SandboxSection, SecuritySection,
        };
        let cfg = Config {
            sandbox: SandboxSection {
                workspace: std::path::PathBuf::from("/tmp"),
                name: None,
                timeout: None,
                read_only_paths: vec![],
                rw_paths: vec![],
                inherit_env: vec![],
                env: std::collections::BTreeMap::new(),
            },
            network: NetworkSection {
                zone2_enabled: false,
                allow_hosts: vec!["api.anthropic.com".into()],
                blocked_hosts: vec![],
                zone1_path_rules: vec![],
                zone2_allow_domains: vec![],
                zone2_max_requests: None,
                zone2_max_bytes: None,
            },
            secrets: Default::default(),
            security: SecuritySection {
                seccomp: true,
                network_namespace: true,
                drop_capabilities: vec![],
                ..Default::default()
            },
            gate: GateSection {
                enabled: true,
                timeout_secs: Some(30),
                auto_approve: vec![GateAutoApproveRule {
                    action: "read_file".into(),
                    pattern: None,
                }],
                auto_deny: vec![GateAutoApproveRule {
                    action: "file_delete".into(),
                    pattern: None,
                }],
                max_calls_per_minute: Some(60),
                allowed_tools: vec!["read_file".into(), "bash".into()],
            },
        };
        print_startup_banner(&cfg, 9999, 4444, None, true, None, &["test".into()], None, None);
    }

    #[test]
    fn startup_banner_with_config_name() {
        let mut cfg = make_cfg(true, vec![], false, false, false);
        cfg.sandbox.name = Some("test-session".into());
        // Config name used when no CLI name provided
        print_startup_banner(
            &cfg,
            1234,
            5678,
            None,
            true,
            cfg.sandbox.name.as_deref(),
            &["test".into()],
            None,
            None,
        );
    }

    // ── validate_or_create_workspace ─────────────────────────────────────────

    #[test]
    fn workspace_existing_dir_is_ok() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(validate_or_create_workspace(tmp.path()).is_ok());
    }

    #[test]
    fn workspace_nonexistent_is_created() {
        let tmp = tempfile::tempdir().unwrap();
        let new_ws = tmp.path().join("new").join("nested");
        assert!(!new_ws.exists());
        validate_or_create_workspace(&new_ws).unwrap();
        assert!(new_ws.is_dir());
    }

    #[test]
    fn workspace_existing_file_is_error() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let err = validate_or_create_workspace(tmp.path()).unwrap_err();
        assert!(err.to_string().contains("not a directory"));
    }

    // ── --secret flag: KEY=VALUE parsing ─────────────────────────────────────

    #[test]
    fn secret_kv_valid_parses() {
        let kv = "ANTHROPIC_API_KEY=sk-ant-test123";
        let (key, val) = kv.split_once('=').unwrap();
        assert_eq!(key, "ANTHROPIC_API_KEY");
        assert_eq!(val, "sk-ant-test123");
    }

    #[test]
    fn secret_kv_value_may_contain_equals() {
        // Values may contain '=' (e.g. base64-encoded tokens).
        let kv = "TOKEN=abc=def==";
        let (key, val) = kv.split_once('=').unwrap();
        assert_eq!(key, "TOKEN");
        assert_eq!(val, "abc=def==");
    }

    #[test]
    fn secret_kv_no_equals_fails() {
        let kv = "NOEQUALS";
        assert!(kv.split_once('=').is_none(), "should fail without '='");
    }

    // ── --env-file parsing ───────────────────────────────────────────────────

    fn parse_env_content(
        content: &str,
    ) -> anyhow::Result<std::collections::HashMap<String, String>> {
        let mut map = std::collections::HashMap::new();
        for (lineno, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (key, val) = trimmed.split_once('=').ok_or_else(|| {
                anyhow::anyhow!("line {}: {:?} is not KEY=VALUE", lineno + 1, trimmed)
            })?;
            map.insert(key.trim().to_string(), strip_env_quotes(val));
        }
        Ok(map)
    }

    #[test]
    fn env_file_parses_key_value_pairs() {
        let content = "ANTHROPIC_API_KEY=sk-ant-test\nOPENAI_API_KEY=sk-openai-test\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(
            map.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some("sk-ant-test")
        );
        assert_eq!(
            map.get("OPENAI_API_KEY").map(String::as_str),
            Some("sk-openai-test")
        );
    }

    #[test]
    fn env_file_skips_blank_lines_and_comments() {
        let content = "# This is a comment\n\nKEY=value\n# Another comment\nKEY2=value2\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map.get("KEY").map(String::as_str), Some("value"));
        assert_eq!(map.get("KEY2").map(String::as_str), Some("value2"));
    }

    #[test]
    fn env_file_value_may_contain_equals() {
        let content = "TOKEN=abc=def==\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.get("TOKEN").map(String::as_str), Some("abc=def=="));
    }

    #[test]
    fn env_file_line_without_equals_is_error() {
        let content = "NOEQUALSSIGN\n";
        assert!(parse_env_content(content).is_err());
    }

    #[test]
    fn env_file_strips_double_quotes() {
        let content = "KEY=\"my-value\"\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.get("KEY").map(String::as_str), Some("my-value"));
    }

    #[test]
    fn env_file_strips_single_quotes() {
        let content = "KEY='my-value'\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.get("KEY").map(String::as_str), Some("my-value"));
    }

    #[test]
    fn env_file_mismatched_quotes_preserved() {
        let content = "KEY=\"my-value'\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.get("KEY").map(String::as_str), Some("\"my-value'"));
    }

    #[test]
    fn env_file_unquoted_value_preserved() {
        let content = "KEY=plain-value\n";
        let map = parse_env_content(content).unwrap();
        assert_eq!(map.get("KEY").map(String::as_str), Some("plain-value"));
    }

    #[test]
    fn strip_env_quotes_empty_string() {
        assert_eq!(strip_env_quotes(""), "");
    }

    #[test]
    fn strip_env_quotes_single_char() {
        assert_eq!(strip_env_quotes("x"), "x");
    }

    // ── --zone1-path-rule parsing ────────────────────────────────────────

    #[test]
    fn parse_zone1_path_rule_valid() {
        let (host, paths) =
            parse_zone1_path_rule("api.anthropic.com:/v1/messages,/v1/models").unwrap();
        assert_eq!(host, "api.anthropic.com");
        assert_eq!(paths, vec!["/v1/messages", "/v1/models"]);
    }

    #[test]
    fn parse_zone1_path_rule_single_path() {
        let (host, paths) = parse_zone1_path_rule("api.openai.com:/v1/chat/completions").unwrap();
        assert_eq!(host, "api.openai.com");
        assert_eq!(paths, vec!["/v1/chat/completions"]);
    }

    #[test]
    fn parse_zone1_path_rule_no_colon_is_error() {
        assert!(parse_zone1_path_rule("api.anthropic.com").is_err());
    }

    #[test]
    fn parse_zone1_path_rule_empty_host_is_error() {
        assert!(parse_zone1_path_rule(":/v1/messages").is_err());
    }

    #[test]
    fn parse_zone1_path_rule_empty_paths_is_error() {
        assert!(parse_zone1_path_rule("api.anthropic.com:").is_err());
    }

    #[test]
    fn parse_zone1_path_rule_trims_whitespace() {
        let (host, paths) = parse_zone1_path_rule("  api.a.com : /v1 , /v2 ").unwrap();
        assert_eq!(host, "api.a.com");
        assert_eq!(paths, vec!["/v1", "/v2"]);
    }

    // ── expand_env_vars ────────────────────────────────────────────────────

    #[test]
    fn expand_env_plain_var() {
        std::env::set_var("INSILO_TEST_EXPAND_A", "hello");
        assert_eq!(expand_env_vars("$INSILO_TEST_EXPAND_A"), "hello");
        std::env::remove_var("INSILO_TEST_EXPAND_A");
    }

    #[test]
    fn expand_env_braced_var() {
        std::env::set_var("INSILO_TEST_EXPAND_B", "world");
        assert_eq!(expand_env_vars("${INSILO_TEST_EXPAND_B}"), "world");
        std::env::remove_var("INSILO_TEST_EXPAND_B");
    }

    #[test]
    fn expand_env_escaped_dollar() {
        assert_eq!(expand_env_vars("$$HOME"), "$HOME");
    }

    #[test]
    fn expand_env_unset_var_becomes_empty() {
        std::env::remove_var("INSILO_TEST_EXPAND_NONEXISTENT");
        assert_eq!(expand_env_vars("$INSILO_TEST_EXPAND_NONEXISTENT"), "");
    }

    #[test]
    fn expand_env_mixed_text() {
        std::env::set_var("INSILO_TEST_EXPAND_C", "sk-ant-123");
        assert_eq!(
            expand_env_vars("Bearer $INSILO_TEST_EXPAND_C!"),
            "Bearer sk-ant-123!"
        );
        std::env::remove_var("INSILO_TEST_EXPAND_C");
    }

    #[test]
    fn expand_env_no_vars_passthrough() {
        assert_eq!(expand_env_vars("just plain text"), "just plain text");
    }

    #[test]
    fn expand_env_braced_in_middle() {
        std::env::set_var("INSILO_TEST_EXPAND_D", "value");
        assert_eq!(
            expand_env_vars("prefix-${INSILO_TEST_EXPAND_D}-suffix"),
            "prefix-value-suffix"
        );
        std::env::remove_var("INSILO_TEST_EXPAND_D");
    }

    // ── --timeout parsing ──────────────────────────────────────────────────

    #[test]
    fn timeout_parse_valid_durations() {
        use crate::commands::gate::parse_since;
        assert_eq!(parse_since("30m"), Some(1800));
        assert_eq!(parse_since("2h"), Some(7200));
        assert_eq!(parse_since("90s"), Some(90));
        assert_eq!(parse_since("1h30m"), Some(5400));
    }

    #[test]
    fn timeout_parse_invalid_rejected() {
        use crate::commands::gate::parse_since;
        assert_eq!(parse_since(""), None);
        assert_eq!(parse_since("abc"), None);
        assert_eq!(parse_since("5x"), None);
    }

    #[test]
    fn startup_banner_with_timeout() {
        let cfg = make_cfg(true, vec![], false, false, false);
        print_startup_banner(
            &cfg,
            1234,
            5678,
            Some(std::time::Duration::from_secs(1800)),
            true,
            None,
            &["test".into()],
            None,
            None,
        );
    }

    #[test]
    fn startup_banner_with_name() {
        let cfg = make_cfg(true, vec![], false, false, false);
        print_startup_banner(
            &cfg,
            1234,
            5678,
            None,
            true,
            Some("my-project"),
            &["claude".into()],
            None,
            None,
        );
    }

    #[test]
    fn startup_banner_shows_command() {
        let cfg = make_cfg(false, vec![], false, false, false);
        // Multi-word command with an arg containing spaces should be quoted.
        print_startup_banner(
            &cfg,
            1234,
            5678,
            None,
            true,
            None,
            &["bash".into(), "-c".into(), "echo hello world".into()],
            None,
            None,
        );
    }

    #[test]
    fn config_timeout_round_trips() {
        let toml_str = "[sandbox]\nworkspace = \".\"\ntimeout = \"30m\"\n";
        let cfg: crate::config::Config = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg.sandbox.timeout.as_deref(), Some("30m"));
        let s = cfg.to_toml();
        let cfg2: crate::config::Config = toml::from_str(&s).unwrap();
        assert_eq!(cfg2.sandbox.timeout.as_deref(), Some("30m"));
    }

    #[test]
    fn dry_run_with_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        // Create a directory to use as --read-only
        let ro_dir = tmp.path().join("reference");
        std::fs::create_dir(&ro_dir).unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec![],
            zone1_path_rule: vec![],
            zone2_allow: vec![],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: None,
            dry_run: true,
            env_file: None,
            secret: vec![],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![ro_dir],
            extra_rw: vec![],
            cmd: vec!["echo".into()],
        };
        let code = run(args);
        assert_eq!(code, 0);
    }

    #[test]
    fn read_only_nonexistent_path_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec![],
            zone1_path_rule: vec![],
            zone2_allow: vec![],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: None,
            dry_run: true,
            env_file: None,
            secret: vec![],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![std::path::PathBuf::from("/nonexistent/path/xyz")],
            extra_rw: vec![],
            cmd: vec!["echo".into()],
        };
        let code = run(args);
        assert_ne!(code, 0, "should fail for nonexistent --read-only path");
    }

    #[test]
    fn write_nonexistent_path_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec![],
            zone1_path_rule: vec![],
            zone2_allow: vec![],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: None,
            dry_run: true,
            env_file: None,
            secret: vec![],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![],
            extra_rw: vec![std::path::PathBuf::from("/nonexistent/rw/path")],
            cmd: vec!["echo".into()],
        };
        let code = run(args);
        assert_ne!(code, 0, "should fail for nonexistent --write path");
    }

    #[test]
    fn dry_run_with_write_path() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let rw_dir = tmp.path().join("output");
        std::fs::create_dir(&rw_dir).unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec![],
            zone1_path_rule: vec![],
            zone2_allow: vec![],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: None,
            dry_run: true,
            env_file: None,
            secret: vec![],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![],
            extra_rw: vec![rw_dir],
            cmd: vec!["echo".into()],
        };
        let code = run(args);
        assert_eq!(code, 0);
    }

    #[test]
    fn config_timeout_defaults_to_none() {
        let cfg = crate::config::Config::default_config();
        assert!(cfg.sandbox.timeout.is_none());
    }

    #[test]
    fn dry_run_zone2_allow_overlay() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n[network]\nzone2_enabled = true\nallow_hosts = []\nzone2_allow_domains = [\"pypi.org\"]\n").unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec![],
            zone1_path_rule: vec![],
            zone2_allow: vec!["docs.python.org".into()],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: None,
            dry_run: true,
            env_file: None,
            secret: vec![],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![],
            extra_rw: vec![],
            cmd: vec!["echo".into()],
        };
        let code = run(args);
        assert_eq!(code, 0);
    }

    #[test]
    fn dry_run_returns_zero() {
        // Write a minimal config to a temp file.
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("insilo.toml");
        std::fs::write(&cfg_path, "[sandbox]\nworkspace = \".\"\n").unwrap();
        let args = RunArgs {
            config: Some(cfg_path),
            workspace: None,
            allow: vec!["api.anthropic.com".into()],
            zone1_path_rule: vec![],
            zone2_allow: vec![],
            zone2_max_requests: None,
            zone2_max_bytes: None,
            deny: vec![],
            no_zone2: false,
            no_seccomp: false,
            no_landlock: false,
            no_gate: false,
            no_gate_tui: false,
            network_namespace: false,
            no_network_namespace: false,
            vm: false,
            vm_cpus: None,
            vm_ram: None,
            gate: false,
            name: None,
            quiet: false,
            timeout: Some("30m".into()),
            dry_run: true,
            env_file: None,
            secret: vec!["KEY=secret_value_12345".into()],
            extra_env: vec![],
            inherit_env: vec![],
            pid_file: None,
            read_only: vec![],
            extra_rw: vec![],
            cmd: vec!["echo".into(), "hello".into()],
        };
        let code = run(args);
        assert_eq!(code, 0);
    }

    #[test]
    fn wait_status_exited_returns_code() {
        use nix::sys::wait::WaitStatus;
        use nix::unistd::Pid;
        assert_eq!(
            wait_status_to_code(WaitStatus::Exited(Pid::from_raw(1), 0)),
            0
        );
        assert_eq!(
            wait_status_to_code(WaitStatus::Exited(Pid::from_raw(1), 42)),
            42
        );
    }

    #[test]
    fn wait_status_signaled_returns_128_plus_signal() {
        use nix::sys::signal::Signal;
        use nix::sys::wait::WaitStatus;
        use nix::unistd::Pid;
        // SIGINT = 2 → 128 + 2 = 130
        assert_eq!(
            wait_status_to_code(WaitStatus::Signaled(
                Pid::from_raw(1),
                Signal::SIGINT,
                false
            )),
            130,
        );
        // SIGTERM = 15 → 128 + 15 = 143
        assert_eq!(
            wait_status_to_code(WaitStatus::Signaled(
                Pid::from_raw(1),
                Signal::SIGTERM,
                false
            )),
            143,
        );
        // SIGKILL = 9 → 128 + 9 = 137
        assert_eq!(
            wait_status_to_code(WaitStatus::Signaled(
                Pid::from_raw(1),
                Signal::SIGKILL,
                false
            )),
            137,
        );
    }
}
