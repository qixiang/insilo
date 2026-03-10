//! `insilo gate` subcommand — gate management utilities.

use std::{collections::HashMap, io::Write, path::PathBuf, thread, time::Duration};

use crate::cli::{GateArgs, GateSubcommand};

pub fn gate(args: GateArgs) -> i32 {
    match args.subcommand {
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
            let workspace = crate::config::resolve_workspace(&workspace);
            let since_threshold = since.as_deref().and_then(parse_since_threshold);
            cmd_log(
                workspace,
                last,
                follow,
                decision,
                action,
                since_threshold,
                json,
                count,
                session,
            )
        }
        GateSubcommand::Connect { workspace } => {
            let workspace = crate::config::resolve_workspace(&workspace);
            cmd_connect(workspace)
        }
        GateSubcommand::Stats {
            workspace,
            since,
            json,
            session,
        } => {
            let workspace = crate::config::resolve_workspace(&workspace);
            let since_threshold = since.as_deref().and_then(parse_since_threshold);
            cmd_stats(workspace, since_threshold, json, session)
        }
    }
}

// ── gate connect ─────────────────────────────────────────────────────────────

/// An active gate session discovered from a `.insilo-gate.<pid>.sock` ref file.
struct GateSession {
    pid: u32,
    sock_path: String,
}

/// Discover active gate sessions in the workspace directory.
///
/// Reads `.insilo-gate.<pid>.sock` files, checks if the PID is still alive,
/// and removes stale ref files.
fn discover_sessions(workspace: &std::path::Path) -> Vec<GateSession> {
    let pattern = workspace.join(".insilo-gate.*.sock").display().to_string();
    let mut sessions = Vec::new();
    for entry in glob::glob(&pattern).into_iter().flatten().flatten() {
        // Extract PID from filename: .insilo-gate.<pid>.sock
        let file_name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let pid: u32 = file_name
            .strip_prefix(".insilo-gate.")
            .and_then(|s| s.strip_suffix(".sock"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if pid == 0 {
            continue;
        }

        // Check if the process is still running.
        let alive = std::path::Path::new(&format!("/proc/{pid}")).exists();
        if !alive {
            // Stale ref file — clean it up.
            let _ = std::fs::remove_file(&entry);
            continue;
        }

        let sock_path = match std::fs::read_to_string(&entry) {
            Ok(p) => p.trim().to_string(),
            Err(_) => continue,
        };
        if sock_path.is_empty() {
            continue;
        }

        sessions.push(GateSession { pid, sock_path });
    }
    sessions
}

fn cmd_connect(workspace: PathBuf) -> i32 {
    let workspace_canon = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone());

    let sessions = discover_sessions(&workspace_canon);

    if sessions.is_empty() {
        eprintln!(
            "insilo: no active gate session found in {}",
            workspace_canon.display()
        );
        eprintln!("  (start one with: insilo run --gate -- <command>)");
        return 1;
    }

    let session = if sessions.len() == 1 {
        &sessions[0]
    } else {
        eprintln!("insilo: multiple active gate sessions found:");
        for (i, s) in sessions.iter().enumerate() {
            // Try to read /proc/<pid>/cmdline for a description.
            let cmdline = std::fs::read_to_string(format!("/proc/{}/cmdline", s.pid))
                .unwrap_or_default()
                .replace('\0', " ")
                .trim()
                .to_string();
            let desc = if cmdline.is_empty() {
                format!("pid {}", s.pid)
            } else {
                // Show just the last component of the command for brevity.
                let short: String = cmdline.chars().take(60).collect();
                format!("pid {} — {}", s.pid, short)
            };
            eprintln!("  [{}] {desc}", i + 1);
        }
        eprintln!();
        eprint!("select session [1-{}]: ", sessions.len());
        let _ = std::io::Write::flush(&mut std::io::stderr());

        let mut input = String::new();
        if std::io::stdin().read_line(&mut input).is_err() {
            eprintln!("insilo: failed to read input");
            return 1;
        }
        let choice: usize = match input.trim().parse::<usize>() {
            Ok(n) if n >= 1 && n <= sessions.len() => n - 1,
            _ => {
                eprintln!("insilo: invalid selection");
                return 1;
            }
        };
        &sessions[choice]
    };

    let sock_path = &session.sock_path;

    // Find insilo-gate binary.
    let gate_bin = match super::doctor::find_gate_binary() {
        Some(p) => p,
        None => {
            eprintln!("insilo: insilo-gate binary not found");
            return 1;
        }
    };

    spawn_tui(&gate_bin, sock_path)
}

fn spawn_tui(gate_bin: &std::path::Path, sock_path: &str) -> i32 {
    if let Some((term_bin, term_args)) = find_terminal() {
        let mut cmd = std::process::Command::new(&term_bin);
        for arg in &term_args {
            cmd.arg(arg);
        }
        cmd.arg(gate_bin)
            .arg("--tui-connect")
            .arg(sock_path);
        match cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(child) => {
                eprintln!(
                    "insilo: gate TUI opened in {term_bin} (pid {})",
                    child.id()
                );
                return 0;
            }
            Err(e) => {
                eprintln!("insilo: failed to spawn terminal {term_bin}: {e}");
            }
        }
    } else {
        eprintln!("insilo: no terminal emulator found (set $INSILO_TERMINAL or $TERMINAL)");
    }

    // Don't fall back to inline — it would take over the current terminal
    // which is likely running `insilo run`.  Print the manual command instead.
    eprintln!("  run manually in a separate terminal:");
    eprintln!("  {} --tui-connect {sock_path}", gate_bin.display());
    1
}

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

// ── gate log ──────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn cmd_log(
    workspace: PathBuf,
    last: Option<usize>,
    follow: bool,
    decision: Option<String>,
    action: Option<String>,
    since_threshold: Option<u64>,
    json: bool,
    count: bool,
    session: Option<u32>,
) -> i32 {
    let log_path = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone())
        .join("insilo-gate.jsonl");

    if !log_path.exists() {
        if follow {
            eprintln!(
                "insilo: gate log not found at {} — waiting for first entry…",
                log_path.display()
            );
        } else {
            eprintln!("insilo: gate log not found: {}", log_path.display());
            return 1;
        }
    }

    let color = !json && super::color::use_color(&std::io::stdout());

    // ── Read and display existing entries ─────────────────────────────────────

    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();

    let start = if let Some(n) = last {
        lines.len().saturating_sub(n)
    } else {
        0
    };

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut matched: usize = 0;
    for line in &lines[start..] {
        if passes_filter(
            line,
            decision.as_deref(),
            action.as_deref(),
            since_threshold,
            session,
        ) {
            if count {
                matched += 1;
            } else if json {
                let _ = writeln!(out, "{line}");
            } else {
                print_entry(&mut out, line, color);
            }
        }
    }
    if count {
        let _ = writeln!(out, "{matched}");
    }
    let _ = out.flush();

    if !follow || count {
        return 0;
    }

    // ── Follow mode: poll for new bytes appended to the file ─────────────────

    let mut byte_pos = content.len() as u64;
    loop {
        thread::sleep(Duration::from_millis(200));

        let Ok(mut f) = std::fs::File::open(&log_path) else {
            continue;
        };
        use std::io::{Read, Seek, SeekFrom};

        let Ok(file_len) = f.seek(SeekFrom::End(0)) else {
            continue;
        };
        if file_len <= byte_pos {
            continue;
        }

        f.seek(SeekFrom::Start(byte_pos)).ok();
        let mut buf = String::new();
        f.read_to_string(&mut buf).ok();
        byte_pos = file_len;

        let stdout = std::io::stdout();
        let mut out = std::io::BufWriter::new(stdout.lock());
        for line in buf.lines().filter(|l| !l.trim().is_empty()) {
            if passes_filter(
                line,
                decision.as_deref(),
                action.as_deref(),
                since_threshold,
                session,
            ) {
                if json {
                    let _ = writeln!(out, "{line}");
                } else {
                    print_entry(&mut out, line, color);
                }
            }
        }
        let _ = out.flush();
    }
}

/// Return true if `line` (a JSONL entry) passes all active filters.
///
/// The `decision` filter accepts:
/// - `"approved"` / `"denied"` — match the `decision` JSON field directly
/// - `"auto"` — auto-approved entries (`auto == true`)
/// - `"auto_deny"` — auto-denied entries (`auto_deny == true`)
/// - `"rate_limited"` — rate-limited denials (`rate_limited == true`)
/// - `"tui_exited"` — TUI-exit denials (`tui_exited == true`)
/// - `"not_allowed"` — allowlist denials (`not_allowed == true`)
fn passes_filter(
    line: &str,
    decision: Option<&str>,
    action: Option<&str>,
    since_threshold: Option<u64>,
    session: Option<u32>,
) -> bool {
    if decision.is_none() && action.is_none() && since_threshold.is_none() && session.is_none() {
        return true;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    if let Some(pid) = session {
        if val["pid"].as_u64() != Some(u64::from(pid)) {
            return false;
        }
    }
    if let Some(d) = decision {
        let matches = match d {
            "auto" => val["auto"].as_bool() == Some(true),
            "auto_deny" => val["auto_deny"].as_bool() == Some(true),
            "rate_limited" => val["rate_limited"].as_bool() == Some(true),
            "tui_exited" => val["tui_exited"].as_bool() == Some(true),
            "not_allowed" => val["not_allowed"].as_bool() == Some(true),
            other => val["decision"].as_str() == Some(other),
        };
        if !matches {
            return false;
        }
    }
    if let Some(a) = action {
        if !val["action"].as_str().unwrap_or("").contains(a) {
            return false;
        }
    }
    if let Some(threshold) = since_threshold {
        if val["ts"].as_u64().unwrap_or(0) < threshold {
            return false;
        }
    }
    true
}

/// Parse a human duration string ("5m", "1h30m", "90s", "3600") into seconds.
///
/// Accepted units: `h` (hours), `m` (minutes), `s` (seconds).
/// A bare integer is treated as seconds.
pub(super) fn parse_since(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    // Pure integer → seconds.
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let mut total: u64 = 0;
    let mut num = String::new();
    let mut matched = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
        } else {
            if num.is_empty() {
                return None;
            }
            let n: u64 = num.parse().ok()?;
            num.clear();
            total += match c {
                'h' | 'H' => n * 3600,
                'm' | 'M' => n * 60,
                's' | 'S' => n,
                _ => return None,
            };
            matched = true;
        }
    }
    if !num.is_empty() || !matched {
        return None; // trailing digits with no unit, or no unit chars found
    }
    Some(total)
}

/// Convert a `--since` duration string to an absolute Unix timestamp threshold.
///
/// Returns `None` if the string is unparseable (a warning is printed to stderr).
pub(super) fn parse_since_threshold(s: &str) -> Option<u64> {
    let ago_secs = parse_since(s).or_else(|| {
        eprintln!(
            "insilo: invalid --since value {:?} — expected e.g. 5m, 1h, 90s",
            s
        );
        None
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    Some(now.saturating_sub(ago_secs))
}

// ── gate stats ────────────────────────────────────────────────────────────────

fn cmd_stats(workspace: PathBuf, since_threshold: Option<u64>, json: bool, session: Option<u32>) -> i32 {
    let log_path = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone())
        .join("insilo-gate.jsonl");

    if !log_path.exists() {
        eprintln!("insilo: gate log not found: {}", log_path.display());
        return 1;
    }

    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let entries: Vec<serde_json::Value> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|e: &serde_json::Value| {
            since_threshold.is_none_or(|t| e["ts"].as_u64().unwrap_or(0) >= t)
        })
        .filter(|e: &serde_json::Value| {
            session.is_none_or(|pid| e["pid"].as_u64() == Some(u64::from(pid)))
        })
        .collect();

    if entries.is_empty() {
        println!("Gate log is empty: {}", log_path.display());
        return 0;
    }

    let total = entries.len();
    let approved = entries
        .iter()
        .filter(|e| e["decision"] == "approved")
        .count();
    let denied = total - approved;
    let auto_approved = entries
        .iter()
        .filter(|e| e["auto"].as_bool() == Some(true))
        .count();
    let auto_denied = entries
        .iter()
        .filter(|e| e["auto_deny"].as_bool() == Some(true))
        .count();
    let rate_limited = entries
        .iter()
        .filter(|e| e["rate_limited"].as_bool() == Some(true))
        .count();
    let tui_exited = entries
        .iter()
        .filter(|e| e["tui_exited"].as_bool() == Some(true))
        .count();
    let not_allowed = entries
        .iter()
        .filter(|e| e["not_allowed"].as_bool() == Some(true))
        .count();

    // Count by action.
    let mut action_counts: HashMap<&str, usize> = HashMap::new();
    for e in &entries {
        *action_counts
            .entry(e["action"].as_str().unwrap_or("?"))
            .or_insert(0) += 1;
    }
    let mut action_vec: Vec<(&str, usize)> = action_counts.into_iter().collect();
    action_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));

    // Per-tool approval rate: (action → (approved, total)).
    let mut tool_rates: HashMap<String, (usize, usize)> = HashMap::new();
    for e in &entries {
        let action = e["action"].as_str().unwrap_or("?").to_string();
        let entry = tool_rates.entry(action).or_insert((0, 0));
        entry.1 += 1;
        if e["decision"].as_str() == Some("approved") {
            entry.0 += 1;
        }
    }
    let mut tool_rate_vec: Vec<(String, usize, usize)> = tool_rates
        .into_iter()
        .map(|(k, (a, t))| (k, a, t))
        .collect();
    tool_rate_vec.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));

    // Time span.
    let first_ts = entries
        .iter()
        .filter_map(|e| e["ts"].as_u64())
        .min()
        .unwrap_or(0);
    let last_ts = entries
        .iter()
        .filter_map(|e| e["ts"].as_u64())
        .max()
        .unwrap_or(0);

    // ── JSON output ──────────────────────────────────────────────────────────
    if json {
        let actions: serde_json::Value = action_vec
            .iter()
            .map(|(a, c)| serde_json::json!({"action": a, "count": c}))
            .collect();
        let tools: serde_json::Value = tool_rate_vec
            .iter()
            .map(|(t, a, tot)| serde_json::json!({"tool": t, "approved": a, "total": tot}))
            .collect();
        let obj = serde_json::json!({
            "total": total,
            "approved": approved,
            "denied": denied,
            "auto_approved": auto_approved,
            "auto_denied": auto_denied,
            "rate_limited": rate_limited,
            "tui_exited": tui_exited,
            "not_allowed": not_allowed,
            "actions": actions,
            "tool_rates": tools,
            "first_ts": first_ts,
            "last_ts": last_ts,
        });
        println!("{}", serde_json::to_string(&obj).unwrap());
        return 0;
    }

    let color = super::color::use_color(&std::io::stdout());
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());

    // ── Header ────────────────────────────────────────────────────────────────
    writeln_dim(
        &mut out,
        color,
        &format!("Audit log: {}", log_path.display()),
    );
    let _ = writeln!(out);

    // ── Totals ────────────────────────────────────────────────────────────────
    let _ = writeln!(out, "Total:     {total}");
    let approved_pct = approved as f64 * 100.0 / total as f64;
    let denied_pct = 100.0 - approved_pct;

    let auto_suffix = if auto_approved > 0 {
        format!("  ({auto_approved} auto)")
    } else {
        String::new()
    };
    let denied_suffixes: Vec<String> = [
        (auto_denied, "auto-denied"),
        (rate_limited, "rate-limited"),
        (tui_exited, "tui-exited"),
        (not_allowed, "not-allowed"),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, label)| format!("{n} {label}"))
    .collect();
    let rl_suffix = if denied_suffixes.is_empty() {
        String::new()
    } else {
        format!("  ({})", denied_suffixes.join(", "))
    };
    if color {
        let _ = writeln!(
            out,
            "  \x1b[32mApproved: {approved:<5}\x1b[0m  \x1b[2m({approved_pct:.1}%){auto_suffix}\x1b[0m"
        );
        let _ = writeln!(
            out,
            "  \x1b[31mDenied:   {denied:<5}\x1b[0m  \x1b[2m({denied_pct:.1}%){rl_suffix}\x1b[0m"
        );
    } else {
        let _ = writeln!(
            out,
            "  Approved: {approved:<5}  ({approved_pct:.1}%){auto_suffix}"
        );
        let _ = writeln!(
            out,
            "  Denied:   {denied:<5}  ({denied_pct:.1}%){rl_suffix}"
        );
    }
    let _ = writeln!(out);

    // ── Per-action breakdown ──────────────────────────────────────────────────
    let _ = writeln!(out, "Actions:");
    let bar_width: usize = 28;
    let max_action_len = action_vec.iter().map(|(a, _)| a.len()).max().unwrap_or(4);
    let col = max_action_len.max(6);
    for (action, count) in &action_vec {
        let filled = count * bar_width / total;
        let bar: String = "▓".repeat(filled) + &" ".repeat(bar_width - filled);
        let pct = *count as f64 * 100.0 / total as f64;
        if color {
            let _ = writeln!(
                out,
                "  \x1b[1m{action:<col$}\x1b[0m  {count:>4}  \x1b[2m{bar}\x1b[0m  {pct:4.1}%"
            );
        } else {
            let _ = writeln!(out, "  {action:<col$}  {count:>4}  {bar}  {pct:4.1}%");
        }
    }
    let _ = writeln!(out);

    // ── Per-tool approval rate ─────────────────────────────────────────────────
    if tool_rate_vec.len() > 1 || tool_rate_vec.iter().any(|(_, a, t)| *a != *t) {
        let _ = writeln!(out, "Approval rate by tool:");
        let tool_col = tool_rate_vec
            .iter()
            .map(|(a, _, _)| a.len())
            .max()
            .unwrap_or(4)
            .max(6);
        for (tool, app, tot) in &tool_rate_vec {
            let rate = if *tot > 0 {
                *app as f64 * 100.0 / *tot as f64
            } else {
                0.0
            };
            let denied = tot - app;
            if color {
                let color_code = if rate >= 100.0 {
                    "\x1b[32m"
                } else if rate >= 50.0 {
                    "\x1b[33m"
                } else {
                    "\x1b[31m"
                };
                let _ = writeln!(
                    out,
                    "  {tool:<tool_col$}  {color_code}{rate:5.1}%\x1b[0m  \x1b[2m({app} approved, {denied} denied)\x1b[0m",
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {tool:<tool_col$}  {rate:5.1}%  ({app} approved, {denied} denied)"
                );
            }
        }
        let _ = writeln!(out);
    }

    // ── Human review wait time ────────────────────────────────────────────────
    // Only count entries that went to the TUI (not auto-approved/denied/rate-limited/not-allowed).
    let human_wait_ms: Vec<u64> = entries
        .iter()
        .filter(|e| {
            e["auto"].as_bool() != Some(true)
                && e["auto_deny"].as_bool() != Some(true)
                && e["rate_limited"].as_bool() != Some(true)
                && e["tui_exited"].as_bool() != Some(true)
                && e["not_allowed"].as_bool() != Some(true)
        })
        .filter_map(|e| e["wait_ms"].as_u64())
        .collect();
    if !human_wait_ms.is_empty() {
        let avg_ms = human_wait_ms.iter().sum::<u64>() / human_wait_ms.len() as u64;
        let max_ms = human_wait_ms.iter().copied().max().unwrap_or(0);
        let _ = writeln!(
            out,
            "Human wait: avg {}  max {}  ({} reviewed)",
            fmt_wait(avg_ms),
            fmt_wait(max_ms),
            human_wait_ms.len(),
        );
        let _ = writeln!(out);
    }

    // ── Time span ─────────────────────────────────────────────────────────────
    let span_secs = last_ts.saturating_sub(first_ts);
    let _ = writeln!(
        out,
        "Time span: {} → {} ({})",
        fmt_unix_secs(first_ts),
        fmt_unix_secs(last_ts),
        super::time_fmt::fmt_duration_secs_spaced(span_secs),
    );
    let _ = out.flush();
    0
}

fn writeln_dim(out: &mut impl Write, color: bool, s: &str) {
    if color {
        let _ = writeln!(out, "\x1b[2m{s}\x1b[0m");
    } else {
        let _ = writeln!(out, "{s}");
    }
}

// ── Formatting helpers ────────────────────────────────────────────────────────

fn print_entry(out: &mut impl Write, line: &str, color: bool) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return;
    };

    let ts = val["ts"].as_u64().unwrap_or(0);
    let action = val["action"].as_str().unwrap_or("?");
    let details = val["details"].as_str().unwrap_or("");
    let decision = val["decision"].as_str().unwrap_or("?");
    let wait_ms = val["wait_ms"].as_u64().unwrap_or(0);

    let ts_str = fmt_unix_secs(ts);
    let wait_str = fmt_wait(wait_ms);

    // First line of details, truncated to 60 chars.
    let detail_line = details.lines().next().unwrap_or("");
    let detail_display = if detail_line.chars().count() > 60 {
        let end = detail_line
            .char_indices()
            .nth(59)
            .map(|(i, _)| i)
            .unwrap_or(detail_line.len());
        format!("{}…", &detail_line[..end])
    } else {
        detail_line.to_owned()
    };

    // Auto-approved → "AUTO" (cyan); auto-denied → "AUTODENY" (yellow);
    // rate-limited → "RATELIM" (magenta); tui-exited → "TUIEXIT" (dim red);
    // not-allowed → "NOALLOW" (bold red); others as-is.
    let is_auto = val["auto"].as_bool() == Some(true);
    let is_auto_deny = val["auto_deny"].as_bool() == Some(true);
    let is_rate_limited = val["rate_limited"].as_bool() == Some(true);
    let is_tui_exited = val["tui_exited"].as_bool() == Some(true);
    let is_not_allowed = val["not_allowed"].as_bool() == Some(true);
    let decision_label = if is_auto {
        "AUTO"
    } else if is_auto_deny {
        "AUTODENY"
    } else if is_rate_limited {
        "RATELIM"
    } else if is_tui_exited {
        "TUIEXIT"
    } else if is_not_allowed {
        "NOALLOW"
    } else {
        &decision.to_uppercase()
    };
    let decision_padded = format!("{decision_label:<8}");

    if color {
        let ts_out = format!("\x1b[2m{ts_str}\x1b[0m");
        let decision_out = if decision == "approved" {
            if is_auto {
                format!("\x1b[36m{decision_padded}\x1b[0m") // cyan for auto
            } else {
                format!("\x1b[32m{decision_padded}\x1b[0m") // green for human-approved
            }
        } else if is_auto_deny {
            format!("\x1b[33m{decision_padded}\x1b[0m") // yellow for auto-deny
        } else if is_rate_limited {
            format!("\x1b[35m{decision_padded}\x1b[0m") // magenta for rate-limited
        } else if is_tui_exited {
            format!("\x1b[2;31m{decision_padded}\x1b[0m") // dim red for tui-exited
        } else if is_not_allowed {
            format!("\x1b[1;31m{decision_padded}\x1b[0m") // bold red for not-allowed
        } else {
            format!("\x1b[31m{decision_padded}\x1b[0m")
        };
        let action_out = format!("{action:<16}");
        let wait_out = format!("\x1b[2m{wait_str:>6}\x1b[0m");
        let _ = writeln!(
            out,
            "{ts_out}  {decision_out}  {action_out}  {wait_out}  {detail_display}"
        );
    } else {
        let _ = writeln!(
            out,
            "{ts_str}  {decision_padded}  {action:<16}  {wait_str:>6}  {detail_display}"
        );
    }
}

fn fmt_unix_secs(ts: u64) -> String {
    super::time_fmt::fmt_unix_secs(ts)
}

/// Format a wait duration for compact display.
fn fmt_wait(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fmt_unix_secs_epoch() {
        assert_eq!(fmt_unix_secs(0), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn fmt_unix_secs_known_date() {
        // 2024-01-01 00:00:00 UTC — verified with `date -d "2024-01-01" +%s`
        assert_eq!(fmt_unix_secs(1_704_067_200), "2024-01-01 00:00:00 UTC");
    }

    #[test]
    fn fmt_unix_secs_with_time() {
        // 2024-07-04 15:30:00 UTC — verified with `date -d "2024-07-04 15:30:00 UTC" +%s`
        assert_eq!(fmt_unix_secs(1_720_107_000), "2024-07-04 15:30:00 UTC");
    }

    #[test]
    fn fmt_wait_millis() {
        assert_eq!(fmt_wait(0), "0ms");
        assert_eq!(fmt_wait(500), "500ms");
        assert_eq!(fmt_wait(999), "999ms");
    }

    #[test]
    fn fmt_wait_seconds() {
        assert_eq!(fmt_wait(1000), "1.0s");
        assert_eq!(fmt_wait(2500), "2.5s");
        assert_eq!(fmt_wait(30000), "30.0s");
    }

    #[test]
    fn print_entry_approved() {
        let line = r#"{"ts":1772352000,"action":"bash","details":"ls /tmp","decision":"approved","wait_ms":1234}"#;
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, line, false);
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("APPROVED"));
        assert!(out.contains("bash"));
        assert!(out.contains("ls /tmp"));
        assert!(out.contains("1.2s"));
    }

    #[test]
    fn print_entry_denied() {
        let line = r#"{"ts":1772352000,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":500}"#;
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, line, false);
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("DENIED"));
        assert!(out.contains("file_delete"));
        assert!(out.contains("500ms"));
    }

    #[test]
    fn print_entry_skips_invalid_json() {
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, "not json", false);
        assert!(buf.is_empty());
    }

    #[test]
    fn passes_filter_no_filter() {
        assert!(passes_filter(
            r#"{"decision":"approved","action":"bash"}"#,
            None,
            None,
            None, None
        ));
    }

    #[test]
    fn passes_filter_decision_match() {
        let line = r#"{"decision":"denied","action":"bash"}"#;
        assert!(passes_filter(line, Some("denied"), None, None, None));
        assert!(!passes_filter(line, Some("approved"), None, None, None));
    }

    #[test]
    fn passes_filter_action_substring() {
        let line = r#"{"decision":"approved","action":"file_delete"}"#;
        assert!(passes_filter(line, None, Some("file"), None, None));
        assert!(passes_filter(line, None, Some("delete"), None, None));
        assert!(!passes_filter(line, None, Some("bash"), None, None));
    }

    #[test]
    fn passes_filter_both() {
        let line = r#"{"decision":"approved","action":"bash"}"#;
        assert!(passes_filter(line, Some("approved"), Some("bash"), None, None));
        assert!(!passes_filter(line, Some("denied"), Some("bash"), None, None));
        assert!(!passes_filter(line, Some("approved"), Some("http"), None, None));
    }

    #[test]
    fn passes_filter_since() {
        let line_old = r#"{"ts":1000,"decision":"approved","action":"bash","wait_ms":0}"#;
        let line_new = r#"{"ts":9999999999,"decision":"approved","action":"bash","wait_ms":0}"#;
        // threshold=5000: old entry (ts=1000) is filtered out, new (ts=huge) passes.
        assert!(!passes_filter(line_old, None, None, Some(5000), None));
        assert!(passes_filter(line_new, None, None, Some(5000), None));
        // No threshold: both pass.
        assert!(passes_filter(line_old, None, None, None, None));
    }

    #[test]
    fn parse_since_seconds() {
        assert_eq!(parse_since("0"), Some(0));
        assert_eq!(parse_since("60"), Some(60));
        assert_eq!(parse_since("3600"), Some(3600));
    }

    #[test]
    fn parse_since_units() {
        assert_eq!(parse_since("5s"), Some(5));
        assert_eq!(parse_since("3m"), Some(180));
        assert_eq!(parse_since("2h"), Some(7200));
        assert_eq!(parse_since("1h30m"), Some(5400));
        assert_eq!(parse_since("1h5m10s"), Some(3910));
    }

    #[test]
    fn parse_since_invalid() {
        assert_eq!(parse_since(""), None);
        assert_eq!(parse_since("5x"), None);
        assert_eq!(parse_since("abc"), None);
        assert_eq!(parse_since("5m30"), None); // trailing digits no unit
    }

    #[test]
    fn gate_log_missing_file_returns_nonzero() {
        let tmp = tempfile::tempdir().unwrap();
        let result = cmd_log(
            tmp.path().to_path_buf(),
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            None,
        );
        assert_ne!(result, 0);
    }

    #[test]
    fn gate_log_prints_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1772352000,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#,
                "\n",
                r#"{"ts":1772352060,"action":"http","details":"GET /api","decision":"denied","wait_ms":5000}"#,
                "\n",
            ),
        )
        .unwrap();
        let result = cmd_log(
            tmp.path().to_path_buf(),
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            None,
        );
        assert_eq!(result, 0);
    }

    #[test]
    fn gate_log_last_n() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        let mut content = String::new();
        for i in 0..10u64 {
            content.push_str(&format!(
                r#"{{"ts":{i},"action":"bash","details":"cmd{i}","decision":"approved","wait_ms":0}}"#
            ));
            content.push('\n');
        }
        std::fs::write(&log_path, &content).unwrap();
        let result = cmd_log(
            tmp.path().to_path_buf(),
            Some(3),
            false,
            None,
            None,
            None,
            false,
            false,
            None,
        );
        assert_eq!(result, 0);
    }

    #[test]
    fn gate_log_json_mode_returns_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1772352000,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#,
                "\n",
            ),
        )
        .unwrap();
        let result = cmd_log(
            tmp.path().to_path_buf(),
            None,
            false,
            None,
            None,
            None,
            true,
            false,
            None,
        );
        assert_eq!(result, 0);
    }

    #[test]
    fn gate_stats_missing_file_returns_nonzero() {
        let tmp = tempfile::tempdir().unwrap();
        let result = cmd_stats(tmp.path().to_path_buf(), None, false, None);
        assert_ne!(result, 0);
    }

    #[test]
    fn gate_stats_returns_zero_on_valid_log() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1704067200,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":1704067260,"action":"bash","details":"echo hi","decision":"approved","wait_ms":200}"#, "\n",
                r#"{"ts":1704067320,"action":"file_delete","details":"/tmp/x","decision":"denied","wait_ms":30000}"#, "\n",
            ),
        )
        .unwrap();
        let result = cmd_stats(tmp.path().to_path_buf(), None, false, None);
        assert_eq!(result, 0);
    }

    #[test]
    fn print_entry_auto_deny() {
        let line = r#"{"ts":1772352000,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":0,"auto_deny":true}"#;
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, line, false);
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("AUTODENY"));
        assert!(out.contains("file_delete"));
        assert!(out.contains("/etc/passwd"));
    }

    #[test]
    fn passes_filter_auto_deny_decision() {
        // auto_deny entries have decision="denied" and auto_deny=true.
        // They should be visible under --decision denied.
        let line = r#"{"ts":1,"action":"file_delete","details":"/x","decision":"denied","wait_ms":0,"auto_deny":true}"#;
        assert!(passes_filter(line, Some("denied"), None, None, None));
        assert!(!passes_filter(line, Some("approved"), None, None, None));
    }

    #[test]
    fn print_entry_tui_exited() {
        let line = r#"{"ts":1772352000,"action":"bash","details":"ls /tmp","decision":"denied","wait_ms":500,"tui_exited":true}"#;
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, line, false);
        let out = String::from_utf8(buf).unwrap();
        assert!(
            out.contains("TUIEXIT"),
            "expected TUIEXIT label, got: {out}"
        );
        assert!(out.contains("bash"));
        assert!(out.contains("ls /tmp"));
    }

    #[test]
    fn print_entry_tui_exited_is_denied_filter() {
        // tui_exited entries have decision="denied" and should appear under --decision denied.
        let line = r#"{"ts":1,"action":"bash","details":"ls","decision":"denied","wait_ms":0,"tui_exited":true}"#;
        assert!(passes_filter(line, Some("denied"), None, None, None));
        assert!(!passes_filter(line, Some("approved"), None, None, None));
    }

    #[test]
    fn print_entry_not_allowed() {
        let line = r#"{"ts":1772352000,"action":"write_file","details":"/etc/passwd","decision":"denied","wait_ms":0,"not_allowed":true}"#;
        let mut buf: Vec<u8> = Vec::new();
        print_entry(&mut buf, line, false);
        let out = String::from_utf8(buf).unwrap();
        assert!(
            out.contains("NOALLOW"),
            "expected NOALLOW label, got: {out}"
        );
        assert!(out.contains("write_file"));
    }

    // ── passes_filter decision alias tests ────────────────────────────────────

    #[test]
    fn passes_filter_decision_auto_alias() {
        let auto_line = r#"{"ts":1,"action":"read_file","details":"/f","decision":"approved","wait_ms":0,"auto":true}"#;
        let human_line =
            r#"{"ts":1,"action":"read_file","details":"/f","decision":"approved","wait_ms":0}"#;
        assert!(passes_filter(auto_line, Some("auto"), None, None, None));
        assert!(!passes_filter(human_line, Some("auto"), None, None, None));
        // auto entries still appear under --decision approved.
        assert!(passes_filter(auto_line, Some("approved"), None, None, None));
    }

    #[test]
    fn passes_filter_decision_auto_deny_alias() {
        let line = r#"{"ts":1,"action":"file_delete","details":"/x","decision":"denied","wait_ms":0,"auto_deny":true}"#;
        assert!(passes_filter(line, Some("auto_deny"), None, None, None));
        assert!(!passes_filter(line, Some("auto"), None, None, None));
        assert!(!passes_filter(line, Some("approved"), None, None, None));
        assert!(passes_filter(line, Some("denied"), None, None, None));
    }

    #[test]
    fn passes_filter_decision_rate_limited_alias() {
        let line = r#"{"ts":1,"action":"bash","details":"x","decision":"denied","wait_ms":0,"rate_limited":true}"#;
        assert!(passes_filter(line, Some("rate_limited"), None, None, None));
        assert!(!passes_filter(line, Some("auto_deny"), None, None, None));
        assert!(passes_filter(line, Some("denied"), None, None, None));
    }

    #[test]
    fn passes_filter_decision_tui_exited_alias() {
        let line = r#"{"ts":1,"action":"bash","details":"ls","decision":"denied","wait_ms":0,"tui_exited":true}"#;
        assert!(passes_filter(line, Some("tui_exited"), None, None, None));
        assert!(!passes_filter(line, Some("rate_limited"), None, None, None));
        assert!(passes_filter(line, Some("denied"), None, None, None));
    }

    #[test]
    fn gate_stats_shows_approval_rates() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        // bash: 2 approved, 1 denied; file_delete: 0 approved, 2 denied.
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":2,"action":"bash","details":"echo hi","decision":"approved","wait_ms":200}"#, "\n",
                r#"{"ts":3,"action":"bash","details":"rm -rf /","decision":"denied","wait_ms":500}"#, "\n",
                r#"{"ts":4,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":0,"auto_deny":true}"#, "\n",
                r#"{"ts":5,"action":"file_delete","details":"/etc/shadow","decision":"denied","wait_ms":0,"auto_deny":true}"#, "\n",
            ),
        )
        .unwrap();
        assert_eq!(cmd_stats(tmp.path().to_path_buf(), None, false, None), 0);
    }

    #[test]
    fn gate_stats_skips_approval_rate_when_all_approved_single_tool() {
        // Single tool, all approved — section should be skipped.
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#,
                "\n",
                r#"{"ts":2,"action":"bash","details":"pwd","decision":"approved","wait_ms":50}"#,
                "\n",
            ),
        )
        .unwrap();
        assert_eq!(cmd_stats(tmp.path().to_path_buf(), None, false, None), 0);
    }

    #[test]
    fn log_count_mode_returns_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1704067200,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":1704067260,"action":"bash","details":"echo","decision":"approved","wait_ms":200}"#, "\n",
                r#"{"ts":1704067320,"action":"file_delete","details":"/tmp/x","decision":"denied","wait_ms":30000}"#, "\n",
            ),
        ).unwrap();
        let result = cmd_log(
            tmp.path().to_path_buf(),
            None,
            false,
            None,
            None,
            None,
            false,
            true,
            None,
        );
        assert_eq!(result, 0);
    }

    #[test]
    fn log_count_with_filter() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1704067200,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":1704067260,"action":"bash","details":"echo","decision":"approved","wait_ms":200}"#, "\n",
                r#"{"ts":1704067320,"action":"file_delete","details":"/tmp/x","decision":"denied","wait_ms":30000}"#, "\n",
            ),
        ).unwrap();
        // Count only denied entries
        let result = cmd_log(
            tmp.path().to_path_buf(),
            None,
            false,
            Some("denied".to_string()),
            None,
            None,
            false,
            true,
            None,
        );
        assert_eq!(result, 0);
    }

    #[test]
    fn gate_stats_json_returns_zero() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1704067200,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":1704067260,"action":"file_delete","details":"/tmp/x","decision":"denied","wait_ms":30000}"#, "\n",
            ),
        ).unwrap();
        assert_eq!(cmd_stats(tmp.path().to_path_buf(), None, true, None), 0);
    }

    #[test]
    fn gate_stats_since_filters_old_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("insilo-gate.jsonl");
        // One old entry (ts=1000) and one recent entry (ts=far future).
        std::fs::write(
            &log_path,
            concat!(
                r#"{"ts":1000,"action":"bash","details":"ls","decision":"approved","wait_ms":100}"#, "\n",
                r#"{"ts":9999999999,"action":"bash","details":"echo","decision":"denied","wait_ms":200}"#, "\n",
            ),
        ).unwrap();
        // With a threshold that excludes the old entry, stats should still succeed.
        assert_eq!(cmd_stats(tmp.path().to_path_buf(), Some(5000), false, None), 0);
    }

    #[test]
    fn passes_filter_decision_not_allowed_alias() {
        let line = r#"{"ts":1,"action":"write_file","details":"/etc","decision":"denied","wait_ms":0,"not_allowed":true}"#;
        assert!(passes_filter(line, Some("not_allowed"), None, None, None));
        assert!(!passes_filter(line, Some("auto_deny"), None, None, None));
        assert!(!passes_filter(line, Some("approved"), None, None, None));
        assert!(passes_filter(line, Some("denied"), None, None, None));
    }
}
