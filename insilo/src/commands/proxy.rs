//! `insilo proxy` subcommand — proxy access log management.

use std::{collections::HashMap, io::Write, path::PathBuf, thread, time::Duration};

use crate::cli::{ProxyArgs, ProxySubcommand};

pub fn proxy(args: ProxyArgs) -> i32 {
    match args.subcommand {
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
        } => {
            let workspace = crate::config::resolve_workspace(&workspace);
            let since_threshold = since.as_deref().and_then(parse_since_threshold);
            cmd_log(
                workspace,
                last,
                zone,
                blocked,
                host.as_deref(),
                path.as_deref(),
                method.as_deref(),
                status.as_deref(),
                reason.as_deref(),
                since_threshold,
                follow,
                json,
                count,
            )
        }
        ProxySubcommand::Stats {
            workspace,
            since,
            json,
        } => {
            let workspace = crate::config::resolve_workspace(&workspace);
            let since_threshold = since
                .as_deref()
                .and_then(crate::commands::gate::parse_since_threshold);
            cmd_stats(workspace, since_threshold, json)
        }
    }
}

// ── proxy stats ───────────────────────────────────────────────────────────────

fn cmd_stats(workspace: PathBuf, since_threshold: Option<u64>, json: bool) -> i32 {
    let log_path = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone())
        .join("insilo-proxy.jsonl");

    if !log_path.exists() {
        eprintln!("insilo: proxy access log not found: {}", log_path.display());
        return 1;
    }

    let content = match std::fs::read_to_string(&log_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("insilo: {}: {e}", log_path.display());
            return 1;
        }
    };

    let entries: Vec<serde_json::Value> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| since_threshold.is_none_or(|t| e["ts"].as_u64().unwrap_or(0) >= t))
        .collect();

    if entries.is_empty() {
        println!("Proxy log: {}", log_path.display());
        println!("\nNo matching entries.");
        return 0;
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
    let zone1_bytes: u64 = entries
        .iter()
        .filter(|e| e["zone"].as_u64() == Some(1))
        .filter_map(|e| e["bytes"].as_u64())
        .sum();
    let zone2_bytes: u64 = entries
        .iter()
        .filter(|e| e["zone"].as_u64() == Some(2))
        .filter_map(|e| e["bytes"].as_u64())
        .sum();

    // Status code class breakdown (non-blocked entries only).
    let mut s2xx: usize = 0;
    let mut s3xx: usize = 0;
    let mut s4xx: usize = 0;
    let mut s5xx: usize = 0;
    let mut sother: usize = 0;
    for e in &entries {
        if e["blocked"].as_bool() == Some(true) {
            continue;
        }
        match e["status"].as_u64().unwrap_or(0) / 100 {
            2 => s2xx += 1,
            3 => s3xx += 1,
            4 => s4xx += 1,
            5 => s5xx += 1,
            _ => sother += 1,
        }
    }

    // Block reason breakdown.
    let mut reason_counts: HashMap<String, usize> = HashMap::new();
    for e in &entries {
        if e["blocked"].as_bool() == Some(true) {
            let reason = e["reason"].as_str().unwrap_or("unknown").to_string();
            *reason_counts.entry(reason).or_default() += 1;
        }
    }
    let mut reason_vec: Vec<(String, usize)> = reason_counts.into_iter().collect();
    reason_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    // Response time stats (all entries that have duration_ms).
    let mut durations: Vec<u64> = entries
        .iter()
        .filter_map(|e| e["duration_ms"].as_u64())
        .collect();
    durations.sort_unstable();

    // HTTP method breakdown.
    let mut method_counts: HashMap<String, usize> = HashMap::new();
    for e in &entries {
        if let Some(m) = e["method"].as_str() {
            *method_counts.entry(m.to_uppercase()).or_default() += 1;
        }
    }
    let mut method_vec: Vec<(String, usize)> = method_counts.into_iter().collect();
    method_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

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

    // Top hosts by request count.
    let mut host_counts: HashMap<String, usize> = HashMap::new();
    for e in &entries {
        if let Some(h) = e["host"].as_str() {
            *host_counts.entry(h.to_string()).or_default() += 1;
        }
    }
    let mut host_vec: Vec<(String, usize)> = host_counts.into_iter().collect();
    host_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    host_vec.truncate(10);

    // Top blocked hosts by request count.
    let mut blocked_host_counts: HashMap<String, usize> = HashMap::new();
    for e in &entries {
        if e["blocked"].as_bool() == Some(true) {
            if let Some(h) = e["host"].as_str() {
                *blocked_host_counts.entry(h.to_string()).or_default() += 1;
            }
        }
    }
    let mut blocked_host_vec: Vec<(String, usize)> = blocked_host_counts.into_iter().collect();
    blocked_host_vec.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    blocked_host_vec.truncate(10);

    // ── JSON output ──────────────────────────────────────────────────────────
    if json {
        let hosts: serde_json::Value = host_vec
            .iter()
            .map(|(h, c)| serde_json::json!({"host": h, "count": c}))
            .collect();
        let methods: serde_json::Value = method_vec
            .iter()
            .map(|(m, c)| serde_json::json!({"method": m, "count": c}))
            .collect();
        let block_reasons: serde_json::Value = reason_vec
            .iter()
            .map(|(r, c)| serde_json::json!({"reason": r, "count": c}))
            .collect();
        let blocked_hosts_json: serde_json::Value = blocked_host_vec
            .iter()
            .map(|(h, c)| serde_json::json!({"host": h, "count": c}))
            .collect();
        let mut obj = serde_json::json!({
            "total": total,
            "zone1": zone1,
            "zone2": zone2,
            "zone3": zone3,
            "blocked": blocked,
            "block_reasons": block_reasons,
            "total_bytes": total_bytes,
            "zone1_bytes": zone1_bytes,
            "zone2_bytes": zone2_bytes,
            "status": {"2xx": s2xx, "3xx": s3xx, "4xx": s4xx, "5xx": s5xx, "other": sother},
            "methods": methods,
            "top_hosts": hosts,
            "top_blocked_hosts": blocked_hosts_json,
            "first_ts": first_ts,
            "last_ts": last_ts,
        });
        if !durations.is_empty() {
            let n = durations.len();
            let avg = durations.iter().sum::<u64>() as f64 / n as f64;
            let p50 = durations[n / 2];
            let p95 = durations[(n as f64 * 0.95) as usize].min(*durations.last().unwrap());
            let max = *durations.last().unwrap();
            obj["response_time"] =
                serde_json::json!({"avg_ms": avg, "p50_ms": p50, "p95_ms": p95, "max_ms": max});
        }
        println!("{}", serde_json::to_string(&obj).unwrap());
        return 0;
    }

    let color = super::color::use_color(&std::io::stdout());
    let mut out = std::io::stdout().lock();

    let _ = writeln!(out, "Proxy log: {}", log_path.display());
    let _ = writeln!(out);
    let _ = writeln!(out, "Total:     {total}");

    let pct = |n: usize| {
        if total > 0 {
            n as f64 * 100.0 / total as f64
        } else {
            0.0
        }
    };

    // Zone breakdown with colors.
    let (g, c, r, dim, rst) = if color {
        ("\x1b[32m", "\x1b[36m", "\x1b[31m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "", "")
    };
    let _ = writeln!(
        out,
        "  {g}Zone 1{rst} (allowed APIs):  {zone1:>4}  {dim}({:.1}%)  {}{rst}",
        pct(zone1),
        fmt_bytes(zone1_bytes)
    );
    let _ = writeln!(
        out,
        "  {c}Zone 2{rst} (public web):    {zone2:>4}  {dim}({:.1}%)  {}{rst}",
        pct(zone2),
        fmt_bytes(zone2_bytes)
    );
    let _ = writeln!(
        out,
        "  {r}Zone 3{rst} (internal IPs):  {zone3:>4}  {dim}({:.1}%){rst}",
        pct(zone3)
    );
    let _ = writeln!(
        out,
        "  {r}Blocked{rst}:                {blocked:>4}  {dim}({:.1}%){rst}",
        pct(blocked)
    );
    if !reason_vec.is_empty() {
        for (reason, count) in &reason_vec {
            let _ = writeln!(out, "    {dim}{reason:<20}{rst} {count:>4}");
        }
    }
    let _ = writeln!(out, "  Total bytes:            {}", fmt_bytes(total_bytes));
    let _ = writeln!(out);

    // HTTP status class breakdown (non-blocked requests only).
    let responded = total.saturating_sub(blocked);
    if responded > 0 {
        let spct = |n: usize| {
            if responded > 0 {
                n as f64 * 100.0 / responded as f64
            } else {
                0.0
            }
        };
        let _ = writeln!(out, "Status (non-blocked):");
        let _ = writeln!(
            out,
            "  {g}2xx{rst} Success:   {s2xx:>4}  {dim}({:.1}%){rst}",
            spct(s2xx)
        );
        if s3xx > 0 {
            let _ = writeln!(
                out,
                "  {c}3xx{rst} Redirect:  {s3xx:>4}  {dim}({:.1}%){rst}",
                spct(s3xx)
            );
        }
        if s4xx > 0 {
            let _ = writeln!(
                out,
                "  {r}4xx{rst} Client err:{s4xx:>4}  {dim}({:.1}%){rst}",
                spct(s4xx)
            );
        }
        if s5xx > 0 {
            let _ = writeln!(
                out,
                "  {r}5xx{rst} Server err:{s5xx:>4}  {dim}({:.1}%){rst}",
                spct(s5xx)
            );
        }
        if sother > 0 {
            let _ = writeln!(
                out,
                "  Other:             {sother:>4}  {dim}({:.1}%){rst}",
                spct(sother)
            );
        }
        let _ = writeln!(out);
    }

    // HTTP method breakdown.
    if !method_vec.is_empty() {
        let _ = writeln!(out, "Methods:");
        for (method, count) in &method_vec {
            let _ = writeln!(
                out,
                "  {method:<7} {count:>4}  {dim}({:.1}%){rst}",
                pct(*count)
            );
        }
        let _ = writeln!(out);
    }

    // Top hosts bar chart.
    if !host_vec.is_empty() {
        let _ = writeln!(out, "Top hosts:");
        let bar_width: usize = 24;
        let max_host_len = host_vec.iter().map(|(h, _)| h.len()).max().unwrap_or(4);
        let col = max_host_len.min(40);
        for (host, count) in &host_vec {
            let filled = count * bar_width / total;
            let bar = "▓".repeat(filled) + &" ".repeat(bar_width - filled);
            let pct_val = pct(*count);
            let host_display = if host.len() > col {
                format!("{}…", &host[..col - 1])
            } else {
                host.clone()
            };
            if color {
                let _ = writeln!(
                    out,
                    "  \x1b[1m{host_display:<col$}\x1b[0m  {count:>4}  \x1b[2m{bar}\x1b[0m  {pct_val:4.1}%"
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {host_display:<col$}  {count:>4}  {bar}  {pct_val:4.1}%"
                );
            }
        }
        let _ = writeln!(out);
    }

    // Top blocked hosts.
    if !blocked_host_vec.is_empty() {
        let _ = writeln!(out, "Top blocked hosts:");
        for (host, count) in &blocked_host_vec {
            let bpct = if blocked > 0 {
                *count as f64 * 100.0 / blocked as f64
            } else {
                0.0
            };
            let _ = writeln!(
                out,
                "  {r}{host}{rst}  {count:>4}  {dim}({bpct:.1}% of blocked){rst}"
            );
        }
        let _ = writeln!(out);
    }

    // Response time percentiles.
    if !durations.is_empty() {
        let n = durations.len();
        let avg = durations.iter().sum::<u64>() as f64 / n as f64;
        let p50 = durations[n / 2];
        let p95 = durations[(n as f64 * 0.95) as usize].min(*durations.last().unwrap());
        let max = *durations.last().unwrap();
        let _ = writeln!(out, "Response time:");
        let _ = writeln!(
            out,
            "  avg {avg:.0}ms  p50 {p50}ms  p95 {p95}ms  max {max}ms"
        );
        let _ = writeln!(out);
    }

    let span_secs = last_ts.saturating_sub(first_ts);
    let _ = writeln!(
        out,
        "Time span: {} → {} ({})",
        fmt_unix_secs(first_ts),
        fmt_unix_secs(last_ts),
        fmt_duration_secs(span_secs),
    );

    0
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

fn fmt_duration_secs(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h {m}m {s}s")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

// ── proxy log ─────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn cmd_log(
    workspace: PathBuf,
    last: Option<usize>,
    zone_filter: Option<u8>,
    blocked_only: bool,
    host_filter: Option<&str>,
    path_filter: Option<&str>,
    method_filter: Option<&str>,
    status_filter: Option<&str>,
    reason_filter: Option<&str>,
    since_threshold: Option<u64>,
    follow: bool,
    json: bool,
    count: bool,
) -> i32 {
    let log_path = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone())
        .join("insilo-proxy.jsonl");

    if !log_path.exists() {
        if follow {
            eprintln!(
                "insilo: proxy log not found at {} — waiting for first entry…",
                log_path.display()
            );
        } else {
            eprintln!("insilo: proxy access log not found: {}", log_path.display());
            return 1;
        }
    }

    let color = !json && super::color::use_color(&std::io::stdout());

    // ── Display existing entries ───────────────────────────────────────────────
    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = if let Some(n) = last {
        lines.len().saturating_sub(n)
    } else {
        0
    };
    let mut matched: usize = 0;
    for line in &lines[start..] {
        if passes_filter(
            line,
            zone_filter,
            blocked_only,
            host_filter,
            path_filter,
            method_filter,
            status_filter,
            reason_filter,
            since_threshold,
        ) {
            if count {
                matched += 1;
            } else if json {
                println!("{line}");
            } else if let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) {
                print_entry(&entry, color);
            }
        }
    }
    if count {
        println!("{matched}");
        return 0;
    }

    if !follow {
        return 0;
    }

    // ── Follow mode: poll for new bytes appended to the file ──────────────────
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

        for line in buf.lines().filter(|l| !l.trim().is_empty()) {
            if passes_filter(
                line,
                zone_filter,
                blocked_only,
                host_filter,
                path_filter,
                method_filter,
                status_filter,
                reason_filter,
                since_threshold,
            ) {
                if json {
                    println!("{line}");
                } else if let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) {
                    print_entry(&entry, color);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn passes_filter(
    line: &str,
    zone_filter: Option<u8>,
    blocked_only: bool,
    host_filter: Option<&str>,
    path_filter: Option<&str>,
    method_filter: Option<&str>,
    status_filter: Option<&str>,
    reason_filter: Option<&str>,
    since_threshold: Option<u64>,
) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
        return false;
    };
    if let Some(z) = zone_filter {
        if val["zone"].as_u64() != Some(u64::from(z)) {
            return false;
        }
    }
    if blocked_only && val["blocked"].as_bool() != Some(true) {
        return false;
    }
    if let Some(pat) = host_filter {
        if !val["host"].as_str().unwrap_or("").contains(pat) {
            return false;
        }
    }
    if let Some(pat) = path_filter {
        if !val["path"].as_str().unwrap_or("").contains(pat) {
            return false;
        }
    }
    if let Some(m) = method_filter {
        let entry_method = val["method"].as_str().unwrap_or("");
        if !entry_method.eq_ignore_ascii_case(m) {
            return false;
        }
    }
    if let Some(s) = status_filter {
        let code = val["status"].as_u64().unwrap_or(0).to_string();
        // Support exact match ("200") or prefix match with trailing 'x' ("4xx", "5xx").
        let normalized = s.to_ascii_lowercase();
        let prefix = normalized.trim_end_matches('x');
        if prefix.len() < normalized.len() {
            // Prefix mode: "4xx" matches codes starting with "4".
            if !code.starts_with(prefix) {
                return false;
            }
        } else {
            // Exact mode: "200" matches only 200.
            if code != normalized {
                return false;
            }
        }
    }
    if let Some(r) = reason_filter {
        // --reason implies blocked-only
        if val["blocked"].as_bool() != Some(true) {
            return false;
        }
        let entry_reason = val["reason"].as_str().unwrap_or("");
        if !entry_reason.eq_ignore_ascii_case(r) {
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
fn parse_since(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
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
        return None;
    }
    Some(total)
}

fn parse_since_threshold(s: &str) -> Option<u64> {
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

fn print_entry(entry: &serde_json::Value, color: bool) {
    let ts = entry["ts"].as_u64().unwrap_or(0);
    let zone = entry["zone"].as_u64().unwrap_or(0);
    let method = entry["method"].as_str().unwrap_or("?");
    let host = entry["host"].as_str().unwrap_or("?");
    let path = entry["path"].as_str().unwrap_or("/");
    let blocked = entry["blocked"].as_bool().unwrap_or(false);
    let duration_ms = entry["duration_ms"].as_u64().unwrap_or(0);

    let ts_str = fmt_unix_secs(ts);

    // Zone tag colors: Zone1 green, Zone2 cyan, Zone3 red.
    let (zone_open, zone_close) = if color {
        let c = match zone {
            1 => "\x1b[32m", // green
            2 => "\x1b[36m", // cyan
            _ => "\x1b[31m", // red
        };
        (c, "\x1b[0m")
    } else {
        ("", "")
    };
    let zone_tag = format!("{zone_open}[Z{zone}]{zone_close}");

    let dur_str = fmt_duration_ms(duration_ms, color);

    if blocked {
        let reason = entry["reason"].as_str().unwrap_or("blocked");
        let label = if color {
            format!("\x1b[31m{reason}\x1b[0m")
        } else {
            reason.to_string()
        };
        println!("{ts_str}  {zone_tag}  {method:<6}  {host}  {path}  {label}  {dur_str}");
    } else {
        let status = entry["status"].as_u64().unwrap_or(0);
        let bytes = entry["bytes"].as_u64().unwrap_or(0);
        let status_str = fmt_status(status, color);
        let bytes_str = fmt_log_bytes(bytes);
        println!("{ts_str}  {zone_tag}  {method:<6}  {host}  {path}  {status_str}  {bytes_str}  {dur_str}");
    }
}

/// Format an HTTP status code with color: 2xx green, 3xx cyan, 4xx yellow, 5xx red.
fn fmt_status(status: u64, color: bool) -> String {
    if !color {
        return status.to_string();
    }
    let c = match status {
        200..=299 => "\x1b[32m", // green
        300..=399 => "\x1b[36m", // cyan
        400..=499 => "\x1b[33m", // yellow
        500..=599 => "\x1b[31m", // red
        _ => "\x1b[2m",          // dim
    };
    format!("{c}{status}\x1b[0m")
}

/// Format bytes compactly for log lines.
fn fmt_log_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000 {
        format!("{:.1}MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1}KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes}B")
    }
}

/// Format duration in ms with color: >1s red, >200ms yellow, otherwise dim.
fn fmt_duration_ms(ms: u64, color: bool) -> String {
    let text = if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    };
    if !color {
        return text;
    }
    let c = if ms >= 1000 {
        "\x1b[31m" // red
    } else if ms >= 200 {
        "\x1b[33m" // yellow
    } else {
        "\x1b[2m" // dim
    };
    format!("{c}{text}\x1b[0m")
}

/// Format a Unix timestamp (seconds since epoch) as "YYYY-MM-DD HH:MM:SS UTC".
fn fmt_unix_secs(ts: u64) -> String {
    let secs_of_day = (ts % 86400) as u32;
    let days = (ts / 86400) as i32;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i32 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    let h = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;

    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02} UTC")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_log(entries: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("insilo-proxy.jsonl");
        let mut f = std::fs::File::create(&path).unwrap();
        for e in entries {
            writeln!(f, "{e}").unwrap();
        }
        dir
    }

    const REQ: &str = r#"{"ts":1709251200,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1/messages","status":200,"bytes":512,"duration_ms":234}"#;
    const BLK: &str = r#"{"ts":1709251201,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#;
    const Z2: &str = r#"{"ts":1709251202,"zone":2,"method":"GET","host":"example.com","path":"/","status":200,"bytes":1024,"duration_ms":88}"#;

    #[test]
    fn log_missing_file_returns_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        assert_ne!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_prints_all_entries() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_filter_zone() {
        let dir = write_log(&[REQ, BLK, Z2]);
        // Just confirm it returns 0; output is to stdout (not captured in unit tests).
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                Some(1),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                Some(3),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_filter_blocked() {
        let dir = write_log(&[REQ, BLK]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                true,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_last_n() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                Some(1),
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_filter_host_substring() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                Some("anthropic"),
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                Some("nonexistent.host"),
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn log_json_mode_returns_zero() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                true,
                false
            ),
            0
        );
    }

    #[test]
    fn passes_filter_host() {
        let json = r#"{"ts":1,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1","status":200,"bytes":0,"duration_ms":1}"#;
        assert!(passes_filter(
            json, None, false, None, None, None, None, None, None
        ));
        assert!(passes_filter(
            json,
            None,
            false,
            Some("anthropic"),
            None,
            None,
            None,
            None,
            None
        ));
        assert!(passes_filter(
            json,
            None,
            false,
            Some("api.anthropic.com"),
            None,
            None,
            None,
            None,
            None
        ));
        assert!(!passes_filter(
            json,
            None,
            false,
            Some("openai"),
            None,
            None,
            None,
            None,
            None
        ));
    }

    #[test]
    fn passes_filter_path() {
        let json = r#"{"ts":1,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1/messages","status":200,"bytes":0,"duration_ms":1}"#;
        assert!(passes_filter(
            json,
            None,
            false,
            None,
            Some("/v1"),
            None,
            None,
            None,
            None
        ));
        assert!(passes_filter(
            json,
            None,
            false,
            None,
            Some("messages"),
            None,
            None,
            None,
            None
        ));
        assert!(!passes_filter(
            json,
            None,
            false,
            None,
            Some("/v2"),
            None,
            None,
            None,
            None
        ));
    }

    #[test]
    fn passes_filter_method() {
        let json_get = r#"{"ts":1,"zone":2,"method":"GET","host":"example.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        let json_post = r#"{"ts":2,"zone":1,"method":"POST","host":"api.anthropic.com","path":"/v1/messages","status":200,"bytes":0,"duration_ms":1}"#;
        assert!(passes_filter(
            json_get,
            None,
            false,
            None,
            None,
            Some("GET"),
            None,
            None,
            None
        ));
        assert!(passes_filter(
            json_get,
            None,
            false,
            None,
            None,
            Some("get"),
            None,
            None,
            None
        )); // case-insensitive
        assert!(!passes_filter(
            json_get,
            None,
            false,
            None,
            None,
            Some("POST"),
            None,
            None,
            None
        ));
        assert!(passes_filter(
            json_post,
            None,
            false,
            None,
            None,
            Some("POST"),
            None,
            None,
            None
        ));
    }

    #[test]
    fn passes_filter_since() {
        let old = r#"{"ts":1000,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        let new_ = r#"{"ts":9999999999,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        assert!(!passes_filter(
            old,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            Some(5000)
        ));
        assert!(passes_filter(
            new_,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            Some(5000)
        ));
        assert!(passes_filter(
            old, None, false, None, None, None, None, None, None
        ));
    }

    #[test]
    fn fmt_unix_secs_known_date() {
        // 2024-03-01 00:00:00 UTC = 1709251200
        assert_eq!(fmt_unix_secs(1709251200), "2024-03-01 00:00:00 UTC");
    }

    #[test]
    fn stats_missing_file_returns_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        assert_ne!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_returns_zero_on_valid_log() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_returns_zero_on_empty_log() {
        let dir = write_log(&[]);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn fmt_bytes_variants() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(999), "999 B");
        assert_eq!(fmt_bytes(1_000), "1.0 KB");
        assert_eq!(fmt_bytes(1_500), "1.5 KB");
        assert_eq!(fmt_bytes(1_000_000), "1.0 MB");
        assert_eq!(fmt_bytes(2_500_000), "2.5 MB");
    }

    #[test]
    fn fmt_duration_secs_variants() {
        assert_eq!(fmt_duration_secs(0), "0s");
        assert_eq!(fmt_duration_secs(59), "59s");
        assert_eq!(fmt_duration_secs(60), "1m 0s");
        assert_eq!(fmt_duration_secs(3661), "1h 1m 1s");
    }

    #[test]
    fn passes_filter_status_exact() {
        let ok = r#"{"ts":1,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        let nf = r#"{"ts":1,"zone":2,"method":"GET","host":"a.com","path":"/x","status":404,"bytes":0,"duration_ms":1}"#;
        assert!(passes_filter(
            ok,
            None,
            false,
            None,
            None,
            None,
            Some("200"),
            None,
            None
        ));
        assert!(!passes_filter(
            ok,
            None,
            false,
            None,
            None,
            None,
            Some("404"),
            None,
            None
        ));
        assert!(passes_filter(
            nf,
            None,
            false,
            None,
            None,
            None,
            Some("404"),
            None,
            None
        ));
    }

    #[test]
    fn passes_filter_status_prefix() {
        let ok = r#"{"ts":1,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        let err = r#"{"ts":1,"zone":1,"method":"GET","host":"a.com","path":"/","status":500,"bytes":0,"duration_ms":1}"#;
        let nf = r#"{"ts":1,"zone":2,"method":"GET","host":"a.com","path":"/x","status":404,"bytes":0,"duration_ms":1}"#;
        // "2xx" matches 200.
        assert!(passes_filter(
            ok,
            None,
            false,
            None,
            None,
            None,
            Some("2xx"),
            None,
            None
        ));
        assert!(!passes_filter(
            err,
            None,
            false,
            None,
            None,
            None,
            Some("2xx"),
            None,
            None
        ));
        // "4xx" matches 404.
        assert!(passes_filter(
            nf,
            None,
            false,
            None,
            None,
            None,
            Some("4xx"),
            None,
            None
        ));
        assert!(!passes_filter(
            ok,
            None,
            false,
            None,
            None,
            None,
            Some("4xx"),
            None,
            None
        ));
        // "5xx" matches 500.
        assert!(passes_filter(
            err,
            None,
            false,
            None,
            None,
            None,
            Some("5xx"),
            None,
            None
        ));
    }

    #[test]
    fn passes_filter_status_blocked_entry_no_status() {
        // Blocked entries lack a "status" field; should not match numeric filter.
        let blk = r#"{"ts":1,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#;
        assert!(!passes_filter(
            blk,
            None,
            false,
            None,
            None,
            None,
            Some("200"),
            None,
            None
        ));
        // But no filter passes everything.
        assert!(passes_filter(
            blk, None, false, None, None, None, None, None, None
        ));
    }

    #[test]
    fn passes_filter_reason() {
        let blk = r#"{"ts":1,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#;
        let blk2 = r#"{"ts":2,"zone":2,"method":"POST","host":"pub.com","path":"/","blocked":true,"reason":"method_not_allowed","duration_ms":1}"#;
        let ok = r#"{"ts":3,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":0,"duration_ms":1}"#;
        // Exact match on reason
        assert!(passes_filter(
            blk,
            None,
            false,
            None,
            None,
            None,
            None,
            Some("zone3_blocked"),
            None
        ));
        assert!(!passes_filter(
            blk,
            None,
            false,
            None,
            None,
            None,
            None,
            Some("method_not_allowed"),
            None
        ));
        assert!(passes_filter(
            blk2,
            None,
            false,
            None,
            None,
            None,
            None,
            Some("method_not_allowed"),
            None
        ));
        // Non-blocked entries never match a reason filter
        assert!(!passes_filter(
            ok,
            None,
            false,
            None,
            None,
            None,
            None,
            Some("zone3_blocked"),
            None
        ));
        // Case-insensitive
        assert!(passes_filter(
            blk,
            None,
            false,
            None,
            None,
            None,
            None,
            Some("ZONE3_BLOCKED"),
            None
        ));
    }

    // ── status breakdown classification tests ─────────────────────────────────

    fn classify_status(s: u64) -> &'static str {
        match s / 100 {
            2 => "2xx",
            3 => "3xx",
            4 => "4xx",
            5 => "5xx",
            _ => "other",
        }
    }

    #[test]
    fn status_class_buckets() {
        assert_eq!(classify_status(200), "2xx");
        assert_eq!(classify_status(201), "2xx");
        assert_eq!(classify_status(204), "2xx");
        assert_eq!(classify_status(301), "3xx");
        assert_eq!(classify_status(302), "3xx");
        assert_eq!(classify_status(404), "4xx");
        assert_eq!(classify_status(429), "4xx");
        assert_eq!(classify_status(500), "5xx");
        assert_eq!(classify_status(503), "5xx");
        assert_eq!(classify_status(0), "other");
    }

    #[test]
    fn stats_counts_status_classes() {
        // Mix: two 2xx, one 4xx, one 5xx, one blocked (not counted in status).
        let entries = &[
            r#"{"ts":1,"zone":1,"method":"GET","host":"api.a.com","path":"/","status":200,"bytes":100,"duration_ms":10}"#,
            r#"{"ts":2,"zone":1,"method":"POST","host":"api.a.com","path":"/","status":201,"bytes":50,"duration_ms":5}"#,
            r#"{"ts":3,"zone":2,"method":"GET","host":"pub.com","path":"/","status":404,"bytes":0,"duration_ms":2}"#,
            r#"{"ts":4,"zone":2,"method":"GET","host":"pub.com","path":"/err","status":500,"bytes":0,"duration_ms":1}"#,
            r#"{"ts":5,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#,
        ];
        let dir = write_log(entries);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_status_section_skipped_when_all_blocked() {
        // If every entry is blocked, responded == 0 and the section should be skipped.
        let entries = &[
            r#"{"ts":1,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#,
            r#"{"ts":2,"zone":3,"method":"GET","host":"192.168.1.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#,
        ];
        let dir = write_log(entries);
        // Should still return 0 (not crash).
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_shows_method_breakdown_and_response_times() {
        // Mix of methods and durations.
        let entries = &[
            r#"{"ts":1,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":100,"duration_ms":10}"#,
            r#"{"ts":2,"zone":1,"method":"GET","host":"a.com","path":"/x","status":200,"bytes":50,"duration_ms":20}"#,
            r#"{"ts":3,"zone":1,"method":"POST","host":"a.com","path":"/","status":201,"bytes":80,"duration_ms":50}"#,
            r#"{"ts":4,"zone":2,"method":"HEAD","host":"b.com","path":"/","status":200,"bytes":0,"duration_ms":5}"#,
        ];
        let dir = write_log(entries);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn log_count_mode_returns_zero() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn log_count_with_zone_filter() {
        let dir = write_log(&[REQ, BLK, Z2]);
        // Count only Zone 2 entries
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                Some(2),
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn stats_single_entry_percentiles() {
        // Single entry: p50/p95/max should all equal the same value.
        let entries = &[
            r#"{"ts":1,"zone":1,"method":"GET","host":"a.com","path":"/","status":200,"bytes":10,"duration_ms":42}"#,
        ];
        let dir = write_log(entries);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_json_returns_zero() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, true), 0);
    }

    #[test]
    fn stats_block_reasons_in_text_output() {
        let entries = &[
            r#"{"ts":1,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#,
            r#"{"ts":2,"zone":2,"method":"POST","host":"pub.com","path":"/","blocked":true,"reason":"method_not_allowed","duration_ms":1}"#,
            r#"{"ts":3,"zone":2,"method":"GET","host":"pub.com","path":"/","blocked":true,"reason":"rate_limited","duration_ms":1}"#,
            r#"{"ts":4,"zone":1,"method":"GET","host":"api.a.com","path":"/admin","blocked":true,"reason":"path_not_allowed","duration_ms":1}"#,
        ];
        let dir = write_log(entries);
        assert_eq!(cmd_stats(dir.path().to_path_buf(), None, false), 0);
    }

    #[test]
    fn stats_since_filters_old_entries() {
        let entries = &[
            r#"{"ts":1000,"zone":1,"method":"GET","host":"old.com","path":"/","status":200,"bytes":10,"duration_ms":5}"#,
            r#"{"ts":9999999999,"zone":2,"method":"GET","host":"new.com","path":"/","status":200,"bytes":20,"duration_ms":10}"#,
        ];
        let dir = write_log(entries);
        // With a threshold that excludes the old entry.
        assert_eq!(cmd_stats(dir.path().to_path_buf(), Some(5000), false), 0);
    }

    #[test]
    fn stats_since_all_filtered_shows_no_entries() {
        let entries = &[
            r#"{"ts":1000,"zone":1,"method":"GET","host":"old.com","path":"/","status":200,"bytes":10,"duration_ms":5}"#,
        ];
        let dir = write_log(entries);
        // Threshold far in the future → all entries filtered out.
        assert_eq!(
            cmd_stats(dir.path().to_path_buf(), Some(9999999999), false),
            0
        );
    }

    #[test]
    fn fmt_status_no_color() {
        assert_eq!(fmt_status(200, false), "200");
        assert_eq!(fmt_status(404, false), "404");
        assert_eq!(fmt_status(500, false), "500");
    }

    #[test]
    fn fmt_status_with_color() {
        let s200 = fmt_status(200, true);
        assert!(s200.contains("200"));
        assert!(s200.contains("\x1b[32m")); // green
        let s500 = fmt_status(500, true);
        assert!(s500.contains("\x1b[31m")); // red
    }

    #[test]
    fn fmt_log_bytes_units() {
        assert_eq!(fmt_log_bytes(0), "0B");
        assert_eq!(fmt_log_bytes(999), "999B");
        assert_eq!(fmt_log_bytes(1500), "1.5KB");
        assert_eq!(fmt_log_bytes(2_500_000), "2.5MB");
    }

    #[test]
    fn fmt_duration_ms_units() {
        assert_eq!(fmt_duration_ms(50, false), "50ms");
        assert_eq!(fmt_duration_ms(1500, false), "1.5s");
    }

    #[test]
    fn fmt_duration_ms_color_thresholds() {
        let fast = fmt_duration_ms(50, true);
        assert!(fast.contains("\x1b[2m")); // dim
        let medium = fmt_duration_ms(300, true);
        assert!(medium.contains("\x1b[33m")); // yellow
        let slow = fmt_duration_ms(2000, true);
        assert!(slow.contains("\x1b[31m")); // red
    }
}
