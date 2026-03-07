//! `insilo log` — unified chronological view of proxy + gate logs.

use std::{io::Write, path::PathBuf, thread, time::Duration};

use crate::cli::LogArgs;

pub fn log(args: LogArgs) -> i32 {
    let workspace = crate::config::resolve_workspace(&args.workspace);
    let since_threshold = args
        .since
        .as_deref()
        .and_then(super::gate::parse_since_threshold);
    let filter = LogFilter {
        blocked_only: args.blocked,
        host: args.host,
        action: args.action,
        grep: args.grep,
    };
    if args.timeline {
        return cmd_timeline(workspace, args.source, filter, since_threshold);
    }
    cmd_log(
        workspace,
        args.last,
        args.source,
        filter,
        since_threshold,
        args.follow,
        args.json,
        args.count,
        args.stats,
    )
}

// ── Filter ──────────────────────────────────────────────────────────────────

#[derive(Default)]
struct LogFilter {
    blocked_only: bool,
    host: Option<String>,
    action: Option<String>,
    grep: Option<String>,
}

impl LogFilter {
    fn matches(&self, entry: &MergedEntry) -> bool {
        // Full-text grep: substring match on the raw JSON line.
        if let Some(ref pat) = self.grep {
            if !entry
                .line
                .to_ascii_lowercase()
                .contains(&pat.to_ascii_lowercase())
            {
                return false;
            }
        }

        let val: serde_json::Value = match serde_json::from_str(&entry.line) {
            Ok(v) => v,
            Err(_) => return false,
        };

        if self.blocked_only {
            let is_blocked = match entry.source {
                "proxy" => val["blocked"].as_bool() == Some(true),
                "gate" => val["decision"].as_str() == Some("denied"),
                _ => false,
            };
            if !is_blocked {
                return false;
            }
        }

        if let Some(ref pat) = self.host {
            match entry.source {
                "proxy" => {
                    let host = val["host"].as_str().unwrap_or("");
                    if !host.contains(pat.as_str()) {
                        return false;
                    }
                }
                _ => return false, // --host excludes non-proxy entries
            }
        }

        if let Some(ref pat) = self.action {
            match entry.source {
                "gate" => {
                    let action = val["action"].as_str().unwrap_or("");
                    if !action.contains(pat.as_str()) {
                        return false;
                    }
                }
                _ => return false, // --action excludes non-gate entries
            }
        }

        true
    }
}

// ── Merged entry ─────────────────────────────────────────────────────────────

struct MergedEntry {
    ts: u64,
    source: &'static str,
    line: String,
}

fn read_entries(path: &std::path::Path, source: &'static str) -> Vec<MergedEntry> {
    let content = std::fs::read_to_string(path).unwrap_or_default();
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let val: serde_json::Value = serde_json::from_str(l).ok()?;
            let ts = val["ts"].as_u64().unwrap_or(0);
            Some(MergedEntry {
                ts,
                source,
                line: l.to_string(),
            })
        })
        .collect()
}

// ── cmd_log ──────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn cmd_log(
    workspace: PathBuf,
    last: Option<usize>,
    source_filter: Option<String>,
    filter: LogFilter,
    since_threshold: Option<u64>,
    follow: bool,
    json: bool,
    count: bool,
    stats: bool,
) -> i32 {
    let ws = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone());
    let proxy_path = ws.join("insilo-proxy.jsonl");
    let gate_path = ws.join("insilo-gate.jsonl");

    let include_proxy = source_filter
        .as_deref()
        .is_none_or(|s| s.eq_ignore_ascii_case("proxy"));
    let include_gate = source_filter
        .as_deref()
        .is_none_or(|s| s.eq_ignore_ascii_case("gate"));

    if !proxy_path.exists() && !gate_path.exists() {
        if follow {
            eprintln!(
                "insilo: no log files found in {} — waiting for first entry…",
                ws.display()
            );
        } else {
            eprintln!("insilo: no log files found in {}", ws.display());
            return 1;
        }
    }

    let color = !json && super::color::use_color(&std::io::stdout());

    // ── Read and merge ───────────────────────────────────────────────────────
    let mut entries: Vec<MergedEntry> = Vec::new();
    if include_proxy && proxy_path.exists() {
        entries.extend(read_entries(&proxy_path, "proxy"));
    }
    if include_gate && gate_path.exists() {
        entries.extend(read_entries(&gate_path, "gate"));
    }
    entries.sort_by_key(|e| e.ts);

    // Apply --since filter.
    if let Some(threshold) = since_threshold {
        entries.retain(|e| e.ts >= threshold);
    }

    // Apply entry-level filters (--blocked, --host, --action, --grep).
    entries.retain(|e| filter.matches(e));

    // Apply --last.
    let start = if let Some(n) = last {
        entries.len().saturating_sub(n)
    } else {
        0
    };

    // ── Stats mode ────────────────────────────────────────────────────────
    if stats {
        print_unified_stats(&entries[start..], json);
        return 0;
    }

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut matched: usize = 0;
    for entry in &entries[start..] {
        if count {
            matched += 1;
        } else if json {
            // Inject source field into the JSON line.
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&entry.line) {
                val["_source"] = serde_json::Value::String(entry.source.to_string());
                let _ = writeln!(out, "{}", serde_json::to_string(&val).unwrap());
            } else {
                let _ = writeln!(out, "{}", entry.line);
            }
        } else {
            print_merged_entry(&mut out, entry, color);
        }
    }
    if count {
        let _ = writeln!(out, "{matched}");
    }
    let _ = out.flush();

    if !follow || count || stats {
        return 0;
    }

    // ── Follow mode ──────────────────────────────────────────────────────────
    let mut proxy_pos = if include_proxy {
        std::fs::read_to_string(&proxy_path)
            .map(|c| c.len() as u64)
            .unwrap_or(0)
    } else {
        0
    };
    let mut gate_pos = if include_gate {
        std::fs::read_to_string(&gate_path)
            .map(|c| c.len() as u64)
            .unwrap_or(0)
    } else {
        0
    };

    loop {
        thread::sleep(Duration::from_millis(200));

        let mut new_entries: Vec<MergedEntry> = Vec::new();
        if include_proxy {
            read_new_bytes(&proxy_path, &mut proxy_pos, "proxy", &mut new_entries);
        }
        if include_gate {
            read_new_bytes(&gate_path, &mut gate_pos, "gate", &mut new_entries);
        }
        if new_entries.is_empty() {
            continue;
        }
        new_entries.sort_by_key(|e| e.ts);

        let stdout = std::io::stdout();
        let mut out = std::io::BufWriter::new(stdout.lock());
        for entry in &new_entries {
            if let Some(threshold) = since_threshold {
                if entry.ts < threshold {
                    continue;
                }
            }
            if !filter.matches(entry) {
                continue;
            }
            if json {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&entry.line) {
                    val["_source"] = serde_json::Value::String(entry.source.to_string());
                    let _ = writeln!(out, "{}", serde_json::to_string(&val).unwrap());
                } else {
                    let _ = writeln!(out, "{}", entry.line);
                }
            } else {
                print_merged_entry(&mut out, entry, color);
            }
        }
        let _ = out.flush();
    }
}

fn read_new_bytes(
    path: &std::path::Path,
    byte_pos: &mut u64,
    source: &'static str,
    out: &mut Vec<MergedEntry>,
) {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else {
        return;
    };
    let Ok(file_len) = f.seek(SeekFrom::End(0)) else {
        return;
    };
    if file_len <= *byte_pos {
        return;
    }
    f.seek(SeekFrom::Start(*byte_pos)).ok();
    let mut buf = String::new();
    f.read_to_string(&mut buf).ok();
    *byte_pos = file_len;

    for line in buf.lines().filter(|l| !l.trim().is_empty()) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            let ts = val["ts"].as_u64().unwrap_or(0);
            out.push(MergedEntry {
                ts,
                source,
                line: line.to_string(),
            });
        }
    }
}

// ── Formatting ───────────────────────────────────────────────────────────────

fn print_merged_entry(out: &mut impl Write, entry: &MergedEntry, color: bool) {
    let ts_str = fmt_unix_secs(entry.ts);

    let (src_label, dim, rst) = if color {
        let label = match entry.source {
            "proxy" => "\x1b[36m[proxy]\x1b[0m",
            "gate" => "\x1b[33m[gate]\x1b[0m ",
            _ => "[???]  ",
        };
        (label, "\x1b[2m", "\x1b[0m")
    } else {
        let label = match entry.source {
            "proxy" => "[proxy]",
            "gate" => "[gate] ",
            _ => "[???]  ",
        };
        (label, "", "")
    };

    let Ok(val) = serde_json::from_str::<serde_json::Value>(&entry.line) else {
        let _ = writeln!(out, "{dim}{ts_str}{rst} {src_label} {}", entry.line);
        return;
    };

    match entry.source {
        "proxy" => {
            let method = val["method"].as_str().unwrap_or("?");
            let host = val["host"].as_str().unwrap_or("?");
            let path = val["path"].as_str().unwrap_or("");
            let zone = val["zone"].as_u64().unwrap_or(0);
            let blocked = val["blocked"].as_bool() == Some(true);
            let zone_str = if color {
                match zone {
                    1 => "\x1b[32mZ1\x1b[0m",
                    2 => "\x1b[36mZ2\x1b[0m",
                    _ => "\x1b[31mZ3\x1b[0m",
                }
            } else {
                match zone {
                    1 => "Z1",
                    2 => "Z2",
                    _ => "Z3",
                }
            };
            if blocked {
                let reason = val["reason"].as_str().unwrap_or("blocked");
                let reason_str = if color {
                    format!("\x1b[31m{reason}\x1b[0m")
                } else {
                    reason.to_string()
                };
                let _ = writeln!(
                    out,
                    "{dim}{ts_str}{rst} {src_label} {zone_str} {method} {host}{path}  → {reason_str}"
                );
            } else {
                let status = val["status"].as_u64().unwrap_or(0);
                let dur = val["duration_ms"].as_u64().unwrap_or(0);
                let status_str = if color {
                    match status {
                        200..=299 => format!("\x1b[32m{status}\x1b[0m"),
                        300..=399 => format!("\x1b[36m{status}\x1b[0m"),
                        400..=499 => format!("\x1b[33m{status}\x1b[0m"),
                        500..=599 => format!("\x1b[31m{status}\x1b[0m"),
                        _ => status.to_string(),
                    }
                } else {
                    status.to_string()
                };
                let dur_str = if dur >= 1000 {
                    format!("{:.1}s", dur as f64 / 1000.0)
                } else {
                    format!("{dur}ms")
                };
                let _ = writeln!(
                    out,
                    "{dim}{ts_str}{rst} {src_label} {zone_str} {method} {host}{path}  → {status_str} {dim}({dur_str}){rst}"
                );
            }
        }
        "gate" => {
            let action = val["action"].as_str().unwrap_or("?");
            let details = val["details"].as_str().unwrap_or("");
            let decision = val["decision"].as_str().unwrap_or("?");
            let detail_short = if details.len() > 50 {
                format!("{}…", &details[..49])
            } else {
                details.to_string()
            };
            // Determine the decision label (same logic as gate log).
            let is_auto = val["auto"].as_bool() == Some(true);
            let is_auto_deny = val["auto_deny"].as_bool() == Some(true);
            let is_rate_limited = val["rate_limited"].as_bool() == Some(true);
            let is_tui_exited = val["tui_exited"].as_bool() == Some(true);
            let is_not_allowed = val["not_allowed"].as_bool() == Some(true);
            let label = if is_auto {
                "auto"
            } else if is_auto_deny {
                "auto-deny"
            } else if is_rate_limited {
                "rate-lim"
            } else if is_tui_exited {
                "tui-exit"
            } else if is_not_allowed {
                "no-allow"
            } else {
                decision
            };
            let decision_display = if color {
                if decision == "approved" || is_auto {
                    format!("\x1b[32m{label}\x1b[0m")
                } else if is_auto_deny {
                    format!("\x1b[33m{label}\x1b[0m")
                } else if is_not_allowed {
                    format!("\x1b[1;31m{label}\x1b[0m")
                } else {
                    format!("\x1b[31m{label}\x1b[0m")
                }
            } else {
                label.to_string()
            };
            let _ = writeln!(
                out,
                "{dim}{ts_str}{rst} {src_label} {action} {dim}{detail_short}{rst}  → {decision_display}"
            );
        }
        _ => {
            let _ = writeln!(out, "{dim}{ts_str}{rst} {src_label} {}", entry.line);
        }
    }
}

// ── Unified stats ────────────────────────────────────────────────────────────

fn print_unified_stats(entries: &[MergedEntry], json_mode: bool) {
    use std::collections::HashMap;

    let mut proxy_total: usize = 0;
    let mut proxy_blocked: usize = 0;
    let mut proxy_bytes: u64 = 0;
    let mut gate_total: usize = 0;
    let mut gate_approved: usize = 0;
    let mut gate_denied: usize = 0;
    let mut zone_counts: HashMap<u64, usize> = HashMap::new();
    let mut top_hosts: HashMap<String, usize> = HashMap::new();
    let mut top_actions: HashMap<String, usize> = HashMap::new();
    let mut action_approved: HashMap<String, usize> = HashMap::new();
    let mut reason_counts: HashMap<String, usize> = HashMap::new();
    let mut first_ts: u64 = u64::MAX;
    let mut last_ts: u64 = 0;

    for entry in entries {
        if entry.ts > 0 {
            first_ts = first_ts.min(entry.ts);
            last_ts = last_ts.max(entry.ts);
        }

        let val: serde_json::Value = match serde_json::from_str(&entry.line) {
            Ok(v) => v,
            Err(_) => continue,
        };

        match entry.source {
            "proxy" => {
                proxy_total += 1;
                let zone = val["zone"].as_u64().unwrap_or(0);
                *zone_counts.entry(zone).or_default() += 1;
                let host = val["host"].as_str().unwrap_or("?").to_string();
                *top_hosts.entry(host).or_default() += 1;
                proxy_bytes += val["bytes"].as_u64().unwrap_or(0);
                if val["blocked"].as_bool() == Some(true) {
                    proxy_blocked += 1;
                    let reason = val["reason"].as_str().unwrap_or("unknown").to_string();
                    *reason_counts.entry(reason).or_default() += 1;
                }
            }
            "gate" => {
                gate_total += 1;
                let action = val["action"].as_str().unwrap_or("?").to_string();
                *top_actions.entry(action.clone()).or_default() += 1;
                match val["decision"].as_str() {
                    Some("approved") => {
                        gate_approved += 1;
                        *action_approved.entry(action).or_default() += 1;
                    }
                    Some("denied") => gate_denied += 1,
                    _ => {}
                }
            }
            _ => {}
        }
    }

    let duration_secs = if first_ts < u64::MAX {
        last_ts.saturating_sub(first_ts)
    } else {
        0
    };

    if json_mode {
        let mut zone_map = serde_json::Map::new();
        for (z, c) in &zone_counts {
            zone_map.insert(
                format!("zone{z}"),
                serde_json::Value::Number((*c as u64).into()),
            );
        }
        let mut host_vec: Vec<(&String, &usize)> = top_hosts.iter().collect();
        host_vec.sort_by(|a, b| b.1.cmp(a.1));
        let top_h: Vec<serde_json::Value> = host_vec
            .iter()
            .take(10)
            .map(|(h, c)| serde_json::json!({"host": h, "count": c}))
            .collect();
        let mut action_vec: Vec<(&String, &usize)> = top_actions.iter().collect();
        action_vec.sort_by(|a, b| b.1.cmp(a.1));
        let top_a: Vec<serde_json::Value> = action_vec.iter().take(10).map(|(a, c)| {
            let approved = action_approved.get(*a).copied().unwrap_or(0);
            let rate = if **c > 0 { approved as f64 * 100.0 / **c as f64 } else { 0.0 };
            serde_json::json!({"action": a, "count": c, "approved": approved, "approval_rate": format!("{rate:.0}%")})
        }).collect();

        let out = serde_json::json!({
            "total_entries": entries.len(),
            "duration_secs": duration_secs,
            "first_ts": if first_ts < u64::MAX { first_ts } else { 0 },
            "last_ts": last_ts,
            "proxy": {
                "total": proxy_total,
                "blocked": proxy_blocked,
                "bytes": proxy_bytes,
                "zones": zone_map,
                "top_hosts": top_h,
                "block_reasons": reason_counts,
            },
            "gate": {
                "total": gate_total,
                "approved": gate_approved,
                "denied": gate_denied,
                "top_actions": top_a,
            },
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }

    // Text output
    println!("Total entries: {}", entries.len());
    if duration_secs > 0 {
        println!("Duration:      {}", fmt_duration(duration_secs));
    }
    println!();

    if proxy_total > 0 {
        println!(
            "Proxy: {} requests ({} blocked, {})",
            proxy_total,
            proxy_blocked,
            fmt_bytes(proxy_bytes)
        );
        let mut zones: Vec<(u64, usize)> = zone_counts.into_iter().collect();
        zones.sort_by_key(|(z, _)| *z);
        let zone_parts: Vec<String> = zones.iter().map(|(z, c)| format!("Z{z}:{c}")).collect();
        println!("  zones: {}", zone_parts.join("  "));

        if proxy_blocked > 0 {
            let mut reasons: Vec<(String, usize)> = reason_counts.into_iter().collect();
            reasons.sort_by(|a, b| b.1.cmp(&a.1));
            let reason_parts: Vec<String> =
                reasons.iter().map(|(r, c)| format!("{r}:{c}")).collect();
            println!("  reasons: {}", reason_parts.join(" · "));
        }

        let mut hosts: Vec<(String, usize)> = top_hosts.into_iter().collect();
        hosts.sort_by(|a, b| b.1.cmp(&a.1));
        println!("  top hosts:");
        for (host, count) in hosts.iter().take(5) {
            println!("    {count:>4}  {host}");
        }
    }

    if gate_total > 0 {
        if proxy_total > 0 {
            println!();
        }
        println!(
            "Gate: {} calls ({} approved, {} denied)",
            gate_total, gate_approved, gate_denied
        );

        let mut actions: Vec<(String, usize)> = top_actions.into_iter().collect();
        actions.sort_by(|a, b| b.1.cmp(&a.1));
        println!("  top actions:");
        for (action, count) in actions.iter().take(5) {
            let approved = action_approved.get(action).copied().unwrap_or(0);
            let rate = if *count > 0 {
                approved as f64 * 100.0 / *count as f64
            } else {
                0.0
            };
            println!("    {count:>4}  {action}  ({rate:.0}% approved)");
        }
    }

    if proxy_total == 0 && gate_total == 0 {
        println!("No entries.");
    }
}

// ── Timeline ─────────────────────────────────────────────────────────────────

fn cmd_timeline(
    workspace: PathBuf,
    source_filter: Option<String>,
    filter: LogFilter,
    since_threshold: Option<u64>,
) -> i32 {
    use std::collections::BTreeMap;

    let ws = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone());
    let proxy_path = ws.join("insilo-proxy.jsonl");
    let gate_path = ws.join("insilo-gate.jsonl");

    let include_proxy = source_filter
        .as_deref()
        .is_none_or(|s| s.eq_ignore_ascii_case("proxy"));
    let include_gate = source_filter
        .as_deref()
        .is_none_or(|s| s.eq_ignore_ascii_case("gate"));

    if !proxy_path.exists() && !gate_path.exists() {
        eprintln!("insilo: no log files found in {}", ws.display());
        return 1;
    }

    let mut entries: Vec<MergedEntry> = Vec::new();
    if include_proxy && proxy_path.exists() {
        entries.extend(read_entries(&proxy_path, "proxy"));
    }
    if include_gate && gate_path.exists() {
        entries.extend(read_entries(&gate_path, "gate"));
    }

    if let Some(threshold) = since_threshold {
        entries.retain(|e| e.ts >= threshold);
    }
    entries.retain(|e| filter.matches(e));

    if entries.is_empty() {
        println!("No matching entries.");
        return 0;
    }

    // Bucket by minute.
    let mut buckets: BTreeMap<u64, (usize, usize)> = BTreeMap::new(); // (proxy, gate)
    for entry in &entries {
        let minute = entry.ts / 60;
        let counts = buckets.entry(minute).or_default();
        match entry.source {
            "proxy" => counts.0 += 1,
            "gate" => counts.1 += 1,
            _ => {}
        }
    }

    let max_count = buckets.values().map(|(p, g)| p + g).max().unwrap_or(1);
    let bar_width: usize = 50;
    let color = super::color::use_color(&std::io::stdout());
    let (cyn, ylw, dim, rst) = if color {
        ("\x1b[36m", "\x1b[33m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };

    for (&minute, &(proxy, gate)) in &buckets {
        let ts = minute * 60;
        let ts_str = fmt_unix_secs(ts);
        let total = proxy + gate;
        let bar_len = if max_count > 0 {
            (total as f64 / max_count as f64 * bar_width as f64).ceil() as usize
        } else {
            0
        };

        // Split the bar between proxy and gate portions.
        let proxy_bar = if total > 0 {
            (proxy as f64 / total as f64 * bar_len as f64).round() as usize
        } else {
            0
        };
        let gate_bar = bar_len.saturating_sub(proxy_bar);

        let proxy_str: String = "█".repeat(proxy_bar);
        let gate_str: String = "▒".repeat(gate_bar);

        print!("{dim}{ts_str}{rst}  ");
        if !proxy_str.is_empty() {
            print!("{cyn}{proxy_str}{rst}");
        }
        if !gate_str.is_empty() {
            print!("{ylw}{gate_str}{rst}");
        }
        println!("  {dim}{total}{rst}");
    }

    // Legend
    println!();
    println!("{dim}Legend: {cyn}█{rst}{dim} proxy  {ylw}▒{rst}{dim} gate{rst}");

    0
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GB", n as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn fmt_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn fmt_unix_secs(ts: u64) -> String {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let dt = UNIX_EPOCH + Duration::from_secs(ts);
    // Format as local time HH:MM:SS.
    let elapsed = dt.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let secs_in_day = elapsed % 86400;
    // Approximate local offset: use chrono-free approach (just UTC for now).
    let h = secs_in_day / 3600;
    let m = (secs_in_day % 3600) / 60;
    let s = secs_in_day % 60;

    // Include date if not today.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let today_day = now / 86400;
    let entry_day = elapsed / 86400;
    if today_day == entry_day {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        // Days since epoch → simple YYYY-MM-DD approximation not worth adding chrono for.
        // Just show days-ago.
        let days_ago = today_day.saturating_sub(entry_day);
        format!("-{days_ago}d {h:02}:{m:02}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_logs(proxy_lines: &[&str], gate_lines: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        if !proxy_lines.is_empty() {
            let content: String = proxy_lines.iter().map(|l| format!("{l}\n")).collect();
            std::fs::write(dir.path().join("insilo-proxy.jsonl"), content).unwrap();
        }
        if !gate_lines.is_empty() {
            let content: String = gate_lines.iter().map(|l| format!("{l}\n")).collect();
            std::fs::write(dir.path().join("insilo-gate.jsonl"), content).unwrap();
        }
        dir
    }

    const PROXY1: &str = r#"{"ts":1000,"zone":1,"method":"GET","host":"api.anthropic.com","path":"/v1","status":200,"bytes":100,"duration_ms":50}"#;
    const PROXY2: &str = r#"{"ts":3000,"zone":2,"method":"GET","host":"pypi.org","path":"/","status":200,"bytes":200,"duration_ms":30}"#;
    const GATE1: &str =
        r#"{"ts":2000,"action":"bash","details":"ls /tmp","decision":"approved","wait_ms":100}"#;
    const GATE2: &str = r#"{"ts":4000,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":500}"#;

    #[test]
    fn merged_log_returns_zero() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_no_files_returns_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        assert_ne!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_json_mode() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                true,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_count_mode() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                true,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_source_filter_proxy() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                Some("proxy".to_string()),
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_source_filter_gate() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                Some("gate".to_string()),
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_last_n() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                Some(2),
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_since_filters() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        // Threshold at 2500: only PROXY2 (ts=3000) and GATE2 (ts=4000) pass.
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                Some(2500),
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_proxy_only_file() {
        let dir = write_logs(&[PROXY1], &[]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_gate_only_file() {
        let dir = write_logs(&[], &[GATE1]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_blocked_filter() {
        let proxy_blk = r#"{"ts":1500,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#;
        let gate_denied = r#"{"ts":2500,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":100}"#;
        let dir = write_logs(&[PROXY1, proxy_blk, PROXY2], &[GATE1, gate_denied, GATE2]);
        // blocked_only=true should not crash and should return 0
        let filter = LogFilter {
            blocked_only: true,
            host: None,
            action: None,
            grep: None,
        };
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                filter,
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_host_filter() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1]);
        let filter = LogFilter {
            blocked_only: false,
            host: Some("anthropic".into()),
            action: None,
            grep: None,
        };
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                filter,
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_action_filter() {
        let dir = write_logs(&[PROXY1], &[GATE1, GATE2]);
        let filter = LogFilter {
            blocked_only: false,
            host: None,
            action: Some("bash".into()),
            grep: None,
        };
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                filter,
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_grep_filter() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        let filter = LogFilter {
            blocked_only: false,
            host: None,
            action: None,
            grep: Some("anthropic".into()),
        };
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                filter,
                None,
                false,
                false,
                false,
                false
            ),
            0
        );
    }

    #[test]
    fn merged_log_stats_mode() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn merged_log_stats_json_mode() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                true,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn merged_log_stats_proxy_only() {
        let dir = write_logs(&[PROXY1, PROXY2], &[]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn merged_log_stats_gate_only() {
        let dir = write_logs(&[], &[GATE1, GATE2]);
        assert_eq!(
            cmd_log(
                dir.path().to_path_buf(),
                None,
                None,
                LogFilter::default(),
                None,
                false,
                false,
                false,
                true
            ),
            0
        );
    }

    #[test]
    fn timeline_returns_zero() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(
            cmd_timeline(dir.path().to_path_buf(), None, LogFilter::default(), None),
            0
        );
    }

    #[test]
    fn timeline_no_entries_returns_zero() {
        let dir = write_logs(&[], &[]);
        // No log files → returns 1
        assert_ne!(
            cmd_timeline(dir.path().to_path_buf(), None, LogFilter::default(), None),
            0
        );
    }

    #[test]
    fn timeline_proxy_only() {
        let dir = write_logs(&[PROXY1, PROXY2], &[]);
        assert_eq!(
            cmd_timeline(dir.path().to_path_buf(), None, LogFilter::default(), None),
            0
        );
    }

    #[test]
    fn fmt_unix_secs_nonzero() {
        let s = fmt_unix_secs(1704067200); // 2024-01-01 00:00:00 UTC
        assert!(!s.is_empty());
    }
}
