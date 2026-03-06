//! `insilo log` — unified chronological view of proxy + gate logs.

use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    thread,
    time::Duration,
};

use crate::cli::LogArgs;

pub fn log(args: LogArgs) -> i32 {
    let since_threshold = args
        .since
        .as_deref()
        .and_then(|s| super::gate::parse_since_threshold(s));
    let filter = LogFilter {
        blocked_only: args.blocked,
        host: args.host,
        action: args.action,
        grep: args.grep,
    };
    cmd_log(
        args.workspace,
        args.last,
        args.source,
        filter,
        since_threshold,
        args.follow,
        args.json,
        args.count,
    )
}

// ── Filter ──────────────────────────────────────────────────────────────────

struct LogFilter {
    blocked_only: bool,
    host: Option<String>,
    action: Option<String>,
    grep: Option<String>,
}

impl LogFilter {
    fn none() -> Self {
        Self { blocked_only: false, host: None, action: None, grep: None }
    }

    fn matches(&self, entry: &MergedEntry) -> bool {
        // Full-text grep: substring match on the raw JSON line.
        if let Some(ref pat) = self.grep {
            if !entry.line.to_ascii_lowercase().contains(&pat.to_ascii_lowercase()) {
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
            if !is_blocked { return false; }
        }

        if let Some(ref pat) = self.host {
            match entry.source {
                "proxy" => {
                    let host = val["host"].as_str().unwrap_or("");
                    if !host.contains(pat.as_str()) { return false; }
                }
                _ => return false, // --host excludes non-proxy entries
            }
        }

        if let Some(ref pat) = self.action {
            match entry.source {
                "gate" => {
                    let action = val["action"].as_str().unwrap_or("");
                    if !action.contains(pat.as_str()) { return false; }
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

fn cmd_log(
    workspace: PathBuf,
    last: Option<usize>,
    source_filter: Option<String>,
    filter: LogFilter,
    since_threshold: Option<u64>,
    follow: bool,
    json: bool,
    count: bool,
) -> i32 {
    let ws = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone());
    let proxy_path = ws.join("insilo-proxy.jsonl");
    let gate_path = ws.join("insilo-gate.jsonl");

    let include_proxy = source_filter
        .as_deref()
        .map_or(true, |s| s.eq_ignore_ascii_case("proxy"));
    let include_gate = source_filter
        .as_deref()
        .map_or(true, |s| s.eq_ignore_ascii_case("gate"));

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

    let color = !json && std::io::stdout().is_terminal();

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

    if !follow || count {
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
            if !filter.matches(entry) { continue; }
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
            if blocked {
                let reason = val["reason"].as_str().unwrap_or("blocked");
                let _ = writeln!(
                    out,
                    "{dim}{ts_str}{rst} {src_label} Z{zone} {method} {host}{path}  {dim}→ {reason}{rst}"
                );
            } else {
                let status = val["status"].as_u64().unwrap_or(0);
                let dur = val["duration_ms"].as_u64().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "{dim}{ts_str}{rst} {src_label} Z{zone} {method} {host}{path}  {dim}→ {status} ({dur}ms){rst}"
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
            let decision_display = if color {
                match decision {
                    "approved" => "\x1b[32mapproved\x1b[0m",
                    "denied" => "\x1b[31mdenied\x1b[0m",
                    _ => decision,
                }
            } else {
                decision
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

fn fmt_unix_secs(ts: u64) -> String {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let dt = UNIX_EPOCH + Duration::from_secs(ts);
    // Format as local time HH:MM:SS.
    let elapsed = dt
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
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
    const GATE1: &str = r#"{"ts":2000,"action":"bash","details":"ls /tmp","decision":"approved","wait_ms":100}"#;
    const GATE2: &str = r#"{"ts":4000,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":500}"#;

    #[test]
    fn merged_log_returns_zero() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, false, false), 0);
    }

    #[test]
    fn merged_log_no_files_returns_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        assert_ne!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, false, false), 0);
    }

    #[test]
    fn merged_log_json_mode() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, true, false), 0);
    }

    #[test]
    fn merged_log_count_mode() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, false, true), 0);
    }

    #[test]
    fn merged_log_source_filter_proxy() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(
            cmd_log(dir.path().to_path_buf(), None, Some("proxy".to_string()), LogFilter::none(), None, false, false, false),
            0
        );
    }

    #[test]
    fn merged_log_source_filter_gate() {
        let dir = write_logs(&[PROXY1], &[GATE1]);
        assert_eq!(
            cmd_log(dir.path().to_path_buf(), None, Some("gate".to_string()), LogFilter::none(), None, false, false, false),
            0
        );
    }

    #[test]
    fn merged_log_last_n() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), Some(2), None, LogFilter::none(), None, false, false, false), 0);
    }

    #[test]
    fn merged_log_since_filters() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        // Threshold at 2500: only PROXY2 (ts=3000) and GATE2 (ts=4000) pass.
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), Some(2500), false, false, false), 0);
    }

    #[test]
    fn merged_log_proxy_only_file() {
        let dir = write_logs(&[PROXY1], &[]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, false, false), 0);
    }

    #[test]
    fn merged_log_gate_only_file() {
        let dir = write_logs(&[], &[GATE1]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, LogFilter::none(), None, false, false, false), 0);
    }

    #[test]
    fn merged_log_blocked_filter() {
        let proxy_blk = r#"{"ts":1500,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"reason":"zone3_blocked","duration_ms":1}"#;
        let gate_denied = r#"{"ts":2500,"action":"file_delete","details":"/etc/passwd","decision":"denied","wait_ms":100}"#;
        let dir = write_logs(
            &[PROXY1, proxy_blk, PROXY2],
            &[GATE1, gate_denied, GATE2],
        );
        // blocked_only=true should not crash and should return 0
        let filter = LogFilter { blocked_only: true, host: None, action: None, grep: None };
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, filter, None, false, false, false), 0);
    }

    #[test]
    fn merged_log_host_filter() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1]);
        let filter = LogFilter { blocked_only: false, host: Some("anthropic".into()), action: None, grep: None };
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, filter, None, false, false, false), 0);
    }

    #[test]
    fn merged_log_action_filter() {
        let dir = write_logs(&[PROXY1], &[GATE1, GATE2]);
        let filter = LogFilter { blocked_only: false, host: None, action: Some("bash".into()), grep: None };
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, filter, None, false, false, false), 0);
    }

    #[test]
    fn merged_log_grep_filter() {
        let dir = write_logs(&[PROXY1, PROXY2], &[GATE1, GATE2]);
        let filter = LogFilter { blocked_only: false, host: None, action: None, grep: Some("anthropic".into()) };
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, filter, None, false, false, false), 0);
    }

    #[test]
    fn fmt_unix_secs_nonzero() {
        let s = fmt_unix_secs(1704067200); // 2024-01-01 00:00:00 UTC
        assert!(!s.is_empty());
    }
}
