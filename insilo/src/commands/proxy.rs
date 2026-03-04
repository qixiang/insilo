//! `insilo proxy` subcommand — proxy access log management.

use std::path::PathBuf;

use crate::cli::{ProxyArgs, ProxySubcommand};

pub fn proxy(args: ProxyArgs) -> i32 {
    match args.subcommand {
        ProxySubcommand::Log { workspace, last, zone, blocked } => {
            cmd_log(workspace, last, zone, blocked)
        }
    }
}

// ── proxy log ─────────────────────────────────────────────────────────────────

fn cmd_log(workspace: PathBuf, last: Option<usize>, zone_filter: Option<u8>, blocked_only: bool) -> i32 {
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

    let mut entries: Vec<serde_json::Value> = content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();

    if let Some(z) = zone_filter {
        entries.retain(|e| e["zone"].as_u64() == Some(u64::from(z)));
    }
    if blocked_only {
        entries.retain(|e| e["blocked"].as_bool() == Some(true));
    }
    if let Some(n) = last {
        let skip = entries.len().saturating_sub(n);
        entries = entries.into_iter().skip(skip).collect();
    }

    let color = std::io::IsTerminal::is_terminal(&std::io::stdout());
    for entry in &entries {
        print_entry(entry, color);
    }
    0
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
            1 => "\x1b[32m",   // green
            2 => "\x1b[36m",   // cyan
            _ => "\x1b[31m",   // red
        };
        (c, "\x1b[0m")
    } else {
        ("", "")
    };
    let zone_tag = format!("{zone_open}[Z{zone}]{zone_close}");

    if blocked {
        let label = if color { "\x1b[31mBLOCKED\x1b[0m" } else { "BLOCKED" };
        println!("{ts_str}  {zone_tag}  {method:<6}  {host}  {path}  {label}  {duration_ms}ms");
    } else {
        let status = entry["status"].as_u64().unwrap_or(0);
        let bytes = entry["bytes"].as_u64().unwrap_or(0);
        println!("{ts_str}  {zone_tag}  {method:<6}  {host}  {path}  {status}  {bytes}B  {duration_ms}ms");
    }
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
    use std::io::Write as _;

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
    const BLK: &str = r#"{"ts":1709251201,"zone":3,"method":"GET","host":"10.0.0.1","path":"/","blocked":true,"duration_ms":1}"#;
    const Z2: &str  = r#"{"ts":1709251202,"zone":2,"method":"GET","host":"example.com","path":"/","status":200,"bytes":1024,"duration_ms":88}"#;

    #[test]
    fn log_missing_file_returns_nonzero() {
        let dir = tempfile::tempdir().unwrap();
        assert_ne!(cmd_log(dir.path().to_path_buf(), None, None, false), 0);
    }

    #[test]
    fn log_prints_all_entries() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, false), 0);
    }

    #[test]
    fn log_filter_zone() {
        let dir = write_log(&[REQ, BLK, Z2]);
        // Just confirm it returns 0; output is to stdout (not captured in unit tests).
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, Some(1), false), 0);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, Some(3), false), 0);
    }

    #[test]
    fn log_filter_blocked() {
        let dir = write_log(&[REQ, BLK]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), None, None, true), 0);
    }

    #[test]
    fn log_last_n() {
        let dir = write_log(&[REQ, BLK, Z2]);
        assert_eq!(cmd_log(dir.path().to_path_buf(), Some(1), None, false), 0);
    }

    #[test]
    fn fmt_unix_secs_known_date() {
        // 2024-03-01 00:00:00 UTC = 1709251200
        assert_eq!(fmt_unix_secs(1709251200), "2024-03-01 00:00:00 UTC");
    }
}
