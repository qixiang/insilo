//! `insilo gate` subcommand — gate management utilities.

use std::{
    io::{IsTerminal, Write},
    path::PathBuf,
    thread,
    time::Duration,
};

use crate::cli::{GateArgs, GateSubcommand};

pub fn gate(args: GateArgs) -> i32 {
    match args.subcommand {
        GateSubcommand::Log { workspace, last, follow } => cmd_log(workspace, last, follow),
    }
}

// ── gate log ──────────────────────────────────────────────────────────────────

fn cmd_log(workspace: PathBuf, last: Option<usize>, follow: bool) -> i32 {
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

    let color = std::io::stdout().is_terminal();

    // ── Read and display existing entries ─────────────────────────────────────

    let content = std::fs::read_to_string(&log_path).unwrap_or_default();
    let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();

    let start = if let Some(n) = last { lines.len().saturating_sub(n) } else { 0 };

    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    for line in &lines[start..] {
        print_entry(&mut out, line, color);
    }
    let _ = out.flush();

    if !follow {
        return 0;
    }

    // ── Follow mode: poll for new bytes appended to the file ─────────────────

    let mut byte_pos = content.len() as u64;
    loop {
        thread::sleep(Duration::from_millis(200));

        let Ok(mut f) = std::fs::File::open(&log_path) else { continue };
        use std::io::{Read, Seek, SeekFrom};

        let Ok(file_len) = f.seek(SeekFrom::End(0)) else { continue };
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
            print_entry(&mut out, line, color);
        }
        let _ = out.flush();
    }
}

// ── Formatting helpers ────────────────────────────────────────────────────────

fn print_entry(out: &mut impl Write, line: &str, color: bool) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else { return };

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
        format!("{}…", &detail_line[..59])
    } else {
        detail_line.to_owned()
    };

    // Pad decision to fixed width before applying color (escape codes skew alignment).
    let decision_upper = decision.to_uppercase();
    let decision_padded = format!("{decision_upper:<8}");

    if color {
        let ts_out = format!("\x1b[2m{ts_str}\x1b[0m");
        let decision_out = if decision == "approved" {
            format!("\x1b[32m{decision_padded}\x1b[0m")
        } else {
            format!("\x1b[31m{decision_padded}\x1b[0m")
        };
        let action_out = format!("{action:<16}");
        let wait_out = format!("\x1b[2m{wait_str:>6}\x1b[0m");
        let _ = writeln!(out, "{ts_out}  {decision_out}  {action_out}  {wait_out}  {detail_display}");
    } else {
        let _ = writeln!(
            out,
            "{ts_str}  {decision_padded}  {action:<16}  {wait_str:>6}  {detail_display}"
        );
    }
}

/// Format a Unix timestamp (seconds since epoch) as "YYYY-MM-DD HH:MM:SS UTC".
///
/// Uses the civil date algorithm from Howard Hinnant's date library
/// (public domain).
fn fmt_unix_secs(ts: u64) -> String {
    let secs_of_day = (ts % 86400) as u32;
    let days = (ts / 86400) as i32;

    // Civil date from days since epoch (Hinnant's algorithm).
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
    fn gate_log_missing_file_returns_nonzero() {
        let tmp = tempfile::tempdir().unwrap();
        let result = cmd_log(tmp.path().to_path_buf(), None, false);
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

        // Redirect output by capturing via cmd_log.
        // We can't easily capture stdout here, so just verify it returns 0.
        let result = cmd_log(tmp.path().to_path_buf(), None, false);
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
        let result = cmd_log(tmp.path().to_path_buf(), Some(3), false);
        assert_eq!(result, 0);
    }
}
