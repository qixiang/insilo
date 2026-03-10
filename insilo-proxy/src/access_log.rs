//! Proxy access log — writes one JSONL entry per HTTP request to a file.
//!
//! Entry fields:
//!   ts          — Unix timestamp (seconds)
//!   zone        — 1, 2, or 3
//!   method      — HTTP method ("GET", "POST", …)
//!   host        — bare hostname (SNI or Host header)
//!   path        — path + query string
//!   status      — HTTP response status code (absent if blocked before upstream)
//!   bytes       — response body size in bytes (absent if blocked)
//!   duration_ms — elapsed time from request arrival to last byte sent
//!   blocked     — true when the request was rejected by zone policy (no upstream)

use std::{
    fs,
    io::Write as _,
    path::Path,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::{json, Value};

use crate::zone::Zone;

/// Append-mode access log file, cheaply cloneable (inner `Arc`).
#[derive(Clone)]
pub struct AccessLog {
    file: Arc<Mutex<fs::File>>,
    /// PID of the `insilo run` process that owns this log.
    pid: u32,
}

impl AccessLog {
    /// Open (or create) the access log at `path` in append mode.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Self {
            file: Arc::new(Mutex::new(file)),
            pid: std::process::id(),
        })
    }

    /// Write one JSONL entry to the log.
    pub fn write(&self, entry: &Value) {
        if let Ok(line) = serde_json::to_string(entry) {
            if let Ok(mut f) = self.file.lock() {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    /// Convenience: log a completed (non-blocked) request.
    #[allow(clippy::too_many_arguments)]
    pub fn write_request(
        &self,
        zone: Zone,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
        bytes: usize,
        started: Instant,
    ) {
        self.write(&json!({
            "ts": now_ts(),
            "pid": self.pid,
            "zone": zone_num(zone),
            "method": method,
            "host": host,
            "path": path,
            "status": status,
            "bytes": bytes,
            "duration_ms": elapsed_ms(started),
        }));
    }

    /// Convenience: log a request blocked by zone policy (no upstream contact).
    pub fn write_blocked(
        &self,
        zone: Zone,
        method: &str,
        host: &str,
        path: &str,
        reason: &str,
        started: Instant,
    ) {
        self.write(&json!({
            "ts": now_ts(),
            "pid": self.pid,
            "zone": zone_num(zone),
            "method": method,
            "host": host,
            "path": path,
            "blocked": true,
            "reason": reason,
            "duration_ms": elapsed_ms(started),
        }));
    }
}

fn zone_num(zone: Zone) -> u8 {
    match zone {
        Zone::Zone1 => 1,
        Zone::Zone2 => 2,
        Zone::Zone3 => 3,
    }
}

pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_request_produces_valid_jsonl() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let log = AccessLog::open(tmp.path()).unwrap();
        log.write_request(
            Zone::Zone1,
            "GET",
            "api.example.com",
            "/v1/chat",
            200,
            1234,
            Instant::now(),
        );
        let content = std::fs::read_to_string(tmp.path()).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["zone"], 1);
        assert_eq!(entry["method"], "GET");
        assert_eq!(entry["host"], "api.example.com");
        assert_eq!(entry["path"], "/v1/chat");
        assert_eq!(entry["status"], 200);
        assert_eq!(entry["bytes"], 1234);
        assert!(entry["ts"].as_u64().unwrap() > 0);
        assert!(entry["duration_ms"].is_number());
        assert!(entry["blocked"].is_null());
    }

    #[test]
    fn write_blocked_sets_blocked_true() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let log = AccessLog::open(tmp.path()).unwrap();
        log.write_blocked(
            Zone::Zone3,
            "GET",
            "169.254.169.254",
            "/latest/meta-data",
            "zone3_blocked",
            Instant::now(),
        );
        let content = std::fs::read_to_string(tmp.path()).unwrap();
        let entry: Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(entry["zone"], 3);
        assert_eq!(entry["blocked"], true);
        assert_eq!(entry["reason"], "zone3_blocked");
        assert!(entry["status"].is_null());
        assert!(entry["bytes"].is_null());
    }

    #[test]
    fn multiple_entries_are_separate_lines() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let log = AccessLog::open(tmp.path()).unwrap();
        log.write_request(Zone::Zone2, "GET", "a.com", "/", 200, 10, Instant::now());
        log.write_blocked(
            Zone::Zone3,
            "GET",
            "10.0.0.1",
            "/",
            "zone3_blocked",
            Instant::now(),
        );
        let content = std::fs::read_to_string(tmp.path()).unwrap();
        let lines: Vec<&str> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(lines.len(), 2);
        serde_json::from_str::<Value>(lines[0]).unwrap();
        serde_json::from_str::<Value>(lines[1]).unwrap();
    }

    #[test]
    fn log_is_cloneable_and_both_write() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let log = AccessLog::open(tmp.path()).unwrap();
        let log2 = log.clone();
        log.write_request(Zone::Zone1, "POST", "h.com", "/a", 201, 5, Instant::now());
        log2.write_request(Zone::Zone2, "GET", "h.com", "/b", 200, 3, Instant::now());
        let content = std::fs::read_to_string(tmp.path()).unwrap();
        assert_eq!(content.lines().count(), 2);
    }
}
