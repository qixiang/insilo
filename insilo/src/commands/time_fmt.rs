//! Shared formatting utilities (timestamps, durations, byte counts).

/// Format a Unix timestamp (seconds since epoch) as "YYYY-MM-DD HH:MM:SS UTC".
///
/// Uses the civil date algorithm from Howard Hinnant's date library (public domain).
pub fn fmt_unix_secs(ts: u64) -> String {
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

/// Format a Unix timestamp as "HH:MM:SS" for today, or "-Nd HH:MM:SS" for
/// older entries. Uses UTC.
pub fn fmt_unix_secs_short(ts: u64) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let secs_of_day = (ts % 86400) as u32;
    let h = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let today_day = now / 86400;
    let entry_day = ts / 86400;
    if today_day == entry_day {
        format!("{h:02}:{min:02}:{s:02}")
    } else {
        let days_ago = today_day.saturating_sub(entry_day);
        format!("-{days_ago}d {h:02}:{min:02}:{s:02}")
    }
}

/// Format a duration in seconds as a compact human-readable string.
///
/// Examples: "5s", "2m30s", "1h15m0s".
pub fn fmt_duration_secs(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h{m}m{s}s")
    } else if m > 0 {
        format!("{m}m{s}s")
    } else {
        format!("{s}s")
    }
}

/// Format a duration in seconds with spaces between components.
///
/// Examples: "5s", "2m 30s", "1h 1m 1s".
pub fn fmt_duration_secs_spaced(secs: u64) -> String {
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

/// Format a byte count as a human-readable string using SI units.
///
/// Examples: "0 B", "1.5 KB", "2.5 MB", "1.2 GB".
pub fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch() {
        assert_eq!(fmt_unix_secs(0), "1970-01-01 00:00:00 UTC");
    }

    #[test]
    fn known_date() {
        // 2024-01-01 00:00:00 UTC
        assert_eq!(fmt_unix_secs(1_704_067_200), "2024-01-01 00:00:00 UTC");
    }

    #[test]
    fn known_date_with_time() {
        // 2024-07-04 15:30:00 UTC
        assert_eq!(fmt_unix_secs(1_720_107_000), "2024-07-04 15:30:00 UTC");
    }

    #[test]
    fn march_date() {
        // 2024-03-01 00:00:00 UTC
        assert_eq!(fmt_unix_secs(1_709_251_200), "2024-03-01 00:00:00 UTC");
    }

    #[test]
    fn short_format_nonzero() {
        let s = fmt_unix_secs_short(1_704_067_200);
        assert!(!s.is_empty());
    }

    #[test]
    fn duration_seconds_only() {
        assert_eq!(fmt_duration_secs(5), "5s");
        assert_eq!(fmt_duration_secs(0), "0s");
        assert_eq!(fmt_duration_secs(59), "59s");
    }

    #[test]
    fn duration_minutes_and_seconds() {
        assert_eq!(fmt_duration_secs(60), "1m0s");
        assert_eq!(fmt_duration_secs(90), "1m30s");
        assert_eq!(fmt_duration_secs(150), "2m30s");
    }

    #[test]
    fn duration_hours() {
        assert_eq!(fmt_duration_secs(3600), "1h0m0s");
        assert_eq!(fmt_duration_secs(3661), "1h1m1s");
        assert_eq!(fmt_duration_secs(7200), "2h0m0s");
    }

    #[test]
    fn duration_spaced_seconds_only() {
        assert_eq!(fmt_duration_secs_spaced(0), "0s");
        assert_eq!(fmt_duration_secs_spaced(59), "59s");
    }

    #[test]
    fn duration_spaced_minutes() {
        assert_eq!(fmt_duration_secs_spaced(60), "1m 0s");
        assert_eq!(fmt_duration_secs_spaced(90), "1m 30s");
    }

    #[test]
    fn duration_spaced_hours() {
        assert_eq!(fmt_duration_secs_spaced(3661), "1h 1m 1s");
    }

    #[test]
    fn bytes_zero() {
        assert_eq!(fmt_bytes(0), "0 B");
    }

    #[test]
    fn bytes_small() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(999), "999 B");
    }

    #[test]
    fn bytes_kilobytes() {
        assert_eq!(fmt_bytes(1_000), "1.0 KB");
        assert_eq!(fmt_bytes(1_500), "1.5 KB");
    }

    #[test]
    fn bytes_megabytes() {
        assert_eq!(fmt_bytes(1_000_000), "1.0 MB");
        assert_eq!(fmt_bytes(2_500_000), "2.5 MB");
    }

    #[test]
    fn bytes_gigabytes() {
        assert_eq!(fmt_bytes(1_000_000_000), "1.0 GB");
        assert_eq!(fmt_bytes(1_500_000_000), "1.5 GB");
    }
}
