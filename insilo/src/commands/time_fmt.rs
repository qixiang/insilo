//! Shared timestamp formatting utilities.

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
}
