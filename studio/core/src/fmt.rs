// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! Formatting for the list view, the status bar and the dialogs.
//!
//! Plain digits, no units nobody asked for, and a date in the order a person
//! reads it. Everything here is a pure function so the tests can pin the exact
//! text that appears in a screenshot.

/// Group digits in threes: `1234567` -> `1,234,567`.
///
/// The list view's Size and Packed columns are byte counts; unseparated they
/// are unreadable at a glance, which is the whole reason the column exists.
pub fn group(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3 + 1);
    let first = digits.len() % 3;
    for (i, c) in digits.chars().enumerate() {
        if i != 0 && (i + 3 - first) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A byte count as the list view prints it. Directories and symlinks have no
/// size of their own in the container, so the caller passes `None` and gets an
/// empty cell rather than a misleading `0`.
pub fn size(bytes: Option<u64>) -> String {
    match bytes {
        Some(b) => group(b),
        None => String::new(),
    }
}

/// The Ratio column: how much smaller the archive is than the member, as a
/// percentage, the way every archiver prints it. `None` where the member has no
/// payload of its own (a directory, a symlink) or no packed extent that could be
/// attributed to it.
pub fn ratio(size: Option<u64>, packed: Option<u64>) -> String {
    let (size, packed) = match (size, packed) {
        (Some(s), Some(p)) if s > 0 => (s, p),
        _ => return String::new(),
    };
    if packed > size {
        // Stored blocks cost their header; a member can legitimately come back
        // larger. Say so with a negative percentage rather than a nonsense
        // fraction above 100.
        let pct = ((packed - size) as f64 / size as f64) * 100.0;
        return format!("-{pct:.0}%");
    }
    let pct = (1.0 - packed as f64 / size as f64) * 100.0;
    format!("{pct:.0}%")
}

/// Seconds, for a job's elapsed line.
pub fn elapsed(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return String::new();
    }
    if secs < 1.0 {
        return format!("{:.2} s", secs);
    }
    if secs < 60.0 {
        return format!("{:.1} s", secs);
    }
    let m = (secs / 60.0).floor();
    let s = secs - m * 60.0;
    format!("{:.0} min {:.0} s", m, s)
}

/// A percentage for a progress bar, 0..=100.
pub fn percent(done: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    ((done.min(total) as u128 * 100) / total as u128) as u32
}

/// Unix seconds as `2026-12-22 14:27`. An entry with no recorded time (the
/// container writes `0` for a synthetic entry) prints an empty cell.
pub fn timestamp(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    if !(1900..=9999).contains(&y) {
        return String::new();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 to a calendar
/// date, valid for the whole proleptic Gregorian range we print.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_group_in_threes() {
        assert_eq!(group(0), "0");
        assert_eq!(group(9), "9");
        assert_eq!(group(999), "999");
        assert_eq!(group(1_000), "1,000");
        assert_eq!(group(3_141_592), "3,141,592");
        assert_eq!(group(u64::MAX), "18,446,744,073,709,551,615");
    }

    #[test]
    fn ratio_is_the_shrinking_the_archiver_prints() {
        assert_eq!(ratio(Some(1000), Some(250)), "75%");
        assert_eq!(ratio(Some(1000), Some(1000)), "0%");
        assert_eq!(ratio(Some(100), Some(120)), "-20%");
        assert_eq!(ratio(None, Some(1)), "");
        assert_eq!(ratio(Some(0), Some(0)), "");
    }

    #[test]
    fn dates_are_the_digits_a_person_reads() {
        assert_eq!(timestamp(0), "");
        assert_eq!(timestamp(1), "1970-01-01 00:00");
        // 2000-01-01T00:00:00Z, a leap year boundary.
        assert_eq!(timestamp(946_684_800), "2000-01-01 00:00");
        // 2024-02-29T12:34:00Z, the leap day.
        assert_eq!(timestamp(1_709_210_040), "2024-02-29 12:34");
        // 2026-12-22T14:27:00Z - the day these screenshots were taken.
        assert_eq!(timestamp(1_797_949_620), "2026-12-22 14:27");
    }

    #[test]
    fn elapsed_stays_short() {
        assert_eq!(elapsed(0.4), "0.40 s");
        assert_eq!(elapsed(12.34), "12.3 s");
        assert_eq!(elapsed(61.0), "1 min 1 s");
    }

    #[test]
    fn percent_saturates() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(1, 2), 50);
        assert_eq!(percent(9, 4), 100);
    }
}
