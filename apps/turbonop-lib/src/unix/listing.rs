//! `tv`'s lines (C63, C64, C72): `MODE UID/GID SIZE DATE NAME`, the mode as
//! `rwx` triplets (GNU's with set-ID and sticky bits, `llvm-ar`'s without),
//! the size right-aligned in 6 columns, and the date as
//! `strftime("%b %e %H:%M %Y")` of local time.

use super::localtime::{
    Call, DAYS_FROM_ERAS_TO_1970, DAYS_PER_ERA, SECONDS_PER_DAY, SECONDS_PER_HOUR,
    SECONDS_PER_MINUTE, offset_at,
};

/// A mode's 9 letters as GNU `ar` shows them: `s`/`S` for set-user-ID and
/// set-group-ID in the execute places, `t`/`T` for sticky.
pub fn gnu_mode(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    for (shift, special, letter) in [(6, 0o4000, 's'), (3, 0o2000, 's'), (0, 0o1000, 't')] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        let x = bits & 1 != 0;
        s.push(match (mode & special != 0, x) {
            (true, true) => letter,
            (true, false) => letter.to_ascii_uppercase(),
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    s
}

/// A mode's 9 letters as `llvm-ar` shows them (`printMode`).
pub fn llvm_mode(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `t` (seconds since 1970) as a civil date and time: year, month (1 to
/// 12), day, hour, minute.
pub fn civil(t: i64) -> (i64, u32, u32, u32, u32) {
    let days = t.div_euclid(SECONDS_PER_DAY);
    let secs = t.rem_euclid(SECONDS_PER_DAY);
    let z = days + DAYS_FROM_ERAS_TO_1970;
    let era = z.div_euclid(DAYS_PER_ERA);
    let doe = z - era * DAYS_PER_ERA;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let n = |v: i64| u32::try_from(v).unwrap_or(0);
    (
        y,
        n(m),
        n(d),
        n(secs / SECONDS_PER_HOUR),
        n(secs % SECONDS_PER_HOUR / SECONDS_PER_MINUTE),
    )
}

/// `t` as `%b %e %H:%M %Y` in the local time `tz` (`TZ`) gives.
pub fn date(t: i64, tz: Option<&str>, call: Call) -> String {
    let (y, m, d, h, min) = civil(t.saturating_add(offset_at(t, tz, call)));
    format!(
        "{} {d:>2} {h:02}:{min:02} {y}",
        MONTHS[usize::try_from(m).unwrap_or(1).clamp(1, 12) - 1]
    )
}

/// The start of a `tv` line, up to the name: the mode's letters, the owner
/// and group, the size, the date, and a space.
pub fn line_start(mode: &str, uid: u64, gid: u64, size: u64, date: &str) -> String {
    format!("{mode} {uid}/{gid} {size:>6} {date} ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// E-TV-FORMAT and E-TV-MODES-GNU (C64).
    #[test]
    fn modes() {
        assert_eq!(gnu_mode(0o4751), "rwsr-x--x");
        assert_eq!(gnu_mode(0o2644), "rw-r-Sr--");
        assert_eq!(gnu_mode(0o1777), "rwxrwxrwt");
        assert_eq!(gnu_mode(0o7777), "rwsrwsrwt");
        assert_eq!(gnu_mode(0o7400), "r-S--S--T");
        assert_eq!(gnu_mode(0o1401), "r-------t");
        assert_eq!(llvm_mode(0o4751), "rwxr-x--x");
        assert_eq!(llvm_mode(0o100644), "rw-r--r--");
    }

    #[test]
    fn dates() {
        assert_eq!(date(0, Some("UTC0"), Call::Localtime), "Jan  1 00:00 1970");
        assert_eq!(
            date(-100, Some("UTC0"), Call::Localtime),
            "Dec 31 23:58 1969"
        );
        assert_eq!(
            date(1_000_000_000, Some("UTC0"), Call::Localtime),
            "Sep  9 01:46 2001"
        );
        assert_eq!(
            date(1_783_168_496, Some("JST-9"), Call::Localtime),
            "Jul  4 21:34 2026"
        );
        assert_eq!(
            line_start("rw-r--r--", 0, 0, 4, "Jan  1 00:00 1970"),
            "rw-r--r-- 0/0      4 Jan  1 00:00 1970 "
        );
    }
}
