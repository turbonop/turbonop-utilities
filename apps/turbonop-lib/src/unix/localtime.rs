//! Local time, as C's `localtime` gives it to `ar tv` (both tools print
//! members' dates in local time): the zone `TZ` names (a POSIX TZ string,
//! or a file under `/usr/share/zoneinfo`, or `:path`), else
//! `/etc/localtime`. Zone files are TZif (RFC 8536): their transitions, and
//! past the last, the POSIX TZ string in their footer. Without a zone, or
//! on a system without these files, UTC.
//!
//! A TZ string that names daylight saving time but no rule for it
//! (`EST5EDT`) takes its transitions from `posixrules` (C75, measured on
//! glibc 2.43): each of that zone's daylight saving intervals, starting
//! later by the difference of the standard offsets, and ending at the same
//! instant for GNU `ar` (`localtime`), or later by the daylight offset for
//! `llvm-ar` (`localtime_r` without `tzset`); past `posixrules`' last
//! transition, that zone's own rule and offsets (C76).

use turbonop_core::{i32_be_at, i64_be_at};

/// Seconds in a minute.
pub const SECONDS_PER_MINUTE: i64 = 60;
/// Seconds in an hour.
pub const SECONDS_PER_HOUR: i64 = 60 * SECONDS_PER_MINUTE;
/// Seconds in a day.
pub const SECONDS_PER_DAY: i64 = 24 * SECONDS_PER_HOUR;
/// Days in 400 years of the Gregorian calendar: an era, after which its
/// days of the week and leap years repeat.
const DAYS_PER_ERA: i64 = 146_097;
/// Days from 0000-03-01 (where the eras are counted from, so that a leap
/// day ends a year) to 1970-01-01.
const DAYS_FROM_ERAS_TO_1970: i64 = 719_468;

/// When a POSIX TZ rule's daylight saving time starts or ends without a
/// time given: 02:00 local time.
const DEFAULT_TRANSITION_TIME: i64 = 2 * SECONDS_PER_HOUR;

/// What starts a TZif file (and its version 2 part).
const TZIF_MAGIC: &[u8; 4] = b"TZif";
/// Where a TZif header has its version.
const TZIF_VERSION: usize = 4;
/// Where a TZif header has its six counts, each 32 bits.
const TZIF_COUNTS: usize = 20;
/// The size of a TZif header.
const TZIF_HEADER_LEN: usize = 44;
/// The size of a TZif local time type record (`ttinfo`): its UTC offset (32
/// bits), whether it is daylight saving time, and its name's index.
const TZIF_TYPE_LEN: usize = 6;
/// Where a `ttinfo` has whether it is daylight saving time.
const TZIF_TYPE_IS_DST: usize = 4;

/// Which C library call the dates are converted with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    /// `localtime` (GNU `ar`).
    Localtime,
    /// `localtime_r`, without `tzset` (`llvm-ar`).
    LocaltimeR,
}

/// Seconds east of UTC at `t` (seconds since 1970), in the zone `tz` (the
/// `TZ` variable's value, if set) names.
pub fn offset_at(t: i64, tz: Option<&str>, call: Call) -> i64 {
    let zone = match tz {
        None => std::fs::read("/etc/localtime").ok(),
        Some(tz) => {
            let name = tz.strip_prefix(':').unwrap_or(tz);
            if name.is_empty() {
                None
            } else if name.starts_with('/') {
                std::fs::read(name).ok()
            } else {
                // A zone file, or else a POSIX TZ string.
                std::fs::read(format!("/usr/share/zoneinfo/{name}"))
                    .ok()
                    .or_else(|| Some(name.as_bytes().to_vec()))
            }
        }
    };
    match zone {
        Some(bytes) if bytes.starts_with(TZIF_MAGIC) => tzif(&bytes, t).unwrap_or(0),
        Some(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .and_then(|r| Rule::parse(r.trim()))
            .map_or(0, |r| {
                if r.implicit
                    && let Some(o) = std::fs::read("/usr/share/zoneinfo/posixrules")
                        .ok()
                        .and_then(|p| posixrules(&p, &r, t, call))
                {
                    return o;
                }
                r.offset_at(t)
            }),
        None => 0,
    }
}

/// A TZif file's transitions (each one's time and type), its types (UTC
/// offset, whether daylight saving), and its footer's rule.
struct Zone {
    times: Vec<i64>,
    kinds: Vec<usize>,
    types: Vec<(i64, bool)>,
    footer: Option<Rule>,
}

/// Reads a TZif file. (Its counts are checked as they're summed: a damaged
/// file's can overflow where `usize` is 32 bits.)
fn zone(b: &[u8]) -> Option<Zone> {
    let count = |at: usize| {
        i32_be_at(b, at)
            .map(i64::from)
            .and_then(|v| usize::try_from(v).ok())
    };
    let header = |at: usize| -> Option<[usize; 6]> {
        let field = |k: usize| count(at.checked_add(TZIF_COUNTS + k * 4)?);
        Some([
            field(0)?,
            field(1)?,
            field(2)?,
            field(3)?,
            field(4)?,
            field(5)?,
        ])
    };
    let version = *b.get(TZIF_VERSION)?;
    let [isut, isstd, leap, times, types, chars] = header(0)?;
    let v1_len = times
        .checked_mul(5)?
        .checked_add(types.checked_mul(TZIF_TYPE_LEN)?)?
        .checked_add(chars)?
        .checked_add(leap.checked_mul(8)?)?
        .checked_add(isstd)?
        .checked_add(isut)?;
    let (start, wide, counts) = if version >= b'2' {
        let second = v1_len.checked_add(TZIF_HEADER_LEN)?;
        if b.get(second..second.checked_add(TZIF_MAGIC.len())?) != Some(TZIF_MAGIC) {
            return None;
        }
        (second.checked_add(TZIF_HEADER_LEN)?, true, header(second)?)
    } else {
        (
            TZIF_HEADER_LEN,
            false,
            [isut, isstd, leap, times, types, chars],
        )
    };
    let [isut, isstd, leap, times, types, chars] = counts;
    let w = if wide { 8 } else { 4 };
    let at_time = |i: usize| {
        if wide {
            i64_be_at(b, start + i * 8)
        } else {
            i32_be_at(b, start + i * 4).map(i64::from)
        }
    };
    let index_at = start.checked_add(times.checked_mul(w)?)?;
    let types_at = index_at.checked_add(times)?;
    let end = || {
        types_at
            .checked_add(types.checked_mul(TZIF_TYPE_LEN)?)?
            .checked_add(chars)?
            .checked_add(leap.checked_mul(w + 4)?)?
            .checked_add(isstd)?
            .checked_add(isut)
    };
    let mut z = Zone {
        times: Vec::with_capacity(times.min(1 << 16)),
        kinds: Vec::with_capacity(times.min(1 << 16)),
        types: Vec::with_capacity(types.min(256)),
        footer: None,
    };
    for i in 0..times {
        z.times.push(at_time(i)?);
        z.kinds.push(usize::from(*b.get(index_at + i)?));
    }
    for k in 0..types {
        let at = types_at.checked_add(k.checked_mul(TZIF_TYPE_LEN)?)?;
        z.types.push((
            i32_be_at(b, at).map(i64::from)?,
            *b.get(at.checked_add(TZIF_TYPE_IS_DST)?)? != 0,
        ));
    }
    if wide {
        z.footer = end()
            .and_then(|end| b.get(end..))
            .and_then(|f| std::str::from_utf8(f).ok())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .and_then(Rule::parse);
    }
    Some(z)
}

/// The offset at `t` of a rule-less `rule` with `posixrules`' transitions
/// (see the module's documentation).
fn posixrules(b: &[u8], rule: &Rule, t: i64, call: Call) -> Option<i64> {
    let z = zone(b)?;
    let (dst, ..) = rule.dst?;
    let last = *z.times.last()?;
    if t >= last {
        return Some(match &z.footer {
            Some(f) => f.offset_at(t),
            None => z.types.get(*z.kinds.last()?)?.0,
        });
    }
    for i in 0..z.times.len() {
        let (_, is_dst) = *z.types.get(z.kinds[i])?;
        if !is_dst {
            continue;
        }
        let Some(&end) = z.times.get(i + 1) else {
            continue;
        };
        let zone_std = z.types.get(z.kinds[i + 1])?.0;
        let start = z.times[i].saturating_add(rule.std.saturating_sub(zone_std));
        let end = match call {
            Call::Localtime => end,
            Call::LocaltimeR => end.saturating_add(dst),
        };
        if start <= t && t < end {
            return Some(dst);
        }
        if start > t.saturating_add(366 * SECONDS_PER_DAY) {
            break;
        }
    }
    Some(rule.std)
}

/// A TZif file's offset at `t`.
fn tzif(b: &[u8], t: i64) -> Option<i64> {
    let z = zone(b)?;
    // Past the last transition: the footer's rule, if any.
    if let (Some(&last), Some(f)) = (z.times.last(), &z.footer)
        && t >= last
    {
        return Some(f.offset_at(t));
    }
    if z.times.is_empty() || t < z.times[0] {
        return z.types.first().map(|k| k.0);
    }
    // The last transition at or before t.
    let k = z.times.partition_point(|&x| x <= t) - 1;
    z.types.get(z.kinds[k]).map(|k| k.0)
}

/// When a POSIX TZ rule's daylight saving time starts or ends.
#[derive(Clone, Copy, Debug)]
enum Day {
    /// `Mm.w.d`: day `d` (0 Sunday) of week `w` (5: the last) of month `m`.
    Month(u32, u32, u32),
    /// `Jn`: day `n` (1 to 365), February 29 never counted.
    Julian(u32),
    /// `n`: day `n` (0 to 365), February 29 counted.
    Zero(u32),
}

/// A POSIX TZ rule.
#[derive(Clone, Copy, Debug)]
struct Rule {
    /// Seconds east of UTC, standard time.
    std: i64,
    /// Daylight saving time: its offset, and when it starts and ends (each
    /// a day and a local time in seconds).
    dst: Option<(i64, Day, i64, Day, i64)>,
    /// Whether the string named daylight saving time but no rule for it.
    implicit: bool,
}

/// `hh[:mm[:ss]]`, with an optional sign: seconds.
fn hours_minutes_seconds(s: &str) -> Option<(i64, &str)> {
    let (sign, s) = match s.as_bytes().first() {
        Some(b'-') => (-1, &s[1..]),
        Some(b'+') => (1, &s[1..]),
        _ => (1, s),
    };
    let mut total = 0i64;
    let mut rest = s;
    for (i, scale) in [SECONDS_PER_HOUR, SECONDS_PER_MINUTE, 1]
        .into_iter()
        .enumerate()
    {
        if i > 0 {
            match rest.strip_prefix(':') {
                Some(r) => rest = r,
                None => break,
            }
        }
        let n = rest.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        // (Saturating: a TZ string's numbers can be any length.)
        total = total.saturating_add(rest[..n].parse::<i64>().ok()?.saturating_mul(scale));
        rest = &rest[n..];
    }
    Some((sign * total, rest))
}

/// A zone name: letters, or `<...>`.
fn zone_name(s: &str) -> Option<&str> {
    if let Some(r) = s.strip_prefix('<') {
        let end = r.find('>')?;
        return Some(&r[end + 1..]);
    }
    let n = s.bytes().take_while(u8::is_ascii_alphabetic).count();
    (n >= 3).then(|| &s[n..])
}

/// A decimal number at the start of `s`, and the rest.
fn number(s: &str) -> Option<(u32, &str)> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    Some((s.get(..n)?.parse().ok()?, &s[n..]))
}

fn day(s: &str) -> Option<(Day, &str)> {
    if let Some(r) = s.strip_prefix('M') {
        let (m, r) = number(r)?;
        let (w, r) = number(r.strip_prefix('.')?)?;
        let (d, r) = number(r.strip_prefix('.')?)?;
        return ((1..=12).contains(&m) && (1..=5).contains(&w) && d <= 6)
            .then_some((Day::Month(m, w, d), r));
    }
    if let Some(r) = s.strip_prefix('J') {
        let (n, r) = number(r)?;
        return (1..=365).contains(&n).then_some((Day::Julian(n), r));
    }
    let (n, r) = number(s)?;
    (n <= 365).then_some((Day::Zero(n), r))
}

fn leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// Days from 1970-01-01 to `y`-`m`-`d`.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * DAYS_PER_ERA + doe - DAYS_FROM_ERAS_TO_1970
}

/// The civil date `days` after 1970-01-01: year, month (1 to 12), day (1
/// to 31).
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + DAYS_FROM_ERAS_TO_1970;
    let era = z.div_euclid(DAYS_PER_ERA);
    let doe = z - era * DAYS_PER_ERA;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The year `t` (seconds since 1970) is in.
fn year_of(t: i64) -> i64 {
    civil_from_days(t.div_euclid(SECONDS_PER_DAY)).0
}

impl Day {
    /// Days from 1970 to this day of year `y`.
    fn in_year(self, y: i64) -> i64 {
        let jan1 = days_from_civil(y, 1, 1);
        match self {
            Day::Zero(n) => jan1 + i64::from(n),
            Day::Julian(n) => {
                let n = i64::from(n) - 1;
                jan1 + n + i64::from(leap(y) && n >= 59)
            }
            Day::Month(m, w, d) => {
                let m = i64::from(m);
                let first = days_from_civil(y, m, 1);
                // 1970-01-01 was a Thursday (4).
                let wday = (first + 4).rem_euclid(7);
                let mut day = first + (i64::from(d) - wday).rem_euclid(7) + (i64::from(w) - 1) * 7;
                let next = if m == 12 {
                    days_from_civil(y + 1, 1, 1)
                } else {
                    days_from_civil(y, m + 1, 1)
                };
                while day >= next {
                    day -= 7;
                }
                day
            }
        }
    }
}

impl Rule {
    fn parse(s: &str) -> Option<Rule> {
        let r = zone_name(s)?;
        let (west, r) = hours_minutes_seconds(r)?;
        let std = -west;
        if r.is_empty() {
            return Some(Rule {
                std,
                dst: None,
                implicit: false,
            });
        }
        let r = zone_name(r)?;
        let (dst_offset, r) = match hours_minutes_seconds(r) {
            Some((west, rest)) => (-west, rest),
            None => (std.saturating_add(SECONDS_PER_HOUR), r),
        };
        let implicit = !r.starts_with(',');
        let (start, start_time, end, end_time) = match r.strip_prefix(',') {
            Some(r) => {
                let (start, r) = day(r)?;
                let (start_time, r) = match r.strip_prefix('/') {
                    Some(r) => hours_minutes_seconds(r)?,
                    None => (DEFAULT_TRANSITION_TIME, r),
                };
                let (end, r) = day(r.strip_prefix(',')?)?;
                let (end_time, _) = match r.strip_prefix('/') {
                    Some(r) => hours_minutes_seconds(r)?,
                    None => (DEFAULT_TRANSITION_TIME, r),
                };
                (start, start_time, end, end_time)
            }
            // The US rules, as glibc assumes without them.
            None => (
                Day::Month(3, 2, 0),
                DEFAULT_TRANSITION_TIME,
                Day::Month(11, 1, 0),
                DEFAULT_TRANSITION_TIME,
            ),
        };
        Some(Rule {
            std,
            dst: Some((dst_offset, start, start_time, end, end_time)),
            implicit,
        })
    }

    fn offset_at(&self, t: i64) -> i64 {
        let Some((dst, start, start_time, end, end_time)) = self.dst else {
            return self.std;
        };
        let y = year_of(t.saturating_add(self.std));
        // The transitions in UTC: the start in standard time, the end in
        // daylight saving time.
        let on = start
            .in_year(y)
            .saturating_mul(SECONDS_PER_DAY)
            .saturating_add(start_time)
            .saturating_sub(self.std);
        let off = end
            .in_year(y)
            .saturating_mul(SECONDS_PER_DAY)
            .saturating_add(end_time)
            .saturating_sub(dst);
        let in_dst = if on < off {
            t >= on && t < off
        } else {
            // The southern hemisphere: daylight saving time across new year.
            !(t >= off && t < on)
        };
        if in_dst { dst } else { self.std }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_rules() {
        let la = Rule::parse("PST8PDT,M3.2.0,M11.1.0").unwrap();
        // 2026-07-01 12:00 UTC: PDT.
        assert_eq!(la.offset_at(1_782_907_200), -7 * 3600);
        // 2026-11-26 09:00 UTC: PST.
        assert_eq!(la.offset_at(1_795_683_600), -8 * 3600);
        // 2026-03-08 09:59:59 and 10:00 UTC (2:00 PST): the change.
        assert_eq!(la.offset_at(1_772_963_999), -8 * 3600);
        assert_eq!(la.offset_at(1_772_964_000), -7 * 3600);
        let utc = Rule::parse("UTC0").unwrap();
        assert_eq!(utc.offset_at(0), 0);
        let india = Rule::parse("IST-5:30").unwrap();
        assert_eq!(india.offset_at(0), 5 * 3600 + 1800);
        // Sydney: daylight saving time from October to April.
        let syd = Rule::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap();
        assert_eq!(syd.offset_at(1_767_225_600), 11 * 3600);
        assert_eq!(syd.offset_at(1_782_907_200), 10 * 3600);
        assert!(Rule::parse("X1").is_none());
    }

    /// A TZif file of version 2, its 64-bit part's transitions at `times`
    /// (all daylight saving time but the last), and its footer `footer`.
    fn tzif_file(times: &[i64], footer: &str) -> Vec<u8> {
        let header = |times: usize| {
            let mut h = b"TZif2".to_vec();
            h.resize(20, 0);
            for count in [0, 0, 0, times, 2, 4] {
                h.extend_from_slice(&u32::try_from(count).unwrap().to_be_bytes());
            }
            h
        };
        // An empty version 1 part (but its two types and their names).
        let mut f = header(0);
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0]);
        f.extend(header(times.len()));
        for t in times {
            f.extend_from_slice(&t.to_be_bytes());
        }
        for i in 0..times.len() {
            f.push(u8::from(i + 1 < times.len()));
        }
        f.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0x0E, 0x10, 1, 0, 0, 0, 0, 0]);
        f.extend_from_slice(format!("\n{footer}\n").as_bytes());
        f
    }

    /// Zone files' transitions at the ends of time, and their footers'
    /// extreme rules, are read without overflow.
    #[test]
    fn extreme_zone_files() {
        let file = tzif_file(&[i64::MIN, 0, i64::MAX], "AAA-999999999999999999");
        let rule = Rule::parse("EST5EDT").unwrap();
        for t in [i64::MIN, -1, 0, 1, i64::MAX] {
            let _ = tzif(&file, t);
            for call in [Call::Localtime, Call::LocaltimeR] {
                let _ = posixrules(&file, &rule, t, call);
            }
        }
        assert_eq!(tzif(&file, -1), Some(3600));
        assert!(zone(&file).unwrap().footer.is_some());
    }

    /// A TZ string's numbers past what 64 bits hold in seconds are read
    /// without overflow.
    #[test]
    fn extreme_rules() {
        for tz in [
            "AAA999999999999999999",
            "AAA-999999999999999999",
            "AAA2562047788015215BBB",
            "AAA-2562047788015215BBB",
            "AAA0BBB-2562047788015215",
            "AAA0BBB,M3.2.0/999999999999999999,M11.1.0",
        ] {
            for t in [i64::MIN, -1, 0, 1_782_907_200, i64::MAX] {
                let _ = offset_at(t, Some(tz), Call::Localtime);
                let _ = crate::unix::listing::date(t, Some(tz), Call::LocaltimeR);
            }
        }
    }

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(year_of(-1), 1969);
        assert_eq!(year_of(1_795_683_600), 2026);
        assert_eq!(
            Day::Month(3, 2, 0).in_year(2026),
            days_from_civil(2026, 3, 8)
        );
        assert_eq!(
            Day::Month(2, 5, 6).in_year(2025),
            days_from_civil(2025, 2, 22)
        );
        assert_eq!(Day::Julian(60).in_year(2024), days_from_civil(2024, 3, 1));
    }
}
