//! Options' values: numbers, versions, sizes, pairs, and words.

use crate::diagnostic::Code;

/// The words of an option's value that is a list of them, in lower case
/// (an empty one without a value: no option takes that).
pub(super) fn words(value: Option<&str>) -> Vec<String> {
    let value = value.unwrap_or_default();
    value.split(',').map(str::to_ascii_lowercase).collect()
}

/// A number as link.exe 14.52 reads an option's: spaces and tabs first, a
/// sign, then `0x` hexadecimal, `0` octal or decimal digits to the end, in
/// 64 bits that wrap (`-1` is all ones; `/STACK:-4096` reserves
/// 0xFFFFFFFFFFFFF000).
pub fn parse_number(s: &str) -> Option<u64> {
    let s = s.trim_start_matches([' ', '\t']);
    let (negative, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, h)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for c in digits.chars() {
        n = n
            .wrapping_mul(u64::from(radix))
            .wrapping_add(u64::from(c.to_digit(radix)?));
    }
    Some(if negative { n.wrapping_neg() } else { n })
}

/// `/VERSION` and `/OSVERSION`'s `major[.minor]` as link.exe 14.52 reads
/// it: each part decimal (a sign allowed, in 32 bits that wrap), LNK1117
/// if it isn't, LNK1147 above 65535; after a `,`, the rest ignored
/// (LNK4056, said by the caller).
pub(super) fn parse_image_version(s: &str) -> Result<((u16, u16), bool), Code> {
    let (s, extra) = match s.split_once(',') {
        Some((v, _)) => (v, true),
        None => (s, false),
    };
    let part = |p: &str| -> Result<u16, Code> {
        let p = p.trim_start_matches([' ', '\t']);
        let (negative, p) = match p.as_bytes().first() {
            Some(b'-') => (true, &p[1..]),
            Some(b'+') => (false, &p[1..]),
            _ => (false, p),
        };
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Code::OPTION_SYNTAX);
        }
        let n = p.bytes().fold(0u32, |n, b| {
            n.wrapping_mul(10).wrapping_add(u32::from(b - b'0'))
        });
        u16::try_from(if negative { n.wrapping_neg() } else { n }).map_err(|_| Code::BAD_NUMBER)
    };
    let (major, minor) = s.split_once('.').unwrap_or((s, "0"));
    Ok(((part(major)?, part(minor)?), extra))
}

/// `major[.minor]`.
pub(super) fn parse_version(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('.').unwrap_or((s, "0"));
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// What link.exe rounds `/STACK`'s and `/HEAP`'s sizes up to a multiple of.
const SIZE_GRANULE: u64 = 4;

/// `/STACK` and `/HEAP`'s `[reserve][,commit]` as link.exe 14.52 reads
/// it: each a number ([`parse_number`]) rounded up to [`SIZE_GRANULE`] (in
/// 64 bits that wrap); the reserve may be left out (`,4`), not the commit
/// (`4,` is LNK1147); a third part ignored (LNK4056, by the caller).
pub(super) fn parse_sizes(s: &str) -> Option<(Option<u64>, Option<u64>, bool)> {
    let round = |n: u64| n.wrapping_add(SIZE_GRANULE - 1) & !(SIZE_GRANULE - 1);
    let mut parts = s.splitn(3, ',');
    let reserve = match parts.next().unwrap_or_default() {
        "" => None,
        r => Some(round(parse_number(r)?)),
    };
    let commit = match parts.next() {
        Some(c) => Some(round(parse_number(c)?)),
        None => None,
    };
    (reserve.is_some() || commit.is_some()).then_some((reserve, commit, parts.next().is_some()))
}

/// `a=b`.
pub(super) fn pair(v: &str) -> Option<(String, String)> {
    pair_of(v).map(|(a, b)| (a.to_owned(), b.to_owned()))
}

/// `a=b`, not copied.
pub(super) fn pair_of(v: &str) -> Option<(&str, &str)> {
    let (a, b) = v.split_once('=')?;
    (!a.is_empty() && !b.is_empty()).then_some((a, b))
}

/// Whether `value` is absent or `:NO` (for options such as
/// `/DYNAMICBASE[:NO]`): `Some(true)` for the option, `Some(false)` for
/// `:NO`, `None` for anything else.
pub(super) fn yes_no(value: Option<&str>) -> Option<bool> {
    match value {
        None => Some(true),
        Some(v) if v.eq_ignore_ascii_case("no") => Some(false),
        _ => None,
    }
}

/// Whether a value is one of `words`, in any case.
pub(super) fn one_of(value: Option<&str>, words: &[&str]) -> bool {
    value.is_some_and(|v| words.iter().any(|w| v.eq_ignore_ascii_case(w)))
}

/// A list of warning numbers, as `/IGNORE` and `/WX` take it: each a
/// number ([`parse_number`]) from 4000 to 4999. `Err(true)` when the
/// first is empty (LNK1146), `Err(false)` for another bad one (LNK1147).
pub(super) fn warning_numbers(v: &str) -> Result<Vec<Code>, bool> {
    let mut list = Vec::new();
    for (i, part) in v.split(',').enumerate() {
        if i == 0 && part.is_empty() {
            return Err(true);
        }
        let number = parse_number(part).and_then(|n| u32::try_from(n).ok());
        list.push(number.and_then(Code::warning).ok_or(false)?);
    }
    Ok(list)
}

/// An input's name as link.exe takes it: of no extension, an object's
/// (`x` is `x.obj`); a trailing `.` says it has none (`x.` is `x`, as
/// Windows opens it).
pub(super) fn with_default_extension(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if file.contains('.') {
        path.to_owned()
    } else {
        format!("{path}.obj")
    }
}
