//! A map's lines: one for each symbol.

use std::borrow::Cow;

/// One line of the publics or the statics. (Its name and origin borrowed
/// where they can be: a large link's map has a million lines.)
pub(super) struct Entry<'a> {
    /// The address (VA), what the lines are sorted by (after the section).
    pub va: u64,
    /// "section:offset" (section 0 for an absolute symbol).
    pub section: u16,
    pub offset: u32,
    pub name: Cow<'a, [u8]>,
    /// Whether it is a function (`f`).
    pub function: bool,
    /// Whether it is one any object's copy does for (`i`).
    pub inline: bool,
    /// The library and object, or what else made it.
    pub origin: Cow<'a, str>,
}

/// The origin of an absolute symbol.
const ABSOLUTE: &str = "<absolute>";

/// The origin of a symbol the linker defines.
pub(super) const LINKER_DEFINED: &str = "<linker-defined>";

impl<'a> Entry<'a> {
    /// A symbol that is the number `value`.
    pub fn absolute(value: u64, name: impl Into<Cow<'a, [u8]>>) -> Entry<'a> {
        Entry {
            va: value,
            section: 0,
            offset: u32::try_from(value).unwrap_or(0),
            name: name.into(),
            function: false,
            inline: false,
            origin: Cow::Borrowed(ABSOLUTE),
        }
    }

    /// A symbol that the linker defines at the image's `base`.
    pub fn at_base(base: u64, name: impl Into<Cow<'a, [u8]>>) -> Entry<'a> {
        Entry {
            va: base,
            section: 0,
            offset: 0,
            name: name.into(),
            function: false,
            inline: false,
            origin: Cow::Borrowed(LINKER_DEFINED),
        }
    }

    /// The same, of a function (`inline`: one any object's copy does for).
    pub fn of_function(self, inline: bool) -> Entry<'a> {
        Entry {
            function: true,
            inline,
            ..self
        }
    }
}

/// Lines, and the order they are written in.
pub(super) struct Ordered<'a> {
    pub entries: Vec<Entry<'a>>,
    /// Each line's index in `entries`, in order.
    pub order: Vec<usize>,
}

impl<'a> Ordered<'a> {
    /// The publics in link.exe's order: by section and address, then name;
    /// in section 0, the absolute symbols by value, then the linker's at
    /// the image base (`___ImageBase`), whatever the values (x86's
    /// `___guard_flags`, 0x10017500, before an image base of 0x400000).
    pub fn publics(entries: Vec<Entry<'a>>) -> Ordered<'a> {
        let key = |e: &Entry<'_>| {
            let at = if e.section == 0 && e.origin != ABSOLUTE {
                u64::MAX
            } else {
                e.va
            };
            (u128::from(e.section) << 64) | u128::from(at)
        };
        let keys = entries.iter().map(key).collect();
        let order = order_by(keys, |a, b| entries[a].name.cmp(&entries[b].name));
        Ordered { entries, order }
    }
}

/// The indices of `keys` in the order of the keys, then of `tie` (a total
/// order of the indices of equal keys), then of the indices: as a stable
/// sort by both would order them. (Small keys sorted, on every core, not
/// the lines themselves.)
pub(super) fn order_by(
    keys: Vec<u128>,
    tie: impl Fn(usize, usize) -> std::cmp::Ordering,
) -> Vec<usize> {
    let mut keyed: Vec<(u128, usize)> = keys.into_iter().zip(0..).collect();
    turbonop_par::sort_by(&mut keyed, Ord::cmp);
    let mut order: Vec<usize> = keyed.iter().map(|&(_, i)| i).collect();
    // (Each run of equal keys by `tie`: its indices are in order, and the
    // sort is stable.)
    let mut start = 0;
    while start < keyed.len() {
        let key = keyed[start].0;
        let end = start
            + keyed[start..]
                .iter()
                .take_while(|&&(k, _)| k == key)
                .count();
        if end - start > 1 {
            order[start..end].sort_by(|&a, &b| tie(a, b));
        }
        start = end;
    }
    order
}

/// The fewest lines formatted as one part, on one thread.
const LINES_PER_PART: usize = 4096;

/// The width a name is padded to.
const NAME_WIDTH: usize = 26;

/// The lines of `entries`: " 0001:00000000       name  0000000140001000 f i origin"
/// (a 32-bit image's addresses, not `wide`, in 8 digits), in parts, in
/// order: formatted on every core.
pub(super) fn write_entries(lines: &Ordered<'_>, wide: bool) -> Vec<Vec<u8>> {
    let width = if wide { 16 } else { 8 };
    let entries = &lines.entries;
    turbonop_par::map_chunks(&lines.order, LINES_PER_PART, |part| {
        let part = || part.iter().filter_map(|&i| entries.get(i));
        let size: usize = part().map(|e| line_size(e, width)).sum();
        let mut text = Vec::with_capacity(size);
        for e in part() {
            write_line(&mut text, e, width);
        }
        vec![text]
    })
}

/// How long `e`'s line is, about (exactly, but for its name's escapes and
/// an address wider than `width` digits).
fn line_size(e: &Entry<'_>, width: usize) -> usize {
    // " ssss:oooooooo       ", the name padded, " ", the address,
    // " f i ", the origin, CRLF.
    21 + e.name.len().max(NAME_WIDTH) + 1 + width + 5 + e.origin.len() + 2
}

/// Writes `e`'s line, its address in at least `width` digits.
fn write_line(out: &mut Vec<u8>, e: &Entry<'_>, width: usize) {
    out.push(b' ');
    hex(out, u64::from(e.section), 4);
    out.push(b':');
    hex(out, u64::from(e.offset), 8);
    out.extend_from_slice(b"       ");
    let written = escaped(out, &e.name);
    out.extend(std::iter::repeat_n(
        b' ',
        NAME_WIDTH.saturating_sub(written),
    ));
    out.push(b' ');
    hex(out, e.va, width);
    out.extend_from_slice(&[
        b' ',
        if e.function { b'f' } else { b' ' },
        b' ',
        if e.inline { b'i' } else { b' ' },
        b' ',
    ]);
    out.extend_from_slice(e.origin.as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// Writes `value` in lowercase hexadecimal, in at least `width` digits (as
/// `{:0width$x}` does).
fn hex(out: &mut Vec<u8>, value: u64, width: usize) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [b'0'; 16];
    let mut rest = value;
    let mut at = digits.len();
    while rest != 0 && at > 0 {
        at -= 1;
        digits[at] = DIGITS[usize::from(u8::try_from(rest & 0xF).unwrap_or(0))];
        rest >>= 4;
    }
    let significant = digits.len() - at;
    out.extend(std::iter::repeat_n(b'0', width.saturating_sub(significant)));
    out.extend_from_slice(&digits[at..]);
}

/// Writes a name as link.exe prints it: a control character (the null
/// thunks' 0x7F) as a backslash and three octal digits. Returns how many
/// bytes that took.
fn escaped(out: &mut Vec<u8>, name: &[u8]) -> usize {
    let is_control = |b: u8| b < 0x20 || b == 0x7F;
    if !name.iter().copied().any(is_control) {
        out.extend_from_slice(name);
        return name.len();
    }
    let before = out.len();
    for &b in name {
        if is_control(b) {
            out.extend_from_slice(&[
                b'\\',
                b'0' + (b >> 6),
                b'0' + ((b >> 3) & 7),
                b'0' + (b & 7),
            ]);
        } else {
            out.push(b);
        }
    }
    out.len() - before
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lines of `lines`, in order.
    fn in_order<'l>(lines: &'l Ordered<'_>) -> impl Iterator<Item = &'l Entry<'l>> {
        lines.order.iter().filter_map(|&i| lines.entries.get(i))
    }

    /// `e`'s line as the standard formatting writes it (as the map's lines
    /// were written before [`write_line`]).
    fn formatted(e: &Entry<'_>, width: usize) -> Vec<u8> {
        let mut name = String::new();
        for &b in e.name.iter() {
            if b < 0x20 || b == 0x7F {
                name.push_str(&format!("\\{b:03o}"));
            } else {
                name.push(char::from(b));
            }
        }
        let pad = NAME_WIDTH.saturating_sub(name.len());
        format!(
            " {:04x}:{:08x}       {name}{} {:0width$x} {} {} {}\r\n",
            e.section,
            e.offset,
            " ".repeat(pad),
            e.va,
            if e.function { 'f' } else { ' ' },
            if e.inline { 'i' } else { ' ' },
            e.origin
        )
        .into_bytes()
    }

    #[test]
    fn lines_are_as_standard_formatting_writes_them() {
        let names: [&[u8]; 5] = [
            b"",
            b"main",
            b"\x7fkernel32_NULL_THUNK_DATA_DLA",
            b"a_name_longer_than_the_twenty_six_it_is_padded_to",
            b"tab\there\x01",
        ];
        let values = [
            0u64,
            1,
            0xF,
            0x10,
            0x1_4000_1000,
            u64::from(u32::MAX),
            u64::MAX,
        ];
        for name in names {
            for &va in &values {
                for (function, inline) in [(false, false), (true, false), (true, true)] {
                    let e = Entry {
                        va,
                        section: u16::try_from(va & 0xFFFF).unwrap_or(0),
                        offset: u32::try_from(va & 0xFFFF_FFFF).unwrap_or(0),
                        name: Cow::Borrowed(name),
                        function,
                        inline,
                        origin: Cow::Borrowed("lib:object.obj"),
                    };
                    for width in [8, 16] {
                        let mut ours = Vec::new();
                        write_line(&mut ours, &e, width);
                        assert_eq!(ours, formatted(&e, width));
                    }
                }
            }
        }
    }

    #[test]
    fn parts_are_in_order() {
        let count = 3 * u64::try_from(LINES_PER_PART).unwrap_or(0);
        let entries: Vec<Entry<'_>> = (0..count)
            .map(|i| Entry::absolute(count - i, b"x".as_slice()))
            .collect();
        let lines = Ordered::publics(entries);
        let joined: Vec<u8> = write_entries(&lines, true).concat();
        let expected: Vec<u8> = in_order(&lines).flat_map(|e| formatted(e, 16)).collect();
        assert_eq!(joined, expected);
        assert!(in_order(&lines).map(|e| e.va).is_sorted());
    }

    /// The order is a stable sort's by the key, then the tie's.
    #[test]
    fn the_order_is_a_stable_sorts() {
        // (Keys with many ties; ties by a coarser key, some of them equal
        // too.)
        let keys: Vec<u128> = (0..100_000u128).map(|i| (i * 7919) % 97).collect();
        let tie = |i: usize| (i * 31) % 5;
        let order = order_by(keys.clone(), |a, b| tie(a).cmp(&tie(b)));
        let mut expected: Vec<usize> = (0..keys.len()).collect();
        expected.sort_by(|&a, &b| keys[a].cmp(&keys[b]).then(tie(a).cmp(&tie(b))));
        assert_eq!(order, expected);
    }
}
