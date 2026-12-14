//! A map's lines: one for each symbol.

use std::fmt::Write as _;

/// One line of the publics or the statics.
pub(super) struct Entry {
    /// The address (VA), what the lines are sorted by (after the section).
    pub va: u64,
    /// "section:offset" (section 0 for an absolute symbol).
    pub section: u16,
    pub offset: u32,
    pub name: Vec<u8>,
    /// Whether it is a function (`f`).
    pub function: bool,
    /// Whether it is one any object's copy does for (`i`).
    pub inline: bool,
    /// The library and object, or what else made it.
    pub origin: String,
}

/// The origin of an absolute symbol.
const ABSOLUTE: &str = "<absolute>";

/// The origin of a symbol the linker defines.
pub(super) const LINKER_DEFINED: &str = "<linker-defined>";

impl Entry {
    /// A symbol that is the number `value`.
    pub fn absolute(value: u64, name: &[u8]) -> Entry {
        Entry {
            va: value,
            section: 0,
            offset: u32::try_from(value).unwrap_or(0),
            name: name.to_vec(),
            function: false,
            inline: false,
            origin: ABSOLUTE.to_owned(),
        }
    }

    /// A symbol that the linker defines at the image's `base`.
    pub fn at_base(base: u64, name: &[u8]) -> Entry {
        Entry {
            va: base,
            section: 0,
            offset: 0,
            name: name.to_vec(),
            function: false,
            inline: false,
            origin: LINKER_DEFINED.to_owned(),
        }
    }

    /// The same, of a function (`inline`: one any object's copy does for).
    pub fn of_function(self, inline: bool) -> Entry {
        Entry {
            function: true,
            inline,
            ..self
        }
    }
}

/// Publics and statics in link.exe's order: by section and address, then
/// name; in section 0, the absolute symbols by value, then the linker's
/// at the image base (`___ImageBase`), whatever the values (x86's
/// `___guard_flags`, 0x10017500, before an image base of 0x400000).
pub(super) fn sort(v: &mut Vec<Entry>) {
    let key = |e: &Entry| {
        let at = if e.section == 0 && e.origin != ABSOLUTE {
            u64::MAX
        } else {
            e.va
        };
        (e.section, at)
    };
    turbonop_par::sort_by(v, |a, b| (key(a), &a.name).cmp(&(key(b), &b.name)));
}

/// The lines of `entries`: " 0001:00000000       name  0000000140001000 f i origin"
/// (a 32-bit image's addresses, not `wide`, in 8 digits).
pub(super) fn write_entries(out: &mut Vec<u8>, entries: &[Entry], wide: bool) {
    // (Formatted on every core: an LLVM link's map has a million lines.)
    let parts = turbonop_par::map_chunks(entries, 4096, |part| {
        let mut text = Vec::new();
        for e in part {
            let _ = write!(
                Bytes(&mut text),
                " {:04x}:{:08x}       ",
                e.section,
                e.offset
            );
            let name = escaped(&e.name);
            text.extend_from_slice(&name);
            text.extend(std::iter::repeat_n(
                b' ',
                26usize.saturating_sub(name.len()),
            ));
            let width = if wide { 16 } else { 8 };
            let _ = write!(
                Bytes(&mut text),
                " {:0width$x} {} {} {}\r\n",
                e.va,
                if e.function { 'f' } else { ' ' },
                if e.inline { 'i' } else { ' ' },
                e.origin
            );
        }
        vec![text]
    });
    for p in parts {
        out.extend_from_slice(&p);
    }
}

/// A name as link.exe prints it: a control character (the null thunks'
/// 0x7F) as a backslash and three octal digits.
fn escaped(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for &b in name {
        if b < 0x20 || b == 0x7F {
            out.extend_from_slice(format!("\\{b:03o}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// A `fmt::Write` into bytes.
struct Bytes<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for Bytes<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}
