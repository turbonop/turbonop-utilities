//! A file's DWARF sections, by kind. A compressed one is inflated when it
//! is asked for: those DIEs are read with (their strings, addresses, and
//! ranges among them) when the file is, several at once; line tables,
//! location lists, and the rest only by what reads them.

use std::borrow::Cow;
use std::sync::OnceLock;

use turbonop_core::Endian;
use turbonop_dwarf::Sections;

use crate::decompress::Compressed;

/// A section the reader knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Info,
    Types,
    Abbrev,
    Str,
    LineStr,
    StrOffsets,
    Addr,
    Ranges,
    Rnglists,
    /// A package's units' and type units' indexes.
    CuIndex,
    TuIndex,
    Loc,
    Loclists,
    Line,
    Aranges,
    Pubnames,
    Pubtypes,
    Names,
    Macro,
    Macinfo,
    GnuPubnames,
    GnuPubtypes,
    AppleNames,
    AppleTypes,
    AppleNamespaces,
    AppleObjc,
}

/// How many kinds there are.
const KINDS: usize = Kind::AppleObjc as usize + 1;
/// The kinds that aren't read with DIEs.
const APART: [Kind; 15] = [
    Kind::Loc,
    Kind::Loclists,
    Kind::Line,
    Kind::Aranges,
    Kind::Pubnames,
    Kind::Pubtypes,
    Kind::Names,
    Kind::Macro,
    Kind::Macinfo,
    Kind::GnuPubnames,
    Kind::GnuPubtypes,
    Kind::AppleNames,
    Kind::AppleTypes,
    Kind::AppleNamespaces,
    Kind::AppleObjc,
];

impl Kind {
    /// The kind of the section `name` (without its prefix).
    fn of(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"info" => Self::Info,
            b"types" => Self::Types,
            b"abbrev" => Self::Abbrev,
            b"str" => Self::Str,
            b"line_str" => Self::LineStr,
            b"str_offsets" | b"str_offs" => Self::StrOffsets,
            b"addr" => Self::Addr,
            b"ranges" => Self::Ranges,
            b"rnglists" => Self::Rnglists,
            b"cu_index" => Self::CuIndex,
            b"tu_index" => Self::TuIndex,
            b"loc" => Self::Loc,
            b"loclists" => Self::Loclists,
            b"line" => Self::Line,
            b"aranges" => Self::Aranges,
            b"pubnames" => Self::Pubnames,
            b"pubtypes" => Self::Pubtypes,
            b"names" => Self::Names,
            b"macro" => Self::Macro,
            b"macinfo" => Self::Macinfo,
            b"gnu_pubnames" => Self::GnuPubnames,
            b"gnu_pubtypes" => Self::GnuPubtypes,
            b"__apple_names" => Self::AppleNames,
            b"__apple_types" => Self::AppleTypes,
            b"__apple_namespac" => Self::AppleNamespaces,
            b"__apple_objc" => Self::AppleObjc,
            _ => return None,
        })
    }
}

/// A section's contents: as they are, or compressed, and inflated once
/// (`None` if damaged).
pub(super) enum Contents<'d> {
    Plain(Cow<'d, [u8]>),
    Compressed(Compressed<'d>, OnceLock<Option<Vec<u8>>>),
}

impl<'d> Contents<'d> {
    pub(super) fn compressed(c: Compressed<'d>) -> Self {
        Self::Compressed(c, OnceLock::new())
    }

    fn get(&self) -> Option<&[u8]> {
        match self {
            Self::Plain(d) => Some(d),
            Self::Compressed(c, inflated) => inflated.get_or_init(|| c.inflate()).as_deref(),
        }
    }
}

/// A file's sections: each kind's, in the file's order (of several of a
/// kind, the last that isn't damaged counts).
#[derive(Default)]
pub(super) struct DebugSections<'d>([Vec<Contents<'d>>; KINDS]);

impl<'d> DebugSections<'d> {
    /// `sections` (names without their prefixes), those DIEs are read with
    /// inflated.
    pub(super) fn new(sections: Vec<(&'d [u8], Contents<'d>)>) -> Self {
        let mut out = Self::default();
        for (name, contents) in sections {
            if let Some(kind) = Kind::of(name) {
                out.0[kind as usize].push(contents);
            }
        }
        out.inflate(|kind| !APART.iter().any(|&k| k as usize == kind));
        out
    }

    /// Whether there are none.
    pub(super) fn is_empty(&self) -> bool {
        self.0.iter().all(Vec::is_empty)
    }

    /// The section of `kind`, if the file has it (and it isn't damaged).
    pub(super) fn get(&self, kind: Kind) -> Option<&[u8]> {
        self.0[kind as usize].iter().rev().find_map(Contents::get)
    }

    /// How many bytes the sections DIEs are read with hold.
    pub(super) fn die_bytes(&self) -> u64 {
        let kinds = self.0.iter().take(APART[0] as usize).flatten();
        kinds.fold(0, |n, c| {
            n.saturating_add(c.get().map_or(0, <[u8]>::len) as u64)
        })
    }

    /// The sections for the DWARF reader: those DIEs are read with, those
    /// of `more`, and what others needn't be inflated.
    pub(super) fn reader(&self, endian: Endian, more: &[Kind]) -> Sections<'_> {
        let get = |kind| self.get(kind).unwrap_or_default();
        let apart = |kind: Kind| match self.0[kind as usize].as_slice() {
            [] => &[],
            [Contents::Plain(d)] => &d[..],
            _ if more.contains(&kind) => get(kind),
            _ => &[],
        };
        Sections {
            endian,
            info: get(Kind::Info),
            types: get(Kind::Types),
            abbrev: get(Kind::Abbrev),
            str: get(Kind::Str),
            line_str: get(Kind::LineStr),
            str_offsets: get(Kind::StrOffsets),
            addr: get(Kind::Addr),
            ranges: get(Kind::Ranges),
            rnglists: get(Kind::Rnglists),
            loc: apart(Kind::Loc),
            loclists: apart(Kind::Loclists),
            line: apart(Kind::Line),
            aranges: apart(Kind::Aranges),
            pubnames: apart(Kind::Pubnames),
            pubtypes: apart(Kind::Pubtypes),
            names: apart(Kind::Names),
            macros: apart(Kind::Macro),
            macinfo: apart(Kind::Macinfo),
            gnu_pubnames: apart(Kind::GnuPubnames),
            gnu_pubtypes: apart(Kind::GnuPubtypes),
            apple_names: apart(Kind::AppleNames),
            apple_types: apart(Kind::AppleTypes),
            apple_namespaces: apart(Kind::AppleNamespaces),
            apple_objc: apart(Kind::AppleObjc),
        }
    }

    /// Every section for the DWARF reader.
    pub(super) fn whole(&self, endian: Endian) -> Sections<'_> {
        self.inflate(|_| true);
        self.reader(endian, &APART)
    }

    /// Inflates the sections of the kinds (by number) `wanted` says, at
    /// once.
    fn inflate(&self, wanted: impl Fn(usize) -> bool) {
        let compressed: Vec<(&Contents<'d>, u64)> = (self.0.iter().enumerate())
            .filter(|&(kind, _)| wanted(kind))
            .flat_map(|(_, sections)| sections)
            .filter_map(|c| match c {
                Contents::Compressed(z, inflated) if inflated.get().is_none() => {
                    Some((c, z.data_len()))
                }
                _ => None,
            })
            .collect();
        turbonop_par::map_costed(
            compressed.len(),
            |i| compressed[i].1,
            |i| {
                compressed[i].0.get();
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gnu(text: &[u8]) -> Vec<u8> {
        let mut out = b"ZLIB".to_vec();
        out.extend((text.len() as u64).to_be_bytes());
        out.extend(miniz_oxide::deflate::compress_to_vec_zlib(text, 6));
        out
    }

    #[test]
    fn only_the_sections_asked_for_are_inflated() {
        let (info, line, loc) = (gnu(b"info's"), gnu(b"line's"), gnu(b"loc's"));
        let compressed = |d: &'static [u8]| Contents::compressed(Compressed::gnu(d).unwrap());
        let leak = |d: Vec<u8>| -> &'static [u8] { d.leak() };
        let s = DebugSections::new(vec![
            (b"info", compressed(leak(info))),
            (b"line", compressed(leak(line))),
            (b"loc", compressed(leak(loc))),
            (b"aranges", Contents::Plain(Cow::Borrowed(b"aranges'"))),
        ]);
        let inflated = |kind: Kind| match &s.0[kind as usize][0] {
            Contents::Compressed(_, inflated) => inflated.get().is_some(),
            Contents::Plain(_) => true,
        };
        assert!(inflated(Kind::Info));
        let r = s.reader(Endian::Little, &[]);
        assert_eq!(
            (r.info, r.line, r.loc),
            (&b"info's"[..], &b""[..], &b""[..])
        );
        assert_eq!(r.aranges, b"aranges'");
        assert!(!inflated(Kind::Line) && !inflated(Kind::Loc));
        assert_eq!(s.reader(Endian::Little, &[Kind::Line]).line, b"line's");
        assert!(inflated(Kind::Line) && !inflated(Kind::Loc));
        assert_eq!(s.whole(Endian::Little).loc, b"loc's");
        assert!(inflated(Kind::Loc));
    }

    #[test]
    fn a_damaged_section_gives_way_to_the_one_before() {
        let mut damaged = gnu(b"second");
        let last = damaged.len() - 1;
        damaged[last] ^= 0xFF;
        let s = DebugSections::new(vec![
            (b"line", Contents::Plain(Cow::Borrowed(b"first"))),
            (
                b"line",
                Contents::compressed(Compressed::gnu(&damaged).unwrap()),
            ),
        ]);
        assert_eq!(s.reader(Endian::Little, &[Kind::Line]).line, b"first");
    }
}
