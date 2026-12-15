//! Sections' attributes as they're asked for: `/SECTION`'s, or a `.def` file's.

use super::values::parse_number;
use crate::object::scn;

/// `/SECTION:name,attributes[,ALIGN=n]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionAttributes {
    /// The section's name.
    pub name: String,
    /// Characteristics set (`IMAGE_SCN_*`).
    pub set: u32,
    /// Characteristics cleared (`!`).
    pub clear: u32,
    /// Whether read, write or execute was given, though cleared after: the
    /// section's access is then what's given alone (`.data,E`: execute
    /// only; `.data,W!W`: none).
    pub replaces_access: bool,
    /// `ALIGN=n` after the attributes: where the section may start.
    pub align: Option<SectionAlign>,
    /// A letter link.exe doesn't take: LNK1137 if the image has the
    /// section.
    pub invalid: bool,
    /// `!P`: not paged (a `/DRIVER`'s `PAGE...` section too).
    pub not_paged: bool,
    /// The value as given (`.text,RX`), for LNK1137.
    pub given: String,
}

/// `/SECTION`'s `ALIGN=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionAlign {
    /// A power of 2, [`SectionAlign::LARGEST`] or less.
    To(u32),
    /// Anything else: LNK1137 if the image has the section.
    Invalid,
}

impl SectionAlign {
    /// The most a section can be aligned to: what Windows bases images on.
    pub const LARGEST: u32 = 0x1_0000;

    /// Whether link.exe takes it in an image whose sections are aligned to
    /// `section_align`.
    pub fn is_valid(self, section_align: u32) -> bool {
        matches!(self, SectionAlign::To(n) if n >= section_align)
    }
}

impl SectionAttributes {
    /// Parses `/SECTION`'s value: a name, its attributes' letters, and
    /// `ALIGN=n`. (Anything else in its place is ignored, as link.exe 14.52
    /// does; an `ALIGN=` in the letters' isn't one.)
    pub fn parse(v: &str) -> Result<SectionAttributes, String> {
        let mut parts = v.splitn(3, ',');
        let name = parts.next().unwrap_or_default();
        let mut s = SectionAttributes {
            name: name.to_owned(),
            set: 0,
            clear: 0,
            replaces_access: false,
            align: None,
            invalid: false,
            not_paged: false,
            given: v.to_owned(),
        };
        if let Some(p) = parts.next() {
            // (As link.exe 14.52: a `!` is for every letter after it, up to
            // the next `!`, so `!ES` is neither and `!W!S` is S; and the
            // last of a letter counts.)
            let mut not = false;
            for c in p.chars() {
                let bit = match c.to_ascii_uppercase() {
                    '!' => {
                        not = !not;
                        continue;
                    }
                    'D' => scn::MEM_DISCARDABLE,
                    'E' => scn::MEM_EXECUTE,
                    // (Not paged, `!P`: a `/DRIVER`'s section kept in
                    // memory, `PAGE...` too.)
                    'P' => {
                        s.not_paged = not;
                        0
                    }
                    'K' => {
                        s.set &= !scn::MEM_NOT_CACHED;
                        if not {
                            s.set |= scn::MEM_NOT_CACHED;
                        }
                        0
                    }
                    // (Taken, and nothing done.)
                    'N' => 0,
                    'R' => scn::MEM_READ,
                    'S' => scn::MEM_SHARED,
                    'W' => scn::MEM_WRITE,
                    // (Another: LNK1137 if the image has the section, said
                    // when its attributes are given it.)
                    _ => {
                        s.invalid = true;
                        0
                    }
                };
                if not {
                    s.clear |= bit;
                    s.set &= !bit;
                } else {
                    s.set |= bit;
                    s.clear &= !bit;
                    s.replaces_access |= bit & scn::ACCESS != 0;
                }
            }
        }
        if let Some((option, value)) = parts.next().and_then(|p| p.split_once('='))
            && option.eq_ignore_ascii_case("align")
        {
            let n = parse_number(value).and_then(|n| u32::try_from(n).ok());
            s.align = Some(
                n.filter(|n| n.is_power_of_two() && *n <= SectionAlign::LARGEST)
                    .map_or(SectionAlign::Invalid, SectionAlign::To),
            );
        }
        Ok(s)
    }
}
