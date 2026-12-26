//! Macros: `.debug_macro` (DWARF 5, and GNU's before it, which is version
//! 4 of the same), and `.debug_macinfo` (DWARF 2 to 4). A unit's are a list
//! of entries, in the order the preprocessor met them; one of
//! `.debug_macro` may import others, which units share.
//!
//! A malformed list ends where the damage is.

use alloc::vec::Vec;

use crate::consts::*;
use crate::{Reader, Sections};

/// One thing the preprocessor did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacroEntry<'d> {
    /// `#define`: the text after it, with one space between the name (and
    /// its parameters) and the body. The line is 0 for one the compiler
    /// defines itself.
    Define {
        /// Its line.
        line: u64,
        /// What follows `#define`.
        text: &'d [u8],
    },
    /// `#undef`.
    Undefine {
        /// Its line.
        line: u64,
        /// The macro's name.
        name: &'d [u8],
    },
    /// The entries after it, to its [`MacroEntry::EndFile`], are a file's.
    StartFile {
        /// The line that includes it.
        line: u64,
        /// Its index in the line table's files.
        file: u64,
    },
    /// The end of a file.
    EndFile,
    /// The entries at this offset of `.debug_macro` belong here.
    Import(u64),
    /// Something that says nothing here: a string or entries of a
    /// supplementary file, or a vendor's own.
    Other,
}

/// A list of macro entries, being read.
#[derive(Clone, Debug)]
pub struct Macros<'d> {
    s: Sections<'d>,
    reader: Reader<'d>,
    /// Whether it is `.debug_macinfo`'s.
    old: bool,
    dwarf64: bool,
    line_table: Option<u64>,
    str_offsets_base: u64,
    /// The forms of the operands of opcodes the header describes.
    operands: Vec<(u8, &'d [u8])>,
}

impl<'d> Macros<'d> {
    /// The list at `offset` of `.debug_macro`, of a unit whose string
    /// offsets start at `str_offsets_base`.
    pub fn new(s: &Sections<'d>, offset: u64, str_offsets_base: u64) -> Option<Self> {
        let at = usize::try_from(offset).ok()?;
        let mut r = Reader::new(s.macros, at, s.endian);
        if !(4..=5).contains(&r.uint(2)?) {
            return None;
        }
        let flags = r.u8()?;
        let dwarf64 = flags & 1 != 0;
        let line_table = if flags & 2 != 0 {
            Some(r.offset(dwarf64)?)
        } else {
            None
        };
        let mut operands = Vec::new();
        if flags & 4 != 0 {
            for _ in 0..r.u8()? {
                let opcode = r.u8()?;
                let count = r.uleb()?;
                operands.push((opcode, r.bytes(count)?));
            }
        }
        Some(Self {
            s: *s,
            reader: r,
            old: false,
            dwarf64,
            line_table,
            str_offsets_base,
            operands,
        })
    }

    /// The list at `offset` of `.debug_macinfo`.
    pub fn of_macinfo(s: &Sections<'d>, offset: u64) -> Option<Self> {
        let at = usize::try_from(offset).ok()?;
        (at < s.macinfo.len()).then(|| Self {
            s: *s,
            reader: Reader::new(s.macinfo, at, s.endian),
            old: true,
            dwarf64: false,
            line_table: None,
            str_offsets_base: 0,
            operands: Vec::new(),
        })
    }

    /// The line table its files are in, if it says.
    pub fn line_table(&self) -> Option<u64> {
        self.line_table
    }

    fn string_at(&self, offset: u64) -> Option<&'d [u8]> {
        Reader::new(self.s.str, usize::try_from(offset).ok()?, self.s.endian).cstr()
    }

    fn string_numbered(&self, index: u64) -> Option<&'d [u8]> {
        let width: usize = if self.dwarf64 { 8 } else { 4 };
        let at = index.checked_mul(width as u64)?;
        let at = usize::try_from(self.str_offsets_base.checked_add(at)?).ok()?;
        let offset = Reader::new(self.s.str_offsets, at, self.s.endian).uint(width)?;
        self.string_at(offset)
    }

    /// Passes over an operand of `form`.
    fn skip(&mut self, form: u8) -> Option<()> {
        let r = &mut self.reader;
        let size = match u16::from(form) {
            DW_FORM_FLAG_PRESENT => 0,
            DW_FORM_DATA1 | DW_FORM_FLAG | DW_FORM_STRX1 => 1,
            DW_FORM_DATA2 | DW_FORM_STRX2 => 2,
            DW_FORM_STRX3 => 3,
            DW_FORM_DATA4 | DW_FORM_STRX4 => 4,
            DW_FORM_DATA8 => 8,
            DW_FORM_DATA16 => 16,
            DW_FORM_SEC_OFFSET | DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_STRP_SUP => {
                if self.dwarf64 { 8 } else { 4 }
            }
            DW_FORM_UDATA | DW_FORM_STRX => return r.uleb().map(|_| ()),
            DW_FORM_SDATA => return r.sleb().map(|_| ()),
            DW_FORM_STRING => return r.cstr().map(|_| ()),
            DW_FORM_BLOCK => r.uleb()?,
            DW_FORM_BLOCK1 => r.uint(1)?,
            DW_FORM_BLOCK2 => r.uint(2)?,
            DW_FORM_BLOCK4 => r.uint(4)?,
            _ => return None,
        };
        r.bytes(size).map(|_| ())
    }

    /// The next entry; none at the end, or at damage.
    fn read(&mut self) -> Option<MacroEntry<'d>> {
        let opcode = self.reader.u8()?;
        let said = |line, text, defines| {
            if defines {
                MacroEntry::Define { line, text }
            } else {
                MacroEntry::Undefine { line, name: text }
            }
        };
        match opcode {
            0 => None,
            DW_MACRO_DEFINE | DW_MACRO_UNDEF => {
                let (line, text) = (self.reader.uleb()?, self.reader.cstr()?);
                Some(said(line, text, opcode == DW_MACRO_DEFINE))
            }
            DW_MACRO_START_FILE => Some(MacroEntry::StartFile {
                line: self.reader.uleb()?,
                file: self.reader.uleb()?,
            }),
            DW_MACRO_END_FILE => Some(MacroEntry::EndFile),
            DW_MACINFO_VENDOR_EXT if self.old => {
                self.reader.uleb()?;
                self.reader.cstr()?;
                Some(MacroEntry::Other)
            }
            _ if self.old => None,
            DW_MACRO_DEFINE_STRP | DW_MACRO_UNDEF_STRP => {
                let (line, at) = (self.reader.uleb()?, self.reader.offset(self.dwarf64)?);
                let text = self.string_at(at)?;
                Some(said(line, text, opcode == DW_MACRO_DEFINE_STRP))
            }
            DW_MACRO_DEFINE_STRX | DW_MACRO_UNDEF_STRX => {
                let (line, index) = (self.reader.uleb()?, self.reader.uleb()?);
                let text = self.string_numbered(index)?;
                Some(said(line, text, opcode == DW_MACRO_DEFINE_STRX))
            }
            DW_MACRO_IMPORT => Some(MacroEntry::Import(self.reader.offset(self.dwarf64)?)),
            DW_MACRO_DEFINE_SUP | DW_MACRO_UNDEF_SUP => {
                self.reader.uleb()?;
                self.reader.offset(self.dwarf64)?;
                Some(MacroEntry::Other)
            }
            DW_MACRO_IMPORT_SUP => {
                self.reader.offset(self.dwarf64)?;
                Some(MacroEntry::Other)
            }
            _ => {
                let forms = self.operands.iter().find(|o| o.0 == opcode)?.1;
                for &form in forms {
                    self.skip(form)?;
                }
                Some(MacroEntry::Other)
            }
        }
    }
}

impl<'d> Iterator for Macros<'d> {
    type Item = MacroEntry<'d>;

    fn next(&mut self) -> Option<MacroEntry<'d>> {
        let entry = self.read();
        if entry.is_none() {
            // (Nothing is read after the end.)
            self.reader = Reader::new(&[], 0, self.s.endian);
        }
        entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_core::Endian;

    #[test]
    fn entries_of_every_kind() {
        let mut data = alloc::vec![5, 0, 0b110, 0x40, 0, 0, 0];
        // Opcode 0xE0 has a number and a string.
        data.extend([1, 0xE0, 2, 0x0F, 0x08]);
        data.extend(b"\x03\x00\x01");
        data.extend(b"\x01\x07ONE 1\0");
        data.extend(b"\x05\x08\x04\0\0\0");
        data.extend(b"\x0B\x09\x01");
        data.extend(b"\xE0\x85\x01x\0");
        data.extend(b"\x07\x99\0\0\0");
        data.extend(b"\x06\x0A\x04\0\0\0");
        data.extend(b"\x04\0\x01\x07AFTER\0");
        let mut s = Sections::new(Endian::Little);
        s.macros = &data;
        s.str = b"no\0\0TWO(a) a\0THREE\0";
        s.str_offsets = &[0, 0, 0, 0, 0, 0, 0, 0, 13, 0, 0, 0];
        let m = Macros::new(&s, 0, 4).unwrap();
        assert_eq!(m.line_table(), Some(0x40));
        let all: Vec<MacroEntry<'_>> = m.collect();
        assert_eq!(
            all,
            [
                MacroEntry::StartFile { line: 0, file: 1 },
                MacroEntry::Define {
                    line: 7,
                    text: b"ONE 1"
                },
                MacroEntry::Define {
                    line: 8,
                    text: b"TWO(a) a"
                },
                MacroEntry::Define {
                    line: 9,
                    text: b"THREE"
                },
                MacroEntry::Other,
                MacroEntry::Import(0x99),
                MacroEntry::Undefine {
                    line: 10,
                    name: b"TWO(a) a"
                },
                MacroEntry::EndFile,
            ]
        );
        // (However it is cut, it ends.)
        for n in 0..data.len() {
            s.macros = &data[..n];
            let _ = Macros::new(&s, 0, 4).map(Iterator::count);
        }
    }

    #[test]
    fn macinfo() {
        let mut s = Sections::new(Endian::Little);
        s.macinfo = b"\0\x03\x00\x01\x01\x02A 1\0\x02\x03A\0\xFF\x01x\0\x04\0\x01";
        let all: Vec<MacroEntry<'_>> = Macros::of_macinfo(&s, 1).unwrap().collect();
        assert_eq!(
            all,
            [
                MacroEntry::StartFile { line: 0, file: 1 },
                MacroEntry::Define {
                    line: 2,
                    text: b"A 1"
                },
                MacroEntry::Undefine {
                    line: 3,
                    name: b"A"
                },
                MacroEntry::Other,
                MacroEntry::EndFile,
            ]
        );
        assert!(Macros::of_macinfo(&s, 99).is_none());
    }
}
