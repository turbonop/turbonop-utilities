//! A COFF object, read once into what the link needs: its sections (with
//! their COMDAT selections), its symbols (one entry per symbol table
//! record, so that relocations' symbol indices index it directly), and
//! its directives. Names, contents and relocations are offsets into the
//! input's bytes ([`Object::bytes`]), which live as long as the link
//! (`'static`: inputs are never unmapped); they are validated once, as the
//! object is read, so their accessors can't fail.

mod damage;
mod parse;
mod section_kinds;

use crate::index::{List, SectionId, SymbolId};
use turbonop_coff::StorageClass;
use turbonop_coff::raw::Relocation;
use turbonop_coff_object::ObjectFile;
use turbonop_core::read_slice_at;

use crate::args::Arg;
use crate::diagnostic::Code;

/// `IMAGE_SCN_*` characteristics, and what the link makes of them.
pub mod scn {
    pub use turbonop_coff::section_characteristics::*;

    /// What a section's memory may be used for.
    pub const ACCESS: u32 = MEM_READ | MEM_WRITE | MEM_EXECUTE;

    /// What an image's section header keeps of a section's characteristics.
    pub const OUTPUT_MASK: u32 = CNT_CODE
        | CNT_INITIALIZED_DATA
        | CNT_UNINITIALIZED_DATA
        | MEM_DISCARDABLE
        | MEM_NOT_CACHED
        | MEM_NOT_PAGED
        | MEM_SHARED
        | MEM_EXECUTE
        | MEM_READ
        | MEM_WRITE;

    /// Code.
    pub const CODE: u32 = CNT_CODE | MEM_EXECUTE | MEM_READ;

    /// Data that is only read.
    pub const READ_ONLY_DATA: u32 = CNT_INITIALIZED_DATA | MEM_READ;

    /// Data that is read and written.
    pub const DATA: u32 = CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE;
}

/// A COMDAT section's selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Only one may be defined (`NODUPLICATES`).
    NoDuplicates,
    /// Any one (`ANY`).
    Any,
    /// Any one, if all are the same size (`SAME_SIZE`).
    SameSize,
    /// Any one, if all are identical (`EXACT_MATCH`).
    ExactMatch,
    /// Kept if and only if `section` is (`ASSOCIATIVE`: unwind data,
    /// debug information, of a COMDAT function). 0-based.
    Associative(SectionId),
    /// The largest (`LARGEST`).
    Largest,
    /// Another value (0, `NEWEST`): as link.exe takes it, good for a section
    /// with no second copy.
    Other(u8),
}

/// Which copy of a COMDAT is kept, of one defined and a later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The first: the later one is dropped.
    First,
    /// The later one, in the first's place.
    Later,
    /// The first, and the later one is an error (LNK2005).
    Duplicate,
    /// Neither: their selections allow no second copy (LNK1163).
    Invalid,
}

/// What choosing between two copies of a COMDAT depends on.
#[derive(Clone, Copy, Debug)]
pub struct ComdatCopy {
    /// Its selection.
    pub selection: Selection,
    /// The checksum in its section's definition.
    pub checksum: u32,
    /// Its section's size.
    pub size: u32,
}

impl ComdatCopy {
    /// Which of this copy, the one defined, and `later` link.exe 14.52 keeps.
    /// The first one's selection decides, and a later one of another is a
    /// duplicate, but that `LARGEST` goes with any. (`SAME_SIZE` compares
    /// the checksums, as `EXACT_MATCH` does, and not the sizes.)
    pub fn choose(self, later: ComdatCopy) -> Choice {
        match self.selection {
            Selection::Largest if later.size > self.size => Choice::Later,
            Selection::Largest => Choice::First,
            first if first != later.selection && later.selection != Selection::Largest => {
                Choice::Duplicate
            }
            Selection::Any if later.selection == Selection::Largest => Choice::Later,
            Selection::Any => Choice::First,
            Selection::SameSize | Selection::ExactMatch if self.checksum == later.checksum => {
                Choice::First
            }
            Selection::SameSize
            | Selection::ExactMatch
            | Selection::NoDuplicates
            // (An associative section's symbols lead nothing: not here.)
            | Selection::Associative(_) => Choice::Duplicate,
            Selection::Other(_) => Choice::Invalid,
        }
    }
}

/// A range of an object's bytes: where it starts, and how long it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Span {
    offset: u32,
    len: u32,
}

impl Span {
    /// Where `part` (a part of `bytes`, or empty) is in `bytes`.
    fn of(bytes: &[u8], part: &[u8]) -> Option<Span> {
        if part.is_empty() {
            return Some(Span::default());
        }
        let offset = part.as_ptr().addr().checked_sub(bytes.as_ptr().addr())?;
        let end = offset.checked_add(part.len())?;
        (end <= bytes.len()).then_some(Span {
            offset: u32::try_from(offset).ok()?,
            len: u32::try_from(part.len()).ok()?,
        })
    }

    /// The bytes of `bytes` it covers (empty if it doesn't fit, which
    /// [`Object::parse`] has made sure never happens).
    #[inline]
    fn get(self, bytes: &[u8]) -> &[u8] {
        let start = self.offset as usize;
        bytes
            .get(start..start + self.len as usize)
            .unwrap_or_default()
    }
}

/// One section of an object.
#[derive(Clone, Debug)]
pub struct Section {
    /// Its name (`.text$mn`), in the object's bytes.
    name: Span,
    /// Its characteristics.
    pub characteristics: u32,
    /// Where its contents are in the object's bytes (`size` of them; none
    /// for uninitialized data).
    data_offset: u32,
    /// Its size (for uninitialized data, the size it occupies).
    pub size: u32,
    /// Its relocations' offset in the object's bytes, and their count.
    relocations: Span,
    /// For a COMDAT, its selection.
    pub comdat: Option<Selection>,
    /// Its contents' checksum, as its definition (the section symbol's
    /// auxiliary record) gives it: 0 without one.
    pub checksum: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Section>() == 40);

impl Section {
    /// Its name (`.text$mn`).
    #[inline]
    pub fn name(&self, object: &Object) -> &'static [u8] {
        self.name.get(object.bytes)
    }

    /// Its contents (empty for uninitialized data).
    #[inline]
    pub fn data(&self, object: &Object) -> &'static [u8] {
        if self.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
            return &[];
        }
        Span {
            offset: self.data_offset,
            len: self.size,
        }
        .get(object.bytes)
    }

    /// Its relocations.
    #[inline]
    pub fn relocations(&self, object: &Object) -> &'static [Relocation] {
        read_slice_at(
            object.bytes,
            u64::from(self.relocations.offset),
            u64::from(self.relocations.len),
        )
        .unwrap_or_default()
    }

    /// Its alignment in bytes (16 if none is given, as link.exe's).
    pub fn alignment(&self) -> u32 {
        match (self.characteristics & scn::ALIGN_MASK) >> scn::ALIGN_SHIFT {
            0 => scn::DEFAULT_ALIGNMENT,
            n => 1 << (n - 1),
        }
    }

    /// Whether the section is part of the image: not removed, not
    /// information for the linker or a debugger.
    pub fn is_image(&self, object: &Object) -> bool {
        self.characteristics & (scn::LNK_REMOVE | scn::LNK_INFO) == 0
            && !self.name(object).starts_with(b".debug$")
    }
}

/// What a symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// An auxiliary record, not a symbol.
    Aux,
    /// External, defined in `section` at `value`.
    Defined {
        /// The section.
        section: SectionId,
        /// Offset in the section.
        value: u32,
    },
    /// External, undefined.
    Undefined,
    /// External, common (uninitialized) data of this size.
    Common(u32),
    /// External or static, absolute.
    Absolute(u32),
    /// A weak external: if nothing defines the name, `default` (a
    /// symbol) is used. `search` is the auxiliary record's
    /// characteristics (1 no library search, 2 library search, 3 alias).
    Weak {
        /// The default.
        default: SymbolId,
        /// `IMAGE_WEAK_EXTERN_SEARCH_*`.
        search: u32,
    },
    /// Local to the object, defined in `section` at `value`
    /// (section symbols, statics, labels).
    Local {
        /// The section.
        section: SectionId,
        /// Offset in the section.
        value: u32,
    },
    /// Nothing the link uses (`.file`, debug symbols, `@feat.00`'s
    /// absolute value aside).
    Other,
}

/// One record of the symbol table.
#[derive(Clone, Copy, Debug)]
pub struct Symbol {
    /// Its name (empty for auxiliary records), in the object's bytes.
    name: Span,
    /// What it is.
    pub kind: SymbolKind,
    /// The `Type` field (0x20 for functions).
    pub ty: u16,
    /// The storage class.
    pub class: StorageClass,
    /// How many auxiliary records follow it (a section's definition has
    /// one).
    pub aux: u8,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Symbol>() == 24);

impl Symbol {
    /// Its name (empty for auxiliary records).
    #[inline]
    pub fn name(&self, object: &Object) -> &'static [u8] {
        self.name.get(object.bytes)
    }

    /// Whether the symbol is external (in the link's symbol table). An
    /// absolute symbol is external only by its storage class: `@feat.00`
    /// and `@comp.id` are static, a PCH object's `__@@_PchSym_` (cl's
    /// `/Yc`, turbonop-lib's precompiled-types member) is external.
    pub fn is_external(&self) -> bool {
        match self.kind {
            SymbolKind::Defined { .. }
            | SymbolKind::Undefined
            | SymbolKind::Common(_)
            | SymbolKind::Weak { .. } => true,
            SymbolKind::Absolute(_) => self.class == StorageClass::EXTERNAL,
            SymbolKind::Aux | SymbolKind::Local { .. } | SymbolKind::Other => false,
        }
    }
}

/// A COFF object, read.
#[derive(Debug)]
pub struct Object {
    /// The file's bytes, which its sections' and symbols' names, contents
    /// and relocations are in.
    pub bytes: &'static [u8],
    /// The machine.
    pub machine: turbonop_coff::Machine,
    /// The sections, in order (0-based; COFF numbers them from 1).
    pub sections: List<SectionId, Section>,
    /// The symbols, one per symbol table record.
    pub symbols: List<SymbolId, Symbol>,
    /// The external symbols' names' hashes ([`turbonop_hash::name_hash`]),
    /// in order: worked out as the object is read (on the thread that
    /// reads it), for the link's table of names. Taken (emptied) once the
    /// object's symbols are in the table.
    pub hashes: Vec<u32>,
    /// For each COMDAT section, its leader (the first symbol after its
    /// section symbol in it); none for another.
    pub comdat_leaders: List<SectionId, Option<SymbolId>>,
    /// The `.drectve` sections' options, in order.
    pub directives: Vec<Arg>,
    /// `@feat.00`'s value (`/SAFESEH`, `/GUARD:CF`, `/GUARD:EHCONT`
    /// compatibility bits), if present.
    pub feat_00: Option<u32>,
    /// `@comp.id`'s value: the tool that made the object (its product
    /// in the high 16 bits, its build in the low), for the Rich header.
    pub comp_id: Option<u32>,
    /// Each name (without its `$` suffix) and attributes its sections have
    /// (but those LNK4078 ignores: [`SECTION_ATTRIBUTES_IGNORED`]), once,
    /// in order, with the characteristics of the first section of them;
    /// not a `.drectve`'s or other `LNK_INFO` section's. Worked out as the
    /// object is read, for LNK4078.
    pub section_kinds: Vec<(&'static [u8], u32, u32)>,
    /// Each name (without its `$` suffix) its sections have, once, in order,
    /// with the characteristics of the first section of it.
    pub section_names: Vec<(&'static [u8], u32)>,
    /// The largest of its sections' alignments (1 without any), for
    /// LNK1164.
    pub largest_alignment: u32,
}

/// An object's external symbols by the section that defines them.
pub struct DefinedSymbols {
    /// Each one's section, its index, and its offset in the section: sorted.
    symbols: Vec<(SectionId, SymbolId, u32)>,
}

impl DefinedSymbols {
    pub fn of(object: &Object) -> DefinedSymbols {
        let symbols = object.symbols.enumerate();
        let mut symbols: Vec<(SectionId, SymbolId, u32)> = symbols
            .filter_map(|(i, sym)| match sym.kind {
                SymbolKind::Defined { section, value } => Some((section, i, value)),
                _ => None,
            })
            .collect();
        symbols.sort_unstable();
        DefinedSymbols { symbols }
    }

    /// Those that `object` (its object) defines in `section` (by index), in
    /// order, each with its offset in it.
    pub fn in_section<'a>(
        &'a self,
        object: &'a Object,
        section: SectionId,
    ) -> impl Iterator<Item = (&'a Symbol, u32)> {
        let from = self.symbols.partition_point(|s| s.0 < section);
        self.symbols[from..]
            .iter()
            .take_while(move |s| s.0 == section)
            .map(|&(_, i, value)| (&object.symbols[i], value))
    }
}

/// A section's characteristics with what it contains: initialized data, if
/// they don't say (as link.exe 14.52 takes them).
pub fn with_contents(characteristics: u32) -> u32 {
    let contents = scn::CNT_CODE | scn::CNT_INITIALIZED_DATA | scn::CNT_UNINITIALIZED_DATA;
    if characteristics & contents == 0 {
        characteristics | scn::CNT_INITIALIZED_DATA
    } else {
        characteristics
    }
}

/// The characteristics LNK4078 doesn't compare: alignment, `LNK_COMDAT`,
/// `LNK_INFO`, `LNK_REMOVE`.
pub const SECTION_ATTRIBUTES_IGNORED: u32 =
    scn::ALIGN_MASK | scn::LNK_COMDAT | scn::LNK_INFO | scn::LNK_REMOVE;

/// An object that can't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadObject {
    /// link.exe's error for it.
    pub code: Code,
    /// What it says.
    pub message: String,
}

impl BadObject {
    /// LNK1136, with what is wrong if link.exe has no better number for it.
    fn corrupt(why: String) -> BadObject {
        BadObject {
            code: Code::UNKNOWN_FILE_KIND,
            message: if why.is_empty() {
                "not a file of a known kind, or a damaged one".to_owned()
            } else {
                format!("not a file of a known kind, or a damaged one: {why}")
            },
        }
    }

    /// Something in it ends at `end`, past the end of the file.
    fn cannot_read(end: u64) -> BadObject {
        BadObject {
            code: Code::CUT_OFF_FILE,
            message: format!("the file is damaged: it ends before 0x{end:X}"),
        }
    }

    /// Its symbol table isn't all there, or a symbol or a name isn't one.
    fn symbol_table() -> BadObject {
        BadObject {
            code: Code::BAD_SYMBOL_TABLE,
            message: "the object's symbol table is damaged".to_owned(),
        }
    }
}

impl Object {
    /// Whether its `@feat.00` has the bit `feature`
    /// ([`turbonop_coff::object_features`]).
    pub fn has_feature(&self, feature: u32) -> bool {
        self.feat_00.is_some_and(|features| features & feature != 0)
    }

    /// Whether it was compiled with `/guard:cf`.
    pub fn is_guarded(&self) -> bool {
        self.has_feature(turbonop_coff::object_features::GUARD_CF)
    }

    /// Its symbol table's bytes and its string table's, as they are in the
    /// file.
    pub fn symbol_table_bytes(&self) -> [&'static [u8]; 2] {
        ObjectFile::parse(self.bytes)
            .ok()
            .and_then(|file| file.symbols().ok()?)
            .map_or([&[], &[]], |table| table.bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every pair of selections, as link.exe 14.52 chooses: a later copy of
    /// the same size and checksum, one of another checksum, a larger one,
    /// and a smaller one (both of another checksum).
    #[test]
    fn copies_are_chosen_as_link_exe_chooses_them() {
        const SELECTIONS: [Selection; 6] = [
            Selection::NoDuplicates,
            Selection::Any,
            Selection::SameSize,
            Selection::ExactMatch,
            Selection::Largest,
            Selection::Other(7),
        ];
        // A row for each first copy's selection, a column for each later
        // one's: `1` the first kept, `2` the later, `D` a duplicate, `X`
        // invalid.
        const CHOICES: [[&str; 6]; 6] = [
            ["DDDD", "DDDD", "DDDD", "DDDD", "DDDD", "DDDD"],
            ["DDDD", "1111", "DDDD", "DDDD", "2222", "DDDD"],
            ["DDDD", "DDDD", "1DDD", "DDDD", "1DDD", "DDDD"],
            ["DDDD", "DDDD", "DDDD", "1DDD", "1DDD", "DDDD"],
            ["1121", "1121", "1121", "1121", "1121", "1121"],
            ["DDDD", "DDDD", "DDDD", "DDDD", "XXXX", "XXXX"],
        ];
        let copy = |selection, checksum, size| ComdatCopy {
            selection,
            checksum,
            size,
        };
        for (first, row) in SELECTIONS.into_iter().zip(CHOICES) {
            for (later, expected) in SELECTIONS.into_iter().zip(row) {
                let chosen: String = [(1, 8), (2, 8), (3, 16), (4, 4)]
                    .map(|(checksum, size)| {
                        match copy(first, 1, 8).choose(copy(later, checksum, size)) {
                            Choice::First => '1',
                            Choice::Later => '2',
                            Choice::Duplicate => 'D',
                            Choice::Invalid => 'X',
                        }
                    })
                    .iter()
                    .collect();
                assert_eq!(chosen, expected, "{first:?}, then {later:?}");
            }
        }
        // The checksums count, not the sizes, for SAME_SIZE too.
        assert_eq!(
            copy(Selection::SameSize, 1, 8).choose(copy(Selection::SameSize, 1, 16)),
            Choice::First
        );
    }
}
