//! A COFF object, read once into what the link needs: its sections (with
//! their COMDAT selections), its symbols (one entry per symbol table
//! record, so that relocations' symbol indices index it directly), and
//! its directives. Names, contents and relocations are offsets into the
//! input's bytes ([`Object::bytes`]), which live as long as the link
//! (`'static`: inputs are never unmapped); they are validated once, as the
//! object is read, so their accessors can't fail.

mod damage;

use turbonop_coff::raw::Relocation;
use turbonop_coff::{ComdatSelection, Machine, StorageClass};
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
    Associative(u32),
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
        match (self.characteristics & scn::ALIGN_MASK) >> 20 {
            0 => 16,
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
    /// External, defined in `section` (0-based) at `value`.
    Defined {
        /// 0-based.
        section: u32,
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
    /// symbol index) is used. `search` is the auxiliary record's
    /// characteristics (1 no library search, 2 library search, 3 alias).
    Weak {
        /// The symbol index of the default.
        default: u32,
        /// `IMAGE_WEAK_EXTERN_SEARCH_*`.
        search: u32,
    },
    /// Local to the object, defined in `section` (0-based) at `value`
    /// (section symbols, statics, labels).
    Local {
        /// 0-based.
        section: u32,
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
    pub sections: Vec<Section>,
    /// The symbols, one per symbol table record.
    pub symbols: Vec<Symbol>,
    /// The external symbols' names' hashes ([`turbonop_hash::name_hash`]),
    /// in order: worked out as the object is read (on the thread that
    /// reads it), for the link's table of names. Taken (emptied) once the
    /// object's symbols are in the table.
    pub hashes: Vec<u32>,
    /// For each COMDAT section, the symbol index of its leader (the first
    /// symbol after its section symbol in it); `u32::MAX` otherwise.
    pub comdat_leaders: Vec<u32>,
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
    symbols: Vec<(u32, u32, u32)>,
}

impl DefinedSymbols {
    pub fn of(object: &Object) -> DefinedSymbols {
        let symbols = (0u32..).zip(&object.symbols);
        let mut symbols: Vec<(u32, u32, u32)> = symbols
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
        section: usize,
    ) -> impl Iterator<Item = (&'a Symbol, u32)> {
        let from = self.symbols.partition_point(|s| (s.0 as usize) < section);
        self.symbols[from..]
            .iter()
            .take_while(move |s| s.0 as usize == section)
            .map(|&(_, i, value)| (&object.symbols[i as usize], value))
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

    /// Reads the object `data` (a regular or `/bigobj` COFF object).
    pub fn parse(data: &'static [u8]) -> Result<Object, BadObject> {
        let bad = |what: &str| BadObject::corrupt(what.to_owned());
        // (A COMDAT section, 0-based, that names a section or symbol it can't
        // be associated with.)
        let following = |section: usize, what: &str, number: u32| BadObject {
            code: Code::ASSOCIATED_WITH_LATER_SECTION,
            message: format!(
                "the object is damaged: COMDAT section 0x{:X} goes with a later one, {what} 0x{number:X}",
                section + 1
            ),
        };
        if u32::try_from(data.len()).is_err() {
            return Err(bad("larger than 4 GiB"));
        }
        damage::check(data)?;
        let span = |part: &[u8]| Span::of(data, part).ok_or_else(|| bad("a name outside the file"));
        let file = ObjectFile::parse(data).map_err(|e| BadObject::corrupt(e.to_string()))?;
        // (Others are corrupt to link.exe 14.52, 32-bit Arm's too.)
        if !matches!(
            file.machine(),
            Machine::UNKNOWN
                | Machine::I386
                | Machine::AMD64
                | Machine::ARM64
                | Machine::ARM64EC
                | Machine::ARM64X
                | Machine::CHPE_X86
                | Machine::EBC
        ) {
            return Err(bad(""));
        }
        let headers = file.sections();
        let mut sections = Vec::with_capacity(headers.len());
        let mut directives = Vec::new();
        for h in headers {
            let characteristics = h.characteristics.get();
            if h.raw_name().first() == Some(&b'/') && file.coff().strings().is_empty() {
                return Err(BadObject {
                    code: Code::NO_STRING_TABLE,
                    message: "the object has long names but no string table".to_owned(),
                });
            }
            let name = file.section_name(h);
            // (A long name's offset that isn't in the string table.)
            if let [b'/', digits @ ..] = name
                && !digits.is_empty()
                && digits.iter().all(u8::is_ascii_digit)
            {
                return Err(BadObject::symbol_table());
            }
            let size = h.size_of_raw_data.get();
            let (contents, data_offset) = if characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
                (&[][..], 0)
            } else {
                (
                    turbonop_core::bytes_at(
                        data,
                        u64::from(h.pointer_to_raw_data.get()),
                        u64::from(size),
                    )
                    .map_err(|_| {
                        BadObject::cannot_read(
                            u64::from(h.pointer_to_raw_data.get()) + u64::from(size),
                        )
                    })?,
                    // (Within the file, which is no larger than 4 GiB.)
                    h.pointer_to_raw_data.get(),
                )
            };
            let mut count = u64::from(h.number_of_relocations.get());
            let mut at = u64::from(h.pointer_to_relocations.get());
            if characteristics & scn::LNK_NRELOC_OVFL != 0 && count == 0xFFFF {
                // The first record's address is the count, itself included.
                let first: &[Relocation] =
                    read_slice_at(data, at, 1).map_err(|_| BadObject::cannot_read(at + 10))?;
                count = u64::from(first[0].virtual_address.get()).saturating_sub(1);
                at += 10;
            }
            let end = at + count * size_of::<Relocation>() as u64;
            if end > data.len() as u64 {
                // (link.exe doesn't read those of what isn't in the image.)
                if characteristics & (scn::LNK_INFO | scn::LNK_REMOVE) == 0 {
                    return Err(BadObject::cannot_read(end));
                }
                count = 0;
            }
            if name == b".drectve" && characteristics & scn::LNK_INFO != 0 {
                directives.extend(crate::args::directives(contents));
            }
            // (None anywhere if there are none; else within the file.)
            let relocations = match u32::try_from(count) {
                Ok(0) => Span::default(),
                Ok(len) => Span {
                    offset: u32::try_from(at).map_err(|_| bad("relocations"))?,
                    len,
                },
                Err(_) => return Err(bad("relocations")),
            };
            sections.push(Section {
                name: span(name)?,
                characteristics,
                data_offset,
                size,
                relocations,
                comdat: None,
                checksum: 0,
            });
        }

        let table = file
            .symbols()
            .map_err(|_| BadObject::symbol_table())?
            .unwrap_or_default();
        // (Each written once, in order: an auxiliary record's in its place,
        // as it's passed.)
        const AUX: Symbol = Symbol {
            name: Span { offset: 0, len: 0 },
            kind: SymbolKind::Aux,
            ty: 0,
            class: StorageClass::NULL,
            aux: 0,
        };
        let mut symbols = Vec::with_capacity(table.len());
        let mut comdat_leaders = vec![u32::MAX; sections.len()];
        // Sections whose definition has been seen, and whose leader not yet.
        let mut awaiting_leader = vec![false; sections.len()];
        let mut feat_00 = None;
        let mut comp_id = None;
        let section_index = |n: i32| -> Option<u32> {
            let i = u32::try_from(n).ok()?.checked_sub(1)?;
            (usize::try_from(i).ok()? < headers.len()).then_some(i)
        };
        for s in table.iter() {
            let name = table.name(&s).ok_or_else(BadObject::symbol_table)?;
            let index = s.index;
            if usize::try_from(s.section).is_ok_and(|n| n > headers.len()) {
                return Err(BadObject::symbol_table());
            }
            let kind = match s.storage_class {
                StorageClass::EXTERNAL => match s.section {
                    0 if s.value == 0 => SymbolKind::Undefined,
                    0 => SymbolKind::Common(s.value),
                    -1 => SymbolKind::Absolute(s.value),
                    n => match section_index(n) {
                        Some(section) => SymbolKind::Defined {
                            section,
                            value: s.value,
                        },
                        // (A number that means nothing, -3 and below.)
                        None => SymbolKind::Other,
                    },
                },
                StorageClass::WEAK_EXTERNAL => {
                    let aux = s
                        .aux()
                        .next()
                        .ok_or_else(|| bad("a weak external without its record"))?;
                    let u32_at =
                        |o: usize| u32::from_le_bytes([aux[o], aux[o + 1], aux[o + 2], aux[o + 3]]);
                    SymbolKind::Weak {
                        default: u32_at(0),
                        search: u32_at(4),
                    }
                }
                StorageClass::STATIC
                | StorageClass::LABEL
                | StorageClass::SECTION
                | StorageClass::END_OF_FUNCTION => {
                    match s.section {
                        -1 => {
                            if name == b"@feat.00" {
                                feat_00 = Some(s.value);
                            } else if name == b"@comp.id" {
                                comp_id = Some(s.value);
                            }
                            SymbolKind::Absolute(s.value)
                        }
                        n => match section_index(n) {
                            Some(section) => SymbolKind::Local {
                                section,
                                // A SECTION-class symbol's value is the
                                // section's characteristics, not an offset.
                                value: if s.storage_class == StorageClass::SECTION {
                                    0
                                } else {
                                    s.value
                                },
                            },
                            None => SymbolKind::Other,
                        },
                    }
                }
                _ => SymbolKind::Other,
            };
            // A section's definition: its COMDAT selection; the next
            // symbol in it is the COMDAT's leader.
            if let Some(def) = s.section_definition()
                && let Some(i) = section_index(s.section)
            {
                let i = i as usize;
                sections[i].checksum = def.checksum;
                if sections[i].characteristics & scn::LNK_COMDAT != 0 {
                    let selection = match def.selection {
                        ComdatSelection::NODUPLICATES => Selection::NoDuplicates,
                        ComdatSelection::SAME_SIZE => Selection::SameSize,
                        ComdatSelection::EXACT_MATCH => Selection::ExactMatch,
                        ComdatSelection::ASSOCIATIVE => {
                            // (Of an earlier section only, as link.exe
                            // takes them.)
                            match def.number.checked_sub(1).filter(|&p| (p as usize) < i) {
                                Some(parent) => Selection::Associative(parent),
                                None => return Err(following(i, "section", def.number)),
                            }
                        }
                        ComdatSelection(8) => return Err(following(i, "symbol", def.number)),
                        ComdatSelection::LARGEST => Selection::Largest,
                        ComdatSelection::ANY => Selection::Any,
                        other => Selection::Other(other.0),
                    };
                    sections[i].comdat = Some(selection);
                    awaiting_leader[i] = !matches!(selection, Selection::Associative(_));
                }
            } else if let SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. } =
                kind
                && awaiting_leader[section as usize]
            {
                awaiting_leader[section as usize] = false;
                comdat_leaders[section as usize] = u32::try_from(index).unwrap_or(u32::MAX);
            }
            symbols.resize(index, AUX);
            symbols.push(Symbol {
                name: span(name)?,
                kind,
                ty: s.kind,
                class: s.storage_class,
                aux: u8::try_from(s.aux_count()).unwrap_or(u8::MAX),
            });
        }
        symbols.resize(table.len(), AUX);
        // (A COMDAT section without a definition has no selection; without a
        // symbol after its definition, no name.)
        if let Some(i) = (0..sections.len()).find(|&i| {
            awaiting_leader[i]
                || (sections[i].comdat.is_none()
                    && sections[i].characteristics & scn::LNK_COMDAT != 0)
        }) {
            return Err(BadObject {
                code: Code::COMDAT_WITHOUT_SYMBOL,
                message: format!(
                    "the object is damaged: nothing names COMDAT section {:#x}",
                    i + 1
                ),
            });
        }
        let hashes = symbols
            .iter()
            .filter(|s| s.is_external())
            .map(|s| turbonop_hash::name_hash(s.name.get(data)))
            .collect();
        let mut section_kinds: Vec<(&'static [u8], u32, u32)> = Vec::new();
        let mut section_names: Vec<(&'static [u8], u32)> = Vec::new();
        // (Nearly every object has a few, found soonest by looking at each;
        // one of thousands has them hashed.)
        const FEW: usize = 32;
        let mut many_kinds = turbonop_hash::Set::default();
        let mut many_names = turbonop_hash::Set::default();
        let mut note_name = |base, characteristics| {
            if section_names.len() >= FEW {
                if many_names.is_empty() {
                    many_names.extend(section_names.iter().map(|n| n.0));
                }
                if !many_names.insert(base) {
                    return;
                }
            } else if section_names.iter().any(|&(b, _)| b == base) {
                return;
            }
            section_names.push((base, characteristics));
        };
        for s in &sections {
            let name = s.name.get(data);
            let base = name.split(|&b| b == b'$').next().unwrap_or(name);
            if s.characteristics & scn::LNK_REMOVE != 0 {
                note_name(base, s.characteristics);
                continue;
            }
            let attributes = with_contents(s.characteristics & !SECTION_ATTRIBUTES_IGNORED);
            // (The attributes compared first: they differ more cheaply.)
            let met = if section_kinds.len() >= FEW {
                if many_kinds.is_empty() {
                    many_kinds.extend(section_kinds.iter().map(|k| (k.0, k.1)));
                }
                !many_kinds.insert((base, attributes))
            } else {
                section_kinds
                    .iter()
                    .any(|&(b, a, _)| a == attributes && b == base)
            };
            if !met {
                section_kinds.push((base, attributes, s.characteristics));
                // (A section of a kind met has a name met.)
                note_name(base, s.characteristics);
            }
        }
        let largest_alignment = sections.iter().map(Section::alignment).max().unwrap_or(1);
        Ok(Object {
            bytes: data,
            machine: file.machine(),
            sections,
            symbols,
            hashes,
            comdat_leaders,
            directives,
            feat_00,
            comp_id,
            section_kinds,
            section_names,
            largest_alignment,
        })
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
