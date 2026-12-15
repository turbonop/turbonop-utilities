//! Reading an object: its sections, its symbols, and which of these lead its
//! COMDAT sections.
//!
//! Every object of a link is read here, once, so each of its tables is
//! passed over once, with everything that's wanted of it taken on the way.

use crate::index::{List, Place, SectionId, SymbolId};
use turbonop_coff::raw::{Relocation, SectionHeader};
use turbonop_coff::{CoffSymbol, ComdatSelection, Machine, SectionDefinition, StorageClass};
use turbonop_coff_object::ObjectFile;
use turbonop_core::{bytes_at, read_slice_at};

use super::section_kinds::SectionKinds;
use super::{BadObject, Object, Section, Selection, Span, Symbol, SymbolKind, damage, scn};
use crate::args::Arg;
use crate::diagnostic::Code;

/// An auxiliary record's place among the symbols.
const AUX: Symbol = Symbol {
    name: Span { offset: 0, len: 0 },
    kind: SymbolKind::Aux,
    ty: 0,
    class: StorageClass::NULL,
    aux: 0,
};

impl Object {
    /// Reads the object `data` (a regular or `/bigobj` COFF object).
    pub fn parse(data: &'static [u8]) -> Result<Object, BadObject> {
        if u32::try_from(data.len()).is_err() {
            return Err(bad("larger than 4 GiB"));
        }
        damage::check(data)?;
        let file = ObjectFile::parse(data).map_err(|e| BadObject::corrupt(e.to_string()))?;
        if !is_known(file.machine()) {
            return Err(bad(""));
        }
        let mut sections = Sections::read(data, &file)?;
        let (symbols, leaders) = read_symbols(data, &file, &mut sections.all)?;
        let hashes = symbols
            .iter()
            .filter(|s| s.is_external())
            .map(|s| turbonop_hash::name_hash(s.name.get(data)))
            .collect();
        let alignments = sections.all.iter().map(Section::alignment);
        let largest_alignment = alignments.max().unwrap_or(1);
        Ok(Object {
            bytes: data,
            machine: file.machine(),
            sections: sections.all,
            symbols,
            hashes,
            comdat_leaders: leaders.symbols,
            directives: sections.directives,
            feat_00: leaders.feat_00,
            comp_id: leaders.comp_id,
            section_kinds: sections.kinds.kinds,
            section_names: sections.kinds.names,
            largest_alignment,
        })
    }
}

/// The object is damaged: `what`.
fn bad(what: &str) -> BadObject {
    BadObject::corrupt(what.to_owned())
}

/// Where `part`, a name in the object `data`, is.
fn span(data: &[u8], part: &[u8]) -> Result<Span, BadObject> {
    Span::of(data, part).ok_or_else(|| bad("a name outside the file"))
}

/// Whether link.exe reads objects of `machine`: others are damaged files to
/// 14.52, 32-bit Arm's too.
fn is_known(machine: Machine) -> bool {
    matches!(
        machine,
        Machine::UNKNOWN
            | Machine::I386
            | Machine::AMD64
            | Machine::ARM64
            | Machine::ARM64EC
            | Machine::ARM64X
            | Machine::CHPE_X86
            | Machine::EBC
    )
}

/// An object's sections, and what's worked out as they are read.
struct Sections {
    all: List<SectionId, Section>,
    kinds: SectionKinds,
    directives: Vec<Arg>,
}

impl Sections {
    fn read(data: &'static [u8], file: &ObjectFile<'static>) -> Result<Sections, BadObject> {
        let headers = file.sections();
        let mut sections = Sections {
            all: List::with_capacity(headers.len()),
            kinds: SectionKinds::default(),
            directives: Vec::new(),
        };
        for header in headers {
            let characteristics = header.characteristics.get();
            let name = section_name(file, header)?;
            let (contents, data_offset) = contents(data, header)?;
            let relocations = relocations(data, header)?;
            if name == b".drectve" && characteristics & scn::LNK_INFO != 0 {
                let options = crate::args::directives(contents);
                sections.directives.extend(options);
            }
            sections.kinds.add(header.name, name, characteristics);
            sections.all.push(Section {
                name: span(data, name)?,
                characteristics,
                data_offset,
                size: header.size_of_raw_data.get(),
                relocations,
                comdat: None,
                checksum: 0,
            });
        }
        Ok(sections)
    }
}

/// A section's name, whole.
#[inline]
fn section_name(
    file: &ObjectFile<'static>,
    header: &'static SectionHeader,
) -> Result<&'static [u8], BadObject> {
    if header.raw_name().first() == Some(&b'/') && file.coff().strings().is_empty() {
        return Err(BadObject {
            code: Code::NO_STRING_TABLE,
            message: "the object has long names but no string table".to_owned(),
        });
    }
    let name = file.section_name(header);
    // (A long name's offset that isn't in the string table.)
    if let [b'/', digits @ ..] = name
        && !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit)
    {
        return Err(BadObject::symbol_table());
    }
    Ok(name)
}

/// A section's contents, and where they are in the file: nothing, at 0, if
/// it's uninitialized.
#[inline]
fn contents(
    data: &'static [u8],
    header: &SectionHeader,
) -> Result<(&'static [u8], u32), BadObject> {
    if header.characteristics.get() & scn::CNT_UNINITIALIZED_DATA != 0 {
        return Ok((&[], 0));
    }
    let at = header.pointer_to_raw_data.get();
    let (from, size) = (u64::from(at), u64::from(header.size_of_raw_data.get()));
    let contents = bytes_at(data, from, size).map_err(|_| BadObject::cannot_read(from + size))?;
    Ok((contents, at))
}

/// Where a section's relocations are, and how many.
#[inline]
fn relocations(data: &[u8], header: &SectionHeader) -> Result<Span, BadObject> {
    const SIZE: u64 = size_of::<Relocation>() as u64;
    let characteristics = header.characteristics.get();
    let mut count = u64::from(header.number_of_relocations.get());
    let mut at = u64::from(header.pointer_to_relocations.get());
    if characteristics & scn::LNK_NRELOC_OVFL != 0
        && count == u64::from(turbonop_coff::raw::EXTENDED_RELOCATION_COUNT)
    {
        // The first record's address is the count, itself included.
        let first: &[Relocation] =
            read_slice_at(data, at, 1).map_err(|_| BadObject::cannot_read(at + SIZE))?;
        count = u64::from(first[0].virtual_address.get()).saturating_sub(1);
        at += SIZE;
    }
    let end = at + count * SIZE;
    if end > data.len() as u64 {
        // (link.exe doesn't read those of what isn't in the image.)
        if characteristics & (scn::LNK_INFO | scn::LNK_REMOVE) == 0 {
            return Err(BadObject::cannot_read(end));
        }
        count = 0;
    }
    // (Without any, wherever the header says they are: nothing, at 0.)
    if count == 0 {
        return Ok(Span::default());
    }
    Ok(Span {
        offset: u32::try_from(at).map_err(|_| bad("relocations"))?,
        len: u32::try_from(count).map_err(|_| bad("relocations"))?,
    })
}

/// The symbols, one per record of the symbol table; and what they say of
/// `sections`, put there.
fn read_symbols(
    data: &'static [u8],
    file: &ObjectFile<'static>,
    sections: &mut List<SectionId, Section>,
) -> Result<(List<SymbolId, Symbol>, Leaders), BadObject> {
    let table = file
        .symbols()
        .map_err(|_| BadObject::symbol_table())?
        .unwrap_or_default();
    // (Each written once, in order: an auxiliary record's in its place, as
    // it's passed.)
    let mut symbols = Vec::with_capacity(table.len());
    let mut leaders = Leaders::new(sections);
    for symbol in table.iter() {
        let name = table.name(&symbol).ok_or_else(BadObject::symbol_table)?;
        if usize::try_from(symbol.section).is_ok_and(|n| n > sections.len()) {
            return Err(BadObject::symbol_table());
        }
        let kind = symbol_kind(&symbol, sections.len())?;
        if let Some(definition) = symbol.section_definition()
            && let Some(section) = section_index(symbol.section, sections.len())
        {
            leaders.define(sections, section, &definition)?;
        } else {
            leaders.meet(
                SymbolId::new(symbol.index),
                name,
                symbol.storage_class,
                &kind,
            );
        }
        symbols.resize(symbol.index, AUX);
        symbols.push(Symbol {
            name: span(data, name)?,
            kind,
            ty: symbol.kind,
            class: symbol.storage_class,
            aux: u8::try_from(symbol.aux_count()).unwrap_or(u8::MAX),
        });
    }
    symbols.resize(table.len(), AUX);
    leaders.check(sections)?;
    Ok((symbols.into(), leaders))
}

/// The section (by index) that a symbol's section number `n` is of, among
/// `sections`: `None` if it's no section's.
#[inline]
fn section_index(n: i32, sections: usize) -> Option<SectionId> {
    let i = usize::try_from(n).ok()?.checked_sub(1)?;
    (i < sections).then(|| SectionId::new(i))
}

/// What `symbol`, of an object of `sections` sections, is.
#[inline]
fn symbol_kind(symbol: &CoffSymbol<'_>, sections: usize) -> Result<SymbolKind, BadObject> {
    let value = symbol.value;
    Ok(match symbol.storage_class {
        StorageClass::EXTERNAL => match symbol.section {
            0 if value == 0 => SymbolKind::Undefined,
            0 => SymbolKind::Common(value),
            -1 => SymbolKind::Absolute(value),
            n => match section_index(n, sections) {
                Some(section) => SymbolKind::Defined { section, value },
                // (A number that means nothing, -3 and below.)
                None => SymbolKind::Other,
            },
        },
        StorageClass::WEAK_EXTERNAL => {
            let aux = symbol.aux().next();
            let aux = aux.ok_or_else(|| bad("a weak external without its record"))?;
            let u32_at =
                |o: usize| u32::from_le_bytes([aux[o], aux[o + 1], aux[o + 2], aux[o + 3]]);
            SymbolKind::Weak {
                default: SymbolId::from_raw(u32_at(0)),
                search: u32_at(4),
            }
        }
        StorageClass::STATIC
        | StorageClass::LABEL
        | StorageClass::SECTION
        | StorageClass::END_OF_FUNCTION => match symbol.section {
            -1 => SymbolKind::Absolute(value),
            n => match section_index(n, sections) {
                Some(section) => SymbolKind::Local {
                    section,
                    // A SECTION-class symbol's value is the section's
                    // characteristics, not an offset.
                    value: if symbol.storage_class == StorageClass::SECTION {
                        0
                    } else {
                        value
                    },
                },
                None => SymbolKind::Other,
            },
        },
        _ => SymbolKind::Other,
    })
}

/// What the symbols say of the object and its COMDAT sections, as they are
/// passed. A section's definition has its COMDAT selection; the next symbol
/// in the section is the COMDAT's leader.
struct Leaders {
    /// [`Object::comdat_leaders`].
    symbols: List<SectionId, Option<SymbolId>>,
    /// The sections whose definition has been seen, and whose leader not
    /// yet.
    awaited: List<SectionId, bool>,
    /// [`Object::feat_00`].
    feat_00: Option<u32>,
    /// [`Object::comp_id`].
    comp_id: Option<u32>,
}

impl Leaders {
    fn new(sections: &List<SectionId, Section>) -> Leaders {
        Leaders {
            symbols: sections.filled(None),
            awaited: sections.filled(false),
            feat_00: None,
            comp_id: None,
        }
    }

    /// The definition of section `i`.
    #[inline]
    fn define(
        &mut self,
        sections: &mut List<SectionId, Section>,
        i: SectionId,
        definition: &SectionDefinition,
    ) -> Result<(), BadObject> {
        sections[i].checksum = definition.checksum;
        if sections[i].characteristics & scn::LNK_COMDAT != 0 {
            let selection = selection(i, definition)?;
            sections[i].comdat = Some(selection);
            self.awaited[i] = !matches!(selection, Selection::Associative(_));
        }
        Ok(())
    }

    /// Symbol `index`, which is no section's definition.
    #[inline]
    fn meet(&mut self, index: SymbolId, name: &[u8], class: StorageClass, kind: &SymbolKind) {
        match *kind {
            SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. } => {
                if self.awaited[section] {
                    self.awaited[section] = false;
                    self.symbols[section] = Some(index);
                }
            }
            SymbolKind::Absolute(value) if class != StorageClass::EXTERNAL => match name {
                b"@feat.00" => self.feat_00 = Some(value),
                b"@comp.id" => self.comp_id = Some(value),
                _ => {}
            },
            _ => {}
        }
    }

    /// Once all are passed: an error if a COMDAT section has no definition
    /// (so no selection), or no symbol after it (so no name).
    fn check(&self, sections: &List<SectionId, Section>) -> Result<(), BadObject> {
        let nameless = sections
            .iter()
            .zip(&self.awaited)
            .position(|(s, &awaited)| {
                awaited || (s.comdat.is_none() && s.characteristics & scn::LNK_COMDAT != 0)
            });
        match nameless {
            None => Ok(()),
            Some(i) => Err(BadObject {
                code: Code::COMDAT_WITHOUT_SYMBOL,
                message: format!(
                    "the object is damaged: nothing names COMDAT section {:#x}",
                    i + 1
                ),
            }),
        }
    }
}

/// How the copies of COMDAT section `i` are chosen among, by its
/// definition.
#[inline]
fn selection(i: SectionId, definition: &SectionDefinition) -> Result<Selection, BadObject> {
    // (Associated with what it can't be.)
    let with_later = |what: &str| BadObject {
        code: Code::ASSOCIATED_WITH_LATER_SECTION,
        message: format!(
            "the object is damaged: COMDAT section 0x{:X} goes with a later one, {what} 0x{:X}",
            i.raw() + 1,
            definition.number
        ),
    };
    Ok(match definition.selection {
        ComdatSelection::NODUPLICATES => Selection::NoDuplicates,
        ComdatSelection::SAME_SIZE => Selection::SameSize,
        ComdatSelection::EXACT_MATCH => Selection::ExactMatch,
        ComdatSelection::ASSOCIATIVE => {
            // (With an earlier section only, as link.exe takes them.)
            let parent = definition.number.checked_sub(1);
            let parent = parent.map(SectionId::from_raw).filter(|&p| p < i);
            Selection::Associative(parent.ok_or_else(|| with_later("section"))?)
        }
        ComdatSelection(8) => return Err(with_later("symbol")),
        ComdatSelection::LARGEST => Selection::Largest,
        ComdatSelection::ANY => Selection::Any,
        other => Selection::Other(other.0),
    })
}
