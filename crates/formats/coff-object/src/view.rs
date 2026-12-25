//! The common object view (`turbonop_object::ObjectView`) of a COFF
//! object: read in place ([`ObjectFile`]), and of the model (a
//! `&`[`Object`]), which say the same of the same object.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::raw::{SYMBOL_SIZE, SectionHeader};
use turbonop_coff::section_characteristics as sc;
use turbonop_coff::{
    Coff, ComdatSelection, StorageClass, section_number, symbol_type, weak_search,
};
use turbonop_core::Endian;
use turbonop_object::{
    Arch, Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, RelocationTarget, SectionKind, Selection, SymbolKind, WeakExternal,
    WeakSearch,
};

use crate::auxiliary::{
    SECTION_HIGH_NUMBER, SECTION_HIGH_NUMBER_SHIFT, SECTION_NUMBER, SECTION_SELECTION,
    WEAK_CHARACTERISTICS, WEAK_FIELDS_END, WEAK_TAG_INDEX,
};
use crate::{Aux, Object, ObjectFile, SectionData, SectionNumber};

impl<'data> ObjectView<'data> for ObjectFile<'data> {
    fn format(&self) -> ObjectFormat {
        ObjectFormat::Coff
    }

    fn machine(&self) -> Machine {
        Machine::Coff(ObjectFile::machine(self).0)
    }

    fn arch(&self) -> Arch {
        ObjectFile::machine(self).arch()
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn section_count(&self) -> usize {
        ObjectFile::sections(self).len()
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>> {
        let coff = self.coff();
        ObjectFile::sections(self)
            .iter()
            .enumerate()
            .map(move |(i, h)| section(coff, i, h))
    }

    fn section(&self, number: turbonop_object::SectionNumber) -> Option<ObjectSection<'data>> {
        let index = usize::try_from(number.0).ok()?.checked_sub(1)?;
        let header = ObjectFile::sections(self).get(index)?;
        Some(section(self.coff(), index, header))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        file_symbols(self, false)
    }

    fn external_symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        file_symbols(self, true)
    }

    fn relocations(&self, section: turbonop_object::SectionNumber) -> Vec<ObjectRelocation> {
        let Some(h) = usize::try_from(section.0)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| ObjectFile::sections(self).get(i))
        else {
            return Vec::new();
        };
        ObjectFile::relocations(self, h)
            .iter()
            .map(|r| ObjectRelocation {
                offset: u64::from(r.virtual_address.get()),
                target: RelocationTarget::Symbol(index(r.symbol_table_index.get())),
                kind: u32::from(r.kind.get()),
                addend: None,
                size: None,
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'data>> {
        let headers = ObjectFile::sections(self);
        let count = headers.len();
        let Ok(Some(table)) = ObjectFile::symbols(self) else {
            return Vec::new();
        };
        // Each section's definition (its first), and COMDAT symbol.
        let mut definitions = vec![None; count + 1];
        for symbol in table.iter() {
            if let (Ok(number), Some(definition)) =
                (usize::try_from(symbol.section), symbol.section_definition())
                && number <= count
                && definitions[number].is_none()
            {
                definitions[number] = Some((definition.selection, definition.number));
            }
        }
        let comdat_symbols = table.comdat_symbols(count);
        let comdat = |number: usize| {
            headers
                .get(number.wrapping_sub(1))
                .is_some_and(|h| h.characteristics.get() & sc::LNK_COMDAT != 0)
        };
        groups(count, &definitions, comdat, |number| {
            comdat_symbols[number]
                .as_ref()
                .and_then(|symbol| table.name(symbol))
                .unwrap_or_default()
        })
    }
}

impl<'m> ObjectView<'m> for &'m Object<'_> {
    fn format(&self) -> ObjectFormat {
        ObjectFormat::Coff
    }

    fn machine(&self) -> Machine {
        Machine::Coff(self.machine.0)
    }

    fn arch(&self) -> Arch {
        self.machine.arch()
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn section_count(&self) -> usize {
        self.sections.len()
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'m>> {
        let o: &'m Object<'_> = self;
        o.sections.iter().enumerate().map(|(i, s)| {
            let contents = match &s.data {
                SectionData::Bytes(b) if !b.is_empty() => Some(&b[..]),
                SectionData::Bytes(_) | SectionData::Uninitialized(_) => None,
            };
            section_of(i, s.name.as_bytes(), s.characteristics, s.size(), contents)
        })
    }

    fn section(&self, number: turbonop_object::SectionNumber) -> Option<ObjectSection<'m>> {
        let index = usize::try_from(number.0).ok()?.checked_sub(1)?;
        self.sections().nth(index)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'m>> {
        let object: &'m Object<'_> = self;
        let stride = object.format.record_size();
        let indices = object.symbol_table_indices();
        let mut at = 0usize;
        object.symbols.iter().map(move |s| {
            let table_index = at;
            at += 1 + s.aux.count(stride);
            // (A weak external's record: typed, or the raw records of one
            // the model didn't type, its first read as one, as in place.)
            let weak = match &s.aux {
                _ if s.storage_class != StorageClass::WEAK_EXTERNAL => None,
                Aux::WeakExternal(w) => {
                    let tag = indices.get(w.tag.index()).map_or(usize::MAX, |&i| index(i));
                    Some(weak_external(tag, w.search))
                }
                Aux::Raw(records) if records.len() >= WEAK_FIELDS_END => {
                    let u32_at = |offset: usize| {
                        u32::from_le_bytes([
                            records[offset],
                            records[offset + 1],
                            records[offset + 2],
                            records[offset + 3],
                        ])
                    };
                    Some(weak_external(
                        index(u32_at(WEAK_TAG_INDEX)),
                        u32_at(WEAK_CHARACTERISTICS),
                    ))
                }
                _ => None,
            };
            symbol(
                table_index,
                s.name.as_bytes(),
                s.storage_class,
                s.section.raw(),
                s.value,
                s.kind,
                definition(s, object.format).is_some(),
                weak,
            )
        })
    }

    fn relocations(&self, section: turbonop_object::SectionNumber) -> Vec<ObjectRelocation> {
        let Some(s) = usize::try_from(section.0)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| self.sections.get(i))
        else {
            return Vec::new();
        };
        let indices = self.symbol_table_indices();
        s.relocations
            .iter()
            .map(|r| ObjectRelocation {
                offset: u64::from(r.offset),
                target: RelocationTarget::Symbol(
                    indices
                        .get(r.symbol.index())
                        .map_or(usize::MAX, |&i| index(i)),
                ),
                kind: u32::from(r.kind),
                addend: None,
                size: None,
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'m>> {
        let object: &'m Object<'_> = self;
        let count = object.sections.len();
        // Each section's definition (its first), and COMDAT symbol (the
        // first symbol after it in its section).
        let mut definitions = vec![None; count + 1];
        let mut comdat_symbols: Vec<Option<&'m [u8]>> = vec![None; count + 1];
        for symbol in &object.symbols {
            let SectionNumber::Section(id) = symbol.section else {
                continue;
            };
            let number = id.index() + 1;
            if number > count {
                continue;
            }
            match definition(symbol, object.format) {
                Some(definition) if definitions[number].is_none() => {
                    definitions[number] = Some(definition);
                }
                _ if definitions[number].is_some() && comdat_symbols[number].is_none() => {
                    comdat_symbols[number] = Some(symbol.name.as_bytes());
                }
                _ => {}
            }
        }
        let comdat = |number: usize| {
            object
                .sections
                .get(number.wrapping_sub(1))
                .is_some_and(|section| section.characteristics & sc::LNK_COMDAT != 0)
        };
        groups(count, &definitions, comdat, |number| {
            comdat_symbols[number].unwrap_or_default()
        })
    }
}

/// A model's symbol's section definition, as the view has one (and
/// `turbonop_coff::CoffSymbol::section_definition` reads one in place): a
/// static symbol of value 0 in a section, with an auxiliary record (a
/// typed definition, or the raw records of one the model didn't type: its
/// first record read as one). Its selection and associated section's
/// number.
fn definition(symbol: &crate::Symbol<'_>, format: crate::Format) -> Option<(ComdatSelection, u32)> {
    if symbol.storage_class != StorageClass::STATIC
        || symbol.value != 0
        || symbol.section.raw() <= 0
    {
        return None;
    }
    match &symbol.aux {
        Aux::Section(d) => Some((d.selection, d.number.map_or(0, crate::SectionId::number))),
        Aux::Raw(records) if records.len() >= SYMBOL_SIZE => {
            let u16_at = |offset: usize| {
                u32::from(u16::from_le_bytes([records[offset], records[offset + 1]]))
            };
            let high = match format {
                crate::Format::BigObj => u16_at(SECTION_HIGH_NUMBER) << SECTION_HIGH_NUMBER_SHIFT,
                crate::Format::Regular => 0,
            };
            Some((
                ComdatSelection(records[SECTION_SELECTION]),
                u16_at(SECTION_NUMBER) | high,
            ))
        }
        _ => None,
    }
}

/// The COMDAT groups of an object of `count` sections, by each section's
/// definition (its selection and associated section's number, by section
/// number), whether it is a COMDAT, and its COMDAT symbol's name.
fn groups<'n>(
    count: usize,
    definitions: &[Option<(ComdatSelection, u32)>],
    comdat: impl Fn(usize) -> bool,
    signature: impl Fn(usize) -> &'n [u8],
) -> Vec<Group<'n>> {
    let mut out = Vec::new();
    for leader in 1..=count {
        let Some((selection, _)) = definitions[leader].filter(|_| comdat(leader)) else {
            continue;
        };
        if selection == ComdatSelection::ASSOCIATIVE {
            continue;
        }
        let mut members = vec![section_number(leader)];
        members.extend((1..=count).filter_map(|member| {
            let (member_selection, number) = definitions[member]?;
            (comdat(member)
                && member_selection == ComdatSelection::ASSOCIATIVE
                && index(number) == leader)
                .then_some(section_number(member))
        }));
        out.push(Group {
            signature: signature(leader),
            members,
            selection: match selection {
                ComdatSelection::ANY => Selection::Any,
                ComdatSelection::NODUPLICATES => Selection::NoDuplicates,
                ComdatSelection::SAME_SIZE => Selection::SameSize,
                ComdatSelection::EXACT_MATCH => Selection::ExactMatch,
                ComdatSelection::LARGEST => Selection::Largest,
                ComdatSelection::NEWEST => Selection::Newest,
                other => Selection::Other(other.0),
            },
        });
    }
    out
}

/// A weak external's record, its default at table index `default`.
fn weak_external(default: usize, search: u32) -> WeakExternal {
    WeakExternal {
        default,
        search: match search {
            weak_search::NOLIBRARY => WeakSearch::NoLibrary,
            weak_search::LIBRARY => WeakSearch::Library,
            weak_search::ALIAS => WeakSearch::Alias,
            weak_search::ANTI_DEPENDENCY => WeakSearch::AntiDependency,
            other => WeakSearch::Other(other),
        },
    }
}

/// A symbol, as the view has it: at table index `index`, of `name`, its
/// storage class, section number, value, and type, whether it has a
/// section definition, and a weak external's record.
#[expect(clippy::too_many_arguments, reason = "a symbol's fields")]
fn symbol(
    index: usize,
    name: &[u8],
    class: StorageClass,
    section: i32,
    value: u32,
    kind: u16,
    section_definition: bool,
    weak_external: Option<WeakExternal>,
) -> ObjectSymbol<'_> {
    let binding = match class {
        StorageClass::EXTERNAL => Binding::Global,
        StorageClass::WEAK_EXTERNAL => Binding::Weak,
        _ => Binding::Local,
    };
    let definition = match section {
        n if n > 0 => Definition::Section(turbonop_object::SectionNumber(n.cast_unsigned())),
        // (An external undefined with a value: a common block of that
        // size.)
        0 if class == StorageClass::EXTERNAL && value > 0 => Definition::Common {
            size: u64::from(value),
            alignment: 0,
        },
        0 => Definition::Undefined,
        section_number::DEBUG => Definition::Debug,
        // (-1, and the reserved numbers below -2: absolute, as far as this
        // view tells, as ELF's reserved indexes are.)
        _ => Definition::Absolute,
    };
    let kind = if class == StorageClass::FILE {
        SymbolKind::File
    } else if class == StorageClass::SECTION || section_definition {
        SymbolKind::Section
    } else if kind & symbol_type::COMPLEX_MASK == symbol_type::FUNCTION {
        SymbolKind::Function
    } else if section > 0 {
        SymbolKind::Data
    } else {
        SymbolKind::Other
    };
    ObjectSymbol {
        index,
        name,
        binding,
        definition,
        kind,
        value: u64::from(value),
        size: 0,
        hidden: false,
        weak_external,
        format_specific: false,
    }
}

/// The section at index `index` (from 0) of `coff`'s table, whose header is `header`.
fn section<'data>(
    coff: &Coff<'data>,
    index: usize,
    header: &'data SectionHeader,
) -> ObjectSection<'data> {
    let characteristics = header.characteristics.get();
    // (Contents wherever the file has them, as the model reads them: an
    // uninitialized-data section's too, if it has a data pointer.)
    let contents = (header.pointer_to_raw_data.get() != 0).then(|| {
        let at = u64::from(header.pointer_to_raw_data.get());
        turbonop_core::bytes_at(coff.data(), at, u64::from(header.size_of_raw_data.get()))
            .unwrap_or_default()
    });
    section_of(
        index,
        coff.section_name(header),
        characteristics,
        header.size_of_raw_data.get(),
        contents,
    )
}

/// The section at index `index` (from 0), of `name`, its characteristics,
/// size, and contents.
fn section_of<'data>(
    index: usize,
    name: &'data [u8],
    characteristics: u32,
    size: u32,
    contents: Option<&'data [u8]>,
) -> ObjectSection<'data> {
    let kind = if characteristics & sc::CNT_CODE != 0 {
        SectionKind::Code
    } else if characteristics & sc::CNT_UNINITIALIZED_DATA != 0 {
        SectionKind::ZeroFill
    } else if characteristics & sc::LNK_INFO != 0 {
        SectionKind::LinkerInfo
    } else if name.starts_with(b".debug") {
        SectionKind::Debug
    } else if characteristics & sc::LNK_REMOVE != 0 {
        SectionKind::Other
    } else if characteristics & sc::MEM_WRITE != 0 {
        SectionKind::Data
    } else if characteristics & sc::CNT_INITIALIZED_DATA != 0 {
        SectionKind::ReadOnlyData
    } else {
        SectionKind::Other
    };
    ObjectSection {
        number: section_number(index + 1),
        name,
        segment: b"",
        size: u64::from(size),
        alignment: u64::from(sc::alignment(characteristics).unwrap_or(1)),
        contents,
        kind,
        flags: u64::from(characteristics),
    }
}

/// The section numbered `number` (from 1).
fn section_number(number: usize) -> turbonop_object::SectionNumber {
    turbonop_object::SectionNumber(u32::try_from(number).unwrap_or(u32::MAX))
}

/// A table index, as an index.
fn index(table_index: u32) -> usize {
    usize::try_from(table_index).unwrap_or(usize::MAX)
}

/// The view's symbols of `file`: every one, or (`external`) those of the
/// external and weak external storage classes alone, the others' names not
/// read.
fn file_symbols<'data>(
    file: &ObjectFile<'data>,
    external: bool,
) -> impl Iterator<Item = ObjectSymbol<'data>> + use<'data> {
    let table = ObjectFile::symbols(file).ok().flatten();
    table.into_iter().flat_map(move |table| {
        table
            .iter()
            .filter(move |s| {
                !external
                    || matches!(
                        s.storage_class,
                        StorageClass::EXTERNAL | StorageClass::WEAK_EXTERNAL
                    )
            })
            .map(move |s| {
                // (A weak external's record: its default's index, and how
                // to search.)
                let weak = (s.storage_class == StorageClass::WEAK_EXTERNAL)
                    .then(|| s.aux().next())
                    .flatten()
                    .and_then(|a| {
                        let tag = u32::from_le_bytes(a.get(..4)?.try_into().ok()?);
                        let search = u32::from_le_bytes(a.get(4..8)?.try_into().ok()?);
                        Some((tag, search))
                    })
                    .map(|(tag, search)| weak_external(index(tag), search));
                symbol(
                    s.index,
                    table.name(&s).unwrap_or_default(),
                    s.storage_class,
                    s.section,
                    s.value,
                    s.kind,
                    s.section_definition().is_some(),
                    weak,
                )
            })
    })
}
