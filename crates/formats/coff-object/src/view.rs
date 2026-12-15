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
        let i = usize::try_from(number.0).ok()?.checked_sub(1)?;
        let h = ObjectFile::sections(self).get(i)?;
        Some(section(self.coff(), i, h))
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
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'data>> {
        let headers = ObjectFile::sections(self);
        let n = headers.len();
        let Ok(Some(table)) = ObjectFile::symbols(self) else {
            return Vec::new();
        };
        // Each section's definition (its first), and COMDAT symbol.
        let mut definitions = vec![None; n + 1];
        for s in table.iter() {
            if let (Ok(i), Some(d)) = (usize::try_from(s.section), s.section_definition())
                && i <= n
                && definitions[i].is_none()
            {
                definitions[i] = Some((d.selection, d.number));
            }
        }
        let comdat_symbols = table.comdat_symbols(n);
        let comdat = |i: usize| {
            headers
                .get(i.wrapping_sub(1))
                .is_some_and(|h| h.characteristics.get() & sc::LNK_COMDAT != 0)
        };
        groups(n, &definitions, comdat, |i| {
            comdat_symbols[i]
                .as_ref()
                .and_then(|s| table.name(s))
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
        let i = usize::try_from(number.0).ok()?.checked_sub(1)?;
        self.sections().nth(i)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'m>> {
        let o: &'m Object<'_> = self;
        let stride = o.format.record_size();
        let indices = o.symbol_table_indices();
        let mut at = 0usize;
        o.symbols.iter().map(move |s| {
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
                Aux::Raw(a) if a.len() >= 8 => {
                    let u32_at =
                        |o: usize| u32::from_le_bytes([a[o], a[o + 1], a[o + 2], a[o + 3]]);
                    Some(weak_external(index(u32_at(0)), u32_at(4)))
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
                definition(s, o.format).is_some(),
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
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'m>> {
        let o: &'m Object<'_> = self;
        let n = o.sections.len();
        // Each section's definition (its first), and COMDAT symbol (the
        // first symbol after it in its section).
        let mut definitions = vec![None; n + 1];
        let mut comdat_symbols: Vec<Option<&'m [u8]>> = vec![None; n + 1];
        for s in &o.symbols {
            let SectionNumber::Section(id) = s.section else {
                continue;
            };
            let i = id.index() + 1;
            if i > n {
                continue;
            }
            match definition(s, o.format) {
                Some(d) if definitions[i].is_none() => definitions[i] = Some(d),
                _ if definitions[i].is_some() && comdat_symbols[i].is_none() => {
                    comdat_symbols[i] = Some(s.name.as_bytes());
                }
                _ => {}
            }
        }
        let comdat = |i: usize| {
            o.sections
                .get(i.wrapping_sub(1))
                .is_some_and(|s| s.characteristics & sc::LNK_COMDAT != 0)
        };
        groups(n, &definitions, comdat, |i| {
            comdat_symbols[i].unwrap_or_default()
        })
    }
}

/// A model's symbol's section definition, as the view has one (and
/// `turbonop_coff::CoffSymbol::section_definition` reads one in place): a
/// static symbol of value 0 in a section, with an auxiliary record (a
/// typed definition, or the raw records of one the model didn't type: its
/// first record read as one). Its selection and associated section's
/// number.
fn definition(s: &crate::Symbol<'_>, format: crate::Format) -> Option<(ComdatSelection, u32)> {
    if s.storage_class != StorageClass::STATIC || s.value != 0 || s.section.raw() <= 0 {
        return None;
    }
    match &s.aux {
        Aux::Section(d) => Some((d.selection, d.number.map_or(0, crate::SectionId::number))),
        Aux::Raw(a) if a.len() >= SYMBOL_SIZE => {
            let u16_at = |o: usize| u32::from(u16::from_le_bytes([a[o], a[o + 1]]));
            let high = match format {
                crate::Format::BigObj => u16_at(16) << 16,
                crate::Format::Regular => 0,
            };
            Some((ComdatSelection(a[14]), u16_at(12) | high))
        }
        _ => None,
    }
}

/// The COMDAT groups of an object of `n` sections, by each section's
/// definition (its selection and associated section's number, by section
/// number), whether it is a COMDAT, and its COMDAT symbol's name.
fn groups<'n>(
    n: usize,
    definitions: &[Option<(ComdatSelection, u32)>],
    comdat: impl Fn(usize) -> bool,
    signature: impl Fn(usize) -> &'n [u8],
) -> Vec<Group<'n>> {
    let mut out = Vec::new();
    for i in 1..=n {
        let Some((selection, _)) = definitions[i].filter(|_| comdat(i)) else {
            continue;
        };
        if selection == ComdatSelection::ASSOCIATIVE {
            continue;
        }
        let mut members = vec![section_number(i)];
        members.extend((1..=n).filter_map(|j| {
            let (s, number) = definitions[j]?;
            (comdat(j) && s == ComdatSelection::ASSOCIATIVE && index(number) == i)
                .then_some(section_number(j))
        }));
        out.push(Group {
            signature: signature(i),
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

/// The section at index `i` (from 0) of `coff`'s table, its header `h`.
fn section<'data>(coff: &Coff<'data>, i: usize, h: &'data SectionHeader) -> ObjectSection<'data> {
    let c = h.characteristics.get();
    // (Contents wherever the file has them, as the model reads them: an
    // uninitialized-data section's too, if it has a data pointer.)
    let contents = (h.pointer_to_raw_data.get() != 0).then(|| {
        let at = u64::from(h.pointer_to_raw_data.get());
        turbonop_core::bytes_at(coff.data(), at, u64::from(h.size_of_raw_data.get()))
            .unwrap_or_default()
    });
    section_of(
        i,
        coff.section_name(h),
        c,
        h.size_of_raw_data.get(),
        contents,
    )
}

/// The section at index `i` (from 0), of `name`, characteristics `c`,
/// size, and contents.
fn section_of<'data>(
    i: usize,
    name: &'data [u8],
    c: u32,
    size: u32,
    contents: Option<&'data [u8]>,
) -> ObjectSection<'data> {
    let kind = if c & sc::CNT_CODE != 0 {
        SectionKind::Code
    } else if c & sc::CNT_UNINITIALIZED_DATA != 0 {
        SectionKind::ZeroFill
    } else if c & sc::LNK_INFO != 0 {
        SectionKind::LinkerInfo
    } else if name.starts_with(b".debug") {
        SectionKind::Debug
    } else if c & sc::LNK_REMOVE != 0 {
        SectionKind::Other
    } else if c & sc::MEM_WRITE != 0 {
        SectionKind::Data
    } else if c & sc::CNT_INITIALIZED_DATA != 0 {
        SectionKind::ReadOnlyData
    } else {
        SectionKind::Other
    };
    ObjectSection {
        number: section_number(i + 1),
        name,
        segment: b"",
        size: u64::from(size),
        alignment: u64::from(sc::alignment(c).unwrap_or(1)),
        contents,
        kind,
        flags: u64::from(c),
    }
}

/// The section numbered `n` (from 1).
fn section_number(n: usize) -> turbonop_object::SectionNumber {
    turbonop_object::SectionNumber(u32::try_from(n).unwrap_or(u32::MAX))
}

/// A table index, as an index.
fn index(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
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
        // (The primary records, past their auxiliary ones: the table's
        // own iter, holding the table itself.)
        let mut next = 0;
        core::iter::from_fn(move || {
            let s = table.get(next)?;
            next += 1 + s.aux_count();
            Some(s)
        })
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
