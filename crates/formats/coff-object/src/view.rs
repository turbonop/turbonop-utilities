//! The common object view (`turbonop_object::ObjectView`) of a COFF
//! object.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::raw::SectionHeader;
use turbonop_coff::section_characteristics as sc;
use turbonop_coff::{Coff, ComdatSelection, StorageClass, symbol_type};
use turbonop_core::Endian;
use turbonop_object::{
    Arch, Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, RelocationTarget, SectionIndex, SectionKind, Selection, SymbolKind,
};

use crate::ObjectFile;

impl<'data> ObjectView<'data> for ObjectFile<'data> {
    fn data(&self) -> &'data [u8] {
        ObjectFile::data(self)
    }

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

    fn section(&self, index: SectionIndex) -> Option<ObjectSection<'data>> {
        let i = usize::try_from(index.0).ok()?.checked_sub(1)?;
        let h = ObjectFile::sections(self).get(i)?;
        Some(section(self.coff(), i, h))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        let table = ObjectFile::symbols(self).ok().flatten();
        table.into_iter().flat_map(|table| {
            // (The primary records, past their auxiliary ones: the table's
            // own iter, holding the table itself.)
            let mut next = 0;
            core::iter::from_fn(move || {
                let s = table.get(next)?;
                next += 1 + s.aux_count();
                Some(s)
            })
            .map(move |s| {
                let class = s.storage_class;
                let binding = match class {
                    StorageClass::EXTERNAL => Binding::Global,
                    StorageClass::WEAK_EXTERNAL => Binding::Weak,
                    _ => Binding::Local,
                };
                let definition = match s.section {
                    n if n > 0 => Definition::Section(SectionIndex(n.cast_unsigned())),
                    // (An external undefined with a value: a common
                    // block of that size.)
                    0 if class == StorageClass::EXTERNAL && s.value > 0 => Definition::Common {
                        size: u64::from(s.value),
                        alignment: 0,
                    },
                    -1 => Definition::Absolute,
                    -2 => Definition::Debug,
                    _ => Definition::Undefined,
                };
                let kind = if class == StorageClass::FILE {
                    SymbolKind::File
                } else if class == StorageClass::SECTION || s.section_definition().is_some() {
                    SymbolKind::Section
                } else if s.kind & symbol_type::COMPLEX_MASK == symbol_type::FUNCTION {
                    SymbolKind::Function
                } else if s.section > 0 {
                    SymbolKind::Data
                } else {
                    SymbolKind::Other
                };
                ObjectSymbol {
                    index: s.index,
                    name: table.name(&s).unwrap_or_default(),
                    binding,
                    definition,
                    kind,
                    value: u64::from(s.value),
                    size: 0,
                    hidden: false,
                }
            })
        })
    }

    fn relocations(&self, section: SectionIndex) -> Vec<ObjectRelocation> {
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
                definitions[i] = Some(d);
            }
        }
        let comdat_symbols = table.comdat_symbols(n);
        let comdat = |i: usize| {
            headers
                .get(i.wrapping_sub(1))
                .is_some_and(|h| h.characteristics.get() & sc::LNK_COMDAT != 0)
        };
        let mut out = Vec::new();
        for i in 1..=n {
            let Some(d) = definitions[i].filter(|_| comdat(i)) else {
                continue;
            };
            if d.selection == ComdatSelection::ASSOCIATIVE {
                continue;
            }
            let mut members = vec![section_number(i)];
            members.extend((1..=n).filter_map(|j| {
                let a = definitions[j]?;
                (comdat(j) && a.selection == ComdatSelection::ASSOCIATIVE && index(a.number) == i)
                    .then_some(section_number(j))
            }));
            out.push(Group {
                signature: comdat_symbols[i]
                    .as_ref()
                    .and_then(|s| table.name(s))
                    .unwrap_or_default(),
                members,
                selection: match d.selection {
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
}

/// The section at index `i` (from 0) of `coff`'s table, its header `h`.
fn section<'data>(coff: &Coff<'data>, i: usize, h: &'data SectionHeader) -> ObjectSection<'data> {
    let c = h.characteristics.get();
    let name = coff.section_name(h);
    let size = u64::from(h.size_of_raw_data.get());
    let zero_fill = c & sc::CNT_UNINITIALIZED_DATA != 0 || h.pointer_to_raw_data.get() == 0;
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
        index: section_number(i + 1),
        name,
        segment: b"",
        size,
        alignment: u64::from(sc::alignment(c).unwrap_or(1)),
        file_range: (!zero_fill).then(|| (u64::from(h.pointer_to_raw_data.get()), size)),
        kind,
        flags: u64::from(c),
    }
}

/// The section numbered `n` (from 1).
fn section_number(n: usize) -> SectionIndex {
    SectionIndex(u32::try_from(n).unwrap_or(u32::MAX))
}

/// A table index, as an index.
fn index(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}
