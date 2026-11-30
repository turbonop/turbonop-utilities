//! The common object view (`turbonop_object::ObjectView`) of a relocatable
//! Mach-O object.

use alloc::vec::Vec;

use turbonop_core::Endian;
use turbonop_macho::{Section, SymbolType, nlist, section_flags};
use turbonop_object::{
    Arch, Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, RelocationTarget, SectionIndex, SectionKind, SymbolKind,
};

use crate::ObjectFile;

impl<'data> ObjectView<'data> for ObjectFile<'data> {
    fn data(&self) -> &'data [u8] {
        ObjectFile::data(self)
    }

    fn format(&self) -> ObjectFormat {
        ObjectFormat::MachO
    }

    fn machine(&self) -> Machine {
        let h = self.header();
        Machine::MachO {
            cputype: h.cputype.0,
            cpusubtype: h.cpusubtype.0,
        }
    }

    fn arch(&self) -> Arch {
        self.header().cputype.arch()
    }

    fn endian(&self) -> Endian {
        ObjectFile::endian(self)
    }

    fn section_count(&self) -> usize {
        ObjectFile::sections(self).len()
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>> {
        ObjectFile::sections(self).iter().map(section)
    }

    fn section(&self, index: SectionIndex) -> Option<ObjectSection<'data>> {
        let i = usize::try_from(index.0).ok()?.checked_sub(1)?;
        ObjectFile::sections(self).get(i).map(section)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        self.macho().symbols().into_iter().map(|s| {
            let external = s.n_type & nlist::N_EXT != 0;
            let weak = s.n_desc & (nlist::N_WEAK_DEF | nlist::N_WEAK_REF) != 0;
            let binding = match (external, weak) {
                (true, true) => Binding::Weak,
                (true, false) => Binding::Global,
                (false, _) => Binding::Local,
            };
            let (definition, kind) = if s.is_stab() {
                (Definition::Debug, SymbolKind::Debug)
            } else {
                match s.symbol_type() {
                    SymbolType::SECT => (
                        Definition::Section(SectionIndex(u32::from(s.n_sect))),
                        SymbolKind::Other,
                    ),
                    SymbolType::ABS => (Definition::Absolute, SymbolKind::Other),
                    // (An external undefined with a value: a common block
                    // of that size, its alignment's log2 in its
                    // description's high byte.)
                    SymbolType::UNDF if external && s.n_value > 0 => (
                        Definition::Common {
                            size: s.n_value,
                            alignment: 1u64 << ((s.n_desc >> 8) & 0x0F),
                        },
                        SymbolKind::Data,
                    ),
                    _ => (Definition::Undefined, SymbolKind::Other),
                }
            };
            ObjectSymbol {
                index: s.index,
                name: s.name,
                binding,
                definition,
                kind,
                value: s.n_value,
                size: 0,
                hidden: s.n_type & nlist::N_PEXT != 0,
            }
        })
    }

    fn relocations(&self, section: SectionIndex) -> Vec<ObjectRelocation> {
        let Some(s) = usize::try_from(section.0)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| ObjectFile::sections(self).get(i))
        else {
            return Vec::new();
        };
        ObjectFile::relocations(self, s)
            .into_iter()
            .map(|r| ObjectRelocation {
                offset: u64::from(r.address),
                target: match r.value {
                    Some(v) => RelocationTarget::Address(u64::from(v)),
                    None if r.external => {
                        RelocationTarget::Symbol(usize::try_from(r.symbolnum).unwrap_or(usize::MAX))
                    }
                    None if r.symbolnum == 0 => RelocationTarget::None,
                    None => RelocationTarget::Section(SectionIndex(r.symbolnum)),
                },
                kind: u32::from(r.kind),
                addend: None,
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'data>> {
        // (Mach-O has no groups: a linker chooses among coalesced
        // definitions symbol by symbol.)
        Vec::new()
    }
}

/// A section, as the view has it.
fn section<'data>(s: &Section<'data>) -> ObjectSection<'data> {
    let code = s.flags
        & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        != 0;
    let zero_fill = s.kind().is_zerofill();
    let kind = if zero_fill {
        SectionKind::ZeroFill
    } else if code {
        SectionKind::Code
    } else if s.flags & section_flags::S_ATTR_DEBUG != 0 || s.segname == b"__DWARF" {
        SectionKind::Debug
    } else if s.segname == b"__LD" {
        SectionKind::LinkerInfo
    } else if s.segname == b"__TEXT" || s.segname == b"__DATA_CONST" {
        SectionKind::ReadOnlyData
    } else {
        SectionKind::Data
    };
    ObjectSection {
        index: SectionIndex(u32::try_from(s.index + 1).unwrap_or(u32::MAX)),
        name: s.sectname,
        segment: s.segname,
        size: s.size,
        alignment: 1u64 << s.align.min(63),
        file_range: (!zero_fill && s.offset != 0).then_some((u64::from(s.offset), s.size)),
        kind,
        flags: u64::from(s.flags),
    }
}
