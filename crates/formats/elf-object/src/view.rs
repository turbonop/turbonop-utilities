//! The common object view (`turbonop_object::ObjectView`) of a relocatable
//! ELF object.

use alloc::vec::Vec;

use turbonop_core::Endian;
use turbonop_elf::{
    Section, SectionType, SymbolBinding, SymbolType, SymbolVisibility, group_flags, section_flags,
    section_index,
};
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
        ObjectFormat::Elf
    }

    fn machine(&self) -> Machine {
        Machine::Elf(ObjectFile::machine(self).0)
    }

    fn arch(&self) -> Arch {
        ObjectFile::machine(self).arch(self.class())
    }

    fn endian(&self) -> Endian {
        ObjectFile::endian(self)
    }

    fn section_count(&self) -> usize {
        // (The table's first entry is null.)
        ObjectFile::sections(self).len().saturating_sub(1)
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>> {
        ObjectFile::sections(self).iter().skip(1).map(section)
    }

    fn section(&self, index: SectionIndex) -> Option<ObjectSection<'data>> {
        let i = usize::try_from(index.0).ok().filter(|&i| i > 0)?;
        ObjectFile::section(self, i).map(section)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        // (The table's first entry is null.)
        ObjectFile::symbols(self).into_iter().skip(1).map(|s| {
            let binding = match s.bind {
                SymbolBinding::GLOBAL | SymbolBinding::GNU_UNIQUE => Binding::Global,
                SymbolBinding::WEAK => Binding::Weak,
                _ => Binding::Local,
            };
            let definition = match s.shndx {
                section_index::UNDEF => Definition::Undefined,
                section_index::ABS => Definition::Absolute,
                // (A common symbol's value is its alignment.)
                section_index::COMMON => Definition::Common {
                    size: s.size,
                    alignment: s.value,
                },
                n if n < section_index::LORESERVE => Definition::Section(SectionIndex(n)),
                // (A processor's or an OS's own: absolute, as far as this
                // view tells.)
                _ => Definition::Absolute,
            };
            let kind = match s.kind {
                SymbolType::FUNC | SymbolType::GNU_IFUNC => SymbolKind::Function,
                SymbolType::OBJECT | SymbolType::COMMON => SymbolKind::Data,
                SymbolType::SECTION => SymbolKind::Section,
                SymbolType::FILE => SymbolKind::File,
                SymbolType::TLS => SymbolKind::Tls,
                _ => SymbolKind::Other,
            };
            ObjectSymbol {
                index: s.index,
                name: s.name,
                binding,
                definition,
                kind,
                value: s.value,
                size: s.size,
                hidden: matches!(
                    s.visibility,
                    SymbolVisibility::HIDDEN | SymbolVisibility::INTERNAL
                ),
            }
        })
    }

    fn relocations(&self, section: SectionIndex) -> Vec<ObjectRelocation> {
        let mut out = Vec::new();
        if section.0 == 0 {
            return out;
        }
        // (Each REL or RELA section names, in its `sh_info`, the section it
        // relocates.)
        for s in ObjectFile::sections(self).iter().filter(|s| {
            matches!(s.kind, SectionType::REL | SectionType::RELA) && s.info == section.0
        }) {
            out.extend(
                self.relocations_in(s)
                    .into_iter()
                    .map(|r| ObjectRelocation {
                        offset: r.offset,
                        target: if r.symbol == 0 {
                            RelocationTarget::None
                        } else {
                            RelocationTarget::Symbol(
                                usize::try_from(r.symbol).unwrap_or(usize::MAX),
                            )
                        },
                        kind: r.kind,
                        addend: r.addend,
                    }),
            );
        }
        out
    }

    fn groups(&self) -> Vec<Group<'data>> {
        ObjectFile::groups(self)
            .into_iter()
            .filter(|g| g.flags & group_flags::COMDAT != 0)
            .map(|g| Group {
                signature: g.signature,
                members: g.members.into_iter().map(SectionIndex).collect(),
                // (ELF's every COMDAT group: any copy.)
                selection: Selection::Any,
            })
            .collect()
    }
}

/// A section, as the view has it.
fn section<'data>(s: &Section<'data>) -> ObjectSection<'data> {
    let alloc = s.flags & section_flags::ALLOC != 0;
    let kind = if s.kind == SectionType::NOBITS {
        SectionKind::ZeroFill
    } else if s.flags & section_flags::EXECINSTR != 0 {
        SectionKind::Code
    } else if s.flags & section_flags::EXCLUDE != 0 {
        SectionKind::LinkerInfo
    } else if alloc && s.flags & section_flags::WRITE != 0 {
        SectionKind::Data
    } else if alloc {
        SectionKind::ReadOnlyData
    } else if s.name.starts_with(b".debug_") || s.name.starts_with(b".zdebug_") {
        SectionKind::Debug
    } else if matches!(
        s.kind,
        SectionType::SYMTAB
            | SectionType::STRTAB
            | SectionType::REL
            | SectionType::RELA
            | SectionType::GROUP
            | SectionType::SYMTAB_SHNDX
            | SectionType::RELR
    ) {
        SectionKind::Metadata
    } else {
        SectionKind::Other
    };
    ObjectSection {
        index: SectionIndex(u32::try_from(s.index).unwrap_or(u32::MAX)),
        name: s.name,
        segment: b"",
        size: s.size,
        alignment: s.addralign.max(1),
        file_range: s.has_file_data().then_some((s.offset, s.size)),
        kind,
        flags: s.flags,
    }
}
