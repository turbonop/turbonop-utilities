//! The common object view (`turbonop_object::ObjectView`) of a relocatable
//! ELF object: read in place ([`ObjectFile`]), and of the model (a
//! `&`[`Object`]), which say the same of the same object.

use alloc::vec::Vec;

use turbonop_core::{Endian, Result};
use turbonop_elf::{
    SectionType, SymbolBinding, SymbolType, SymbolVisibility, group_flags, section_flags,
    section_index,
};
use turbonop_object::{
    Arch, Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, RelocationTarget, SectionKind, SectionNumber, Selection, SymbolKind,
};

use crate::{Data, Object, ObjectFile, SymbolId};

impl<'data> ObjectView<'data> for ObjectFile<'data> {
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
        ObjectFile::sections(self)
            .iter()
            .skip(1)
            .map(|s| self.view_section(s))
    }

    fn section(&self, number: SectionNumber) -> Option<ObjectSection<'data>> {
        let i = usize::try_from(number.0).ok().filter(|&i| i > 0)?;
        ObjectFile::section(self, i).map(|s| self.view_section(s))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        // (`.symtab`'s alone, as LLVM's `ELFObjectFile` reads them: a file
        // of another type read as an object may have `.dynsym` too. The
        // table's first entry is null.)
        // (And only a table the model decodes, as LLVM reads one: its
        // entries of its class's size, a whole number of them.)
        let machine = ObjectFile::machine(self);
        let entry = symbol_size(self.elf().header().class);
        ObjectFile::sections(self)
            .iter()
            .find(|s| s.kind == SectionType::SYMTAB)
            .filter(|t| t.entsize == entry && t.size % entry == 0)
            .map(|t| self.symbols_in(t))
            .unwrap_or_default()
            .into_iter()
            .skip(1)
            .map(move |s| {
                symbol(
                    machine,
                    s.index,
                    s.name,
                    s.bind,
                    s.kind,
                    (s.shndx, s.xindex),
                    s.value,
                    s.size,
                    s.visibility,
                )
            })
    }

    fn relocations(&self, section: SectionNumber) -> Vec<ObjectRelocation> {
        let mut out = Vec::new();
        if section.0 == 0 {
            return out;
        }
        // (Each REL or RELA section names, in its `sh_info`, the section it
        // relocates.)
        // (Those of a table the model decodes: its entries of its form's
        // size, a whole number of them.)
        let class = self.elf().header().class;
        for s in ObjectFile::sections(self).iter().filter(|s| {
            let entry = relocation_size(class, s.kind == SectionType::RELA);
            matches!(s.kind, SectionType::REL | SectionType::RELA)
                && s.info == section.0
                && s.entsize == entry
                && s.size % entry == 0
        }) {
            out.extend(
                self.relocations_in(s)
                    .into_iter()
                    .map(|r| ObjectRelocation {
                        offset: r.offset,
                        target: target(r.symbol),
                        kind: r.kind,
                        addend: r.addend,
                        size: None,
                    }),
            );
        }
        for s in ObjectFile::sections(self)
            .iter()
            .filter(|s| s.kind == SectionType::CREL && s.info == section.0)
        {
            let decoded = crate::decode_crel(self.section_data(s), class);
            let Some((entries, addends)) = decoded else {
                continue;
            };
            // (As the model has them: all, or none if one doesn't fit.)
            let mips64 = class == turbonop_elf::Class::Elf64
                && ObjectFile::machine(self) == turbonop_elf::Machine::MIPS;
            let fits = |e: &crate::CrelEntry| {
                crate::crel_info(class, mips64, SymbolId(e.symbol), e.kind).is_some()
            };
            if !entries.iter().all(fits) {
                continue;
            }
            out.extend(entries.into_iter().map(|e| ObjectRelocation {
                offset: e.offset,
                target: target(e.symbol),
                kind: e.kind,
                addend: addends.then_some(e.addend),
                size: None,
            }));
        }
        out
    }

    fn groups(&self) -> Vec<Group<'data>> {
        ObjectFile::groups(self)
            .into_iter()
            .filter(|g| g.flags & group_flags::COMDAT != 0)
            .map(|g| Group {
                signature: g.signature,
                members: g.members.into_iter().map(SectionNumber).collect(),
                // (ELF's every COMDAT group: any copy.)
                selection: Selection::Any,
            })
            .collect()
    }

    fn lto_symbols(&self) -> Option<Result<Vec<ObjectSymbol<'data>>>> {
        crate::lto::symbols(
            ObjectFile::sections(self)
                .iter()
                .map(|s| (s.name, self.section_data(s))),
        )
    }
}

impl<'data> ObjectFile<'data> {
    /// Section `s` of the table, as the view has it.
    fn view_section(&self, s: &turbonop_elf::Section<'data>) -> ObjectSection<'data> {
        section(
            s.index,
            s.name,
            s.kind,
            s.flags,
            s.size,
            s.addralign,
            s.has_file_data().then(|| self.section_data(s)),
        )
    }
}

impl<'m> ObjectView<'m> for &'m Object<'_> {
    fn format(&self) -> ObjectFormat {
        ObjectFormat::Elf
    }

    fn machine(&self) -> Machine {
        Machine::Elf(self.header.machine.0)
    }

    fn arch(&self) -> Arch {
        self.header.machine.arch(self.class())
    }

    fn endian(&self) -> Endian {
        Object::endian(self)
    }

    fn section_count(&self) -> usize {
        self.sections.len().saturating_sub(1)
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'m>> {
        let o: &'m Object<'_> = self;
        o.sections.iter().enumerate().skip(1).map(move |(i, s)| {
            // (A table the model decodes has no bytes in it: its entries
            // are the view's symbols, relocations, and groups.)
            let contents = match &s.data {
                Data::Bytes(b) => Some(&b[..]),
                _ => None,
            };
            let size = table_size(o, s);
            section(i, &s.name, s.kind, s.flags, size, s.addralign, contents)
        })
    }

    fn section(&self, number: SectionNumber) -> Option<ObjectSection<'m>> {
        let i = usize::try_from(number.0).ok().filter(|&i| i > 0)?;
        self.sections().nth(i - 1)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'m>> {
        let o: &'m Object<'_> = self;
        let machine = o.header.machine;
        o.symbols().iter().enumerate().skip(1).map(move |(i, s)| {
            symbol(
                machine,
                i,
                &s.name,
                s.bind(),
                s.kind(),
                (s.shndx, s.xindex),
                s.value,
                s.size,
                s.visibility(),
            )
        })
    }

    fn relocations(&self, section: SectionNumber) -> Vec<ObjectRelocation> {
        let mut out = Vec::new();
        if section.0 == 0 {
            return out;
        }
        let of = |s: &&crate::Section<'_>, crel: bool| {
            s.info == section.0
                && match s.kind {
                    SectionType::REL | SectionType::RELA => !crel,
                    SectionType::CREL => crel,
                    _ => false,
                }
        };
        // (CREL's after the others', as the file's view gives them.)
        let first = self.sections.iter().filter(|s| of(s, false));
        for s in first.chain(self.sections.iter().filter(|s| of(s, true))) {
            let Data::Relocations(rs) = &s.data else {
                continue;
            };
            let rela = s.kind == SectionType::RELA
                || s.kind == SectionType::CREL && rs.crel_addends().unwrap_or(true);
            out.extend(rs.iter().map(|r| ObjectRelocation {
                offset: r.offset,
                target: target(self.relocation_symbol(r).0),
                kind: self.relocation_type(r),
                addend: rela.then_some(r.addend),
                size: None,
            }));
        }
        out
    }

    fn groups(&self) -> Vec<Group<'m>> {
        let o: &'m Object<'_> = self;
        let symtab = o.symtab();
        o.sections
            .iter()
            .filter_map(|s| match &s.data {
                Data::Group(g) if g.flags & group_flags::COMDAT != 0 => Some((s, g)),
                _ => None,
            })
            .map(|(s, g)| Group {
                signature: if symtab.is_some_and(|t| t.0 == s.link) {
                    o.symbol(SymbolId(s.info)).map_or(&[][..], |y| &y.name[..])
                } else {
                    &[]
                },
                members: g.members.iter().map(|m| SectionNumber(m.0)).collect(),
                selection: Selection::Any,
            })
            .collect()
    }

    fn lto_symbols(&self) -> Option<Result<Vec<ObjectSymbol<'m>>>> {
        let o: &'m Object<'_> = self;
        crate::lto::symbols(o.sections.iter().map(|s| {
            let contents: &'m [u8] = match &s.data {
                Data::Bytes(b) => b,
                _ => &[],
            };
            (&s.name[..], contents)
        }))
    }
}

/// A model's section's size, as written (a decoded table's, its entries').
fn table_size(o: &Object<'_>, s: &crate::Section<'_>) -> u64 {
    let (_, _, symbol, rel, rela) = crate::read::sizes(o.class());
    match &s.data {
        Data::Bytes(b) => b.len() as u64,
        Data::NoBits => s.nobits_size,
        Data::Symbols(symbols) => symbols.len() as u64 * symbol,
        Data::Relocations(rs) if s.kind == SectionType::RELA => rs.len() as u64 * rela,
        Data::Relocations(rs) if s.kind == SectionType::REL => rs.len() as u64 * rel,
        // (A CREL section's entries vary in size: as read, or encoded
        // afresh when written.)
        Data::Relocations(rs) => rs.crel_bytes().map_or(0, |b| b.len() as u64),
        Data::Group(g) => 4 * (1 + g.members.len() as u64),
        Data::SymtabShndx => match o.sections.get(s.link as usize).map(|t| &t.data) {
            Some(Data::Symbols(symbols)) => 4 * symbols.len() as u64,
            _ => 0,
        },
    }
}

/// What a relocation names, by its symbol index.
fn target(symbol: u32) -> RelocationTarget {
    if symbol == 0 {
        RelocationTarget::None
    } else {
        RelocationTarget::Symbol(usize::try_from(symbol).unwrap_or(usize::MAX))
    }
}

/// A symbol of an object of `machine`, as the view has it; `shndx` its
/// section index and whether `st_shndx` is `SHN_XINDEX`.
#[expect(clippy::too_many_arguments, reason = "a symbol's fields")]
fn symbol(
    machine: turbonop_elf::Machine,
    index: usize,
    name: &[u8],
    bind: SymbolBinding,
    kind: SymbolType,
    (shndx, xindex): (u32, bool),
    value: u64,
    size: u64,
    visibility: SymbolVisibility,
) -> ObjectSymbol<'_> {
    let binding = match bind {
        SymbolBinding::LOCAL => Binding::Local,
        SymbolBinding::GLOBAL | SymbolBinding::GNU_UNIQUE => Binding::Global,
        SymbolBinding::WEAK => Binding::Weak,
        other => Binding::Other(other.0),
    };
    let definition = match shndx {
        section_index::UNDEF => Definition::Undefined,
        // (An extended index is a section's, whatever its number.)
        n if xindex => Definition::Section(SectionNumber(n)),
        section_index::ABS => Definition::Absolute,
        // (A common symbol's value is its alignment; x86-64's large
        // commons are commons too.)
        section_index::COMMON => Definition::Common {
            size,
            alignment: value,
        },
        section_index::X86_64_LCOMMON if machine == turbonop_elf::Machine::X86_64 => {
            Definition::Common {
                size,
                alignment: value,
            }
        }
        n if n < section_index::LORESERVE => Definition::Section(SectionNumber(n)),
        // (A processor's or an OS's own: absolute, as far as this view
        // tells.)
        _ => Definition::Absolute,
    };
    let kind = match kind {
        SymbolType::FUNC | SymbolType::GNU_IFUNC => SymbolKind::Function,
        SymbolType::OBJECT | SymbolType::COMMON => SymbolKind::Data,
        SymbolType::SECTION => SymbolKind::Section,
        SymbolType::FILE => SymbolKind::File,
        SymbolType::TLS => SymbolKind::Tls,
        _ => SymbolKind::Other,
    };
    ObjectSymbol {
        index,
        name,
        binding,
        definition,
        kind,
        value,
        size,
        hidden: matches!(
            visibility,
            SymbolVisibility::HIDDEN | SymbolVisibility::INTERNAL
        ),
        weak_external: None,
        format_specific: machine.is_format_specific(name),
    }
}

/// Section `index`, as the view has it.
fn section<'data>(
    index: usize,
    name: &'data [u8],
    kind: SectionType,
    flags: u64,
    size: u64,
    addralign: u64,
    contents: Option<&'data [u8]>,
) -> ObjectSection<'data> {
    let alloc = flags & section_flags::ALLOC != 0;
    let view_kind = if kind == SectionType::NOBITS {
        SectionKind::ZeroFill
    } else if flags & section_flags::EXECINSTR != 0 {
        SectionKind::Code
    } else if flags & section_flags::EXCLUDE != 0 {
        SectionKind::LinkerInfo
    } else if alloc && flags & section_flags::WRITE != 0 {
        SectionKind::Data
    } else if alloc {
        SectionKind::ReadOnlyData
    } else if name.starts_with(b".debug_") || name.starts_with(b".zdebug_") {
        SectionKind::Debug
    } else if matches!(
        kind,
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
        number: SectionNumber(u32::try_from(index).unwrap_or(u32::MAX)),
        name,
        segment: b"",
        size,
        alignment: addralign.max(1),
        contents,
        kind: view_kind,
        flags,
    }
}

/// A symbol table entry's size in `class`.
fn symbol_size(class: turbonop_elf::Class) -> u64 {
    match class {
        turbonop_elf::Class::Elf32 => 16,
        turbonop_elf::Class::Elf64 => 24,
    }
}

/// A relocation entry's size in `class`, with an addend (`rela`) or not.
fn relocation_size(class: turbonop_elf::Class, rela: bool) -> u64 {
    match (class, rela) {
        (turbonop_elf::Class::Elf32, false) => 8,
        (turbonop_elf::Class::Elf32, true) => 12,
        (turbonop_elf::Class::Elf64, false) => 16,
        (turbonop_elf::Class::Elf64, true) => 24,
    }
}
