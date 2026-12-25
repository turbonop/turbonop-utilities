//! The common object view (`turbonop_object::ObjectView`) of a relocatable
//! Mach-O object: read in place ([`ObjectFile`]), and of the model (a
//! `&`[`Object`]), which say the same of the same object.

use alloc::vec::Vec;

use turbonop_core::Endian;
use turbonop_macho::{SymbolType, nlist, section_flags};
use turbonop_object::{
    Arch, Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, RelocationTarget, SectionKind, SectionNumber, SymbolKind,
};

use crate::{Contents, Object, ObjectFile, name16};

impl<'data> ObjectView<'data> for ObjectFile<'data> {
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
        ObjectFile::sections(self)
            .iter()
            .map(|s| self.view_section(s))
    }

    fn section(&self, number: SectionNumber) -> Option<ObjectSection<'data>> {
        let i = usize::try_from(number.0).ok()?.checked_sub(1)?;
        ObjectFile::sections(self)
            .get(i)
            .map(|s| self.view_section(s))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        self.macho()
            .symbols()
            .into_iter()
            .map(|s| symbol(s.index, s.name, s.n_type, s.n_sect, s.n_desc, s.n_value))
    }

    fn relocations(&self, section: SectionNumber) -> Vec<ObjectRelocation> {
        let Some(s) = usize::try_from(section.0)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| ObjectFile::sections(self).get(i))
        else {
            return Vec::new();
        };
        let cpu = self.header().cputype;
        ObjectFile::relocations(self, s)
            .iter()
            .map(|r| {
                relocation(
                    cpu,
                    r.address,
                    r.symbolnum,
                    r.external,
                    r.kind,
                    r.length,
                    r.value,
                )
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'data>> {
        // (Mach-O has no groups: a linker chooses among coalesced
        // definitions symbol by symbol.)
        Vec::new()
    }
}

impl<'data> ObjectFile<'data> {
    /// Section `s`, as the view has it.
    fn view_section(&self, s: &turbonop_macho::Section<'data>) -> ObjectSection<'data> {
        let zero_fill = s.kind().is_zerofill();
        section(
            s.index,
            s.sectname,
            s.segname,
            s.flags,
            s.size,
            s.align,
            // (Contents where the file has them, as the model reads them: an
            // empty section's offset may be 0.)
            (!zero_fill && (s.offset != 0 || s.size != 0)).then(|| self.section_data(s)),
        )
    }
}

impl<'m> ObjectView<'m> for &'m Object<'_> {
    fn format(&self) -> ObjectFormat {
        ObjectFormat::MachO
    }

    fn machine(&self) -> Machine {
        Machine::MachO {
            cputype: self.header.cputype.0,
            cpusubtype: self.header.cpusubtype.0,
        }
    }

    fn arch(&self) -> Arch {
        self.header.cputype.arch()
    }

    fn endian(&self) -> Endian {
        self.header.endian
    }

    fn section_count(&self) -> usize {
        Object::section_count(self)
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'m>> {
        let o: &'m Object<'_> = self;
        o.sections().enumerate().map(|(i, s)| {
            let contents = match &s.contents {
                Contents::Bytes(b) if !b.is_empty() => Some(&b[..]),
                Contents::Bytes(_) | Contents::Zerofill(_) => None,
            };
            section(
                i,
                name16(&s.sectname),
                name16(&s.segname),
                s.flags,
                s.size(),
                s.align,
                contents,
            )
        })
    }

    fn section(&self, number: SectionNumber) -> Option<ObjectSection<'m>> {
        let i = usize::try_from(number.0).ok()?.checked_sub(1)?;
        self.sections().nth(i)
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'m>> {
        let o: &'m Object<'_> = self;
        o.symbols
            .iter()
            .enumerate()
            .map(|(i, s)| symbol(i, &s.name, s.n_type, s.n_sect, s.n_desc, s.n_value))
    }

    fn relocations(&self, section: SectionNumber) -> Vec<ObjectRelocation> {
        let Some(s) = usize::try_from(section.0)
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| Object::sections(self).nth(i))
        else {
            return Vec::new();
        };
        let cpu = self.header.cputype;
        s.relocations
            .iter()
            .map(|r| {
                relocation(
                    cpu,
                    r.address,
                    r.symbolnum,
                    r.external,
                    r.kind,
                    r.length,
                    r.value,
                )
            })
            .collect()
    }

    fn groups(&self) -> Vec<Group<'m>> {
        Vec::new()
    }
}

/// A relocation, as the view has it, of its entry's fields.
fn relocation(
    cpu: turbonop_macho::CpuType,
    address: u32,
    symbolnum: u32,
    external: bool,
    kind: u8,
    length: u8,
    value: Option<u32>,
) -> ObjectRelocation {
    // (A local entry names a section unless its field holds something
    // else: ARM64's `ADDEND`, a pair's second entry.)
    let names_section = crate::relocation::names_section(
        cpu,
        &crate::Relocation {
            value,
            ..crate::Relocation::plain(address, symbolnum, external, kind, 0)
        },
    );
    ObjectRelocation {
        offset: u64::from(address),
        target: match value {
            Some(v) => RelocationTarget::Address(u64::from(v)),
            None if external => {
                RelocationTarget::Symbol(usize::try_from(symbolnum).unwrap_or(usize::MAX))
            }
            None if names_section => RelocationTarget::Section(SectionNumber(symbolnum)),
            None => RelocationTarget::None,
        },
        kind: u32::from(kind),
        // (An entry of the addend alone, the next one's, holds it in its
        // symbol's 24 bits.)
        addend: (cpu == turbonop_macho::CpuType::ARM64
            && kind == turbonop_macho::relocation::arm64::ARM64_RELOC_ADDEND)
            .then(|| i64::from((symbolnum << 8).cast_signed() >> 8)),
        size: Some(1 << length.min(3)),
    }
}

/// A symbol, as the view has it: at `index`, of `name` and its `nlist`'s
/// fields.
fn symbol(
    index: usize,
    name: &[u8],
    n_type: u8,
    n_sect: u8,
    n_desc: u16,
    n_value: u64,
) -> ObjectSymbol<'_> {
    let external = n_type & nlist::N_EXT != 0;
    let weak = n_desc & (nlist::N_WEAK_DEF | nlist::N_WEAK_REF) != 0;
    let binding = match (external, weak) {
        (true, true) => Binding::Weak,
        (true, false) => Binding::Global,
        (false, _) => Binding::Local,
    };
    let (definition, kind) = if n_type & nlist::N_STAB != 0 {
        (Definition::Debug, SymbolKind::Debug)
    } else {
        match SymbolType::from_n_type(n_type) {
            SymbolType::SECT => (
                Definition::Section(SectionNumber(u32::from(n_sect))),
                SymbolKind::Other,
            ),
            SymbolType::ABS => (Definition::Absolute, SymbolKind::Other),
            SymbolType::INDR => (Definition::Indirect, SymbolKind::Other),
            // (An external undefined with a value: a common block of that
            // size, its alignment's log2 in its description's high byte.)
            SymbolType::UNDF if external && n_value > 0 => (
                Definition::Common {
                    size: n_value,
                    alignment: 1u64 << ((n_desc >> 8) & 0x0F),
                },
                SymbolKind::Data,
            ),
            SymbolType::UNDF => (Definition::Undefined, SymbolKind::Other),
            // (A prebound undefined symbol's value is the address it was
            // bound to, and the types no specification has are no
            // definition the view knows: absolute, as far as it tells, and
            // defined, as LLVM takes them.)
            _ => (Definition::Absolute, SymbolKind::Other),
        }
    };
    ObjectSymbol {
        index,
        name,
        binding,
        definition,
        kind,
        value: n_value,
        size: 0,
        hidden: n_type & nlist::N_PEXT != 0,
        weak_external: None,
        // (A STABS entry, the one kind Mach-O's tools keep to themselves,
        // is `Debug`.)
        format_specific: false,
    }
}

/// Section `index` (from 0), as the view has it.
fn section<'data>(
    index: usize,
    name: &'data [u8],
    segment: &'data [u8],
    flags: u32,
    size: u64,
    align: u32,
    contents: Option<&'data [u8]>,
) -> ObjectSection<'data> {
    let code = flags
        & (section_flags::S_ATTR_PURE_INSTRUCTIONS | section_flags::S_ATTR_SOME_INSTRUCTIONS)
        != 0;
    let zero_fill = turbonop_macho::SectionType::from_flags(flags).is_zerofill();
    let kind = if zero_fill {
        SectionKind::ZeroFill
    } else if code {
        SectionKind::Code
    } else if flags & section_flags::S_ATTR_DEBUG != 0 || segment == b"__DWARF" {
        SectionKind::Debug
    } else if segment == b"__LD" {
        SectionKind::LinkerInfo
    } else if segment == b"__TEXT" || segment == b"__DATA_CONST" {
        SectionKind::ReadOnlyData
    } else {
        SectionKind::Data
    };
    ObjectSection {
        number: SectionNumber(u32::try_from(index + 1).unwrap_or(u32::MAX)),
        name,
        segment,
        size,
        alignment: 1u64 << align.min(63),
        contents,
        kind,
        flags: u64::from(flags),
    }
}
