//! The slots an image's loader fills with other modules' addresses, and
//! what each is of: PE's import address tables (and delay-load ones),
//! ELF's GOT and PLT entries for symbols it doesn't define, Mach-O's binds.

use alloc::vec::Vec;

use turbonop_elf::{SectionType, section_index};

/// What an [`ImportSlot`] holds the address of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Imported<'data> {
    /// A symbol, by its name (as linked: decorated, mangled).
    Name(&'data [u8]),
    /// A PE export by its ordinal.
    Ordinal(u16),
}

/// A slot the loader fills with an address in another module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ImportSlot<'data> {
    /// Where the slot is.
    pub address: u64,
    /// Its width in bytes.
    pub width: u8,
    /// The library it's from, if the format says (PE's DLL, Mach-O's
    /// dylib's install name; ELF's symbols are looked up in every library).
    pub library: Option<&'data [u8]>,
    /// What it's the address of.
    pub imported: Imported<'data>,
    /// Whether it's filled on first use (PE's delay-load imports), not
    /// when the image loads.
    pub delayed: bool,
}

impl<'data> ImportSlot<'data> {
    /// The import's name as one string: `library!name` (or
    /// `library!#ordinal`) where the library is known, else the name.
    pub fn qualified_name(&self) -> alloc::string::String {
        use alloc::format;
        use alloc::string::String;
        let what = match self.imported {
            Imported::Name(n) => String::from_utf8_lossy(n).into_owned(),
            Imported::Ordinal(o) => format!("#{o}"),
        };
        match self.library {
            Some(l) => format!("{}!{what}", String::from_utf8_lossy(l)),
            None => what,
        }
    }
}

/// Import slots by address, each once.
pub(crate) fn finish(mut slots: Vec<ImportSlot<'_>>) -> Vec<ImportSlot<'_>> {
    slots.sort_by_key(|s| s.address);
    slots.dedup_by_key(|s| s.address);
    slots
}

pub(crate) fn pe_slots<'data>(pe: &turbonop_pe_image::ImageFile<'data>) -> Vec<ImportSlot<'data>> {
    use turbonop_pe_image::imports::ImportName;
    let mut out = Vec::new();
    let width = if pe.optional_header().is_64() { 8 } else { 4 };
    let imported = |i: ImportName<'data>| match i {
        ImportName::Name { name, .. } => Imported::Name(name),
        ImportName::Ordinal(o) => Imported::Ordinal(o),
    };
    for dll in pe.imports() {
        for t in dll.thunks() {
            out.push(ImportSlot {
                address: u64::from(t.iat_rva.0),
                width,
                library: Some(dll.name),
                imported: imported(t.import),
                delayed: false,
            });
        }
    }
    for dll in pe.delay_imports() {
        for t in dll.thunks() {
            out.push(ImportSlot {
                address: u64::from(t.iat_rva.0),
                width,
                library: Some(dll.name),
                imported: imported(t.import),
                delayed: true,
            });
        }
    }
    out
}

pub(crate) fn elf_slots<'data>(
    image: &turbonop_elf_image::ImageFile<'data>,
) -> Vec<ImportSlot<'data>> {
    let mut out = Vec::new();
    let elf = image.elf();
    let width = match elf.class() {
        turbonop_elf::Class::Elf32 => 4,
        turbonop_elf::Class::Elf64 => 8,
    };
    let machine = elf.header().machine;
    let sections = elf.sections();
    for s in sections
        .iter()
        .filter(|s| s.is_alloc() && (s.kind == SectionType::REL || s.kind == SectionType::RELA))
    {
        let symbols = sections
            .get(s.link as usize)
            .map(|t| elf.symbols_in(t))
            .unwrap_or_default();
        for r in elf.relocations_in(s) {
            if turbonop_elf::address_relocation(machine, r.kind)
                != Some(turbonop_elf::AddressRelocation::Symbol)
            {
                continue;
            }
            if let Some(sym) = symbols
                .get(r.symbol as usize)
                .filter(|sym| sym.shndx == section_index::UNDEF && !sym.name.is_empty())
            {
                out.push(ImportSlot {
                    address: r.offset,
                    width,
                    library: None,
                    imported: Imported::Name(sym.name),
                    delayed: false,
                });
            }
        }
    }
    // (MIPS's global offset table, whose symbols no relocation names.)
    if machine == turbonop_elf::Machine::MIPS {
        let undefined = crate::elf::mips_global_got(image)
            .into_iter()
            .filter(|(_, sym)| sym.shndx == section_index::UNDEF && !sym.name.is_empty());
        out.extend(undefined.map(|(address, sym)| ImportSlot {
            address,
            width,
            library: None,
            imported: Imported::Name(sym.name),
            delayed: false,
        }));
    }
    out
}

pub(crate) fn macho_slots<'data>(
    m: &turbonop_macho_image::ImageFile<'data>,
) -> Vec<ImportSlot<'data>> {
    let mut out = Vec::new();
    let dylibs = m.dylibs();
    for f in m.fixups() {
        let turbonop_macho_image::FixupKind::Bind {
            symbol, library, ..
        } = f.kind
        else {
            continue;
        };
        if symbol.is_empty() {
            continue;
        }
        // (Ordinals count the libraries from 1; 0 and below are the image
        // itself, the main executable, and a flat lookup.)
        let library = usize::try_from(library)
            .ok()
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| dylibs.get(i))
            .map(|d| d.name);
        out.push(ImportSlot {
            address: f.address,
            width: f.width,
            library,
            imported: Imported::Name(symbol),
            delayed: false,
        });
    }
    out
}
