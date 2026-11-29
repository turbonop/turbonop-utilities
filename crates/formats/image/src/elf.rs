//! The ELF backend.

use alloc::vec::Vec;

use turbonop_elf::{AddressRelocation, Class, Elf};
use turbonop_elf::{
    DynamicTag, FileKind, Machine, SectionType, group_flags, relocation, section_flags,
    section_index,
};
use turbonop_elf_image::ImageFile;
use turbonop_elf_object::ObjectFile;

use crate::{DebugId, Kind, Section, SectionFlags};

/// A relocatable ELF object, with its sections laid out (see
/// [`ObjectFile::section_addresses`]) once.
#[derive(Clone, Debug)]
pub struct ElfObject<'data> {
    file: ObjectFile<'data>,
    addresses: Vec<u64>,
}

impl<'data> ElfObject<'data> {
    pub(crate) fn new(file: ObjectFile<'data>) -> Self {
        let addresses = file.section_addresses();
        Self { file, addresses }
    }

    /// The object.
    pub fn file(&self) -> &ObjectFile<'data> {
        &self.file
    }

    /// Each section's address, by its index (see
    /// [`ObjectFile::section_addresses`]).
    pub fn section_addresses(&self) -> &[u64] {
        &self.addresses
    }
}

pub(crate) fn kind(elf: &Elf<'_>) -> Kind {
    match elf.header().kind {
        FileKind::Relocatable => Kind::Object,
        FileKind::Core => Kind::Dump,
        _ if debug_only(elf) => Kind::Debug,
        _ => Kind::Linked,
    }
}

/// Whether it is a separate debug file (`objcopy --only-keep-debug`'s, or
/// `eu-strip -f`'s): its loaded sections described but empty (`SHT_NOBITS`;
/// its notes kept, its build ID among them), its DWARF all its contents.
fn debug_only(elf: &Elf<'_>) -> bool {
    let mut loaded = false;
    let mut dwarf = false;
    for s in elf.sections() {
        if s.flags & section_flags::ALLOC != 0 && s.size > 0 && s.kind != SectionType::NOTE {
            if s.kind != SectionType::NOBITS {
                return false;
            }
            loaded = true;
        }
        dwarf |= s.name == b".debug_info" || s.name == b".zdebug_info";
    }
    loaded && dwarf
}

/// Translates a section's type and flags to [`SectionFlags`].
pub(crate) fn flags(kind: SectionType, flags: u64, comdat: bool) -> SectionFlags {
    let alloc = flags & section_flags::ALLOC != 0;
    let exec = flags & section_flags::EXECINSTR != 0;
    let mut f = 0;
    if alloc {
        f |= SectionFlags::READ;
    } else {
        f |= SectionFlags::NOT_LOADED;
    }
    if flags & section_flags::WRITE != 0 {
        f |= SectionFlags::WRITE;
    }
    if exec {
        f |= SectionFlags::EXECUTE | SectionFlags::CODE;
    }
    if kind == SectionType::NOBITS {
        f |= SectionFlags::ZERO_FILL;
    } else if alloc && !exec {
        f |= SectionFlags::DATA;
    }
    if comdat {
        f |= SectionFlags::COMDAT;
    }
    if flags & section_flags::EXCLUDE != 0 {
        f |= SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED;
    }
    SectionFlags(f)
}

/// The sections of `elf`, laid out at `addresses` if it is an object (see
/// [`ObjectFile::section_addresses`]), else at their headers' addresses.
pub(crate) fn sections<'data>(elf: &Elf<'data>, addresses: Option<&[u64]>) -> Vec<Section<'data>> {
    let object = addresses.is_some();
    // The members of COMDAT groups.
    let mut comdat: Vec<u32> = elf
        .groups()
        .into_iter()
        .filter(|g| g.flags & group_flags::COMDAT != 0)
        .flat_map(|g| g.members)
        .collect();
    comdat.sort_unstable();
    elf.sections()
        .iter()
        .filter(|s| s.kind != SectionType::NULL)
        .enumerate()
        .map(|(index, s)| {
            let in_comdat = u32::try_from(s.index).is_ok_and(|i| comdat.binary_search(&i).is_ok());
            // Sections that aren't loaded have no extent in memory (their
            // address is 0); objects' sections have their size.
            let vm_size = if object || s.is_alloc() { s.size } else { 0 };
            Section {
                index,
                name: s.name,
                // (An object's, laid out as a linker would.)
                addr: addresses
                    .and_then(|a| a.get(s.index).copied())
                    .unwrap_or(s.addr),
                vm_size,
                file_offset: s.offset,
                file_size: s.file_size(),
                flags: flags(s.kind, s.flags, in_comdat),
                // (ELF's flags are 64 bits wide; every one defined is in the
                // low 32.)
                raw_flags: u32::try_from(s.flags & 0xFFFF_FFFF).unwrap_or_default(),
            }
        })
        .collect()
}

/// Its debug identities: its build ID (`build_id`: an image's may be in a
/// note segment), and its links to separate debug files.
pub(crate) fn debug_ids<'data>(
    elf: &Elf<'data>,
    build_id: Option<&'data [u8]>,
) -> Vec<DebugId<'data>> {
    let mut out = Vec::new();
    if let Some(id) = build_id {
        out.push(DebugId::BuildId(id));
    }
    if let Some(l) = elf.debug_link() {
        out.push(DebugId::DebugLink {
            path: l.path,
            crc: Some(l.crc),
        });
    }
    if let Some(l) = elf.alt_link() {
        out.push(DebugId::AltLink {
            path: l.path,
            build_id: l.build_id,
        });
    }
    out
}

pub(crate) fn pointer_slots(image: &ImageFile<'_>) -> Vec<crate::PointerSlot> {
    let mut out = Vec::new();
    let elf = image.elf();
    let width: u8 = match elf.class() {
        Class::Elf32 => 4,
        Class::Elf64 => 8,
    };
    let machine = elf.header().machine;
    let sections = elf.sections();
    // The word the file holds at `addr` (a REL relocation's addend).
    let word = |addr: u64| {
        let b = bytes_at(elf, None, addr, u64::from(width))?;
        Some(match elf.endian() {
            turbonop_core::Endian::Little => {
                b.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            }
            turbonop_core::Endian::Big => b.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x)),
        })
    };
    for s in sections {
        // (Relocations the loader applies are in loaded sections.)
        if !s.is_alloc() {
            continue;
        }
        if s.kind == SectionType::RELR || s.kind == SectionType::ANDROID_RELR {
            for addr in image.relr(s) {
                out.push(crate::PointerSlot {
                    addr,
                    width,
                    target: word(addr),
                });
            }
            continue;
        }
        if !matches!(
            s.kind,
            SectionType::REL
                | SectionType::RELA
                | SectionType::ANDROID_REL
                | SectionType::ANDROID_RELA
        ) {
            continue;
        }
        let symbols = sections
            .get(s.link as usize)
            .map(|t| elf.symbols_in(t))
            .unwrap_or_default();
        for r in elf.relocations_in(s) {
            // MIPS's: the word it patches plus its symbol's value, or the
            // load address (without one).
            if machine == Machine::MIPS && r.kind & 0xFF == relocation::mips::R_MIPS_REL32 {
                let addend = word(r.offset);
                let target = if r.symbol == 0 {
                    addend
                } else {
                    symbols
                        .get(r.symbol as usize)
                        .filter(|sym| sym.shndx != section_index::UNDEF)
                        .and_then(|sym| Some(sym.value.wrapping_add(addend?)))
                };
                out.push(crate::PointerSlot {
                    addr: r.offset,
                    width,
                    target,
                });
                continue;
            }
            let Some(how) = turbonop_elf::address_relocation(machine, r.kind) else {
                continue;
            };
            let addend = r.addend.map(|a| a as u64).or_else(|| word(r.offset));
            let target = match how {
                AddressRelocation::Relative | AddressRelocation::IndirectFunction => addend,
                AddressRelocation::Symbol => symbols
                    .get(r.symbol as usize)
                    .filter(|sym| sym.shndx != section_index::UNDEF)
                    .map(|sym| sym.value.wrapping_add(r.addend.map_or(0, |a| a as u64))),
            };
            out.push(crate::PointerSlot {
                addr: r.offset,
                width,
                target,
            });
        }
    }
    if machine == Machine::MIPS {
        mips_got_slots(image, width, &word, &mut out);
        out.sort_by_key(|s| s.addr);
    }
    out
}

/// MIPS's GOT entries the loader writes (no relocation says so): the
/// local ones, which it relocates by the load address (each the address
/// the file holds), and the global ones, which it sets to their symbols'
/// addresses (those defined here: an undefined symbol's is another
/// module's). The reserved entries (the lazy resolver's, and GNU's module
/// pointer, its top bit set) are none.
fn mips_got_slots(
    image: &ImageFile<'_>,
    width: u8,
    word: &dyn Fn(u64) -> Option<u64>,
    out: &mut Vec<crate::PointerSlot>,
) {
    let elf = image.elf();
    let dynamic = image.dynamic();
    let tag = |t: DynamicTag| dynamic.iter().find(|d| d.tag == t).map(|d| d.value);
    let (Some(got), Some(local)) = (tag(DynamicTag::PLTGOT), tag(DynamicTag::MIPS_LOCAL_GOTNO))
    else {
        return;
    };
    let w = u64::from(width);
    // (Bounded by what the file holds: a hostile count is not a loop of
    // billions.)
    let fits = |n: u64| bytes_at(elf, None, got, n.saturating_mul(w)).is_some();
    let local = if fits(local) { local } else { 0 };
    let top = 1u64 << (w * 8 - 1);
    for i in 0..local {
        let addr = got + i * w;
        let value = word(addr);
        if i == 0 || (i == 1 && value.is_some_and(|v| v & top != 0)) {
            continue;
        }
        out.push(crate::PointerSlot {
            addr,
            width,
            target: value,
        });
    }
    let (Some(first), Some(count)) = (tag(DynamicTag::MIPS_GOTSYM), tag(DynamicTag::MIPS_SYMTABNO))
    else {
        return;
    };
    let symbols = elf
        .sections()
        .iter()
        .find(|s| s.kind == SectionType::DYNSYM)
        .map(|t| elf.symbols_in(&t))
        .unwrap_or_default();
    let globals = count.saturating_sub(first);
    if !fits(local.saturating_add(globals)) {
        return;
    }
    for (i, sym) in symbols
        .iter()
        .enumerate()
        .skip(usize::try_from(first).unwrap_or(usize::MAX))
        .take(usize::try_from(globals).unwrap_or(0))
    {
        let index = local + (i as u64 - first);
        out.push(crate::PointerSlot {
            addr: got + index * w,
            width,
            target: (sym.shndx != section_index::UNDEF).then_some(sym.value),
        });
    }
}

/// `len` bytes at `addr` in `elf`, its sections laid out at `addresses`
/// if it is an object (see [`ObjectFile::section_addresses`]), else at
/// their headers' addresses.
pub(crate) fn bytes_at<'data>(
    elf: &Elf<'data>,
    addresses: Option<&[u64]>,
    addr: u64,
    len: u64,
) -> Option<&'data [u8]> {
    let start = |s: &turbonop_elf::Section<'_>| {
        addresses
            .and_then(|a| a.get(s.index).copied())
            .unwrap_or(s.addr)
    };
    let s = elf.sections().iter().find(|s| {
        let base = start(s);
        s.is_alloc()
            && s.has_file_data()
            && addr >= base
            && addr - base < s.size
            && len <= s.size - (addr - base)
    })?;
    let data = elf.section_data(&s);
    let at = usize::try_from(addr - start(&s)).ok()?;
    data.get(at..at.checked_add(usize::try_from(len).ok()?)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_flags() {
        let f = flags(
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::EXECINSTR,
            false,
        );
        assert!(f.contains(SectionFlags::CODE | SectionFlags::EXECUTE | SectionFlags::READ));
        assert!(!f.contains(SectionFlags::WRITE));
        assert!(!f.contains(SectionFlags::DATA));
        assert!(!f.contains(SectionFlags::NOT_LOADED));
    }

    #[test]
    fn data_and_bss_flags() {
        let data = flags(
            SectionType::PROGBITS,
            section_flags::ALLOC | section_flags::WRITE,
            false,
        );
        assert!(data.contains(SectionFlags::DATA | SectionFlags::WRITE | SectionFlags::READ));
        let bss = flags(
            SectionType::NOBITS,
            section_flags::ALLOC | section_flags::WRITE,
            false,
        );
        assert!(bss.contains(SectionFlags::ZERO_FILL | SectionFlags::WRITE));
        assert!(!bss.contains(SectionFlags::DATA));
    }

    #[test]
    fn unloaded_comdat_and_excluded() {
        assert!(flags(SectionType::PROGBITS, 0, false).contains(SectionFlags::NOT_LOADED));
        assert!(!flags(SectionType::PROGBITS, 0, false).contains(SectionFlags::READ));
        assert!(
            flags(SectionType::PROGBITS, section_flags::ALLOC, true).contains(SectionFlags::COMDAT)
        );
        let ex = flags(SectionType::PROGBITS, section_flags::EXCLUDE, false);
        assert!(ex.contains(SectionFlags::LINKER_INFO | SectionFlags::NOT_LOADED));
    }
}
