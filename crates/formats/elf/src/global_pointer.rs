//! The global pointer: the address a register holds wherever an image's code
//! runs, that data near it is reached from.

use crate::{Elf, FileType, Machine, SectionType, section_index};

impl Elf<'_> {
    /// What the register the image's ABI reaches its data from holds, if the
    /// image says: MIPS's `$gp` (see [`Elf::mips_gp`]), 64-bit PowerPC's
    /// `r2` (the table of contents' pointer: 32 KiB into the global offset
    /// table, as both its ABIs have it), and RISC-V's `gp` (the linker's
    /// `__global_pointer$`, which it relaxes addresses in a program to).
    /// None for other machines, and for objects, whose linker chooses it.
    pub fn global_pointer(&self) -> Option<u64> {
        let header = self.header();
        if header.kind == FileType::Relocatable {
            return self.mips_gp();
        }
        match header.machine {
            Machine::PPC64 => self
                .sections()
                .iter()
                .find(|s| s.name == b".got")
                .map(|s| s.addr.wrapping_add(0x8000)),
            Machine::RISCV => self
                .sections()
                .iter()
                .filter(|s| matches!(s.kind, SectionType::SYMTAB | SectionType::DYNSYM))
                .flat_map(|s| self.symbols_in(s))
                .find(|s| s.name == b"__global_pointer$" && s.shndx != section_index::UNDEF)
                .map(|s| s.value),
            _ => self.mips_gp(),
        }
    }
}
