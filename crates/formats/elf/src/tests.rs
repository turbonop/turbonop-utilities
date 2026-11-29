//! The definitions' own behaviour: machines' architectures, and which
//! kind of file a header says.

use crate::{Class, FileKind, Machine, file_kind};

#[test]
fn machines_name_architectures() {
    use turbonop_core::Arch;
    assert_eq!(Machine::X86_64.arch(Class::Elf64), Arch::X64);
    // x32: ELF32, x64 instructions.
    assert_eq!(Machine::X86_64.arch(Class::Elf32), Arch::X64);
    assert_eq!(Machine::I386.arch(Class::Elf32), Arch::X86);
    assert_eq!(Machine::AARCH64.arch(Class::Elf64), Arch::Arm64);
    assert_eq!(Machine::ARM.arch(Class::Elf32), Arch::Arm);
    assert_eq!(Machine::RISCV.arch(Class::Elf32), Arch::RiscV32);
    assert_eq!(Machine::RISCV.arch(Class::Elf64), Arch::RiscV64);
    assert_eq!(Machine::MIPS.arch(Class::Elf64), Arch::Mips64);
    assert_eq!(Machine::MIPS_RS3_LE.arch(Class::Elf32), Arch::Mips);
    assert_eq!(Machine::LOONGARCH.arch(Class::Elf64), Arch::LoongArch64);
    assert_eq!(Machine::S390.arch(Class::Elf64), Arch::S390x);
    assert_eq!(Machine::S390.arch(Class::Elf32), Arch::Unknown);
    assert_eq!(Machine::PPC64.arch(Class::Elf64), Arch::PowerPc64);
    assert_eq!(Machine::SPARCV9.arch(Class::Elf64), Arch::Sparc64);
    assert_eq!(Machine::ALPHA_UNOFFICIAL.arch(Class::Elf64), Arch::Alpha64);
    assert_eq!(Machine::BPF.arch(Class::Elf64), Arch::Unknown);
    assert_eq!(Machine::NONE.arch(Class::Elf64), Arch::Unknown);
}

#[test]
fn file_kind_reads_only_the_header() {
    let mut h = [0u8; 18];
    h[..4].copy_from_slice(b"ELF");
    h[4] = 2;
    h[5] = 1;
    h[16] = 1;
    assert_eq!(file_kind(&h), Some(FileKind::Relocatable));
    h[16] = 3;
    assert_eq!(file_kind(&h), Some(FileKind::SharedObject));
    h[16] = 0xFE;
    h[17] = 0xFF;
    assert_eq!(file_kind(&h), Some(FileKind::Other(0xFFFE)));
    assert_eq!(FileKind::Other(0xFFFE).file_type(), 0xFFFE);
    // Big-endian: e_type's high byte first.
    h[5] = 2;
    h[16] = 0;
    h[17] = 4;
    assert_eq!(file_kind(&h), Some(FileKind::Core));
    assert_eq!(FileKind::from_type(4), FileKind::Core);
    // Not ELF, a bad class or byte order, or too short.
    assert_eq!(file_kind(&h[..17]), None);
    h[5] = 3;
    assert_eq!(file_kind(&h), None);
    assert_eq!(file_kind(b"MZ"), None);
}

#[test]
fn machines_have_readobjs_names() {
    assert_eq!(Machine::X86_64.name(), Some("EM_X86_64"));
    assert_eq!(Machine::I386.name(), Some("EM_386"));
    assert_eq!(Machine(0xFFFE).name(), None);
    assert!(!Machine(0xFFFE).is_known());
}
