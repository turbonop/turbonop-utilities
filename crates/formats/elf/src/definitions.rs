//! ELF's definitions (the gABI's, with the values the GNU, LLVM, and
//! Android tools and the processor supplements add): typed where a value
//! has a closed meaning, constants where it is a set of flags or depends
//! on more than itself.

use turbonop_core::Endian;

use crate::Machine;
use crate::spelling;

/// 32- or 64-bit (`e_ident[EI_CLASS]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    Elf32,
    Elf64,
}

impl Class {
    /// The class `e_ident[EI_CLASS]` names (`ELFCLASS32`, `ELFCLASS64`), or
    /// `None` for another value.
    pub const fn from_identification(byte: u8) -> Option<Class> {
        match byte {
            identification::ELFCLASS32 => Some(Class::Elf32),
            identification::ELFCLASS64 => Some(Class::Elf64),
            _ => None,
        }
    }

    /// Its `e_ident[EI_CLASS]` value.
    pub const fn identification(self) -> u8 {
        match self {
            Class::Elf32 => identification::ELFCLASS32,
            Class::Elf64 => identification::ELFCLASS64,
        }
    }

    /// The size of its words (`Elf32_Addr` or `Elf64_Addr`, `_Off`, ...), in
    /// bytes.
    pub const fn word_size(self) -> u64 {
        match self {
            Class::Elf32 => 4,
            Class::Elf64 => 8,
        }
    }
}

/// The byte order `e_ident[EI_DATA]` names (`ELFDATA2LSB`, `ELFDATA2MSB`),
/// or `None` for another value.
pub const fn endian_from_identification(byte: u8) -> Option<Endian> {
    match byte {
        identification::ELFDATA2LSB => Some(Endian::Little),
        identification::ELFDATA2MSB => Some(Endian::Big),
        _ => None,
    }
}

/// `e_ident`: where its fields are, and their values (the gABI's names).
pub mod identification {
    /// The magic number, `e_ident[EI_MAG0..=EI_MAG3]`.
    pub const ELFMAG: [u8; 4] = *b"\x7fELF";
    pub const EI_CLASS: usize = 4;
    pub const EI_DATA: usize = 5;
    pub const EI_VERSION: usize = 6;
    pub const EI_OSABI: usize = 7;
    pub const EI_ABIVERSION: usize = 8;
    /// `e_ident`'s size.
    pub const EI_NIDENT: usize = 16;
    pub const ELFCLASSNONE: u8 = 0;
    pub const ELFCLASS32: u8 = 1;
    pub const ELFCLASS64: u8 = 2;
    pub const ELFDATANONE: u8 = 0;
    pub const ELFDATA2LSB: u8 = 1;
    pub const ELFDATA2MSB: u8 = 2;
    /// `EV_CURRENT`, `e_ident[EI_VERSION]` and `e_version`.
    pub const EV_CURRENT: u8 = 1;
}

/// What type of ELF file a file is (`e_type`, `ET_*`).
///
/// Any value can be held: those without a type of their own (`ET_NONE`,
/// and the OS's and processors' ranges) are [`FileType::Other`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileType {
    /// A relocatable object (`ET_REL`).
    Relocatable,
    /// An executable (`ET_EXEC`).
    Executable,
    /// A shared object, or a position-independent executable (`ET_DYN`).
    SharedObject,
    /// A core file (`ET_CORE`).
    Core,
    /// Another value (`ET_NONE`, 0, among them).
    Other(u16),
}

impl FileType {
    pub const ET_NONE: u16 = 0;
    pub const ET_REL: u16 = 1;
    pub const ET_EXEC: u16 = 2;
    pub const ET_DYN: u16 = 3;
    pub const ET_CORE: u16 = 4;

    /// The type `e_type` gives.
    pub const fn from_value(value: u16) -> FileType {
        match value {
            Self::ET_REL => FileType::Relocatable,
            Self::ET_EXEC => FileType::Executable,
            Self::ET_DYN => FileType::SharedObject,
            Self::ET_CORE => FileType::Core,
            other => FileType::Other(other),
        }
    }

    /// Its `e_type`.
    pub const fn value(self) -> u16 {
        match self {
            FileType::Relocatable => Self::ET_REL,
            FileType::Executable => Self::ET_EXEC,
            FileType::SharedObject => Self::ET_DYN,
            FileType::Core => Self::ET_CORE,
            FileType::Other(other) => other,
        }
    }
}

/// What kind of ELF file `data` is, from its `e_ident` and `e_type` alone
/// (nothing else is read or checked), or `None` if it isn't ELF (its magic,
/// class, or byte order not ELF's) or is too short to say.
pub fn file_kind(data: &[u8]) -> Option<FileType> {
    if !data.starts_with(&identification::ELFMAG) {
        return None;
    }
    Class::from_identification(*data.get(identification::EI_CLASS)?)?;
    let endian = endian_from_identification(*data.get(identification::EI_DATA)?)?;
    let value = turbonop_core::u16_at(data, 16, endian)?;
    Some(FileType::from_value(value))
}

macro_rules! newtype {
    (
        $(#[$meta:meta])*
        $name:ident($int:ty) {
            $($(#[$const_meta:meta])* $constant:ident = $value:expr;)*
        }
    ) => {
        $(#[$meta])*
        ///
        /// Any value can be held, not only those named here: a file written
        /// back keeps the value it was read with.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $int);

        impl $name {
            $($(#[$const_meta])* pub const $constant: $name = $name($value);)*
        }

        impl From<$int> for $name {
            fn from(value: $int) -> Self {
                $name(value)
            }
        }
    };
}

newtype! {
    /// The OS or ABI a file is for (`e_ident[EI_OSABI]`, `ELFOSABI_*`).
    OsAbi(u8) {
        /// UNIX System V, or none in particular (`ELFOSABI_SYSV`).
        NONE = 0;
        HPUX = 1;
        NETBSD = 2;
        /// GNU, Linux among them (`ELFOSABI_LINUX`).
        GNU = 3;
        HURD = 4;
        SOLARIS = 6;
        AIX = 7;
        IRIX = 8;
        FREEBSD = 9;
        TRU64 = 10;
        MODESTO = 11;
        OPENBSD = 12;
        OPENVMS = 13;
        NSK = 14;
        AROS = 15;
        FENIXOS = 16;
        CLOUDABI = 17;
        OPENVOS = 18;
        /// AMD's GPUs (`ELFOSABI_AMDGPU_HSA`), the first of the processors'.
        AMDGPU_HSA = 64;
        AMDGPU_PAL = 65;
        AMDGPU_MESA3D = 66;
        /// Arm's (`ELFOSABI_ARM`).
        ARM = 97;
        /// No OS (`ELFOSABI_STANDALONE`).
        STANDALONE = 255;
    }
}

newtype! {
    /// A section's type (`sh_type`, `SHT_*`).
    ///
    /// Processor-specific types share values (`SHT_ARM_EXIDX` is
    /// `SHT_X86_64_UNWIND`): which a value is depends on the machine.
    SectionType(u32) {
        NULL = 0;
        PROGBITS = 1;
        SYMTAB = 2;
        STRTAB = 3;
        RELA = 4;
        HASH = 5;
        DYNAMIC = 6;
        NOTE = 7;
        NOBITS = 8;
        REL = 9;
        SHLIB = 10;
        DYNSYM = 11;
        INIT_ARRAY = 14;
        FINI_ARRAY = 15;
        PREINIT_ARRAY = 16;
        GROUP = 17;
        SYMTAB_SHNDX = 18;
        RELR = 19;
        /// LLVM's compact relocations (`SHT_CREL`).
        CREL = 0x4000_0014;
        /// Android's packed relocations (APS2).
        ANDROID_REL = 0x6000_0001;
        ANDROID_RELA = 0x6000_0002;
        /// LLVM's address-significance table.
        LLVM_ADDRSIG = 0x6FFF_4C03;
        ANDROID_RELR = 0x6FFF_FF00;
        GNU_ATTRIBUTES = 0x6FFF_FFF5;
        GNU_HASH = 0x6FFF_FFF6;
        GNU_VERDEF = 0x6FFF_FFFD;
        GNU_VERNEED = 0x6FFF_FFFE;
        GNU_VERSYM = 0x6FFF_FFFF;
        /// Arm's exception index table.
        ARM_EXIDX = 0x7000_0001;
        ARM_PREEMPTMAP = 0x7000_0002;
        ARM_ATTRIBUTES = 0x7000_0003;
        /// x86-64's unwind tables (`.eh_frame` may have this type).
        X86_64_UNWIND = 0x7000_0001;
        RISCV_ATTRIBUTES = 0x7000_0003;
        /// MIPS's register usage (`.reginfo`).
        MIPS_REGINFO = 0x7000_0006;
        /// MIPS's options (`.MIPS.options`).
        MIPS_OPTIONS = 0x7000_000D;
        MIPS_ABIFLAGS = 0x7000_002A;
    }
}

impl SectionType {
    /// Its `SHT_*` name on `machine`, as llvm-readobj spells it.
    pub fn name(self, machine: Machine) -> Option<&'static str> {
        spelling::section_type(machine.0, u64::from(self.0))
    }

    /// Whether it holds relocations with addends (`SHT_RELA`) or without
    /// (`SHT_REL`), or LLVM's compact ones (`SHT_CREL`).
    pub fn is_relocations(self) -> bool {
        matches!(
            self,
            SectionType::REL | SectionType::RELA | SectionType::CREL
        )
    }
}

newtype! {
    /// A segment's type (`p_type`, `PT_*`).
    SegmentType(u32) {
        NULL = 0;
        LOAD = 1;
        DYNAMIC = 2;
        INTERP = 3;
        NOTE = 4;
        SHLIB = 5;
        PHDR = 6;
        TLS = 7;
        GNU_EH_FRAME = 0x6474_E550;
        GNU_STACK = 0x6474_E551;
        GNU_RELRO = 0x6474_E552;
        GNU_PROPERTY = 0x6474_E553;
        /// MIPS: which ABI its objects are of.
        MIPS_ABIFLAGS = 0x7000_0003;
    }
}

impl SegmentType {
    /// Its `PT_*` name on `machine`, as llvm-readobj spells it.
    pub fn name(self, machine: Machine) -> Option<&'static str> {
        spelling::segment_type(machine.0, u64::from(self.0))
    }
}

newtype! {
    /// A symbol's binding (`ELF*_ST_BIND(st_info)`, `STB_*`).
    SymbolBinding(u8) {
        LOCAL = 0;
        GLOBAL = 1;
        WEAK = 2;
        /// GNU's unique global: one definition in the whole process.
        GNU_UNIQUE = 10;
    }
}

newtype! {
    /// A symbol's type (`ELF*_ST_TYPE(st_info)`, `STT_*`).
    SymbolType(u8) {
        NOTYPE = 0;
        OBJECT = 1;
        FUNC = 2;
        SECTION = 3;
        FILE = 4;
        COMMON = 5;
        TLS = 6;
        /// GNU's indirect function: its value is a resolver, which returns
        /// the function's address.
        GNU_IFUNC = 10;
    }
}

newtype! {
    /// A symbol's visibility (`ELF*_ST_VISIBILITY(st_other)`, `STV_*`).
    SymbolVisibility(u8) {
        DEFAULT = 0;
        INTERNAL = 1;
        HIDDEN = 2;
        PROTECTED = 3;
    }
}

impl SymbolBinding {
    /// The binding of `st_info` (its high four bits).
    pub const fn of(info: u8) -> SymbolBinding {
        SymbolBinding(info >> 4)
    }
}

impl SymbolType {
    /// The type of `st_info` (its low four bits).
    pub const fn of(info: u8) -> SymbolType {
        SymbolType(info & 0xF)
    }
}

/// `st_info` of a binding and a type (`ELF*_ST_INFO`).
pub const fn symbol_info(binding: SymbolBinding, kind: SymbolType) -> u8 {
    binding.0 << 4 | (kind.0 & 0xF)
}

impl SymbolVisibility {
    /// The visibility of `st_other` (its low two bits).
    pub const fn of(other: u8) -> SymbolVisibility {
        SymbolVisibility(other & 3)
    }
}

newtype! {
    /// A dynamic section entry's tag (`d_tag`, `DT_*`).
    DynamicTag(u64) {
        NULL = 0;
        NEEDED = 1;
        PLTRELSZ = 2;
        PLTGOT = 3;
        HASH = 4;
        STRTAB = 5;
        SYMTAB = 6;
        RELA = 7;
        RELASZ = 8;
        RELAENT = 9;
        STRSZ = 10;
        SYMENT = 11;
        INIT = 12;
        FINI = 13;
        SONAME = 14;
        RPATH = 15;
        SYMBOLIC = 16;
        REL = 17;
        RELSZ = 18;
        RELENT = 19;
        PLTREL = 20;
        DEBUG = 21;
        TEXTREL = 22;
        JMPREL = 23;
        BIND_NOW = 24;
        INIT_ARRAY = 25;
        FINI_ARRAY = 26;
        INIT_ARRAYSZ = 27;
        FINI_ARRAYSZ = 28;
        RUNPATH = 29;
        FLAGS = 30;
        PREINIT_ARRAY = 32;
        PREINIT_ARRAYSZ = 33;
        SYMTAB_SHNDX = 34;
        RELRSZ = 35;
        RELR = 36;
        RELRENT = 37;
        GNU_HASH = 0x6FFF_FEF5;
        VERSYM = 0x6FFF_FFF0;
        RELACOUNT = 0x6FFF_FFF9;
        RELCOUNT = 0x6FFF_FFFA;
        FLAGS_1 = 0x6FFF_FFFB;
        VERDEF = 0x6FFF_FFFC;
        VERDEFNUM = 0x6FFF_FFFD;
        VERNEED = 0x6FFF_FFFE;
        VERNEEDNUM = 0x6FFF_FFFF;
        /// Objects to load to watch the loader (`LD_AUDIT`'s): of the
        /// program's own dependencies (`DEPAUDIT`), or of this object
        /// (`AUDIT`).
        DEPAUDIT = 0x6FFF_FEFB;
        AUDIT = 0x6FFF_FEFC;
        /// A library whose symbols come before this one's, if it is there.
        AUXILIARY = 0x7FFF_FFFD;
        /// A library this one stands for: its symbols are that one's.
        FILTER = 0x7FFF_FFFF;
        /// MIPS's GOT: how many local entries it starts with (the reserved
        /// ones counted), which the loader relocates by the load address.
        MIPS_LOCAL_GOTNO = 0x7000_000A;
        /// MIPS's dynamic symbols: how many.
        MIPS_SYMTABNO = 0x7000_0011;
        /// MIPS's first dynamic symbol with a (global) GOT entry: those from
        /// it on have one each, in order, after the local entries.
        MIPS_GOTSYM = 0x7000_0013;
    }
}

impl DynamicTag {
    /// Its name on `machine`, `DT_` left out, as llvm-readobj prints it.
    pub fn name(self, machine: Machine) -> Option<&'static str> {
        spelling::dynamic_tag(machine.0, self.0)
    }
}

newtype! {
    /// How a compressed section's bytes are compressed (`ch_type`,
    /// `ELFCOMPRESS_*`).
    CompressionType(u32) {
        ZLIB = 1;
        ZSTD = 2;
    }
}

/// The program header count that says the count is in section 0's
/// `sh_info` (`PN_XNUM`).
pub const PN_XNUM: u16 = 0xFFFF;

/// Section indexes (`SHN_*`): the gABI's reserved ones, and the processors'
/// that are read here. They are `u32`s, as a symbol's section index is once
/// `SHN_XINDEX` is followed; the 16-bit fields that hold them
/// (`st_shndx`, `e_shstrndx`) are compared through `u32::from`.
pub mod section_index {
    pub const UNDEF: u32 = 0;
    /// The first reserved index.
    pub const LORESERVE: u32 = 0xFF00;
    pub const LOPROC: u32 = 0xFF00;
    pub const HIPROC: u32 = 0xFF1F;
    pub const LOOS: u32 = 0xFF20;
    pub const HIOS: u32 = 0xFF3F;
    pub const ABS: u32 = 0xFFF1;
    pub const COMMON: u32 = 0xFFF2;
    /// The index is elsewhere: a symbol's in `SHT_SYMTAB_SHNDX`, the
    /// section-name table's in section 0's `sh_link`.
    pub const XINDEX: u32 = 0xFFFF;
    pub const HIRESERVE: u32 = 0xFFFF;
    /// x86-64's large common symbols.
    pub const X86_64_LCOMMON: u32 = 0xFF02;
}

/// Section flags (`sh_flags`, `SHF_*`).
pub mod section_flags {
    pub const WRITE: u64 = 0x1;
    pub const ALLOC: u64 = 0x2;
    pub const EXECINSTR: u64 = 0x4;
    pub const MERGE: u64 = 0x10;
    pub const STRINGS: u64 = 0x20;
    pub const INFO_LINK: u64 = 0x40;
    pub const LINK_ORDER: u64 = 0x80;
    pub const OS_NONCONFORMING: u64 = 0x100;
    pub const GROUP: u64 = 0x200;
    pub const TLS: u64 = 0x400;
    pub const COMPRESSED: u64 = 0x800;
    /// Kept through garbage collection (GNU).
    pub const GNU_RETAIN: u64 = 0x20_0000;
    pub const MASKOS: u64 = 0x0FF0_0000;
    /// Left out of the linked image (it is for the linker).
    pub const EXCLUDE: u64 = 0x8000_0000;
    pub const MASKPROC: u64 = 0xF000_0000;
}

/// Segment flags (`p_flags`, `PF_*`).
pub mod segment_flags {
    pub const X: u32 = 0x1;
    pub const W: u32 = 0x2;
    pub const R: u32 = 0x4;
    pub const MASKOS: u32 = 0x0FF0_0000;
    pub const MASKPROC: u32 = 0xF000_0000;
}

/// `DT_FLAGS`' bits (`DF_*`).
pub mod dynamic_flags {
    pub const ORIGIN: u64 = 0x1;
    pub const SYMBOLIC: u64 = 0x2;
    pub const TEXTREL: u64 = 0x4;
    pub const BIND_NOW: u64 = 0x8;
    /// It uses thread-local storage at fixed offsets from the thread
    /// pointer: there must be room in what the program started with.
    pub const STATIC_TLS: u64 = 0x10;
}

/// `DT_FLAGS_1`'s bits (`DF_1_*`): those read here.
pub mod dynamic_flags_1 {
    pub const NOW: u64 = 0x1;
    /// The default directories aren't searched for what it needs.
    pub const NODEFLIB: u64 = 0x800;
    pub const PIE: u64 = 0x0800_0000;
}

/// The file header's flags (`e_flags`, `EF_*`): what each says is its
/// machine's. Those read here.
pub mod header_flags {
    /// ARM: the version of the EABI.
    pub const ARM_EABI_MASK: u32 = 0xFF00_0000;
    pub const ARM_EABI_VERSION_5: u32 = 0x0500_0000;
    pub const ARM_ABI_FLOAT_SOFT: u32 = 0x200;
    pub const ARM_ABI_FLOAT_HARD: u32 = 0x400;

    /// MIPS: the N32 ABI.
    pub const MIPS_ABI2: u32 = 0x20;
    /// MIPS: 64-bit floating-point registers, in the O32 ABI.
    pub const MIPS_FP64: u32 = 0x200;
    /// MIPS: NaNs as IEEE 754-2008 encodes them.
    pub const MIPS_NAN2008: u32 = 0x400;

    pub const RISCV_FLOAT_ABI: u32 = 0x6;

    /// How a RISC-V object of these flags passes floating-point values.
    pub const fn riscv_float_abi(flags: u32) -> &'static str {
        match flags & RISCV_FLOAT_ABI {
            0x0 => "soft float",
            0x2 => "single float",
            0x4 => "double float",
            _ => "quad float",
        }
    }
}

/// GNU properties (`NT_GNU_PROPERTY_TYPE_0`'s `pr_type`): what each says
/// is its processor's (`GNU_PROPERTY_X86_FEATURE_1_AND`, ...).
pub mod gnu_property {
    /// x86: the features every part of the image has (`X86_FEATURE_*`).
    pub const X86_FEATURE_1_AND: u32 = 0xC000_0002;
    /// x86: the instruction set levels it needs (`X86_ISA_*`).
    pub const X86_ISA_1_NEEDED: u32 = 0xC000_8002;
    /// AArch64: the features every part has (`AARCH64_FEATURE_*`).
    pub const AARCH64_FEATURE_1_AND: u32 = 0xC000_0000;
    /// RISC-V: the features every part has (`RISCV_FEATURE_*`).
    pub const RISCV_FEATURE_1_AND: u32 = 0xC000_0000;

    pub const X86_FEATURE_IBT: u32 = 0x1;
    pub const X86_FEATURE_SHSTK: u32 = 0x2;

    pub const X86_ISA_BASELINE: u32 = 0x1;
    pub const X86_ISA_V2: u32 = 0x2;
    pub const X86_ISA_V3: u32 = 0x4;
    pub const X86_ISA_V4: u32 = 0x8;

    pub const AARCH64_FEATURE_BTI: u32 = 0x1;
    pub const AARCH64_FEATURE_PAC: u32 = 0x2;
    pub const AARCH64_FEATURE_GCS: u32 = 0x4;

    pub const RISCV_FEATURE_CFI_LP_UNLABELED: u32 = 0x1;
    pub const RISCV_FEATURE_CFI_SS: u32 = 0x2;
}

/// A section group's flags (its first word, `GRP_*`).
pub mod group_flags {
    /// Its sections are a COMDAT, one of possibly several copies the
    /// linker keeps one of.
    pub const COMDAT: u32 = 0x1;
    pub const MASKOS: u32 = 0x0FF0_0000;
    pub const MASKPROC: u32 = 0xF000_0000;
}

/// Note types (`n_type`, `NT_*`): what one means depends on its owner's
/// name (`GNU`, `CORE`, `LINUX`).
pub mod note_type {
    /// `GNU`: the ABI's OS and version.
    pub const GNU_ABI_TAG: u32 = 1;
    /// `GNU`: the hardware capabilities.
    pub const GNU_HWCAP: u32 = 2;
    /// `GNU`: the build ID.
    pub const GNU_BUILD_ID: u32 = 3;
    /// `GNU`: gold's version.
    pub const GNU_GOLD_VERSION: u32 = 4;
    /// `GNU`: program properties (CET, BTI, ...).
    pub const GNU_PROPERTY_TYPE_0: u32 = 5;
    /// `CORE`: a thread's status and general registers.
    pub const PRSTATUS: u32 = 1;
    /// `CORE`: a thread's floating-point registers.
    pub const PRFPREG: u32 = 2;
    /// `CORE`: the process's information.
    pub const PRPSINFO: u32 = 3;
    pub const TASKSTRUCT: u32 = 4;
    /// `CORE`: the auxiliary vector.
    pub const AUXV: u32 = 6;
    /// `CORE`: the signal's information.
    pub const SIGINFO: u32 = 0x5349_4749;
    /// `CORE`: the files mapped.
    pub const FILE: u32 = 0x4649_4C45;
    /// `LINUX`: i386's extended floating-point registers.
    pub const PRXFPREG: u32 = 0x46E6_2B7F;
    /// `LINUX`: x86's XSAVE area.
    pub const X86_XSTATE: u32 = 0x202;
    /// `LINUX`: Arm's VFP registers.
    pub const ARM_VFP: u32 = 0x400;
    /// `LINUX`: ARM64's thread pointer.
    pub const ARM_TLS: u32 = 0x401;
    /// `LINUX`: ARM64's pointer authentication masks.
    pub const ARM_PAC_MASK: u32 = 0x406;
}
