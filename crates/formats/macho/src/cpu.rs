//! The CPU a Mach-O file is for (`cputype`, `CPU_TYPE_*`) and its variant
//! (`cpusubtype`, `CPU_SUBTYPE_*`), as `<mach/machine.h>` defines them.

use alloc::string::{String, ToString};

use turbonop_core::Arch;

/// A CPU type (`cputype`, `CPU_TYPE_*`).
///
/// Any value can be held, not only those named here: a file written back
/// keeps the value it was read with. The names are `<mach/machine.h>`'s
/// without `CPU_TYPE_`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CpuType(pub u32);

impl CpuType {
    /// The bits of a CPU type that give its ABI (`CPU_ARCH_MASK`).
    pub const ARCH_MASK: u32 = 0xFF00_0000;
    /// The 64-bit ABI (`CPU_ARCH_ABI64`).
    pub const ARCH_ABI64: u32 = 0x0100_0000;
    /// The ILP32 ABI on 64-bit hardware (`CPU_ARCH_ABI64_32`).
    pub const ARCH_ABI64_32: u32 = 0x0200_0000;

    /// Any CPU (`CPU_TYPE_ANY`, -1).
    pub const ANY: CpuType = CpuType(0xFFFF_FFFF);
    pub const VAX: CpuType = CpuType(1);
    pub const ROMP: CpuType = CpuType(2);
    pub const NS32032: CpuType = CpuType(4);
    pub const NS32332: CpuType = CpuType(5);
    pub const MC680X0: CpuType = CpuType(6);
    /// i386 (`CPU_TYPE_X86`, also `CPU_TYPE_I386`).
    pub const X86: CpuType = CpuType(7);
    pub const X86_64: CpuType = CpuType(0x0100_0007);
    pub const MIPS: CpuType = CpuType(8);
    pub const NS32352: CpuType = CpuType(9);
    /// Motorola's old PowerPC.
    pub const MC98000: CpuType = CpuType(10);
    pub const HPPA: CpuType = CpuType(11);
    pub const ARM: CpuType = CpuType(12);
    pub const ARM64: CpuType = CpuType(0x0100_000C);
    /// watchOS's A64 code with 32-bit pointers.
    pub const ARM64_32: CpuType = CpuType(0x0200_000C);
    pub const MC88000: CpuType = CpuType(13);
    pub const SPARC: CpuType = CpuType(14);
    pub const I860: CpuType = CpuType(15);
    pub const I860_LITTLE: CpuType = CpuType(16);
    pub const RS6000: CpuType = CpuType(17);
    pub const POWERPC: CpuType = CpuType(18);
    pub const POWERPC64: CpuType = CpuType(0x0100_0012);
    pub const RISCV: CpuType = CpuType(24);

    /// Whether a relocation entry with `R_SCATTERED` set in its first
    /// word is a scattered one: on every CPU but x86-64, as LLVM's
    /// `MachOObjectFile::isRelocationScattered` has it (x86-64's addresses
    /// may use the bit).
    pub fn scatters(self) -> bool {
        self != CpuType::X86_64
    }

    /// The instruction set it runs.
    pub const fn arch(self) -> Arch {
        match self {
            CpuType::X86 => Arch::X86,
            CpuType::X86_64 => Arch::X64,
            CpuType::ARM => Arch::Arm,
            // arm64_32 (watchOS) is A64 code with 32-bit pointers.
            CpuType::ARM64 | CpuType::ARM64_32 => Arch::Arm64,
            CpuType::POWERPC => Arch::PowerPc,
            CpuType::POWERPC64 => Arch::PowerPc64,
            CpuType::MC680X0 => Arch::M68k,
            CpuType::SPARC => Arch::Sparc,
            CpuType::MIPS => Arch::Mips,
            _ => Arch::Unknown,
        }
    }

    /// Its name as llvm-readobj shows it (`X86-64`, `Arm64`, ...), for the
    /// CPU types LLVM names.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            CpuType::ANY => "Any",
            CpuType::X86 => "X86",
            CpuType::X86_64 => "X86-64",
            CpuType::MC98000 => "Mc98000",
            CpuType::ARM => "Arm",
            CpuType::ARM64 => "Arm64",
            CpuType::ARM64_32 => "Arm64 (ILP32)",
            CpuType::SPARC => "Sparc",
            CpuType::POWERPC => "PowerPC",
            CpuType::POWERPC64 => "PowerPC64",
            _ => return None,
        })
    }

    /// The name Apple's tools give the architecture of this CPU type and
    /// `subtype` (`arm64`, `arm64e`, `x86_64h`, `armv7s`, ...; `cpu_<n>`
    /// for a CPU type they don't name).
    pub fn arch_name(self, subtype: CpuSubtype) -> String {
        let sub = subtype.without_capabilities();
        match self {
            CpuType::X86_64 if sub == CpuSubtype::X86_64_H => "x86_64h".to_string(),
            CpuType::X86_64 => "x86_64".to_string(),
            CpuType::ARM64 if sub == CpuSubtype::ARM64E => "arm64e".to_string(),
            CpuType::ARM64 => "arm64".to_string(),
            CpuType::ARM64_32 => "arm64_32".to_string(),
            CpuType::X86 => "i386".to_string(),
            CpuType::ARM => match sub {
                CpuSubtype::ARM_V6 => "armv6",
                CpuSubtype::ARM_V7 => "armv7",
                CpuSubtype::ARM_V7F => "armv7f",
                CpuSubtype::ARM_V7S => "armv7s",
                CpuSubtype::ARM_V7K => "armv7k",
                CpuSubtype::ARM_V8 => "armv8",
                _ => "arm",
            }
            .to_string(),
            CpuType::POWERPC => "ppc".to_string(),
            CpuType::POWERPC64 => "ppc64".to_string(),
            CpuType(other) => alloc::format!("cpu_{other}"),
        }
    }
}

impl From<u32> for CpuType {
    fn from(value: u32) -> Self {
        CpuType(value)
    }
}

/// A CPU subtype (`cpusubtype`, `CPU_SUBTYPE_*`): the variant of its CPU
/// type in the low 24 bits, and capability bits in the high 8.
///
/// Any value can be held. What a value means depends on the CPU type, so
/// the names keep their CPU's part (`X86_64_H`, `ARM_V7S`, `ARM64E`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CpuSubtype(pub u32);

impl CpuSubtype {
    /// The capability bits (`CPU_SUBTYPE_MASK`).
    pub const CAPABILITY_MASK: u32 = 0xFF00_0000;
    /// 64-bit libraries (`CPU_SUBTYPE_LIB64`); in an arm64e subtype, that
    /// the pointer authentication ABI is versioned
    /// (`CPU_SUBTYPE_ARM64E_VERSIONED_PTRAUTH_ABI_MASK`).
    pub const LIB64: u32 = 0x8000_0000;
    /// An arm64e subtype's kernel pointer authentication ABI
    /// (`CPU_SUBTYPE_ARM64E_KERNEL_PTRAUTH_ABI_MASK`).
    pub const ARM64E_KERNEL_PTRAUTH_ABI_MASK: u32 = 0x4000_0000;
    /// An arm64e subtype's pointer authentication ABI version, bits 24-27
    /// (`CPU_SUBTYPE_ARM64E_PTRAUTH_MASK`).
    pub const ARM64E_PTRAUTH_MASK: u32 = 0x0F00_0000;
    /// Several (`CPU_SUBTYPE_MULTIPLE`).
    pub const MULTIPLE: CpuSubtype = CpuSubtype(0xFFFF_FFFF);

    pub const I386_ALL: CpuSubtype = CpuSubtype(3);
    pub const I486: CpuSubtype = CpuSubtype(4);
    pub const I486SX: CpuSubtype = CpuSubtype(0x84);
    pub const I586: CpuSubtype = CpuSubtype(5);
    pub const PENTPRO: CpuSubtype = CpuSubtype(0x16);
    pub const PENTII_M3: CpuSubtype = CpuSubtype(0x36);
    pub const PENTII_M5: CpuSubtype = CpuSubtype(0x56);
    pub const CELERON: CpuSubtype = CpuSubtype(0x67);
    pub const CELERON_MOBILE: CpuSubtype = CpuSubtype(0x77);
    pub const PENTIUM_3: CpuSubtype = CpuSubtype(0x08);
    pub const PENTIUM_3_M: CpuSubtype = CpuSubtype(0x18);
    pub const PENTIUM_3_XEON: CpuSubtype = CpuSubtype(0x28);
    pub const PENTIUM_M: CpuSubtype = CpuSubtype(0x09);
    pub const PENTIUM_4: CpuSubtype = CpuSubtype(0x0A);
    pub const PENTIUM_4_M: CpuSubtype = CpuSubtype(0x1A);
    pub const ITANIUM: CpuSubtype = CpuSubtype(0x0B);
    pub const ITANIUM_2: CpuSubtype = CpuSubtype(0x1B);
    pub const XEON: CpuSubtype = CpuSubtype(0x0C);
    pub const XEON_MP: CpuSubtype = CpuSubtype(0x1C);
    pub const X86_ALL: CpuSubtype = CpuSubtype(3);
    pub const X86_64_ALL: CpuSubtype = CpuSubtype(3);
    pub const X86_ARCH1: CpuSubtype = CpuSubtype(4);
    /// Haswell and later (`x86_64h`).
    pub const X86_64_H: CpuSubtype = CpuSubtype(8);

    pub const ARM_ALL: CpuSubtype = CpuSubtype(0);
    pub const ARM_V4T: CpuSubtype = CpuSubtype(5);
    pub const ARM_V6: CpuSubtype = CpuSubtype(6);
    /// ARMv5 (`CPU_SUBTYPE_ARM_V5`, also `CPU_SUBTYPE_ARM_V5TEJ`).
    pub const ARM_V5: CpuSubtype = CpuSubtype(7);
    pub const ARM_XSCALE: CpuSubtype = CpuSubtype(8);
    pub const ARM_V7: CpuSubtype = CpuSubtype(9);
    /// Cortex-A9 (`armv7f`; LLVM has it unused).
    pub const ARM_V7F: CpuSubtype = CpuSubtype(10);
    pub const ARM_V7S: CpuSubtype = CpuSubtype(11);
    pub const ARM_V7K: CpuSubtype = CpuSubtype(12);
    /// ARMv8's 32-bit state (`armv8`).
    pub const ARM_V8: CpuSubtype = CpuSubtype(13);
    pub const ARM_V6M: CpuSubtype = CpuSubtype(14);
    pub const ARM_V7M: CpuSubtype = CpuSubtype(15);
    pub const ARM_V7EM: CpuSubtype = CpuSubtype(16);
    pub const ARM_V8M_MAIN: CpuSubtype = CpuSubtype(17);
    pub const ARM_V8M_BASE: CpuSubtype = CpuSubtype(18);
    pub const ARM_V8_1M_MAIN: CpuSubtype = CpuSubtype(19);

    pub const ARM64_ALL: CpuSubtype = CpuSubtype(0);
    pub const ARM64_V8: CpuSubtype = CpuSubtype(1);
    /// With pointer authentication (`arm64e`).
    pub const ARM64E: CpuSubtype = CpuSubtype(2);
    pub const ARM64E_X1: CpuSubtype = CpuSubtype(12);

    pub const ARM64_32_V8: CpuSubtype = CpuSubtype(1);

    pub const SPARC_ALL: CpuSubtype = CpuSubtype(0);

    pub const POWERPC_ALL: CpuSubtype = CpuSubtype(0);
    pub const POWERPC_601: CpuSubtype = CpuSubtype(1);
    pub const POWERPC_602: CpuSubtype = CpuSubtype(2);
    pub const POWERPC_603: CpuSubtype = CpuSubtype(3);
    pub const POWERPC_603E: CpuSubtype = CpuSubtype(4);
    pub const POWERPC_603EV: CpuSubtype = CpuSubtype(5);
    pub const POWERPC_604: CpuSubtype = CpuSubtype(6);
    pub const POWERPC_604E: CpuSubtype = CpuSubtype(7);
    pub const POWERPC_620: CpuSubtype = CpuSubtype(8);
    pub const POWERPC_750: CpuSubtype = CpuSubtype(9);
    pub const POWERPC_7400: CpuSubtype = CpuSubtype(10);
    pub const POWERPC_7450: CpuSubtype = CpuSubtype(11);
    pub const POWERPC_970: CpuSubtype = CpuSubtype(100);

    pub const RISCV_ALL: CpuSubtype = CpuSubtype(0);

    /// The subtype without its capability bits.
    pub const fn without_capabilities(self) -> CpuSubtype {
        CpuSubtype(self.0 & !Self::CAPABILITY_MASK)
    }

    /// Its capability bits (the high 8), shifted down.
    pub const fn capabilities(self) -> u32 {
        (self.0 & Self::CAPABILITY_MASK) >> 24
    }

    /// Its `CPU_SUBTYPE_*` name for CPUs of type `cpu`, as llvm-readobj
    /// shows it (capability bits taken off first), for those it names.
    pub const fn name(self, cpu: CpuType) -> Option<&'static str> {
        let sub = self.without_capabilities();
        Some(match (cpu, sub) {
            (CpuType::X86, CpuSubtype::I386_ALL) => "CPU_SUBTYPE_I386_ALL",
            (CpuType::X86_64, CpuSubtype::X86_64_ALL) => "CPU_SUBTYPE_X86_64_ALL",
            (CpuType::X86_64, CpuSubtype::X86_ARCH1) => "CPU_SUBTYPE_X86_ARCH1",
            (CpuType::X86_64, CpuSubtype::X86_64_H) => "CPU_SUBTYPE_X86_64_H",
            (CpuType::ARM64, CpuSubtype::ARM64_ALL) => "CPU_SUBTYPE_ARM64_ALL",
            (CpuType::ARM64, CpuSubtype::ARM64_V8) => "CPU_SUBTYPE_ARM64_V8",
            (CpuType::ARM64, CpuSubtype::ARM64E) => "CPU_SUBTYPE_ARM64E",
            (CpuType::ARM64_32, CpuSubtype::ARM64_32_V8) => "CPU_SUBTYPE_ARM64_32_V8",
            (CpuType::ARM, CpuSubtype::ARM_ALL) => "CPU_SUBTYPE_ARM_ALL",
            (CpuType::ARM, CpuSubtype::ARM_V4T) => "CPU_SUBTYPE_ARM_V4T",
            (CpuType::ARM, CpuSubtype::ARM_V6) => "CPU_SUBTYPE_ARM_V6",
            (CpuType::ARM, CpuSubtype::ARM_V5) => "CPU_SUBTYPE_ARM_V5",
            (CpuType::ARM, CpuSubtype::ARM_V7) => "CPU_SUBTYPE_ARM_V7",
            (CpuType::ARM, CpuSubtype::ARM_V7S) => "CPU_SUBTYPE_ARM_V7S",
            (CpuType::ARM, CpuSubtype::ARM_V7K) => "CPU_SUBTYPE_ARM_V7K",
            (CpuType::ARM, CpuSubtype::ARM_V6M) => "CPU_SUBTYPE_ARM_V6M",
            (CpuType::ARM, CpuSubtype::ARM_V7M) => "CPU_SUBTYPE_ARM_V7M",
            (CpuType::ARM, CpuSubtype::ARM_V7EM) => "CPU_SUBTYPE_ARM_V7EM",
            (CpuType::POWERPC, CpuSubtype::POWERPC_ALL) => "CPU_SUBTYPE_POWERPC_ALL",
            (CpuType::SPARC, CpuSubtype::SPARC_ALL) => "CPU_SUBTYPE_SPARC_ALL",
            _ => return None,
        })
    }
}

impl From<u32> for CpuSubtype {
    fn from(value: u32) -> Self {
        CpuSubtype(value)
    }
}
