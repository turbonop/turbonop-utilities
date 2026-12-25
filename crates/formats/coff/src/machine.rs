//! The machine a COFF file is for (`IMAGE_FILE_MACHINE_*`).

use turbonop_core::Arch;

/// The `Machine` field of a COFF file header (`IMAGE_FILE_MACHINE_*`).
///
/// Any value can be held, not only those named here: a file written back
/// keeps the value it was read with.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Machine(pub u16);

impl Machine {
    pub const UNKNOWN: Machine = Machine(0x0000);
    pub const I386: Machine = Machine(0x014C);
    pub const R3000_BE: Machine = Machine(0x0160);
    pub const R3000: Machine = Machine(0x0162);
    pub const R4000: Machine = Machine(0x0166);
    pub const R10000: Machine = Machine(0x0168);
    pub const WCEMIPSV2: Machine = Machine(0x0169);
    pub const ALPHA: Machine = Machine(0x0184);
    pub const SH3: Machine = Machine(0x01A2);
    pub const SH3DSP: Machine = Machine(0x01A3);
    pub const SH3E: Machine = Machine(0x01A4);
    pub const SH4: Machine = Machine(0x01A6);
    pub const SH5: Machine = Machine(0x01A8);
    pub const ARM: Machine = Machine(0x01C0);
    pub const THUMB: Machine = Machine(0x01C2);
    pub const ARMNT: Machine = Machine(0x01C4);
    pub const AM33: Machine = Machine(0x01D3);
    pub const POWERPC: Machine = Machine(0x01F0);
    pub const POWERPCFP: Machine = Machine(0x01F1);
    pub const POWERPCBE: Machine = Machine(0x01F2);
    pub const IA64: Machine = Machine(0x0200);
    pub const MIPS16: Machine = Machine(0x0266);
    pub const M68K: Machine = Machine(0x0268);
    pub const ALPHA64: Machine = Machine(0x0284);
    pub const PARISC: Machine = Machine(0x0290);
    pub const MIPSFPU: Machine = Machine(0x0366);
    pub const MIPSFPU16: Machine = Machine(0x0466);
    pub const TRICORE: Machine = Machine(0x0520);
    pub const MPPC_601: Machine = Machine(0x0601);
    pub const CEF: Machine = Machine(0x0CEF);
    pub const EBC: Machine = Machine(0x0EBC);
    pub const CHPE_X86: Machine = Machine(0x3A64);
    pub const RISCV32: Machine = Machine(0x5032);
    pub const RISCV64: Machine = Machine(0x5064);
    pub const RISCV128: Machine = Machine(0x5128);
    pub const LOONGARCH32: Machine = Machine(0x6232);
    pub const LOONGARCH64: Machine = Machine(0x6264);
    pub const AMD64: Machine = Machine(0x8664);
    pub const M32R: Machine = Machine(0x9041);
    pub const ARM64EC: Machine = Machine(0xA641);
    pub const ARM64X: Machine = Machine(0xA64E);
    pub const ARM64: Machine = Machine(0xAA64);
    pub const CEE: Machine = Machine(0xC0EE);

    /// Its name as dumpbin shows it, or `None` if the value is not a known
    /// machine.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Machine::UNKNOWN => "Unknown",
            Machine::I386 => "x86",
            Machine::R3000_BE => "R3000 big-endian",
            Machine::R3000 => "R3000",
            Machine::R4000 => "R4000",
            Machine::R10000 => "R10000",
            Machine::WCEMIPSV2 => "WCEMIPSV2",
            Machine::ALPHA => "Alpha",
            Machine::SH3 => "SH3",
            Machine::SH3DSP => "SH3DSP",
            Machine::SH3E => "SH3E",
            Machine::SH4 => "SH4",
            Machine::SH5 => "SH5",
            Machine::ARM => "ARM",
            Machine::THUMB => "Thumb",
            Machine::ARMNT => "ARMNT",
            Machine::AM33 => "AM33",
            Machine::POWERPC => "PowerPC",
            Machine::POWERPCFP => "PowerPCFP",
            Machine::POWERPCBE => "PowerPC big-endian",
            Machine::IA64 => "IA64",
            Machine::MIPS16 => "MIPS16",
            Machine::M68K => "M68K",
            Machine::ALPHA64 => "Alpha64",
            Machine::PARISC => "PA-RISC",
            Machine::MIPSFPU => "MIPSFPU",
            Machine::MIPSFPU16 => "MIPSFPU16",
            Machine::TRICORE => "TriCore",
            Machine::MPPC_601 => "PowerPC Mac",
            Machine::CEF => "CEF",
            Machine::EBC => "EBC",
            Machine::CHPE_X86 => "HYBRID_x86_ARM64",
            Machine::RISCV32 => "RISCV32",
            Machine::RISCV64 => "RISCV64",
            Machine::RISCV128 => "RISCV128",
            Machine::LOONGARCH32 => "LOONGARCH32",
            Machine::LOONGARCH64 => "LOONGARCH64",
            Machine::AMD64 => "x64",
            Machine::M32R => "M32R",
            Machine::ARM64EC => "ARM64EC",
            Machine::ARM64X => "ARM64X",
            Machine::ARM64 => "ARM64",
            Machine::CEE => "CEE",
            _ => return None,
        })
    }

    /// Whether the value is a machine named here (other than
    /// [`Machine::UNKNOWN`]): what an object, which has no magic number,
    /// is recognized by.
    pub const fn is_known(self) -> bool {
        self.0 != Machine::UNKNOWN.0 && self.name().is_some()
    }

    /// The machine a .NET image's code is for, and the system, if it isn't
    /// Windows: one compiled ahead of time for another has its machine
    /// changed (exclusive or) by a number of that system's.
    pub fn of_dotnet(self) -> (Machine, Option<&'static str>) {
        const SYSTEMS: [(u16, &str); 6] = [
            (0x7B79, "Linux"),
            (0x4644, "macOS"),
            (0xADC4, "FreeBSD"),
            (0xADC5, "OpenBSD"),
            (0x1993, "NetBSD"),
            (0x1992, "SunOS"),
        ];
        let known = |m: Machine| {
            matches!(
                m,
                Machine::AMD64
                    | Machine::ARM64
                    | Machine::I386
                    | Machine::ARMNT
                    | Machine::LOONGARCH64
                    | Machine::RISCV64
            )
        };
        if self.is_known() {
            return (self, None);
        }
        SYSTEMS
            .iter()
            .map(|&(change, name)| (Machine(self.0 ^ change), Some(name)))
            .find(|&(m, _)| known(m))
            .unwrap_or((self, None))
    }

    /// The instruction set its code is in. (ARM64EC and ARM64X images hold
    /// ARM64 code, with x64 code beside it in places; CHPE images, x86
    /// code.)
    pub const fn arch(self) -> Arch {
        match self {
            Machine::I386 | Machine::CHPE_X86 => Arch::X86,
            Machine::AMD64 => Arch::X64,
            Machine::ARM | Machine::THUMB | Machine::ARMNT => Arch::Arm,
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Arch::Arm64,
            Machine::R3000_BE
            | Machine::R3000
            | Machine::R4000
            | Machine::R10000
            | Machine::WCEMIPSV2
            | Machine::MIPS16
            | Machine::MIPSFPU
            | Machine::MIPSFPU16 => Arch::Mips,
            Machine::ALPHA => Arch::Alpha,
            Machine::ALPHA64 => Arch::Alpha64,
            Machine::SH3 | Machine::SH3DSP | Machine::SH3E | Machine::SH4 | Machine::SH5 => {
                Arch::SuperH
            }
            Machine::POWERPC | Machine::POWERPCFP | Machine::POWERPCBE | Machine::MPPC_601 => {
                Arch::PowerPc
            }
            Machine::IA64 => Arch::Ia64,
            Machine::M68K => Arch::M68k,
            Machine::EBC => Arch::Ebc,
            Machine::RISCV32 => Arch::RiscV32,
            Machine::RISCV64 => Arch::RiscV64,
            Machine::LOONGARCH32 => Arch::LoongArch32,
            Machine::LOONGARCH64 => Arch::LoongArch64,
            _ => Arch::Unknown,
        }
    }

    /// Its short name: a hybrid's (`arm64ec`, `arm64x`, `chpe`), else its
    /// instruction set's (`x64`, `arm64`, `mips`), else its own name
    /// (`R4000`, `CEE`), else `unknown`.
    pub fn short_name(self) -> &'static str {
        match self {
            Machine::ARM64EC => "arm64ec",
            Machine::ARM64X => "arm64x",
            Machine::CHPE_X86 => "chpe",
            _ => match self.arch() {
                Arch::Unknown => match self.name() {
                    Some(name) if self.0 != Machine::UNKNOWN.0 => name,
                    _ => "unknown",
                },
                arch => arch.name(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arches() {
        assert_eq!(Machine::AMD64.arch(), Arch::X64);
        assert_eq!(Machine::I386.arch(), Arch::X86);
        assert_eq!(Machine::ARMNT.arch(), Arch::Arm);
        assert_eq!(Machine::THUMB.arch(), Arch::Arm);
        assert_eq!(Machine::ARM.arch(), Arch::Arm);
        assert_eq!(Machine::ARM64.arch(), Arch::Arm64);
        assert_eq!(Machine::ARM64EC.arch(), Arch::Arm64);
        assert_eq!(Machine::ARM64X.arch(), Arch::Arm64);
        assert_eq!(Machine::RISCV64.arch(), Arch::RiscV64);
        assert_eq!(Machine(0x1234).arch(), Arch::Unknown);
    }

    #[test]
    fn dotnets_of_other_systems() {
        for (machine, target) in [
            (Machine::AMD64, (Machine::AMD64, None)),
            (Machine(0xFD1D), (Machine::AMD64, Some("Linux"))),
            (Machine(0xEC20), (Machine::ARM64, Some("macOS"))),
            (Machine(0x7ABD), (Machine::ARMNT, Some("Linux"))),
            (Machine(0x1234), (Machine(0x1234), None)),
            (Machine::UNKNOWN, (Machine::UNKNOWN, None)),
        ] {
            assert_eq!(machine.of_dotnet(), target);
        }
        // (None of the others' is one of the machines there are.)
        for system in [0x7B79, 0x4644, 0xADC4, 0xADC5, 0x1993, 0x1992] {
            for machine in [
                Machine::AMD64,
                Machine::ARM64,
                Machine::ARMNT,
                Machine::I386,
            ] {
                assert_eq!(Machine(machine.0 ^ system).of_dotnet().0, machine);
            }
        }
    }

    #[test]
    fn names() {
        assert_eq!(Machine::AMD64.name(), Some("x64"));
        assert_eq!(Machine(0x1234).name(), None);
        assert_eq!(Machine::AMD64.short_name(), "x64");
        assert_eq!(Machine::ARM64EC.short_name(), "arm64ec");
        assert_eq!(Machine::RISCV64.short_name(), "riscv64");
        assert_eq!(Machine::R4000.short_name(), "mips");
        assert_eq!(Machine::CEE.short_name(), "CEE");
        assert_eq!(Machine::UNKNOWN.short_name(), "unknown");
        assert_eq!(Machine(0x1234).short_name(), "unknown");
        assert!(Machine::RISCV64.is_known());
        assert!(!Machine::UNKNOWN.is_known());
        assert!(!Machine(0x1234).is_known());
    }
}
