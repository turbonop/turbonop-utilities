//! Relocation types (`IMAGE_REL_<machine>_*`), by machine: what a COFF
//! relocation's `Type` field means depends on the file's machine.

use crate::Machine;

/// `IMAGE_REL_I386_*`.
pub mod i386 {
    pub const ABSOLUTE: u16 = 0x00;
    pub const DIR16: u16 = 0x01;
    pub const REL16: u16 = 0x02;
    pub const DIR32: u16 = 0x06;
    pub const DIR32NB: u16 = 0x07;
    pub const SEG12: u16 = 0x09;
    pub const SECTION: u16 = 0x0A;
    pub const SECREL: u16 = 0x0B;
    pub const TOKEN: u16 = 0x0C;
    pub const SECREL7: u16 = 0x0D;
    pub const REL32: u16 = 0x14;
}

/// `IMAGE_REL_AMD64_*`.
pub mod amd64 {
    pub const ABSOLUTE: u16 = 0x00;
    pub const ADDR64: u16 = 0x01;
    pub const ADDR32: u16 = 0x02;
    pub const ADDR32NB: u16 = 0x03;
    pub const REL32: u16 = 0x04;
    pub const REL32_1: u16 = 0x05;
    pub const REL32_2: u16 = 0x06;
    pub const REL32_3: u16 = 0x07;
    pub const REL32_4: u16 = 0x08;
    pub const REL32_5: u16 = 0x09;
    pub const SECTION: u16 = 0x0A;
    pub const SECREL: u16 = 0x0B;
    pub const SECREL7: u16 = 0x0C;
    pub const TOKEN: u16 = 0x0D;
    pub const SREL32: u16 = 0x0E;
    pub const PAIR: u16 = 0x0F;
    pub const SSPAN32: u16 = 0x10;
}

/// `IMAGE_REL_ARM_*` (ARM, Thumb, and ARMNT).
pub mod arm {
    pub const ABSOLUTE: u16 = 0x00;
    pub const ADDR32: u16 = 0x01;
    pub const ADDR32NB: u16 = 0x02;
    pub const BRANCH24: u16 = 0x03;
    pub const BRANCH11: u16 = 0x04;
    pub const TOKEN: u16 = 0x05;
    pub const GPREL12: u16 = 0x06;
    pub const GPREL7: u16 = 0x07;
    pub const BLX24: u16 = 0x08;
    pub const BLX11: u16 = 0x09;
    pub const REL32: u16 = 0x0A;
    pub const SECTION: u16 = 0x0E;
    pub const SECREL: u16 = 0x0F;
    pub const MOV32A: u16 = 0x10;
    pub const MOV32T: u16 = 0x11;
    pub const BRANCH20T: u16 = 0x12;
    pub const BRANCH24T: u16 = 0x14;
    pub const BLX23T: u16 = 0x15;
    pub const PAIR: u16 = 0x16;
}

/// `IMAGE_REL_ARM64_*` (ARM64, ARM64EC, and ARM64X).
pub mod arm64 {
    pub const ABSOLUTE: u16 = 0x00;
    pub const ADDR32: u16 = 0x01;
    pub const ADDR32NB: u16 = 0x02;
    pub const BRANCH26: u16 = 0x03;
    pub const PAGEBASE_REL21: u16 = 0x04;
    pub const REL21: u16 = 0x05;
    pub const PAGEOFFSET_12A: u16 = 0x06;
    pub const PAGEOFFSET_12L: u16 = 0x07;
    pub const SECREL: u16 = 0x08;
    pub const SECREL_LOW12A: u16 = 0x09;
    pub const SECREL_HIGH12A: u16 = 0x0A;
    pub const SECREL_LOW12L: u16 = 0x0B;
    pub const TOKEN: u16 = 0x0C;
    pub const SECTION: u16 = 0x0D;
    pub const ADDR64: u16 = 0x0E;
    pub const BRANCH19: u16 = 0x0F;
    pub const BRANCH14: u16 = 0x10;
    pub const REL32: u16 = 0x11;
}

/// The relocation types a machine's relocations are of, if they are one
/// of the sets here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Types {
    /// [`i386`]: x86.
    I386,
    /// [`amd64`]: x64.
    Amd64,
    /// [`arm`]: ARM, Thumb, ARMNT.
    Arm,
    /// [`arm64`]: ARM64, ARM64EC, ARM64X.
    Arm64,
}

impl Types {
    /// The relocation types of `machine`'s relocations.
    pub const fn of(machine: Machine) -> Option<Types> {
        Some(match machine {
            Machine::I386 => Types::I386,
            Machine::AMD64 => Types::Amd64,
            Machine::ARM | Machine::ARMNT | Machine::THUMB => Types::Arm,
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Types::Arm64,
            _ => return None,
        })
    }

    /// The type of a 32-bit address relative to the image base (an RVA):
    /// `ADDR32NB` (`DIR32NB` on x86).
    pub const fn addr32nb(self) -> u16 {
        match self {
            Types::I386 => i386::DIR32NB,
            Types::Amd64 => amd64::ADDR32NB,
            Types::Arm => arm::ADDR32NB,
            Types::Arm64 => arm64::ADDR32NB,
        }
    }

    /// The type of a 32-bit address: `ADDR32` (`DIR32` on x86).
    pub const fn addr32(self) -> u16 {
        match self {
            Types::I386 => i386::DIR32,
            Types::Amd64 => amd64::ADDR32,
            Types::Arm => arm::ADDR32,
            Types::Arm64 => arm64::ADDR32,
        }
    }

    /// The type of a 64-bit address, `ADDR64`, on a machine with them.
    pub const fn addr64(self) -> Option<u16> {
        match self {
            Types::I386 | Types::Arm => None,
            Types::Amd64 => Some(amd64::ADDR64),
            Types::Arm64 => Some(arm64::ADDR64),
        }
    }

    /// The type of a pointer: [`Types::addr64`], or the 32-bit machines'
    /// [`Types::addr32`].
    pub const fn pointer(self) -> u16 {
        match self.addr64() {
            Some(addr64) => addr64,
            None => self.addr32(),
        }
    }

    /// The type of a 32-bit offset in the target's section: `SECREL`.
    pub const fn secrel(self) -> u16 {
        match self {
            Types::I386 => i386::SECREL,
            Types::Amd64 => amd64::SECREL,
            Types::Arm => arm::SECREL,
            Types::Arm64 => arm64::SECREL,
        }
    }

    /// The type of the target's 16-bit section number: `SECTION`.
    pub const fn section(self) -> u16 {
        match self {
            Types::I386 => i386::SECTION,
            Types::Amd64 => amd64::SECTION,
            Types::Arm => arm::SECTION,
            Types::Arm64 => arm64::SECTION,
        }
    }

    /// The type of a CLR token: `TOKEN`.
    pub const fn token(self) -> u16 {
        match self {
            Types::I386 => i386::TOKEN,
            Types::Amd64 => amd64::TOKEN,
            Types::Arm => arm::TOKEN,
            Types::Arm64 => arm64::TOKEN,
        }
    }
}

/// A relocation type's name (`IMAGE_REL_<machine>_` left out), as dumpbin
/// shows it, if the machine's types are known and the type is one of
/// them.
pub fn name(machine: Machine, kind: u16) -> Option<&'static str> {
    let names: &[&str] = match Types::of(machine)? {
        Types::Amd64 => &[
            "ABSOLUTE", "ADDR64", "ADDR32", "ADDR32NB", "REL32", "REL32_1", "REL32_2", "REL32_3",
            "REL32_4", "REL32_5", "SECTION", "SECREL", "SECREL7", "TOKEN", "SREL32", "PAIR",
            "SSPAN32",
        ],
        Types::I386 => &[
            "ABSOLUTE", "DIR16", "REL16", "", "", "", "DIR32", "DIR32NB", "", "SEG12", "SECTION",
            "SECREL", "TOKEN", "SECREL7", "", "", "", "", "", "", "REL32",
        ],
        Types::Arm64 => &[
            "ABSOLUTE",
            "ADDR32",
            "ADDR32NB",
            "BRANCH26",
            "PAGEBASE_REL21",
            "REL21",
            "PAGEOFFSET_12A",
            "PAGEOFFSET_12L",
            "SECREL",
            "SECREL_LOW12A",
            "SECREL_HIGH12A",
            "SECREL_LOW12L",
            "TOKEN",
            "SECTION",
            "ADDR64",
            "BRANCH19",
            "BRANCH14",
            "REL32",
        ],
        Types::Arm => &[
            "ABSOLUTE",
            "ADDR32",
            "ADDR32NB",
            "BRANCH24",
            "BRANCH11",
            "TOKEN",
            "GPREL12",
            "GPREL7",
            "BLX24",
            "BLX11",
            "REL32",
            "",
            "",
            "",
            "SECTION",
            "SECREL",
            "MOV32A",
            "MOV32T",
            "BRANCH20T",
            "",
            "BRANCH24T",
            "BLX23T",
            "PAIR",
        ],
    };
    names
        .get(usize::from(kind))
        .copied()
        .filter(|n| !n.is_empty())
}

/// The number of bytes a relocation of type `kind` patches (for showing
/// the value it is applied to): 4 unless the type says otherwise, and 0
/// for `ABSOLUTE`.
pub fn size(machine: Machine, kind: u16) -> usize {
    match (Types::of(machine), kind) {
        (Some(Types::Amd64), amd64::ADDR64) => 8,
        (Some(Types::Amd64), amd64::SECTION) => 2,
        (Some(Types::I386), i386::SECTION) => 2,
        (Some(Types::I386), i386::DIR16 | i386::REL16) => 2,
        (Some(Types::Arm64), arm64::SECTION) => 2,
        (Some(Types::Arm64), arm64::ADDR64) => 8,
        (Some(Types::Arm), arm::SECTION) => 2,
        (Some(Types::Arm), arm::MOV32A | arm::MOV32T) => 8,
        (_, 0) => 0,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_the_constants() {
        let sets: [(Machine, &[(u16, &str)]); 4] = [
            (
                Machine::AMD64,
                &[
                    (amd64::ADDR64, "ADDR64"),
                    (amd64::ADDR32NB, "ADDR32NB"),
                    (amd64::REL32_5, "REL32_5"),
                    (amd64::SECREL, "SECREL"),
                    (amd64::SSPAN32, "SSPAN32"),
                ],
            ),
            (
                Machine::I386,
                &[
                    (i386::DIR32, "DIR32"),
                    (i386::DIR32NB, "DIR32NB"),
                    (i386::SECREL7, "SECREL7"),
                    (i386::REL32, "REL32"),
                ],
            ),
            (
                Machine::ARMNT,
                &[
                    (arm::MOV32T, "MOV32T"),
                    (arm::BLX23T, "BLX23T"),
                    (arm::PAIR, "PAIR"),
                ],
            ),
            (
                Machine::ARM64EC,
                &[
                    (arm64::PAGEBASE_REL21, "PAGEBASE_REL21"),
                    (arm64::ADDR64, "ADDR64"),
                    (arm64::REL32, "REL32"),
                ],
            ),
        ];
        for (machine, names) in sets {
            for &(kind, expected) in names {
                assert_eq!(name(machine, kind), Some(expected), "{machine:?} {kind}");
            }
        }
        assert_eq!(name(Machine::I386, 3), None);
        assert_eq!(name(Machine::RISCV64, 1), None);
    }

    #[test]
    fn sizes() {
        assert_eq!(size(Machine::AMD64, amd64::ADDR64), 8);
        assert_eq!(size(Machine::AMD64, amd64::SECTION), 2);
        assert_eq!(size(Machine::AMD64, amd64::REL32), 4);
        assert_eq!(size(Machine::AMD64, amd64::ABSOLUTE), 0);
        assert_eq!(size(Machine::I386, i386::DIR16), 2);
        assert_eq!(size(Machine::ARM64X, arm64::ADDR64), 8);
        assert_eq!(size(Machine::THUMB, arm::MOV32A), 8);
        assert_eq!(size(Machine::RISCV64, 1), 4);
    }

    #[test]
    fn addresses() {
        let of = |machine| {
            let types = Types::of(machine).unwrap();
            (types.addr32(), types.addr64(), types.pointer())
        };
        assert_eq!(of(Machine::I386), (6, None, 6));
        assert_eq!(of(Machine::AMD64), (2, Some(1), 1));
        assert_eq!(of(Machine::ARMNT), (1, None, 1));
        assert_eq!(of(Machine::ARM64), (1, Some(14), 14));
    }

    #[test]
    fn addr32nb() {
        assert_eq!(Types::of(Machine::I386).map(Types::addr32nb), Some(7));
        assert_eq!(Types::of(Machine::AMD64).map(Types::addr32nb), Some(3));
        assert_eq!(Types::of(Machine::ARMNT).map(Types::addr32nb), Some(2));
        assert_eq!(Types::of(Machine::ARM64X).map(Types::addr32nb), Some(2));
        assert_eq!(Types::of(Machine::CHPE_X86), None);
    }
}
