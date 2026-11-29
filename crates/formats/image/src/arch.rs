//! Architectures: the instruction set (shared by every crate, from
//! `turbonop-core`), and how an image mixes code of several (Windows'
//! hybrid images).

use turbonop_coff::Machine;

pub use turbonop_core::Arch;

/// How an image mixes code: Windows' hybrid images.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Hybrid {
    /// ARM64EC: ARM64 code that follows the x64 calling convention, in an
    /// image that may also hold x64 code.
    Arm64Ec,
    /// ARM64X: an ARM64 image that also holds ARM64EC and x64 code.
    Arm64X,
    /// CHPE: x86 code with ARM64 code beside it (Windows on ARM's
    /// compiled hybrid portable executables).
    Chpe,
}

impl Hybrid {
    /// The hybrid a COFF machine names, if any.
    pub fn from_coff_machine(machine: Machine) -> Option<Self> {
        match machine {
            Machine::ARM64EC => Some(Hybrid::Arm64Ec),
            Machine::ARM64X => Some(Hybrid::Arm64X),
            Machine::CHPE_X86 => Some(Hybrid::Chpe),
            _ => None,
        }
    }

    /// Its usual short name (`arm64ec`, `arm64x`, `chpe`), as
    /// [`Machine::short_name`] has it.
    pub fn name(self) -> &'static str {
        match self {
            Hybrid::Arm64Ec => "arm64ec",
            Hybrid::Arm64X => "arm64x",
            Hybrid::Chpe => "chpe",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrids() {
        assert_eq!(
            Hybrid::from_coff_machine(Machine::ARM64EC),
            Some(Hybrid::Arm64Ec)
        );
        assert_eq!(
            Hybrid::from_coff_machine(Machine::ARM64X),
            Some(Hybrid::Arm64X)
        );
        assert_eq!(Hybrid::from_coff_machine(Machine::ARM64), None);
        for machine in [Machine::ARM64EC, Machine::ARM64X, Machine::CHPE_X86] {
            let hybrid = Hybrid::from_coff_machine(machine).unwrap();
            assert_eq!(hybrid.name(), machine.short_name());
        }
    }
}
