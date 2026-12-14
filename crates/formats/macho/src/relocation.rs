//! Relocation types (`r_type`), by CPU: what a relocation's type means
//! depends on the file's CPU type.
//!
//! Each CPU's types keep their `<mach-o/reloc.h>` names whole (Arm's
//! `ARM_THUMB_RELOC_BR22` doesn't share its siblings' prefix).

mod types;

pub use types::*;

use crate::CpuType;

/// A plain entry's `r_symbolnum` that names no section (`R_ABS`).
pub const R_ABS: u32 = 0;
/// The bit of a 32-bit CPU's entry's first word that makes it scattered
/// (`R_SCATTERED`).
pub const R_SCATTERED: u32 = 0x8000_0000;

/// A relocation type's name on `cpu`, as LLVM's `getRelocationTypeName`
/// gives it (`X86_64_RELOC_BRANCH`, `ARM64_RELOC_PAGE21`, ...), or `None`
/// for a type or CPU it names none for.
pub fn relocation_name(cpu: CpuType, kind: u8) -> Option<&'static str> {
    let names = match cpu {
        CpuType::X86 => generic::NAMES,
        CpuType::X86_64 => x86_64::NAMES,
        CpuType::ARM => arm::NAMES,
        CpuType::ARM64 | CpuType::ARM64_32 => arm64::NAMES,
        CpuType::POWERPC => ppc::NAMES,
        CpuType::RISCV => riscv::NAMES,
        _ => return None,
    };
    names.get(usize::from(kind)).copied()
}
