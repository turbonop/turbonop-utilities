//! The instruction sets [`crate::sweep`] reads, and their platforms' facts:
//! each one's decoder, as an image's header configures it; its addresses'
//! width; its ABI's caller-saved registers (which a call clobbers); and
//! the registers whose values are known at a function's start.

use turbonop_code::Mode;
use turbonop_core::Arch;

use crate::scan::{CodeRef, Memory};
use crate::sweep::{Options, sweep};

/// The references of `code` (at `address`), for an instruction set the
/// generic sweep reads; `false` (and nothing found) for another.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
) -> bool {
    let narrow = 0xFFFF_FFFF;
    match arch {
        Arch::X86 | Arch::X64 => {
            use turbonop_x86::{Register, RegisterClass};
            let wide = arch == Arch::X64;
            // (SysV's and Windows's caller-saved, together: rax, rcx, rdx,
            // rsi, rdi, r8 to r11.)
            let clobbered = |r: Register| {
                matches!(
                    r.class(),
                    RegisterClass::Gpr8
                        | RegisterClass::Gpr8High
                        | RegisterClass::Gpr16
                        | RegisterClass::Gpr32
                        | RegisterClass::Gpr64
                ) && match r.full().index() {
                    0..=2 => true,
                    6..=11 => wide,
                    _ => false,
                }
            };
            let isa = turbonop_x86::X86 {
                mode: if wide {
                    turbonop_x86::Mode::Bits64
                } else {
                    turbonop_x86::Mode::Bits32
                },
            };
            let options = Options {
                mask: if wide { u64::MAX } else { narrow },
                clobbered: &clobbered,
                initial: &[],
                pinned: &[],
                plumbing: &[],
                bases: &[],
                image_base: image_base.filter(|_| wide),
                absolute: wide.then_some(bias),
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&isa, code, address, &options, out);
        }
        Arch::Arm64 => {
            use turbonop_arm64::Register;
            // (x0 to x18, and the link register.)
            let clobbered = |r: Register| matches!(r, Register::X(0..=18 | 30));
            let options = Options {
                mask: u64::MAX,
                clobbered: &clobbered,
                initial: &[],
                pinned: &[],
                plumbing: &[],
                bases: &[],
                image_base: None,
                absolute: None,
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&turbonop_arm64::Arm64, code, address, &options, out);
        }
        Arch::RiscV32 | Arch::RiscV64 => {
            use turbonop_riscv::Register;
            let wide = arch == Arch::RiscV64;
            // (ra, t0 to t6, a0 to a7.)
            let clobbered = |r: Register| matches!(r, Register::X(1 | 5..=7 | 10..=17 | 28..=31));
            let isa = turbonop_riscv::Riscv {
                features: turbonop_riscv::Features::standard(wide),
            };
            let options = Options {
                mask: if wide { u64::MAX } else { narrow },
                clobbered: &clobbered,
                initial: &[],
                pinned: &[],
                plumbing: &[],
                bases: &[],
                image_base: None,
                absolute: None,
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&isa, code, address, &options, out);
        }
        Arch::LoongArch32 | Arch::LoongArch64 => {
            use turbonop_loongarch::Register;
            let wide = arch == Arch::LoongArch64;
            // (ra, a0 to a7, t0 to t8.)
            let clobbered = |r: Register| matches!(r, Register::R(1 | 4..=20));
            let isa = turbonop_loongarch::LoongArch {
                features: if wide {
                    turbonop_loongarch::Features::la64()
                } else {
                    turbonop_loongarch::Features::la32()
                },
            };
            let options = Options {
                mask: if wide { u64::MAX } else { narrow },
                clobbered: &clobbered,
                initial: &[],
                pinned: &[],
                plumbing: &[],
                bases: &[],
                image_base: None,
                absolute: None,
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&isa, code, address, &options, out);
        }
        Arch::PowerPc | Arch::PowerPc64 => {
            use turbonop_powerpc::Register;
            let wide = arch == Arch::PowerPc64;
            // (r0, r3 to r12, LR, CTR; r2, the TOC pointer, is restored.)
            let clobbered =
                |r: Register| matches!(r, Register::R(0 | 3..=12) | Register::Lr | Register::Ctr);
            let isa = turbonop_powerpc::PowerPc {
                features: turbonop_powerpc::Features::standard(wide),
                big: mode.big,
            };
            // (r12 holds the function's address at its start: ELFv2's
            // global entry computes the TOC pointer from it.)
            let initial = [(Register::R(12), address)];
            let options = Options {
                mask: if wide { u64::MAX } else { narrow },
                clobbered: &clobbered,
                initial: &initial,
                pinned: &[],
                plumbing: &[],
                bases: &[Register::R(2)],
                image_base: None,
                absolute: None,
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&isa, code, address, &options, out);
        }
        Arch::Mips | Arch::Mips64 => {
            use turbonop_mips::Register;
            let wide = arch == Arch::Mips64;
            // ($1 to $15, $t8, $t9, $ra.)
            let clobbered = |r: Register| matches!(r, Register::Gpr(1..=15 | 24 | 25 | 31));
            let isa = turbonop_mips::Mips {
                features: turbonop_code::mips_features_in(arch, mode),
                big: mode.big,
            };
            // ($t9 holds the function's address at its start, as PIC code
            // computes $gp from it; $gp is the image's, however it's set.)
            let initial = [(Register::Gpr(25), address)];
            let gp = mode.mips_gp.map(|gp| [(Register::Gpr(28), gp)]);
            let options = Options {
                mask: if wide { u64::MAX } else { narrow },
                clobbered: &clobbered,
                initial: &initial,
                pinned: gp.as_ref().map_or(&[], |g| &g[..]),
                plumbing: &[Register::Gpr(28)],
                bases: &[Register::Gpr(28)],
                image_base: None,
                absolute: None,
                got: memory.got,
                literal: memory.literal,
            };
            sweep(&isa, code, address, &options, out);
        }
        _ => return false,
    }
    true
}
