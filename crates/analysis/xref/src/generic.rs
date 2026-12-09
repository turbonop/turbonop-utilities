//! The platforms' facts [`crate::sweep`] needs, by instruction set (each
//! one's decoder is [`turbonop_isa_any`]'s, as an image's header
//! configures it): its addresses' width; its ABI's caller-saved registers
//! (which a call clobbers); the registers whose values are known at a
//! function's start; and its base registers.

use turbonop_core::Arch;
use turbonop_flow::Mode;
use turbonop_isa_any::{AnyIsa, Config};

use crate::scan::{CodeRef, Memory};
use crate::sweep::{Options, sweep};

/// The decoder `mode` says `arch`'s code is read with, if one reads it.
pub(crate) fn isa(arch: Arch, mode: Mode) -> Option<AnyIsa> {
    AnyIsa::new(
        arch,
        &Config {
            big_endian: mode.big,
            mips_flags: mode.mips_flags,
            riscv_features: None,
            x86_features: None,
        },
    )
}

/// The references of `code` (at `address`), for an instruction set the
/// generic sweep reads; `false` (and nothing found) for another.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) fn scan(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
    parts: Option<&mut Vec<crate::scan::Part>>,
) -> bool {
    let Some(decoder) = isa(arch, mode) else {
        return false;
    };
    let wide = matches!(
        arch,
        Arch::X64
            | Arch::Arm64
            | Arch::RiscV64
            | Arch::LoongArch64
            | Arch::PowerPc64
            | Arch::Mips64
    );
    let mask = if wide { u64::MAX } else { 0xFFFF_FFFF };
    match decoder {
        AnyIsa::X86(isa) => {
            use turbonop_x86::{Register, RegisterClass};
            // (SysV's and Windows's caller-saved, together: rax, rcx, rdx;
            // and on x86-64 rsi, rdi, r8 to r11.)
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
            let o = Options {
                image_base: image_base.filter(|_| wide),
                absolute: wide.then_some(bias),
                ..options(mask, memory, &clobbered, &[], &[], &[], &[])
            };
            sweep(&isa, code, address, &o, out, parts);
        }
        AnyIsa::Arm64(isa) => {
            use turbonop_arm64::Register;
            // (x0 to x18, and the link register.)
            let clobbered = |r: Register| matches!(r, Register::X(0..=18 | 30));
            sweep(
                &isa,
                code,
                address,
                &options(mask, memory, &clobbered, &[], &[], &[], &[]),
                out,
                parts,
            );
        }
        AnyIsa::RiscV(isa) => {
            use turbonop_riscv::Register;
            // (ra, t0 to t6, a0 to a7.)
            let clobbered = |r: Register| matches!(r, Register::X(1 | 5..=7 | 10..=17 | 28..=31));
            sweep(
                &isa,
                code,
                address,
                &options(mask, memory, &clobbered, &[], &[], &[], &[]),
                out,
                parts,
            );
        }
        AnyIsa::LoongArch(isa) => {
            use turbonop_loongarch::Register;
            // (ra, a0 to a7, t0 to t8.)
            let clobbered = |r: Register| matches!(r, Register::R(1 | 4..=20));
            sweep(
                &isa,
                code,
                address,
                &options(mask, memory, &clobbered, &[], &[], &[], &[]),
                out,
                parts,
            );
        }
        AnyIsa::PowerPc(isa) => {
            use turbonop_powerpc::Register;
            // (r0, r3 to r12, LR, CTR; r2, the TOC pointer, is restored.)
            let clobbered =
                |r: Register| matches!(r, Register::R(0 | 3..=12) | Register::Lr | Register::Ctr);
            // (r12 holds the function's address at its start: ELFv2's
            // global entry computes the TOC pointer from it.)
            let initial = [(Register::R(12), address)];
            let bases = [Register::R(2)];
            let o = options(mask, memory, &clobbered, &initial, &[], &[], &bases);
            sweep(&isa, code, address, &o, out, parts);
        }
        AnyIsa::Mips(isa) => {
            use turbonop_mips::Register;
            // ($1 to $15, $t8, $t9, $ra.)
            let clobbered = |r: Register| matches!(r, Register::Gpr(1..=15 | 24 | 25 | 31));
            // ($t9 holds the function's address at its start, as PIC code
            // computes $gp from it; $gp is the image's, however it's set,
            // and a base.)
            let initial = [(Register::Gpr(25), address)];
            let gp = mode.mips_gp.map(|gp| [(Register::Gpr(28), gp)]);
            let pinned = gp.as_ref().map_or(&[][..], |g| &g[..]);
            let gp_register = [Register::Gpr(28)];
            let o = options(
                mask,
                memory,
                &clobbered,
                &initial,
                pinned,
                &gp_register,
                &gp_register,
            );
            sweep(&isa, code, address, &o, out, parts);
        }
    }
    true
}

/// A sweep's options: `mask`'s addresses, `memory`'s GOT and literals, an
/// ABI's registers.
fn options<'a, R>(
    mask: u64,
    memory: &Memory<'a>,
    clobbered: &'a dyn Fn(R) -> bool,
    initial: &'a [(R, u64)],
    pinned: &'a [(R, u64)],
    plumbing: &'a [R],
    bases: &'a [R],
) -> Options<'a, R> {
    Options {
        mask,
        clobbered,
        initial,
        pinned,
        plumbing,
        bases,
        image_base: None,
        absolute: None,
        got: memory.got,
        literal: memory.literal,
    }
}
