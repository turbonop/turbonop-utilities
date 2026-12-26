//! The platforms' facts [`crate::sweep`] needs, by instruction set (each
//! one's decoder is [`turbonop_isa_any`]'s, as an image's header
//! configures it): its addresses' width; its ABI's caller-saved registers
//! (which a call clobbers); the registers whose values are known at a
//! function's start; and its base registers.

use turbonop_core::Arch;
use turbonop_isa::Assignments;
use turbonop_isa_any::AnyIsa;
use turbonop_isa_code::Mode;

use crate::scan::{CodeRef, Memory};
use crate::sweep::{Options, Wanted, sweep};

/// The references of `code` (at `address`), for an instruction set the
/// generic sweep reads, and how far it was read (see [`sweep`]); `None` (and
/// nothing found) for another.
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
    wanted: Wanted<'_>,
) -> Option<u64> {
    let decoder = turbonop_isa_code::isa(arch, mode, address)?;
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
    Some(match decoder {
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
            // (`call` of the next instruction, `pop r`; or of `mov r, [esp]`
            // and `ret`.)
            let literal = memory.literal;
            let pc_base = |target: u64, next: u64, code: &[u8]| {
                let general = |n: u8| Register::new(RegisterClass::Gpr32, n);
                if target == next {
                    let &first = code.first()?;
                    return (0x58..0x60)
                        .contains(&first)
                        .then(|| (general(first - 0x58), true));
                }
                let [0x8B, modrm, 0x24, 0xC3, ..] = literal(target)?.to_le_bytes() else {
                    return None;
                };
                (modrm & 0xC7 == 0x04).then(|| (general(modrm >> 3), false))
            };
            let o = Options {
                pc_base: if wide { None } else { Some(&pc_base) },
                image_base: image_base.filter(|_| wide),
                absolute: (if wide {
                    !mode.position_independent
                } else {
                    mode.x86_absolute
                })
                .then_some(bias),
                immediate: Some(&x86_immediate),
                ..options(mask, bias, memory, &clobbered, &[], &[], &[], &[])
            };
            sweep(&isa, code, address, &o, out, wanted)
        }
        AnyIsa::Arm64(isa) => {
            use turbonop_arm64::Register;
            // (x0 to x18, and the link register.)
            let clobbered = |r: Register| matches!(r, Register::X(0..=18 | 30));
            sweep(
                &isa,
                code,
                address,
                &options(mask, bias, memory, &clobbered, &[], &[], &[], &[]),
                out,
                wanted,
            )
        }
        AnyIsa::RiscV(isa) => {
            use turbonop_riscv::Register;
            // (ra, t0 to t6, a0 to a7.)
            let clobbered = |r: Register| matches!(r, Register::X(1 | 5..=7 | 10..=17 | 28..=31));
            // (gp, where the program's linker relaxed addresses to it.)
            let gp = mode.global_pointer.map(|gp| [(Register::X(3), gp)]);
            let pinned = gp.as_ref().map_or(&[][..], |g| &g[..]);
            let bases = [Register::X(3)];
            let bases = if gp.is_some() { &bases[..] } else { &[] };
            let o = options(mask, bias, memory, &clobbered, &[], pinned, bases, bases);
            sweep(&isa, code, address, &o, out, wanted)
        }
        AnyIsa::LoongArch(isa) => {
            use turbonop_loongarch::Register;
            // (ra, a0 to a7, t0 to t8.)
            let clobbered = |r: Register| matches!(r, Register::R(1 | 4..=20));
            sweep(
                &isa,
                code,
                address,
                &options(mask, bias, memory, &clobbered, &[], &[], &[], &[]),
                out,
                wanted,
            )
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
            let toc = mode.global_pointer.map(|toc| [(Register::R(2), toc)]);
            let pinned = toc.as_ref().map_or(&[][..], |t| &t[..]);
            let o = Options {
                base_of_link: !wide,
                ..options(
                    mask, bias, memory, &clobbered, &initial, pinned, &bases, &bases,
                )
            };
            sweep(&isa, code, address, &o, out, wanted)
        }
        AnyIsa::Mips(isa) => {
            use turbonop_mips::Register;
            // ($1 to $15, $t8, $t9, $ra.)
            let clobbered = |r: Register| matches!(r, Register::Gpr(1..=15 | 24 | 25 | 31));
            // ($t9 holds the function's address at its start, as PIC code
            // computes $gp from it; $gp is the image's, however it's set,
            // and a base.)
            let initial = [(Register::Gpr(25), address)];
            let gp = mode.global_pointer.map(|gp| [(Register::Gpr(28), gp)]);
            let pinned = gp.as_ref().map_or(&[][..], |g| &g[..]);
            let gp_register = [Register::Gpr(28)];
            let o = options(
                mask,
                bias,
                memory,
                &clobbered,
                &initial,
                pinned,
                &gp_register,
                &gp_register,
            );
            sweep(&isa, code, address, &o, out, wanted)
        }
        AnyIsa::A32(isa) => arm32(&isa, mode, code, address, bias, memory, out, wanted),
        AnyIsa::T32(isa) => arm32(&isa, mode, code, address & !1, bias, memory, out, wanted),
        // (Without assignments: not the generic sweep's.)
        AnyIsa::Wasm(_) | AnyIsa::Msil(_) => return None,
    })
}

/// 32-bit ARM's code, A32 or T32, at `address`.
#[allow(clippy::too_many_arguments)]
fn arm32<I: Assignments<Register = turbonop_arm32::Register>>(
    isa: &I,
    mode: Mode,
    code: &[u8],
    address: u64,
    bias: u64,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
    wanted: Wanted<'_>,
) -> u64 {
    use turbonop_arm32::Register;
    // (r0 to r3, r12, and the link register.)
    let clobbered = |r: Register| matches!(r, Register::R(0..=3 | 12 | 14));
    // (A literal's four bytes: the function's own, at its end, but for one
    // the caller knows, which it may share.)
    let literal = |at: u64| {
        let own = || {
            let i = usize::try_from(at.checked_sub(address)?).ok()?;
            let b = *code.get(i..)?.first_chunk::<4>()?;
            Some(u64::from(if mode.big {
                u32::from_be_bytes(b)
            } else {
                u32::from_le_bytes(b)
            }))
        };
        own().or_else(|| (memory.literal)(at))
    };
    let memory = Memory {
        got: memory.got,
        literal: &literal,
    };
    let instructions = turbonop_isa_code::little_endian(
        Arch::Arm,
        mode,
        code,
        address | u64::from(I::ALIGNMENT == 2),
    );
    let o = Options {
        words: Some(bias),
        ..options(0xFFFF_FFFF, bias, &memory, &clobbered, &[], &[], &[], &[])
    };
    sweep(isa, &instructions, address, &o, out, wanted)
}

/// A sweep's options: `mask`'s addresses, `memory`'s GOT and literals, an
/// ABI's registers.
#[allow(clippy::too_many_arguments)]
fn options<'a, R>(
    mask: u64,
    bias: u64,
    memory: &Memory<'a>,
    clobbered: &'a dyn Fn(R) -> bool,
    initial: &'a [(R, u64)],
    pinned: &'a [(R, u64)],
    plumbing: &'a [R],
    bases: &'a [R],
) -> Options<'a, R> {
    Options {
        mask,
        bias,
        clobbered,
        initial,
        pinned,
        plumbing,
        bases,
        image_base: None,
        absolute: None,
        words: None,
        immediate: None,
        pc_base: None,
        base_of_link: false,
        got: memory.got,
        literal: memory.literal,
    }
}

/// The 32-bit constant an x86 instruction pushes, stores (`mov [m], imm32`),
/// or compares with. (One moved into a register is the register's value.)
fn x86_immediate(instruction: &[u8]) -> Option<u64> {
    let (rest, last) = instruction.split_last_chunk::<4>()?;
    // (A segment's prefix, or REX's.)
    let rest = match rest {
        [
            0x26 | 0x2E | 0x36 | 0x3E | 0x40..=0x4F | 0x64 | 0x65,
            rest @ ..,
        ] if rest.len() > 1 => rest,
        rest => rest,
    };
    let constant = match *rest {
        [0x68 | 0x3D] => true,
        [0xC7, modrm, ..] => modrm & 0x38 == 0 && modrm < 0xC0,
        [0x81, modrm, ..] => modrm & 0x38 == 0x38,
        _ => false,
    };
    constant.then(|| u64::from(u32::from_le_bytes(*last)))
}
