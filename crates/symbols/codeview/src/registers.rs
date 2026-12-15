//! CodeView's register numbers (`CV_REG_*`, `CV_AMD64_*`, `CV_ARM64_*`,
//! as cvconst.h has them), named as the disassemblers write them.

/// The instruction sets (CodeView numbers registers of x86, x64, and
/// ARM64; others have none here).
pub use turbonop_core::Arch;

/// x86's registers (`CV_REG_*`), which x64 shares: the first and last of
/// each run read here.
#[allow(missing_docs)]
pub mod x86 {
    pub const CV_REG_AL: u16 = 1;
    pub const CV_REG_BL: u16 = 4;
    pub const CV_REG_AH: u16 = 5;
    pub const CV_REG_BH: u16 = 8;
    pub const CV_REG_AX: u16 = 9;
    pub const CV_REG_DI: u16 = 16;
    pub const CV_REG_EAX: u16 = 17;
    pub const CV_REG_EDI: u16 = 24;
    pub const CV_REG_ES: u16 = 25;
    pub const CV_REG_GS: u16 = 30;
    pub const CV_REG_IP: u16 = 31;
    pub const CV_REG_FLAGS: u16 = 32;
    pub const CV_REG_EIP: u16 = 33;
    pub const CV_REG_EFLAGS: u16 = 34;
    pub const CV_REG_ST0: u16 = 128;
    pub const CV_REG_ST7: u16 = 135;
    pub const CV_REG_XMM0: u16 = 154;
    pub const CV_REG_XMM7: u16 = 161;
    pub const CV_REG_MXCSR: u16 = 211;
}

/// x64's own registers (`CV_AMD64_*`): the first and last of each run.
#[allow(missing_docs)]
pub mod amd64 {
    pub const CV_AMD64_XMM8: u16 = 252;
    pub const CV_AMD64_XMM15: u16 = 259;
    pub const CV_AMD64_SIL: u16 = 324;
    pub const CV_AMD64_DIL: u16 = 325;
    pub const CV_AMD64_BPL: u16 = 326;
    pub const CV_AMD64_SPL: u16 = 327;
    pub const CV_AMD64_RAX: u16 = 328;
    pub const CV_AMD64_R15: u16 = 343;
    pub const CV_AMD64_R8B: u16 = 344;
    pub const CV_AMD64_R15B: u16 = 351;
    pub const CV_AMD64_R8W: u16 = 352;
    pub const CV_AMD64_R15W: u16 = 359;
    pub const CV_AMD64_R8D: u16 = 360;
    pub const CV_AMD64_R15D: u16 = 367;
    pub const CV_AMD64_YMM0: u16 = 368;
    pub const CV_AMD64_YMM15: u16 = 383;
    pub const CV_AMD64_XMM16: u16 = 694;
    pub const CV_AMD64_XMM31: u16 = 709;
}

/// ARM64's registers (`CV_ARM64_*`): the first and last of each run.
#[allow(missing_docs)]
pub mod arm64 {
    pub const CV_ARM64_W0: u16 = 10;
    pub const CV_ARM64_W30: u16 = 40;
    pub const CV_ARM64_WZR: u16 = 41;
    pub const CV_ARM64_X0: u16 = 50;
    pub const CV_ARM64_IP0: u16 = 66;
    pub const CV_ARM64_IP1: u16 = 67;
    pub const CV_ARM64_X28: u16 = 78;
    pub const CV_ARM64_FP: u16 = 79;
    pub const CV_ARM64_LR: u16 = 80;
    pub const CV_ARM64_SP: u16 = 81;
    pub const CV_ARM64_ZR: u16 = 82;
    pub const CV_ARM64_PC: u16 = 83;
    pub const CV_ARM64_NZCV: u16 = 90;
    pub const CV_ARM64_CPSR: u16 = 91;
    pub const CV_ARM64_S0: u16 = 100;
    pub const CV_ARM64_S31: u16 = 131;
    pub const CV_ARM64_D0: u16 = 140;
    pub const CV_ARM64_D31: u16 = 171;
    pub const CV_ARM64_Q0: u16 = 180;
    pub const CV_ARM64_Q31: u16 = 211;
    pub const CV_ARM64_B0: u16 = 230;
    pub const CV_ARM64_B31: u16 = 261;
    pub const CV_ARM64_H0: u16 = 270;
    pub const CV_ARM64_H31: u16 = 301;
    pub const CV_ARM64_V0: u16 = 310;
    pub const CV_ARM64_V31: u16 = 341;
}

/// 32-bit ARM's registers (`CV_ARM_*`): the first and last of each run.
#[allow(missing_docs)]
pub mod arm {
    pub const CV_ARM_R0: u16 = 10;
    pub const CV_ARM_R12: u16 = 22;
    pub const CV_ARM_SP: u16 = 23;
    pub const CV_ARM_LR: u16 = 24;
    pub const CV_ARM_PC: u16 = 25;
    pub const CV_ARM_CPSR: u16 = 26;
    pub const CV_ARM_FPSCR: u16 = 40;
    pub const CV_ARM_FS0: u16 = 50;
    pub const CV_ARM_FS31: u16 = 81;
    pub const CV_ARM_ND0: u16 = 300;
    pub const CV_ARM_ND31: u16 = 331;
    pub const CV_ARM_NQ0: u16 = 400;
    pub const CV_ARM_NQ15: u16 = 415;
}

use amd64::*;
use arm::*;
use arm64::*;
use x86::*;

const X86_LOW: [&str; 24] = [
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh", "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
];

const X86_SEGMENTS: [&str; 6] = ["es", "cs", "ss", "ds", "fs", "gs"];

const X64_QWORD: [&str; 16] = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// x64's R8..R15: their number (8 on) from the first of a run of them.
fn r8_on(n: u16, first: u16) -> u16 {
    n - first + 8
}

/// Register `n`'s name on `machine`, if it is one of those read here.
pub fn name(machine: Arch, n: u16) -> Option<String> {
    let s = |x: &str| Some(x.to_string());
    let x64 = machine == Arch::X64;
    match machine {
        Arch::X86 | Arch::X64 => match n {
            CV_REG_AL..=CV_REG_EDI => s(X86_LOW[usize::from(n - CV_REG_AL)]),
            CV_REG_ES..=CV_REG_GS => s(X86_SEGMENTS[usize::from(n - CV_REG_ES)]),
            CV_REG_IP => s("ip"),
            CV_REG_FLAGS => s("flags"),
            CV_REG_EIP => s(if x64 { "rip" } else { "eip" }),
            CV_REG_EFLAGS => s("eflags"),
            CV_REG_ST0..=CV_REG_ST7 => Some(format!("st({})", n - CV_REG_ST0)),
            CV_REG_MXCSR => s("mxcsr"),
            CV_REG_XMM0..=CV_REG_XMM7 => Some(format!("xmm{}", n - CV_REG_XMM0)),
            CV_AMD64_XMM8..=CV_AMD64_XMM15 if x64 => {
                Some(format!("xmm{}", r8_on(n, CV_AMD64_XMM8)))
            }
            CV_AMD64_SIL => s("sil"),
            CV_AMD64_DIL => s("dil"),
            CV_AMD64_BPL => s("bpl"),
            CV_AMD64_SPL => s("spl"),
            CV_AMD64_RAX..=CV_AMD64_R15 if x64 => s(X64_QWORD[usize::from(n - CV_AMD64_RAX)]),
            CV_AMD64_R8B..=CV_AMD64_R15B => Some(format!("r{}b", r8_on(n, CV_AMD64_R8B))),
            CV_AMD64_R8W..=CV_AMD64_R15W => Some(format!("r{}w", r8_on(n, CV_AMD64_R8W))),
            CV_AMD64_R8D..=CV_AMD64_R15D => Some(format!("r{}d", r8_on(n, CV_AMD64_R8D))),
            CV_AMD64_YMM0..=CV_AMD64_YMM15 => Some(format!("ymm{}", n - CV_AMD64_YMM0)),
            CV_AMD64_XMM16..=CV_AMD64_XMM31 if x64 => {
                Some(format!("xmm{}", n - CV_AMD64_XMM16 + 16))
            }
            _ => None,
        },
        Arch::Arm64 => match n {
            CV_ARM64_W0..=CV_ARM64_W30 => Some(format!("w{}", n - CV_ARM64_W0)),
            CV_ARM64_WZR => s("wzr"),
            CV_ARM64_IP0 => s("xip0"),
            CV_ARM64_IP1 => s("xip1"),
            CV_ARM64_X0..=CV_ARM64_X28 => Some(format!("x{}", n - CV_ARM64_X0)),
            CV_ARM64_FP => s("fp"),
            CV_ARM64_LR => s("lr"),
            CV_ARM64_SP => s("sp"),
            CV_ARM64_ZR => s("xzr"),
            CV_ARM64_PC => s("pc"),
            CV_ARM64_NZCV => s("nzcv"),
            CV_ARM64_CPSR => s("cpsr"),
            CV_ARM64_S0..=CV_ARM64_S31 => Some(format!("s{}", n - CV_ARM64_S0)),
            CV_ARM64_D0..=CV_ARM64_D31 => Some(format!("d{}", n - CV_ARM64_D0)),
            CV_ARM64_Q0..=CV_ARM64_Q31 => Some(format!("q{}", n - CV_ARM64_Q0)),
            CV_ARM64_B0..=CV_ARM64_B31 => Some(format!("b{}", n - CV_ARM64_B0)),
            CV_ARM64_H0..=CV_ARM64_H31 => Some(format!("h{}", n - CV_ARM64_H0)),
            CV_ARM64_V0..=CV_ARM64_V31 => Some(format!("v{}", n - CV_ARM64_V0)),
            _ => None,
        },
        Arch::Arm => match n {
            CV_ARM_R0..=CV_ARM_R12 => Some(format!("r{}", n - CV_ARM_R0)),
            CV_ARM_SP => s("sp"),
            CV_ARM_LR => s("lr"),
            CV_ARM_PC => s("pc"),
            CV_ARM_CPSR => s("cpsr"),
            CV_ARM_FPSCR => s("fpscr"),
            CV_ARM_FS0..=CV_ARM_FS31 => Some(format!("s{}", n - CV_ARM_FS0)),
            CV_ARM_ND0..=CV_ARM_ND31 => Some(format!("d{}", n - CV_ARM_ND0)),
            CV_ARM_NQ0..=CV_ARM_NQ15 => Some(format!("q{}", n - CV_ARM_NQ0)),
            _ => None,
        },
        _ => None,
    }
}

/// DWARF's register numbers that [`to_dwarf`] maps to (the System V ABIs'
/// and ARM's DWARF numbering): the first of each run.
mod dwarf {
    pub const X86_EIP: u16 = 8;
    pub const X86_EFLAGS: u16 = 9;
    pub const X86_ST0: u16 = 11;
    pub const X86_XMM0: u16 = 21;
    pub const X86_MXCSR: u16 = 39;
    pub const X86_ES: u16 = 40;
    pub const X64_R8: u16 = 8;
    pub const X64_RIP: u16 = 16;
    pub const X64_XMM0: u16 = 17;
    pub const X64_XMM8: u16 = 25;
    pub const X64_ST0: u16 = 33;
    pub const X64_RFLAGS: u16 = 49;
    pub const X64_ES: u16 = 50;
    pub const X64_MXCSR: u16 = 64;
    pub const X64_XMM16: u16 = 67;
    /// SIL, DIL, BPL, SPL: the low bytes of RSI, RDI, RBP, RSP.
    pub const X64_SIL_SPL: [u16; 4] = [4, 5, 6, 7];
    pub const ARM64_PC: u16 = 32;
    pub const ARM64_V0: u16 = 64;
    pub const ARM_D0: u16 = 256;
}

/// Part of a register, by DWARF number: bits `lsb..lsb + bits` of DWARF
/// register `register` (the numbers `turbonop-abi`'s `regs` and the
/// unwinders use).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DwarfPart {
    /// The DWARF register.
    pub register: u16,
    /// The part's lowest bit.
    pub lsb: u16,
    /// How many bits the part has.
    pub bits: u16,
}

impl DwarfPart {
    const fn new(register: u16, lsb: u16, bits: u16) -> Option<DwarfPart> {
        Some(DwarfPart {
            register,
            lsb,
            bits,
        })
    }
}

/// x64's DWARF numbers for its general registers by encoding (RAX, RCX,
/// RDX, RBX, RSP, RBP, RSI, RDI, R8..R15).
const X64_DWARF_BY_ENCODING: [u16; 16] = [0, 2, 1, 3, 7, 6, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15];

/// x64's DWARF numbers for CodeView's 64-bit registers (`CV_AMD64_RAX`..
/// `CV_AMD64_R15`: RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8..R15).
const X64_DWARF_BY_CODEVIEW: [u16; 16] = [0, 3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// CodeView register `n` of `machine` as the part of a DWARF register it
/// is (`eax`: RAX's low 32 bits; `ah`: bits 8 to 15; ARM's `s3`: the high
/// half of D1), for x86, x64, ARM64, and ARM. None for a register DWARF
/// doesn't number (the zero registers, ARM's CPSR, ARM64's NZCV) or one
/// not read here. ARM's Q registers span two D registers: Q`k` is the
/// 128 bits from D`2k`.
pub fn to_dwarf(machine: Arch, n: u16) -> Option<DwarfPart> {
    use dwarf::*;
    let x64 = machine == Arch::X64;
    // The general registers' DWARF numbers by encoding: x86's are its
    // encoding.
    let gpr = |e: u16| {
        if x64 {
            X64_DWARF_BY_ENCODING[usize::from(e)]
        } else {
            e
        }
    };
    let pick = |x64_number: u16, x86_number: u16| if x64 { x64_number } else { x86_number };
    match machine {
        Arch::X86 | Arch::X64 => match n {
            // AL, CL, DL, BL; AH, CH, DH, BH.
            CV_REG_AL..=CV_REG_BL => DwarfPart::new(gpr(n - CV_REG_AL), 0, 8),
            CV_REG_AH..=CV_REG_BH => DwarfPart::new(gpr(n - CV_REG_AH), 8, 8),
            // AX..DI; EAX..EDI.
            CV_REG_AX..=CV_REG_DI => DwarfPart::new(gpr(n - CV_REG_AX), 0, 16),
            CV_REG_EAX..=CV_REG_EDI => DwarfPart::new(gpr(n - CV_REG_EAX), 0, 32),
            // ES, CS, SS, DS, FS, GS.
            CV_REG_ES..=CV_REG_GS => DwarfPart::new(pick(X64_ES, X86_ES) + (n - CV_REG_ES), 0, 16),
            // IP, FLAGS; EIP (x64: RIP), EFLAGS.
            CV_REG_IP => DwarfPart::new(pick(X64_RIP, X86_EIP), 0, 16),
            CV_REG_FLAGS => DwarfPart::new(pick(X64_RFLAGS, X86_EFLAGS), 0, 16),
            CV_REG_EIP => DwarfPart::new(pick(X64_RIP, X86_EIP), 0, pick(64, 32)),
            CV_REG_EFLAGS => DwarfPart::new(pick(X64_RFLAGS, X86_EFLAGS), 0, 32),
            CV_REG_ST0..=CV_REG_ST7 => {
                DwarfPart::new(pick(X64_ST0, X86_ST0) + (n - CV_REG_ST0), 0, 80)
            }
            CV_REG_XMM0..=CV_REG_XMM7 => {
                DwarfPart::new(pick(X64_XMM0, X86_XMM0) + (n - CV_REG_XMM0), 0, 128)
            }
            CV_REG_MXCSR => DwarfPart::new(pick(X64_MXCSR, X86_MXCSR), 0, 32),
            CV_AMD64_XMM8..=CV_AMD64_XMM15 if x64 => {
                DwarfPart::new(X64_XMM8 + (n - CV_AMD64_XMM8), 0, 128)
            }
            CV_AMD64_SIL..=CV_AMD64_SPL if x64 => {
                DwarfPart::new(X64_SIL_SPL[usize::from(n - CV_AMD64_SIL)], 0, 8)
            }
            CV_AMD64_RAX..=CV_AMD64_R15 if x64 => {
                DwarfPart::new(X64_DWARF_BY_CODEVIEW[usize::from(n - CV_AMD64_RAX)], 0, 64)
            }
            // R8B..R15B, R8W..R15W, R8D..R15D.
            CV_AMD64_R8B..=CV_AMD64_R15B if x64 => {
                DwarfPart::new(X64_R8 + (n - CV_AMD64_R8B), 0, 8)
            }
            CV_AMD64_R8W..=CV_AMD64_R15W if x64 => {
                DwarfPart::new(X64_R8 + (n - CV_AMD64_R8W), 0, 16)
            }
            CV_AMD64_R8D..=CV_AMD64_R15D if x64 => {
                DwarfPart::new(X64_R8 + (n - CV_AMD64_R8D), 0, 32)
            }
            // YMM0..YMM15: the XMM register, all 256 bits.
            CV_AMD64_YMM0..=CV_AMD64_YMM15 if x64 => {
                DwarfPart::new(X64_XMM0 + (n - CV_AMD64_YMM0), 0, 256)
            }
            CV_AMD64_XMM16..=CV_AMD64_XMM31 if x64 => {
                DwarfPart::new(X64_XMM16 + (n - CV_AMD64_XMM16), 0, 128)
            }
            _ => None,
        },
        Arch::Arm64 => match n {
            CV_ARM64_W0..=CV_ARM64_W30 => DwarfPart::new(n - CV_ARM64_W0, 0, 32),
            // X0..X28, FP, LR, SP; then XZR (none), PC.
            CV_ARM64_X0..=CV_ARM64_SP => DwarfPart::new(n - CV_ARM64_X0, 0, 64),
            CV_ARM64_PC => DwarfPart::new(ARM64_PC, 0, 64),
            CV_ARM64_S0..=CV_ARM64_S31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_S0), 0, 32),
            CV_ARM64_D0..=CV_ARM64_D31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_D0), 0, 64),
            CV_ARM64_Q0..=CV_ARM64_Q31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_Q0), 0, 128),
            CV_ARM64_B0..=CV_ARM64_B31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_B0), 0, 8),
            CV_ARM64_H0..=CV_ARM64_H31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_H0), 0, 16),
            CV_ARM64_V0..=CV_ARM64_V31 => DwarfPart::new(ARM64_V0 + (n - CV_ARM64_V0), 0, 128),
            _ => None,
        },
        Arch::Arm => match n {
            // R0..R12, SP, LR, PC.
            CV_ARM_R0..=CV_ARM_PC => DwarfPart::new(n - CV_ARM_R0, 0, 32),
            // S0..S31: halves of D0..D15.
            CV_ARM_FS0..=CV_ARM_FS31 => {
                let s = n - CV_ARM_FS0;
                DwarfPart::new(ARM_D0 + s / 2, 32 * (s % 2), 32)
            }
            CV_ARM_ND0..=CV_ARM_ND31 => DwarfPart::new(ARM_D0 + (n - CV_ARM_ND0), 0, 64),
            CV_ARM_NQ0..=CV_ARM_NQ15 => DwarfPart::new(ARM_D0 + 2 * (n - CV_ARM_NQ0), 0, 128),
            _ => None,
        },
        _ => None,
    }
}

/// `S_FRAMEPROC`'s encoded frame pointers (its flags' 2-bit fields):
/// the stack pointer, the frame pointer, the base pointer.
pub const FRAME_POINTER_STACK: u8 = 1;
/// See [`FRAME_POINTER_STACK`].
pub const FRAME_POINTER_FRAME: u8 = 2;
/// See [`FRAME_POINTER_STACK`].
pub const FRAME_POINTER_BASE: u8 = 3;

/// The register an S_FRAMEPROC frame pointer encoding names
/// ([`FRAME_POINTER_STACK`], ...).
pub fn frame_pointer(machine: Arch, encoded: u8) -> Option<&'static str> {
    Some(match (machine, encoded) {
        (Arch::X86, FRAME_POINTER_STACK) => "esp",
        (Arch::X86, FRAME_POINTER_FRAME) => "ebp",
        (Arch::X86, FRAME_POINTER_BASE) => "ebx",
        (Arch::X64, FRAME_POINTER_STACK) => "rsp",
        (Arch::X64, FRAME_POINTER_FRAME) => "rbp",
        (Arch::X64, FRAME_POINTER_BASE) => "r13",
        (Arch::Arm64, FRAME_POINTER_STACK) => "sp",
        (Arch::Arm64, FRAME_POINTER_FRAME) => "fp",
        (Arch::Arm64, FRAME_POINTER_BASE) => "x19",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(name(Arch::X64, 330).as_deref(), Some("rcx"));
        assert_eq!(name(Arch::X64, 18).as_deref(), Some("ecx"));
        assert_eq!(name(Arch::X64, 336).as_deref(), Some("r8"));
        assert_eq!(name(Arch::X64, 367).as_deref(), Some("r15d"));
        assert_eq!(name(Arch::X64, 154).as_deref(), Some("xmm0"));
        assert_eq!(name(Arch::X64, 259).as_deref(), Some("xmm15"));
        assert_eq!(name(Arch::X86, 22).as_deref(), Some("ebp"));
        assert_eq!(name(Arch::X86, 330), None);
        assert_eq!(name(Arch::Arm64, 50).as_deref(), Some("x0"));
        assert_eq!(name(Arch::Arm64, 10).as_deref(), Some("w0"));
        assert_eq!(name(Arch::Arm64, 66).as_deref(), Some("xip0"));
        assert_eq!(name(Arch::Arm64, 79).as_deref(), Some("fp"));
        assert_eq!(name(Arch::Arm64, 141).as_deref(), Some("d1"));
        assert_eq!(name(Arch::Arm64, 0), None);
        assert_eq!(frame_pointer(Arch::X64, 1), Some("rsp"));
        assert_eq!(frame_pointer(Arch::Arm64, 2), Some("fp"));
        assert_eq!(frame_pointer(Arch::X64, 0), None);
        assert_eq!(name(Arch::Arm64, 83).as_deref(), Some("pc"));
        assert_eq!(name(Arch::Arm64, 341).as_deref(), Some("v31"));
        assert_eq!(name(Arch::Arm, 21).as_deref(), Some("r11"));
        assert_eq!(name(Arch::Arm, 23).as_deref(), Some("sp"));
        assert_eq!(name(Arch::Arm, 81).as_deref(), Some("s31"));
        assert_eq!(name(Arch::Arm, 331).as_deref(), Some("d31"));
        assert_eq!(name(Arch::Arm, 415).as_deref(), Some("q15"));
    }

    fn part(register: u16, lsb: u16, bits: u16) -> Option<DwarfPart> {
        Some(DwarfPart {
            register,
            lsb,
            bits,
        })
    }

    /// Spot checks, by cvconst.h's numbers.
    #[test]
    fn to_dwarf_numbers() {
        let x86 = |n| to_dwarf(Arch::X86, n);
        let x64 = |n| to_dwarf(Arch::X64, n);
        // CV_REG_AL, CV_REG_BH, CV_REG_SI, CV_REG_EBP, CV_REG_EIP.
        assert_eq!(x86(1), part(0, 0, 8));
        assert_eq!(x86(8), part(3, 8, 8));
        assert_eq!(x86(15), part(6, 0, 16));
        assert_eq!(x86(22), part(5, 0, 32));
        assert_eq!(x86(33), part(8, 0, 32));
        assert_eq!(x86(34), part(9, 0, 32));
        assert_eq!(x86(26), part(41, 0, 16)); // CS
        assert_eq!(x86(128), part(11, 0, 80)); // ST0
        assert_eq!(x86(161), part(28, 0, 128)); // XMM7
        assert_eq!(x86(211), part(39, 0, 32)); // MXCSR
        assert_eq!(x86(330), None);
        // CV_AMD64_RAX, _RBX, _RCX, _RDX, _RSI, _RDI, _RBP, _RSP.
        let quads: Vec<_> = (328..336).map(|n| x64(n).unwrap().register).collect();
        assert_eq!(quads, [0, 3, 2, 1, 4, 5, 6, 7]);
        assert_eq!(x64(343), part(15, 0, 64)); // R15
        assert_eq!(x64(18), part(2, 0, 32)); // ECX
        assert_eq!(x64(21), part(7, 0, 32)); // ESP
        assert_eq!(x64(5), part(0, 8, 8)); // AH
        assert_eq!(x64(325), part(5, 0, 8)); // DIL
        assert_eq!(x64(351), part(15, 0, 8)); // R15B
        assert_eq!(x64(359), part(15, 0, 16)); // R15W
        assert_eq!(x64(360), part(8, 0, 32)); // R8D
        assert_eq!(x64(33), part(16, 0, 64)); // RIP
        assert_eq!(x64(34), part(49, 0, 32)); // EFLAGS
        assert_eq!(x64(30), part(55, 0, 16)); // GS
        assert_eq!(x64(161), part(24, 0, 128)); // XMM7
        assert_eq!(x64(252), part(25, 0, 128)); // XMM8
        assert_eq!(x64(259), part(32, 0, 128)); // XMM15
        assert_eq!(x64(383), part(32, 0, 256)); // YMM15
        assert_eq!(x64(694), part(67, 0, 128)); // XMM16
        assert_eq!(x64(709), part(82, 0, 128)); // XMM31
        assert_eq!(x64(211), part(64, 0, 32)); // MXCSR
        assert_eq!(x64(135), part(40, 0, 80)); // ST7
        let a64 = |n| to_dwarf(Arch::Arm64, n);
        assert_eq!(a64(10), part(0, 0, 32)); // W0
        assert_eq!(a64(40), part(30, 0, 32)); // W30
        assert_eq!(a64(41), None); // WZR
        assert_eq!(a64(66), part(16, 0, 64)); // IP0
        assert_eq!(a64(78), part(28, 0, 64)); // X28
        assert_eq!(a64(79), part(29, 0, 64)); // FP
        assert_eq!(a64(80), part(30, 0, 64)); // LR
        assert_eq!(a64(81), part(31, 0, 64)); // SP
        assert_eq!(a64(82), None); // ZR
        assert_eq!(a64(83), part(32, 0, 64)); // PC
        assert_eq!(a64(90), None); // NZCV
        assert_eq!(a64(131), part(95, 0, 32)); // S31
        assert_eq!(a64(140), part(64, 0, 64)); // D0
        assert_eq!(a64(211), part(95, 0, 128)); // Q31
        assert_eq!(a64(230), part(64, 0, 8)); // B0
        assert_eq!(a64(270), part(64, 0, 16)); // H0
        assert_eq!(a64(341), part(95, 0, 128)); // V31
        let arm = |n| to_dwarf(Arch::Arm, n);
        assert_eq!(arm(10), part(0, 0, 32)); // R0
        assert_eq!(arm(23), part(13, 0, 32)); // SP
        assert_eq!(arm(25), part(15, 0, 32)); // PC
        assert_eq!(arm(26), None); // CPSR
        assert_eq!(arm(50), part(256, 0, 32)); // S0
        assert_eq!(arm(51), part(256, 32, 32)); // S1
        assert_eq!(arm(81), part(271, 32, 32)); // S31
        assert_eq!(arm(316), part(272, 0, 64)); // ND16
        assert_eq!(arm(415), part(286, 0, 128)); // NQ15
        assert_eq!(to_dwarf(Arch::RiscV64, 10), None);
    }

    /// Every register mapped whole has the DWARF register's own name
    /// (where the two spell it alike), and every part fits its register.
    #[test]
    fn to_dwarf_agrees_with_dwarf_names() {
        use turbonop_dwarf::registers::name as dwarf_name;
        let width = |arch: Arch, register: u16| -> u16 {
            match (arch, register) {
                (Arch::X86, 11..=18) | (Arch::X64, 33..=40) => 80,
                (Arch::X86, 21..=28) | (Arch::X64, 17..=32 | 67..=82) => 256,
                (Arch::Arm64, 64..=95) => 128,
                // Q`k` spans two D registers.
                (Arch::Arm, 256..=287) => 128,
                (Arch::X86 | Arch::Arm, _) => 32,
                _ => 64,
            }
        };
        let mut whole = 0;
        for arch in [Arch::X86, Arch::X64, Arch::Arm64, Arch::Arm] {
            for n in 0..1000 {
                let Some(p) = to_dwarf(arch, n) else { continue };
                assert!(name(arch, n).is_some(), "{arch} {n} has no name");
                let dwarf = dwarf_name(arch, p.register)
                    .unwrap_or_else(|| panic!("{arch} {n}: DWARF {} has no name", p.register));
                assert!(
                    p.lsb + p.bits <= width(arch, p.register),
                    "{arch} {n}: {p:?}"
                );
                let cv = name(arch, n).unwrap();
                let full = p.lsb == 0 && p.bits == arch.bits().map_or(0, u16::from);
                let general = !cv.starts_with(['s', 'd', 'q', 'b', 'h', 'v', 'x', 'y']);
                if full && general {
                    assert_eq!(cv, dwarf, "{arch} {n}");
                    whole += 1;
                }
                if cv.starts_with("xmm") && p.bits == 128 {
                    assert_eq!(cv, dwarf, "{arch} {n}");
                }
                if arch == Arch::Arm64 && cv.starts_with('x') && cv.len() <= 3 {
                    assert_eq!(cv, dwarf, "{arch} {n}");
                    whole += 1;
                }
            }
        }
        assert!(whole > 40, "{whole}");
    }
}
