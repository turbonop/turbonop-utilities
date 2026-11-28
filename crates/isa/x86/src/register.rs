//! x86 registers.

use core::fmt;

/// The kind of a register.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum RegisterClass {
    /// `al`, `cl`, ..., `r31b` (index 4-7 are `spl`..`dil`).
    Gpr8,
    /// `ah`, `ch`, `dh`, `bh` (index 0-3).
    Gpr8High,
    /// `ax`, `cx`, ... (16-bit).
    Gpr16,
    /// `eax`, `ecx`, ... (32-bit).
    Gpr32,
    /// `rax`, `rcx`, ... (64-bit).
    Gpr64,
    /// `es`, `cs`, `ss`, `ds`, `fs`, `gs`.
    Segment,
    /// `cr0`..`cr15`.
    Control,
    /// `dr0`..`dr15`.
    Debug,
    /// `st(0)`..`st(7)`; index 8 is the implicit top of stack, `st`.
    St,
    /// MMX `mm0`..`mm7`.
    Mmx,
    /// `xmm0`..`xmm31`.
    Xmm,
    /// `ymm0`..`ymm31`.
    Ymm,
    /// `zmm0`..`zmm31`.
    Zmm,
    /// AVX-512 opmask registers `k0`..`k7`.
    Mask,
    /// MPX bound registers `bnd0`..`bnd3`.
    Bound,
    /// AMX tile registers `tmm0`..`tmm7`.
    Tmm,
    /// `rip`, `eip`, `ip` (by size: index 0, 1, 2).
    Ip,
    /// 386/486 test registers `tr0`..`tr7`.
    Test,
    /// Processor state that no operand names, which instructions read and
    /// write implicitly: [`Register::MXCSR`] and the constants after it.
    System,
    /// An RFLAGS flag, numbered by its bit ([`Register::CF`] 0 to
    /// [`Register::ID`] 21; [`Register::IOPL`] is bits 12 and 13): each
    /// its own register, read and written apart from the others.
    Flag,
}

impl RegisterClass {
    /// The class numbered `n` in declaration order (`Gpr64` if none is).
    pub(crate) const fn from_u8(n: u8) -> Self {
        const ALL: [RegisterClass; 20] = [
            RegisterClass::Gpr8,
            RegisterClass::Gpr8High,
            RegisterClass::Gpr16,
            RegisterClass::Gpr32,
            RegisterClass::Gpr64,
            RegisterClass::Segment,
            RegisterClass::Control,
            RegisterClass::Debug,
            RegisterClass::St,
            RegisterClass::Mmx,
            RegisterClass::Xmm,
            RegisterClass::Ymm,
            RegisterClass::Zmm,
            RegisterClass::Mask,
            RegisterClass::Bound,
            RegisterClass::Tmm,
            RegisterClass::Ip,
            RegisterClass::Test,
            RegisterClass::System,
            RegisterClass::Flag,
        ];
        if (n as usize) < ALL.len() {
            ALL[n as usize]
        } else {
            RegisterClass::Gpr64
        }
    }
}

/// A register: a class and an index within it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Register {
    class: RegisterClass,
    index: u8,
}

impl Register {
    /// Register `index` of `class`.
    #[inline]
    pub const fn new(class: RegisterClass, index: u8) -> Self {
        Self { class, index }
    }

    /// Its class.
    #[inline]
    pub const fn class(self) -> RegisterClass {
        self.class
    }

    /// Its number in its class.
    #[inline]
    pub const fn index(self) -> u8 {
        self.index
    }

    /// A general-purpose register of `size` bytes (1, 2, 4, or 8). With
    /// `rex` false, byte registers 4-7 are `ah`..`bh`.
    #[inline]
    pub const fn gpr(size: u8, index: u8, rex: bool) -> Self {
        match size {
            1 if !rex && index >= 4 && index < 8 => Self::new(RegisterClass::Gpr8High, index - 4),
            1 => Self::new(RegisterClass::Gpr8, index),
            2 => Self::new(RegisterClass::Gpr16, index),
            4 => Self::new(RegisterClass::Gpr32, index),
            _ => Self::new(RegisterClass::Gpr64, index),
        }
    }

    /// A vector register of `bytes` width (16, 32, or 64).
    #[inline]
    pub const fn vector(bytes: u16, index: u8) -> Self {
        match bytes {
            32 => Self::new(RegisterClass::Ymm, index),
            64 => Self::new(RegisterClass::Zmm, index),
            _ => Self::new(RegisterClass::Xmm, index),
        }
    }

    /// The size of the register in bytes, where meaningful.
    pub const fn size(self) -> u16 {
        match self.class {
            RegisterClass::Gpr8 | RegisterClass::Gpr8High => 1,
            RegisterClass::Gpr16 | RegisterClass::Segment => 2,
            RegisterClass::Gpr32 => 4,
            RegisterClass::Gpr64 | RegisterClass::Mmx | RegisterClass::Mask => 8,
            RegisterClass::Control
            | RegisterClass::Debug
            | RegisterClass::Test
            | RegisterClass::System => 8,
            RegisterClass::St => 10,
            RegisterClass::Flag => 1,
            RegisterClass::Xmm | RegisterClass::Bound => 16,
            RegisterClass::Ymm => 32,
            RegisterClass::Zmm => 64,
            RegisterClass::Tmm => 1024,
            RegisterClass::Ip => match self.index {
                0 => 8,
                1 => 4,
                _ => 2,
            },
        }
    }

    /// The full-width register that contains this one: `rax` for `al`,
    /// `ah`, `ax`, and `eax`; `zmm0` for `xmm0` and `ymm0`; `st(0)` for `st`.
    /// This is the unit of aliasing for dataflow analysis.
    pub const fn full(self) -> Self {
        match self.class {
            RegisterClass::Gpr8 | RegisterClass::Gpr16 | RegisterClass::Gpr32 => {
                Self::new(RegisterClass::Gpr64, self.index)
            }
            RegisterClass::Gpr8High => Self::new(RegisterClass::Gpr64, self.index),
            RegisterClass::Xmm | RegisterClass::Ymm => Self::new(RegisterClass::Zmm, self.index),
            RegisterClass::St if self.index == 8 => Self::new(RegisterClass::St, 0),
            RegisterClass::Ip => Self::new(RegisterClass::Ip, 0),
            _ => self,
        }
    }

    /// `rax`.
    pub const RAX: Self = Self::new(RegisterClass::Gpr64, 0);
    /// `rsp`.
    pub const RSP: Self = Self::new(RegisterClass::Gpr64, 4);
    /// `rip`.
    pub const RIP: Self = Self::new(RegisterClass::Ip, 0);
    /// `st`: the top of the x87 stack.
    pub const ST: Self = Self::new(RegisterClass::St, 8);

    /// The SSE control and status register.
    pub const MXCSR: Self = Self::new(RegisterClass::System, 0);
    /// The x87 status word, with the condition codes and the top of stack.
    pub const FPSW: Self = Self::new(RegisterClass::System, 1);
    /// The x87 control word.
    pub const FPCW: Self = Self::new(RegisterClass::System, 2);
    /// The x87 tag word.
    pub const FPTW: Self = Self::new(RegisterClass::System, 3);
    /// The extended control registers (`XCR0`).
    pub const XCR0: Self = Self::new(RegisterClass::System, 4);
    /// The model-specific registers (all of them, the time-stamp counter
    /// and `IA32_KERNEL_GS_BASE` among them).
    pub const MSR: Self = Self::new(RegisterClass::System, 5);
    /// The protection-key rights register.
    pub const PKRU: Self = Self::new(RegisterClass::System, 6);
    /// The shadow stack pointer.
    pub const SSP: Self = Self::new(RegisterClass::System, 7);
    /// The global descriptor table register.
    pub const GDTR: Self = Self::new(RegisterClass::System, 8);
    /// The interrupt descriptor table register.
    pub const IDTR: Self = Self::new(RegisterClass::System, 9);
    /// The local descriptor table register.
    pub const LDTR: Self = Self::new(RegisterClass::System, 10);
    /// The task register.
    pub const TR: Self = Self::new(RegisterClass::System, 11);
    /// The AMX tile configuration.
    pub const TILECFG: Self = Self::new(RegisterClass::System, 12);
    /// The user interrupt flag.
    pub const UIF: Self = Self::new(RegisterClass::System, 13);

    /// The carry flag.
    pub const CF: Self = Self::new(RegisterClass::Flag, 0);
    /// The parity flag.
    pub const PF: Self = Self::new(RegisterClass::Flag, 2);
    /// The auxiliary carry flag.
    pub const AF: Self = Self::new(RegisterClass::Flag, 4);
    /// The zero flag.
    pub const ZF: Self = Self::new(RegisterClass::Flag, 6);
    /// The sign flag.
    pub const SF: Self = Self::new(RegisterClass::Flag, 7);
    /// The trap flag.
    pub const TF: Self = Self::new(RegisterClass::Flag, 8);
    /// The interrupt enable flag.
    pub const IF: Self = Self::new(RegisterClass::Flag, 9);
    /// The direction flag.
    pub const DF: Self = Self::new(RegisterClass::Flag, 10);
    /// The overflow flag.
    pub const OF: Self = Self::new(RegisterClass::Flag, 11);
    /// The I/O privilege level (two bits).
    pub const IOPL: Self = Self::new(RegisterClass::Flag, 12);
    /// The nested task flag.
    pub const NT: Self = Self::new(RegisterClass::Flag, 14);
    /// The resume flag.
    pub const RF: Self = Self::new(RegisterClass::Flag, 16);
    /// The virtual-8086 mode flag.
    pub const VM: Self = Self::new(RegisterClass::Flag, 17);
    /// The alignment check flag.
    pub const AC: Self = Self::new(RegisterClass::Flag, 18);
    /// The virtual interrupt flag.
    pub const VIF: Self = Self::new(RegisterClass::Flag, 19);
    /// The virtual interrupt pending flag.
    pub const VIP: Self = Self::new(RegisterClass::Flag, 20);
    /// The CPUID flag.
    pub const ID: Self = Self::new(RegisterClass::Flag, 21);

    /// The register's name, in lowercase Intel syntax.
    pub fn name(self) -> &'static str {
        const GPR64: [&str; 32] = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23",
            "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31",
        ];
        const GPR32: [&str; 32] = [
            "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d",
            "r12d", "r13d", "r14d", "r15d", "r16d", "r17d", "r18d", "r19d", "r20d", "r21d", "r22d",
            "r23d", "r24d", "r25d", "r26d", "r27d", "r28d", "r29d", "r30d", "r31d",
        ];
        const GPR16: [&str; 32] = [
            "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w",
            "r13w", "r14w", "r15w", "r16w", "r17w", "r18w", "r19w", "r20w", "r21w", "r22w", "r23w",
            "r24w", "r25w", "r26w", "r27w", "r28w", "r29w", "r30w", "r31w",
        ];
        const GPR8: [&str; 32] = [
            "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b",
            "r12b", "r13b", "r14b", "r15b", "r16b", "r17b", "r18b", "r19b", "r20b", "r21b", "r22b",
            "r23b", "r24b", "r25b", "r26b", "r27b", "r28b", "r29b", "r30b", "r31b",
        ];
        const HIGH8: [&str; 4] = ["ah", "ch", "dh", "bh"];
        const SEG: [&str; 8] = ["es", "cs", "ss", "ds", "fs", "gs", "?seg6", "?seg7"];
        const CR: [&str; 16] = [
            "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11",
            "cr12", "cr13", "cr14", "cr15",
        ];
        const DR: [&str; 16] = [
            "dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7", "dr8", "dr9", "dr10", "dr11",
            "dr12", "dr13", "dr14", "dr15",
        ];
        const ST: [&str; 9] = [
            "st(0)", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)", "st",
        ];
        const MM: [&str; 8] = ["mm0", "mm1", "mm2", "mm3", "mm4", "mm5", "mm6", "mm7"];
        const XMM: [&str; 32] = [
            "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
            "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "xmm16", "xmm17", "xmm18",
            "xmm19", "xmm20", "xmm21", "xmm22", "xmm23", "xmm24", "xmm25", "xmm26", "xmm27",
            "xmm28", "xmm29", "xmm30", "xmm31",
        ];
        const YMM: [&str; 32] = [
            "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7", "ymm8", "ymm9",
            "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15", "ymm16", "ymm17", "ymm18",
            "ymm19", "ymm20", "ymm21", "ymm22", "ymm23", "ymm24", "ymm25", "ymm26", "ymm27",
            "ymm28", "ymm29", "ymm30", "ymm31",
        ];
        const ZMM: [&str; 32] = [
            "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7", "zmm8", "zmm9",
            "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15", "zmm16", "zmm17", "zmm18",
            "zmm19", "zmm20", "zmm21", "zmm22", "zmm23", "zmm24", "zmm25", "zmm26", "zmm27",
            "zmm28", "zmm29", "zmm30", "zmm31",
        ];
        const K: [&str; 8] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];
        const BND: [&str; 4] = ["bnd0", "bnd1", "bnd2", "bnd3"];
        const TMM: [&str; 8] = [
            "tmm0", "tmm1", "tmm2", "tmm3", "tmm4", "tmm5", "tmm6", "tmm7",
        ];
        const IP: [&str; 3] = ["rip", "eip", "ip"];
        const TR: [&str; 8] = ["tr0", "tr1", "tr2", "tr3", "tr4", "tr5", "tr6", "tr7"];
        const SYSTEM: [&str; 14] = [
            "mxcsr", "fpsw", "fpcw", "fptw", "xcr0", "msr", "pkru", "ssp", "gdtr", "idtr", "ldtr",
            "tr", "tilecfg", "uif",
        ];

        const FLAG: [&str; 22] = [
            "cf", "?flag1", "pf", "?flag3", "af", "?flag5", "zf", "sf", "tf", "if", "df", "of",
            "iopl", "?flag13", "nt", "?flag15", "rf", "vm", "ac", "vif", "vip", "id",
        ];

        let i = usize::from(self.index);
        let table: &[&str] = match self.class {
            RegisterClass::Gpr8 => &GPR8,
            RegisterClass::Gpr8High => &HIGH8,
            RegisterClass::Gpr16 => &GPR16,
            RegisterClass::Gpr32 => &GPR32,
            RegisterClass::Gpr64 => &GPR64,
            RegisterClass::Segment => &SEG,
            RegisterClass::Control => &CR,
            RegisterClass::Debug => &DR,
            RegisterClass::St => &ST,
            RegisterClass::Mmx => &MM,
            RegisterClass::Xmm => &XMM,
            RegisterClass::Ymm => &YMM,
            RegisterClass::Zmm => &ZMM,
            RegisterClass::Mask => &K,
            RegisterClass::Bound => &BND,
            RegisterClass::Tmm => &TMM,
            RegisterClass::Ip => &IP,
            RegisterClass::Test => &TR,
            RegisterClass::System => &SYSTEM,
            RegisterClass::Flag => &FLAG,
        };
        table.get(i).copied().unwrap_or("?reg")
    }
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Display for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_aliasing() {
        assert_eq!(Register::gpr(1, 4, false).name(), "ah");
        assert_eq!(Register::gpr(1, 4, true).name(), "spl");
        assert_eq!(Register::gpr(4, 17, true).name(), "r17d");
        assert_eq!(
            Register::gpr(1, 7, false).full(),
            Register::new(RegisterClass::Gpr64, 3)
        );
        assert_eq!(Register::vector(32, 9).full().name(), "zmm9");
        assert_eq!(Register::ST.name(), "st");
        assert_eq!(Register::ST.full().name(), "st(0)");
    }
}
