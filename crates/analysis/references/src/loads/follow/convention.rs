//! The registers calls use, by an instruction set and its platform.

/// The registers calls use, by an instruction set and its platform.
pub(super) struct Convention<R> {
    /// Those of the first arguments; none: they are on the stack.
    pub(super) arguments: Vec<R>,
    /// Whether a call may change it.
    pub(super) clobbered: fn(R) -> bool,
    /// The result's.
    pub(super) result: R,
    pub(super) stack: R,
    /// The width of an address, in bytes.
    pub(super) width: u32,
    /// 32-bit x86: a call may take its arguments off the stack.
    pub(super) pops: bool,
    /// Registers that hold the same wherever code is (MIPS's `$gp`,
    /// PowerPC's table of contents' pointer), whoever sets them.
    pub(super) pinned: Vec<(R, u64)>,
    /// What others hold where the function starts (MIPS's `$t9`,
    /// PowerPC's `r12`: its own address).
    pub(super) initial: Vec<(R, u64)>,
    /// The register stubs reach the global offset table from, if their
    /// callers set it.
    pub(super) stubs: Option<R>,
    /// Whether an address's low bit says how the code there is read (32-bit
    /// ARM's, MIPS's).
    pub(super) low_bit: bool,
}

impl<R> Convention<R> {
    /// The first arguments', the result's, and the stack's registers; of
    /// `width` bytes; and whether a call may change one.
    fn new(arguments: Vec<R>, result: R, stack: R, width: u32, clobbered: fn(R) -> bool) -> Self {
        Convention {
            arguments,
            clobbered,
            result,
            stack,
            width,
            pops: false,
            pinned: Vec::new(),
            initial: Vec::new(),
            stubs: None,
            low_bit: false,
        }
    }
}

/// x86's, of 4 or 8 bytes; Windows's, or everyone else's.
pub(super) fn x86(width: u32, windows: bool) -> Convention<turbonop_x86::Register> {
    use turbonop_x86::{Register, RegisterClass as C};
    let wide = width == 8;
    let class = if wide { C::Gpr64 } else { C::Gpr32 };
    let general = |n: u8| Register::new(class, n);
    let arguments: &[u8] = match (wide, windows) {
        (false, _) => &[],
        // (rcx, rdx, r8, r9; rdi, rsi, rdx, rcx.)
        (true, true) => &[1, 2, 8, 9],
        (true, false) => &[7, 6, 2, 1],
    };
    // (rbx, rbp, r12 to r15 live through a call everywhere, and rsp; rsi
    // and rdi, on Windows and on 32-bit x86.)
    let clobbered: fn(Register) -> bool = if wide && !windows {
        |r| !matches!(r.full().index(), 3 | 4 | 5 | 12..=15) || !is_gpr(r)
    } else {
        |r| !matches!(r.full().index(), 3..=7 | 12..=15) || !is_gpr(r)
    };
    let arguments = arguments.iter().map(|&n| general(n)).collect();
    Convention {
        pops: !wide,
        // (ebx.)
        stubs: (!wide).then(|| general(3)),
        ..Convention::new(arguments, general(0), general(4), width, clobbered)
    }
}

fn is_gpr(r: turbonop_x86::Register) -> bool {
    use turbonop_x86::RegisterClass as C;
    matches!(
        r.class(),
        C::Gpr8 | C::Gpr8High | C::Gpr16 | C::Gpr32 | C::Gpr64
    )
}

/// 64-bit ARM's.
pub(super) fn arm64() -> Convention<turbonop_arm64::Register> {
    use turbonop_arm64::Register::{Sp, W, Wsp, X};
    Convention::new((0..4).map(X).collect(), X(0), Sp, 8, |r| {
        !matches!(r, X(19..=29) | W(19..=29) | Sp | Wsp)
    })
}

/// 32-bit ARM's.
pub(super) fn arm32() -> Convention<turbonop_arm32::Register> {
    use turbonop_arm32::Register;
    Convention {
        low_bit: true,
        ..Convention::new(
            (0..4).map(Register::R).collect(),
            Register::R(0),
            Register::SP,
            4,
            |r| !matches!(r, Register::R(4..=11 | 13)),
        )
    }
}

/// RISC-V's; `pointer`, `gp`'s value, if known.
pub(super) fn riscv(width: u32, pointer: Option<u64>) -> Convention<turbonop_riscv::Register> {
    use turbonop_riscv::Register::X;
    Convention {
        pinned: pointer.map(|v| (X(3), v)).into_iter().collect(),
        ..Convention::new((10..14).map(X).collect(), X(10), X(2), width, |r| {
            !matches!(r, X(2..=4 | 8 | 9 | 18..=27))
        })
    }
}

/// LoongArch's.
pub(super) fn loongarch(width: u32) -> Convention<turbonop_loongarch::Register> {
    use turbonop_loongarch::Register::R;
    Convention::new((4..8).map(R).collect(), R(4), R(3), width, |r| {
        !matches!(r, R(2 | 3 | 21..=31))
    })
}

/// MIPS's; `pointer`, `$gp`'s value, if known; of a function at `address`.
pub(super) fn mips(
    width: u32,
    pointer: Option<u64>,
    address: u64,
) -> Convention<turbonop_mips::Register> {
    use turbonop_mips::Register::Gpr;
    Convention {
        pinned: pointer.map(|v| (Gpr(28), v)).into_iter().collect(),
        initial: vec![(Gpr(25), address)],
        low_bit: true,
        // ($s0 to $s7, $gp, $sp, $fp.)
        ..Convention::new((4..8).map(Gpr).collect(), Gpr(2), Gpr(29), width, |r| {
            !matches!(r, Gpr(0 | 16..=23 | 26..=30))
        })
    }
}

/// PowerPC's; `pointer`, `r2`'s value, if known; of a function at `address`.
pub(super) fn powerpc(
    width: u32,
    pointer: Option<u64>,
    address: u64,
) -> Convention<turbonop_powerpc::Register> {
    use turbonop_powerpc::Register::R;
    Convention {
        pinned: pointer.map(|v| (R(2), v)).into_iter().collect(),
        initial: vec![(R(12), address)],
        stubs: (width == 4).then_some(R(30)),
        ..Convention::new((3..7).map(R).collect(), R(3), R(1), width, |r| {
            !matches!(r, R(1 | 2 | 13..=31))
        })
    }
}
