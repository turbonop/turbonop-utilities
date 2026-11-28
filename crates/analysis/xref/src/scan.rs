//! The addresses code refers to, found by disassembling it.
//!
//! - Direct calls and branches (x86 `call`/`jmp`/`jcc` with a relative
//!   target; ARM64 `B`, `BL`, `B.cond`, `BC.cond`, `CBZ`/`CBNZ`,
//!   `TBZ`/`TBNZ`).
//! - x86-64: every RIP-relative memory operand without a segment or index
//!   (`lea rax, [rip + x]`, `mov eax, [rip + x]`, `call [rip + x]`); with
//!   [`scan_image`], operands relative to the image's address too.
//! - ARM64: `ADRP` page addresses completed by the `ADD` (immediate) or
//!   unsigned-offset load or store that uses them, and addresses an `ADD`
//!   computes from those (an object's fields, an array, by immediate,
//!   unscaled, or register offset); `ADR`, and literal loads
//!   (`LDR x0, label`). A register's page is forgotten when an
//!   instruction may write the register, so an unrelated value is never
//!   taken for one.
//!
//! - 32-bit ARM (Thumb-2: Windows on ARM's only code, and Linux's armhf
//!   default): `BL`, `BLX`, `B`, `CBZ`/`CBNZ`; `ADR`; literal loads
//!   (`LDR r0, [pc, #n]`), the address of the pool's word and (as code
//!   holds an absolute address there) the address it holds; and `MOVW`
//!   with `MOVT` to one register, a 32-bit address in two halves.
//!
//! - RISC-V (compressed instructions by their full forms): `JAL` and the
//!   branches; `AUIPC` (a PC-relative upper part) or `LUI` (an absolute
//!   one) completed by the `ADDI`, load, store, or `JALR` (a far call or
//!   tail call) that uses them, and the loads and stores relative to an
//!   address an `ADDI` computed so. A register's part is forgotten when an
//!   instruction writes the register.
//!
//! 32-bit x86 code holds absolute addresses, which the image's relocations
//! (not disassembly) find. x86-64 code that isn't position-independent (a
//! static executable's, linked below 2 GiB) does too, which nothing
//! relocates: a memory operand's absolute displacement (`[table]`,
//! `[rdi*4 + table]`, `[rax + table]`) and an address moved into a
//! register (`mov esi, table`). Decoding is a linear sweep that stops at the
//! first invalid instruction (data in a function's range, such as a
//! literal pool or jump table, can follow its code).

/// How code is read (its words' byte order, MIPS's image's flags).
pub use turbonop_code::Mode;
/// The instruction sets (x86, x64, ARM64, 32-bit ARM, RISC-V, LoongArch,
/// PowerPC, and MIPS code is scanned; others have no references found).
pub use turbonop_core::Arch;

/// How code refers to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Via {
    /// A direct call.
    Call,
    /// A direct branch (within a function, or a tail call).
    Jump,
    /// An address an operand accesses (data loaded or stored, an import
    /// address table entry called through).
    Address,
    /// An address an instruction computes without accessing it (x86 `lea`,
    /// ARM64 `ADR` and `ADRP` with `ADD`): a datum's or a function whose
    /// address is taken.
    AddressOf,
}

/// One reference: the instruction's address, the address it refers to,
/// and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRef {
    /// The referring instruction's address.
    pub from: u64,
    /// The address it refers to.
    pub to: u64,
    /// How.
    pub via: Via,
}

/// Appends the references of `code`, which is at `address`, to `out` (its
/// words little-endian: see [`scan_image`] for big-endian code).
pub fn scan(arch: Arch, code: &[u8], address: u64, out: &mut Vec<CodeRef>) {
    scan_image(arch, Mode::default(), code, address, None, out);
}

/// [`scan`], knowing where the image starts (`image_base`, in the same
/// address space as `address`): x86-64 code then also refers to tables by
/// their offset from a register holding the image's address, as MSVC
/// compiles them (`lea r9, [__ImageBase]`, then `[r9 + rcx*4 + table]`).
/// A register holds the image's address from a `lea` of exactly it until
/// an instruction writes the register (its first operand). Calls don't end
/// it: the sweep is in address order, not control flow, and code after a
/// call can be reached without one; a compiler reloads the register before
/// using it again after a call that changes it, and the reload is a write.
/// `mode` says how the code is read (its words' byte order; MIPS's
/// image's flags: see [`Mode`]).
pub fn scan_image(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    out: &mut Vec<CodeRef>,
) {
    scan_absolute(arch, mode, code, address, image_base, 0, out);
}

/// [`scan_image`], with the absolute addresses code builds (32-bit ARM's
/// `MOVW` and `MOVT`, and its literal pools' words) moved by `bias` to the
/// nodes' address space: a PE image's preferred base, whose addresses are
/// relative to it.
pub fn scan_absolute(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    out: &mut Vec<CodeRef>,
) {
    scan_with(
        arch,
        mode,
        code,
        address,
        image_base,
        bias,
        &Memory::NONE,
        out,
    );
}

/// What an image's words hold, for code that loads them.
#[derive(Clone, Copy)]
pub struct Memory<'a> {
    /// A GOT entry's pointer, by its address (if it is one's).
    pub got: &'a dyn Fn(u64) -> Option<u64>,
    /// A word in code's sections (a literal: PowerPC's offset to its GOT),
    /// by its address.
    pub literal: &'a dyn Fn(u64) -> Option<u64>,
}

impl Memory<'_> {
    /// Nothing known.
    pub const NONE: Memory<'static> = Memory {
        got: &|_| None,
        literal: &|_| None,
    };
}

/// [`scan_absolute`], knowing what the image's GOT entries and code's
/// literals hold (`memory`): code that loads a GOT entry has its value,
/// an address (as PIC code loads its data's addresses, and MIPS's its
/// data's 64 KiB pages'); one that loads a literal, its value (32-bit
/// PowerPC's PIC code its GOT's offset).
#[allow(clippy::too_many_arguments)]
pub fn scan_with(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
) {
    let got = memory.got;
    match arch {
        Arch::X86 => x86(code, address, turbonop_x86::Mode::Bits32, None, 0, out),
        Arch::X64 => x86(
            code,
            address,
            turbonop_x86::Mode::Bits64,
            image_base,
            bias,
            out,
        ),
        Arch::Arm64 => arm64(code, address, out),
        Arch::Arm => thumb(code, address & !1, bias, out),
        Arch::RiscV32 | Arch::RiscV64 => riscv(code, address, arch == Arch::RiscV64, out),
        Arch::LoongArch32 | Arch::LoongArch64 => {
            loongarch(code, address, arch == Arch::LoongArch64, out);
        }
        Arch::PowerPc | Arch::PowerPc64 => {
            powerpc(
                code,
                address,
                mode.big,
                arch == Arch::PowerPc64,
                memory,
                out,
            );
        }
        Arch::Mips | Arch::Mips64 => mips(code, address, mode, arch, got, out),
        // (No scanner for the others yet: no references.)
        _ => {}
    }
}

fn x86(
    code: &[u8],
    address: u64,
    mode: turbonop_x86::Mode,
    image_base: Option<u64>,
    bias: u64,
    out: &mut Vec<CodeRef>,
) {
    let mut sweep = X86Sweep::new(image_base);
    if mode == turbonop_x86::Mode::Bits64 {
        sweep = sweep.absolute(bias);
    }
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        let Ok(inst) = turbonop_x86::decode(&code[at..], mode) else {
            return;
        };
        sweep.step(&inst, pc, out);
        at += inst.len().max(1);
    }
}

/// The x86 sweep of [`scan_image`] an instruction at a time, for a caller
/// that decodes the code itself (and would otherwise decode it twice):
/// each instruction's references, given in order from the code's start
/// until one doesn't decode.
pub struct X86Sweep {
    image_base: Option<u64>,
    /// The registers holding the image's address, by number; and what
    /// they are at the targets of jumps ahead, where the sweep merges them
    /// in (a register holds it there if it does on any path seen).
    based: u32,
    /// Those that held it anywhere so far.
    ever: u32,
    ahead: Vec<(u64, u32)>,
    /// x86-64's absolute addresses are references (see the module's
    /// documentation), less this, into the nodes' address space.
    absolute: Option<u64>,
}

impl X86Sweep {
    /// A sweep of x86 code; `image_base`, x64's (see [`scan_image`]).
    pub fn new(image_base: Option<u64>) -> Self {
        Self {
            image_base,
            based: 0,
            ever: 0,
            ahead: Vec::new(),
            absolute: None,
        }
    }

    /// The sweep, with x86-64's absolute addresses (a memory operand's
    /// displacement with no base register, an address moved into a
    /// register) as references, less `bias`: non-PIE code's. (Below
    /// 64 KiB, they are taken for offsets and constants.)
    pub fn absolute(mut self, bias: u64) -> Self {
        self.absolute = Some(bias);
        self
    }

    /// The references of `inst`, at `pc`, pushed to `out`.
    pub fn step(&mut self, inst: &turbonop_x86::Instruction, pc: u64, out: &mut Vec<CodeRef>) {
        use turbonop_isa::FlowKind;
        use turbonop_x86::{Mnemonic, Operand, Register, RegisterClass};
        let flow = inst.flow(pc);
        let gpr = |r: Register| {
            matches!(
                r.class(),
                RegisterClass::Gpr8
                    | RegisterClass::Gpr8High
                    | RegisterClass::Gpr16
                    | RegisterClass::Gpr32
                    | RegisterClass::Gpr64
            )
            .then(|| r.full().index())
            .filter(|&i| i < 32)
        };
        let holds_base = |based: u32, r: Option<Register>| {
            r.and_then(gpr).is_some_and(|i| based & (1 << i) != 0)
        };
        if !self.ahead.is_empty() {
            let based = &mut self.based;
            self.ahead.retain(|&(target, regs)| {
                if target == pc {
                    *based |= regs;
                }
                target > pc
            });
        }
        if self.based != 0
            && flow.kind == FlowKind::Jump
            && let Some(target) = flow.direct_target()
            && target > pc
        {
            self.ahead.push((target, self.based));
        }
        let branch = matches!(flow.kind, FlowKind::Call | FlowKind::Jump);
        let ops = inst.operands();
        let access = if inst.mnemonic() == Mnemonic::Lea {
            Via::AddressOf
        } else {
            Via::Address
        };
        if let Some(base) = self.image_base {
            for op in ops {
                // [base + index*scale + table], or [index*scale + table]
                // with the image's address added after (`lea rax,
                // [rax*4 + table]` then `add rax, rdx`): a register holds
                // it, and no base register makes the displacement absolute.
                // A register that held it anywhere in the function counts
                // too with an offset past the image's first page (a jump
                // table's cases run in an order the sweep can't see, so a
                // write in one case doesn't end it in the next; a field's
                // offset is rarely that large).
                let Operand::Memory(m) = op else {
                    continue;
                };
                let sticky = m.displacement >= 0x1000;
                let held = |r| holds_base(self.based, r) || (sticky && holds_base(self.ever, r));
                if !m.is_rip_relative()
                    && m.displacement > 0
                    && (held(m.base)
                        || (m.scale <= 1 && held(m.index))
                        || (m.base.is_none() && m.index.is_some() && (self.based | self.ever) != 0))
                {
                    out.push(CodeRef {
                        from: pc,
                        to: base.wrapping_add(m.displacement as u64),
                        via: access,
                    });
                }
            }
            // What the instruction writes no longer holds the image's
            // address, unless it is a lea of it.
            let lea_of_base = match ops {
                [Operand::Register(r), Operand::Memory(m)]
                    if inst.mnemonic() == Mnemonic::Lea && m.is_rip_relative() =>
                {
                    (inst.next_address(pc).wrapping_add_signed(m.displacement) == base)
                        .then(|| gpr(*r))
                        .flatten()
                }
                _ => None,
            };
            if let Some(Operand::Register(r)) = ops.first()
                && let Some(i) = gpr(*r)
            {
                self.based &= !(1 << i);
            }
            if let Some(i) = lea_of_base {
                self.based |= 1 << i;
                self.ever |= 1 << i;
            }
        }
        for op in ops {
            match op {
                Operand::Relative(_) | Operand::Absolute(_) if branch => {
                    if let Some(to) = flow.direct_target() {
                        out.push(CodeRef {
                            from: pc,
                            to,
                            via: if flow.kind == FlowKind::Call {
                                Via::Call
                            } else {
                                Via::Jump
                            },
                        });
                    }
                }
                Operand::Memory(m)
                    if m.is_rip_relative() && m.segment.is_none() && m.index.is_none() =>
                {
                    let to = inst.next_address(pc).wrapping_add_signed(m.displacement);
                    if to != 0 {
                        out.push(CodeRef {
                            from: pc,
                            to,
                            via: access,
                        });
                    }
                }
                // Non-PIE code's absolute addresses, a table's indexed by
                // registers too (`[rax + table]`: not a segment's offsets,
                // `fs:[...]` being thread-local storage; nor an image's
                // offsets from a register holding its address, below its
                // base).
                Operand::Memory(m)
                    if !m.is_rip_relative()
                        && m.segment.is_none()
                        && m.displacement >= 0x1_0000
                        && self.absolute.is_some_and(|b| m.displacement as u64 >= b) =>
                {
                    if let Some(bias) = self.absolute {
                        out.push(CodeRef {
                            from: pc,
                            to: (m.displacement as u64).wrapping_sub(bias),
                            via: access,
                        });
                    }
                }
                Operand::Immediate(i)
                    if inst.mnemonic() == Mnemonic::Mov
                        && matches!(ops.first(), Some(Operand::Register(r)) if gpr(*r).is_some())
                        && i.value >= 0x1_0000 =>
                {
                    if let Some(bias) = self.absolute {
                        out.push(CodeRef {
                            from: pc,
                            to: i.value.wrapping_sub(bias),
                            via: Via::AddressOf,
                        });
                    }
                }
                _ => {}
            }
        }
    }
}

/// Sign-extends the low `bits` bits of `v`.
fn sext(v: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(v) << shift) >> shift
}

/// 32-bit ARM's Thumb-2 code (see the module's documentation); `bias`
/// is taken from the absolute addresses it builds.
fn thumb(code: &[u8], address: u64, bias: u64, out: &mut Vec<CodeRef>) {
    use turbonop_arm32::{decode_t32, format::branch_target, is_t32_wide};
    let half = |at: usize| {
        code.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let word = |at: u64| {
        let i = usize::try_from(at.checked_sub(address)?).ok()?;
        let b = code.get(i..i.checked_add(4)?)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    // Each register's low half, from a MOVW not yet overwritten; and the
    // word a literal load put in it (position-independent code adds the
    // PC to it: `ldr r4, [pc, #n]`, then `add r4, pc`).
    let mut low = [None::<u32>; 16];
    let mut loaded = [None::<u32>; 16];
    let mut at = 0usize;
    while let Some(first) = half(at) {
        let second = if is_t32_wide(first) {
            match half(at + 2) {
                Some(s) => Some(s),
                None => return,
            }
        } else {
            None
        };
        let Some(i) = decode_t32(first, second) else {
            return;
        };
        let pc = address.wrapping_add(at as u64);
        at += usize::from(i.size);
        let n = i.encoding.name();
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        if let Some(to) = branch_target(&i, pc) {
            push(
                to,
                if n.starts_with("BL_i") {
                    Via::Call
                } else {
                    Via::Jump
                },
            );
            continue;
        }
        let f = |name: &str| i.field(name).unwrap_or(0);
        // (Thumb's PC reads as the instruction's address and 4, a word's.)
        let base = pc.wrapping_add(4) & !3;
        match n {
            "LDR_l_T1" | "LDR_l_T2" => {
                let off = if n == "LDR_l_T1" {
                    i64::from(f("imm8") << 2)
                } else if i.field("U") == Some(0) {
                    -i64::from(f("imm12"))
                } else {
                    i64::from(f("imm12"))
                };
                let lit = base.wrapping_add_signed(off);
                push(lit, Via::Address);
                // (What a literal pool holds is an absolute address, as
                // often as not; one of the image's, if it's anything.)
                let rt = f("Rt") as usize & 15;
                let w = word(lit);
                if let Some(w) = w {
                    push((u64::from(w) & !1).wrapping_sub(bias), Via::AddressOf);
                }
                low[rt] = None;
                loaded[rt] = w;
                continue;
            }
            // `add rd, pc`: a position-independent address, from the
            // offset loaded into it.
            "ADD_r_T2" if f("Rm") == 15 => {
                let rd = (f("DN") << 3 | f("Rdn")) as usize & 15;
                if let Some(w) = loaded[rd].take() {
                    // (An offset either way, in a 32-bit address space.)
                    let at = pc
                        .wrapping_add(4)
                        .wrapping_add_signed(i64::from(w.cast_signed()));
                    push(at & 0xffff_ffff, Via::Address);
                }
                low[rd] = None;
                continue;
            }
            "ADR_T1" => push(base.wrapping_add(u64::from(f("imm8") << 2)), Via::AddressOf),
            "ADR_T2" | "ADR_T3" => {
                let imm = u64::from(f("i") << 11 | f("imm3") << 8 | f("imm8"));
                push(
                    if n == "ADR_T2" {
                        base.wrapping_sub(imm)
                    } else {
                        base.wrapping_add(imm)
                    },
                    Via::AddressOf,
                );
            }
            "MOV_i_T3" => {
                let imm = f("imm4") << 12 | f("i") << 11 | f("imm3") << 8 | f("imm8");
                low[f("Rd") as usize & 15] = Some(imm);
                continue;
            }
            "MOVT_T1" => {
                let rd = f("Rd") as usize & 15;
                if let Some(lo) = low[rd].take() {
                    let hi = f("imm4") << 12 | f("i") << 11 | f("imm3") << 8 | f("imm8");
                    // (A function's address has its Thumb bit set.)
                    push(
                        (u64::from(hi << 16 | lo) & !1).wrapping_sub(bias),
                        Via::AddressOf,
                    );
                }
                continue;
            }
            _ => {}
        }
        // Anything else that writes a register ends its half address,
        // and its loaded word.
        for r in ["Rd", "Rt", "Rdn"] {
            if let Some(v) = i.field(r) {
                low[v as usize & 15] = None;
                loaded[v as usize & 15] = None;
            }
        }
    }
}

fn riscv(code: &[u8], address: u64, rv64: bool, out: &mut Vec<CodeRef>) {
    use turbonop_riscv::opcodes as op;
    use turbonop_riscv::operand_names::{IMM12, IMM20, RD, RS1};
    use turbonop_riscv::{Operand, OperandName};
    let features = turbonop_riscv::Features::standard(rv64);
    // Each register's upper part (from AUIPC or LUI), and its address
    // (from an ADDI to an upper part), until it's written.
    let mut upper = [None::<u64>; 32];
    let mut addrs = [None::<u64>; 32];
    // (An address on RV32 wraps at 32 bits.)
    let wrap = |v: u64| if rv64 { v } else { v & 0xFFFF_FFFF };
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        let Ok(compact) = turbonop_riscv::decode(&code[at..], &features) else {
            return;
        };
        at += usize::from(compact.size);
        let full = turbonop_riscv::uncompress(&compact, &features);
        let i = full.as_ref().unwrap_or(&compact);
        let x = |n: OperandName| {
            i.operand(n)
                .and_then(turbonop_riscv::gpr_of)
                .map(usize::from)
        };
        let imm = |n: OperandName| i.operand(n).and_then(Operand::imm);
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        let opcode = i.opcode();
        // What the instruction leaves in its destination: an upper part,
        // an address, or neither.
        let mut set_upper = None;
        let mut set_addr = None;
        match opcode {
            op::AUIPC | op::LUI => {
                // (The upper 20 bits, sign-extended from bit 31.)
                let hi = sext(
                    u32::try_from(imm(IMM20).unwrap_or(0)).unwrap_or(0) << 12,
                    32,
                );
                let base = if opcode == op::AUIPC { pc } else { 0 };
                set_upper = Some(wrap(base.wrapping_add_signed(hi)));
            }
            op::JAL => {
                if let Some(off) = imm(IMM20) {
                    let via = if x(RD) == Some(0) {
                        Via::Jump
                    } else {
                        Via::Call
                    };
                    push(wrap(pc.wrapping_add_signed(off)), via);
                }
            }
            op::BEQ | op::BNE | op::BLT | op::BGE | op::BLTU | op::BGEU => {
                if let Some(off) = imm(IMM12) {
                    push(wrap(pc.wrapping_add_signed(off)), Via::Jump);
                }
            }
            op::JALR => {
                if let (Some(b), Some(off)) = (x(RS1).and_then(|r| upper[r]), imm(IMM12)) {
                    let via = if x(RD) == Some(0) {
                        Via::Jump
                    } else {
                        Via::Call
                    };
                    push(wrap(b.wrapping_add_signed(off)), via);
                }
            }
            op::ADDI => {
                if let (Some(b), Some(off)) = (x(RS1).and_then(|r| upper[r]), imm(IMM12)) {
                    let to = wrap(b.wrapping_add_signed(off));
                    push(to, Via::AddressOf);
                    set_addr = Some(to);
                }
            }
            op::LB
            | op::LH
            | op::LW
            | op::LD
            | op::LBU
            | op::LHU
            | op::LWU
            | op::SB
            | op::SH
            | op::SW
            | op::SD
            | op::FLH
            | op::FLW
            | op::FLD
            | op::FLQ
            | op::FSH
            | op::FSW
            | op::FSD
            | op::FSQ => {
                let base = x(RS1).and_then(|r| upper[r].or(addrs[r]));
                if let (Some(b), Some(off)) = (base, imm(IMM12)) {
                    push(wrap(b.wrapping_add_signed(off)), Via::Address);
                }
            }
            _ => {}
        }
        // The registers it writes forget what they held (but what it set).
        for (k, op) in i
            .operands()
            .iter()
            .enumerate()
            .take(usize::from(i.inst().defs))
        {
            if let Some(r) = turbonop_riscv::gpr_of(*op) {
                let r = usize::from(r);
                upper[r] = if k == 0 { set_upper } else { None };
                addrs[r] = if k == 0 { set_addr } else { None };
            }
        }
        // (x0 holds nothing.)
        upper[0] = None;
        addrs[0] = None;
    }
}

/// LoongArch's references: `b`, `bl` and the conditional branches; and
/// addresses built in a register, then used: `pcalau12i` (the 4 KiB page,
/// PC-relative), `pcaddu12i` and `pcaddu18i` (PC-relative upper parts),
/// `lu12i.w` (an absolute one), each with an `addi`, `ori`, load, store,
/// or `jirl` (`call36`) after; and `pcaddi` (an address, PC-relative).
fn loongarch(code: &[u8], address: u64, la64: bool, out: &mut Vec<CodeRef>) {
    use turbonop_loongarch::OperandName;
    use turbonop_loongarch::opcodes as op;
    use turbonop_loongarch::operand_names::{RD, RJ};
    let features = if la64 {
        turbonop_loongarch::Features::la64()
    } else {
        turbonop_loongarch::Features::la32()
    };
    // Each register's upper part, and its address (from an `addi` or
    // `ori` to an upper part, or `pcaddi`), until it's written.
    let mut upper = [None::<u64>; 32];
    let mut addrs = [None::<u64>; 32];
    // (An address on LA32 wraps at 32 bits.)
    let wrap = |v: u64| if la64 { v } else { v & 0xFFFF_FFFF };
    for (n, w) in code.as_chunks::<4>().0.iter().enumerate() {
        let pc = address.wrapping_add(n as u64 * 4);
        let Ok(i) = turbonop_loongarch::decode(w, &features) else {
            return;
        };
        let x = |name: OperandName| {
            i.operand(name)
                .and_then(turbonop_loongarch::gpr_of)
                .map(usize::from)
        };
        // (Each instruction here has one immediate.)
        let imm = i.operands().iter().find_map(|o| o.imm());
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        let opcode = i.opcode();
        let mut set_upper = None;
        let mut set_addr = None;
        match opcode {
            op::PCALAU12I | op::PCADDU12I | op::PCADDU18I | op::LU12I_W => {
                let (base, shift) = match opcode {
                    op::PCALAU12I => (pc & !0xFFF, 12),
                    op::PCADDU18I => (pc, 18),
                    op::PCADDU12I => (pc, 12),
                    _ => (0, 12),
                };
                let hi = imm.unwrap_or(0) << shift;
                set_upper = Some(wrap(base.wrapping_add_signed(hi)));
            }
            op::PCADDI => {
                let to = wrap(pc.wrapping_add_signed(imm.unwrap_or(0) << 2));
                push(to, Via::AddressOf);
                set_addr = Some(to);
            }
            op::B
            | op::BL
            | op::BEQ
            | op::BNE
            | op::BLT
            | op::BGE
            | op::BLTU
            | op::BGEU
            | op::BEQZ
            | op::BNEZ
            | op::BCEQZ
            | op::BCNEZ => {
                if let Some(to) = turbonop_loongarch::branch_target(&i, pc) {
                    let via = if opcode == op::BL {
                        Via::Call
                    } else {
                        Via::Jump
                    };
                    push(wrap(to), via);
                }
            }
            op::JIRL => {
                if let (Some(b), Some(off)) = (x(RJ).and_then(|r| upper[r]), imm) {
                    let via = if x(RD) == Some(0) {
                        Via::Jump
                    } else {
                        Via::Call
                    };
                    push(wrap(b.wrapping_add_signed(off)), via);
                }
            }
            op::ADDI_W | op::ADDI_D | op::ORI => {
                if let (Some(b), Some(off)) = (x(RJ).and_then(|r| upper[r]), imm) {
                    let to = if opcode == op::ORI {
                        b | off.cast_unsigned()
                    } else {
                        b.wrapping_add_signed(off)
                    };
                    let to = wrap(to);
                    push(to, Via::AddressOf);
                    set_addr = Some(to);
                }
            }
            op::LD_B
            | op::LD_H
            | op::LD_W
            | op::LD_D
            | op::LD_BU
            | op::LD_HU
            | op::LD_WU
            | op::ST_B
            | op::ST_H
            | op::ST_W
            | op::ST_D
            | op::LDPTR_W
            | op::LDPTR_D
            | op::STPTR_W
            | op::STPTR_D
            | op::FLD_S
            | op::FLD_D
            | op::FST_S
            | op::FST_D
            | op::VLD
            | op::VST
            | op::XVLD
            | op::XVST
            | op::PRELD => {
                let base = x(RJ).and_then(|r| upper[r].or(addrs[r]));
                if let (Some(b), Some(off)) = (base, imm) {
                    push(wrap(b.wrapping_add_signed(off)), Via::Address);
                }
            }
            _ => {}
        }
        // The registers it writes forget what they held (but what it set).
        for (k, op) in i
            .operands()
            .iter()
            .enumerate()
            .take(usize::from(i.inst().defs))
        {
            if let Some(r) = turbonop_loongarch::gpr_of(*op) {
                let r = usize::from(r);
                upper[r] = if k == 0 { set_upper } else { None };
                addrs[r] = if k == 0 { set_addr } else { None };
            }
        }
        // ($zero holds nothing.)
        upper[0] = None;
        addrs[0] = None;
    }
}

/// PowerPC's references: `b`, `bl`, `bc` and its kin (their targets,
/// relative or absolute); and addresses built in a register, then used:
/// `lis` (an absolute upper half), or `addis` to a register
/// whose value is known (an upper half above it: the TOC pointer, `r2`,
/// as an ELFv2 function's global entry computes it from `r12`, its own
/// address), each with an `addi`, `ori`, load, or store after; and the
/// prefixed instructions' PC-relative addresses (`pld 3, x@pcrel`,
/// `paddi 3, 0, x@pcrel, 1`). `r12` holds the function's address at its
/// start (the ELFv2 ABI's global entry).
#[allow(clippy::too_many_lines)]
fn powerpc(
    code: &[u8],
    address: u64,
    big: bool,
    ppc64: bool,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
) {
    use turbonop_powerpc::OperandName;
    use turbonop_powerpc::opcodes as op;
    use turbonop_powerpc::operand_names::{D, RA, RB, RS, SI};
    let features = turbonop_powerpc::Features::standard(ppc64);
    // The link register, after a call (`bcl 20, 31, .+4`: the PC).
    let mut lr = None::<u64>;
    // Where a call just past itself lands (over a literal).
    let mut resume = None::<u64>;
    // Each register's value, if known, and whether it's an upper half
    // (from `addis`), until it's written.
    let mut known = [None::<(u64, bool)>; 32];
    known[12] = Some((address, false));
    let wrap = |v: u64| if ppc64 { v } else { v & 0xFFFF_FFFF };
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        let Ok(i) = turbonop_powerpc::decode(&code[at..], big, &features) else {
            // (A literal a call steps over, `bl .+8`, as PIC code reads its
            // address: on, after it.)
            match resume.filter(|&t| t > pc) {
                Some(t) => {
                    at = usize::try_from(t - address).unwrap_or(usize::MAX);
                    continue;
                }
                None => return,
            }
        };
        at += usize::from(i.size);
        let reg = |name: OperandName| {
            i.operand(name)
                .and_then(turbonop_powerpc::gpr_of)
                .map(usize::from)
        };
        let imm = |name: OperandName| i.operand(name).and_then(turbonop_powerpc::Operand::imm);
        // (A load's or store's displacement and base.)
        let mem = turbonop_powerpc::memory(&i)
            .and_then(|(d, r)| Some((d, usize::from(turbonop_powerpc::gpr(r)?))));
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        let opcode = i.opcode();
        let mut set = None;
        let flow = turbonop_code::Flow::of(i.flow(pc, &features));
        let next_lr = (flow == turbonop_code::Flow::Call).then(|| wrap(pc + 4));
        if let Some(to) = turbonop_powerpc::branch_target(&i, pc, &features) {
            push(
                wrap(to),
                if flow == turbonop_code::Flow::Call {
                    Via::Call
                } else {
                    Via::Jump
                },
            );
        } else if matches!(
            opcode,
            op::PADDISPC
                | op::PADDIPC
                | op::PLBZPC
                | op::PLDPC
                | op::PLFDPC
                | op::PLFSPC
                | op::PLHAPC
                | op::PLHZPC
                | op::PLWAPC
                | op::PLWZPC
                | op::PLXSDPC
                | op::PLXSSPPC
                | op::PLXVPPC
                | op::PLXVPC
                | op::PSTBPC
                | op::PSTDPC
                | op::PSTFDPC
                | op::PSTFSPC
                | op::PSTHPC
                | op::PSTWPC
                | op::PSTXSDPC
                | op::PSTXSSPPC
                | op::PSTXVPPC
                | op::PSTXVPC
        ) {
            // A prefixed PC-relative instruction: `pld`, `plwz`, `pstd`,
            // `paddi`, ... (its displacement the address's offset).
            if let Some(d) = mem.map(|(d, _)| d).or_else(|| imm(SI)) {
                let to = wrap(pc.wrapping_add_signed(d));
                if matches!(opcode, op::PADDIPC | op::PADDISPC) {
                    push(to, Via::AddressOf);
                    set = Some((to, false));
                } else {
                    push(to, Via::Address);
                }
            }
        } else {
            match opcode {
                op::LIS => {
                    let hi = imm(D).unwrap_or(0) << 16;
                    set = Some((wrap(hi.cast_unsigned()), true));
                }
                op::ADDIS => {
                    // (RA r0 is read as 0: `lis`.)
                    let ra = reg(RA);
                    let hi = imm(D).unwrap_or(0) << 16;
                    let from = match ra {
                        Some(0) => Some(0),
                        Some(r) => known[r].map(|(v, _)| v),
                        None => None,
                    };
                    set = from.map(|b| (wrap(b.wrapping_add_signed(hi)), true));
                }
                op::MFLR => set = lr.map(|v| (v, false)),
                op::ADD4 => {
                    if let (Some(a), Some(b)) = (reg(RA), reg(RB))
                        && let (Some((x, _)), Some((y, _))) = (known[a], known[b])
                    {
                        set = Some((wrap(x.wrapping_add(y)), false));
                    }
                }
                op::ADDI | op::ORI => {
                    let src = if opcode == op::ORI { reg(RS) } else { reg(RA) };
                    if let (Some(r), Some(lo)) = (src, imm(D))
                        && let Some((b, upper)) = known[r]
                    {
                        let to = if opcode == op::ORI {
                            b | (lo.cast_unsigned() & 0xFFFF)
                        } else {
                            b.wrapping_add_signed(lo)
                        };
                        let to = wrap(to);
                        // (r2, the TOC pointer, and r12 at entry: the
                        // ABI's, not an object's address.)
                        if upper {
                            push(to, Via::AddressOf);
                        }
                        set = Some((to, false));
                    }
                }
                _ => {
                    // A load or store: `lwz 3, x@toc@l(4)`; or a load of a
                    // GOT entry (an address, which it takes) or of a
                    // literal (its value) from a register whose value is
                    // known.
                    let load = matches!(opcode, op::LWZ | op::LD);
                    if let Some((d, r)) = mem
                        && let Some((b, upper)) = known[r]
                    {
                        let at = wrap(b.wrapping_add_signed(d));
                        if let Some(v) = (memory.got)(at).filter(|_| load) {
                            push(v, Via::AddressOf);
                            set = Some((v, true));
                        } else if let Some(v) = (memory.literal)(at).filter(|_| load) {
                            set = Some((v, false));
                        } else if upper {
                            push(at, Via::Address);
                        }
                    }
                }
            }
        }
        // The registers it writes forget what they held (but what it set).
        for (k, op) in i
            .operands()
            .iter()
            .enumerate()
            .take(usize::from(i.inst().defs))
        {
            if let Some(r) = turbonop_powerpc::gpr_of(*op) {
                known[usize::from(r)] = if k == 0 { set } else { None };
            }
        }
        // (A call leaves r12 and the volatile registers unknown; r2 is
        // restored.)
        if flow == turbonop_code::Flow::Call {
            for r in [0, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] {
                known[r] = None;
            }
        }
        // (The link register: a call's return address; `mtlr` sets it to
        // what isn't followed.)
        if next_lr.is_some() || opcode == op::MTLR {
            lr = next_lr;
        }
        resume = turbonop_powerpc::branch_target(&i, pc, &features)
            .filter(|&t| flow == turbonop_code::Flow::Call && t > pc + 4 && t <= pc + 16);
    }
}

/// MIPS's references: its branches and jumps (`j`'s and `jal`'s region
/// taken from their delay slot's address), and addresses built in a
/// register, then used: from `lui`, through `addiu`, `daddiu`, `ori`, and
/// `dsll` (a 64-bit address takes six: `lui`, `daddiu`, `dsll`, `daddiu`,
/// `dsll`, and its use), to a load or store, a `jalr` or `jr` through it,
/// or any other use (an address computed: a pointer passed); and Release
/// 6's PC-relative ones (`auipc`, `addiupc`, `lwpc`, ...). `$gp` holds
/// the image's `$gp` (`mode`'s), its small data and GOT `$gp`-relative,
/// whatever reloads it; `$t9` holds the function's address at its start
/// (PIC code computes `$gp` from it, with `addu`). A call's delay slot
/// runs before it, with the registers as they were.
fn mips(
    code: &[u8],
    address: u64,
    mode: Mode,
    arch: Arch,
    got: &dyn Fn(u64) -> Option<u64>,
    out: &mut Vec<CodeRef>,
) {
    use turbonop_code::Flow;
    use turbonop_mips::OperandName;
    use turbonop_mips::opcodes::{self as op, micromips as mm};
    use turbonop_mips::operand_names::{BASE, IMM, IMM16, OFFSET, RS, RT, SHAMT};
    let features = turbonop_code::mips_features_in(arch, mode);
    let big = mode.big;
    let mips64 = arch == Arch::Mips64;
    let wrap = |v: u64| if mips64 { v } else { v & 0xFFFF_FFFF };
    // Each register's value, if built from a `lui` (or PC-relative); and
    // the address it holds that nothing has used yet (from where).
    let mut known = [None::<u64>; 32];
    let mut pending = [None::<(u64, u64)>; 32];
    known[25] = Some(address);
    known[28] = mode.mips_gp;
    let flush = |pending: &mut [Option<(u64, u64)>; 32], r: usize, out: &mut Vec<CodeRef>| {
        if let Some((from, to)) = pending[r].take() {
            out.push(CodeRef {
                from,
                to,
                via: Via::AddressOf,
            });
        }
    };
    // (A call's clobbers, after its delay slot.)
    let mut clobber = false;
    let mut at = 0usize;
    while at < code.len() {
        let pc = address.wrapping_add(at as u64);
        let Ok(i) = turbonop_mips::decode(&code[at..], big, &features) else {
            break;
        };
        at += turbonop_mips::size(&i);
        let reg = |name: OperandName| {
            i.operand(name)
                .and_then(turbonop_mips::gpr_of)
                .map(usize::from)
        };
        let imm = |name: OperandName| i.operand(name).and_then(turbonop_mips::Operand::imm);
        let f = i.flow(pc);
        let (flow, target) = (Flow::of(f), f.direct_target());
        // (microMIPS's as their standard forms: their operands' are the
        // same.)
        let opcode = match i.opcode() {
            mm::LUI_MM | mm::LUI_MMR6 => op::LUI,
            mm::ADDIU_MM => op::ADDIU,
            mm::ORI_MM => op::ORI,
            mm::ADDU_MM | mm::ADDU16_MM => op::ADDU,
            mm::AUIPC_MMR6 => op::AUIPC,
            mm::ALUIPC_MMR6 => op::ALUIPC,
            mm::ADDIUPC_MM | mm::ADDIUPC_MMR6 => op::ADDIUPC,
            mm::LWPC_MMR6 => op::LWPC,
            mm::LW_MM | mm::LW16_MM | mm::LWSP_MM | mm::LWGP_MM => op::LW,
            other => other,
        };
        // What it sets its destination to, and the registers whose values
        // it continues building (not a use of them).
        let mut set = None;
        let mut building = [None::<usize>; 1];
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        if let Some(to) = target {
            push(
                wrap(to),
                if flow == Flow::Call {
                    Via::Call
                } else {
                    Via::Jump
                },
            );
        } else {
            match opcode {
                op::LUI => {
                    let hi = sext(
                        u32::try_from(imm(IMM16).unwrap_or(0) & 0xFFFF).unwrap_or(0) << 16,
                        32,
                    );
                    set = Some(wrap(hi.cast_unsigned()));
                }
                op::AUIPC | op::ALUIPC => {
                    let hi = imm(IMM).unwrap_or(0) << 16;
                    let base = if opcode == op::ALUIPC {
                        pc & !0xFFFF
                    } else {
                        pc
                    };
                    set = Some(wrap(base.wrapping_add_signed(hi)));
                }
                op::ADDIUPC => {
                    // (microMIPS's from its address's word.)
                    let base = if turbonop_mips::is_micromips(&i) {
                        pc & !3
                    } else {
                        pc
                    };
                    let to = wrap(base.wrapping_add_signed(imm(IMM).unwrap_or(0)));
                    push(to, Via::AddressOf);
                }
                op::LWPC | op::LWUPC | op::LDPC => {
                    let base = if opcode == op::LDPC { pc & !7 } else { pc };
                    push(
                        wrap(base.wrapping_add_signed(imm(IMM).unwrap_or(0))),
                        Via::Address,
                    );
                }
                op::ADDIU | op::DADDIU | op::ORI => {
                    if let (Some(r), Some(lo)) = (reg(RS), imm(IMM16))
                        && let Some(b) = known[r]
                    {
                        let to = if opcode == op::ORI {
                            b | (lo.cast_unsigned() & 0xFFFF)
                        } else {
                            b.wrapping_add_signed(lo)
                        };
                        set = Some(wrap(to));
                        building[0] = Some(r);
                    }
                }
                op::ADDU | op::DADDU => {
                    if let (Some(a), Some(b)) = (reg(RS), reg(RT))
                        && let (Some(x), Some(y)) = (known[a], known[b])
                    {
                        set = Some(wrap(x.wrapping_add(y)));
                        building[0] = Some(a);
                    }
                }
                op::DSLL | op::DSLL32 => {
                    if let (Some(r), Some(sa)) = (reg(RT), imm(SHAMT))
                        && let Some(b) = known[r]
                    {
                        let sa = sa + if opcode == op::DSLL32 { 32 } else { 0 };
                        set = Some(b.checked_shl(u32::try_from(sa).unwrap_or(64)).unwrap_or(0));
                        building[0] = Some(r);
                    }
                }
                _ => {
                    // A load or store (`lw $2, %lo(x)($1)`), or a jump or call
                    // through a register whose value is known.
                    if let (Some(r), Some(off)) = (reg(BASE), imm(OFFSET))
                        && let Some(b) = known[r]
                    {
                        let at = wrap(b.wrapping_add_signed(off));
                        // (A GOT entry's load: its value, an address, as
                        // the register's.)
                        match got(at).filter(|_| matches!(opcode, op::LW | op::LD)) {
                            Some(v) => set = Some(v),
                            None => push(at, Via::Address),
                        }
                        pending[r] = None;
                        building[0] = Some(r);
                    } else if matches!(flow, Flow::Call | Flow::Jump)
                        && let Some(r) = reg(RS)
                        && let Some(to) = known[r]
                    {
                        push(
                            to,
                            if flow == Flow::Call {
                                Via::Call
                            } else {
                                Via::Jump
                            },
                        );
                        pending[r] = None;
                        building[0] = Some(r);
                    }
                }
            }
        }
        let defs = usize::from(i.inst().defs);
        // What it reads otherwise uses the addresses there.
        for op in i.operands().iter().skip(defs) {
            if let Some(r) = turbonop_mips::gpr_of(*op).map(usize::from)
                && building[0] != Some(r)
            {
                flush(&mut pending, r, out);
            }
        }
        if let Some(r) = building[0] {
            pending[r] = None;
        }
        // The registers it writes forget what they held (but what it set).
        for (k, op) in i.operands().iter().enumerate().take(defs) {
            if let Some(r) = turbonop_mips::gpr_of(*op).map(usize::from) {
                flush(&mut pending, r, out);
                known[r] = if k == 0 { set } else { None };
                // (`$gp` is the image's, however it's set: computed, or
                // reloaded after a call.)
                if r == 28 && mode.mips_gp.is_some() {
                    known[r] = mode.mips_gp;
                    continue;
                }
                if k == 0
                    && let Some(to) = set
                    && building[0].is_some()
                {
                    pending[r] = Some((pc, to));
                }
            }
        }
        known[0] = None;
        pending[0] = None;
        // (A call leaves the caller-saved registers unknown, once its delay
        // slot has run.)
        let mut forget = |known: &mut [Option<u64>; 32], pending: &mut [Option<(u64, u64)>; 32]| {
            for r in (1..16).chain([24, 25, 31]) {
                flush(pending, r, out);
                known[r] = None;
            }
        };
        if clobber {
            forget(&mut known, &mut pending);
        }
        clobber = flow == Flow::Call;
        if clobber && !turbonop_mips::has_delay_slot(&i) {
            forget(&mut known, &mut pending);
            clobber = false;
        }
    }
    for r in 0..32 {
        flush(&mut pending, r, out);
    }
}

fn arm64(code: &[u8], address: u64, out: &mut Vec<CodeRef>) {
    use turbonop_arm64::{Register, opcodes as op};
    use turbonop_isa::{Base, FlowKind, Operand};
    // Each register's page, from an ADRP not yet overwritten; and each
    // register's address, from an ADD to a page or to another address (an
    // object's fields and arrays are reached from it).
    let mut pages = [None::<u64>; 32];
    let mut addrs = [None::<u64>; 32];
    for (i, w) in code.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_le_bytes(*w);
        let pc = address.wrapping_add(i as u64 * 4);
        let Ok(inst) = turbonop_arm64::decode(word) else {
            return;
        };
        let opcode = inst.opcode();
        let rd = (word & 31) as usize;
        let rn = ((word >> 5) & 31) as usize;
        let mut push = |to: u64, via: Via| out.push(CodeRef { from: pc, to, via });
        // The address it computes, which its destination then holds.
        let mut computed = None;
        let mut page = None;
        let flow = inst.flow(pc);
        if let Some(to) = flow.direct_target() {
            let via = if flow.kind == FlowKind::Call {
                Via::Call
            } else {
                Via::Jump
            };
            push(to, via);
        } else if opcode == op::ADRP_ONLY_PCRELADDR || opcode == op::ADR_ONLY_PCRELADDR {
            let at = turbonop_isa::Operands::operands(&turbonop_arm64::Arm64, &(), &inst, pc)
                .find_map(|o| match o {
                    Operand::Address(a) => Some(a),
                    _ => None,
                });
            if opcode == op::ADRP_ONLY_PCRELADDR {
                page = at;
            } else if let Some(at) = at {
                push(at, Via::AddressOf);
            }
        } else if opcode == op::ADD_64_ADDSUB_IMM || opcode == op::MOV_ADD_64_ADDSUB_IMM {
            if let Some(base) = pages[rn].or(addrs[rn]) {
                let shift = if (word >> 22) & 1 == 1 { 12 } else { 0 };
                let to = base.wrapping_add(u64::from((word >> 10) & 0xFFF) << shift);
                push(to, Via::AddressOf);
                computed = Some(to);
            }
        } else if inst.reads_memory() || inst.writes_memory() {
            for m in inst.memory_accesses(pc) {
                match m.base {
                    // A literal.
                    Base::Pc => push(m.address().unwrap_or_default(), Via::Address),
                    Base::Register(Register::X(n)) if !m.vector_length_units => {
                        let n = usize::from(n);
                        let Some(base) = pages[n].or(addrs[n]) else {
                            continue;
                        };
                        // An array's element (indexed): the array.
                        let to = if m.index.is_some() {
                            base
                        } else {
                            base.wrapping_add_signed(m.displacement)
                        };
                        push(to, Via::Address);
                    }
                    _ => {}
                }
            }
        }
        // What the instruction may have written (its destinations, a
        // written-back base, a call's link register) no longer holds an
        // address.
        // (X0 to X30 are the set's low bits.)
        let mut written = inst.written_registers().words()[0] & ((1 << 31) - 1);
        while written != 0 {
            let n = written.trailing_zeros() as usize;
            written &= written - 1;
            pages[n] = None;
            addrs[n] = None;
        }
        if let Some(p) = page {
            pages[rd] = Some(p);
        }
        if let Some(to) = computed {
            addrs[rd] = Some(to);
        }
    }
}
