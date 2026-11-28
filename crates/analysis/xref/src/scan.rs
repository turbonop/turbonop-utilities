//! The addresses code refers to, found by disassembling it.
//!
//! Every instruction set on `turbonop_isa`'s interface (x86, x64, ARM64,
//! RISC-V, LoongArch, PowerPC, MIPS and microMIPS) is read by one sweep
//! (`sweep`), which follows constants and addresses through registers as
//! the instructions' assignments say, and knows of each platform only its
//! ABI (`generic`: the caller-saved registers, and those known at a
//! function's start):
//!
//! - direct calls and branches, and indirect ones through a known register
//!   or a loaded pointer;
//! - memory accesses whose address is known: PC-relative (x86-64's
//!   RIP-relative operands, literal loads, Release 6's `lwpc`, PowerPC's
//!   prefixed forms), or relative to a register holding an address (a
//!   page `adrp` or `auipc` made, an upper part `lui` or `addis` made, a
//!   pointer loaded from the GOT, the TOC or `$gp`);
//! - addresses code computes (`lea`, `adr`, `adrp` with `add`, `auipc`
//!   with `addi`, `lui` with `ori`, a GOT entry's pointer), reported where
//!   they're used, not where they're only built on.
//!
//! x86-64 code also refers to tables by their offset from a register
//! holding the image's address (MSVC's: see [`scan_image`]); and code that
//! isn't position-independent (a static executable's, linked below 2 GiB),
//! to absolute addresses, which nothing relocates: a memory operand's
//! displacement (`[table]`, `[rdi*4 + table]`, `[rax + table]`) and an
//! address moved into a register (`mov esi, table`). 32-bit x86 code's
//! absolute addresses are the image's relocations' to find.
//!
//! 32-bit ARM (Thumb-2: Windows on ARM's only code, and Linux's armhf
//! default) has its own scanner until it's on the interface: `BL`, `BLX`,
//! `B`, `CBZ`/`CBNZ`; `ADR`; literal loads (`LDR r0, [pc, #n]`), the
//! address of the pool's word and (as code holds an absolute address
//! there) the address it holds; and `MOVW` with `MOVT` to one register, a
//! 32-bit address in two halves.
//!
//! Decoding is a linear sweep that stops at the first invalid instruction
//! (data in a function's range, such as a literal pool or jump table, can
//! follow its code).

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
    if crate::generic::scan(arch, mode, code, address, image_base, bias, memory, out) {
        return;
    }
    // (32-bit ARM's, until it's on `turbonop_isa`'s interface.)
    if arch == Arch::Arm {
        thumb(code, address & !1, bias, out);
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
