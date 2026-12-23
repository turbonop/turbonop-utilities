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
//! address moved into a register (`mov esi, table`). [`Mode`] says whether
//! it is position-independent, where such a constant is only a number
//! (`lea rsi, [r15 + 20002h]` is arithmetic). 32-bit x86 code's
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

/// The instruction sets (x86, x64, ARM64, 32-bit ARM, RISC-V, LoongArch,
/// PowerPC, and MIPS code is scanned; others have no references found).
pub use turbonop_core::Arch;
/// How code is read (its words' byte order, MIPS's image's flags).
pub use turbonop_isa_code::Mode;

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
    if crate::generic::scan(
        arch, mode, code, address, image_base, bias, memory, out, None,
    ) {
        return;
    }
    // (32-bit ARM's, until it's on `turbonop_isa`'s interface.)
    if arch == Arch::Arm {
        thumb(code, address & !1, bias, out);
    }
}

/// The 16 bits an A32 `movw` or `movt` holds (`imm4:imm12`).
fn movw(w: u32) -> u32 {
    w >> 4 & 0xF000 | w & 0xFFF
}

/// [`scan_with`], for 32-bit ARM's A32 code (that reads it as T32): `big`
/// says whether its instructions, and its literals, are big-endian.
pub fn scan_a32(code: &[u8], address: u64, bias: u64, big: (bool, bool), out: &mut Vec<CodeRef>) {
    a32(code, address, bias, big, out);
}

/// 32-bit ARM's A32 code (see [`crate::Builder::a32`]): its branches, its
/// literals, and the addresses it makes of them (`big`: whether its
/// instructions are big-endian, and its literals). `bias` is taken from the absolute ones.
pub(crate) fn a32(code: &[u8], address: u64, bias: u64, big: (bool, bool), out: &mut Vec<CodeRef>) {
    let literal = |at: u64| {
        let i = usize::try_from(at.checked_sub(address)?).ok()?;
        let b: [u8; 4] = code.get(i..i.checked_add(4)?)?.try_into().ok()?;
        Some(if big.1 {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    // Each register's low half, from a MOVW not yet completed; and the
    // constant in it, which position-independent code adds the PC to.
    let mut low = [None::<u32>; 16];
    let mut held = [None::<u32>; 16];
    // Where the code's literals start: not code.
    let mut pool = u64::MAX;
    for (i, b) in code.as_chunks::<4>().0.iter().enumerate() {
        let w = if big.0 {
            u32::from_be_bytes(*b)
        } else {
            u32::from_le_bytes(*b)
        };
        let from = address.wrapping_add(4 * i as u64);
        if from >= pool {
            break;
        }
        // (The PC reads as two instructions on.)
        let pc = from.wrapping_add(8);
        let mut push = |to: u64, via: Via| {
            out.push(CodeRef {
                from,
                to: to & 0xFFFF_FFFF,
                via,
            });
        };
        let conditional = w >> 28 != 15;
        let branch = i64::from((w << 8).cast_signed() >> 6);
        match w >> 25 & 7 {
            0b101 => {
                // B, BL; BLX, to T32 code, whose address has a halfword bit.
                let (half, via) = match (conditional, w >> 24 & 1 != 0) {
                    (false, h) => (if h { 2 } else { 0 }, Via::Call),
                    (true, true) => (0, Via::Call),
                    (true, false) => (0, Via::Jump),
                };
                push(pc.wrapping_add_signed(branch).wrapping_add(half), via);
                continue;
            }
            // (Coprocessors', and block transfers.)
            0b100 | 0b110 | 0b111 => continue,
            _ if !conditional => continue,
            _ => {}
        }
        let field = |at: u32| (w >> at & 15) as usize;
        let (rn, rd, rm) = (field(16), field(12), field(0));
        let add = w >> 23 & 1 != 0;
        let relative = |by: u32| {
            if add {
                pc.wrapping_add(u64::from(by))
            } else {
                pc.wrapping_sub(u64::from(by))
            }
        };
        let mut constant = None;
        let mut half = None;
        if w & 0x0F7F_0000 == 0x051F_0000 {
            // LDR (literal).
            let at = relative(w & 0xFFF);
            pool = pool.min(at);
            push(at, Via::Address);
            constant = literal(at);
            if let Some(v) = constant {
                push(u64::from(v & !1).wrapping_sub(bias), Via::AddressOf);
            }
        } else if w & 0x0F7F_0FF0 == 0x071F_0000 {
            // LDR rd, [pc, rm].
            if let Some(v) = held[rm] {
                push(relative(v), Via::Address);
            }
        } else if w & 0x0FE0_0FF0 == 0x0080_0000 && (rn == 15) != (rm == 15) {
            // ADD rd, pc, rm (or the other way round).
            if let Some(v) = held[if rn == 15 { rm } else { rn }] {
                push(pc.wrapping_add(u64::from(v)), Via::AddressOf);
            }
        } else if w & 0x0FEF_0000 == 0x028F_0000 || w & 0x0FEF_0000 == 0x024F_0000 {
            // ADR: ADD or SUB rd, pc, #imm.
            push(
                relative(turbonop_arm32::format::a32_expand_imm(w & 0xFFF)),
                Via::AddressOf,
            );
        } else if w & 0x0FF0_0000 == 0x0300_0000 {
            // MOVW.
            half = Some(movw(w));
        } else if w & 0x0FF0_0000 == 0x0340_0000 {
            // MOVT.
            if let Some(lo) = low[rd] {
                let v = movw(w) << 16 | lo;
                push(u64::from(v & !1).wrapping_sub(bias), Via::AddressOf);
                constant = Some(v);
            }
        }
        // (Stores, and comparisons, write no register there: forgetting
        // what it held is safe.)
        (low[rd], held[rd]) = (half, constant);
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
        at += usize::from(i.size());
        let n = i.encoding().name();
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

/// One instruction whose bits hold (part of) an address a reference is to
/// (see [`scan_parts`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Part {
    /// The instruction's address.
    pub instruction: u64,
    /// The address the reference is to.
    pub to: u64,
    /// Whether the address is from the PC or the function's own address
    /// (it depends on where the code is), not from constants alone (an
    /// absolute one's: perhaps a constant only).
    pub relative: bool,
}

/// [`scan_with`], and the instructions whose bits hold (part of) an
/// address a reference is to, into `parts` (sorted, by instruction): an
/// upper part's
/// (`adrp`, `auipc`, `lui`, `addis`), its completion's, a GOT entry's load,
/// a PC-relative instruction's. A fingerprint leaves their addresses out
/// (they depend on where the code and what it refers to are). `false`
/// (nothing found) for an instruction set the generic sweep doesn't read
/// (32-bit ARM: see [`scan_with`]).
#[allow(clippy::too_many_arguments)]
pub fn scan_parts(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    memory: &Memory<'_>,
    out: &mut Vec<CodeRef>,
    parts: &mut Vec<Part>,
) -> bool {
    crate::generic::scan(
        arch,
        mode,
        code,
        address,
        image_base,
        bias,
        memory,
        out,
        Some(parts),
    )
}
