//! The addresses code refers to, found by disassembling it.
//!
//! Every instruction set on `turbonop_isa`'s interface (x86, x64, ARM64,
//! 32-bit ARM, RISC-V, LoongArch, PowerPC, MIPS and microMIPS) is read by one sweep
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
//! 32-bit ARM code is T32 (Thumb: Windows on ARM's only code, and Linux's
//! armhf default) where its address is odd, as symbols say, else A32. Its
//! literals (`ldr r0, [pc, #n]`) and constants made of two halves (`movw`
//! with `movt`) are absolute addresses, or distances from the PC, which
//! code adds to them: each is reported as what it is used for, and
//! absolute if nothing says otherwise.
//!
//! Decoding is a linear sweep that goes over the data the code itself says
//! is there (32-bit ARM's literals and jump tables), and stops at the
//! first instruction that doesn't decode (other data in a function's
//! range, such as a jump table, can follow its code).

use crate::sweep::Wanted;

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

/// Appends the references of `code`, which is at `address` (32-bit ARM's T32
/// code: that address with its low bit set), to `out` (its words
/// little-endian: see [`scan_image`] for big-endian code).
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
/// PowerPC's PIC code its GOT's offset). How far the code was read: to its
/// end, or to the first that doesn't decode (`address`, if nothing reads
/// `arch`'s).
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
) -> u64 {
    crate::generic::scan(
        arch,
        mode,
        code,
        address,
        image_base,
        bias,
        memory,
        out,
        Wanted::default(),
    )
    .unwrap_or(address)
}

/// An address that code has, and whether it stores it (see [`scan_held`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Held {
    /// The address.
    pub address: u64,
    /// Whether the code stores it in memory: else an instruction names it.
    pub stored: bool,
}

/// The addresses that `code` has, into `held` (read as [`scan_with`] does):
/// those that an instruction names (or completes the upper part of), but not
/// those computed from another address, which may be of something else (the
/// code is read in the order of its addresses, not in the order it runs); and
/// those a register holds when it is stored in memory, as a C++ constructor
/// stores its class's virtual function table's in the object. Constants too,
/// less `bias`, that may be only numbers (x86's `mov [ecx], table`, and
/// 32-bit ARM's).
#[allow(clippy::too_many_arguments)]
pub fn scan_held(
    arch: Arch,
    mode: Mode,
    code: &[u8],
    address: u64,
    image_base: Option<u64>,
    bias: u64,
    memory: &Memory<'_>,
    held: &mut Vec<Held>,
) {
    let wanted = Wanted {
        held: Some(held),
        ..Wanted::default()
    };
    let mut out = Vec::new();
    crate::generic::scan(
        arch, mode, code, address, image_base, bias, memory, &mut out, wanted,
    );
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
/// (nothing found) for an instruction set the generic sweep doesn't read.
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
        Wanted {
            parts: Some(parts),
            ..Wanted::default()
        },
    )
    .is_some()
}
