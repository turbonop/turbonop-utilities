//! Instruction decoding driven by tables generated from LLVM's TableGen
//! records (`llvm-tblgen --dump-json` of a target): each instruction's
//! fixed bits, the features it needs, its operands' fields and how they
//! decode, its syntax; the aliases LLVM prints instructions as; and, for
//! targets with compressed instructions, their full forms. A target's
//! crate (`turbonop-riscv`, `turbonop-loongarch`,
//! `turbonop-powerpc`) holds its generated
//! [`Target`], how its features are named, and how its operands print.
//!
//! [`decode`] finds an encoding's instruction as LLVM's disassembler does:
//! the candidates its key bits select, in their decoder tables' order and
//! the most specific first, the first whose fixed bits match, whose
//! features are on, and whose operands decode. [`write()`] writes an
//! instruction's syntax, or an alias's that applies, each operand as the
//! target says. Neither panics.
//!
//! [`encode`] encodes by the same tables: each operand's kind inverted,
//! placed in its fields, the word checked to decode back as the same
//! instruction; machine instructions (operands and references), fixups
//! and patching, for each target's crate's [`turbonop_isa::Encode`].

#![no_std]

#[cfg(test)]
use turbonop_global_alloc as _;

extern crate alloc;

pub mod encode;
pub mod isa;

use alloc::string::String;

/// A subtarget feature (an extension, `64bit`, ...): its name, as LLVM's
/// `-mattr` names it, and the features it implies (by index).
#[derive(Debug)]
pub struct Feature {
    pub name: &'static str,
    pub implies: &'static [u16],
}

/// How a condition combines its features.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CondKind {
    All,
    Any,
    None,
}

/// A condition on the features (an assembler predicate): all, any, or none
/// of `features`, and none of `not`.
#[derive(Debug)]
pub struct Cond {
    pub kind: CondKind,
    pub features: &'static [u16],
    pub not: &'static [u16],
}

/// A register: its file (the target's numbering of them) and number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Reg {
    pub file: u8,
    pub n: u8,
}

impl Reg {
    /// No register (an optional operand left out: an unmasked vector
    /// operation's mask).
    pub const NONE: Reg = Reg {
        file: u8::MAX,
        n: 0,
    };

    /// Register `n` of `file`.
    pub const fn new(file: u8, n: u8) -> Reg {
        Reg { file, n }
    }

    /// Whether it is no register.
    pub fn is_none(self) -> bool {
        self.file == u8::MAX
    }
}

/// A register class: its file, which of its registers it has (bit n:
/// register n, for those below 64), and its registers in its order (the
/// order LLVM's decoders index some classes by).
#[derive(Debug)]
pub struct Class {
    pub name: &'static str,
    pub file: u8,
    pub members: u64,
    pub order: &'static [u8],
}

/// How an operand's field decodes (as LLVM's decoder methods do; each
/// target's extractor names its methods so).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decode {
    /// A register: the field plus the base.
    RegSimple(u32),
    /// A register encoded in no field: this one.
    RegSingle(u32),
    /// A register group: the field, a multiple of the group's size.
    RegGroup(u32),
    /// A register pair: the field plus the base, even.
    RegPair(u32),
    /// RISC-V's Zcmp s0-s7: 0 and 1 are x8 and x9, 2 to 7 x18 to x23.
    RegS07(u32),
    /// The register the field is, but 0: this one (PowerPC's `ZERO`, r0
    /// read as 0, in RA's classes that say so).
    RegOrZero(u32),
    /// RISC-V's vector mask operand: 0 is v0 (masked), 1 none (unmasked).
    VMask(u32),
    /// RISC-V's `cm.mvsa01` second register: as `RegS07`, unlike the
    /// first.
    Mvsa01(u32),
    /// An immediate encoded in no field: this value.
    Fixed(i64),
    /// The field as it is.
    Raw {
        bits: u32,
        arg: i64,
    },
    /// An unsigned field, at least `arg`.
    UImm {
        bits: u32,
        arg: i64,
    },
    /// An unsigned field plus `arg`.
    UImmAdd {
        bits: u32,
        arg: i64,
    },
    /// A signed field of `bits` bits.
    SImm {
        bits: u32,
        arg: i64,
    },
    SImmNonZero {
        bits: u32,
        arg: i64,
    },
    UImmNonZero {
        bits: u32,
        arg: i64,
    },
    /// A signed value of `bits` bits whose low `arg` bits are zero (and
    /// aren't encoded).
    SImmLsl {
        bits: u32,
        arg: i64,
    },
    /// A shift amount: less than 32 without `64bit`.
    Log2XLen {
        bits: u32,
        arg: i64,
    },
    Log2XLenNonZero {
        bits: u32,
        arg: i64,
    },
    /// The field plus one, at least `arg`.
    UImmPlus1 {
        bits: u32,
        arg: i64,
    },
    /// RISC-V's `c.lui`: nonzero, sign-extended from 6 bits to 20.
    CLui {
        bits: u32,
        arg: i64,
    },
    /// RISC-V's rounding mode: not 5 or 6.
    Frm {
        bits: u32,
        arg: i64,
    },
    /// RISC-V's Zcmp register list: 4 (`{ra}`) and up.
    Rlist {
        bits: u32,
        arg: i64,
    },
    /// A field that must be 0 (PowerPC's `immZero`).
    Zero {
        bits: u32,
        arg: i64,
    },
    /// PowerPC's hash store and check displacement: -8 to -512, by 8.
    RiHash {
        bits: u32,
        arg: i64,
    },
    /// PowerPC's one-hot condition register field (`mtocrf`'s): 0x80 is
    /// cr0, 0x01 cr7; the argument is the fields' register file.
    CrBitM(u32),
    /// A register pair by its even field: register field / 2, plus the
    /// base (PowerPC's VSX pairs).
    RegHalf(u32),
    /// The class's register the field indexes, in the class's order
    /// (MIPS's `getReg(Decoder, ClassID, RegNo)`); below this many, if it
    /// isn't 0 (MIPS's MSA control registers: 8 of the class's 32).
    RegIndex(u32),
    /// The register the field must be (MIPS's hardware register 29).
    RegOnly(u32),
    /// MIPS's coprocessor 0 register: a register and its select (`reg <<
    /// 5 | sel`, the select under 8), the class's `sel * 32 + reg`th.
    RegSelect(u32),
    /// An unsigned field shifted left `arg` bits.
    UImmLsl {
        bits: u32,
        arg: i64,
    },
    /// A branch's offset from the instruction: a signed value of `bits`
    /// bits whose low `arg` bits are zero (and aren't encoded), plus 4
    /// (MIPS's: from its delay slot).
    BranchPlus4 {
        bits: u32,
        arg: i64,
    },
    /// MIPS's `ins` size: the field (its last bit) less operand `arg`
    /// (its first), plus 1.
    InsSize {
        bits: u32,
        arg: i64,
    },
    /// The field, `arg` if it is 0 (microMIPS's 16-bit shifts: 0 is 8).
    ZeroIs {
        bits: u32,
        arg: i64,
    },
    /// The field, -1 if all its `bits` are set (microMIPS's `li16`, and
    /// `lbu16`'s offset).
    MaxIsMinus1 {
        bits: u32,
        arg: i64,
    },
    /// microMIPS's `andi16` immediate: one of 16 masks, by the field.
    Andi16 {
        bits: u32,
        arg: i64,
    },
    /// microMIPS's `addiur2` immediate: 1 (0), -1 (7), else the field
    /// times 4.
    Addiur2 {
        bits: u32,
        arg: i64,
    },
    /// microMIPS's `addiusp` immediate: a signed 9-bit field times 4,
    /// whose four values nearest 0 (which other instructions encode) are
    /// instead 256, 257, -258, and -257.
    Simm9Sp {
        bits: u32,
        arg: i64,
    },
    /// microMIPS's register lists (for `lwm`, `swm`): `arg` 0 the 32-bit
    /// instructions' (a count of $16 on, to $fp as the ninth, under 10
    /// and not 0; bit 4 $ra), 1 the 16-bit ones' (one to four of $16 on,
    /// and $ra). Decoded alike: the count of registers from $16, and bit 4
    /// for $ra.
    MipsRegList {
        bits: u32,
        arg: i64,
    },
    /// microMIPS's `movep` destinations: of the field's pair of
    /// registers, the first (`arg` 0) or the second (1).
    MoveP {
        bits: u32,
        arg: i64,
    },
}

/// microMIPS's `andi16` masks, by their encoding (LLVM's DecodeANDI16Imm).
const ANDI16: [i64; 16] = [
    128, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 255, 32768, 65535,
];

/// microMIPS's `movep` register pairs, by their encoding (LLVM's
/// DecodeMovePRegPair).
const MOVEP: [(u64, u64); 8] = [
    (5, 6),
    (5, 7),
    (6, 7),
    (4, 21),
    (4, 22),
    (4, 5),
    (4, 6),
    (4, 7),
];

/// How an operand prints (as LLVM's printer methods do; the target's
/// crate prints each).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Print {
    Operand,
    Branch,
    Csr,
    Fence,
    Frm,
    FrmLegacy,
    FpImm,
    ZeroOffsetMem,
    VTypeI,
    RegList,
    StackAdj,
    NegStackAdj,
    VMask,
    VScale,
    RegReg,
    /// LoongArch's atomic memory operand (`$rj`, printed bare).
    AtomicMem,
    /// A displacement and its base register (PowerPC's `8(1)`): this
    /// operand and the next.
    MemRegImm,
    /// A base and an index register (PowerPC's `0, 5`): this operand and
    /// the next.
    MemRegReg,
    /// An absolute branch target.
    AbsBranch,
    /// PowerPC's one-hot condition register field.
    CrBitM,
    /// An unsigned immediate of `bits` bits above `offset`, as MIPS's
    /// printer writes it (`printUImm<Bits, Offset>`).
    UImm {
        bits: u32,
        offset: u32,
    },
    /// MIPS's memory operand: the next operand (an offset), then this
    /// one (its base) in parentheses.
    Mem,
    /// MIPS's coprocessor 0 register: its number, then its select.
    Cop0,
    /// MIPS's floating point condition (`f`, `un`, `eq`, ...).
    Fcc,
    /// The instruction's operand this far from its last.
    FromEnd(u32),
}

/// An operand kind: its class (registers), and how it decodes and prints.
#[derive(Debug)]
pub struct Kind {
    pub name: &'static str,
    pub class: Option<u16>,
    pub decode: Decode,
    pub print: Print,
    /// Whether it's a branch's target (its value an offset from the
    /// instruction, or an address).
    pub target: bool,
}

pub use turbonop_isa::BinaryOperator;

/// One of an instruction's assignments (what it computes), as its tables
/// say: its destination, and its value and terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignmentSpec {
    pub destination: Place,
    pub value: ValueSpec,
    pub a: TermSpec,
    pub b: TermSpec,
    /// The bits the value's computed in, sign-extended (0: the
    /// destination's).
    pub sign_extended_from: u8,
}

/// An assignment's destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The instruction's operand (a register).
    Operand(u8),
    /// A register no operand names (PowerPC's link register).
    Register(Reg),
    /// Its memory operand (a store).
    Memory,
    /// The program counter (an indirect jump's target).
    Pc,
}

/// What an assignment's value is made of: its first term, a load, or a
/// binary operator of its terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueSpec {
    /// Its first term.
    Term,
    /// What memory holds at its memory operand.
    Load,
    /// A binary operator of its terms.
    Binary(BinaryOperator),
}

/// One of an assignment's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermSpec {
    None,
    /// The instruction's operand: a register's value, or a constant
    /// shifted this far, then this added (MIPS's `dsll32`'s 32).
    Operand {
        index: u8,
        shift: u8,
        add: u8,
    },
    /// A register no operand names.
    Register(Reg),
    /// Its PC-relative address.
    PcRelative,
    /// Its memory operand (a load's).
    Memory,
    /// The address this far past the instruction's (a return address).
    Next(u8),
}

/// An instruction's operand that it computes an address from: the
/// address is `(pc & !(2^align - 1)) + (value << shift)`, the shifted
/// value first sign-extended from 32 bits if `sign_extend_32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PcRelative {
    /// Its index among the instruction's operands.
    pub operand: u8,
    /// How far its value is shifted (RISC-V's `auipc`'s 12).
    pub shift: u8,
    /// How many low bits of the instruction's address are cleared first
    /// (LoongArch's `pcalau12i`'s 12).
    pub align: u8,
    /// Whether the shifted value is 32 bits, sign-extended (`auipc`'s, on
    /// RV64).
    pub sign_extend_32: bool,
}

impl PcRelative {
    /// The address it computes from `value` at `address`.
    #[must_use]
    pub fn address(self, address: u64, value: i64) -> u64 {
        let mut offset = value.wrapping_shl(u32::from(self.shift));
        if self.sign_extend_32 {
            #[allow(clippy::cast_possible_truncation)] // (Its low 32 bits.)
            let low = offset as i32;
            offset = i64::from(low);
        }
        let base = address & !((1u64 << self.align) - 1);
        base.wrapping_add_signed(offset)
    }
}

impl Op {
    /// How many of the encoding's bits hold it (its fields' lengths; 0
    /// if the encoding fixes it).
    #[must_use]
    pub fn encoded_bits(&self) -> u8 {
        self.fields.iter().map(|f| f.2).sum()
    }
}

/// An instruction's operand: its name (as its syntax names it), its kind,
/// the fields it's encoded in (instruction bit, field bit, length), its
/// value if the encoding fixes it, and the operand it's tied to (whose
/// fields it's decoded from) if it has none of its own.
#[derive(Debug)]
pub struct Op {
    pub name: &'static str,
    /// Its name's number among the target's operand names (what callers
    /// ask for an operand by: a number, not the text).
    pub id: u8,
    pub kind: u16,
    pub fields: &'static [(u8, u8, u8)],
    pub constant: Option<u32>,
    pub tied: Option<u8>,
}

/// LLVM's flags of an instruction ([`Inst::flags`]), as its records set
/// them: at the machine-code level, which some targets leave out (RISC-V's
/// `jal` is neither a call nor a branch to LLVM; its link register says).
pub mod flag {
    /// A branch (conditional or not; not a call or return).
    pub const BRANCH: u16 = 1 << 0;
    /// A call.
    pub const CALL: u16 = 1 << 1;
    /// A return.
    pub const RETURN: u16 = 1 << 2;
    /// An indirect branch.
    pub const INDIRECT: u16 = 1 << 3;
    /// Control never goes on to the next instruction.
    pub const BARRIER: u16 = 1 << 4;
    /// It ends a basic block.
    pub const TERMINATOR: u16 = 1 << 5;
    /// A trap.
    pub const TRAP: u16 = 1 << 6;
    /// It may read memory.
    pub const LOAD: u16 = 1 << 7;
    /// It may write memory.
    pub const STORE: u16 = 1 << 8;
    /// It has effects beyond its operands (system state).
    pub const SIDE_EFFECTS: u16 = 1 << 9;
    /// It may raise a floating-point exception.
    pub const FP_EXCEPTION: u16 = 1 << 10;
}

/// An instruction's attributes its target decides as its tables are made
/// ([`Inst::attributes`]).
pub mod attribute {
    /// An atomic memory access.
    pub const ATOMIC: u8 = 1 << 0;
    /// It may order memory accesses.
    pub const ORDERED: u8 = 1 << 1;
    /// It runs only at a privileged level.
    pub const PRIVILEGED: u8 = 1 << 2;
    /// It may raise a floating-point exception (where LLVM's flag doesn't
    /// say so: LoongArch's).
    pub const FP_EXCEPTION: u8 = 1 << 3;
    /// A branch-likely: its delay slot runs only if it's taken (MIPS's
    /// `beql`).
    pub const LIKELY: u8 = 1 << 4;
}

impl Inst {
    /// Whether it may raise a floating-point exception: LLVM's flag, or
    /// its target's attribute.
    #[inline]
    pub fn may_raise_fp_exception(&self) -> bool {
        self.flags & flag::FP_EXCEPTION != 0 || self.attributes & attribute::FP_EXCEPTION != 0
    }
}

/// An instruction: its LLVM name ([`Inst::name`]), size in bytes, decoder
/// table, fixed bits, the features it needs (an index into the
/// predicates), how many operands it writes, its [`flag`]s, the registers
/// it writes and reads implicitly, its memory operand, its syntax
/// ([`Inst::asm`]), and its operands. (Made by [`inst!`].)
#[derive(Debug)]
pub struct Inst {
    /// Its name, then its syntax, in one string (one reference, not two:
    /// a target has thousands).
    #[doc(hidden)]
    pub text: &'static str,
    #[doc(hidden)]
    pub name_len: u8,
    pub size: u8,
    pub space: u8,
    pub defs: u8,
    pub pred: u16,
    pub mask: u64,
    pub value: u64,
    /// Its [`flag`]s.
    pub flags: u16,
    /// Its [`attribute`]s (its target's, by its name).
    pub attributes: u8,
    /// Its group (its target's, by its name: what the target's crate
    /// matches on), 1 on; 0 none.
    pub group: u8,
    /// The registers it writes, and reads, that no operand names.
    pub implicit_defs: &'static [Reg],
    pub implicit_uses: &'static [Reg],
    /// Its memory operand, if it accesses memory through one: its base's
    /// index among the operands, its offset's (255: none), and how many
    /// bytes it accesses (0: not known).
    pub memory: Option<(u8, u8, u8)>,
    /// Its operand it computes an address from, if any (not a branch's
    /// target: the flow's).
    pub pc_relative: Option<PcRelative>,
    /// What it computes, where its tables say.
    pub assignments: &'static [AssignmentSpec],
    pub ops: &'static [Op],
}

impl Inst {
    /// Its LLVM name (`ADDI`, `C_ADDI`, `ADD_W`).
    pub fn name(&self) -> &'static str {
        self.text.get(..usize::from(self.name_len)).unwrap_or("")
    }

    /// Its syntax: operands as `$name`, `${name}`, or `${name:modifier}`.
    pub fn asm(&self) -> &'static str {
        self.text.get(usize::from(self.name_len)..).unwrap_or("")
    }
}

/// An [`Inst`], its fields named as its generated tables write them.
#[macro_export]
macro_rules! inst {
    {
        name: $name:literal,
        size: $size:expr,
        space: $space:expr,
        mask: $mask:expr,
        value: $value:expr,
        pred: $pred:expr,
        defs: $defs:expr,
        flags: $flags:expr,
        attributes: $attributes:expr,
        group: $group:expr,
        implicit_defs: $implicit_defs:expr,
        implicit_uses: $implicit_uses:expr,
        memory: $memory:expr,
        pc_relative: $pc_relative:expr,
        assignments: $assignments:expr,
        asm: $asm:literal,
        ops: $ops:expr $(,)?
    } => {
        $crate::Inst {
            text: concat!($name, $asm),
            name_len: {
                assert!($name.len() <= 255, "an instruction's name is too long");
                $name.len() as u8
            },
            size: $size,
            space: $space,
            defs: $defs,
            pred: $pred,
            mask: $mask,
            value: $value,
            flags: $flags,
            attributes: $attributes,
            group: $group,
            implicit_defs: $implicit_defs,
            implicit_uses: $implicit_uses,
            memory: $memory,
            pc_relative: $pc_relative,
            assignments: $assignments,
            ops: $ops,
        }
    };
}

/// What an immediate may be: signed or not, of `bits` bits, with its low
/// `zeros` bits zero, and nonzero or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImmRange {
    pub signed: bool,
    pub bits: u32,
    pub zeros: u32,
    pub nonzero: bool,
}

/// A condition on an instruction's operands (by index).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// Two operands are the same register.
    Tied(u8, u8),
    /// An operand's register is in a class.
    Class(u8, u16),
    /// An operand is this register.
    Reg(u8, Reg),
    /// An operand is this immediate.
    Imm(u8, i64),
    /// An operand is an immediate in this range.
    ImmFits(u8, ImmRange),
}

/// An alias's operand: the instruction operand it prints, and how, if
/// not as the instruction would.
#[derive(Clone, Copy, Debug)]
pub struct Ref {
    pub op: u8,
    pub print: Option<Print>,
}

/// An alias LLVM prints an instruction as, when its operands pass its
/// checks: its syntax (operands as `$0`, `$1`, ... of `refs`).
#[derive(Debug)]
pub struct Alias {
    pub inst: u16,
    pub pred: u16,
    pub asm: &'static str,
    pub checks: &'static [Check],
    pub refs: &'static [Ref],
}

/// An operand of a full instruction built from a compressed one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    From(u8),
    Reg(Reg),
    Imm(i64),
}

/// A compressed instruction's full form: when its operands pass the
/// checks, the full instruction, its operands built so.
#[derive(Debug)]
pub struct Uncompress {
    pub from: u16,
    pub to: u16,
    pub pred: u16,
    pub checks: &'static [Check],
    pub build: &'static [Build],
}

/// A target's tables.
#[derive(Debug)]
pub struct Target {
    pub features: &'static [Feature],
    pub predicates: &'static [&'static [Cond]],
    pub classes: &'static [Class],
    pub kinds: &'static [Kind],
    pub instructions: &'static [Inst],
    pub aliases: &'static [Alias],
    pub uncompress: &'static [Uncompress],
    /// The instructions each value of a 16-bit encoding's key bits can be,
    /// in the order they're tried: value `k`'s are
    /// `buckets16[starts16[k]..starts16[k + 1]]`. And the key's bits.
    pub buckets16: &'static [u16],
    pub starts16: &'static [u16],
    pub key16: &'static [u8],
    /// The same of 32-bit encodings.
    pub buckets32: &'static [u16],
    pub starts32: &'static [u16],
    pub key32: &'static [u8],
    /// The same of 64-bit encodings (PowerPC's prefixed instructions: the
    /// prefix the high word).
    pub buckets64: &'static [u16],
    pub starts64: &'static [u16],
    pub key64: &'static [u8],
    /// Each decoder table's features (an index into the predicates): its
    /// instructions decode only with them on (MIPS's tables, each tried
    /// with some features).
    pub spaces: &'static [u16],
    /// The names of the registers no file has (its system file's, by
    /// number: RISC-V's FFLAGS).
    pub system_registers: &'static [&'static str],
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = 8;

const FEATURE_WORDS: usize = 16;

/// A set of a target's features.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features {
    bits: [u64; FEATURE_WORDS],
}

impl Features {
    /// None.
    pub fn none() -> Self {
        Self {
            bits: [0; FEATURE_WORDS],
        }
    }

    /// The features named (as LLVM names them), and what they imply.
    /// Names the target doesn't know are left out.
    pub fn of(t: &Target, names: &[&str]) -> Self {
        let mut f = Self::none();
        for n in names {
            f.add_named(t, n);
        }
        f
    }

    /// Adds a feature by its name, and what it implies.
    pub fn add_named(&mut self, t: &Target, name: &str) {
        if let Some(i) = t.features.iter().position(|x| x.name == name) {
            self.add(t, i);
        }
    }

    /// Adds these features.
    pub fn extend(&mut self, other: &Features) {
        for (a, b) in self.bits.iter_mut().zip(&other.bits) {
            *a |= b;
        }
    }

    fn add(&mut self, t: &Target, i: usize) {
        if i >= FEATURE_WORDS * 64 || self.has(i) {
            return;
        }
        self.bits[i / 64] |= 1 << (i % 64);
        if let Some(f) = t.features.get(i) {
            for &j in f.implies {
                self.add(t, usize::from(j));
            }
        }
    }

    /// Whether feature `i` (by index) is on.
    pub fn has(&self, i: usize) -> bool {
        i < FEATURE_WORDS * 64 && self.bits[i / 64] >> (i % 64) & 1 != 0
    }

    /// Whether a feature (by name) is on.
    pub fn contains(&self, t: &Target, name: &str) -> bool {
        t.features
            .iter()
            .position(|x| x.name == name)
            .is_some_and(|i| self.has(i))
    }

    /// Whether predicate `p` holds.
    pub fn satisfies(&self, t: &Target, p: u16) -> bool {
        let Some(conds) = t.predicates.get(usize::from(p)) else {
            return false;
        };
        conds.iter().all(|c| {
            let on = |f: &u16| self.has(usize::from(*f));
            let base = match c.kind {
                CondKind::All => c.features.iter().all(on),
                CondKind::Any => c.features.iter().any(on),
                CondKind::None => !c.features.iter().any(on),
            };
            base && !c.not.iter().any(on)
        })
    }
}

/// An operand of a decoded instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    Reg(Reg),
    Imm(i64),
}

impl Operand {
    /// Its register, if it's one.
    pub fn reg(self) -> Option<Reg> {
        match self {
            Operand::Reg(r) => Some(r),
            Operand::Imm(_) => None,
        }
    }

    /// Its immediate, if it's one.
    pub fn imm(self) -> Option<i64> {
        match self {
            Operand::Imm(v) => Some(v),
            Operand::Reg(_) => None,
        }
    }
}

/// A decoded instruction: which one, its size in bytes, its encoding, and
/// its operands (in LLVM's order: what it writes, then what it reads).
#[derive(Clone, Copy, Debug)]
pub struct Instruction {
    target: &'static Target,
    index: u16,
    pub size: u8,
    /// Its encoding (its `size` bytes' worth, the first byte the least
    /// significant: as the target's byte order reads it).
    pub word: u64,
    ops: [Operand; MAX_OPERANDS],
    count: u8,
}

impl Instruction {
    /// An instruction of `t` with no operands yet (for [`redecode_into`]).
    #[inline]
    #[must_use]
    pub fn empty(t: &'static Target) -> Instruction {
        Instruction {
            target: t,
            index: 0,
            size: 0,
            word: 0,
            ops: [Operand::Imm(0); MAX_OPERANDS],
            count: 0,
        }
    }
}

impl PartialEq for Instruction {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.target, other.target)
            && self.index == other.index
            && self.size == other.size
            && self.operands() == other.operands()
    }
}

impl Eq for Instruction {}

impl Instruction {
    /// The address it computes from its own (it at `address`), if it's
    /// PC-relative (RISC-V's `auipc`; not a branch: its target is its
    /// flow's), and its operand's index.
    #[inline]
    pub fn pc_relative(&self, address: u64) -> Option<(usize, u64)> {
        let pc = self.inst().pc_relative?;
        let k = usize::from(pc.operand);
        match self.operands().get(k)? {
            Operand::Imm(v) => Some((k, pc.address(address, *v))),
            Operand::Reg(_) => None,
        }
    }

    /// Its description.
    #[inline]
    pub fn inst(&self) -> &'static Inst {
        &self.target.instructions[usize::from(self.index)]
    }

    /// Its index among its target's instructions.
    #[inline]
    pub fn index(&self) -> u16 {
        self.index
    }

    /// Its target.
    #[inline]
    pub fn target(&self) -> &'static Target {
        self.target
    }

    /// Its LLVM name (`ADDI`, `C_ADDI`, `ADD_W`).
    pub fn name(&self) -> &'static str {
        self.inst().name()
    }

    /// Its mnemonic as LLVM's syntax writes it (not an alias's).
    pub fn mnemonic(&self) -> &'static str {
        let asm = self.inst().asm();
        asm.split(['\t', ' ']).next().unwrap_or(asm)
    }

    /// Its operands.
    #[inline]
    pub fn operands(&self) -> &[Operand] {
        &self.ops[..usize::from(self.count)]
    }

    /// Its operand whose name is number `id` among its target's operand
    /// names (a target's `operand_names` constants).
    #[inline]
    pub fn operand(&self, id: u8) -> Option<Operand> {
        let i = self.inst().ops.iter().position(|o| o.id == id)?;
        self.operands().get(i).copied()
    }
}

/// The instruction `w` (of `size` bytes, 2, 4, or 8) is, with `features`
/// on, if any; `rv64` says whether shift amounts may be 6 bits, `rve`
/// whether integer registers are 16.
pub fn decode(
    t: &'static Target,
    w: u64,
    size: u8,
    features: &Features,
    rv64: bool,
    rve: bool,
) -> Option<Instruction> {
    decode_from(t, w, size, features, 0, rv64, rve)
}

/// [`decode`], trying only the decoder tables from `first` on: where a
/// target's own decoding of an instruction fails, as LLVM goes on to its
/// next table (MIPS's R6 branch groups).
pub fn decode_from(
    t: &'static Target,
    w: u64,
    size: u8,
    features: &Features,
    first: u8,
    rv64: bool,
    rve: bool,
) -> Option<Instruction> {
    let (key_bits, buckets, starts) = match size {
        2 => (t.key16, t.buckets16, t.starts16),
        8 => (t.key64, t.buckets64, t.starts64),
        _ => (t.key32, t.buckets32, t.starts32),
    };
    let mut key = 0usize;
    for (j, &b) in key_bits.iter().enumerate() {
        key |= (((w >> b) & 1) as usize) << j;
    }
    let start = usize::from(*starts.get(key)?);
    let end = usize::from(*starts.get(key + 1)?);
    for &c in buckets.get(start..end)? {
        let inst = &t.instructions[usize::from(c)];
        if inst.size != size
            || inst.space < first
            || w & inst.mask != inst.value
            || !features.satisfies(t, inst.pred)
        {
            continue;
        }
        if let Some(&space) = t.spaces.get(usize::from(inst.space))
            && !features.satisfies(t, space)
        {
            continue;
        }
        if let Some(i) = decode_operands(t, c, inst, w, rv64, rve) {
            return Some(i);
        }
    }
    None
}

/// [`decode`]'s instruction, by its index: the operands checked, not kept
/// (what an encoded instruction that keeps only its bytes needs).
#[inline]
pub fn decode_index(
    t: &'static Target,
    w: u64,
    size: u8,
    features: &Features,
    rv64: bool,
    rve: bool,
) -> Option<u16> {
    decode_index_from(t, w, size, features, 0, rv64, rve)
}

/// [`decode_from`]'s instruction, by its index (as [`decode_index`]).
pub fn decode_index_from(
    t: &'static Target,
    w: u64,
    size: u8,
    features: &Features,
    first: u8,
    rv64: bool,
    rve: bool,
) -> Option<u16> {
    let (key_bits, buckets, starts) = match size {
        2 => (t.key16, t.buckets16, t.starts16),
        8 => (t.key64, t.buckets64, t.starts64),
        _ => (t.key32, t.buckets32, t.starts32),
    };
    let mut key = 0usize;
    for (j, &b) in key_bits.iter().enumerate() {
        key |= (((w >> b) & 1) as usize) << j;
    }
    let start = usize::from(*starts.get(key)?);
    let end = usize::from(*starts.get(key + 1)?);
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    for &c in buckets.get(start..end)? {
        let Some(inst) = t.instructions.get(usize::from(c)) else {
            continue;
        };
        if inst.size != size
            || inst.space < first
            || w & inst.mask != inst.value
            || !features.satisfies(t, inst.pred)
        {
            continue;
        }
        if let Some(&space) = t.spaces.get(usize::from(inst.space))
            && !features.satisfies(t, space)
        {
            continue;
        }
        if decode_operands_into(t, inst, w, rv64, rve, &mut ops, None) {
            return Some(c);
        }
    }
    None
}

/// Whether `w`'s operands decode as instruction `index`'s ([`decode_as`],
/// not kept).
#[inline]
#[must_use]
pub fn decodes_as(t: &'static Target, index: u16, w: u64, rv64: bool, rve: bool) -> bool {
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    t.instructions
        .get(usize::from(index))
        .is_some_and(|inst| decode_operands_into(t, inst, w, rv64, rve, &mut ops, None))
}

/// `w`'s operands decoded as instruction `index` (an opcode's number),
/// whatever its fixed bits: for what a target's decoder chooses between by
/// hand (LoongArch's `ud` and `amswap.w`, one encoding).
#[inline]
pub fn decode_as(
    t: &'static Target,
    index: u16,
    w: u64,
    rv64: bool,
    rve: bool,
) -> Option<Instruction> {
    let inst = t.instructions.get(usize::from(index))?;
    decode_operands(t, index, inst, w, rv64, rve)
}

/// `w` (of `size` bytes) decoded as instruction `index`, as it decoded
/// before: what an encoded instruction that keeps only its bytes and its
/// instruction gives when its operands are asked for (shift amounts may be
/// 6 bits, and every integer register is allowed: it decoded under its
/// own features). Its operands are none if they don't decode so (they
/// did: never).
#[inline]
pub fn redecode(t: &'static Target, index: u16, w: u64, size: u8) -> Instruction {
    redecode_skipping(t, index, w, size, None)
}

/// Whether [`redecode`] gives instruction `index`'s operands of `w` as
/// [`decode_as`] does, checking them (for tests: the fast path is the
/// checked one's).
#[doc(hidden)]
#[must_use]
pub fn redecodes_as_decoded(t: &'static Target, index: u16, w: u64, size: u8) -> bool {
    decode_as(t, index, w, true, false)
        .is_none_or(|i| i.operands() == redecode(t, index, w, size).operands())
}

/// [`redecode`], operand `skip` (if any) left out (0): a machine
/// instruction's whose value is a reference, its field 0.
#[inline]
pub fn redecode_skipping(
    t: &'static Target,
    index: u16,
    w: u64,
    size: u8,
    skip: Option<usize>,
) -> Instruction {
    let mut i = Instruction {
        target: t,
        index: 0,
        size,
        word: w,
        ops: [Operand::Imm(0); MAX_OPERANDS],
        count: 0,
    };
    redecode_into(&mut i, t, index, w, size, skip);
    i
}

/// [`redecode_skipping`] into `i` (no copy of it made: what queries that
/// decode an instruction's operands again use).
#[inline]
pub fn redecode_into(
    i: &mut Instruction,
    t: &'static Target,
    index: u16,
    w: u64,
    size: u8,
    skip: Option<usize>,
) {
    i.target = t;
    i.size = size;
    i.word = w;
    i.count = 0;
    let index = if usize::from(index) < t.instructions.len() {
        index
    } else {
        0
    };
    i.index = index;
    if let Some(inst) = t.instructions.get(usize::from(index))
        && inst.ops.len() <= MAX_OPERANDS
    {
        for (k, op) in inst.ops.iter().enumerate() {
            if skip == Some(k) {
                i.ops[k] = Operand::Imm(0);
                continue;
            }
            // Its value: its fields', its fixed value, or its tied
            // operand's fields'.
            let v = if !op.fields.is_empty() {
                field(w, op.fields)
            } else if let Some(c) = op.constant {
                u64::from(c)
            } else if let Some(other) = op.tied.and_then(|j| inst.ops.get(usize::from(j))) {
                if other.fields.is_empty() {
                    other.constant.map_or(0, u64::from)
                } else {
                    field(w, other.fields)
                }
            } else {
                0
            };
            if let Some(kind) = t.kinds.get(usize::from(op.kind)) {
                i.ops[k] = known_operand(t, kind, v, &i.ops[..k]);
            }
        }
        #[allow(clippy::cast_possible_truncation)] // At most 8.
        {
            i.count = inst.ops.len() as u8;
        }
    }
}

/// Instruction `index` of `t`, encoded `w` (of `size` bytes), into `i`,
/// its operands not decoded (none): for a query its description answers.
#[inline]
pub fn undecoded_into(i: &mut Instruction, t: &'static Target, index: u16, w: u64, size: u8) {
    i.target = t;
    i.index = if usize::from(index) < t.instructions.len() {
        index
    } else {
        0
    };
    i.size = size;
    i.word = w;
    i.count = 0;
}

/// An operand of `kind` from its field's value `v`, known to decode (it
/// did): [`operand`]'s value, without its checks.
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)] // Fields' bits.
fn known_operand(t: &Target, kind: &Kind, v: u64, before: &[Operand]) -> Operand {
    let class = kind.class.and_then(|c| t.classes.get(usize::from(c)));
    let file = class.map_or(0, |k| k.file);
    let reg = |n: u64| Operand::Reg(Reg::new(file, n as u8));
    let ordered = |at: u64| {
        let n = class
            .and_then(|k| k.order.get(at as usize))
            .copied()
            .unwrap_or(0);
        Operand::Reg(Reg::new(file, n))
    };
    let imm = |x: i64| Operand::Imm(x);
    match kind.decode {
        Decode::RegSimple(base) | Decode::RegPair(base) => reg(u64::from(base).wrapping_add(v)),
        Decode::RegSingle(n) | Decode::RegOnly(n) => reg(u64::from(n)),
        Decode::RegOrZero(zero) => reg(if v == 0 { u64::from(zero) } else { v }),
        Decode::RegGroup(_) => reg(v),
        Decode::RegHalf(base) => reg(u64::from(base).wrapping_add(v / 2)),
        Decode::RegS07(_) | Decode::Mvsa01(_) => reg(if v < 2 { 8 + v } else { 16 + v }),
        Decode::VMask(_) => {
            if v == 0 {
                reg(0)
            } else {
                Operand::Reg(Reg::NONE)
            }
        }
        Decode::RegIndex(_) => ordered(v),
        Decode::RegSelect(_) => ordered((v & 31) * 32 + (v >> 5)),
        Decode::CrBitM(file) => Operand::Reg(Reg::new(
            file as u8,
            7u32.wrapping_sub(v.trailing_zeros()) as u8,
        )),
        Decode::MoveP { arg, .. } => {
            let (a, b) = MOVEP.get(v as usize).copied().unwrap_or((0, 0));
            reg(if arg == 0 { a } else { b })
        }
        Decode::Fixed(c) => imm(c),
        Decode::Zero { .. } => imm(0),
        Decode::Raw { .. }
        | Decode::UImm { .. }
        | Decode::UImmNonZero { .. }
        | Decode::Log2XLen { .. }
        | Decode::Log2XLenNonZero { .. }
        | Decode::Frm { .. }
        | Decode::Rlist { .. } => imm(v as i64),
        Decode::UImmAdd { arg, .. } => imm((v as i64).wrapping_add(arg)),
        Decode::UImmPlus1 { .. } => imm((v as i64).wrapping_add(1)),
        Decode::SImm { bits, .. } | Decode::SImmNonZero { bits, .. } => imm(sext(v, bits)),
        Decode::SImmLsl { bits, arg } => imm(sext(v.wrapping_shl(arg as u32), bits)),
        Decode::UImmLsl { arg, .. } => imm((v as i64).wrapping_shl(arg as u32)),
        Decode::BranchPlus4 { bits, arg } => {
            imm(sext(v.wrapping_shl(arg as u32), bits).wrapping_add(4))
        }
        Decode::InsSize { arg, .. } => {
            let pos = before.get(arg as usize).and_then(|o| o.imm()).unwrap_or(0);
            imm(sext(
                ((v as i64).wrapping_sub(pos).wrapping_add(1)).cast_unsigned() & 0xFFFF,
                16,
            ))
        }
        Decode::RiHash { .. } => imm(sext((v & 0x3F) + 64, 7) * 8),
        Decode::CLui { .. } => imm(sext(v, 6) & 0xFFFFF),
        Decode::ZeroIs { arg, .. } => imm(if v == 0 { arg } else { v as i64 }),
        Decode::MaxIsMinus1 { bits, .. } => imm(if bits < 64 && v == (1 << bits) - 1 {
            -1
        } else {
            v as i64
        }),
        Decode::Andi16 { .. } => imm(ANDI16.get(v as usize).copied().unwrap_or(0)),
        Decode::Addiur2 { .. } => imm(match v {
            0 => 1,
            7 => -1,
            f => (f as i64) << 2,
        }),
        Decode::Simm9Sp { .. } => imm(4 * match v {
            0 => 256,
            1 => 257,
            510 => -258,
            511 => -257,
            f => sext(f & 0x1FF, 9),
        }),
        Decode::MipsRegList { arg, .. } => imm(if arg == 1 {
            ((v & 3) + 1) as i64 | 0x10
        } else {
            (v & 0x1F) as i64
        }),
    }
}

/// Instruction `index` of `t` (an opcode's number), encoded `w` in `size`
/// bytes, with these operands, as a target's own decoding builds it
/// (MIPS's `dext`, whose operands LLVM's decoder computes).
#[inline]
pub fn build(
    t: &'static Target,
    index: u16,
    w: u64,
    size: u8,
    operands: &[Operand],
) -> Option<Instruction> {
    t.instructions.get(usize::from(index))?;
    if operands.len() > MAX_OPERANDS {
        return None;
    }
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    ops[..operands.len()].copy_from_slice(operands);
    Some(Instruction {
        target: t,
        index,
        size,
        word: w,
        ops,
        count: u8::try_from(operands.len()).ok()?,
    })
}

/// A field's value: its pieces gathered.
#[inline]
fn field(w: u64, fields: &[(u8, u8, u8)]) -> u64 {
    let mut v = 0u64;
    for &(at, to, len) in fields {
        let m = if len >= 64 {
            u64::MAX
        } else {
            (1u64 << len) - 1
        };
        let piece = w.checked_shr(u32::from(at)).unwrap_or(0) & m;
        v |= piece.checked_shl(u32::from(to)).unwrap_or(0);
    }
    v
}

#[inline]
fn sext(v: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return v.cast_signed();
    }
    let shift = 64 - bits;
    (v << shift).cast_signed() >> shift
}

#[inline]
fn decode_operands(
    t: &'static Target,
    index: u16,
    inst: &Inst,
    w: u64,
    rv64: bool,
    rve: bool,
) -> Option<Instruction> {
    let mut i = Instruction {
        target: t,
        index,
        size: inst.size,
        word: w,
        ops: [Operand::Imm(0); MAX_OPERANDS],
        count: u8::try_from(inst.ops.len()).ok()?,
    };
    decode_operands_into(t, inst, w, rv64, rve, &mut i.ops, None).then_some(i)
}

/// `inst`'s operands decoded from `w` into `ops`: whether they decode.
#[inline]
fn decode_operands_into(
    t: &'static Target,
    inst: &Inst,
    w: u64,
    rv64: bool,
    rve: bool,
    ops: &mut [Operand; MAX_OPERANDS],
    skip: Option<usize>,
) -> bool {
    if inst.ops.len() > MAX_OPERANDS {
        return false;
    }
    for (i, op) in inst.ops.iter().enumerate() {
        // (An operand left out: a reference's, its field not yet known.)
        if skip == Some(i) {
            ops[i] = Operand::Imm(0);
            continue;
        }
        let Some(kind) = t.kinds.get(usize::from(op.kind)) else {
            return false;
        };
        // Its value: its fields', its fixed value, or its tied operand's
        // fields'.
        let source = match (op.fields, op.constant, op.tied) {
            (f, _, _) if !f.is_empty() => Some(field(w, f)),
            (_, Some(c), _) => Some(u64::from(c)),
            (_, None, Some(tie)) => match inst.ops.get(usize::from(tie)) {
                Some(other) => match (other.fields, other.constant) {
                    (f, _) if !f.is_empty() => Some(field(w, f)),
                    (_, c) => c.map(u64::from),
                },
                None => return false,
            },
            _ => None,
        };
        match operand(t, kind, source, &ops[..i], rv64, rve) {
            Some(o) => ops[i] = o,
            None => return false,
        }
    }
    true
}

/// `v`, if it has no more than `bits` bits (as LLVM's decoder methods
/// check: a field may be wider than its operand).
#[inline]
fn fits_in(v: u64, bits: u32) -> Option<u64> {
    (bits == 0 || bits >= 64 || v >> bits == 0).then_some(v)
}

/// Whether register `r` is in class `c`.
#[inline]
pub fn in_class(t: &Target, r: Reg, c: u16) -> bool {
    let Some(class) = t.classes.get(usize::from(c)) else {
        return false;
    };
    !r.is_none()
        && class.file == r.file
        && if r.n < 64 {
            class.members >> r.n & 1 != 0
        } else {
            class.order.contains(&r.n)
        }
}

/// Zcmp's s0-s7, by their number: x8, x9, x18 to x23.
fn s07(f: u64) -> Option<u8> {
    u8::try_from(if f < 2 { 8 + f } else { 16 + f }).ok()
}

/// An operand of `kind` from its field's value `v` (`None`: it has none).
#[inline(always)]
fn operand(
    t: &Target,
    kind: &Kind,
    v: Option<u64>,
    before: &[Operand],
    rv64: bool,
    rve: bool,
) -> Option<Operand> {
    let class = kind
        .class
        .and_then(|c| t.classes.get(usize::from(c)).map(|k| (c, k)));
    let reg = |n: u64| -> Option<Operand> {
        let (c, k) = class?;
        let r = Reg::new(k.file, u8::try_from(n).ok().filter(|&n| n < 64)?);
        // (RVE has 16 integer registers.)
        if rve && k.file == 0 && n >= 16 {
            return None;
        }
        in_class(t, r, c).then_some(Operand::Reg(r))
    };
    let file = class.map_or(0, |(_, k)| k.file);
    Some(match kind.decode {
        Decode::RegSimple(base) => reg(u64::from(base) + v?)?,
        Decode::RegSingle(n) => reg(u64::from(n))?,
        Decode::RegOrZero(zero) => match v? {
            0 => reg(u64::from(zero))?,
            f => reg(f)?,
        },
        Decode::RegGroup(lmul) => {
            let f = v?;
            if lmul == 0 || f % u64::from(lmul) != 0 {
                return None;
            }
            reg(f)?
        }
        Decode::RegPair(base) => {
            let n = u64::from(base) + v?;
            if n % 2 != 0 {
                return None;
            }
            reg(n)?
        }
        Decode::RegOnly(n) => {
            if v? != u64::from(n) {
                return None;
            }
            reg(u64::from(n))?
        }
        Decode::UImmLsl { bits, arg } => {
            Operand::Imm(i64::try_from(fits_in(v?, bits)? << arg).ok()?)
        }
        Decode::BranchPlus4 { bits, arg } => Operand::Imm(sext(v? << arg, bits) + 4),
        Decode::InsSize { arg, .. } => {
            let pos = before.get(usize::try_from(arg).ok()?)?.imm()?;
            Operand::Imm(sext(
                (i64::try_from(v?).ok()? - pos + 1).cast_unsigned() & 0xFFFF,
                16,
            ))
        }
        Decode::RegSelect(_) => {
            let (_, k) = class?;
            let f = v?;
            let (n, sel) = (f >> 5, f & 31);
            if n >= 32 || sel >= 8 {
                return None;
            }
            let n = *k.order.get(usize::try_from(sel * 32 + n).ok()?)?;
            Operand::Reg(Reg::new(k.file, n))
        }
        Decode::RegIndex(limit) => {
            let (_, k) = class?;
            let f = v?;
            if limit > 0 && f >= u64::from(limit) {
                return None;
            }
            let n = *k.order.get(usize::try_from(f).ok()?)?;
            Operand::Reg(Reg::new(k.file, n))
        }
        Decode::RegHalf(base) => {
            let f = v?;
            if f % 2 != 0 {
                return None;
            }
            reg(u64::from(base) + f / 2)?
        }
        Decode::CrBitM(file) => {
            // (One bit set, of 8: 0x80 is field 0.)
            let f = v?;
            let zeros = f.trailing_zeros();
            if zeros >= 8 {
                return None;
            }
            Operand::Reg(Reg::new(
                u8::try_from(file).ok()?,
                u8::try_from(7 - zeros).ok()?,
            ))
        }
        Decode::Zero { .. } => {
            if v? != 0 {
                return None;
            }
            Operand::Imm(0)
        }
        Decode::RiHash { .. } => {
            let f = (v? & 0x3F) + 64;
            Operand::Imm(sext(f, 7) * 8)
        }
        Decode::RegS07(_) | Decode::Mvsa01(_) => {
            let f = v?;
            if f >= 8 || (rve && f > 1) {
                return None;
            }
            let r = Operand::Reg(Reg::new(file, s07(f)?));
            if matches!(kind.decode, Decode::Mvsa01(_)) && before.first() == Some(&r) {
                return None;
            }
            r
        }
        Decode::VMask(_) => match v.unwrap_or(0) {
            0 => Operand::Reg(Reg::new(file, 0)),
            1 => Operand::Reg(Reg::NONE),
            _ => return None,
        },
        Decode::Fixed(c) => Operand::Imm(c),
        Decode::Raw { .. } => Operand::Imm(i64::try_from(v?).ok()?),
        Decode::UImm { bits, arg } => {
            let f = i64::try_from(fits_in(v?, bits)?).ok()?;
            if f < arg {
                return None;
            }
            Operand::Imm(f)
        }
        Decode::UImmAdd { arg, .. } => Operand::Imm(i64::try_from(v?).ok()? + arg),
        Decode::SImm { bits, .. } => Operand::Imm(sext(fits_in(v?, bits)?, bits)),
        Decode::SImmNonZero { bits, .. } => {
            let f = v?;
            if f == 0 {
                return None;
            }
            Operand::Imm(sext(f, bits))
        }
        Decode::UImmNonZero { .. } => {
            let f = v?;
            if f == 0 {
                return None;
            }
            Operand::Imm(i64::try_from(f).ok()?)
        }
        Decode::SImmLsl { bits, arg } => Operand::Imm(sext(v? << arg, bits)),
        Decode::Log2XLen { .. } | Decode::Log2XLenNonZero { .. } => {
            let f = v?;
            if (!rv64 && f >= 32)
                || (matches!(kind.decode, Decode::Log2XLenNonZero { .. }) && f == 0)
            {
                return None;
            }
            Operand::Imm(i64::try_from(f).ok()?)
        }
        Decode::UImmPlus1 { arg, .. } => {
            let f = i64::try_from(v?).ok()? + 1;
            if f < arg {
                return None;
            }
            Operand::Imm(f)
        }
        Decode::CLui { .. } => {
            let f = v?;
            if f == 0 {
                return None;
            }
            Operand::Imm(sext(f, 6) & 0xFFFFF)
        }
        Decode::Frm { .. } => {
            let f = v?;
            if f == 5 || f == 6 {
                return None;
            }
            Operand::Imm(i64::try_from(f).ok()?)
        }
        Decode::Rlist { .. } => {
            let f = v?;
            if f < 4 || (rve && f >= 7) {
                return None;
            }
            Operand::Imm(i64::try_from(f).ok()?)
        }
        Decode::ZeroIs { arg, .. } => match v? {
            0 => Operand::Imm(arg),
            f => Operand::Imm(i64::try_from(f).ok()?),
        },
        Decode::MaxIsMinus1 { bits, .. } => {
            let f = v?;
            if bits < 64 && f == (1 << bits) - 1 {
                Operand::Imm(-1)
            } else {
                Operand::Imm(i64::try_from(f).ok()?)
            }
        }
        Decode::Andi16 { .. } => Operand::Imm(*ANDI16.get(usize::try_from(v?).ok()?)?),
        Decode::Addiur2 { .. } => Operand::Imm(match v? {
            0 => 1,
            7 => -1,
            f => i64::try_from(f).ok()? << 2,
        }),
        Decode::Simm9Sp { .. } => Operand::Imm(
            4 * match v? {
                0 => 256,
                1 => 257,
                510 => -258,
                511 => -257,
                f => sext(f & 0x1FF, 9),
            },
        ),
        Decode::MipsRegList { arg, .. } => {
            let f = v?;
            let (count, ra) = if arg == 1 {
                ((f & 3) + 1, true)
            } else {
                // (Empty, and counts of 10 to 15, are reserved.)
                if f == 0 || f & 0xF > 9 {
                    return None;
                }
                (f & 0xF, f & 0x10 != 0)
            };
            Operand::Imm(i64::try_from(count | if ra { 0x10 } else { 0 }).ok()?)
        }
        Decode::MoveP { arg, .. } => {
            let (a, b) = *MOVEP.get(usize::try_from(v?).ok()?)?;
            reg(if arg == 0 { a } else { b })?
        }
    })
}

/// Whether an instruction's operands pass `checks`.
pub fn passes(t: &Target, ops: &[Operand], checks: &[Check]) -> bool {
    checks.iter().all(|c| match *c {
        Check::Tied(a, b) => {
            ops.get(usize::from(a)).is_some() && ops.get(usize::from(a)) == ops.get(usize::from(b))
        }
        Check::Class(a, class) => {
            matches!(ops.get(usize::from(a)), Some(Operand::Reg(r)) if in_class(t, *r, class))
        }
        Check::Reg(a, r) => ops.get(usize::from(a)) == Some(&Operand::Reg(r)),
        Check::Imm(a, v) => ops.get(usize::from(a)) == Some(&Operand::Imm(v)),
        Check::ImmFits(a, range) => match ops.get(usize::from(a)) {
            Some(Operand::Imm(v)) => fits(*v, range),
            _ => false,
        },
    })
}

fn fits(v: i64, r: ImmRange) -> bool {
    if r.nonzero && v == 0 {
        return false;
    }
    if r.zeros > 0 && v & ((1 << r.zeros) - 1) != 0 {
        return false;
    }
    let bits = r.bits.clamp(1, 63);
    if r.signed {
        let lim = 1i64 << (bits - 1);
        (-lim..lim).contains(&v)
    } else {
        (0..1i64 << bits).contains(&v)
    }
}

/// A compressed instruction's full form, if it has one.
pub fn uncompress(i: &Instruction, features: &Features) -> Option<Instruction> {
    uncompress_by(i, full_form(i, features)?)
}

/// Which of its target's [`Uncompress`] entries gives a compressed
/// instruction's full form, if one does (with `features` on).
pub fn full_form(i: &Instruction, features: &Features) -> Option<u16> {
    // (Only a 16-bit instruction is compressed.)
    if i.size != 2 {
        return None;
    }
    let t = i.target;
    // (The table's in its compressed instructions' order.)
    t.uncompress
        .iter()
        .position(|u| {
            u.from == i.index && features.satisfies(t, u.pred) && passes(t, i.operands(), u.checks)
        })
        .and_then(|k| u16::try_from(k).ok())
}

/// A compressed instruction's full form by its target's [`Uncompress`]
/// entry `entry` (as [`full_form`] found it), if that entry is its.
pub fn uncompress_by(i: &Instruction, entry: u16) -> Option<Instruction> {
    let t = i.target;
    let u = t.uncompress.get(usize::from(entry))?;
    if u.from != i.index || u.build.len() > MAX_OPERANDS {
        return None;
    }
    let mut ops = [Operand::Imm(0); MAX_OPERANDS];
    for (k, b) in u.build.iter().enumerate() {
        ops[k] = match *b {
            Build::From(s) => *i.operands().get(usize::from(s))?,
            Build::Reg(r) => Operand::Reg(r),
            Build::Imm(v) => Operand::Imm(v),
        };
    }
    // (Its size and encoding stay the compressed one's: it's still those
    // bytes.)
    Some(Instruction {
        target: t,
        index: u.to,
        size: i.size,
        word: i.word,
        ops,
        count: u8::try_from(u.build.len()).ok()?,
    })
}

/// Writes `i` as LLVM's printer does: as the first alias (by priority)
/// whose features are on and whose checks it passes, else as its own
/// syntax; each operand (its index, how the alias or its kind says to
/// print it, and its modifier: `${name:modifier}`'s, else empty) by
/// `operand`.
pub fn write(
    out: &mut String,
    i: &Instruction,
    features: &Features,
    mut operand: impl FnMut(&mut String, usize, Print, &str),
) {
    let t = i.target;
    for a in t.aliases.iter().filter(|a| a.inst == i.index) {
        if !features.satisfies(t, a.pred) || !passes(t, i.operands(), a.checks) {
            continue;
        }
        write_asm(out, a.asm, |out, name, modifier| {
            let Some(r) = name.parse::<usize>().ok().and_then(|n| a.refs.get(n)) else {
                return;
            };
            let print = r.print.unwrap_or_else(|| {
                // (An operand the alias prints as the instruction does.)
                i.inst()
                    .ops
                    .get(usize::from(r.op))
                    .and_then(|o| t.kinds.get(usize::from(o.kind)))
                    .map_or(Print::Operand, |k| k.print)
            });
            operand(out, usize::from(r.op), print, modifier);
        });
        return;
    }
    let inst = i.inst();
    write_asm(out, inst.asm(), |out, name, modifier| {
        let Some(op) = inst.ops.iter().position(|o| o.name == name) else {
            return;
        };
        let print = t
            .kinds
            .get(usize::from(inst.ops[op].kind))
            .map_or(Print::Operand, |k| k.print);
        operand(out, op, print, modifier);
    });
}

/// Writes `asm`, each operand (`$name`, `${name}`, `${name:modifier}`) by
/// `operand`.
fn write_asm(out: &mut String, asm: &str, mut operand: impl FnMut(&mut String, &str, &str)) {
    let b = asm.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            let next = asm[i..].find('$').map_or(b.len(), |n| i + n);
            out.push_str(&asm[i..next]);
            i = next;
            continue;
        }
        i += 1;
        // (`$$`: a `$`, MIPS's `div $$zero, ...`.)
        if b.get(i) == Some(&b'$') {
            out.push('$');
            i += 1;
            continue;
        }
        let (name, end) = if b.get(i) == Some(&b'{') {
            let close = asm[i..].find('}').map_or(b.len(), |n| i + n);
            (&asm[(i + 1).min(close)..close], (close + 1).min(b.len()))
        } else {
            let end = asm[i..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(b.len(), |n| i + n);
            (&asm[i..end], end)
        };
        let (name, modifier) = name.split_once(':').unwrap_or((name, ""));
        operand(out, name, modifier);
        i = end;
    }
}
