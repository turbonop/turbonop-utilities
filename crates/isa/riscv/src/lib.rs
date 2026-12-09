//! RISC-V instruction decoding: the standard extensions LLVM's
//! disassembler decodes (RV32 and RV64; I, M, A, F, D, Q, C and the Zc*
//! extensions, B's, the scalar crypto ones, V and its Zv* extensions, the
//! hypervisor's, Zfa, Zfh, Zicond, ...), from LLVM's TableGen records (see
//! `tools/riscv/extract.py`, which writes `tables.rs`, and
//! `turbonop-tablegen`, which decodes by them).
//!
//! [`decode`] finds the instruction a 16- or 32-bit encoding is, as LLVM
//! does: its decoder tables in their order, the instructions whose fixed
//! bits match and whose features are on, the most specific first, the
//! first whose operands decode. [`format`] writes it as LLVM's
//! disassembler does (compressed instructions as their full forms, and
//! aliases: `li`, `mv`, `ret`, `j`, ...). Neither panics.
//!
//! It encodes too ([`turbonop_isa::Encode`]): a [`MachineInstruction`]
//! (an opcode, its operands, a branch's target or `auipc`'s address a
//! [`turbonop_isa::Reference`]) encodes to its bytes, canonically (as
//! llvm-mc does) or, from a decoded one, exactly; [`RiscV::compress`] gives
//! a full instruction's compressed form. An [`EncodedInstruction`] is its
//! bytes and its instruction (8 bytes); its operands are decoded when
//! asked.

#![no_std]

extern crate alloc;

#[path = "generated/tables.rs"]
mod tables;

mod encode;
pub mod format;
mod isa;

pub use encode::{Field, MachineInstruction};
pub use isa::{Register, RiscV, Syntax};
pub use tables::{feature_ids, opcodes, operand_names};
pub use turbonop_isa::DecodeError;
pub use turbonop_tablegen::encode::{MachineOperand, MachineOperands};
pub use turbonop_tablegen::{Inst, Op, Operand, Reg};

turbonop_tablegen::numbers!();

/// A decoded instruction: its bytes (2 or 4) and which instruction they
/// are (and, for a compressed instruction's full form from
/// [`uncompress`], which full form); its operands are decoded from its
/// bytes when asked ([`EncodedInstruction::decoded`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    bytes: [u8; 4],
    index: u16,
    /// The uncompress table's entry it is the full form by, plus 1 (0:
    /// it's the instruction its bytes are).
    full_form: u16,
}

const _: () = assert!(core::mem::size_of::<EncodedInstruction>() == 8);

impl EncodedInstruction {
    /// Which instruction it is.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        Opcode(self.index)
    }

    /// How many bytes it is: 2 or 4.
    #[inline]
    pub fn size(&self) -> u8 {
        if self.bytes[0] & 3 == 3 { 4 } else { 2 }
    }

    /// Its bytes, as encoded.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.size())]
    }

    /// Its encoding (its bytes, the first the least significant).
    #[inline]
    pub fn word(&self) -> u32 {
        let w = u32::from_le_bytes(self.bytes);
        if self.size() == 2 { w & 0xFFFF } else { w }
    }

    /// Its description in the tables.
    #[inline]
    pub fn inst(&self) -> &'static Inst {
        &tables::TARGET.instructions[usize::from(self.index)]
    }

    /// It decoded: its operands, and the tables' description.
    #[inline]
    pub fn decoded(&self) -> turbonop_tablegen::Instruction {
        let mut d = blank();
        self.decoded_into(&mut d);
        d
    }

    /// It decoded, into `d` (no copy made of it: what queries use).
    #[inline]
    pub fn decoded_into(&self, d: &mut turbonop_tablegen::Instruction) {
        let t = &tables::TARGET;
        let (w, size) = (u64::from(self.word()), self.size());
        if let Some(entry) = self.full_form.checked_sub(1) {
            // (A full form: rare.)
            if let Some(full) = t.uncompress.get(usize::from(entry)).and_then(|u| {
                let i = turbonop_tablegen::decode_as(t, u.from, w, true, false)?;
                turbonop_tablegen::uncompress_by(&i, entry)
            }) {
                *d = full;
                return;
            }
        }
        turbonop_tablegen::redecode_into(d, t, self.index, w, size, None);
    }

    /// Its operand named `name`, if it has one.
    #[inline]
    pub fn operand(&self, name: OperandName) -> Option<Operand> {
        let mut d = blank();
        self.decoded_into(&mut d);
        d.operand(name.0)
    }
}

/// An instruction of the tables, no operands yet (for
/// [`EncodedInstruction::decoded_into`]).
#[inline]
pub(crate) fn blank() -> turbonop_tablegen::Instruction {
    turbonop_tablegen::Instruction::empty(&tables::TARGET)
}

impl Opcode {
    /// The opcode numbered `index` (a [`turbonop_isa::Opcode::index`]), if
    /// one is.
    pub fn from_index(index: u16) -> Option<Opcode> {
        (usize::from(index) < tables::TARGET.instructions.len()).then_some(Opcode(index))
    }

    /// Its name in LLVM's records (`ADDI`, `C_ADDI`).
    pub fn name(self) -> &'static str {
        tables::TARGET.instructions[usize::from(self.0)].name()
    }

    /// Its mnemonic, as LLVM's syntax writes it.
    pub fn mnemonic(self) -> &'static str {
        let asm = tables::TARGET.instructions[usize::from(self.0)].asm();
        asm.split(['\t', ' ']).next().unwrap_or(asm)
    }
}

/// The integer registers' file.
pub const X: u8 = 0;
/// The floating point registers' file.
pub const F: u8 = 1;
/// The vector registers' file (groups by their first).
pub const V: u8 = 2;

/// Integer register `n` (`x0` to `x31`).
pub const fn x(n: u8) -> Reg {
    Reg::new(X, n)
}

/// Floating point register `n`.
pub const fn f(n: u8) -> Reg {
    Reg::new(F, n)
}

/// Vector register `n`.
pub const fn v(n: u8) -> Reg {
    Reg::new(V, n)
}

/// An integer register's number, if `r` is one.
pub fn gpr(r: Reg) -> Option<u8> {
    (r.file == X).then_some(r.n)
}

/// An operand's integer register's number, if it's one.
pub fn gpr_of(o: Operand) -> Option<u8> {
    o.reg().and_then(gpr)
}

/// A CSR: its number, name, the features its name needs, and whether the
/// name is RV32's only.
#[derive(Debug)]
pub struct Csr {
    pub encoding: u16,
    pub name: &'static str,
    pub features: &'static [u16],
    pub rv32_only: bool,
}

/// The most operands an instruction has.
pub const MAX_OPERANDS: usize = turbonop_tablegen::MAX_OPERANDS;

/// A set of features (extensions, `64bit`): what an image's code may use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Features(turbonop_tablegen::Features);

/// The standard extensions [`Features::standard`] enables (LLVM's names):
/// every ratified one but those that conflict with these (Zfinx and its
/// kin, which take F's encodings; Zcmp and Zcmt, which take Zcd's, and Zce,
/// which implies them; Zilsd and Zclsd, RV32's alone, Zclsd taking Zcf's;
/// RVE).
const STANDARD: &[&str] = &[
    "m",
    "a",
    "f",
    "d",
    "q",
    "c",
    "v",
    "h",
    "zicsr",
    "zifencei",
    "zicntr",
    "zihpm",
    "zihintpause",
    "zihintntl",
    "zicbom",
    "zicbop",
    "zicboz",
    "zicond",
    "zimop",
    "zcmop",
    "zawrs",
    "zacas",
    "zabha",
    "zalasr",
    "zama16b",
    "zfa",
    "zfh",
    "zfbfmin",
    "zba",
    "zbb",
    "zbc",
    "zbs",
    "zbkb",
    "zbkc",
    "zbkx",
    "zknd",
    "zkne",
    "zknh",
    "zksed",
    "zksh",
    "zkt",
    "zkr",
    "zca",
    "zcb",
    "zcd",
    "zvbb",
    "zvbc",
    "zvkg",
    "zvkned",
    "zvknha",
    "zvknhb",
    "zvksed",
    "zvksh",
    "zvkt",
    "zvfh",
    "zvfbfmin",
    "zvfbfwma",
    "svinval",
    "svnapot",
    "svpbmt",
    "smrnmi",
    "smctr",
    "ssctr",
    "zicfiss",
    "sha",
    "shcounterenw",
    "shgatpa",
    "ssqosid",
    "zvkb",
];

impl Features {
    /// No features (RV32I).
    pub fn none() -> Self {
        Self(turbonop_tablegen::Features::none())
    }

    /// The features named (as LLVM names them), and what they imply.
    /// Names it doesn't know are left out.
    pub fn of(names: &[&str]) -> Self {
        let mut f = Self(turbonop_tablegen::Features::of(&tables::TARGET, names));
        f.complete();
        f
    }

    /// Every standard extension that doesn't conflict with another (see
    /// [`STANDARD`]), for RV64 (`rv64`) or RV32.
    pub fn standard(rv64: bool) -> Self {
        let mut f = Self::of(STANDARD);
        if rv64 {
            f.extend(&Self::of(&["64bit"]));
        }
        f
    }

    /// The features an ISA string names (`rv64gc`, an ELF image's
    /// `.riscv.attributes` arch: `rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0`):
    /// its base (`rv32` or `rv64`; `g` is `imafd_zicsr_zifencei`), each
    /// single-letter extension, and each multi-letter one, versions left
    /// out.
    pub fn from_arch(arch: &str) -> Self {
        let lower = arch.to_ascii_lowercase();
        let mut names: alloc::vec::Vec<alloc::string::String> = alloc::vec::Vec::new();
        let rest = if let Some(r) = lower.strip_prefix("rv64") {
            names.push("64bit".into());
            r
        } else {
            lower.strip_prefix("rv32").unwrap_or(&lower)
        };
        let mut parts = rest.split('_');
        // Single letters, each perhaps with a version (`i2p1`).
        if let Some(first) = parts.next() {
            for c in first.chars().filter(char::is_ascii_alphabetic) {
                if c == 'p' {
                    continue;
                }
                if c == 'g' {
                    for n in ["i", "m", "a", "f", "d", "zicsr", "zifencei"] {
                        names.push(n.into());
                    }
                } else {
                    names.push(alloc::string::String::from(c));
                }
            }
        }
        for p in parts {
            // (A version's `p` between its numbers: `2p0`.)
            let name: alloc::string::String = p
                .trim_end_matches(|c: char| c.is_ascii_digit() || c == 'p')
                .into();
            if !name.is_empty() {
                names.push(name);
            }
        }
        let refs: alloc::vec::Vec<&str> = names.iter().map(alloc::string::String::as_str).collect();
        Self::of(&refs)
    }

    /// Adds these features.
    pub fn extend(&mut self, other: &Features) {
        self.0.extend(&other.0);
        self.complete();
    }

    /// What LLVM's ISA strings imply beyond the features' own
    /// implications: C with F on RV32 is Zcf too, C with D is Zcd.
    fn complete(&mut self) {
        use feature_ids as f;
        let c = self.has(f::C);
        let rv64 = self.is_64_bit();
        if c && self.has(f::F) && !rv64 {
            self.0.add_named(&tables::TARGET, "zcf");
        }
        if c && self.has(f::D) {
            self.0.add_named(&tables::TARGET, "zcd");
        }
    }

    /// Whether a feature named so (as LLVM names it: input's, a command
    /// line's) is on; [`Features::has`] asks by number.
    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(&tables::TARGET, name)
    }

    /// Whether feature `f` is on.
    #[inline]
    pub fn has(&self, f: FeatureId) -> bool {
        self.0.has(usize::from(f.0))
    }

    /// Whether the code is RV64's.
    #[inline]
    pub fn is_64_bit(&self) -> bool {
        self.has(feature_ids::_64BIT)
    }

    #[inline]
    fn rve(&self) -> bool {
        self.has(feature_ids::E)
    }

    #[inline]
    fn has_index(&self, i: usize) -> bool {
        self.0.has(i)
    }
}

/// The instruction at the start of `bytes` (little-endian), with
/// `features` on: 16 bits if its low two bits aren't 11, else 32.
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` ends before it does;
/// [`DecodeError::Undefined`]: no instruction (with `features` on) is
/// encoded so, or a longer one (48 bits and up, not decoded) is.
pub fn decode(bytes: &[u8], features: &Features) -> Result<EncodedInstruction, DecodeError> {
    let b0 = *bytes.first().ok_or(DecodeError::Truncated { needed: 1 })?;
    let size: u8 = match length(b0, bytes.get(1).copied().unwrap_or(0)) {
        Some(2) => 2,
        Some(4) => 4,
        _ if bytes.len() < 2 => return Err(DecodeError::Truncated { needed: 2 }),
        _ => return Err(DecodeError::Undefined),
    };
    let b = bytes
        .get(..usize::from(size))
        .ok_or(DecodeError::Truncated { needed: size })?;
    let w = if size == 4 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from(u16::from_le_bytes([b[0], b[1]]))
    };
    turbonop_tablegen::decode_index(
        &tables::TARGET,
        u64::from(w),
        size,
        &features.0,
        features.is_64_bit(),
        features.rve(),
    )
    .map(|index| EncodedInstruction {
        bytes: w.to_le_bytes(),
        index,
        full_form: 0,
    })
    .ok_or(DecodeError::Undefined)
}

/// The size of the instruction whose first bytes are `b0` and `b1` (as
/// its length encoding says: 2, 4, 6, 8, or more), if it says.
pub fn length(b0: u8, b1: u8) -> Option<usize> {
    if b0 & 3 != 3 {
        return Some(2);
    }
    if b0 & 0x1C != 0x1C {
        return Some(4);
    }
    if b0 & 0x3F == 0x1F {
        return Some(6);
    }
    if b0 & 0x7F == 0x3F {
        return Some(8);
    }
    let nnn = (b1 >> 4) & 7;
    (nnn != 7).then(|| 10 + 2 * usize::from(nnn))
}

/// A compressed instruction's full form, as LLVM prints it (and as it
/// runs): `c.addi a0, 1` is `addi a0, a0, 1`. `None` for an instruction
/// that isn't compressed (or has no full form).
pub fn uncompress(i: &EncodedInstruction, features: &Features) -> Option<EncodedInstruction> {
    if i.full_form != 0 || i.size() != 2 {
        return None;
    }
    let mut d = crate::blank();
    i.decoded_into(&mut d);
    let entry = turbonop_tablegen::full_form(&d, &features.0)?;
    Some(EncodedInstruction {
        bytes: i.bytes,
        index: d.target().uncompress.get(usize::from(entry))?.to,
        full_form: entry + 1,
    })
}

/// Whether its operands decoded by the fast path are those the checked one
/// gives (for tests).
#[doc(hidden)]
#[must_use]
pub fn redecodes_faithfully(i: &EncodedInstruction) -> bool {
    turbonop_tablegen::redecodes_as_decoded(&tables::TARGET, i.index, u64::from(i.word()), i.size())
}
