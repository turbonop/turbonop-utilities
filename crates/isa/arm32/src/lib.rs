//! AArch32 instructions: A32 (ARM) and T32 (Thumb, 16- and 32-bit)
//! encodings, from Arm's Machine Readable Specification (AARCHMRS; see
//! `tables/aarch32.txt` and `tools/arm32/extract.py`), decoded and encoded.
//! What the Arm ARM's decode pseudocode says that AARCHMRS doesn't carry
//! (`tables/aarch32-decode.txt`) is applied too: words that are
//! UNDEFINED, or CONSTRAINED UNPREDICTABLE with no assembler syntax, don't
//! decode; UNPREDICTABLE values of bits no operand reads are encoding
//! choices.
//!
//! Decoding identifies each word's encoding (its [`Opcode`]: an encoding
//! of Arm's specification, by its name there; its features, its assembler
//! template, its operands' fields) and whether it decodes at all;
//! [`format`] writes it as text, in the syntax of LLVM's disassembler.
//! [`A32`] and [`T32`] put the decoder on [`turbonop_isa::Isa`] (their
//! [`Context`]: the conditions IT blocks give, and the data among the
//! code: literal pools, jump tables) and its capabilities (registers and
//! memory read and written, operands, what instructions compute), and
//! encode
//! ([`turbonop_isa::Encode`]): an instruction as a [`MachineInstruction`],
//! its operands typed ([`MachineOperand`]), its branch and literal
//! targets [`Reference`](turbonop_isa::Reference)s, and back. T32's 16-
//! and 32-bit forms of an instruction are one machine instruction: the
//! narrow one where it fits (as LLVM chooses), the wide one an encoding
//! choice. Neither decoding nor encoding panics.
//!
//! The oracle is LLVM: its disassembler for text (`tests/it/golden.rs`),
//! its assembler for encodings (`examples/llvm_encode.rs`), and its
//! instruction descriptions for the registers and memory each instruction
//! accesses (`tests/it/access.rs`; where this says otherwise, and why, is
//! there).

#![no_std]
#![warn(missing_docs)]
// (Fields of words, and words of halfwords: narrowing is what they do.)
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]

extern crate alloc;

mod access;
mod assignment;
mod common;
mod context;
mod effects;
mod encode;
pub mod format;
mod isa;
mod machine;
mod operand;

pub use access::RegisterSet;
pub use context::Context;
pub use encode::Field;
pub use isa::{A32, InstructionSet, Syntax, T32};
pub use machine::{Encoding, MachineInstruction, MachineOperand, MachineOperands};
pub use operand::{Condition, Layout, Register, RegisterList, RegisterRange, Shift, ShiftKind};
pub use tables::opcodes;

/// An encoding of the instruction set, as the decoder's tables hold it.
///
/// (Compact: there are thousands. Its name, template, feature, aliases,
/// operands, and fields are indexes into tables they share, read by its
/// methods; its condition is in the decoder's buckets.)
#[derive(Debug)]
pub struct EncodingDescription {
    name_at: u32,
    name_len: u8,
    mask: u32,
    value: u32,
    sb_mask: u32,
    sb_value: u32,
    feature: u16,
    asm_at: u32,
    asm_len: u16,
    aliases: u16,
    operands: u16,
    fields: u16,
}

/// No condition.
const NONE: u16 = u16::MAX;

/// An operand rule a template names (`%{Rd__4}`): its display (`<Rd>`),
/// and its text (`R%{UInteger}`) or, for a choice, its alternatives,
/// each named for the field values it is for (`size_01_16`).
#[derive(Debug)]
pub struct Rule {
    /// Its ID, as templates name it.
    pub id: &'static str,
    /// How Arm's syntax shows it (`<Rd>`).
    pub display: &'static str,
    /// Its text, for a rule that isn't a choice.
    pub text: Option<&'static str>,
    /// A choice's alternatives: the field values each is for, and its
    /// text.
    pub alts: &'static [(&'static str, &'static str)],
}

/// The rule `id`.
#[inline(never)]
pub fn rule(id: &str) -> Option<&'static Rule> {
    // (By tools/isa-gen's index of the rules by a hash of their IDs.)
    let slots = tables::RULE_INDEX.len();
    let mut s = rule_hash(id) as usize & (slots - 1);
    for _ in 0..slots {
        let r = tables::RULES.get(usize::from(tables::RULE_INDEX[s]))?;
        if r.id == id {
            return Some(r);
        }
        s = (s + 1) & (slots - 1);
    }
    None
}

/// The rule at `index` (by ID), which a template's reference names.
#[inline]
pub(crate) fn rule_at(index: usize) -> Option<&'static Rule> {
    tables::RULES.get(index)
}

/// The hash rule IDs are indexed by (FNV-1a; tools/isa-gen's `rule_hash`).
fn rule_hash(id: &str) -> u32 {
    id.bytes().fold(0x811c_9dc5u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

impl EncodingDescription {
    /// Its fixed bits: their mask, and their value (a T32 word as
    /// [`EncodedInstruction::word`] has it).
    #[inline]
    pub fn bits(&self) -> (u32, u32) {
        (self.mask, self.value)
    }

    /// Its name in Arm's specification, such as `ADD_i_T3`.
    #[inline]
    pub fn name(&self) -> &'static str {
        text(self.name_at, usize::from(self.name_len))
    }

    /// Its assembler template (Arm's syntax), each operand a reference to
    /// its rule: one character, U+0100 + the rule's index ([`template`]
    /// writes them as `%{rule}`).
    ///
    /// [`template`]: EncodingDescription::template
    #[inline]
    pub fn asm(&self) -> &'static str {
        text(self.asm_at, usize::from(self.asm_len))
    }

    /// Its assembler template as Arm writes it, operands as `%{rule}`.
    pub fn template(&self) -> alloc::string::String {
        let mut out = alloc::string::String::new();
        for c in self.asm().chars() {
            match u32::from(c).checked_sub(0x100) {
                Some(i) => {
                    out.push_str("%{");
                    out.push_str(rule_at(i as usize).map_or("", |r| r.id));
                    out.push('}');
                }
                None => out.push(c),
            }
        }
        out
    }

    /// The architecture features it needs (`FEAT_FP16`), if any.
    #[inline]
    pub fn feature(&self) -> &'static str {
        tables::FEATURES
            .get(usize::from(self.feature))
            .copied()
            .unwrap_or("")
    }

    /// Its aliases' templates.
    #[inline]
    pub fn aliases(&self) -> &'static [&'static str] {
        tables::ALIASES
            .get(usize::from(self.aliases))
            .copied()
            .unwrap_or(&[])
    }

    /// Its operands (by their display, `<Rd>`), and the bits (hi, lo) of
    /// the fields each is encoded in, most significant first.
    #[inline]
    pub fn operands(&self) -> &'static [(&'static str, &'static [(u8, u8)])] {
        tables::OPERANDS
            .get(usize::from(self.operands))
            .copied()
            .unwrap_or(&[])
    }

    /// Its fields: name, hi, lo.
    #[inline]
    pub fn fields(&self) -> &'static [(&'static str, u8, u8)] {
        tables::FIELDS
            .get(usize::from(self.fields))
            .copied()
            .unwrap_or(&[])
    }

    /// The mnemonic, without its optional parts (`ADD` for
    /// `ADD{<c>}{<q>}`).
    pub fn mnemonic(&self) -> &'static str {
        mnemonic_of(self.asm())
    }
}

/// `len` bytes of the encodings' text from `at`.
#[inline]
fn text(at: u32, len: usize) -> &'static str {
    let at = at as usize;
    tables::TEXT.get(at..at + len).unwrap_or("")
}

/// A template's mnemonic: its leading letters and digits.
pub fn mnemonic_of(template: &'static str) -> &'static str {
    let end = template
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(template.len());
    &template[..end]
}

mod tables {
    // (Generated: conditions as the table writes them.)
    #![allow(dead_code, unused_parens, clippy::all, clippy::pedantic)]
    use crate::effects::{Compute, Effects, Form, Named, What, flag};
    use crate::encode::Source;
    use crate::isa::{Flow, FlowKind};
    use crate::operand::{Kind, Layout, Spec};
    use crate::{EncodingDescription as Encoding, NO_PARTNER, NONE, Rule};
    include!("generated/tables.rs");
}

/// Which instruction an instruction is: an encoding of Arm's
/// specification ([`opcodes`] names each as the specification does,
/// uppercased: `ADD_I_T3` is `ADD_i_T3`).
///
/// A 16-bit T32 encoding is its own opcode when decoding; as a
/// [`MachineInstruction`]'s, it is its 32-bit equivalent's where it has
/// one (see [`MachineInstruction::opcode`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opcode(pub(crate) u16);

const _: () = assert!(tables::OPCODES < u16::MAX as usize);

impl Opcode {
    /// Its encoding in the tables.
    #[inline]
    pub fn encoding(self) -> &'static EncodingDescription {
        // (Every opcode indexes the table: they're its indexes.)
        &tables::ENCODINGS[usize::from(self.0) % tables::OPCODES]
    }

    /// Its name in Arm's specification (`ADD_i_T3`).
    #[inline]
    pub fn name(self) -> &'static str {
        self.encoding().name()
    }

    /// Which instruction set it is of.
    #[inline]
    pub fn instruction_set(self) -> InstructionSet {
        if self.is_thumb() {
            InstructionSet::T32
        } else {
            InstructionSet::A32
        }
    }

    /// Its encoding's length in bytes: 2 for a 16-bit T32 encoding, else
    /// 4.
    #[inline]
    pub fn size(self) -> usize {
        if self.is_narrow() { 2 } else { 4 }
    }

    /// Whether it is a 16-bit T32 encoding.
    #[inline]
    pub(crate) fn is_narrow(self) -> bool {
        (tables::T16_START..tables::T32_START).contains(&usize::from(self.0))
    }

    /// Whether it is a T32 encoding (16- or 32-bit).
    #[inline]
    pub(crate) fn is_thumb(self) -> bool {
        usize::from(self.0) >= tables::T16_START
    }

    /// Every opcode, in order.
    pub fn all() -> impl Iterator<Item = Opcode> {
        (0..tables::OPCODES as u16).map(Opcode)
    }
}

impl core::fmt::Debug for Opcode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

impl turbonop_isa::Opcode for Opcode {
    const COUNT: u32 = tables::OPCODES as u32;

    #[inline]
    fn index(self) -> u32 {
        u32::from(self.0)
    }

    /// Its mnemonic, as Arm's template writes it (`ADD`).
    #[inline]
    fn mnemonic(self) -> &'static str {
        self.encoding().mnemonic()
    }
}

/// A decoded instruction: its bytes and its opcode (6 bytes). Its
/// operands are read from its bytes when asked.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    /// Its bytes, as in memory (a 16-bit one's in the first two).
    pub(crate) bytes: [u8; 4],
    pub(crate) opcode: Opcode,
}

const _: () = assert!(size_of::<EncodedInstruction>() == 6);

impl EncodedInstruction {
    /// `word` (as [`word`](Self::word) gives it) as an instruction of
    /// `opcode`.
    #[inline]
    pub(crate) fn of(opcode: Opcode, word: u32) -> Self {
        let bytes = if opcode.is_narrow() {
            let [a, b] = (word as u16).to_le_bytes();
            [a, b, 0, 0]
        } else if opcode.is_thumb() {
            let [a, b] = ((word >> 16) as u16).to_le_bytes();
            let [c, d] = (word as u16).to_le_bytes();
            [a, b, c, d]
        } else {
            word.to_le_bytes()
        };
        EncodedInstruction { bytes, opcode }
    }

    /// The word, or for a 16-bit T32 instruction, its halfword (and for a
    /// 32-bit one, the first halfword in the top half).
    #[inline]
    pub fn word(&self) -> u32 {
        let [a, b, c, d] = self.bytes;
        if !self.opcode.is_thumb() {
            u32::from_le_bytes(self.bytes)
        } else if self.opcode.is_narrow() {
            u32::from(u16::from_le_bytes([a, b]))
        } else {
            u32::from(u16::from_le_bytes([a, b])) << 16 | u32::from(u16::from_le_bytes([c, d]))
        }
    }

    /// Its length: 2 or 4.
    #[inline]
    pub fn size(&self) -> u8 {
        self.opcode.size() as u8
    }

    /// Whether it is T32 (Thumb), not A32.
    #[inline]
    pub fn thumb(&self) -> bool {
        self.opcode.is_thumb()
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// Its encoding in the tables.
    #[inline]
    pub fn encoding(&self) -> &'static EncodingDescription {
        self.opcode.encoding()
    }

    /// Its bytes, as in memory.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.opcode.size()]
    }

    /// Whether its "should be" bits are other than they should be
    /// (CONSTRAINED UNPREDICTABLE).
    #[inline]
    pub fn breaks_should_be(&self) -> bool {
        let e = self.encoding();
        self.word() & e.sb_mask != e.sb_value
    }

    /// Its encoding's field `name` (`Rd`, `imm8`, ...), if it has one. (For
    /// tools: by name.)
    pub fn field(&self, name: &str) -> Option<u32> {
        let &(_, hi, lo) = self.encoding().fields().iter().find(|f| f.0 == name)?;
        Some(operand::bits(self.word(), hi, lo))
    }
}

impl core::fmt::Debug for EncodedInstruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {:#010x}", self.opcode.name(), self.word())
    }
}

/// The encodings a bucket's words may be: each's fixed bits (mask, value),
/// condition (an index into `CONDS`, or `NONE`; here, so a search reads
/// one array), and index into `ENCODINGS`, bit 15 set where no later one
/// can match a word whose fixed bits this one's match.
type Candidate = (u32, u32, u16, u16);

#[inline(always)]
fn find(
    (buckets, starts): (&'static [Candidate], &'static [u16]),
    key: (u32, u32),
    w: u32,
) -> Option<Opcode> {
    let k = ((w >> key.0) & key.1) as usize;
    let start = usize::from(*starts.get(k)?);
    let end = usize::from(*starts.get(k + 1)?);
    for &(mask, value, cond, entry) in buckets.get(start..end)? {
        if w & mask != value {
            continue;
        }
        if cond == NONE || tables::CONDS.get(usize::from(cond)).is_some_and(|c| c(w)) {
            return Some(Opcode(entry & 0x7FFF));
        }
        // (Bit 15: no later encoding of the bucket can match.)
        if entry & 0x8000 != 0 {
            return None;
        }
    }
    None
}

/// The opcode `w` decodes as in `set` (a T32 word as
/// [`EncodedInstruction::word`] has it: a 16-bit one's below 0x10000).
#[inline]
pub(crate) fn opcode_of(set: InstructionSet, w: u32) -> Option<Opcode> {
    match set {
        InstructionSet::A32 => find(
            (&tables::A32_BUCKETS, &tables::A32_STARTS),
            tables::A32_KEY,
            w,
        ),
        InstructionSet::T32 if w >> 16 == 0 => find(
            (&tables::T16_BUCKETS, &tables::T16_STARTS),
            tables::T16_KEY,
            w,
        )
        .filter(|_| !is_t32_wide(w as u16)),
        InstructionSet::T32 => find(
            (&tables::T32_BUCKETS, &tables::T32_STARTS),
            tables::T32_KEY,
            w,
        )
        .filter(|_| is_t32_wide((w >> 16) as u16)),
    }
}

/// Decodes an A32 (ARM) word.
#[inline]
pub fn decode_a32(word: u32) -> Option<EncodedInstruction> {
    let opcode = find(
        (&tables::A32_BUCKETS, &tables::A32_STARTS),
        tables::A32_KEY,
        word,
    )?;
    Some(EncodedInstruction {
        bytes: word.to_le_bytes(),
        opcode,
    })
}

/// Whether a T32 instruction starting with this halfword is 32 bits long.
#[inline]
pub fn is_t32_wide(first: u16) -> bool {
    first >> 11 >= 0b11101
}

/// Decodes a T32 (Thumb) instruction from its first halfword and, for a
/// 32-bit one, its second (`None` if it is missing).
#[inline]
pub fn decode_t32(first: u16, second: Option<u16>) -> Option<EncodedInstruction> {
    let [a, b] = first.to_le_bytes();
    if is_t32_wide(first) {
        let second = second?;
        let word = u32::from(first) << 16 | u32::from(second);
        let opcode = find(
            (&tables::T32_BUCKETS, &tables::T32_STARTS),
            tables::T32_KEY,
            word,
        )?;
        let [c, d] = second.to_le_bytes();
        Some(EncodedInstruction {
            bytes: [a, b, c, d],
            opcode,
        })
    } else {
        let opcode = find(
            (&tables::T16_BUCKETS, &tables::T16_STARTS),
            tables::T16_KEY,
            u32::from(first),
        )?;
        Some(EncodedInstruction {
            bytes: [a, b, 0, 0],
            opcode,
        })
    }
}

/// The number of encodings in each set (A32, T16, T32).
pub fn counts() -> (usize, usize, usize) {
    (
        tables::T16_START,
        tables::T32_START - tables::T16_START,
        tables::OPCODES - tables::T32_START,
    )
}

/// The operand specs of `opcode`'s encoding.
#[inline]
pub(crate) fn specs(opcode: Opcode) -> &'static [operand::Spec] {
    tables::SPECS
        .get(usize::from(opcode.0))
        .and_then(|&k| tables::SPEC_LISTS.get(usize::from(k)))
        .copied()
        .unwrap_or(&[])
}

/// How control leaves `opcode`'s encoding.
#[inline]
pub(crate) fn flow_of(opcode: Opcode) -> isa::Flow {
    tables::FLOWS
        .get(usize::from(opcode.0))
        .copied()
        .unwrap_or(isa::Flow(isa::FlowKind::Next, 0, 0))
}

/// What `opcode`'s encoding reads, writes, and computes.
#[inline]
pub(crate) fn effects_of(opcode: Opcode) -> &'static effects::Effects {
    let k = usize::from(tables::EFFECT[usize::from(opcode.0) % tables::OPCODES]);
    &tables::EFFECTS[k % tables::EFFECTS.len()]
}

/// The canonical value of the bits of `opcode`'s encoding no operand
/// reads (where not 0).
#[inline]
pub(crate) fn defaults(opcode: Opcode) -> u32 {
    tables::DEFAULTS
        .get(usize::from(opcode.0))
        .copied()
        .unwrap_or(0)
}

/// A 16-bit encoding's 32-bit equivalent (outside an IT block, or inside
/// one), and where each of its operands comes from.
#[inline]
pub(crate) fn partner(
    narrow: Opcode,
    inside_it: bool,
) -> Option<(Opcode, &'static [encode::Source])> {
    let k = usize::from(narrow.0).checked_sub(tables::T16_START)?;
    let (wide, map) = tables::PARTNERS.get(k)?[usize::from(inside_it)];
    (wide != NO_PARTNER).then_some((Opcode(wide), map))
}

/// No partner.
const NO_PARTNER: u16 = u16::MAX;

/// The range of 16-bit opcodes.
#[inline]
pub(crate) fn narrow_opcodes() -> impl Iterator<Item = Opcode> {
    (tables::T16_START as u16..tables::T32_START as u16).map(Opcode)
}
