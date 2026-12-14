//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]),
//! by `turbonop-tablegen`'s encoder over the same tables that decode them;
//! and by hand, as decoding does, `dext` and `dins` (each three encodings,
//! chosen by their position and size) and microMIPS Release 6's compact
//! branches (their registers' order and offsets' units by their fields).
//!
//! A delay slot is the caller's: a branch and the instruction after it are
//! two machine instructions.

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Resolver, Symbolizer};
use turbonop_tablegen::encode::{self as engine, Address, Rules};
use turbonop_tablegen::{Decode, Instruction, Operand, Print};

use crate::{
    DEXT_DINS, EncodedInstruction, Features, MICROMIPS, Mips, Opcode, decode_word, feature_ids,
    micromips, opcodes as op, tables,
};

turbonop_tablegen::machine_instruction!(Mips {
    features: Features(turbonop_tablegen::Features::none()),
    big_endian: false,
});

/// Where in a MIPS instruction a reference's value goes (each a field's
/// layout: the format crates map them, with the reference's part and
/// relation, to relocations). Every fixup's offset is 0 (as MIPS's
/// relocations are at their instruction, whatever its byte order).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// A branch's 16-bit offset in words, from its delay slot
    /// (`R_MIPS_PC16`).
    Branch16,
    /// `j`, `jal`: 26 bits of a word's address in the delay slot's 256 MiB
    /// region (`R_MIPS_26`).
    Jump26,
    /// `lui`'s 16 bits (`%hi`, `%got_hi`, ...: the part and relation say).
    Upper16,
    /// An I-type 16-bit signed immediate (`addiu`, loads and stores:
    /// `%lo`, `%gp_rel`, `%got`, ...).
    Low16,
    /// Release 6's `beqzc`, `bnezc`: a 21-bit offset in words
    /// (`R_MIPS_PC21_S2`).
    Branch21,
    /// Release 6's `bc`, `balc`: a 26-bit offset in words
    /// (`R_MIPS_PC26_S2`).
    Branch26,
    /// Release 6's `lwpc`, `addiupc`: a 19-bit offset in words
    /// (`R_MIPS_PC19_S2`).
    PcRelative19,
    /// Release 6's `auipc`: 16 bits, of 64 KiB (`%pcrel_hi`).
    PcRelativeUpper16,
    /// microMIPS's branches: a 16-bit offset in halfwords
    /// (`R_MICROMIPS_PC16_S1`).
    MicroBranch16,
    /// microMIPS's `jal`: 26 bits of a halfword's address in the region
    /// (`R_MICROMIPS_26_S1`).
    MicroJump26,
    /// microMIPS's `beqz16`, `bnez16`: a 7-bit offset in halfwords
    /// (`R_MICROMIPS_PC7_S1`).
    MicroBranch7,
    /// microMIPS's `b16`: a 10-bit offset in halfwords
    /// (`R_MICROMIPS_PC10_S1`).
    MicroBranch10,
    /// microMIPS Release 6's `bc`: a 26-bit offset in halfwords
    /// (`R_MICROMIPS_PC26_S1`).
    MicroBranch26,
    /// microMIPS Release 6's `beqzc`, `bnezc`: a 21-bit offset in halfwords
    /// (`R_MICROMIPS_PC21_S1`).
    MicroBranch21,
    /// Another instruction's operand (by its opcode and index) that holds
    /// an address.
    Other {
        /// The instruction.
        opcode: Opcode,
        /// Its operand.
        operand: u8,
    },
}

/// Each named field, and an instruction's operand with it.
const FIELDS: [(Field, Opcode, usize); 14] = [
    (Field::Branch16, op::BEQ, 2),
    (Field::Jump26, op::JAL, 0),
    (Field::Upper16, op::LUI, 1),
    (Field::Low16, op::ADDIU, 2),
    (Field::Branch21, op::BEQZC, 1),
    (Field::Branch26, op::BC, 0),
    (Field::PcRelative19, op::LWPC, 1),
    (Field::PcRelativeUpper16, op::AUIPC, 1),
    (Field::MicroBranch16, op::micromips::BEQ_MM, 2),
    (Field::MicroJump26, op::micromips::JAL_MM, 0),
    (Field::MicroBranch7, op::micromips::BEQZ16_MM, 1),
    (Field::MicroBranch10, op::micromips::B16_MM, 0),
    (Field::MicroBranch26, op::micromips::BC_MMR6, 0),
    (Field::MicroBranch21, op::micromips::BEQZC_MMR6, 1),
];

/// The ones whose immediates relocations fill (not addresses).
const ABSOLUTE: [Field; 2] = [Field::Upper16, Field::Low16];

/// microMIPS Release 6's compact branches its decoder makes by hand: their
/// operands' registers and offsets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Compact {
    /// `[rt, rs, offset in halfwords]` (`bovc`, `bnvc`).
    RtRsHalf,
    /// `[rs, rt, offset in words]` (`beqc`, `bnec`, and each group's two
    /// register form).
    RsRtWord,
    /// `[rt, offset]`, rs 0, in halfwords (linking) or words.
    Rt { halfwords: bool },
    /// `[r, offset]`, rs and rt both r, in halfwords or words.
    Same { halfwords: bool },
}

/// Release 6's compact branches its decoder chooses among by their fields.
const COMPACT: [Opcode; 19] = [
    op::BOVC,
    op::BEQZALC,
    op::BEQC,
    op::BNVC,
    op::BNEZALC,
    op::BNEC,
    op::BLEZC,
    op::BGEZC,
    op::BGEC,
    op::BGTZC,
    op::BLTZC,
    op::BLTC,
    op::BLEZALC,
    op::BGEZALC,
    op::BGEUC,
    op::BGTZALC,
    op::BLTZALC,
    op::BLTUC,
    op::BGTZ,
];

/// How a microMIPS opcode is a compact branch made by hand, if it is.
fn compact(opcode: Opcode) -> Option<Compact> {
    use op::micromips as m;
    Some(match opcode {
        m::BOVC_MMR6 | m::BNVC_MMR6 => Compact::RtRsHalf,
        m::BEQC_MMR6
        | m::BNEC_MMR6
        | m::BLTC_MMR6
        | m::BGEC_MMR6
        | m::BGEUC_MMR6
        | m::BLTUC_MMR6 => Compact::RsRtWord,
        m::BEQZALC_MMR6 | m::BNEZALC_MMR6 | m::BLEZALC_MMR6 | m::BGTZALC_MMR6 => {
            Compact::Rt { halfwords: true }
        }
        m::BGTZC_MMR6 | m::BLEZC_MMR6 => Compact::Rt { halfwords: false },
        m::BGEZALC_MMR6 | m::BLTZALC_MMR6 => Compact::Same { halfwords: true },
        m::BLTZC_MMR6 | m::BGEZC_MMR6 => Compact::Same { halfwords: false },
        _ => return None,
    })
}

impl Mips {
    /// The tables `opcode` is in, and its index there.
    fn tables_of(opcode: u16) -> Option<(&'static turbonop_tablegen::Target, u16)> {
        let (t, index) = if opcode & MICROMIPS != 0 {
            (&micromips::TARGET, opcode & !MICROMIPS)
        } else {
            (&tables::TARGET, opcode)
        };
        (usize::from(index) < t.instructions.len()).then_some((t, index))
    }

    /// `word` (of `size` bytes; microMIPS's two halfwords, the high first)
    /// as bytes, in the code's order.
    fn put(&self, opcode: u16, word: u64, size: u8, out: &mut [u8]) {
        #[allow(clippy::cast_possible_truncation)] // Halfwords, words.
        let (w, h) = (word as u32, word as u16);
        let half = |h: u16| {
            if self.big_endian {
                h.to_be_bytes()
            } else {
                h.to_le_bytes()
            }
        };
        let bytes: [u8; 4] = match (size, opcode & MICROMIPS != 0) {
            (2, _) => {
                let b = half(h);
                [b[0], b[1], 0, 0]
            }
            #[allow(clippy::cast_possible_truncation)] // Its halves.
            (_, true) => {
                let (a, b) = (half((w >> 16) as u16), half(w as u16));
                [a[0], a[1], b[0], b[1]]
            }
            _ if self.big_endian => w.to_be_bytes(),
            _ => w.to_le_bytes(),
        };
        let n = usize::from(size).min(4);
        if let (Some(o), Some(b)) = (out.get_mut(..n), bytes.get(..n)) {
            o.copy_from_slice(b);
        }
    }

    /// `dext` and `dins` by hand: the first of their encodings that holds
    /// the position and size.
    fn encode_extract_insert(opcode: Opcode, ops: &[Operand]) -> Result<u64, EncodeError> {
        let (forms, insert) = match DEXT_DINS.iter().position(|(o, _)| *o == opcode) {
            Some(k) => (DEXT_DINS[k].1, k == 1),
            None => return Err(EncodeError::InvalidOperands),
        };
        let [
            Operand::Reg(rt),
            Operand::Reg(rs),
            Operand::Imm(pos),
            Operand::Imm(size),
        ] = *ops
        else {
            return Err(EncodeError::InvalidOperands);
        };
        for (k, form) in forms.iter().enumerate() {
            // (Each form's lsb and msbd fields, as LLVM's DecodeDEXT and
            // DecodeDINS read them.)
            let (lsb, msbd) = match (insert, k) {
                (false, 0) => (pos, size - 1),
                (false, 1) => (pos, size - 33),
                (false, _) => (pos - 32, size - 1),
                (true, 0) => (pos, pos + size - 1),
                (true, 1) => (pos, pos + size - 33),
                (true, _) => (pos - 32, pos + size - 33),
            };
            if !(0..32).contains(&lsb) || !(0..32).contains(&msbd) || rt.n >= 32 || rs.n >= 32 {
                continue;
            }
            let inst = form.inst();
            let word = inst.value
                | u64::from(rs.n) << 21
                | u64::from(rt.n) << 16
                | msbd.cast_unsigned() << 11
                | lsb.cast_unsigned() << 6;
            #[allow(clippy::cast_possible_truncation)] // A word.
            if decode_word(opcode.0, word as u32, 4, None).operands() == ops {
                return Ok(word);
            }
        }
        Err(EncodeError::OutOfRange { operand: 2 })
    }

    /// microMIPS Release 6's compact branches by hand (as
    /// `micromips_by_hand` decodes them).
    fn encode_compact(
        opcode: Opcode,
        how: Compact,
        ops: &[Operand],
        skip: Option<usize>,
    ) -> Result<u64, EncodeError> {
        let bad = EncodeError::InvalidOperands;
        let reg = |k: usize| match ops.get(k) {
            Some(Operand::Reg(r)) if r.file == crate::files::GPR && r.n < 32 => Ok(u64::from(r.n)),
            _ => Err(bad),
        };
        let last = ops.len().checked_sub(1).ok_or(bad)?;
        let (rt, rs, halfwords) = match how {
            Compact::RtRsHalf => (reg(0)?, reg(1)?, true),
            Compact::RsRtWord => (reg(1)?, reg(0)?, false),
            Compact::Rt { halfwords } => (reg(0)?, 0, halfwords),
            Compact::Same { halfwords } => (reg(0)?, reg(0)?, halfwords),
        };
        let offset = if skip == Some(last) {
            0
        } else {
            let Some(Operand::Imm(v)) = ops.get(last) else {
                return Err(bad);
            };
            #[allow(clippy::cast_possible_truncation)] // < 8.
            let operand = last as u8;
            let unit = if halfwords { 2 } else { 4 };
            let x = v.wrapping_sub(4);
            if x % unit != 0 {
                return Err(EncodeError::Misaligned { operand });
            }
            let o = x / unit;
            if i16::try_from(o).is_err() {
                return Err(EncodeError::OutOfRange { operand });
            }
            o.cast_unsigned() & 0xFFFF
        };
        let (_, index) = Self::tables_of(opcode.0).ok_or(bad)?;
        let inst = micromips::TARGET
            .instructions
            .get(usize::from(index))
            .ok_or(bad)?;
        let word = inst.value | rt << 21 | rs << 16 | offset;
        #[allow(clippy::cast_possible_truncation)] // A word.
        let back = decode_word(opcode.0, word as u32, 4, skip);
        let same = back.index() == index
            && back.operands().len() == ops.len()
            && back
                .operands()
                .iter()
                .zip(ops)
                .enumerate()
                .all(|(k, (a, b))| skip == Some(k) || a == b);
        if same { Ok(word) } else { Err(bad) }
    }
}

impl Rules for Mips {
    type Field = Field;

    #[inline]
    fn tables(&self, opcode: u16) -> Option<(&'static turbonop_tablegen::Target, u16)> {
        Self::tables_of(opcode)
    }

    #[inline]
    fn any_tables(&self) -> &'static turbonop_tablegen::Target {
        &tables::TARGET
    }

    fn operands(&self, opcode: u16, word: u64, skip: Option<usize>) -> Instruction {
        #[allow(clippy::cast_possible_truncation)] // A word.
        decode_word(opcode, word as u32, self.size(opcode), skip)
    }

    fn encode_operands(
        &self,
        opcode: u16,
        ops: &[Operand],
        skip: Option<usize>,
    ) -> Result<u64, EncodeError> {
        let o = Opcode(opcode);
        if DEXT_DINS.iter().any(|(d, _)| *d == o) {
            return Self::encode_extract_insert(o, ops);
        }
        if let Some(how) = compact(o) {
            return Self::encode_compact(o, how, ops, skip);
        }
        let (t, index) = Self::tables_of(opcode).ok_or(EncodeError::InvalidOperands)?;
        engine::encode_operands(t, index, ops, skip)
    }

    fn by_hand(&self, opcode: u16) -> bool {
        let o = Opcode(opcode);
        compact(o).is_some() || DEXT_DINS.iter().any(|(d, _)| *d == o)
    }

    fn decode(&self, word: u64, size: u8) -> Option<(u16, Instruction)> {
        let micro = self.features.has(feature_ids::MICROMIPS);
        let mut bytes = [0u8; 4];
        self.put(if micro { MICROMIPS } else { 0 }, word, size, &mut bytes);
        let i = crate::decode(
            bytes.get(..usize::from(size))?,
            self.big_endian,
            &self.features,
        )
        .ok()?;
        (i.size() == size).then(|| (i.opcode().0, i.decoded()))
    }

    /// (Release 6's compact branches are what their decoders make of
    /// each group's encoding, whatever table its members are in: whether
    /// the configuration has one, decoding it says.)
    fn supported(&self, opcode: u16) -> bool {
        let micro = opcode & MICROMIPS != 0;
        micro == self.features.has(feature_ids::MICROMIPS)
            && Self::tables_of(opcode).is_some_and(|(t, index)| {
                engine::available(t, index, &self.features.0)
                    || compact(Opcode(opcode)).is_some()
                    || (COMPACT.contains(&Opcode(opcode))
                        && self.features.has(feature_ids::MIPS32R6))
            })
    }

    fn address(&self, opcode: u16, k: usize) -> Option<Address> {
        let (t, index) = Self::tables_of(opcode)?;
        let inst = t.instructions.get(usize::from(index))?;
        if let Some(pc) = inst.pc_relative
            && usize::from(pc.operand) == k
        {
            return Some(Address::Computed(pc));
        }
        // (As `branch_target` has them.)
        let kind = t.kinds.get(usize::from(inst.ops.get(k)?.kind))?;
        match kind.print {
            Print::Branch => {
                let micro = opcode & MICROMIPS != 0;
                let bias = if micro && !matches!(kind.decode, Decode::BranchPlus4 { .. }) {
                    i64::from(inst.size)
                } else {
                    0
                };
                Some(Address::Relative {
                    bias,
                    wrap32: false,
                })
            }
            Print::AbsBranch => {
                let bits = match kind.decode {
                    Decode::UImmLsl { bits, arg } => bits + u32::try_from(arg).ok()?,
                    _ => 28,
                };
                Some(Address::Region {
                    bits: u8::try_from(bits).ok()?,
                })
            }
            _ => None,
        }
    }

    fn field(&self, opcode: u16, k: usize) -> Option<Field> {
        let named = FIELDS
            .iter()
            .find(|(_, o, j)| engine::same_field(self, (opcode, k), (o.0, *j)))
            .map(|f| f.0);
        if self.address(opcode, k).is_some() {
            // (A compact branch made by hand: its own.)
            let named = named.filter(|_| !self.by_hand(opcode));
            return Some(named.unwrap_or(Field::Other {
                opcode: Opcode(opcode),
                operand: u8::try_from(k).ok()?,
            }));
        }
        named.filter(|f| ABSOLUTE.contains(f))
    }

    fn representative(&self, field: Field) -> Option<(u16, usize)> {
        match field {
            Field::Other { opcode, operand } => Some((opcode.0, usize::from(operand))),
            _ => FIELDS
                .iter()
                .find(|f| f.0 == field)
                .map(|&(_, o, k)| (o.0, k)),
        }
    }

    #[inline]
    fn field_offset(&self, _: Field) -> u32 {
        0
    }

    fn write(&self, opcode: u16, word: u64, out: &mut [u8]) {
        self.put(opcode, word, self.size(opcode), out);
    }

    fn read(&self, opcode: u16, bytes: &[u8]) -> u64 {
        let half = |k: usize| -> u64 {
            bytes.get(k..k + 2).map_or(0, |b| {
                let b = [b[0], b[1]];
                u64::from(if self.big_endian {
                    u16::from_be_bytes(b)
                } else {
                    u16::from_le_bytes(b)
                })
            })
        };
        match (self.size(opcode), opcode & MICROMIPS != 0) {
            (2, _) => half(0),
            (_, true) => half(0) << 16 | half(2),
            _ if self.big_endian => half(0) << 16 | half(2),
            _ => half(2) << 16 | half(0),
        }
    }
}

/// `sll $0, $0, 0`; microMIPS's 16-bit `move $0, $0`.
const NOP: u32 = 0;
const MICRO_NOP16: u16 = 0x0C00;

impl Encode for Mips {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a branch's or jump's target, and a PC-relative
    /// instruction's address, a reference (`symbols.number` at the
    /// instruction, else `symbols.address` of the address); `lui`'s 16
    /// bits and an I-type 16-bit signed immediate, one where
    /// `symbols.number` gives one.
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        place: u64,
        symbols: &S,
    ) -> MachineInstruction {
        MachineInstruction(engine::machine_instruction(
            self,
            i.opcode().0,
            u64::from(i.word()),
            place,
            symbols,
        ))
    }

    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Field>)>(
        &self,
        _: &(),
        m: &MachineInstruction,
        place: u64,
        resolver: &R,
        out: &mut [u8],
        fixups: F,
    ) -> Result<EncodedInstruction, EncodeError> {
        let opcode = m.0.opcode();
        let (word, size) = engine::encode(self, &m.0, place, resolver, out, fixups)?;
        let mut bytes = [0; 4];
        self.put(opcode, word, size, &mut bytes);
        Ok(EncodedInstruction {
            bytes,
            index: opcode,
            size,
            big: self.big_endian,
        })
    }

    fn patch(
        &self,
        fixup: &Fixup<Field>,
        place: u64,
        value: i64,
        bytes: &mut [u8],
    ) -> Result<(), EncodeError> {
        engine::patch(self, fixup, place, value, bytes)
    }

    /// `sll $0, $0, 0`s; in microMIPS code, a 16-bit `move $0, $0` for 2
    /// bytes left.
    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        let micro = self.features.has(feature_ids::MICROMIPS);
        if !out.len().is_multiple_of(2) || (!out.len().is_multiple_of(4) && !micro) {
            return Err(EncodeError::Unsupported);
        }
        let (words, rest) = out.as_chunks_mut::<4>();
        for w in words {
            *w = NOP.to_le_bytes();
        }
        if rest.len() == 2 {
            rest.copy_from_slice(&if self.big_endian {
                MICRO_NOP16.to_be_bytes()
            } else {
                MICRO_NOP16.to_le_bytes()
            });
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &(), m: &MachineInstruction) -> Lengths {
        Lengths::exactly(u32::from(self.size(m.0.opcode())))
    }
}
