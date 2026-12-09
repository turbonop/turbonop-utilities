//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]),
//! by `turbonop-tablegen`'s encoder over the same tables that decode them.

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Resolver, Symbolizer};
use turbonop_tablegen::Instruction;
use turbonop_tablegen::encode::{self as engine, Address, Rules};

use crate::{EncodedInstruction, Features, LoongArch, Opcode, opcodes as op, tables};

turbonop_tablegen::machine_instruction!(LoongArch {
    features: Features(turbonop_tablegen::Features::none())
});

/// Where in a LoongArch instruction a reference's value goes (each a
/// field's layout: the format crates map them, with the reference's part,
/// to relocations). Every field is in the word: a fixup's offset is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `beq` and its kin: a 16-bit offset in words (`R_LARCH_B16`).
    Branch16,
    /// `beqz`, `bnez`, `bceqz`, `bcnez`: a 21-bit offset in words
    /// (`R_LARCH_B21`).
    Branch21,
    /// `b`, `bl`: a 26-bit offset in words (`R_LARCH_B26`).
    Branch26,
    /// `pcaddi`: a 20-bit offset in words.
    PcAdd20,
    /// `pcalau12i`: a 20-bit offset in 4 KiB pages, from the instruction's
    /// page (`%pc_hi20`, [`Part::Page`](turbonop_isa::Part::Page)).
    PcPage20,
    /// `pcaddu12i`: a 20-bit offset in 4 KiB (`%pcrel_20`).
    PcAddUpper12,
    /// `pcaddu18i`: a 20-bit offset in 256 KiB (`%call36`'s first half).
    PcAddUpper18,
    /// `lu12i.w`, `lu32i.d`: 20 signed bits at 24:5 (`%abs_hi20`,
    /// `%abs64_lo20`: the reference's part says which).
    Immediate20,
    /// `addi.w`/`.d`, `lu52i.d`, loads and stores: 12 signed bits at 21:10
    /// (`%pc_lo12`, `%abs64_hi12`).
    Immediate12,
    /// `ori`, `andi`: 12 unsigned bits at 21:10 (`%abs_lo12`).
    Unsigned12,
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
const FIELDS: [(Field, Opcode, usize); 10] = [
    (Field::Branch16, op::BEQ, 2),
    (Field::Branch21, op::BEQZ, 1),
    (Field::Branch26, op::B, 0),
    (Field::PcAdd20, op::PCADDI, 1),
    (Field::PcPage20, op::PCALAU12I, 1),
    (Field::PcAddUpper12, op::PCADDU12I, 1),
    (Field::PcAddUpper18, op::PCADDU18I, 1),
    (Field::Immediate20, op::LU12I_W, 1),
    (Field::Immediate12, op::ADDI_D, 2),
    (Field::Unsigned12, op::ORI, 2),
];

/// The ones whose immediates relocations fill (not addresses).
const ABSOLUTE: [Field; 3] = [Field::Immediate20, Field::Immediate12, Field::Unsigned12];

impl Rules for LoongArch {
    type Field = Field;

    #[inline]
    fn tables(&self, opcode: u16) -> Option<(&'static turbonop_tablegen::Target, u16)> {
        (usize::from(opcode) < tables::TARGET.instructions.len())
            .then_some((&tables::TARGET, opcode))
    }

    #[inline]
    fn any_tables(&self) -> &'static turbonop_tablegen::Target {
        &tables::TARGET
    }

    fn decode(&self, word: u64, _: u8) -> Option<(u16, Instruction)> {
        #[allow(clippy::cast_possible_truncation)] // A word.
        let i = crate::decode(&(word as u32).to_le_bytes(), &self.features).ok()?;
        Some((i.opcode().0, i.decoded()))
    }

    /// (`amswap.w` too where `ud` is: the decoder makes the one of the
    /// other, whatever the features, as LLVM's does.)
    fn supported(&self, opcode: u16) -> bool {
        let available = |o: Opcode| engine::available(&tables::TARGET, o.0, &self.features.0);
        available(Opcode(opcode)) || (opcode == op::AMSWAP_W.0 && available(op::UD))
    }

    fn address(&self, opcode: u16, k: usize) -> Option<Address> {
        let inst = tables::TARGET.instructions.get(usize::from(opcode))?;
        if let Some(pc) = inst.pc_relative
            && usize::from(pc.operand) == k
        {
            return Some(Address::Computed(pc));
        }
        let kind = tables::TARGET
            .kinds
            .get(usize::from(inst.ops.get(k)?.kind))?;
        (kind.print == turbonop_tablegen::Print::Branch).then_some(Address::Relative {
            bias: 0,
            wrap32: false,
        })
    }

    fn field(&self, opcode: u16, k: usize) -> Option<Field> {
        let named = FIELDS
            .iter()
            .find(|(_, o, j)| engine::same_field(self, (opcode, k), (o.0, *j)))
            .map(|f| f.0);
        if self.address(opcode, k).is_some() {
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

    fn write(&self, _: u16, word: u64, out: &mut [u8]) {
        #[allow(clippy::cast_possible_truncation)] // A word.
        if let Some(out) = out.first_chunk_mut::<4>() {
            *out = (word as u32).to_le_bytes();
        }
    }

    fn read(&self, _: u16, bytes: &[u8]) -> u64 {
        bytes
            .first_chunk::<4>()
            .map_or(0, |b| u64::from(u32::from_le_bytes(*b)))
    }
}

/// `andi $zero, $zero, 0`.
const NOP: u32 = 0x0340_0000;

impl Encode for LoongArch {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a branch's target, and a PC-relative instruction's
    /// address, a reference (`symbols.number` at the instruction, else
    /// `symbols.address` of the address; `pcalau12i`'s a
    /// [`Part::Page`](turbonop_isa::Part::Page)); a 20- or 12-bit
    /// immediate, one where `symbols.number` gives one.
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
        let (word, _) = engine::encode(self, &m.0, place, resolver, out, fixups)?;
        #[allow(clippy::cast_possible_truncation)] // A word.
        Ok(EncodedInstruction {
            bytes: (word as u32).to_le_bytes(),
            index: m.0.opcode(),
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

    /// `andi $zero, $zero, 0`s.
    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        if !out.len().is_multiple_of(4) {
            return Err(EncodeError::Unsupported);
        }
        for w in out.as_chunks_mut::<4>().0 {
            *w = NOP.to_le_bytes();
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &(), _: &MachineInstruction) -> Lengths {
        Lengths::exactly(4)
    }
}
