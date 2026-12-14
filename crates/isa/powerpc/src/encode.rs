//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]),
//! by `turbonop-tablegen`'s encoder over the same tables that decode them.
//! A prefixed instruction is its prefix word, then its suffix, each in the
//! code's byte order.

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Resolver, Symbolizer};
use turbonop_tablegen::Instruction;
use turbonop_tablegen::encode::{self as engine, Address, Rules};

use crate::{EncodedInstruction, Features, Opcode, PowerPc, opcodes as op, tables};

turbonop_tablegen::machine_instruction!(PowerPc {
    features: Features {
        set: turbonop_tablegen::Features::none(),
        ppc64: true,
    },
    big_endian: false,
});

/// Where in a PowerPC instruction a reference's value goes (each a
/// field's layout: the format crates map them, with the reference's part,
/// to relocations). A 16-bit field's first byte is the instruction's third
/// when it is big-endian (as `R_PPC_ADDR16_*` have it); every other
/// fixup's offset is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// `b`, `bl`: a 24-bit offset in words (`R_PPC_REL24`).
    Branch24,
    /// `ba`, `bla`: a 24-bit absolute address in words (`R_PPC_ADDR24`).
    AbsoluteBranch24,
    /// `bc` and its kin: a 14-bit offset in words (`R_PPC_REL14`).
    Branch14,
    /// `bca` and its kin: a 14-bit absolute address in words
    /// (`R_PPC_ADDR14`).
    AbsoluteBranch14,
    /// A prefixed instruction's PC-relative 34 bits (`R_PPC64_PCREL34`).
    PcRelative34,
    /// A prefixed instruction's absolute 34 bits (`R_PPC64_D34`).
    Immediate34,
    /// D-form: 16 signed bits (`addi`, `addis`, loads and stores: `@l`,
    /// `@ha`, `@toc@l`: the reference's part and relation say which).
    Immediate16,
    /// 16 unsigned bits (`ori`, `oris`, `andi.`).
    Unsigned16,
    /// DS-form: 14 bits of a multiple of 4 (`ld`, `std`: `@l`, `@toc@l`).
    Ds14,
    /// DQ-form: 12 bits of a multiple of 16 (`lxv`, `stxv`).
    Dq12,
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
    (Field::Branch24, op::B, 0),
    (Field::AbsoluteBranch24, op::BA, 0),
    (Field::Branch14, op::GBC, 2),
    (Field::AbsoluteBranch14, op::GBCA, 2),
    (Field::PcRelative34, op::PLDPC, 1),
    (Field::Immediate34, op::PLD, 1),
    (Field::Immediate16, op::ADDI, 2),
    (Field::Unsigned16, op::ORI, 2),
    (Field::Ds14, op::LD, 1),
    (Field::Dq12, op::LXV, 1),
];

/// The ones whose immediates relocations fill (not addresses).
const ABSOLUTE: [Field; 5] = [
    Field::Immediate34,
    Field::Immediate16,
    Field::Unsigned16,
    Field::Ds14,
    Field::Dq12,
];

impl Rules for PowerPc {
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

    fn decode(&self, word: u64, size: u8) -> Option<(u16, Instruction)> {
        let mut bytes = [0u8; 8];
        self.put(word, size, &mut bytes);
        let i = crate::decode(
            bytes.get(..usize::from(size))?,
            self.big_endian,
            &self.features,
        )
        .ok()?;
        (i.size() == size).then(|| (i.opcode().0, i.decoded()))
    }

    fn supported(&self, opcode: u16) -> bool {
        engine::available(&tables::TARGET, opcode, &self.features.set)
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
        let wrap32 = !self.features.is_64_bit();
        match kind.print {
            turbonop_tablegen::Print::Branch => Some(Address::Relative { bias: 0, wrap32 }),
            turbonop_tablegen::Print::AbsBranch => Some(Address::Absolute { wrap32 }),
            _ => None,
        }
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

    fn field_offset(&self, field: Field) -> u32 {
        match field {
            Field::Immediate16 | Field::Unsigned16 | Field::Ds14 | Field::Dq12
                if self.big_endian =>
            {
                2
            }
            _ => 0,
        }
    }

    fn write(&self, opcode: u16, word: u64, out: &mut [u8]) {
        self.put(word, self.size(opcode), out);
    }

    fn read(&self, opcode: u16, bytes: &[u8]) -> u64 {
        let word = |at: usize| -> u64 {
            bytes.get(at..at + 4).map_or(0, |b| {
                let b = [b[0], b[1], b[2], b[3]];
                u64::from(if self.big_endian {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                })
            })
        };
        if self.size(opcode) == 8 {
            word(0) << 32 | word(4)
        } else {
            word(0)
        }
    }
}

impl PowerPc {
    /// `word` (of `size` bytes: a prefixed one's prefix its high half) as
    /// bytes, in the code's order.
    fn put(&self, word: u64, size: u8, out: &mut [u8]) {
        #[allow(clippy::cast_possible_truncation)] // Words.
        let words = if size == 8 {
            [(word >> 32) as u32, word as u32]
        } else {
            [word as u32, 0]
        };
        for (k, w) in words.iter().take(usize::from(size / 4)).enumerate() {
            if let Some(o) = out.get_mut(k * 4..k * 4 + 4) {
                o.copy_from_slice(&if self.big_endian {
                    w.to_be_bytes()
                } else {
                    w.to_le_bytes()
                });
            }
        }
    }
}

/// `ori 0, 0, 0`.
const NOP: u32 = 0x6000_0000;

impl Encode for PowerPc {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a branch's target, and a prefixed PC-relative
    /// instruction's address, a reference (`symbols.number` at its field,
    /// else `symbols.address` of the address); a 16-bit D-, DS-, or DQ-form
    /// immediate, or a prefixed one's 34 bits, one where `symbols.number`
    /// gives one (at its field: the instruction's third byte, big-endian).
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
            i.word(),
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
        let (word, size) = engine::encode(self, &m.0, place, resolver, out, fixups)?;
        let mut bytes = [0; 8];
        self.put(word, size, &mut bytes);
        Ok(EncodedInstruction {
            bytes,
            index: m.0.opcode(),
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

    /// `ori 0, 0, 0`s.
    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        if !out.len().is_multiple_of(4) {
            return Err(EncodeError::Unsupported);
        }
        for w in out.as_chunks_mut::<4>().0 {
            *w = if self.big_endian {
                NOP.to_be_bytes()
            } else {
                NOP.to_le_bytes()
            };
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &(), m: &MachineInstruction) -> Lengths {
        Lengths::exactly(u32::from(self.size(m.0.opcode())))
    }
}
