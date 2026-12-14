//! Encoding: machine instructions back to bytes ([`turbonop_isa::Encode`]),
//! by `turbonop-tablegen`'s encoder over the same tables that decode them;
//! and [`RiscV::compress`], a full instruction's compressed form.

use turbonop_isa::{Encode, EncodeError, Fixup, Lengths, Resolver, Symbolizer};
use turbonop_tablegen::encode::{self as engine, Address, MachineOperand, Rules};
use turbonop_tablegen::{Build, Instruction, Operand, Reg};

use crate::{EncodedInstruction, Features, Opcode, RiscV, opcodes as op, tables};

turbonop_tablegen::machine_instruction!(RiscV {
    features: Features::none()
});

/// Where in a RISC-V instruction a reference's value goes (each a field's
/// layout: the format crates map them, with the reference's part, to
/// relocations). Every field is in the instruction's first 4 bytes: a
/// fixup's offset is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Field {
    /// B-type: a conditional branch's 13-bit offset (`R_RISCV_BRANCH`).
    Branch,
    /// J-type: `jal`'s 21-bit offset (`R_RISCV_JAL`).
    Jump,
    /// U-type, absolute: `lui`'s 20 bits (`%hi`).
    Upper,
    /// U-type, PC-relative: `auipc`'s 20 bits (`%pcrel_hi`, `%got_pcrel_hi`).
    PcRelativeUpper,
    /// I-type: 12 bits at 31:20 (`addi`, loads, `jalr`: `%lo`, `%pcrel_lo`).
    LowI,
    /// S-type: 12 bits at 31:25 and 11:7 (stores: `%lo`, `%pcrel_lo`).
    LowS,
    /// CB: a compressed branch's 9-bit offset (`R_RISCV_RVC_BRANCH`).
    CompressedBranch,
    /// CJ: a compressed jump's 12-bit offset (`R_RISCV_RVC_JUMP`).
    CompressedJump,
    /// `c.lui`'s 6 bits (`R_RISCV_RVC_LUI`).
    CompressedUpper,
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
const FIELDS: [(Field, Opcode, usize); 9] = [
    (Field::Branch, op::BEQ, 2),
    (Field::Jump, op::JAL, 1),
    (Field::Upper, op::LUI, 1),
    (Field::PcRelativeUpper, op::AUIPC, 1),
    (Field::LowI, op::ADDI, 2),
    (Field::LowS, op::SW, 2),
    (Field::CompressedBranch, op::C_BEQZ, 1),
    (Field::CompressedJump, op::C_J, 0),
    (Field::CompressedUpper, op::C_LUI, 1),
];

/// The ones whose immediates relocations fill (not addresses).
const ABSOLUTE: [Field; 4] = [
    Field::Upper,
    Field::LowI,
    Field::LowS,
    Field::CompressedUpper,
];

impl Rules for RiscV {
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
        #[allow(clippy::cast_possible_truncation)] // 2 or 4 bytes.
        let bytes = (word as u32).to_le_bytes();
        let i = crate::decode(bytes.get(..usize::from(size))?, &self.features).ok()?;
        Some((i.opcode().0, i.decoded()))
    }

    fn supported(&self, opcode: u16) -> bool {
        engine::available(&tables::TARGET, opcode, &self.features.0)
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
        kind.target.then_some(Address::Relative {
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

    fn write(&self, opcode: u16, word: u64, out: &mut [u8]) {
        let size = usize::from(self.size(opcode));
        #[allow(clippy::cast_possible_truncation)] // 2 or 4 bytes.
        let bytes = (word as u32).to_le_bytes();
        if let (Some(out), Some(bytes)) = (out.get_mut(..size), bytes.get(..size)) {
            out.copy_from_slice(bytes);
        }
    }

    fn read(&self, opcode: u16, bytes: &[u8]) -> u64 {
        let size = usize::from(self.size(opcode));
        let mut b = [0u8; 4];
        if let (Some(to), Some(from)) = (b.get_mut(..size), bytes.get(..size)) {
            to.copy_from_slice(from);
        }
        u64::from(u32::from_le_bytes(b))
    }
}

/// `addi x0, x0, 0`, and `c.nop`.
const NOP: u32 = 0x0000_0013;
const C_NOP: u16 = 0x0001;

impl Encode for RiscV {
    type MachineInstruction = MachineInstruction;
    type Field = Field;

    /// Its operands; a branch's or jump's target, and `auipc`'s address,
    /// a reference (`symbols.number` at the instruction, else
    /// `symbols.address` of the address); a `lui`'s, `c.lui`'s, and an
    /// I- or S-type 12-bit immediate, one where `symbols.number` gives one.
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
        #[allow(clippy::cast_possible_truncation)] // 2 or 4 bytes.
        Ok(EncodedInstruction {
            bytes: (word as u32).to_le_bytes(),
            index: m.0.opcode(),
            full_form: 0,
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

    /// `addi x0, x0, 0`s, and a `c.nop` for 2 bytes left (with C, or
    /// Zca, on).
    fn padding(&self, _: &(), out: &mut [u8]) -> Result<(), EncodeError> {
        let compressed = self.features.has(crate::feature_ids::ZCA);
        if !out.len().is_multiple_of(2) || (!out.len().is_multiple_of(4) && !compressed) {
            return Err(EncodeError::Unsupported);
        }
        let (words, rest) = out.as_chunks_mut::<4>();
        for w in words {
            *w = NOP.to_le_bytes();
        }
        if rest.len() == 2 {
            rest.copy_from_slice(&C_NOP.to_le_bytes());
        }
        Ok(())
    }

    #[inline]
    fn lengths(&self, _: &(), m: &MachineInstruction) -> Lengths {
        Lengths::exactly(u32::from(self.size(m.0.opcode())))
    }
}

impl RiscV {
    /// `m`'s compressed form, if it has one with these features on (the
    /// first, in the tables' order, whose operands it can take): the
    /// inverse of [`crate::uncompress`]. `None` if it has none, or is
    /// compressed already.
    #[must_use]
    pub fn compress(&self, m: &MachineInstruction) -> Option<MachineInstruction> {
        let t = &tables::TARGET;
        let full = m.operands();
        for u in t.uncompress.iter().filter(|u| u.to == m.0.opcode()) {
            if !self.features.0.satisfies(t, u.pred) || u.build.len() != full.len() {
                continue;
            }
            let Some(from) = t.instructions.get(usize::from(u.from)) else {
                continue;
            };
            // Its operands: each the full form's it builds, the rest as
            // their tied operands.
            let n = from.ops.len();
            let mut ops = [None::<MachineOperand>; turbonop_tablegen::MAX_OPERANDS];
            let mut fits = n <= ops.len();
            for (b, &o) in u.build.iter().zip(full.iter()) {
                match *b {
                    Build::From(s) => match ops.get_mut(usize::from(s)) {
                        Some(slot @ None) => *slot = Some(o),
                        Some(Some(x)) => fits &= *x == o,
                        None => fits = false,
                    },
                    Build::Reg(r) => fits &= o == MachineOperand::Register(r),
                    Build::Imm(v) => fits &= o == MachineOperand::Immediate(v),
                }
            }
            if !fits {
                continue;
            }
            // (Tied either way: `c.addi`'s destination is its source.)
            for (k, op) in from.ops.iter().enumerate() {
                if let Some(j) = op.tied.map(usize::from) {
                    match (ops[k], ops.get(j).copied().flatten()) {
                        (None, Some(o)) => ops[k] = Some(o),
                        (Some(o), None) if j < ops.len() => ops[j] = Some(o),
                        _ => {}
                    }
                }
            }
            // (And those no field holds: their one value.)
            for (k, op) in from.ops.iter().enumerate() {
                if ops[k].is_none()
                    && let Some(kind) = t.kinds.get(usize::from(op.kind))
                {
                    let file = kind
                        .class
                        .and_then(|c| t.classes.get(usize::from(c)))
                        .map(|c| c.file);
                    ops[k] = match (kind.decode, file) {
                        (turbonop_tablegen::Decode::RegSingle(n), Some(file)) => u8::try_from(n)
                            .ok()
                            .map(|n| MachineOperand::Register(Reg::new(file, n))),
                        (turbonop_tablegen::Decode::Fixed(v), _) => {
                            Some(MachineOperand::Immediate(v))
                        }
                        _ => None,
                    };
                }
            }
            let mut operands = [MachineOperand::Immediate(0); turbonop_tablegen::MAX_OPERANDS];
            let mut numbers = [Operand::Imm(0); turbonop_tablegen::MAX_OPERANDS];
            if !ops[..n]
                .iter()
                .zip(&mut operands)
                .all(|(o, slot)| o.map(|o| *slot = o).is_some())
            {
                continue;
            }
            let Ok(c) = MachineInstruction::new(Opcode(u.from), &operands[..n]) else {
                continue;
            };
            // (It must uncompress to `m`: its checks.)
            for (slot, o) in numbers.iter_mut().zip(c.operands().iter()) {
                *slot = match *o {
                    MachineOperand::Register(r) => Operand::Reg(r),
                    MachineOperand::Immediate(v) => Operand::Imm(v),
                    MachineOperand::Reference(_) => Operand::Imm(0),
                };
            }
            let numbers = &numbers[..n];
            let reference = c.0.reference().map(|r| r.0);
            let passes = u.checks.iter().all(|check| {
                // (A reference's value isn't known: its checks are the
                // encoder's.)
                let on_reference = match *check {
                    turbonop_tablegen::Check::ImmFits(a, _)
                    | turbonop_tablegen::Check::Imm(a, _) => Some(usize::from(a)) == reference,
                    _ => false,
                };
                on_reference || turbonop_tablegen::passes(t, numbers, core::slice::from_ref(check))
            });
            if passes {
                return Some(c);
            }
        }
        None
    }
}
