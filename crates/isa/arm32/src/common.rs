//! Operands in the form common to every instruction set
//! ([`turbonop_isa::Operands`]).

use turbonop_isa::{Access, Immediate, MemoryAccess, Operand};

use crate::access::Expanded;
use crate::effects::{Form, What};
use crate::operand::{Kind, Layout, Spec, operand};
use crate::{Condition, EncodedInstruction, MachineOperand, Register, specs};

/// An instruction's operands, one at a time, in its template's order.
struct Common {
    i: EncodedInstruction,
    address: u64,
    memory: Option<MemoryAccess<Register>>,
    /// The operand next (its index in the encoding's).
    at: usize,
    /// The register operand among those the encoding names next.
    named: usize,
    /// A list's registers left.
    list: Option<(Expanded, Access)>,
}

impl Iterator for Common {
    type Item = Operand<Register>;

    fn next(&mut self) -> Option<Operand<Register>> {
        let named = self.i.effects().registers;
        let specs = specs(self.i.opcode);
        loop {
            if let Some((list, access)) = &mut self.list {
                if let Some(r) = list.next() {
                    return Some(Operand::Register(r, *access));
                }
                self.list = None;
            }
            // (Those the text names alone, SP, are before their operand.)
            if let Some(n) = named.get(self.named)
                && usize::from(n.operand) <= self.at
            {
                self.named += 1;
                if n.what != What::Sp {
                    self.at = self.at.max(usize::from(n.operand) + 1);
                }
                if n.address {
                    if let Some(m) = self.memory.take() {
                        return Some(Operand::Memory(m));
                    }
                    continue;
                }
                let access = match n.access {
                    1 => Access::READ,
                    2 => Access::WRITE,
                    _ => Access::READ_WRITE,
                };
                self.list = Some((self.i.expand(n), access));
                continue;
            }
            let spec = specs.get(self.at)?;
            self.at += 1;
            if let Some(o) = self.other(spec) {
                return Some(o);
            }
        }
    }
}

impl Common {
    /// An operand that isn't a register's; `None`, if it's part of
    /// another (an address's offset).
    fn other(&mut self, spec: &Spec) -> Option<Operand<Register>> {
        let (w, thumb) = (self.i.word(), self.i.thumb());
        let form = self.i.effects().form;
        let addresses = !matches!(form, Form::None | Form::Literal | Form::Multiple);
        match spec.kind {
            Kind::Label => {
                let layout = Layout::of(spec.param);
                let at = layout.target(w, self.address & !1, thumb);
                Some(if layout.is_branch() {
                    Operand::Target(at)
                } else {
                    match self.memory.take() {
                        Some(m) => Operand::Memory(m),
                        None => Operand::Address(at),
                    }
                })
            }
            Kind::Immediate | Kind::SignedImmediate | Kind::BitfieldWidth => {
                if addresses {
                    return None;
                }
                let MachineOperand::Immediate(value) = operand(spec, w, 0, thumb) else {
                    return None;
                };
                let bits = spec
                    .fields
                    .iter()
                    .map(|&(hi, lo)| hi.saturating_sub(lo) + 1)
                    .sum();
                Some(Operand::Immediate(Immediate { value, bits }))
            }
            Kind::Shift | Kind::Subtract | Kind::Writeback if addresses => None,
            Kind::Writeback => None,
            // (Always: as if there were none.)
            Kind::Condition
                if matches!(
                    operand(spec, w, 0, thumb),
                    MachineOperand::Condition(Condition::Al)
                ) =>
            {
                None
            }
            _ => Some(Operand::Other),
        }
    }
}

impl EncodedInstruction {
    /// Its operands, at `address`; `it`, the condition an IT block gives
    /// it.
    pub(crate) fn common_operands(
        &self,
        it: Option<Condition>,
        address: u64,
    ) -> impl Iterator<Item = Operand<Register>> + use<> {
        Common {
            i: *self,
            address,
            memory: self.memory(it, address),
            at: 0,
            named: 0,
            list: None,
        }
    }
}
