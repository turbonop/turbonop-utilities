//! RISC-V as [`turbonop_isa`] sees it: the decoder ([`RiscV`]), and its
//! instructions' control flow, attributes, registers, memory, operands,
//! and text.
//!
//! What LLVM's tables don't say, said here: how control leaves `jal` and
//! `jalr` (by their registers: the return address stack's hints); that
//! floating-point arithmetic writes FFLAGS and, with a dynamic rounding
//! mode, reads FRM; which CSRs CSR instructions read and write (FFLAGS,
//! FRM, FCSR's, VL's, and VTYPE's among them; the rest, the CSRs as a
//! whole: [`Register::Csrs`]); and that a CSR above user level is
//! privileged.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, BitSet, Bits, ControlFlow, DecodeError, FlowKind,
    Format, Isa, Memory, MemoryAccess, Names, Operand as IsaOperand, Operands, OtherBits,
    RegisterAccess, Registers, Target, TokenKind, TokenSink,
};

use turbonop_tablegen::Instruction;

use crate::{
    EncodedInstruction, Features, Opcode, Operand, Reg, gpr_of, opcodes as op,
    operand_names as name, tables,
};

/// The RISC-V decoder, with features on (RV32 or RV64, and extensions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RiscV {
    /// The features code may use.
    pub features: Features,
}

/// RISC-V's text syntaxes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Syntax {
    /// LLVM's disassembler's (compressed instructions as their full
    /// forms, and aliases).
    #[default]
    Llvm,
}

/// A register: an integer, floating-point, or vector register, or state
/// no operand names (FFLAGS, FRM, the shadow stack's pointer, VL, VTYPE,
/// and the CSRs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Register {
    /// `x0` (no storage: it reads as zero) to `x31`.
    X(u8),
    /// `f0` to `f31`.
    F(u8),
    /// `v0` to `v31`.
    V(u8),
    /// The floating-point exception flags.
    Fflags,
    /// The floating-point rounding mode.
    Frm,
    /// The shadow stack pointer.
    Ssp,
    /// The vector length.
    Vl,
    /// The vector type.
    Vtype,
    /// Every other CSR: one register for all of them.
    Csrs,
}

impl Register {
    /// The register `r` (an operand's or an instruction's implicit one)
    /// is, if it's one.
    pub fn of(r: Reg) -> Option<Register> {
        Some(match r.file {
            crate::X => Register::X(r.n),
            crate::F => Register::F(r.n),
            crate::V => Register::V(r.n),
            // The system file: as the tables number its registers.
            3 => {
                use tables::system_register_ids as id;
                match r.n {
                    id::FFLAGS => Register::Fflags,
                    id::FRM => Register::Frm,
                    id::SSP => Register::Ssp,
                    id::VL => Register::Vl,
                    id::VTYPE => Register::Vtype,
                    _ => Register::Csrs,
                }
            }
            _ => return None,
        })
    }
}

/// The storages: x1 to x31 (x0 has none), f0 to f31, v0 to v31, then the
/// others.
mod storage {
    pub const F: u16 = 32;
    pub const V: u16 = 64;
    pub const FFLAGS: u16 = 96;
    pub const FRM: u16 = 97;
    pub const SSP: u16 = 98;
    pub const VL: u16 = 99;
    pub const VTYPE: u16 = 100;
    pub const CSRS: u16 = 101;
    pub const COUNT: u16 = 102;
}

impl turbonop_isa::Register for Register {
    const STORAGE_COUNT: u16 = storage::COUNT;

    fn storage(self) -> Option<u16> {
        Some(match self {
            Register::X(0) => return None,
            Register::X(n) => u16::from(n % 32),
            Register::F(n) => storage::F + u16::from(n % 32),
            Register::V(n) => storage::V + u16::from(n % 32),
            Register::Fflags => storage::FFLAGS,
            Register::Frm => storage::FRM,
            Register::Ssp => storage::SSP,
            Register::Vl => storage::VL,
            Register::Vtype => storage::VTYPE,
            Register::Csrs => storage::CSRS,
        })
    }

    /// Its bits: XLEN's largest (64), FLEN's (128, with Q), and VLEN's
    /// (65536: the implementation's, at most).
    fn bits(self) -> Bits {
        Bits::low(match self {
            Register::X(_) | Register::Ssp | Register::Vl | Register::Vtype | Register::Csrs => 64,
            Register::F(_) => 128,
            Register::V(_) => 65536,
            Register::Fflags => 5,
            Register::Frm => 3,
        })
    }

    #[allow(clippy::cast_possible_truncation)] // Each < 32.
    fn from_storage(s: u16) -> Option<Register> {
        Some(match s {
            1..=31 => Register::X(s as u8),
            32..=63 => Register::F((s - storage::F) as u8),
            64..=95 => Register::V((s - storage::V) as u8),
            storage::FFLAGS => Register::Fflags,
            storage::FRM => Register::Frm,
            storage::SSP => Register::Ssp,
            storage::VL => Register::Vl,
            storage::VTYPE => Register::Vtype,
            storage::CSRS => Register::Csrs,
            _ => return None,
        })
    }
}

/// The CSRs a CSR number names as registers of their own: FFLAGS (1), FRM
/// (2), FCSR (3: both), VL (0xC20), VTYPE (0xC21); the rest, the CSRs.
fn csr_registers(n: i64) -> &'static [Register] {
    match n {
        1 => &[Register::Fflags],
        2 => &[Register::Frm],
        3 => &[Register::Fflags, Register::Frm],
        0xC20 => &[Register::Vl],
        0xC21 => &[Register::Vtype],
        _ => &[Register::Csrs],
    }
}

/// Which CSR a CSR instruction names, and whether it writes it (`csrrw`
/// always; `csrrs` and `csrrc` only with a source other than `x0` or 0).
fn csr_access(i: &Instruction) -> Option<(i64, Access)> {
    let writes = match Opcode(i.index()) {
        op::CSRRW | op::CSRRWI => true,
        op::CSRRS | op::CSRRC => i.operand(name::RS1.0).and_then(gpr_of) != Some(0),
        op::CSRRSI | op::CSRRCI => i.operand(name::RS1.0).and_then(Operand::imm) != Some(0),
        _ => return None,
    };
    let csr = i.operand(name::IMM12.0).and_then(Operand::imm)?;
    Some((
        csr,
        if writes {
            Access::READ_WRITE
        } else {
            Access::READ
        },
    ))
}

impl EncodedInstruction {
    /// How control leaves it, at `address` (a compressed one's by its full
    /// form): `jal` to `zero` jumps, to another register calls; `jalr` to
    /// `zero` through `ra` or `t0` with no offset returns (as the return
    /// address stack's hints have it), else jumps, and to another register
    /// calls; the conditional branches branch; `ecall` calls the system;
    /// `ebreak` and `unimp` trap; the trap returns, and Zcmp's
    /// `cm.popret`, return.
    pub fn flow(&self, address: u64, features: &Features) -> ControlFlow {
        if !self.may_transfer() {
            return ControlFlow::NEXT;
        }
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        self.flow_decoded(&decoded, address, features)
    }

    /// Whether it may transfer control: what its tables say transfers
    /// control, `jal` and `jalr` (whose flags LLVM leaves to its pseudos),
    /// the system instructions, and any with a branch's target operand.
    fn may_transfer(&self) -> bool {
        use turbonop_tablegen::flag;
        // (What its tables say transfers no control, and none below
        // (`jal` and `jalr`, whose flags LLVM leaves to its pseudos; the
        // system instructions): on, its full form not made.)
        let control = flag::BRANCH
            | flag::CALL
            | flag::RETURN
            | flag::INDIRECT
            | flag::BARRIER
            | flag::TERMINATOR
            | flag::TRAP;
        // (Nor an operand that's a branch's target: any PC-relative jump's.)
        let kinds = tables::TARGET.kinds;
        let targets = self
            .inst()
            .ops
            .iter()
            .any(|op| kinds.get(usize::from(op.kind)).is_some_and(|k| k.target));
        self.inst().flags & control != 0
            || targets
            || matches!(
                self.opcode(),
                op::JAL
                    | op::JALR
                    | op::ECALL
                    | op::EBREAK
                    | op::C_EBREAK
                    | op::UNIMP
                    | op::C_UNIMP
                    | op::MRET
                    | op::SRET
                    | op::DRET
                    | op::MNRET
                    | op::CM_POPRET
                    | op::CM_POPRETZ
            )
    }

    /// [`EncodedInstruction::flow`], it decoded (`d`): what decides its
    /// flow, of its full form if it's compressed.
    fn flow_decoded(&self, d: &Instruction, address: u64, features: &Features) -> ControlFlow {
        if !self.may_transfer() {
            return ControlFlow::NEXT;
        }
        let full = self.full(d, features);
        let i = full.as_ref().unwrap_or(d);
        let reg = |n: crate::OperandName| i.operand(n.0).and_then(gpr_of);
        let imm = |n: crate::OperandName| i.operand(n.0).and_then(Operand::imm);
        let target = |n| {
            imm(n).map_or(Target::Indirect, |v| {
                Target::Direct(address.wrapping_add_signed(v))
            })
        };
        match Opcode(i.index()) {
            op::JAL => {
                let kind = if reg(name::RD) == Some(0) {
                    FlowKind::Jump
                } else {
                    FlowKind::Call
                };
                ControlFlow::new(kind, target(name::IMM20))
            }
            op::JALR => match (reg(name::RD), reg(name::RS1), imm(name::IMM12)) {
                (Some(0), Some(1 | 5), Some(0)) => ControlFlow::RETURN,
                (Some(0), _, _) => ControlFlow::new(FlowKind::Jump, Target::Indirect),
                _ => ControlFlow::new(FlowKind::Call, Target::Indirect),
            },
            op::BEQ | op::BNE | op::BLT | op::BGE | op::BLTU | op::BGEU => {
                ControlFlow::new(FlowKind::Jump, target(name::IMM12)).when(true)
            }
            op::ECALL => ControlFlow::SYSTEM_CALL,
            op::EBREAK | op::C_EBREAK | op::UNIMP | op::C_UNIMP => ControlFlow::TRAP,
            op::MRET | op::SRET | op::DRET | op::MNRET | op::CM_POPRET | op::CM_POPRETZ => {
                ControlFlow::RETURN
            }
            _ => turbonop_tablegen::isa::flow_of(i.inst(), None),
        }
    }

    /// Its full form, if it's a compressed instruction with one, it
    /// decoded being `d`.
    fn full(&self, d: &Instruction, features: &Features) -> Option<Instruction> {
        if self.size() == 2 {
            turbonop_tablegen::uncompress(d, &features.0)
        } else {
            None
        }
    }

    /// Every register it reads or writes: its operands' and its implicit
    /// ones (LLVM's), floating-point arithmetic's FFLAGS (written) and,
    /// with a dynamic rounding mode, FRM (read), and a CSR instruction's
    /// CSR.
    /// The accesses its tables don't list (see [`EncodedInstruction::register_accesses`]).
    fn more_accesses(
        &self,
        i: &Instruction,
    ) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let implicit = |register, access| RegisterAccess {
            register,
            access,
            other_bits: OtherBits::Preserved,
            implicit: true,
        };
        let mut more = [None; 3];
        if self.inst().may_raise_fp_exception() {
            more[0] = Some(implicit(Register::Fflags, Access::WRITE));
            // (A rounding mode of 7: FRM's.)
            if i.operand(name::FRM.0).and_then(Operand::imm) == Some(7) {
                more[1] = Some(implicit(Register::Frm, Access::READ));
            }
        }
        if let Some((csr, access)) = csr_access(i) {
            let regs = csr_registers(csr);
            for (k, &r) in regs.iter().enumerate() {
                more[k] = Some(RegisterAccess {
                    implicit: false,
                    ..implicit(r, access)
                });
            }
        }
        more.into_iter().flatten()
    }

    pub fn register_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let accessed = |r| Register::of(r).filter(|&r| r != Register::X(0));
        let mut i = crate::blank();
        self.decoded_into(&mut i);
        turbonop_tablegen::isa::register_accesses(&i, accessed, |_| OtherBits::Preserved)
            .chain(self.more_accesses(&i))
    }

    /// The registers it reads, and those it writes (as
    /// [`EncodedInstruction::register_accesses`]'s, built directly).
    pub fn register_sets(&self) -> (BitSet<Register, 2>, BitSet<Register, 2>) {
        let mut i = crate::blank();
        self.decoded_into(&mut i);
        let (mut reads, mut writes): (BitSet<Register, 2>, BitSet<Register, 2>) =
            turbonop_tablegen::isa::register_sets(&i, |r| {
                Register::of(r).filter(|&r| r != Register::X(0))
            });
        for a in self.more_accesses(&i) {
            if a.access.may_read() {
                reads.insert(a.register);
            }
            if a.access.may_write() {
                writes.insert(a.register);
            }
        }
        (reads, writes)
    }

    /// Its accesses of memory, it at `address` (a PC-relative one's
    /// address resolved): the one below, if it makes one.
    pub fn memory_accesses(
        &self,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Register>> + use<> {
        self.memory_access(address).into_iter()
    }

    /// Its access of memory, if it makes one: its memory operand's, sized
    /// where its name says (`lw`'s 4 bytes; not a vector load's), or at an
    /// unknown address (Zcmp's pushes and pops, the shadow stack's).
    fn memory_access(&self, address: u64) -> Option<MemoryAccess<Register>> {
        if !turbonop_tablegen::isa::may_access_memory(self.inst()) {
            return None;
        }
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        memory_access_of(&decoded, address)
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have): the tables' (atomics, fences, the
    /// trap returns' and supervisor fences' privilege; floating-point
    /// exceptions; system state), a CSR above user level's privilege, and
    /// `nop`.
    pub fn attributes(&self) -> Attributes {
        let mut a = turbonop_tablegen::isa::attributes_of(self.inst());
        // (Its operands only for a CSR instruction, or `addi`.)
        let o = self.opcode();
        let csr = matches!(
            o,
            op::CSRRW | op::CSRRWI | op::CSRRS | op::CSRRC | op::CSRRSI | op::CSRRCI
        );
        if !csr && o != op::ADDI {
            if o == op::C_NOP {
                a |= Attributes::NOP;
            }
            return a;
        }
        let mut i = crate::blank();
        self.decoded_into(&mut i);
        if let Some((csr, _)) = csr_access(&i) {
            a |= Attributes::SYSTEM;
            // (Its bits 9:8 its lowest privilege: 0, user.)
            if csr >> 8 & 3 != 0 {
                a |= Attributes::PRIVILEGED;
            }
        }
        let nop = self.opcode() == op::C_NOP
            || (self.opcode() == op::ADDI
                && i.operand(name::RD.0).and_then(gpr_of) == Some(0)
                && i.operand(name::RS1.0).and_then(gpr_of) == Some(0)
                && i.operand(name::IMM12.0).and_then(Operand::imm) == Some(0));
        if nop {
            a |= Attributes::NOP;
        }
        a
    }

    /// What it computes (at `address`; a compressed one by its full form):
    /// the integer arithmetic's results, `lui`'s and `auipc`'s, loads' and
    /// stores' values, and `jal`'s and `jalr`'s links and `jalr`'s target
    /// (`x0` read is 0, and written is none).
    pub fn assignments(
        &self,
        address: u64,
        features: &Features,
    ) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let mut d = crate::blank();
        // (Its operands only if it has assignments: a compressed one's by
        // its full form's.)
        if self.size() == 2 || !self.inst().assignments.is_empty() {
            self.decoded_into(&mut d);
        } else {
            turbonop_tablegen::undecoded_into(
                &mut d,
                &tables::TARGET,
                self.index,
                u64::from(self.word()),
                4,
            );
        }
        let full = self.full(&d, features);
        let i = full.as_ref().unwrap_or(&d);
        let next = address.wrapping_add(u64::from(self.size()));
        let memory = memory_access_of(i, address);
        turbonop_tablegen::isa::assignments(
            i,
            address,
            next,
            Register::of,
            |r| r == Reg::new(crate::X, 0),
            memory,
        )
    }

    /// Its operands (at `address`), in [`turbonop_isa`]'s common form: a
    /// register a register, an immediate an immediate (a branch's, its
    /// target; a memory operand's base and offset, its memory).
    fn common_operands(
        &self,
        address: u64,
        features: &Features,
    ) -> impl Iterator<Item = IsaOperand<Register>> + use<> {
        let mut d = crate::blank();
        self.decoded_into(&mut d);
        let target = self.flow_decoded(&d, address, features).direct_target();
        let memory = memory_access_of(&d, address);
        turbonop_tablegen::isa::operands(&d, address, Register::of, target, memory)
    }
}

/// [`EncodedInstruction::memory_accesses`]'s, of an instruction decoded.
fn memory_access_of(i: &Instruction, address: u64) -> Option<MemoryAccess<Register>> {
    turbonop_tablegen::isa::memory_access(i, address, Register::of)
}

impl turbonop_isa::Opcode for Opcode {
    #[allow(clippy::cast_possible_truncation)] // Thousands.
    const COUNT: u32 = tables::TARGET.instructions.len() as u32;

    #[inline]
    fn index(self) -> u32 {
        u32::from(self.0)
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        Opcode::mnemonic(self)
    }
}

impl Isa for RiscV {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = ();

    const MIN_LENGTH: usize = 2;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 2;

    #[inline]
    fn context(&self, _: &[u8], _: u64) {}

    #[inline]
    fn decode(&self, _: &(), bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        crate::decode(bytes, &self.features)
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode()
    }

    #[inline]
    fn flow(&self, _: &(), i: &EncodedInstruction, address: u64) -> ControlFlow {
        i.flow(address, &self.features)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }
}

impl Registers for RiscV {
    type Register = Register;
    type RegisterSet = BitSet<Register, 2>;

    #[inline]
    fn register_accesses(
        &self,
        _: &(),
        i: &EncodedInstruction,
        _: u64,
    ) -> impl Iterator<Item = RegisterAccess<Register>> {
        i.register_accesses()
    }

    #[inline]
    fn register_sets(
        &self,
        _: &(),
        i: &EncodedInstruction,
        _: u64,
    ) -> (Self::RegisterSet, Self::RegisterSet) {
        i.register_sets()
    }
}

impl Memory for RiscV {
    #[inline]
    fn memory_accesses(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Register>> {
        i.memory_accesses(address)
    }
}

impl Operands for RiscV {
    #[inline]
    fn operands(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = IsaOperand<Register>> {
        i.common_operands(address, &self.features)
    }
}

impl Assignments for RiscV {
    #[inline]
    fn assignments(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> {
        i.assignments(address, &self.features)
    }
}

impl Format for RiscV {
    type Syntax = Syntax;

    /// The text as a [`TokenKind::Mnemonic`] token and [`TokenKind::Text`]
    /// (the formatter doesn't yet say what its pieces are, nor name
    /// addresses).
    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
        _: Syntax,
        _: &N,
        out: &mut S,
    ) {
        let text = crate::format::format(i, address, &self.features);
        let (mnemonic, rest) = text.split_once('\t').unwrap_or((&text, ""));
        out.token(TokenKind::Mnemonic, mnemonic);
        if !rest.is_empty() {
            out.token(TokenKind::Text, "\t");
            out.token(TokenKind::Text, rest);
        }
    }
}
