//! LoongArch as [`turbonop_isa`] sees it: the decoder ([`LoongArch`]), and
//! its instructions' control flow, attributes, registers, memory,
//! operands, and text.
//!
//! What LLVM's tables don't say, said here: how control leaves `jirl` (by
//! its registers); that floating-point arithmetic reads FCSR0's rounding
//! mode and writes its flags; and that the FP, LSX, and LASX registers
//! alias (`$f0` is `$vr0`'s low 64 bits, `$vr0` `$xr0`'s low 128).

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, BitSet, Bits, ControlFlow, DecodeError, FlowKind,
    Format, Isa, Memory, MemoryAccess, Names, Operand as IsaOperand, Operands, OtherBits,
    RegisterAccess, Registers, Target, TokenKind, TokenSink,
};

use crate::{
    EncodedInstruction, Features, Opcode, Operand, Reg, gpr_of, opcodes as op,
    operand_names as name, tables,
};

/// The LoongArch decoder, with features on (LA32's or LA64's).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoongArch {
    /// The features code may use.
    pub features: Features,
}

/// LoongArch's text syntaxes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Syntax {
    /// LLVM's disassembler's.
    #[default]
    Llvm,
}

/// A register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Register {
    /// `$r0` (no storage: it reads as zero) to `$r31`.
    R(u8),
    /// `$f0` to `$f31`: the low 64 bits of `$vr0` to `$vr31`.
    F(u8),
    /// `$vr0` to `$vr31` (LSX): the low 128 bits of `$xr0` to `$xr31`.
    Vr(u8),
    /// `$xr0` to `$xr31` (LASX).
    Xr(u8),
    /// The condition flags, `$fcc0` to `$fcc7`.
    Fcc(u8),
    /// The floating-point control and status registers, `$fcsr0` to
    /// `$fcsr3` (1 to 3 are parts of 0: each its own register here, with
    /// all of 0's).
    Fcsr(u8),
    /// LBT's scratch registers, `$scr0` to `$scr3`.
    Scr(u8),
}

impl Register {
    /// The register `r` (an operand's or an implicit one) is, if it's one.
    pub fn of(r: Reg) -> Option<Register> {
        Some(match r.file {
            crate::R => Register::R(r.n),
            crate::F => Register::F(r.n),
            crate::VR => Register::Vr(r.n),
            crate::XR => Register::Xr(r.n),
            crate::FCC => Register::Fcc(r.n),
            crate::FCSR => Register::Fcsr(r.n),
            crate::SCR => Register::Scr(r.n),
            _ => return None,
        })
    }
}

/// The storages: `$r1` to `$r31`, the vectors (each FP, LSX, and LASX
/// register's), the condition flags, FCSR0, and the scratch registers.
mod storage {
    pub const VECTOR: u16 = 32;
    pub const FCC: u16 = 64;
    pub const FCSR: u16 = 72;
    pub const SCR: u16 = 73;
    pub const COUNT: u16 = 77;
}

impl turbonop_isa::Register for Register {
    const STORAGE_COUNT: u16 = storage::COUNT;

    fn storage(self) -> Option<u16> {
        Some(match self {
            Register::R(0) => return None,
            Register::R(n) => u16::from(n % 32),
            Register::F(n) | Register::Vr(n) | Register::Xr(n) => {
                storage::VECTOR + u16::from(n % 32)
            }
            Register::Fcc(n) => storage::FCC + u16::from(n % 8),
            Register::Fcsr(_) => storage::FCSR,
            Register::Scr(n) => storage::SCR + u16::from(n % 4),
        })
    }

    fn bits(self) -> Bits {
        Bits::low(match self {
            Register::R(_) | Register::F(_) => 64,
            Register::Vr(_) => 128,
            Register::Xr(_) => 256,
            Register::Fcc(_) => 1,
            Register::Fcsr(_) | Register::Scr(_) => 32,
        })
    }

    #[allow(clippy::cast_possible_truncation)] // Each < 32.
    fn from_storage(s: u16) -> Option<Register> {
        Some(match s {
            1..=31 => Register::R(s as u8),
            32..=63 => Register::Xr((s - storage::VECTOR) as u8),
            64..=71 => Register::Fcc((s - storage::FCC) as u8),
            storage::FCSR => Register::Fcsr(0),
            73..=76 => Register::Scr((s - storage::SCR) as u8),
            _ => return None,
        })
    }
}

/// What a write of `r` does to the rest of its storage: an FP register's
/// or an LSX register's write leaves the vector's upper bits undefined.
fn other_bits(r: Register) -> OtherBits {
    match r {
        Register::F(_) | Register::Vr(_) => OtherBits::Undefined,
        _ => OtherBits::Preserved,
    }
}

impl EncodedInstruction {
    /// How control leaves it, at `address`: `b` jumps, `bl` calls; `jirl`
    /// to `$zero` through `$ra` with no offset returns, else jumps, and to
    /// another register calls; the conditional branches branch;
    /// `syscall` calls the system; `break`, `dbcl`, and `ud` trap; `ertn`
    /// returns.
    pub fn flow(&self, address: u64) -> ControlFlow {
        let target =
            || crate::branch_target(self, address).map_or(Target::Indirect, Target::Direct);
        match self.opcode() {
            op::B => ControlFlow::new(FlowKind::Jump, target()),
            op::BL => ControlFlow::new(FlowKind::Call, target()),
            op::JIRL => {
                let mut i = crate::blank();
                self.decoded_into(&mut i);
                let reg = |n: crate::OperandName| i.operand(n.0).and_then(gpr_of);
                let imm = |n: crate::OperandName| i.operand(n.0).and_then(Operand::imm);
                match (reg(name::RD), reg(name::RJ), imm(name::IMM16)) {
                    (Some(0), Some(1), Some(0)) => ControlFlow::RETURN,
                    (Some(0), _, _) => ControlFlow::new(FlowKind::Jump, Target::Indirect),
                    _ => ControlFlow::new(FlowKind::Call, Target::Indirect),
                }
            }
            op::BEQ
            | op::BNE
            | op::BLT
            | op::BGE
            | op::BLTU
            | op::BGEU
            | op::BEQZ
            | op::BNEZ
            | op::BCEQZ
            | op::BCNEZ => ControlFlow::new(FlowKind::Jump, target()).when(true),
            op::SYSCALL => ControlFlow::SYSTEM_CALL,
            op::BREAK | op::DBCL | op::UD => ControlFlow::TRAP,
            op::ERTN => ControlFlow::RETURN,
            _ => turbonop_tablegen::isa::flow_of(self.inst(), None),
        }
    }

    /// Every register it reads or writes: its operands' and its implicit
    /// ones (LLVM's), and floating-point arithmetic's FCSR0 (its rounding
    /// mode read, its flags written).
    /// The accesses its tables don't list (see [`EncodedInstruction::register_accesses`]).
    fn more_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let fp = self
            .inst()
            .may_raise_fp_exception()
            .then_some(RegisterAccess {
                register: Register::Fcsr(0),
                access: Access::READ_WRITE,
                other_bits: OtherBits::Preserved,
                implicit: true,
            });
        fp.into_iter()
    }

    pub fn register_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let accessed = |r| Register::of(r).filter(|&r| r != Register::R(0));
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        turbonop_tablegen::isa::register_accesses(&decoded, accessed, other_bits)
            .chain(self.more_accesses())
    }

    /// The registers it reads, and those it writes (as
    /// [`EncodedInstruction::register_accesses`]'s, built directly).
    pub fn register_sets(&self) -> (BitSet<Register, 2>, BitSet<Register, 2>) {
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        let (mut reads, mut writes): (BitSet<Register, 2>, BitSet<Register, 2>) =
            turbonop_tablegen::isa::register_sets(&decoded, |r| {
                Register::of(r).filter(|&r| r != Register::R(0))
            });
        for a in self.more_accesses() {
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

    /// Its access of memory, if it makes one: its memory operand's (its
    /// base `rj`, and its offset or index `rk`), sized where its name
    /// says.
    fn memory_access(&self, address: u64) -> Option<MemoryAccess<Register>> {
        if !turbonop_tablegen::isa::may_access_memory(self.inst()) {
            return None;
        }
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        turbonop_tablegen::isa::memory_access(&decoded, address, Register::of)
    }

    /// [`EncodedInstruction::memory_access`], it decoded (`d`).
    fn memory_access_of(
        d: &turbonop_tablegen::Instruction,
        address: u64,
    ) -> Option<MemoryAccess<Register>> {
        turbonop_tablegen::isa::memory_access(d, address, Register::of)
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have): the tables' (atomics, barriers,
    /// privileged instructions; floating-point exceptions; system state),
    /// and `nop`.
    pub fn attributes(&self) -> Attributes {
        let mut a = turbonop_tablegen::isa::attributes_of(self.inst());
        // (`nop`: `andi $zero, $zero, 0`.)
        if self.word() == 0x0340_0000 {
            a |= Attributes::NOP;
        }
        a
    }

    /// What it computes (at `address`): the integer arithmetic's results,
    /// `lu12i.w`'s and the PC-relative instructions', loads' and stores'
    /// values, and `bl`'s and `jirl`'s links and `jirl`'s target (`$zero`
    /// read is 0, and written is none).
    pub fn assignments(&self, address: u64) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let next = address.wrapping_add(4);
        let mut d = crate::blank();
        // (Its operands only if it has assignments.)
        if self.inst().assignments.is_empty() {
            turbonop_tablegen::undecoded_into(
                &mut d,
                &tables::TARGET,
                self.index,
                u64::from(self.word()),
                4,
            );
        } else {
            self.decoded_into(&mut d);
        }
        let memory = Self::memory_access_of(&d, address);
        turbonop_tablegen::isa::assignments(
            &d,
            address,
            next,
            Register::of,
            |r| r == Reg::new(crate::R, 0),
            memory,
        )
    }

    /// Its operands (at `address`), in [`turbonop_isa`]'s common form.
    fn common_operands(&self, address: u64) -> impl Iterator<Item = IsaOperand<Register>> + use<> {
        let mut d = crate::blank();
        self.decoded_into(&mut d);
        let target = crate::branch_target_of(&d, address);
        let memory = Self::memory_access_of(&d, address);
        turbonop_tablegen::isa::operands(&d, address, Register::of, target, memory)
    }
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

impl Isa for LoongArch {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = ();

    const MIN_LENGTH: usize = 4;
    const MAX_LENGTH: usize = 4;
    const ALIGNMENT: usize = 4;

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
    fn len(_: &EncodedInstruction) -> usize {
        4
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode()
    }

    #[inline]
    fn flow(&self, _: &(), i: &EncodedInstruction, address: u64) -> ControlFlow {
        i.flow(address)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }
}

impl Registers for LoongArch {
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

impl Memory for LoongArch {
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

impl Operands for LoongArch {
    #[inline]
    fn operands(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = IsaOperand<Register>> {
        i.common_operands(address)
    }
}

impl Assignments for LoongArch {
    #[inline]
    fn assignments(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = Assignment<Register>> {
        i.assignments(address)
    }
}

impl Format for LoongArch {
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
