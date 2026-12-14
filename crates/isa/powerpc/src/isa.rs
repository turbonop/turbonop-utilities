//! PowerPC as [`turbonop_isa`] sees it: the decoder ([`PowerPc`]), and its
//! instructions' control flow, attributes, registers, memory, operands,
//! and text.
//!
//! What LLVM's tables don't say, said here: how control leaves `bc` and
//! its kin (by their BO operand: always, or on a condition); that RA 0 as
//! a memory operand's base is no base (the address is the offset alone);
//! that floating-point arithmetic reads and writes FPSCR; and how the
//! registers alias (`vs0` to `vs31` are the FPRs, `vs32` to `vs63`
//! Altivec's; a CR bit is part of its field; CA is part of XER, RM of
//! FPSCR). Not modeled: VSX pairs', MMA accumulators', and dense math
//! registers' aliasing of the VSRs (each is a register of its own here; an
//! instruction that names one says it isn't modeled).

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BitSet, Bits, ControlFlow, DecodeError,
    FlowKind, Format, Isa, Memory, MemoryAccess, Names, Operand as IsaOperand, Operands, OtherBits,
    RegisterAccess, Registers, Target, TokenKind, TokenSink, Update,
};

use crate::{
    EncodedInstruction, Features, Opcode, Operand, Reg, files, groups as g, operand_names as name,
    tables,
};

/// The PowerPC decoder: its features, whether the code is 64-bit (in
/// them), and its byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerPc {
    /// The features code may use.
    pub features: Features,
    /// Whether its words are big-endian.
    pub big_endian: bool,
}

/// PowerPC's text syntaxes.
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
    /// `r0` to `r31` (as a memory operand's base, `r0` is none).
    R(u8),
    /// `vs0` to `vs63`: the FPRs (0 to 31) and Altivec's (32 to 63).
    Vs(u8),
    /// A condition register field, `cr0` to `cr7`.
    Cr(u8),
    /// A condition register bit, 0 to 31 (part of field `n / 4`).
    CrBit(u8),
    /// A VSX register pair, `vsp0` to `vsp31` (not modeled as the VSRs).
    Vsp(u8),
    /// An MMA accumulator, `acc0` to `acc7` (not modeled as the VSRs).
    Acc(u8),
    /// A wide accumulator (or its high half).
    Wacc(u8),
    /// A dense math register (or its rows, or a pair).
    Dmr(u8),
    /// The fixed-point exception register.
    Xer,
    /// XER's carry bit.
    Carry,
    /// The count register.
    Ctr,
    /// The link register.
    Lr,
    /// The floating-point status and control register.
    Fpscr,
    /// FPSCR's rounding mode.
    Rm,
}

impl Register {
    /// The register `r` (an operand's or an implicit one) is, if it's one.
    pub fn of(r: Reg) -> Option<Register> {
        Some(match r.file {
            // (`ZERO`, r0 read as 0, is no register.)
            files::R if r.n == crate::ZERO => return None,
            files::R => Register::R(r.n),
            // (An FPR pair's registers are each the FPR.)
            files::VS | files::FP => Register::Vs(r.n),
            files::CR => Register::Cr(r.n),
            files::CRBIT => Register::CrBit(r.n),
            files::VSP => Register::Vsp(r.n),
            files::ACC => Register::Acc(r.n),
            files::WACC | files::WACC_HI => Register::Wacc(r.n),
            files::DMR | files::DMRROWP | files::DMRP | files::DMRROW => Register::Dmr(r.n),
            // The system file: as the tables number its registers.
            13 => {
                use tables::system_register_ids as id;
                match r.n {
                    id::XER => Register::Xer,
                    id::CARRY => Register::Carry,
                    id::CTR => Register::Ctr,
                    id::LR => Register::Lr,
                    id::RM => Register::Rm,
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// Whether it's a register whose aliasing of the VSRs isn't modeled.
    fn unmodeled(self) -> bool {
        matches!(
            self,
            Register::Vsp(_) | Register::Acc(_) | Register::Wacc(_) | Register::Dmr(_)
        )
    }
}

/// The storages.
mod storage {
    pub const VS: u16 = 32;
    pub const CR: u16 = 96;
    pub const VSP: u16 = 104;
    pub const ACC: u16 = 136;
    pub const WACC: u16 = 144;
    pub const DMR: u16 = 152;
    pub const XER: u16 = 160;
    pub const CTR: u16 = 161;
    pub const LR: u16 = 162;
    pub const FPSCR: u16 = 163;
    pub const COUNT: u16 = 164;
}

impl turbonop_isa::Register for Register {
    const STORAGE_COUNT: u16 = storage::COUNT;

    fn storage(self) -> Option<u16> {
        Some(match self {
            Register::R(n) => u16::from(n % 32),
            Register::Vs(n) => storage::VS + u16::from(n % 64),
            Register::Cr(n) => storage::CR + u16::from(n % 8),
            Register::CrBit(n) => storage::CR + u16::from(n % 32 / 4),
            Register::Vsp(n) => storage::VSP + u16::from(n % 32),
            Register::Acc(n) => storage::ACC + u16::from(n % 8),
            Register::Wacc(n) => storage::WACC + u16::from(n % 8),
            Register::Dmr(n) => storage::DMR + u16::from(n % 8),
            Register::Xer | Register::Carry => storage::XER,
            Register::Ctr => storage::CTR,
            Register::Lr => storage::LR,
            Register::Fpscr | Register::Rm => storage::FPSCR,
        })
    }

    fn bits(self) -> Bits {
        match self {
            // (Bit 0, the field's first, is its most significant: LT.)
            Register::CrBit(n) => Bits {
                offset: u32::from(3 - n % 4),
                width: 1,
            },
            // (CA: XER's bit 34, as the architecture numbers them from
            // the top of 64.)
            Register::Carry => Bits {
                offset: 29,
                width: 1,
            },
            Register::Rm => Bits::low(2),
            Register::Cr(_) => Bits::low(4),
            Register::Vs(_) => Bits::low(128),
            Register::Vsp(_) => Bits::low(256),
            Register::Acc(_) | Register::Wacc(_) => Bits::low(512),
            Register::Dmr(_) => Bits::low(1024),
            Register::Fpscr => Bits::low(64),
            Register::R(_) | Register::Xer | Register::Ctr | Register::Lr => Bits::low(64),
        }
    }

    #[allow(clippy::cast_possible_truncation)] // Each < 64.
    fn from_storage(s: u16) -> Option<Register> {
        Some(match s {
            0..=31 => Register::R(s as u8),
            32..=95 => Register::Vs((s - storage::VS) as u8),
            96..=103 => Register::Cr((s - storage::CR) as u8),
            104..=135 => Register::Vsp((s - storage::VSP) as u8),
            136..=143 => Register::Acc((s - storage::ACC) as u8),
            144..=151 => Register::Wacc((s - storage::WACC) as u8),
            152..=159 => Register::Dmr((s - storage::DMR) as u8),
            storage::XER => Register::Xer,
            storage::CTR => Register::Ctr,
            storage::LR => Register::Lr,
            storage::FPSCR => Register::Fpscr,
            _ => return None,
        })
    }
}

impl EncodedInstruction {
    /// How control leaves it, at `address`: by its group, and for `bc` and
    /// its kin, its BO operand (always, `0b1x1xx`, or on a condition).
    pub fn flow(&self, address: u64, features: &Features) -> ControlFlow {
        let target = || {
            crate::branch_target(self, address, features).map_or(Target::Indirect, Target::Direct)
        };
        let conditional = || {
            !self
                .operand(name::BO)
                .and_then(Operand::imm)
                .is_some_and(|bo| bo & 0x14 == 0x14)
        };
        let jump = |t| ControlFlow::new(FlowKind::Jump, t);
        let call = |t| ControlFlow::new(FlowKind::Call, t);
        match self.group() {
            Some(g::JUMP) => jump(target()),
            Some(g::CALL) => call(target()),
            Some(g::BC) => jump(target()).when(conditional()),
            Some(g::BCL) => call(target()).when(conditional()),
            Some(g::RETURN) => ControlFlow::RETURN,
            Some(g::JUMP_CTR) => jump(Target::Indirect),
            Some(g::CALL_REGISTER) => call(Target::Indirect),
            Some(g::BCLR) => ControlFlow::RETURN.when(conditional()),
            Some(g::BCCTR) => jump(Target::Indirect).when(conditional()),
            Some(g::BC_CALL_REGISTER) => call(Target::Indirect).when(conditional()),
            Some(g::BRANCH) => jump(target()).when(true),
            Some(g::BRANCH_CALL) => call(target()).when(true),
            Some(g::BRANCH_RETURN) => ControlFlow::RETURN.when(true),
            Some(g::BRANCH_CALL_REGISTER) => call(Target::Indirect).when(true),
            Some(g::TRAP) => ControlFlow::TRAP,
            Some(g::TRAP_IF) => ControlFlow::TRAP.when(true),
            Some(g::SYSTEM_CALL) => ControlFlow::SYSTEM_CALL,
            _ => ControlFlow::NEXT,
        }
    }

    /// Every register it reads or writes: its operands' and its implicit
    /// ones (LLVM's: CTR, LR, XER's CA, ...), and floating-point
    /// arithmetic's FPSCR.
    /// The accesses its tables don't list (see [`EncodedInstruction::register_accesses`]).
    fn more_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let fp = self
            .inst()
            .may_raise_fp_exception()
            .then_some(RegisterAccess {
                register: Register::Fpscr,
                access: Access::READ_WRITE,
                other_bits: OtherBits::Preserved,
                implicit: true,
            });
        fp.into_iter()
    }

    pub fn register_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        turbonop_tablegen::isa::register_accesses(&decoded, Register::of, |_| OtherBits::Preserved)
            .chain(self.more_accesses())
    }

    /// The registers it reads, and those it writes (as
    /// [`EncodedInstruction::register_accesses`]'s, built directly).
    pub fn register_sets(&self) -> (BitSet<Register, 3>, BitSet<Register, 3>) {
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        let (mut reads, mut writes): (BitSet<Register, 3>, BitSet<Register, 3>) =
            turbonop_tablegen::isa::register_sets(&decoded, Register::of);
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

    /// Its access of memory, if it makes one: its memory operand's (RA 0
    /// as its base, no base; an update form's base written back), sized
    /// where its name says.
    fn memory_access(&self, address: u64) -> Option<MemoryAccess<Register>> {
        if !turbonop_tablegen::isa::may_access_memory(self.inst()) {
            return None;
        }
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        self.memory_access_of(&decoded, address)
    }

    /// [`EncodedInstruction::memory_access`], it decoded (`d`).
    fn memory_access_of(
        &self,
        d: &turbonop_tablegen::Instruction,
        address: u64,
    ) -> Option<MemoryAccess<Register>> {
        let mut m = turbonop_tablegen::isa::memory_access(d, address, Register::of)?;
        if m.base == Base::Register(Register::R(0)) {
            m.base = Base::None;
        }
        // (An update form: its effective address written to RA.)
        let update = self
            .inst()
            .ops
            .iter()
            .any(|o| o.id == name::EA_RESULT.0 || o.id == name::EA_RES.0);
        if update {
            m.update = Update::Pre;
        }
        Some(m)
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have): the tables' (reservations, barriers,
    /// privileged instructions; floating-point exceptions; system state),
    /// `nop`, and whether it names a register whose aliasing isn't modeled.
    pub fn attributes(&self) -> Attributes {
        let mut a = turbonop_tablegen::isa::attributes_of(self.inst());
        // (`nop`: `ori 0, 0, 0`.)
        if self.word() == 0x6000_0000 {
            a |= Attributes::NOP;
        }
        if self.register_accesses().any(|r| r.register.unmodeled()) {
            a |= Attributes::UNMODELED;
        }
        a
    }

    /// What it computes (at `address`): loads' and stores' values, and the
    /// PC-relative instructions' addresses. (Its arithmetic isn't listed
    /// yet.)
    pub fn assignments(&self, address: u64) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let next = address.wrapping_add(u64::from(self.size()));
        let mut d = crate::blank();
        // (Its operands only if it has assignments.)
        if self.inst().assignments.is_empty() {
            turbonop_tablegen::undecoded_into(
                &mut d,
                &tables::TARGET,
                self.index,
                self.word(),
                self.size(),
            );
        } else {
            self.decoded_into(&mut d);
        }
        let memory = self.memory_access_of(&d, address);
        turbonop_tablegen::isa::assignments(
            &d,
            address,
            next,
            Register::of,
            |r| r == Reg::new(crate::files::R, crate::ZERO),
            memory,
        )
    }

    /// Its operands (at `address`), in [`turbonop_isa`]'s common form.
    fn common_operands(
        &self,
        address: u64,
        features: &Features,
    ) -> impl Iterator<Item = IsaOperand<Register>> + use<> {
        let mut d = crate::blank();
        self.decoded_into(&mut d);
        let target = crate::branch_target_of(&d, address, features);
        let memory = self.memory_access_of(&d, address);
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

impl Isa for PowerPc {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = ();

    const MIN_LENGTH: usize = 4;
    const MAX_LENGTH: usize = 8;
    const ALIGNMENT: usize = 4;

    #[inline]
    fn context(&self, _: &[u8], _: u64) {}

    #[inline]
    fn decode(&self, _: &(), bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        crate::decode(bytes, self.big_endian, &self.features)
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

impl Registers for PowerPc {
    type Register = Register;
    type RegisterSet = BitSet<Register, 3>;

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

impl Memory for PowerPc {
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

impl Operands for PowerPc {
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

impl Assignments for PowerPc {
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

impl Format for PowerPc {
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
        let (mnemonic, rest) = text.split_once(['\t', ' ']).unwrap_or((&text, ""));
        out.token(TokenKind::Mnemonic, mnemonic);
        if !rest.is_empty() {
            out.token(TokenKind::Text, " ");
            out.token(TokenKind::Text, rest);
        }
    }
}
