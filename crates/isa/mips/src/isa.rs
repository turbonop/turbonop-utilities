//! MIPS as [`turbonop_isa`] sees it: the decoder ([`Mips`]), and its
//! instructions' control flow (delay slots among it), attributes,
//! registers, memory, operands, and text.
//!
//! What LLVM's tables don't say, said here: how control leaves jumps and
//! branches by their registers (`jr $ra` returns; `beq $zero, $zero`
//! always jumps) and their delay slots (a branch-likely's runs only if it's
//! taken); that floating-point arithmetic reads and writes FCSR; that
//! `$zero` as a base is none; and how registers alias (`$f0` is MSA's
//! `$w0`'s low 64 bits; a DSP accumulator is its HI and LO; the FP
//! condition codes are FCSR's bits; DSPControl's fields are its bits).
//! Coprocessor 0's, 2's, and 3's registers, and the hardware registers,
//! are one register each.

use turbonop_isa::{
    Access, Assignment, Assignments, Attributes, Base, BitSet, Bits, ControlFlow, DecodeError,
    Delay, FlowKind, Format, Isa, Memory, MemoryAccess, Names, Operand as IsaOperand, Operands,
    OtherBits, RegisterAccess, Registers, Target, TokenKind, TokenSink,
};

use crate::{EncodedInstruction, Features, Opcode, Reg, files, groups as g, tables};

/// The MIPS decoder: its features (MIPS's or microMIPS's), and its byte
/// order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mips {
    /// The features code may use.
    pub features: Features,
    /// Whether its words are big-endian.
    pub big_endian: bool,
}

/// MIPS's text syntaxes.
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
    /// `$0` (no storage: it reads as zero) to `$31`.
    Gpr(u8),
    /// `$f0` to `$f31`: the low 64 bits of `$w0` to `$w31`.
    Fpr(u8),
    /// MSA's `$w0` to `$w31`.
    Msa(u8),
    /// A DSP accumulator, `$ac0` to `$ac3`: its HI and LO.
    Ac(u8),
    /// An accumulator's HI (`$hi0` is HI).
    Hi(u8),
    /// An accumulator's LO.
    Lo(u8),
    /// A floating-point condition code, `$fcc0` to `$fcc7`: bits of FCSR.
    Fcc(u8),
    /// A floating-point control register, `$0` to `$31` (31 is FCSR).
    Fcr(u8),
    /// Coprocessor 0's registers, as one.
    Cop0,
    /// Coprocessor 2's registers, as one.
    Cop2,
    /// Coprocessor 3's registers, as one.
    Cop3,
    /// The hardware registers (`rdhwr`'s), as one.
    Hwr,
    /// MSA's control registers, as one.
    MsaControl,
    /// DSPControl's `pos` field.
    DspPos,
    /// DSPControl's `scount` field.
    DspScount,
    /// DSPControl's carry bit.
    DspCarry,
    /// DSPControl's `efi` bit.
    DspEfi,
    /// DSPControl's overflow flags 16 to 19.
    DspOutFlags16To19,
    /// One of DSPControl's overflow flags 20 to 23.
    DspOutFlag(u8),
    /// DSPControl's condition bits.
    DspCcond,
    /// Octeon's multiplier registers, `MPL0` to `MPL2`.
    Mpl(u8),
    /// Octeon's product registers, `P0` to `P2`.
    P(u8),
}

impl Register {
    /// The register `r` (an operand's or an implicit one) is, if it's one.
    pub fn of(r: Reg) -> Option<Register> {
        Some(match r.file {
            files::GPR => Register::Gpr(r.n),
            files::FPR => Register::Fpr(r.n),
            files::MSA => Register::Msa(r.n),
            files::AC => Register::Ac(r.n),
            files::HI => Register::Hi(r.n),
            files::LO => Register::Lo(r.n),
            files::FCC => Register::Fcc(r.n),
            files::FCR => Register::Fcr(r.n),
            files::COP0 => Register::Cop0,
            files::COP2 => Register::Cop2,
            files::COP3 => Register::Cop3,
            files::HWR => Register::Hwr,
            files::MSACTRL => Register::MsaControl,
            // The system file: as the tables number its registers.
            13 => {
                use tables::system_register_ids as id;
                match r.n {
                    id::DSPPOS => Register::DspPos,
                    id::DSPSCOUNT => Register::DspScount,
                    id::DSPCARRY => Register::DspCarry,
                    id::DSPEFI => Register::DspEfi,
                    id::DSPOUTFLAG16_19 => Register::DspOutFlags16To19,
                    id::DSPOUTFLAG20 => Register::DspOutFlag(20),
                    id::DSPOUTFLAG21 => Register::DspOutFlag(21),
                    id::DSPOUTFLAG22 => Register::DspOutFlag(22),
                    id::DSPOUTFLAG23 => Register::DspOutFlag(23),
                    id::DSPCCOND => Register::DspCcond,
                    id::MPL0 => Register::Mpl(0),
                    id::MPL1 => Register::Mpl(1),
                    id::MPL2 => Register::Mpl(2),
                    id::P0 => Register::P(0),
                    id::P1 => Register::P(1),
                    id::P2 => Register::P(2),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }
}

/// The storages.
mod storage {
    pub const VECTOR: u16 = 32;
    pub const AC: u16 = 64;
    pub const FCR: u16 = 68;
    pub const FCSR: u16 = FCR + 31;
    pub const COP0: u16 = 100;
    pub const COP2: u16 = 101;
    pub const COP3: u16 = 102;
    pub const HWR: u16 = 103;
    pub const MSA_CONTROL: u16 = 104;
    pub const DSP_CONTROL: u16 = 105;
    pub const MPL: u16 = 106;
    pub const P: u16 = 109;
    pub const COUNT: u16 = 112;
}

impl turbonop_isa::Register for Register {
    const STORAGE_COUNT: u16 = storage::COUNT;

    fn storage(self) -> Option<u16> {
        Some(match self {
            Register::Gpr(0) => return None,
            Register::Gpr(n) => u16::from(n % 32),
            Register::Fpr(n) | Register::Msa(n) => storage::VECTOR + u16::from(n % 32),
            Register::Ac(n) | Register::Hi(n) | Register::Lo(n) => storage::AC + u16::from(n % 4),
            Register::Fcc(_) => storage::FCSR,
            Register::Fcr(n) => storage::FCR + u16::from(n % 32),
            Register::Cop0 => storage::COP0,
            Register::Cop2 => storage::COP2,
            Register::Cop3 => storage::COP3,
            Register::Hwr => storage::HWR,
            Register::MsaControl => storage::MSA_CONTROL,
            Register::DspPos
            | Register::DspScount
            | Register::DspCarry
            | Register::DspEfi
            | Register::DspOutFlags16To19
            | Register::DspOutFlag(_)
            | Register::DspCcond => storage::DSP_CONTROL,
            Register::Mpl(n) => storage::MPL + u16::from(n % 3),
            Register::P(n) => storage::P + u16::from(n % 3),
        })
    }

    fn bits(self) -> Bits {
        let bits = |offset, width| Bits { offset, width };
        match self {
            Register::Gpr(_) | Register::Fpr(_) | Register::Lo(_) => Bits::low(64),
            Register::Msa(_) | Register::Ac(_) => Bits::low(128),
            Register::Hi(_) => bits(64, 64),
            // (fcc0 is FCSR's bit 23; fcc1 to fcc7, 25 to 31.)
            Register::Fcc(0) => bits(23, 1),
            Register::Fcc(n) => bits(24 + u32::from(n % 8), 1),
            Register::Fcr(_) | Register::MsaControl => Bits::low(32),
            Register::Cop0 | Register::Cop2 | Register::Cop3 | Register::Hwr => Bits::low(64),
            Register::DspPos => bits(0, 6),
            Register::DspScount => bits(7, 6),
            Register::DspCarry => bits(13, 1),
            Register::DspEfi => bits(14, 1),
            Register::DspOutFlags16To19 => bits(16, 4),
            Register::DspOutFlag(n) => bits(u32::from(n), 1),
            Register::DspCcond => bits(24, 4),
            Register::Mpl(_) | Register::P(_) => Bits::low(64),
        }
    }

    #[allow(clippy::cast_possible_truncation)] // Each < 32.
    fn from_storage(s: u16) -> Option<Register> {
        Some(match s {
            1..=31 => Register::Gpr(s as u8),
            32..=63 => Register::Msa((s - storage::VECTOR) as u8),
            64..=67 => Register::Ac((s - storage::AC) as u8),
            68..=99 => Register::Fcr((s - storage::FCR) as u8),
            storage::COP0 => Register::Cop0,
            storage::COP2 => Register::Cop2,
            storage::COP3 => Register::Cop3,
            storage::HWR => Register::Hwr,
            storage::MSA_CONTROL => Register::MsaControl,
            // (DSPControl as a whole: its fields' register.)
            storage::DSP_CONTROL => Register::DspCcond,
            106..=108 => Register::Mpl((s - storage::MPL) as u8),
            109..=111 => Register::P((s - storage::P) as u8),
            _ => return None,
        })
    }
}

impl EncodedInstruction {
    /// How control leaves it, at `address`: by its group and its
    /// registers (as `turbonop-flow` had it), its delay slot if it has one
    /// (a branch-likely's only if it's taken).
    pub fn flow(&self, address: u64) -> ControlFlow {
        let group = self.group();
        let targeted = crate::has_target(self);
        // (Decoded only if its operands say how.)
        let mut d = crate::blank();
        let decoded = group.is_some() || targeted;
        if decoded {
            self.decoded_into(&mut d);
        }
        let target = if targeted {
            crate::branch_target_of(&d, address)
        } else {
            None
        };
        let to = target.map_or(Target::Indirect, Target::Direct);
        let ops = if decoded { d.operands() } else { &[][..] };
        let reg = |k: usize| ops.get(k).and_then(|o| crate::gpr_of(*o));
        let jump = |t| ControlFlow::new(FlowKind::Jump, t);
        let call = |t| ControlFlow::new(FlowKind::Call, t);
        let f = match group {
            Some(g::J | g::BC) => jump(to),
            Some(g::JAL) => call(to),
            Some(g::BEQ) => jump(to).when(!(reg(0) == Some(0) && reg(1) == Some(0))),
            Some(g::BGEZAL) => call(to).when(reg(0) != Some(0)),
            Some(g::CALL_IF) => call(to).when(true),
            Some(g::JR) if reg(0) == Some(31) => ControlFlow::RETURN,
            Some(g::JR) => jump(Target::Indirect),
            Some(g::JALR) => match (reg(0), reg(1)) {
                (Some(0), Some(31)) => ControlFlow::RETURN,
                (Some(0), _) => jump(Target::Indirect),
                _ => call(Target::Indirect),
            },
            Some(g::JIC) => {
                let off = ops.get(1).and_then(|o| o.imm());
                if reg(0) == Some(31) && off == Some(0) {
                    ControlFlow::RETURN
                } else {
                    jump(Target::Indirect)
                }
            }
            Some(g::CALL_REGISTER) => call(Target::Indirect),
            Some(g::RETURN) => ControlFlow::RETURN,
            Some(g::TRAP) => ControlFlow::TRAP,
            Some(g::TRAP_IF) => ControlFlow::TRAP.when(true),
            Some(g::SYSTEM_CALL) => ControlFlow::SYSTEM_CALL,
            _ if target.is_some() => jump(to).when(true),
            _ => ControlFlow::NEXT,
        };
        if crate::has_delay_slot(self) {
            let likely = self.inst().attributes & turbonop_tablegen::attribute::LIKELY != 0;
            f.delayed(if likely {
                Delay::SlotIfTaken
            } else {
                Delay::Slot
            })
        } else {
            f
        }
    }

    /// Every register it reads or writes: its operands' and its implicit
    /// ones (LLVM's: HI and LO, DSPControl's fields, ...), and floating-point
    /// arithmetic's FCSR.
    /// The accesses its tables don't list (see [`EncodedInstruction::register_accesses`]).
    fn more_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let fp = self
            .inst()
            .may_raise_fp_exception()
            .then_some(RegisterAccess {
                register: Register::Fcr(31),
                access: Access::READ_WRITE,
                other_bits: OtherBits::Preserved,
                implicit: true,
            });
        fp.into_iter()
    }

    pub fn register_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let accessed = |r| Register::of(r).filter(|&r| r != Register::Gpr(0));
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        turbonop_tablegen::isa::register_accesses(&decoded, accessed, |r| match r {
            // (An FP register's write leaves MSA's upper bits undefined.)
            Register::Fpr(_) => OtherBits::Undefined,
            _ => OtherBits::Preserved,
        })
        .chain(self.more_accesses())
    }

    /// The registers it reads, and those it writes (as
    /// [`EncodedInstruction::register_accesses`]'s, built directly).
    pub fn register_sets(&self) -> (BitSet<Register, 2>, BitSet<Register, 2>) {
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        let (mut reads, mut writes): (BitSet<Register, 2>, BitSet<Register, 2>) =
            turbonop_tablegen::isa::register_sets(&decoded, |r| {
                Register::of(r).filter(|&r| r != Register::Gpr(0))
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

    /// Its access of memory, if it makes one: its memory operand's
    /// (`$zero` as its base, no base), sized where its name says.
    fn memory_access(&self, address: u64) -> Option<MemoryAccess<Register>> {
        if !turbonop_tablegen::isa::may_access_memory(self.inst()) {
            return None;
        }
        let mut decoded = crate::blank();
        self.decoded_into(&mut decoded);
        Self::memory_access_of(&decoded, address)
    }

    /// [`EncodedInstruction::memory_access`], it decoded (`d`).
    fn memory_access_of(
        d: &turbonop_tablegen::Instruction,
        address: u64,
    ) -> Option<MemoryAccess<Register>> {
        let mut m = turbonop_tablegen::isa::memory_access(d, address, Register::of)?;
        if m.base == Base::Register(Register::Gpr(0)) {
            m.base = Base::None;
        }
        Some(m)
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have): the tables' (LL and SC, SYNC,
    /// coprocessor 0's and the TLB's privilege; floating-point exceptions;
    /// system state), and `nop`.
    pub fn attributes(&self) -> Attributes {
        let mut a = turbonop_tablegen::isa::attributes_of(self.inst());
        // (`nop`: `sll $0, $0, 0`; microMIPS's 16-bit `move $0, $0`.)
        if self.word() == 0 || (self.size() == 2 && self.word() == 0x0C00) {
            a |= Attributes::NOP;
        }
        a
    }

    /// What it computes (at `address`): the integer arithmetic's results,
    /// `lui`'s and Release 6's PC-relative instructions', loads' and
    /// stores' values, the calls' links (past their delay slots), and `jr`'s
    /// and `jalr`'s targets (`$zero` read is 0, and written is none).
    pub fn assignments(&self, address: u64) -> impl Iterator<Item = Assignment<Register>> + use<> {
        let next = address.wrapping_add(u64::from(self.size()));
        let mut d = crate::blank();
        // (Its operands only if it has assignments.)
        if self.inst().assignments.is_empty() {
            self.undecoded_into(&mut d);
        } else {
            self.decoded_into(&mut d);
        }
        let memory = Self::memory_access_of(&d, address);
        turbonop_tablegen::isa::assignments(
            &d,
            address,
            next,
            Register::of,
            |r| r == Reg::new(crate::files::GPR, 0),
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
    const COUNT: u32 = 0x8000 + crate::micromips::TARGET.instructions.len() as u32;

    #[inline]
    fn index(self) -> u32 {
        u32::from(self.0)
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        Opcode::mnemonic(self)
    }
}

impl Isa for Mips {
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
        i.flow(address)
    }

    #[inline]
    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        i.attributes()
    }
}

impl Registers for Mips {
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

impl Memory for Mips {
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

impl Operands for Mips {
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

impl Assignments for Mips {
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

impl Format for Mips {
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
