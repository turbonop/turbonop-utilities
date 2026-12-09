//! x86 as [`turbonop_isa`] sees it: the decoder ([`X86`]), and its
//! instructions' control flow, attributes, registers, memory, operands,
//! and text.

use turbonop_isa::{
    Access, Attributes, Base, ControlFlow, DecodeError, Format, Immediate, Index, Isa,
    MemoryAccess, Names, Operand as IsaOperand, Operands, OtherBits, RegisterAccess, Registers,
    TokenSink, Update,
};

use crate::decode::Config;
use crate::{
    EncodedInstruction, Encoding, Features, Memory, Mnemonic, Mode, Operand, Register,
    RegisterClass, RegisterSet, prefix,
};

/// The x86 decoder, in a mode (16-, 32-, or 64-bit code), for a CPU with
/// some [`Features`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct X86 {
    pub(crate) mode: Mode,
    features: Features,
    pub(crate) config: Config,
}

impl X86 {
    /// The decoder for code in `mode`, for a CPU with `features`
    /// ([`Features::default()`]: every instruction, as `dumpbin` decodes
    /// them).
    pub fn new(mode: Mode, features: Features) -> Self {
        Self {
            mode,
            features,
            config: Config::new(mode, &features),
        }
    }

    /// The decoder for code in `mode`, for a CPU with the default
    /// features: `X86::new(mode, Features::default())`, in a `const`.
    pub const fn with_default_features(mode: Mode) -> Self {
        Self {
            mode,
            features: Features::DEFAULT,
            config: crate::decode::DEFAULT_CONFIG,
        }
    }

    /// The mode code is decoded in.
    #[inline]
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The CPU's features.
    #[inline]
    pub fn features(&self) -> Features {
        self.features
    }
}

/// x86's text syntaxes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Syntax {
    /// Microsoft's disassembler's (`dumpbin /disasm`).
    #[default]
    Microsoft,
    /// Microsoft's disassembler's when it has symbols: compact, signed
    /// displacements and compact addresses.
    MicrosoftWithSymbols,
}

impl turbonop_isa::Opcode for Mnemonic {
    #[allow(clippy::cast_possible_truncation)] // 1873.
    const COUNT: u32 = crate::tables::MNEMONIC_COUNT as u32;

    #[inline]
    fn index(self) -> u32 {
        self as u32
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        self.name()
    }
}

/// The most registers one instruction accesses: five operands' and their
/// memory operands' registers, implicit groups (every general-purpose
/// register, for a system call), and the flags.
const MAX_REGISTER_ACCESSES: usize = 128;

impl EncodedInstruction {
    /// What a write of `r` does to the rest of its storage: a 32-bit
    /// general-purpose register's in 64-bit mode, and a VEX or EVEX
    /// vector register's (or a mask register's), zero it; the rest keep
    /// it.
    fn other_bits(&self, r: Register) -> OtherBits {
        match r.class() {
            RegisterClass::Gpr32 if self.mode() == Mode::Bits64 => OtherBits::Zeroed,
            RegisterClass::Xmm | RegisterClass::Ymm
                if matches!(
                    self.encoding(),
                    Encoding::Vex | Encoding::Evex | Encoding::Xop
                ) =>
            {
                OtherBits::Zeroed
            }
            RegisterClass::Mask => OtherBits::Zeroed,
            _ => OtherBits::Preserved,
        }
    }

    /// Every register it reads or writes, each once: its operands', its
    /// memory operands' (segment, base, and index: read), its implicit
    /// ones, and its flags (each a [`RegisterClass::Flag`] register; one
    /// left undefined is written).
    pub fn register_accesses(&self) -> impl Iterator<Item = RegisterAccess<Register>> + use<> {
        let mut out = [None::<RegisterAccess<Register>>; MAX_REGISTER_ACCESSES];
        let mut n = 0;
        let mut add = |register: Register, access: Access, other_bits, implicit: bool| {
            if let Some(a) = out[..n]
                .iter_mut()
                .flatten()
                .find(|a| a.register == register)
            {
                a.access = a.access.union(access);
                a.implicit &= implicit;
                if access.may_write() {
                    a.other_bits = other_bits;
                }
                return;
            }
            assert!(
                n < MAX_REGISTER_ACCESSES,
                "more register accesses than expected"
            );
            out[n] = Some(RegisterAccess {
                register,
                access,
                other_bits,
                implicit,
            });
            n += 1;
        };
        for a in self.accesses() {
            match a.operand {
                Operand::Register(r) => {
                    let other = if a.access.may_write() {
                        self.other_bits(r)
                    } else {
                        OtherBits::Preserved
                    };
                    add(r, a.access, other, a.implicit);
                }
                Operand::Memory(m) => {
                    for r in [m.segment, m.base, m.index].into_iter().flatten() {
                        // (RIP-relative: the instruction's address, not a
                        // register it reads.)
                        if r.class() != RegisterClass::Ip {
                            add(r, Access::READ, OtherBits::Preserved, a.implicit);
                        }
                    }
                }
                _ => {}
            }
        }
        let flags = self.flags();
        let written = flags.written.0 | flags.undefined.0;
        let mut bits = flags.read.0 | written;
        while bits != 0 {
            let bit = bits.trailing_zeros();
            bits &= bits - 1;
            // (IOPL's second bit is its first's.)
            if bit == 13 {
                continue;
            }
            let access = match (flags.read.0 >> bit & 1 != 0, written >> bit & 1 != 0) {
                (true, true) => Access::READ_WRITE,
                (true, false) => Access::READ,
                _ => Access::WRITE,
            };
            #[allow(clippy::cast_possible_truncation)] // < 32.
            add(
                Register::new(RegisterClass::Flag, bit as u8),
                access,
                OtherBits::Preserved,
                true,
            );
        }
        out.into_iter().flatten()
    }

    /// Every access of memory it (at `address`) makes: its memory operands'
    /// and its implicit ones (a push's, a string instruction's), each as
    /// [`turbonop_isa`] has it: RIP-relative ones resolved.
    pub fn memory_accesses(
        &self,
        address: u64,
    ) -> impl Iterator<Item = MemoryAccess<Register>> + use<> {
        let next = self.next_address(address);
        let mut out = [None; 8];
        let mut n = 0;
        for a in self.accesses() {
            if let Operand::Memory(m) = a.operand
                && n < out.len()
            {
                out[n] = Some(memory_access(&m, a.access, a.implicit, next));
                n += 1;
            }
        }
        out.into_iter().flatten()
    }

    /// What it does beyond its registers, memory, and control flow (each
    /// attribute one it *may* have: a superset).
    pub fn attributes(&self) -> Attributes {
        use Mnemonic as M;
        let mut a = Attributes::NONE;
        let memory = self
            .operands()
            .iter()
            .any(|o| matches!(o, Operand::Memory(_)));
        // A locked instruction (and xchg with memory, always locked) is
        // atomic and a full barrier.
        if self.prefixes() & prefix::LOCK != 0 || (self.mnemonic == M::Xchg && memory) {
            a |= Attributes::ATOMIC | Attributes::BARRIER;
        }
        if matches!(
            self.mnemonic,
            M::Lfence | M::Mfence | M::Sfence | M::Serialize
        ) {
            a |= Attributes::BARRIER;
        }
        let mut system = false;
        let mut privileged = false;
        let mut fp = false;
        for r in self.register_accesses() {
            match r.register.class() {
                RegisterClass::Control | RegisterClass::Debug | RegisterClass::Test => {
                    system = true;
                    privileged = true;
                }
                RegisterClass::System => match r.register {
                    Register::MXCSR if r.access.may_read() => fp = true,
                    Register::FPSW if r.access.may_write() => fp = true,
                    Register::MXCSR | Register::FPSW | Register::FPCW | Register::FPTW => {}
                    Register::PKRU | Register::SSP | Register::UIF | Register::TILECFG => {
                        system = true;
                    }
                    // XCR0, the MSRs, and the descriptor table and task
                    // registers.
                    _ => {
                        system = true;
                        privileged = true;
                    }
                },
                RegisterClass::Segment if r.access.may_write() => system = true,
                // (The access data has no MXCSR reads for SSE arithmetic:
                // whatever uses an x87 or vector register may raise one,
                // integer vector instructions included: a superset.)
                RegisterClass::St
                | RegisterClass::Xmm
                | RegisterClass::Ymm
                | RegisterClass::Zmm => {
                    fp = true;
                }
                RegisterClass::Flag
                    if r.access.may_write()
                        && matches!(r.register, Register::IF | Register::IOPL | Register::AC) =>
                {
                    system = true;
                    privileged = true;
                }
                _ => {}
            }
        }
        match self.mnemonic {
            M::In
            | M::Out
            | M::Ins
            | M::Outs
            | M::Hlt
            | M::Invd
            | M::Wbinvd
            | M::Wbnoinvd
            | M::Invlpg
            | M::Invlpga
            | M::Invpcid
            | M::Clts
            | M::Lmsw
            | M::Swapgs
            | M::Rdpmc
            | M::Monitor
            | M::Mwait
            | M::Rdtsc
            | M::Rdtscp
            | M::Xsetbv => {
                system = true;
                privileged = true;
            }
            // Undocumented, obsolete, and vendor instructions whose effects
            // the access rules don't fully say.
            M::Loadall286
            | M::Loadall
            | M::Umov
            | M::Svdc
            | M::Rsdc
            | M::Svldt
            | M::Rsldt
            | M::Svts
            | M::Rsts
            | M::Rdshr
            | M::Wrshr
            | M::Smint
            | M::Dmint
            | M::Rdm
            | M::Bb0Reset
            | M::Bb1Reset
            | M::CpuWrite
            | M::CpuRead => {
                system = true;
                privileged = true;
                a |= Attributes::UNMODELED;
            }
            M::Xstore
            | M::Xcryptecb
            | M::Xcryptcbc
            | M::Xcryptctr
            | M::Xcryptcfb
            | M::Xcryptofb
            | M::Montmul
            | M::Xsha1
            | M::Xsha256 => a |= Attributes::UNMODELED,
            M::Cpuid | M::Clflush | M::Clflushopt | M::Clwb | M::Pause | M::Smsw => system = true,
            M::Nop => a |= Attributes::NOP,
            _ => {}
        }
        if system {
            a |= Attributes::SYSTEM;
        }
        if privileged {
            a |= Attributes::PRIVILEGED;
        }
        if fp {
            a |= Attributes::FP_EXCEPTION;
        }
        a
    }

    /// Its explicit operands (at `address`), in [`turbonop_isa`]'s common
    /// form (see [`Operands`]).
    fn common_operands(&self, address: u64) -> impl Iterator<Item = IsaOperand<Register>> + use<> {
        let next = self.next_address(address);
        let mut out = [None; 5];
        for (k, o) in self.operands().iter().enumerate() {
            out[k] = match *o {
                Operand::None => None,
                Operand::Register(r) => Some(IsaOperand::Register(r, self.operand_access(k))),
                Operand::Memory(m) => Some(IsaOperand::Memory(memory_access(
                    &m,
                    self.operand_access(k),
                    false,
                    next,
                ))),
                #[allow(clippy::cast_possible_wrap)] // The value's bits.
                Operand::Immediate(i) => Some(IsaOperand::Immediate(Immediate {
                    value: i.value as i64,
                    bits: i.size * 8,
                })),
                Operand::Relative(r) => Some(IsaOperand::Target(r.target(next))),
                Operand::Absolute(t) => Some(IsaOperand::Target(t)),
                Operand::Far { .. } => Some(IsaOperand::Other),
            };
        }
        out.into_iter().flatten()
    }
}

/// An x86 memory operand as an access.
pub(crate) fn memory_access(
    m: &Memory,
    access: Access,
    implicit: bool,
    next: u64,
) -> MemoryAccess<Register> {
    let mask = match m.address_size {
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    };
    let vsib = m.index.is_some_and(|r| {
        matches!(
            r.class(),
            RegisterClass::Xmm | RegisterClass::Ymm | RegisterClass::Zmm
        )
    });
    #[allow(clippy::cast_possible_wrap, clippy::cast_sign_loss)] // An address's bits.
    let (base, displacement) = match m.base {
        Some(b) if b.class() == RegisterClass::Ip => (
            Base::Pc,
            (next.wrapping_add(m.displacement as u64) & mask) as i64,
        ),
        Some(b) => (Base::Register(b), m.displacement),
        None if m.index.is_none() => (Base::None, (m.displacement as u64 & mask) as i64),
        None => (Base::None, m.displacement),
    };
    let bytes = m.size.bytes();
    MemoryAccess {
        access,
        base,
        #[allow(clippy::cast_possible_truncation)] // A scale's shift: < 4.
        index: m.index.map(|r| Index {
            register: r,
            extend: turbonop_isa::Extend::None,
            shift: m.scale.trailing_zeros() as u8,
        }),
        displacement,
        segment: m.segment,
        update: Update::None,
        // (A gather's or scatter's elements, as many as its mask says, are
        // of no constant size; nor is what some operands' sizes don't say.)
        size: (!vsib && bytes != 0).then_some(u32::from(bytes)),
        vector_length_units: false,
        memory: 0,
        implicit,
    }
}

impl Isa for X86 {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Mnemonic;
    type Context = ();

    const MIN_LENGTH: usize = 1;
    const MAX_LENGTH: usize = crate::MAX_LENGTH;
    const ALIGNMENT: usize = 1;

    #[inline]
    fn context(&self, _: &[u8], _: u64) {}

    #[inline]
    fn decode(&self, _: &(), bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        crate::decode_with(bytes, self)
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn len(i: &EncodedInstruction) -> usize {
        i.len()
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Mnemonic {
        i.mnemonic()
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

impl Registers for X86 {
    type Register = Register;
    type RegisterSet = RegisterSet;

    #[inline]
    fn register_accesses(
        &self,
        _: &(),
        i: &EncodedInstruction,
        _: u64,
    ) -> impl Iterator<Item = RegisterAccess<Register>> {
        i.register_accesses()
    }

    /// The registers it may read and those it may write: as
    /// [`EncodedInstruction::read_registers`] and
    /// [`EncodedInstruction::written_registers`] have them (the x87 and MMX
    /// registers alias), with the flags.
    #[inline]
    fn register_sets(&self, _: &(), i: &EncodedInstruction, _: u64) -> (RegisterSet, RegisterSet) {
        i.register_sets()
    }
}

impl turbonop_isa::Memory for X86 {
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

impl Operands for X86 {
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

impl turbonop_isa::Assignments for X86 {
    #[inline]
    fn assignments(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
    ) -> impl Iterator<Item = turbonop_isa::Assignment<Register>> {
        i.assignments(address)
    }
}

impl Format for X86 {
    type Syntax = Syntax;

    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        _: &(),
        i: &EncodedInstruction,
        address: u64,
        syntax: Syntax,
        names: &N,
        out: &mut S,
    ) {
        /// `names` and `out` as trait objects (they may be unsized).
        struct Dyn<'a, N: ?Sized>(&'a N);
        impl<N: Names + ?Sized> Names for Dyn<'_, N> {
            fn address(&self, address: u64, out: &mut dyn TokenSink) -> bool {
                self.0.address(address, out)
            }
            fn referent(
                &self,
                referent: turbonop_isa::Referent,
                naming: turbonop_isa::Naming,
                out: &mut dyn TokenSink,
            ) -> bool {
                self.0.referent(referent, naming, out)
            }
        }
        struct Sink<'a, S: ?Sized>(&'a mut S);
        impl<S: TokenSink + ?Sized> TokenSink for Sink<'_, S> {
            fn token(&mut self, kind: turbonop_isa::TokenKind, text: &str) {
                self.0.token(kind, text);
            }
        }
        crate::format::format_tokens(i, address, syntax, &Dyn(names), &mut Sink(out));
    }
}
