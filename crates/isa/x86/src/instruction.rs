//! Decoded instructions.

use crate::spec::{Entry, attr};
use crate::{Mnemonic, Mode, Operand};

use turbonop_isa::{ControlFlow, Target};

/// How the instruction was encoded.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Encoding {
    /// Legacy (and REX) encoding.
    Legacy,
    /// Legacy with an APX REX2 prefix.
    Rex2,
    /// A VEX prefix (AVX).
    Vex,
    /// An EVEX prefix (AVX-512).
    Evex,
    /// An XOP prefix (AMD).
    Xop,
    /// AMD's 3DNow! (`0F 0F`, its opcode last).
    ThreeDNow,
}

impl Encoding {
    /// The encoding numbered `bits` in declaration order.
    #[inline]
    pub(crate) const fn from_bits(bits: u8) -> Self {
        match bits {
            0 => Encoding::Legacy,
            1 => Encoding::Rex2,
            2 => Encoding::Vex,
            3 => Encoding::Evex,
            4 => Encoding::Xop,
            _ => Encoding::ThreeDNow,
        }
    }
}

/// EVEX embedded rounding.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rounding {
    /// To nearest (`{rn-sae}`).
    Nearest,
    /// Down (`{rd-sae}`).
    Down,
    /// Up (`{ru-sae}`).
    Up,
    /// Toward zero (`{rz-sae}`).
    Zero,
}

/// Prefixes that affect how the instruction is shown or behaves.
pub mod prefix {
    /// `lock`.
    pub const LOCK: u16 = 1 << 0;
    /// `rep` (on a string instruction without a condition).
    pub const REP: u16 = 1 << 1;
    /// `repe`/`repz`.
    pub const REPE: u16 = 1 << 2;
    /// `repne`/`repnz`.
    pub const REPNE: u16 = 1 << 3;
    /// `bnd` (MPX).
    pub const BND: u16 = 1 << 4;
    /// `xacquire` (HLE).
    pub const XACQUIRE: u16 = 1 << 5;
    /// `xrelease` (HLE).
    pub const XRELEASE: u16 = 1 << 6;
    /// `3E` on a conditional branch.
    pub const HINT_TAKEN: u16 = 1 << 7;
    /// `2E` on a conditional branch.
    pub const HINT_NOT_TAKEN: u16 = 1 << 8;
    /// `F3` with no other meaning (`rep ret`).
    pub const REP_OTHER: u16 = 1 << 9;
    /// A VEX encoding of an instruction that also has an EVEX form.
    pub const VEX: u16 = 1 << 10;
}

/// A decoded instruction: its bytes, the opcode table form it decoded
/// as, and what the parse found that reading its operands needs (where
/// its opcode, ModRM, SIB, and displacement are; its operand and address
/// sizes; its prefixes' fields). Its operands are read from its bytes
/// when asked for ([`EncodedInstruction::operands`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    /// Its bytes, as encoded (the first `len`; the rest 0).
    pub(crate) bytes: [u8; crate::MAX_LENGTH],
    pub(crate) len: u8,
    pub(crate) mnemonic: Mnemonic,
    /// The opcode table form it was decoded from: the index of its access
    /// data.
    pub(crate) form: u16,
    /// The operand size in bytes (2, 4, or 8) in the low four bits, and
    /// the address size in the high four.
    pub(crate) sizes: u8,
    /// Where its opcode byte is: the last before ModRM (3DNow!'s second
    /// `0F`: its opcode is its last byte).
    pub(crate) opcode_at: u8,
    /// [`layout`] bits: where the legacy prefixes (and REX) end, and
    /// whether ModRM and SIB bytes and how wide a displacement follow the
    /// opcode.
    pub(crate) layout: u8,
    /// [`state`] bits: the mode, the encoding, REX, W, and the
    /// operand-size prefix.
    pub(crate) state: u8,
    /// [`legacy`] bits: the segment override, `lock`, the last of F2 and
    /// F3, 66, and 67.
    pub(crate) legacy: u8,
    /// The register extensions: R, X, and B (two bits each: REX's, then
    /// APX's), EVEX.b, and EVEX.z.
    pub(crate) extension: u8,
    /// VEX/EVEX/XOP.vvvv (with EVEX.V', five bits), then L (or EVEX.L'L).
    pub(crate) vex: u8,
    /// The EVEX opmask register (three bits), [`apx`] decorations (three),
    /// and the vector length (two: 0 none, 1 to 3 for 16, 32, 64 bytes).
    pub(crate) evex: u8,
}

const _: () = assert!(size_of::<EncodedInstruction>() == 28);

/// `EncodedInstruction::layout`.
pub(crate) mod layout {
    /// Where the legacy prefixes and REX end (four bits).
    pub const PREFIX_END: u8 = 0x0F;
    pub const MODRM: u8 = 1 << 4;
    pub const SIB: u8 = 1 << 5;
    /// The displacement's size: 0, 1, 2, or 4 bytes as 0 to 3.
    pub const DISPLACEMENT_SHIFT: u8 = 6;
}

/// `EncodedInstruction::state`.
pub(crate) mod state {
    /// The mode: 0, 1, 2 for 16-, 32-, 64-bit.
    pub const MODE: u8 = 0x03;
    /// The [`Encoding`](super::Encoding) (three bits).
    pub const ENCODING_SHIFT: u8 = 2;
    pub const ENCODING: u8 = 0x07 << ENCODING_SHIFT;
    /// A REX (or REX2) prefix.
    pub const REX: u8 = 1 << 5;
    /// REX.W, VEX.W, EVEX.W, or XOP.W.
    pub const W: u8 = 1 << 6;
    /// The operand-size prefix applies (66, or APX's EVEX.pp of 66).
    pub const OPERAND_SIZE: u8 = 1 << 7;
}

/// `EncodedInstruction::legacy`.
pub(crate) mod legacy {
    /// The segment override, plus 1 (0: none; three bits).
    pub const SEGMENT: u8 = 0x07;
    pub const LOCK: u8 = 1 << 3;
    /// The last of F2 and F3 (two bits: 0 none, 1 F2, 2 F3).
    pub const REP_SHIFT: u8 = 4;
    pub const REP: u8 = 0x03 << REP_SHIFT;
    pub const OPERAND_SIZE: u8 = 1 << 6;
    pub const ADDRESS_SIZE: u8 = 1 << 7;
}

/// Up to five operands, by value: [`EncodedInstruction::operands`]'s (a
/// slice, by `Deref`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Operands {
    ops: [Operand; 5],
    len: u8,
}

impl Operands {
    pub(crate) const fn new(ops: [Operand; 5], len: u8) -> Self {
        Self { ops, len }
    }

    /// The operands, as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[Operand] {
        &self.ops[..usize::from(self.len)]
    }
}

impl core::ops::Deref for Operands {
    type Target = [Operand];

    #[inline]
    fn deref(&self) -> &[Operand] {
        self.as_slice()
    }
}

impl PartialEq<[Operand]> for Operands {
    #[inline]
    fn eq(&self, other: &[Operand]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[Operand]> for Operands {
    #[inline]
    fn eq(&self, other: &&[Operand]) -> bool {
        self.as_slice() == *other
    }
}

impl<const N: usize> PartialEq<&[Operand; N]> for Operands {
    #[inline]
    fn eq(&self, other: &&[Operand; N]) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl IntoIterator for Operands {
    type Item = Operand;
    type IntoIter = core::iter::Take<core::array::IntoIter<Operand, 5>>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.ops.into_iter().take(usize::from(self.len))
    }
}

impl<'a> IntoIterator for &'a Operands {
    type Item = &'a Operand;
    type IntoIter = core::slice::Iter<'a, Operand>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

/// APX decorations, in `EncodedInstruction::evex`.
pub(crate) mod apx {
    /// `{nf}`: the instruction doesn't update the flags.
    pub const NF: u8 = 1 << 3;
    /// `{evex}`: an EVEX encoding of a legacy instruction.
    pub const EVEX: u8 = 1 << 4;
    /// CCMP/CTEST: has a default flags value (EVEX.vvvv's, inverted).
    pub const DFV: u8 = 1 << 5;
}

/// `EncodedInstruction::evex`.
pub(crate) mod evex {
    /// The opmask register.
    pub const MASK: u8 = 0x07;
    /// The vector length (0 none; 1, 2, 3: 16, 32, 64 bytes).
    pub const VECTOR_LENGTH_SHIFT: u8 = 6;
}

impl EncodedInstruction {
    /// What it is.
    #[inline]
    pub fn mnemonic(&self) -> Mnemonic {
        self.mnemonic
    }

    /// Its length in bytes.
    #[inline]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Whether it is empty (it never is).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The mode it was decoded in.
    #[inline]
    pub fn mode(&self) -> Mode {
        match self.state & state::MODE {
            0 => Mode::Bits16,
            1 => Mode::Bits32,
            _ => Mode::Bits64,
        }
    }

    /// Its opcode table form.
    #[inline]
    pub(crate) fn entry(&self) -> &'static Entry {
        &crate::tables::ENTRIES[usize::from(self.form)]
    }

    /// The ISA set it belongs to: what it needs of the CPU
    /// ([`Features::supports`](crate::Features::supports)).
    pub fn isa_set(&self) -> crate::IsaSet {
        let e = self.entry();
        // (An APX form's ND is its own: each form has one value of it.)
        let nd_or_nf = e.nd == 2 || self.evex & apx::NF != 0;
        let variant = crate::decode::isa_variant(e, u16::from(self.vector_length()), nd_or_nf);
        crate::IsaSet::from_index(
            crate::tables::ISA_ROWS[usize::from(e.isa & crate::spec::ISA_ROW)][variant],
        )
    }

    /// How it is encoded.
    #[inline]
    pub fn encoding(&self) -> Encoding {
        Encoding::from_bits((self.state & state::ENCODING) >> state::ENCODING_SHIFT)
    }

    /// Its bytes, as encoded.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The address of the instruction after it, if it's at `address`.
    #[inline]
    pub fn next_address(&self, address: u64) -> u64 {
        address.wrapping_add(u64::from(self.len))
    }

    /// Its operands, in Intel order, read from its bytes.
    #[inline]
    pub fn operands(&self) -> Operands {
        crate::decode::operands_of(self)
    }

    /// Its prefixes ([`prefix`] bits).
    #[inline]
    pub fn prefixes(&self) -> u16 {
        crate::decode::prefix_flags(self)
    }

    /// The EVEX opmask register index (`k1`..`k7`), if masked.
    #[inline]
    pub fn mask(&self) -> Option<u8> {
        let k = self.evex & evex::MASK;
        (k != 0).then_some(k)
    }

    /// EVEX zeroing-masking (`{z}`).
    #[inline]
    pub fn zeroing(&self) -> bool {
        self.extension & crate::decode::extension::Z != 0
    }

    /// EVEX's static rounding (`b` in a register form whose instruction
    /// takes it: L'L is the mode), if any.
    #[inline]
    pub fn rounding(&self) -> Option<Rounding> {
        if !self.register_embedded() || self.entry().attrs & attr::ER == 0 {
            return None;
        }
        Some(match self.vex >> 5 & 3 {
            0 => Rounding::Nearest,
            1 => Rounding::Down,
            2 => Rounding::Up,
            _ => Rounding::Zero,
        })
    }

    /// EVEX suppress-all-exceptions (`{sae}`).
    #[inline]
    pub fn suppress_all_exceptions(&self) -> bool {
        let attrs = self.entry().attrs;
        self.register_embedded() && attrs & attr::ER == 0 && attrs & attr::SAE != 0
    }

    /// Whether EVEX.b is set in a register form (rounding or SAE).
    #[inline]
    fn register_embedded(&self) -> bool {
        self.extension & crate::decode::extension::EVEX_B != 0
            && self.layout & layout::MODRM != 0
            && self.bytes[usize::from(self.opcode_at) + 1] >= 0xC0
    }

    /// APX: whether EVEX.NF suppresses the instruction's flag updates
    /// (`{nf}`).
    #[inline]
    pub fn no_flags(&self) -> bool {
        self.evex & apx::NF != 0
    }

    /// APX: whether this is the EVEX encoding of an instruction that also
    /// has a legacy one, with nothing that needs EVEX (`{evex}`).
    #[inline]
    pub fn evex_promoted(&self) -> bool {
        self.evex & apx::EVEX != 0
    }

    /// APX CCMP/CTEST: the flags set when the condition is false, as bits
    /// OF (8), SF (4), ZF (2), and CF (1).
    #[inline]
    pub fn default_flags(&self) -> Option<u8> {
        (self.evex & apx::DFV != 0).then_some(!self.vex & 0x0F)
    }

    /// Its vector length in bytes (16, 32, or 64) for VEX and EVEX; else 0.
    #[inline]
    pub fn vector_length(&self) -> u8 {
        match self.evex >> evex::VECTOR_LENGTH_SHIFT {
            0 => 0,
            n => 8 << n,
        }
    }

    /// The opcode table form it was decoded from (for tests and table
    /// tools; see [`crate::form_origin`]).
    #[doc(hidden)]
    #[inline]
    pub fn form(&self) -> u16 {
        self.form
    }

    /// The operand size in bytes (2, 4, or 8).
    #[inline]
    pub(crate) fn operand_size(&self) -> u8 {
        self.sizes & 0x0F
    }

    /// The address size in bytes (2, 4, or 8).
    #[inline]
    pub(crate) fn address_size(&self) -> u8 {
        self.sizes >> 4
    }

    #[inline]
    pub(crate) fn has_attr(&self, a: u32) -> bool {
        self.entry().attrs & a != 0
    }

    /// The immediate that selected a pseudo-op mnemonic (`cmpltps`), if
    /// any: a compare's last byte, if it is small enough.
    pub(crate) fn pseudo_imm(&self) -> Option<u8> {
        if !self.has_attr(attr::CMP_PSEUDO) {
            return None;
        }
        let imm = self.bytes[usize::from(self.len) - 1];
        let limit = if self.encoding() == Encoding::Vex {
            32
        } else {
            8
        };
        (imm < limit).then_some(imm)
    }

    /// Whether this is a string instruction that accepts `rep`.
    pub fn is_string(&self) -> bool {
        self.has_attr(attr::REP | attr::REPE)
    }

    /// How control leaves this instruction, at `address`.
    pub fn flow(&self, address: u64) -> ControlFlow {
        use Mnemonic as M;
        use turbonop_isa::FlowKind as K;
        let target = || match self.branch_target(address) {
            Some(t) => Target::Direct(t),
            None => Target::Indirect,
        };
        match self.mnemonic {
            M::Jmp | M::Jmpabs => ControlFlow::new(K::Jump, target()),
            M::Jo
            | M::Jno
            | M::Jb
            | M::Jae
            | M::Je
            | M::Jne
            | M::Jbe
            | M::Ja
            | M::Js
            | M::Jns
            | M::Jp
            | M::Jnp
            | M::Jl
            | M::Jge
            | M::Jle
            | M::Jg
            | M::Jcxz
            | M::Jecxz
            | M::Jrcxz
            | M::Loop
            | M::Loope
            | M::Loopne
            // (Its target is the abort handler's.)
            | M::Xbegin => ControlFlow::new(K::Jump, target()).when(true),
            M::Call => ControlFlow::new(K::Call, target()),
            M::Ret
            | M::Retf
            | M::Retfq
            | M::Iret
            | M::Iretd
            | M::Iretq
            | M::Sysret
            | M::Sysretq
            | M::Sysexit
            | M::Uiret
            | M::Eretu
            | M::Erets => ControlFlow::RETURN,
            // `int 3` is a breakpoint.
            M::Int if matches!(self.operands().first(), Some(Operand::Immediate(i)) if i.value == 3) => {
                ControlFlow::TRAP
            }
            M::Int | M::Syscall | M::Sysenter | M::Vmcall | M::Vmmcall | M::Tdcall | M::Seamcall => {
                ControlFlow::SYSTEM_CALL
            }
            // (Only if OF is set.)
            M::Into => ControlFlow::SYSTEM_CALL.when(true),
            M::Ud2 | M::Hlt => ControlFlow::TRAP,
            // (Control goes to the guest; on, only if entering it fails.)
            M::Vmlaunch | M::Vmresume => ControlFlow::TRAP.when(true),
            _ => ControlFlow::NEXT,
        }
    }

    /// The target of a direct branch or call (at `address`), if any.
    pub fn branch_target(&self, address: u64) -> Option<u64> {
        crate::decode::branch_target(self, address)
    }
}
