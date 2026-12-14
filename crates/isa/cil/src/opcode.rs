//! Every opcode (one byte, and two with the `0xFE` prefix) and its operand
//! (ECMA-335 III.1.2.1, and `System.Reflection.Emit`'s `OpCodes`).

/// What follows an opcode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OperandKind {
    /// Nothing.
    None,
    /// An argument or local's number, one byte.
    ShortVar,
    /// An argument or local's number, two bytes.
    Var,
    /// A signed byte.
    ShortI,
    /// A 32-bit integer.
    I,
    /// A 64-bit integer.
    I8,
    /// A 32-bit float.
    ShortR,
    /// A 64-bit float.
    R,
    /// A branch's signed byte offset (from the next instruction).
    ShortBrTarget,
    /// A branch's 32-bit offset.
    BrTarget,
    /// A count, then that many 32-bit offsets.
    Switch,
    /// A method token (MethodDef, MemberRef, MethodSpec).
    Method,
    /// A field token (Field, MemberRef).
    Field,
    /// A type token (TypeDef, TypeRef, TypeSpec).
    Type,
    /// A type, method, or field token (`ldtoken`).
    Tok,
    /// A user string token.
    String,
    /// A stand-alone signature token (`calli`).
    Sig,
}

impl OperandKind {
    /// Its name as System.Reflection.Emit's `OperandType` spells it.
    pub fn reflection_name(self) -> &'static str {
        match self {
            Self::None => "InlineNone",
            Self::ShortVar => "ShortInlineVar",
            Self::Var => "InlineVar",
            Self::ShortI => "ShortInlineI",
            Self::I => "InlineI",
            Self::I8 => "InlineI8",
            Self::ShortR => "ShortInlineR",
            Self::R => "InlineR",
            Self::ShortBrTarget => "ShortInlineBrTarget",
            Self::BrTarget => "InlineBrTarget",
            Self::Switch => "InlineSwitch",
            Self::Method => "InlineMethod",
            Self::Field => "InlineField",
            Self::Type => "InlineType",
            Self::Tok => "InlineTok",
            Self::String => "InlineString",
            Self::Sig => "InlineSig",
        }
    }

    /// Its fixed size (a switch's is its count's: its targets follow).
    pub fn size(self) -> usize {
        match self {
            Self::None => 0,
            Self::ShortVar | Self::ShortI | Self::ShortBrTarget => 1,
            Self::Var => 2,
            Self::I8 | Self::R => 8,
            _ => 4,
        }
    }

    /// Whether it is a metadata token.
    pub fn is_token(self) -> bool {
        matches!(
            self,
            Self::Method | Self::Field | Self::Type | Self::Tok | Self::String | Self::Sig
        )
    }
}

/// An opcode: which instruction an instruction is. A number, dense from
/// 0 in the order of its value ([`Opcode::all`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Opcode(u8);

impl core::fmt::Debug for Opcode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.mnemonic())
    }
}

use OperandKind as K;

macro_rules! table {
    ($( $v:literal $name:literal $k:ident ),* $(,)?) => {
        &[ $( ($v, $name, K::$k) ),* ]
    };
}

/// Every opcode: its value, its name, its operand; by value.
const TABLE: &[(u16, &str, OperandKind)] = table![
    0x00 "nop" None, 0x01 "break" None,
    0x02 "ldarg.0" None, 0x03 "ldarg.1" None, 0x04 "ldarg.2" None, 0x05 "ldarg.3" None,
    0x06 "ldloc.0" None, 0x07 "ldloc.1" None, 0x08 "ldloc.2" None, 0x09 "ldloc.3" None,
    0x0A "stloc.0" None, 0x0B "stloc.1" None, 0x0C "stloc.2" None, 0x0D "stloc.3" None,
    0x0E "ldarg.s" ShortVar, 0x0F "ldarga.s" ShortVar, 0x10 "starg.s" ShortVar,
    0x11 "ldloc.s" ShortVar, 0x12 "ldloca.s" ShortVar, 0x13 "stloc.s" ShortVar,
    0x14 "ldnull" None, 0x15 "ldc.i4.m1" None, 0x16 "ldc.i4.0" None, 0x17 "ldc.i4.1" None,
    0x18 "ldc.i4.2" None, 0x19 "ldc.i4.3" None, 0x1A "ldc.i4.4" None, 0x1B "ldc.i4.5" None,
    0x1C "ldc.i4.6" None, 0x1D "ldc.i4.7" None, 0x1E "ldc.i4.8" None,
    0x1F "ldc.i4.s" ShortI, 0x20 "ldc.i4" I, 0x21 "ldc.i8" I8, 0x22 "ldc.r4" ShortR,
    0x23 "ldc.r8" R, 0x25 "dup" None, 0x26 "pop" None, 0x27 "jmp" Method,
    0x28 "call" Method, 0x29 "calli" Sig, 0x2A "ret" None,
    0x2B "br.s" ShortBrTarget, 0x2C "brfalse.s" ShortBrTarget, 0x2D "brtrue.s" ShortBrTarget,
    0x2E "beq.s" ShortBrTarget, 0x2F "bge.s" ShortBrTarget, 0x30 "bgt.s" ShortBrTarget,
    0x31 "ble.s" ShortBrTarget, 0x32 "blt.s" ShortBrTarget, 0x33 "bne.un.s" ShortBrTarget,
    0x34 "bge.un.s" ShortBrTarget, 0x35 "bgt.un.s" ShortBrTarget, 0x36 "ble.un.s" ShortBrTarget,
    0x37 "blt.un.s" ShortBrTarget,
    0x38 "br" BrTarget, 0x39 "brfalse" BrTarget, 0x3A "brtrue" BrTarget, 0x3B "beq" BrTarget,
    0x3C "bge" BrTarget, 0x3D "bgt" BrTarget, 0x3E "ble" BrTarget, 0x3F "blt" BrTarget,
    0x40 "bne.un" BrTarget, 0x41 "bge.un" BrTarget, 0x42 "bgt.un" BrTarget,
    0x43 "ble.un" BrTarget, 0x44 "blt.un" BrTarget, 0x45 "switch" Switch,
    0x46 "ldind.i1" None, 0x47 "ldind.u1" None, 0x48 "ldind.i2" None, 0x49 "ldind.u2" None,
    0x4A "ldind.i4" None, 0x4B "ldind.u4" None, 0x4C "ldind.i8" None, 0x4D "ldind.i" None,
    0x4E "ldind.r4" None, 0x4F "ldind.r8" None, 0x50 "ldind.ref" None, 0x51 "stind.ref" None,
    0x52 "stind.i1" None, 0x53 "stind.i2" None, 0x54 "stind.i4" None, 0x55 "stind.i8" None,
    0x56 "stind.r4" None, 0x57 "stind.r8" None,
    0x58 "add" None, 0x59 "sub" None, 0x5A "mul" None, 0x5B "div" None, 0x5C "div.un" None,
    0x5D "rem" None, 0x5E "rem.un" None, 0x5F "and" None, 0x60 "or" None, 0x61 "xor" None,
    0x62 "shl" None, 0x63 "shr" None, 0x64 "shr.un" None, 0x65 "neg" None, 0x66 "not" None,
    0x67 "conv.i1" None, 0x68 "conv.i2" None, 0x69 "conv.i4" None, 0x6A "conv.i8" None,
    0x6B "conv.r4" None, 0x6C "conv.r8" None, 0x6D "conv.u4" None, 0x6E "conv.u8" None,
    0x6F "callvirt" Method, 0x70 "cpobj" Type, 0x71 "ldobj" Type, 0x72 "ldstr" String,
    0x73 "newobj" Method, 0x74 "castclass" Type, 0x75 "isinst" Type, 0x76 "conv.r.un" None,
    0x79 "unbox" Type, 0x7A "throw" None, 0x7B "ldfld" Field, 0x7C "ldflda" Field,
    0x7D "stfld" Field, 0x7E "ldsfld" Field, 0x7F "ldsflda" Field, 0x80 "stsfld" Field,
    0x81 "stobj" Type,
    0x82 "conv.ovf.i1.un" None, 0x83 "conv.ovf.i2.un" None, 0x84 "conv.ovf.i4.un" None,
    0x85 "conv.ovf.i8.un" None, 0x86 "conv.ovf.u1.un" None, 0x87 "conv.ovf.u2.un" None,
    0x88 "conv.ovf.u4.un" None, 0x89 "conv.ovf.u8.un" None, 0x8A "conv.ovf.i.un" None,
    0x8B "conv.ovf.u.un" None, 0x8C "box" Type, 0x8D "newarr" Type, 0x8E "ldlen" None,
    0x8F "ldelema" Type,
    0x90 "ldelem.i1" None, 0x91 "ldelem.u1" None, 0x92 "ldelem.i2" None, 0x93 "ldelem.u2" None,
    0x94 "ldelem.i4" None, 0x95 "ldelem.u4" None, 0x96 "ldelem.i8" None, 0x97 "ldelem.i" None,
    0x98 "ldelem.r4" None, 0x99 "ldelem.r8" None, 0x9A "ldelem.ref" None,
    0x9B "stelem.i" None, 0x9C "stelem.i1" None, 0x9D "stelem.i2" None, 0x9E "stelem.i4" None,
    0x9F "stelem.i8" None, 0xA0 "stelem.r4" None, 0xA1 "stelem.r8" None, 0xA2 "stelem.ref" None,
    0xA3 "ldelem" Type, 0xA4 "stelem" Type, 0xA5 "unbox.any" Type,
    0xB3 "conv.ovf.i1" None, 0xB4 "conv.ovf.u1" None, 0xB5 "conv.ovf.i2" None,
    0xB6 "conv.ovf.u2" None, 0xB7 "conv.ovf.i4" None, 0xB8 "conv.ovf.u4" None,
    0xB9 "conv.ovf.i8" None, 0xBA "conv.ovf.u8" None,
    0xC2 "refanyval" Type, 0xC3 "ckfinite" None, 0xC6 "mkrefany" Type,
    0xD0 "ldtoken" Tok, 0xD1 "conv.u2" None, 0xD2 "conv.u1" None, 0xD3 "conv.i" None,
    0xD4 "conv.ovf.i" None, 0xD5 "conv.ovf.u" None, 0xD6 "add.ovf" None, 0xD7 "add.ovf.un" None,
    0xD8 "mul.ovf" None, 0xD9 "mul.ovf.un" None, 0xDA "sub.ovf" None, 0xDB "sub.ovf.un" None,
    0xDC "endfinally" None, 0xDD "leave" BrTarget, 0xDE "leave.s" ShortBrTarget,
    0xDF "stind.i" None, 0xE0 "conv.u" None,
    0xFE00 "arglist" None, 0xFE01 "ceq" None, 0xFE02 "cgt" None, 0xFE03 "cgt.un" None,
    0xFE04 "clt" None, 0xFE05 "clt.un" None, 0xFE06 "ldftn" Method, 0xFE07 "ldvirtftn" Method,
    0xFE09 "ldarg" Var, 0xFE0A "ldarga" Var, 0xFE0B "starg" Var, 0xFE0C "ldloc" Var,
    0xFE0D "ldloca" Var, 0xFE0E "stloc" Var, 0xFE0F "localloc" None, 0xFE11 "endfilter" None,
    0xFE12 "unaligned." ShortI, 0xFE13 "volatile." None, 0xFE14 "tail." None,
    0xFE15 "initobj" Type, 0xFE16 "constrained." Type, 0xFE17 "cpblk" None,
    0xFE18 "initblk" None, 0xFE19 "no." ShortI, 0xFE1A "rethrow" None, 0xFE1C "sizeof" Type,
    0xFE1D "refanytype" None, 0xFE1E "readonly." None,
];

/// The number of opcodes.
pub const OPCODE_COUNT: usize = TABLE.len();

const _: () = assert!(OPCODE_COUNT <= u8::MAX as usize);
const _: () = assert!((index_of(0x00) as usize) < OPCODE_COUNT);
const _: () = assert!((index_of(0x45) as usize) < OPCODE_COUNT);

#[allow(clippy::cast_possible_truncation)]
const fn by_second_byte(two_byte: bool) -> [u8; 256] {
    let mut t = [u8::MAX; 256];
    let mut i = 0;
    while i < TABLE.len() {
        let v = TABLE[i].0;
        if (v >> 8 == 0xFE) == two_byte {
            t[(v & 0xFF) as usize] = i as u8;
        }
        i += 1;
    }
    t
}

static ONE_BYTE: [u8; 256] = by_second_byte(false);
static TWO_BYTE: [u8; 256] = by_second_byte(true);

/// The index of the opcode of value `value` (`u8::MAX` if none).
#[allow(clippy::cast_possible_truncation)]
const fn index_of(value: u16) -> u8 {
    let mut i = 0;
    while i < TABLE.len() {
        if TABLE[i].0 == value {
            return i as u8;
        }
        i += 1;
    }
    u8::MAX
}

impl Opcode {
    /// `nop`.
    pub const NOP: Opcode = Opcode(index_of(0x00));
    /// `switch`.
    pub const SWITCH: Opcode = Opcode(index_of(0x45));

    /// The opcode with value `value` (a byte, or `0xFE00` and the second).
    pub fn from_value(value: u16) -> Option<Opcode> {
        let i = match value >> 8 {
            0 => ONE_BYTE[usize::from(value)],
            0xFE => TWO_BYTE[usize::from(value & 0xFF)],
            _ => return None,
        };
        (usize::from(i) < TABLE.len()).then_some(Opcode(i))
    }

    /// Every opcode, by value.
    pub fn all() -> impl Iterator<Item = Opcode> {
        #[allow(clippy::cast_possible_truncation)]
        (0..TABLE.len()).map(|i| Opcode(i as u8))
    }

    /// Its value: one byte, or `0xFE00` and the second.
    pub fn value(self) -> u16 {
        TABLE[usize::from(self.0)].0
    }

    /// Its name (`ldarg.0`, `call`, `unaligned.`).
    pub fn mnemonic(self) -> &'static str {
        TABLE[usize::from(self.0)].1
    }

    /// Its operand.
    pub fn operand(self) -> OperandKind {
        TABLE[usize::from(self.0)].2
    }

    /// How many bytes encode it (1, or 2 after the `0xFE` prefix).
    pub fn encoded_len(self) -> usize {
        if self.value() >> 8 == 0xFE { 2 } else { 1 }
    }

    /// A short branch's long form (`br.s`'s `br`, `leave.s`'s `leave`):
    /// what it becomes when its target is out of a byte's reach.
    pub fn long_form(self) -> Option<Opcode> {
        let long = match self.value() {
            // br.s .. blt.un.s, to br .. blt.un.
            v @ 0x2B..=0x37 => v + 0x0D,
            // leave.s
            0xDE => 0xDD,
            _ => return None,
        };
        Opcode::from_value(long)
    }

    /// A long branch's short form (`br`'s `br.s`): the canonical one when
    /// its target is in a byte's reach.
    pub fn short_form(self) -> Option<Opcode> {
        let short = match self.value() {
            v @ 0x38..=0x44 => v - 0x0D,
            0xDD => 0xDE,
            _ => return None,
        };
        Opcode::from_value(short)
    }

    /// Whether it is a prefix of the instruction after it (`unaligned.`,
    /// `volatile.`, `tail.`, `constrained.`, `no.`, `readonly.`).
    pub fn is_prefix(self) -> bool {
        matches!(
            self.value(),
            0xFE12 | 0xFE13 | 0xFE14 | 0xFE16 | 0xFE19 | 0xFE1E
        )
    }
}

impl turbonop_isa::Opcode for Opcode {
    #[allow(clippy::cast_possible_truncation)]
    const COUNT: u32 = OPCODE_COUNT as u32;

    #[inline]
    fn index(self) -> u32 {
        u32::from(self.0)
    }

    #[inline]
    fn mnemonic(self) -> &'static str {
        Opcode::mnemonic(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        let mut seen = alloc::collections::BTreeSet::new();
        for op in Opcode::all() {
            assert!(seen.insert(op.value()), "{:#x} twice", op.value());
            assert_eq!(Opcode::from_value(op.value()), Some(op));
        }
        assert_eq!(OPCODE_COUNT, 219);
        for v in [0x24, 0xFE08, 0xFF, 0x1234, 0xFEFF] {
            assert!(Opcode::from_value(v).is_none(), "{v:#x}");
        }
        // By value, so dense indexes are in order too.
        assert!(
            Opcode::all()
                .zip(Opcode::all().skip(1))
                .all(|(a, b)| a.value() < b.value())
        );
    }
}
