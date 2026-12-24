//! MSIL on turbonop-isa's interface: [`Msil`], the decoder ([`Isa`]), and
//! its text ([`Format`]).

use alloc::vec::Vec;
use core::fmt::Write;

use turbonop_isa::{
    Attributes, ControlFlow, DecodeError, FlowKind, Format, Isa, MetadataToken, Names, Naming,
    Referent, Target, TokenKind, TokenSink,
};

use crate::decode::{self, DecodeFailure, EncodedInstruction, MAX_HEAD, Operand, instructions};
use crate::opcode::{Opcode, OperandKind};

/// MSIL's decoder. (It has no configuration: every CLI runs the same
/// instructions.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Msil;

/// What a scan of a method's code finds that its instructions' queries
/// need: each `switch`'s targets (its table follows its head, which is all
/// an [`EncodedInstruction`] holds).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    /// Each switch's address and its targets' (sorted by address).
    switches: Vec<(u64, Vec<u64>)>,
}

impl Context {
    /// The targets of the switch at `address`, if the scan found one there.
    pub fn switch_targets(&self, address: u64) -> Option<&[u64]> {
        let i = self
            .switches
            .binary_search_by_key(&address, |(a, _)| *a)
            .ok()?;
        Some(&self.switches[i].1)
    }
}

/// The syntax MSIL's text is in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Syntax {
    /// ILDasm's and System.Reflection.Metadata's: `call void C::M()`,
    /// `br.s IL_0010`, `switch (IL_0004, IL_0008)`; floats as their bits
    /// (`ldc.r4 0x40200000`).
    #[default]
    Il,
}

#[allow(clippy::cast_sign_loss)]
fn address_of(offset: i64) -> u64 {
    offset as u64
}

#[allow(clippy::cast_possible_wrap)]
fn offset_of(address: u64) -> i64 {
    address as i64
}

impl Isa for Msil {
    type EncodedInstruction = EncodedInstruction;
    type Opcode = Opcode;
    type Context = Context;

    const MIN_LENGTH: usize = 1;
    const MAX_LENGTH: usize = MAX_HEAD;
    const ALIGNMENT: usize = 1;

    fn context(&self, code: &[u8], address: u64) -> Context {
        let mut switches = Vec::new();
        // (Most methods have no switch: no byte of one, no scan.)
        if !code.contains(&0x45) {
            return Context { switches };
        }
        for (offset, i) in instructions(code).flatten() {
            if i.opcode().operand() == OperandKind::Switch {
                let at = address.wrapping_add(u64::from(offset));
                let targets =
                    decode::switch_targets(&code[offset as usize..], offset_of(at)).map(address_of);
                switches.push((at, targets.collect()));
            }
        }
        // (In address order already, unless `address` wraps.)
        switches.sort_by_key(|(a, _)| *a);
        Context { switches }
    }

    fn decode(&self, _: &Context, bytes: &[u8], _: u64) -> Result<EncodedInstruction, DecodeError> {
        decode::decode(bytes).map_err(|e| match e {
            DecodeFailure::Unknown(_) => DecodeError::Undefined,
            DecodeFailure::Truncated { needed, .. } => DecodeError::Truncated {
                needed: u8::try_from(needed).unwrap_or(u8::MAX),
            },
        })
    }

    #[inline]
    fn bytes(i: &EncodedInstruction) -> &[u8] {
        i.bytes()
    }

    #[inline]
    fn len(i: &EncodedInstruction) -> usize {
        i.len() as usize
    }

    #[inline]
    fn opcode(i: &EncodedInstruction) -> Opcode {
        i.opcode()
    }

    /// Branches (`br`, `leave`) jump; conditional ones (`brtrue`, `beq`,
    /// ...) and `switch` (which goes on when its index is out of range)
    /// jump if a condition holds; calls (`call`, `callvirt`, `newobj`)
    /// call a method a token names (no address: `Target::None`), `calli`
    /// one computed; `jmp` leaves for the method its token names; `ret`
    /// returns, as `endfinally` and `endfilter` return from a handler;
    /// `throw`, `rethrow`, and `break` trap.
    fn flow(&self, _: &Context, i: &EncodedInstruction, address: u64) -> ControlFlow {
        let direct = || {
            let target = i.branch_target(offset_of(address)).unwrap_or(0);
            ControlFlow::new(FlowKind::Jump, Target::Direct(address_of(target)))
        };
        match i.opcode().value() {
            // br.s, br, leave, leave.s
            0x2B | 0x38 | 0xDD | 0xDE => direct(),
            // The conditional branches, short and long.
            0x2C..=0x37 | 0x39..=0x44 => direct().when(true),
            0x45 => ControlFlow::new(FlowKind::Jump, Target::Table).when(true),
            // call, callvirt, newobj
            0x28 | 0x6F | 0x73 => ControlFlow::new(FlowKind::Call, Target::None),
            // calli
            0x29 => ControlFlow::new(FlowKind::Call, Target::Indirect),
            // jmp
            0x27 => ControlFlow::new(FlowKind::Jump, Target::None),
            // ret, endfinally, endfilter
            0x2A | 0xDC | 0xFE11 => ControlFlow::RETURN,
            // throw, rethrow, break
            0x7A | 0xFE1A | 0x01 => ControlFlow::TRAP,
            _ => ControlFlow::NEXT,
        }
    }

    fn table_targets(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        address: u64,
        f: &mut dyn FnMut(u64),
    ) {
        if i.opcode().operand() == OperandKind::Switch {
            for &t in cx.switch_targets(address).unwrap_or_default() {
                f(t);
            }
        }
    }

    fn attributes(&self, i: &EncodedInstruction) -> Attributes {
        match i.opcode().value() {
            0x00 => Attributes::NOP,
            _ => Attributes::NONE,
        }
    }
}

/// Text of a number, made without allocating.
struct Text {
    bytes: [u8; 40],
    len: usize,
}

impl Text {
    fn new() -> Self {
        Text {
            bytes: [0; 40],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        let to = self.bytes.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

fn token<S: TokenSink + ?Sized>(out: &mut S, kind: TokenKind, args: core::fmt::Arguments<'_>) {
    let mut t = Text::new();
    let _ = t.write_fmt(args);
    out.token(kind, t.as_str());
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn label<S: TokenSink + ?Sized>(out: &mut S, target: i64) {
    token(
        out,
        TokenKind::Address,
        format_args!("IL_{:04x}", target as i32 as u32),
    );
}

/// A sink of any size, as `dyn TokenSink` (a [`Names`] writes to one).
struct Forward<'a, S: ?Sized>(&'a mut S);

impl<S: TokenSink + ?Sized> TokenSink for Forward<'_, S> {
    #[inline]
    fn token(&mut self, kind: TokenKind, text: &str) {
        self.0.token(kind, text);
    }
}

impl Format for Msil {
    type Syntax = Syntax;

    /// The instruction as IL: its mnemonic, then its operand: a number, a
    /// label, a float's bits, a switch's labels, or a token as `names`
    /// names it ([`Referent::Token`]; `ldtoken`'s with
    /// [`Naming::WithKind`]): a token it doesn't name is written in
    /// hex (`0x0a000001`), as is a user string's token where the opcode
    /// takes no string, or another where it takes one.
    fn format<S: TokenSink + ?Sized, N: Names + ?Sized>(
        &self,
        cx: &Context,
        i: &EncodedInstruction,
        address: u64,
        _: Syntax,
        names: &N,
        out: &mut S,
    ) {
        let op = i.opcode();
        out.token(TokenKind::Mnemonic, op.mnemonic());
        let operand = i.operand();
        if operand == Operand::None {
            return;
        }
        out.token(TokenKind::Punctuation, " ");
        match operand {
            Operand::None => {}
            Operand::Var(v) => token(out, TokenKind::Number, format_args!("{v}")),
            Operand::Int(v) => token(out, TokenKind::Number, format_args!("{v}")),
            Operand::Float32(b) => token(out, TokenKind::Number, format_args!("{b:#010x}")),
            Operand::Float64(b) => token(out, TokenKind::Number, format_args!("{b:#018x}")),
            Operand::Branch(_) => {
                label(out, i.branch_target(offset_of(address)).unwrap_or(0));
            }
            Operand::Switch(count) => {
                out.token(TokenKind::Punctuation, "(");
                match cx.switch_targets(address) {
                    Some(targets) => {
                        for (n, &t) in targets.iter().enumerate() {
                            if n > 0 {
                                out.token(TokenKind::Punctuation, ", ");
                            }
                            label(out, offset_of(t));
                        }
                    }
                    // (A context not of this code: what it doesn't know.)
                    None => token(out, TokenKind::Comment, format_args!("{count} targets")),
                }
                out.token(TokenKind::Punctuation, ")");
            }
            Operand::Token(t) => {
                // A user string's token (0x70) where a string is taken, and
                // only there.
                let string = op.operand() == OperandKind::String;
                let named = string == (t >> 24 == 0x70) && {
                    let naming = if op.operand() == OperandKind::Tok {
                        Naming::WithKind
                    } else {
                        Naming::Plain
                    };
                    names.referent(Referent::Token(MetadataToken(t)), naming, &mut Forward(out))
                };
                if !named {
                    token(out, TokenKind::Number, format_args!("{t:#010x}"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    use turbonop_isa::Unnamed;

    use super::*;

    fn text(code: &[u8], names: &dyn Names) -> Vec<String> {
        let cx = Msil.context(code, 0x100);
        let mut out = Vec::new();
        let mut at = 0;
        while at < code.len() {
            let i = Msil.decode(&cx, &code[at..], 0x100 + at as u64).unwrap();
            let mut s = String::new();
            Msil.format(&cx, &i, 0x100 + at as u64, Syntax::Il, names, &mut s);
            out.push(s);
            at += Msil::len(&i);
        }
        out
    }

    struct Tokens;

    impl Names for Tokens {
        fn referent(&self, referent: Referent, naming: Naming, out: &mut dyn TokenSink) -> bool {
            let Referent::Token(MetadataToken(t)) = referent else {
                return false;
            };
            match (t, naming) {
                (0x0A00_0001, Naming::Plain) => out.token(TokenKind::Name, "void C::M()"),
                (0x7000_0001, Naming::Plain) => out.token(TokenKind::Name, "\"hi\""),
                (0x0400_0001, Naming::WithKind) => {
                    out.token(TokenKind::Name, "field int32 C::f");
                }
                _ => return false,
            }
            true
        }
    }

    #[test]
    fn text_as_il() {
        let code = [
            0x00, // nop
            0x22, 0, 0, 0x20, 0x40, // ldc.r4
            0x23, 0, 0, 0, 0, 0, 0, 0x04, 0x40, // ldc.r8
            0x2B, 0xFE, // br.s (to itself)
            0x45, 2, 0, 0, 0, 1, 0, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF, // switch
            0x28, 1, 0, 0, 0x0A, // call
            0x28, 2, 0, 0, 0x0A, // call (no name)
            0x72, 1, 0, 0, 0x70, // ldstr
            0x72, 1, 0, 0, 0x0A, // ldstr of a member: hex
            0x28, 1, 0, 0, 0x70, // call of a string: hex
            0xD0, 1, 0, 0, 0x04, // ldtoken
            0x45, 0, 0, 0, 0, // switch, none
            0xFE, 0x0C, 0x03, 0x01, // ldloc 259
        ];
        assert_eq!(
            text(&code, &Tokens),
            [
                "nop",
                "ldc.r4 0x40200000",
                "ldc.r8 0x4004000000000000",
                "br.s IL_010f",
                "switch (IL_011f, IL_010e)",
                "call void C::M()",
                "call 0x0a000002",
                "ldstr \"hi\"",
                "ldstr 0x0a000001",
                "call 0x70000001",
                "ldtoken field int32 C::f",
                "switch ()",
                "ldloc 259",
            ]
        );
        assert_eq!(text(&code, &Unnamed)[5], "call 0x0a000001");
    }

    #[test]
    fn flow_and_tables() {
        let code = [
            0x2C, 0x02, // brfalse.s +2
            0x45, 1, 0, 0, 0, 0, 0, 0, 0, // switch (next)
            0x29, 1, 0, 0, 0x11, // calli
            0x2A, // ret
        ];
        let cx = Msil.context(&code, 0);
        let i = Msil.decode(&cx, &code, 0).unwrap();
        let f = Msil.flow(&cx, &i, 0);
        assert!(f.conditional && f.direct_target() == Some(4) && f.ends_block());
        let s = Msil.decode(&cx, &code[2..], 2).unwrap();
        assert_eq!(Msil::len(&s), 9);
        assert_eq!(Msil::bytes(&s), [0x45, 1, 0, 0, 0]);
        let f = Msil.flow(&cx, &s, 2);
        assert!(f.target == Target::Table && f.falls_through());
        let mut targets = Vec::new();
        Msil.table_targets(&cx, &s, 2, &mut |t| targets.push(t));
        assert_eq!(targets, [11]);
        let c = Msil.decode(&cx, &code[11..], 11).unwrap();
        assert_eq!(
            Msil.flow(&cx, &c, 11),
            ControlFlow::new(FlowKind::Call, Target::Indirect)
        );
        let r = Msil.decode(&cx, &code[16..], 16).unwrap();
        assert_eq!(Msil.flow(&cx, &r, 16), ControlFlow::RETURN);
        assert_eq!(Msil.decode(&cx, &[0x24], 0), Err(DecodeError::Undefined));
        assert_eq!(
            Msil.decode(&cx, &[0x20, 0], 0),
            Err(DecodeError::Truncated { needed: 5 })
        );
        assert_eq!(
            Msil.attributes(&Msil.decode(&cx, &[0], 0).unwrap()),
            Attributes::NOP
        );
    }
}
