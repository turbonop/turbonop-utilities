// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The operators' encodings.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpKind {
    Prefix,
    Postfix,
    Binary,
    Array,
    Member,
    New,
    Del,
    Call,
    CCast,
    Conditional,
    NameOnly,
    NamedCast,
    OfIdOp,
}

pub(super) struct Op {
    pub(super) enc: &'static [u8; 2],
    pub(super) kind: OpKind,
    pub(super) flag: bool,
    pub(super) prec: Prec,
    pub(super) name: &'static [u8],
}

impl Op {
    /// The operator as an expression spells it (`+`, `sizeof `).
    pub(super) fn symbol(&self) -> &'static [u8] {
        if matches!(self.kind, OpKind::NamedCast | OpKind::OfIdOp) {
            return self.name;
        }
        let s = &self.name[b"operator".len()..];
        s.strip_prefix(b" ").unwrap_or(s)
    }
}

macro_rules! ops {
    ($($enc:literal $kind:ident $flag:literal $prec:ident $name:literal;)*) => {
        &[$(Op { enc: $enc, kind: OpKind::$kind, flag: $flag, prec: Prec::$prec, name: $name }),*]
    };
}

/// Operator encodings, ordered by encoding.
pub(super) static OPS: &[Op] = ops! {
    b"aN" Binary false Assign b"operator&=";
    b"aS" Binary false Assign b"operator=";
    b"aa" Binary false AndIf b"operator&&";
    b"ad" Prefix false Unary b"operator&";
    b"an" Binary false And b"operator&";
    b"at" OfIdOp true Unary b"alignof ";
    b"aw" NameOnly false Primary b"operator co_await";
    b"az" OfIdOp false Unary b"alignof ";
    b"cc" NamedCast false Postfix b"const_cast";
    b"cl" Call false Postfix b"operator()";
    b"cm" Binary false Comma b"operator,";
    b"co" Prefix false Unary b"operator~";
    b"cp" Call true Postfix b"operator()";
    b"cv" CCast false Cast b"operator";
    b"dV" Binary false Assign b"operator/=";
    b"da" Del true Unary b"operator delete[]";
    b"dc" NamedCast false Postfix b"dynamic_cast";
    b"de" Prefix false Unary b"operator*";
    b"dl" Del false Unary b"operator delete";
    b"ds" Member false PtrMem b"operator.*";
    b"dt" Member false Postfix b"operator.";
    b"dv" Binary false Assign b"operator/";
    b"eO" Binary false Assign b"operator^=";
    b"eo" Binary false Xor b"operator^";
    b"eq" Binary false Equality b"operator==";
    b"ge" Binary false Relational b"operator>=";
    b"gt" Binary false Relational b"operator>";
    b"ix" Array false Postfix b"operator[]";
    b"lS" Binary false Assign b"operator<<=";
    b"le" Binary false Relational b"operator<=";
    b"ls" Binary false Shift b"operator<<";
    b"lt" Binary false Relational b"operator<";
    b"mI" Binary false Assign b"operator-=";
    b"mL" Binary false Assign b"operator*=";
    b"mi" Binary false Additive b"operator-";
    b"ml" Binary false Multiplicative b"operator*";
    b"mm" Postfix false Postfix b"operator--";
    b"na" New true Unary b"operator new[]";
    b"ne" Binary false Equality b"operator!=";
    b"ng" Prefix false Unary b"operator-";
    b"nt" Prefix false Unary b"operator!";
    b"nw" New false Unary b"operator new";
    b"oR" Binary false Assign b"operator|=";
    b"oo" Binary false OrIf b"operator||";
    b"or" Binary false Ior b"operator|";
    b"pL" Binary false Assign b"operator+=";
    b"pl" Binary false Additive b"operator+";
    b"pm" Member true PtrMem b"operator->*";
    b"pp" Postfix false Postfix b"operator++";
    b"ps" Prefix false Unary b"operator+";
    b"pt" Member true Postfix b"operator->";
    b"qu" Conditional false Conditional b"operator?";
    b"rM" Binary false Assign b"operator%=";
    b"rS" Binary false Assign b"operator>>=";
    b"rc" NamedCast false Postfix b"reinterpret_cast";
    b"rm" Binary false Multiplicative b"operator%";
    b"rs" Binary false Shift b"operator>>";
    b"sc" NamedCast false Postfix b"static_cast";
    b"ss" Binary false Spaceship b"operator<=>";
    b"st" OfIdOp true Unary b"sizeof ";
    b"sz" OfIdOp false Unary b"sizeof ";
    b"te" OfIdOp false Postfix b"typeid ";
    b"ti" OfIdOp true Postfix b"typeid ";
};

impl<'a> Parser<'a> {
    pub(super) fn parse_operator_encoding(&mut self) -> Option<&'static Op> {
        if self.num_left() < 2 {
            return None;
        }
        let key = [self.s[self.pos], self.s[self.pos + 1]];
        let i = OPS.binary_search_by(|o| o.enc.cmp(&key)).ok()?;
        self.pos += 2;
        Some(&OPS[i])
    }

    pub(super) fn parse_operator_name(&mut self, state: Option<&mut NameState>) -> Option<NodeId> {
        let save = self.pos;
        if let Some(op) = self.parse_operator_encoding() {
            if op.kind == OpKind::CCast {
                let saved_try = mem::replace(&mut self.try_template_args, false);
                let saved_permit = self.permit_forward;
                self.permit_forward = self.permit_forward || state.is_some();
                let ty = self.parse_type();
                self.try_template_args = saved_try;
                self.permit_forward = saved_permit;
                let ty = ty?;
                if let Some(st) = state {
                    st.ctor_dtor_conversion = true;
                }
                return self.make(Node::ConversionOperatorType(ty));
            }
            if matches!(op.kind, OpKind::NamedCast | OpKind::OfIdOp) {
                return None;
            }
            if op.kind == OpKind::Member && !op.flag {
                return None;
            }
            return self.name(op.name);
        }
        self.pos = save;
        if self.consume_if(b"li") {
            let sn = self.parse_source_name()?;
            return self.make(Node::LiteralOperator(sn));
        }
        if self.consume_char(b'v') {
            if self.look(0).is_ascii_digit() {
                self.pos += 1;
                let sn = self.parse_source_name()?;
                return self.make(Node::ConversionOperatorType(sn));
            }
            return None;
        }
        None
    }
}
