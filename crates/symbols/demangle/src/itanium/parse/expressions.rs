// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Expressions.

use super::operators::OpKind;
use super::*;

impl<'a> Parser<'a> {
    // -- Expressions --

    pub(super) fn parse_prefix_expr(
        &mut self,
        prefix: &'static [u8],
        prec: Prec,
    ) -> Option<NodeId> {
        let e = self.parse_expr()?;
        self.make_prec(Node::PrefixExpr { prefix, child: e }, prec)
    }

    pub(super) fn parse_binary_expr(&mut self, op: &'static [u8], prec: Prec) -> Option<NodeId> {
        let lhs = self.parse_expr()?;
        let rhs = self.parse_expr()?;
        self.make_prec(Node::BinaryExpr { lhs, op, rhs }, prec)
    }

    pub(super) fn parse_integer_literal(&mut self, ty: &'static [u8]) -> Option<NodeId> {
        let value = self.parse_number(true);
        if !value.is_empty() && self.consume_char(b'E') {
            return self.make(Node::IntegerLiteral { ty, value });
        }
        None
    }

    pub(super) fn parse_function_param(&mut self) -> Option<NodeId> {
        if self.consume_if(b"fpT") {
            return self.name(b"this");
        }
        if self.consume_if(b"fp") {
            self.parse_cv_qualifiers();
            let n = self.parse_number(false);
            if !self.consume_char(b'_') {
                return None;
            }
            return self.make(Node::FunctionParam(n));
        }
        if self.consume_if(b"fL") {
            if self.parse_number(false).is_empty() {
                return None;
            }
            if !self.consume_char(b'p') {
                return None;
            }
            self.parse_cv_qualifiers();
            let n = self.parse_number(false);
            if !self.consume_char(b'_') {
                return None;
            }
            return self.make(Node::FunctionParam(n));
        }
        None
    }

    pub(super) fn parse_expr_primary(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'L') {
            return None;
        }
        let int = |p: &mut Self, ty: &'static [u8]| {
            p.pos += 1;
            p.parse_integer_literal(ty)
        };
        match self.look(0) {
            b'w' => int(self, b"wchar_t"),
            b'b' => {
                if self.consume_if(b"b0E") {
                    return self.make(Node::BoolExpr(false));
                }
                if self.consume_if(b"b1E") {
                    return self.make(Node::BoolExpr(true));
                }
                None
            }
            b'c' => int(self, b"char"),
            b'a' => int(self, b"signed char"),
            b'h' => int(self, b"unsigned char"),
            b's' => int(self, b"short"),
            b't' => int(self, b"unsigned short"),
            b'i' => int(self, b""),
            b'j' => int(self, b"u"),
            b'l' => int(self, b"l"),
            b'm' => int(self, b"ul"),
            b'x' => int(self, b"ll"),
            b'y' => int(self, b"ull"),
            b'n' => int(self, b"__int128"),
            b'o' => int(self, b"unsigned __int128"),
            b'f' => {
                self.pos += 1;
                self.parse_floating_literal(FloatKind::Float)
            }
            b'd' => {
                self.pos += 1;
                self.parse_floating_literal(FloatKind::Double)
            }
            b'e' => {
                self.pos += 1;
                self.parse_floating_literal(FloatKind::LongDouble)
            }
            b'_' => {
                if self.consume_if(b"_Z") {
                    let r = self.parse_encoding(true)?;
                    if self.consume_char(b'E') {
                        return Some(r);
                    }
                }
                None
            }
            b'A' => {
                let t = self.parse_type()?;
                if self.consume_char(b'E') {
                    return self.make(Node::StringLiteral(t));
                }
                None
            }
            b'T' => None,
            b'U' => {
                if self.look(1) != b'l' {
                    return None;
                }
                let t = self.parse_unnamed_type_name(false)?;
                if !self.consume_char(b'E') {
                    return None;
                }
                self.make(Node::LambdaExpr(t))
            }
            b'D' if self.look(1) == b'n' => {
                if self.consume_if(b"Dn") && {
                    self.consume_char(b'0');
                    self.consume_char(b'E')
                } {
                    return self.name(b"nullptr");
                }
                None
            }
            _ => {
                let ty = self.parse_type()?;
                let n = self.parse_number(true);
                if n.is_empty() || !self.consume_char(b'E') {
                    return None;
                }
                self.make(Node::EnumLiteral { ty, integer: n })
            }
        }
    }

    pub(super) fn parse_floating_literal(&mut self, kind: FloatKind) -> Option<NodeId> {
        let n = match kind {
            FloatKind::Float => 8,
            FloatKind::Double => 16,
            // x87 80-bit, as on x86 Linux.
            FloatKind::LongDouble => 20,
        };
        if self.num_left() <= n {
            return None;
        }
        let data = &self.s[self.pos..self.pos + n];
        if !data
            .iter()
            .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return None;
        }
        self.pos += n;
        if !self.consume_char(b'E') {
            return None;
        }
        self.make(Node::FloatLiteral {
            kind,
            contents: data,
        })
    }

    pub(super) fn parse_braced_expr(&mut self) -> Option<NodeId> {
        self.deeper(Goal::BracedExpr, None, |p, _| p.parse_braced_expr_inner())
    }

    pub(super) fn parse_braced_expr_inner(&mut self) -> Option<NodeId> {
        if self.look(0) == b'd' {
            match self.look(1) {
                b'i' => {
                    self.pos += 2;
                    let field = self.parse_source_name()?;
                    let init = self.parse_braced_expr()?;
                    return self.make(Node::BracedExpr {
                        elem: field,
                        init,
                        array: false,
                    });
                }
                b'x' => {
                    self.pos += 2;
                    let index = self.parse_expr()?;
                    let init = self.parse_braced_expr()?;
                    return self.make(Node::BracedExpr {
                        elem: index,
                        init,
                        array: true,
                    });
                }
                b'X' => {
                    self.pos += 2;
                    let first = self.parse_expr()?;
                    let last = self.parse_expr()?;
                    let init = self.parse_braced_expr()?;
                    return self.make(Node::BracedRangeExpr { first, last, init });
                }
                _ => {}
            }
        }
        self.parse_expr()
    }

    pub(super) fn parse_fold_expr(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'f') {
            return None;
        }
        let (left, has_init) = match self.look(0) {
            b'L' => (true, true),
            b'R' => (false, true),
            b'l' => (true, false),
            b'r' => (false, false),
            _ => return None,
        };
        self.pos += 1;
        let op = self.parse_operator_encoding()?;
        if !(op.kind == OpKind::Binary || (op.kind == OpKind::Member && op.name.ends_with(b"*"))) {
            return None;
        }
        let mut pack = self.parse_expr()?;
        let mut init = None;
        if has_init {
            init = Some(self.parse_expr()?);
        }
        if left && let Some(i) = init {
            init = Some(pack);
            pack = i;
        }
        self.make(Node::FoldExpr {
            left,
            op: op.symbol(),
            pack,
            init,
        })
    }

    pub(super) fn parse_pointer_to_member_conversion_expr(&mut self, prec: Prec) -> Option<NodeId> {
        let ty = self.parse_type()?;
        let sub = self.parse_expr()?;
        self.parse_number(true);
        if !self.consume_char(b'E') {
            return None;
        }
        self.make_prec(Node::PointerToMemberConversionExpr { ty, sub }, prec)
    }

    pub(super) fn parse_subobject_expr(&mut self) -> Option<NodeId> {
        let ty = self.parse_type()?;
        let sub = self.parse_expr()?;
        let offset = self.parse_number(true);
        let begin = self.names.len();
        while self.consume_char(b'_') {
            let n = self.parse_number(false);
            let sel = self.name(n)?;
            self.names.push(sel);
        }
        let one_past_end = self.consume_char(b'p');
        if !self.consume_char(b'E') {
            return None;
        }
        let selectors = self.pop_trailing(begin);
        self.make(Node::SubobjectExpr {
            ty,
            sub,
            offset,
            selectors,
            one_past_end,
        })
    }

    pub(super) fn parse_constraint_expr(&mut self) -> Option<NodeId> {
        let saved = mem::replace(&mut self.incomplete_tracking, true);
        let r = self.parse_expr();
        self.incomplete_tracking = saved;
        r
    }

    pub(super) fn parse_requires_expr(&mut self) -> Option<NodeId> {
        let mut params = List::default();
        if self.consume_if(b"rQ") {
            let begin = self.names.len();
            while !self.consume_char(b'_') {
                let t = self.parse_type()?;
                self.names.push(t);
            }
            params = self.pop_trailing(begin);
        } else if !self.consume_if(b"rq") {
            return None;
        }
        let begin = self.names.len();
        loop {
            let constraint = if self.consume_char(b'X') {
                let expr = self.parse_expr()?;
                let noexcept = self.consume_char(b'N');
                let mut req = None;
                if self.consume_char(b'R') {
                    req = Some(self.parse_name(None)?);
                }
                self.make(Node::ExprRequirement {
                    expr,
                    noexcept,
                    constraint: req,
                })?
            } else if self.consume_char(b'T') {
                let t = self.parse_type()?;
                self.make(Node::TypeRequirement(t))?
            } else if self.consume_char(b'Q') {
                let e = self.parse_expr()?;
                self.make(Node::NestedRequirement(e))?
            } else {
                return None;
            };
            self.names.push(constraint);
            if self.consume_char(b'E') {
                break;
            }
        }
        let requirements = self.pop_trailing(begin);
        self.make(Node::RequiresExpr {
            params,
            requirements,
        })
    }

    pub fn parse_expr(&mut self) -> Option<NodeId> {
        self.deeper(Goal::Expr, None, |p, _| p.parse_expr_inner())
    }

    pub(super) fn parse_expr_inner(&mut self) -> Option<NodeId> {
        let global = self.consume_if(b"gs");
        let save = self.pos;
        if let Some(op) = self.parse_operator_encoding() {
            let sym = op.symbol();
            let prec = op.prec;
            match op.kind {
                OpKind::Binary => return self.parse_binary_expr(sym, prec),
                OpKind::Prefix => return self.parse_prefix_expr(sym, prec),
                OpKind::Postfix => {
                    if self.consume_char(b'_') {
                        return self.parse_prefix_expr(sym, prec);
                    }
                    let e = self.parse_expr()?;
                    return self.make_prec(Node::PostfixExpr { child: e, op: sym }, prec);
                }
                OpKind::Array => {
                    let base = self.parse_expr()?;
                    let index = self.parse_expr()?;
                    return self.make_prec(
                        Node::ArraySubscriptExpr {
                            op1: base,
                            op2: index,
                        },
                        prec,
                    );
                }
                OpKind::Member => {
                    let lhs = self.parse_expr()?;
                    let rhs = self.parse_expr()?;
                    return self.make_prec(
                        Node::MemberExpr {
                            lhs,
                            kind: sym,
                            rhs,
                        },
                        prec,
                    );
                }
                OpKind::New => {
                    let begin = self.names.len();
                    while !self.consume_char(b'_') {
                        let e = self.parse_expr()?;
                        self.names.push(e);
                    }
                    let exprs = self.pop_trailing(begin);
                    let ty = self.parse_type()?;
                    let have_inits = self.consume_if(b"pi");
                    let begin = self.names.len();
                    while !self.consume_char(b'E') {
                        if !have_inits {
                            return None;
                        }
                        let e = self.parse_expr()?;
                        self.names.push(e);
                    }
                    let inits = self.pop_trailing(begin);
                    return self.make_prec(
                        Node::NewExpr {
                            exprs,
                            ty,
                            inits,
                            global,
                            array: op.flag,
                        },
                        prec,
                    );
                }
                OpKind::Del => {
                    let e = self.parse_expr()?;
                    return self.make_prec(
                        Node::DeleteExpr {
                            op: e,
                            global,
                            array: op.flag,
                        },
                        prec,
                    );
                }
                OpKind::Call => {
                    let callee = self.parse_expr()?;
                    let begin = self.names.len();
                    while !self.consume_char(b'E') {
                        let e = self.parse_expr()?;
                        self.names.push(e);
                    }
                    let args = self.pop_trailing(begin);
                    return self.make_prec(
                        Node::CallExpr {
                            callee,
                            args,
                            paren: op.flag,
                        },
                        prec,
                    );
                }
                OpKind::CCast => {
                    let saved = mem::replace(&mut self.try_template_args, false);
                    let ty = self.parse_type();
                    self.try_template_args = saved;
                    let ty = ty?;
                    let begin = self.names.len();
                    let many = self.consume_char(b'_');
                    while !self.consume_char(b'E') {
                        let e = self.parse_expr()?;
                        self.names.push(e);
                        if !many {
                            break;
                        }
                    }
                    let exprs = self.pop_trailing(begin);
                    if !many && exprs.len != 1 {
                        return None;
                    }
                    return self.make_prec(Node::ConversionExpr { ty, exprs }, prec);
                }
                OpKind::Conditional => {
                    let cond = self.parse_expr()?;
                    let then = self.parse_expr()?;
                    let otherwise = self.parse_expr()?;
                    return self.make_prec(
                        Node::ConditionalExpr {
                            cond,
                            then,
                            otherwise,
                        },
                        prec,
                    );
                }
                OpKind::NamedCast => {
                    let to = self.parse_type()?;
                    let from = self.parse_expr()?;
                    return self.make_prec(
                        Node::CastExpr {
                            kind: sym,
                            to,
                            from,
                        },
                        prec,
                    );
                }
                OpKind::OfIdOp => {
                    let arg = if op.flag {
                        self.parse_type()?
                    } else {
                        self.parse_expr()?
                    };
                    return self.make_prec(
                        Node::EnclosingExpr {
                            prefix: sym,
                            infix: arg,
                        },
                        prec,
                    );
                }
                OpKind::NameOnly => return None,
            }
        }
        self.pos = save;
        if self.num_left() < 2 {
            return None;
        }
        match self.look(0) {
            b'L' => return self.parse_expr_primary(),
            b'T' => return self.parse_template_param(),
            b'f' => {
                if self.look(1) == b'p' || (self.look(1) == b'L' && self.look(2).is_ascii_digit()) {
                    return self.parse_function_param();
                }
                return self.parse_fold_expr();
            }
            _ => {}
        }
        if self.consume_if(b"il") {
            let begin = self.names.len();
            while !self.consume_char(b'E') {
                let e = self.parse_braced_expr()?;
                self.names.push(e);
            }
            let inits = self.pop_trailing(begin);
            return self.make(Node::InitListExpr { ty: None, inits });
        }
        if self.consume_if(b"mc") {
            return self.parse_pointer_to_member_conversion_expr(Prec::Unary);
        }
        if self.consume_if(b"nx") {
            let e = self.parse_expr()?;
            return self.make_prec(
                Node::EnclosingExpr {
                    prefix: b"noexcept ",
                    infix: e,
                },
                Prec::Unary,
            );
        }
        if self.look(0) == b'r' && (self.look(1) == b'q' || self.look(1) == b'Q') {
            return self.parse_requires_expr();
        }
        if self.consume_if(b"so") {
            return self.parse_subobject_expr();
        }
        if self.consume_if(b"sp") {
            let child = self.parse_expr()?;
            return self.make(Node::ParameterPackExpansion(child));
        }
        if self.consume_if(b"sy") {
            let pattern = if self.look(0) == b'T' {
                self.parse_template_param()?
            } else {
                self.parse_function_param()?
            };
            let index = self.parse_expr()?;
            return self.make(Node::PackIndexing { pattern, index });
        }
        if self.consume_if(b"sZ") {
            if self.look(0) == b'T' {
                let r = self.parse_template_param()?;
                return self.make(Node::SizeofParamPackExpr(r));
            }
            let fp = self.parse_function_param()?;
            return self.make(Node::EnclosingExpr {
                prefix: b"sizeof... ",
                infix: fp,
            });
        }
        if self.consume_if(b"sP") {
            let begin = self.names.len();
            while !self.consume_char(b'E') {
                let a = self.parse_template_arg()?;
                self.names.push(a);
            }
            let l = self.pop_trailing(begin);
            let pack = self.make(Node::NodeArray(l))?;
            return self.make(Node::EnclosingExpr {
                prefix: b"sizeof... ",
                infix: pack,
            });
        }
        if self.consume_if(b"tl") {
            let ty = self.parse_type()?;
            let begin = self.names.len();
            while !self.consume_char(b'E') {
                let e = self.parse_braced_expr()?;
                self.names.push(e);
            }
            let inits = self.pop_trailing(begin);
            return self.make(Node::InitListExpr {
                ty: Some(ty),
                inits,
            });
        }
        if self.consume_if(b"tr") {
            return self.name(b"throw");
        }
        if self.consume_if(b"tw") {
            let e = self.parse_expr()?;
            return self.make(Node::ThrowExpr(e));
        }
        if self.consume_char(b'u') {
            let name = self.parse_source_name()?;
            let mut uuid = None;
            if self.ast.base_name(name) == b"__uuidof" {
                if self.consume_char(b't') {
                    uuid = Some(self.parse_type());
                } else if self.consume_char(b'z') {
                    uuid = Some(self.parse_expr());
                }
            }
            let begin = self.names.len();
            if let Some(u) = uuid {
                self.names.push(u?);
            } else {
                while !self.consume_char(b'E') {
                    let e = self.parse_template_arg()?;
                    self.names.push(e);
                }
            }
            let args = self.pop_trailing(begin);
            return self.make_prec(
                Node::CallExpr {
                    callee: name,
                    args,
                    paren: false,
                },
                Prec::Postfix,
            );
        }
        self.parse_unresolved_name(global)
    }
}
