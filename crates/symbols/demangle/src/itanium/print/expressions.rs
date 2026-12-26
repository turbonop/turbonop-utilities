// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Expressions, as template arguments and types have them.

use super::super::ast::*;
use super::Printer;

impl<'a> Printer<'_, 'a> {
    /// An expression made of others by an operator, a call, or a cast.
    pub(super) fn expression(&mut self, id: NodeId, node: Node<'a>) {
        match node {
            Node::PackIndexing { pattern, index } => {
                self.open(b'(');
                self.pack_expansion(pattern);
                self.close(b')');
                self.open(b'[');
                self.left(index);
                self.close(b']');
            }
            Node::BinaryExpr { lhs, op, rhs } => {
                let prec = self.meta(id).prec;
                let paren_all = self.paren_depth == 0 && (op == b">" || op == b">>");
                if paren_all {
                    self.open(b'(');
                }
                let assign = prec == Prec::Assign;
                self.print_as_operand(lhs, if assign { Prec::OrIf } else { prec }, !assign);
                if op != b"," {
                    self.push(b" ");
                }
                self.push(op);
                self.push(b" ");
                self.print_as_operand(rhs, prec, assign);
                if paren_all {
                    self.close(b')');
                }
            }
            Node::ArraySubscriptExpr { op1, op2 } => {
                let prec = self.meta(id).prec;
                self.print_as_operand(op1, prec, false);
                self.open(b'[');
                self.print_as_operand(op2, Prec::Default, false);
                self.close(b']');
            }
            Node::PostfixExpr { child, op } => {
                let prec = self.meta(id).prec;
                self.print_as_operand(child, prec, true);
                self.push(op);
            }
            Node::ConditionalExpr {
                cond,
                then,
                otherwise,
            } => {
                let prec = self.meta(id).prec;
                self.print_as_operand(cond, prec, false);
                self.push(b" ? ");
                self.print_as_operand(then, Prec::Default, false);
                self.push(b" : ");
                self.print_as_operand(otherwise, Prec::Assign, true);
            }
            Node::MemberExpr { lhs, kind, rhs } => {
                let prec = self.meta(id).prec;
                self.print_as_operand(lhs, prec, true);
                self.push(kind);
                self.print_as_operand(rhs, prec, false);
            }
            Node::SubobjectExpr {
                ty, sub, offset, ..
            } => {
                self.print(sub);
                self.push(b".<");
                self.print(ty);
                self.push(b" at offset ");
                if offset.is_empty() {
                    self.push(b"0");
                } else {
                    self.push_signed(offset);
                }
                self.push(b">");
            }
            Node::EnclosingExpr { prefix, infix } => {
                self.push(prefix);
                self.open(b'(');
                self.print(infix);
                self.close(b')');
            }
            Node::CastExpr { kind, to, from } => {
                self.push(kind);
                self.with_template(|p| {
                    p.push(b"<");
                    p.left(to);
                    p.push(b">");
                });
                self.open(b'(');
                self.print_as_operand(from, Prec::Default, false);
                self.close(b')');
            }
            Node::SizeofParamPackExpr(pack) => {
                self.push(b"sizeof...");
                self.open(b'(');
                self.pack_expansion(pack);
                self.close(b')');
            }
            Node::CallExpr {
                callee,
                args,
                paren,
            } => {
                if paren {
                    self.open(b'(');
                }
                self.print(callee);
                if paren {
                    self.close(b')');
                }
                self.open(b'(');
                self.print_with_comma(args);
                self.close(b')');
            }
            Node::DeleteExpr { op, global, array } => {
                if global {
                    self.push(b"::");
                }
                self.push(b"delete");
                if array {
                    self.push(b"[]");
                }
                self.push(b" ");
                self.print(op);
            }
            Node::PrefixExpr { prefix, child } => {
                let prec = self.meta(id).prec;
                self.push(prefix);
                self.print_as_operand(child, prec, false);
            }
            Node::FunctionParam(n) => {
                self.push(b"fp");
                self.push(n);
            }
            Node::ConversionExpr { ty, exprs } => {
                self.open(b'(');
                self.print(ty);
                self.close(b')');
                self.open(b'(');
                self.print_with_comma(exprs);
                self.close(b')');
            }
            Node::PointerToMemberConversionExpr { ty, sub } => {
                self.open(b'(');
                self.print(ty);
                self.close(b')');
                self.open(b'(');
                self.print(sub);
                self.close(b')');
            }
            Node::ThrowExpr(op) => {
                self.push(b"throw ");
                self.print(op);
            }
            Node::NewExpr {
                exprs,
                ty,
                inits,
                global,
                array,
            } => self.new_expression(exprs, ty, inits, global, array),
            Node::FoldExpr {
                left,
                op,
                pack,
                init,
            } => self.fold_expression(left, op, pack, init),
            _ => self.failed = true,
        }
    }

    /// `new (exprs) T(inits)`.
    fn new_expression(&mut self, exprs: List, ty: NodeId, inits: List, global: bool, array: bool) {
        if global {
            self.push(b"::");
        }
        self.push(b"new");
        if array {
            self.push(b"[]");
        }
        if !exprs.is_empty() {
            self.open(b'(');
            self.print_with_comma(exprs);
            self.close(b')');
        }
        self.push(b" ");
        self.print(ty);
        if !inits.is_empty() {
            self.open(b'(');
            self.print_with_comma(inits);
            self.close(b')');
        }
    }

    /// `(init op ... op pack)`, or the pack on the left.
    fn fold_expression(&mut self, left: bool, op: &[u8], pack: NodeId, init: Option<NodeId>) {
        self.open(b'(');
        if !left || init.is_some() {
            if left {
                if let Some(i) = init {
                    self.print_as_operand(i, Prec::Cast, true);
                }
            } else {
                self.fold_pack(pack);
            }
            self.push(b" ");
            self.push(op);
            self.push(b" ");
        }
        self.push(b"...");
        if left || init.is_some() {
            self.push(b" ");
            self.push(op);
            self.push(b" ");
            if left {
                self.fold_pack(pack);
            } else if let Some(i) = init {
                self.print_as_operand(i, Prec::Cast, true);
            }
        }
        self.close(b')');
    }

    fn fold_pack(&mut self, pack: NodeId) {
        self.open(b'(');
        self.pack_expansion(pack);
        self.close(b')');
    }

    /// A literal, a lambda, or a braced list.
    pub(super) fn literal(&mut self, node: Node<'a>) {
        match node {
            Node::InitListExpr { ty, inits } => {
                if let Some(t) = ty {
                    if self.print_init_list_as_type(t, inits) {
                        return;
                    }
                    self.print(t);
                }
                self.push(b"{");
                self.print_with_comma(inits);
                self.push(b"}");
            }
            Node::BoolExpr(v) => self.push(if v { b"true" } else { b"false" }),
            Node::StringLiteral(ty) => {
                self.push(b"\"<");
                self.print(ty);
                self.push(b">\"");
            }
            Node::LambdaExpr(ty) => {
                self.push(b"[]");
                if let Node::ClosureTypeName {
                    template_params,
                    requires1,
                    params,
                    requires2,
                    ..
                } = self.node(ty)
                {
                    self.closure_declarator(template_params, requires1, params, requires2);
                }
                self.push(b"{...}");
            }
            Node::EnumLiteral { ty, integer } => {
                self.open(b'(');
                self.print(ty);
                self.close(b')');
                self.push_signed(integer);
            }
            Node::IntegerLiteral { ty, value } => {
                if ty.len() > 3 {
                    self.open(b'(');
                    self.push(ty);
                    self.close(b')');
                }
                self.push_signed(value);
                if ty.len() <= 3 {
                    self.push(ty);
                }
            }
            Node::FloatLiteral { kind, contents } => self.float(kind, contents),
            Node::BracedExpr { elem, init, array } => {
                if array {
                    self.push(b"[");
                    self.print(elem);
                    self.push(b"]");
                } else {
                    self.push(b".");
                    self.print(elem);
                }
                if !matches!(
                    self.node(init),
                    Node::BracedExpr { .. } | Node::BracedRangeExpr { .. }
                ) {
                    self.push(b" = ");
                }
                self.print(init);
            }
            Node::BracedRangeExpr { first, last, init } => {
                self.push(b"[");
                self.print(first);
                self.push(b" ... ");
                self.print(last);
                self.push(b"]");
                if !matches!(
                    self.node(init),
                    Node::BracedExpr { .. } | Node::BracedRangeExpr { .. }
                ) {
                    self.push(b" = ");
                }
                self.print(init);
            }
            _ => self.failed = true,
        }
    }

    /// `char[N]{...}` of character codes prints as a string literal.
    fn print_init_list_as_type(&mut self, ty: NodeId, inits: List) -> bool {
        let Node::ArrayType { base, .. } = self.node(ty) else {
            return false;
        };
        if self.node(base) != Node::NameType(b"char") {
            return false;
        }
        let start = self.out.len();
        self.push(b"\"");
        let mut last_was_numeric = false;
        for &e in self.list(inits) {
            let Node::IntegerLiteral { value, .. } = self.node(e) else {
                self.out.truncate(start);
                return false;
            };
            let mut v: u32 = 0;
            for &c in value {
                if !c.is_ascii_digit() || v > 25 {
                    self.out.truncate(start);
                    return false;
                }
                v = v * 10 + u32::from(c - b'0');
            }
            if v > 255 {
                self.out.truncate(start);
                return false;
            }
            let Ok(c) = u8::try_from(v) else {
                self.out.truncate(start);
                return false;
            };
            if last_was_numeric && c.is_ascii_hexdigit() {
                self.push(b"\"\"");
            }
            last_was_numeric = false;
            match c {
                0x07 => self.push(b"\\a"),
                0x08 => self.push(b"\\b"),
                0x0C => self.push(b"\\f"),
                b'\n' => self.push(b"\\n"),
                b'\r' => self.push(b"\\r"),
                b'\t' => self.push(b"\\t"),
                0x0B => self.push(b"\\v"),
                b'"' => self.push(b"\\\""),
                b'\\' => self.push(b"\\\\"),
                c if c < 32 || c == 127 => {
                    const HEX: &[u8; 16] = b"0123456789ABCDEF";
                    self.push(b"\\");
                    if c > 7 {
                        self.push(b"x");
                    }
                    if c >= 16 {
                        self.push_byte(HEX[usize::from(c >> 4)]);
                    }
                    self.push_byte(HEX[usize::from(c & 0xF)]);
                    last_was_numeric = true;
                }
                c => self.push_byte(c),
            }
        }
        self.push(b"\"");
        true
    }

    /// A `requires` expression, or one of its requirements.
    pub(super) fn requirement(&mut self, node: Node<'a>) {
        match node {
            Node::RequiresExpr {
                params,
                requirements,
            } => {
                self.push(b"requires");
                if !params.is_empty() {
                    self.push(b" ");
                    self.open(b'(');
                    self.print_with_comma(params);
                    self.close(b')');
                }
                self.push(b" ");
                self.open(b'{');
                for &r in self.list(requirements) {
                    self.print(r);
                }
                self.push(b" ");
                self.close(b'}');
            }
            Node::ExprRequirement {
                expr,
                noexcept,
                constraint,
            } => {
                self.push(b" ");
                let braced = noexcept || constraint.is_some();
                if braced {
                    self.open(b'{');
                }
                self.print(expr);
                if braced {
                    self.close(b'}');
                }
                if noexcept {
                    self.push(b" noexcept");
                }
                if let Some(c) = constraint {
                    self.push(b" -> ");
                    self.print(c);
                }
                self.push(b";");
            }
            Node::TypeRequirement(t) => {
                self.push(b" typename ");
                self.print(t);
                self.push(b";");
            }
            Node::NestedRequirement(c) => {
                self.push(b" requires ");
                self.print(c);
                self.push(b";");
            }
            _ => self.failed = true,
        }
    }
}
