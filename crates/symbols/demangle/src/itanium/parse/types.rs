// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Types.

use super::*;

impl<'a> Parser<'a> {
    // -- Types --

    pub(super) fn parse_function_type(&mut self) -> Option<NodeId> {
        let cv = self.parse_cv_qualifiers();
        let mut exception = None;
        if self.consume_if(b"Do") {
            exception = Some(self.name(b"noexcept")?);
        } else if self.consume_if(b"DO") {
            let e = self.parse_expr()?;
            if !self.consume_char(b'E') {
                return None;
            }
            exception = Some(self.make(Node::NoexceptSpec(e))?);
        } else if self.consume_if(b"Dw") {
            let begin = self.names.len();
            while !self.consume_char(b'E') {
                let t = self.parse_type()?;
                self.names.push(t);
            }
            let l = self.pop_trailing(begin);
            exception = Some(self.make(Node::DynamicExceptionSpec(l))?);
        }
        self.consume_if(b"Dx");
        if !self.consume_char(b'F') {
            return None;
        }
        self.consume_char(b'Y');
        let ret = self.parse_type()?;
        let mut ref_qual = RefQual::None;
        let begin = self.names.len();
        loop {
            if self.consume_char(b'E') {
                break;
            }
            if self.consume_char(b'v') {
                continue;
            }
            if self.consume_if(b"RE") {
                ref_qual = RefQual::LValue;
                break;
            }
            if self.consume_if(b"OE") {
                ref_qual = RefQual::RValue;
                break;
            }
            let t = self.parse_type()?;
            self.names.push(t);
        }
        let params = self.pop_trailing(begin);
        self.make(Node::FunctionType {
            ret,
            params,
            cv,
            ref_qual,
            exception,
        })
    }

    pub(super) fn parse_vector_type(&mut self) -> Option<NodeId> {
        if !self.consume_if(b"Dv") {
            return None;
        }
        if (b'1'..=b'9').contains(&self.look(0)) {
            let n = self.parse_number(false);
            let dim = self.name(n)?;
            if !self.consume_char(b'_') {
                return None;
            }
            if self.consume_char(b'p') {
                return self.make(Node::PixelVectorType(dim));
            }
            let elem = self.parse_type()?;
            return self.make(Node::VectorType {
                base: elem,
                dimension: Some(dim),
            });
        }
        if !self.consume_char(b'_') {
            let dim = self.parse_expr()?;
            if !self.consume_char(b'_') {
                return None;
            }
            let elem = self.parse_type()?;
            return self.make(Node::VectorType {
                base: elem,
                dimension: Some(dim),
            });
        }
        let elem = self.parse_type()?;
        self.make(Node::VectorType {
            base: elem,
            dimension: None,
        })
    }

    pub(super) fn parse_decltype(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'D') {
            return None;
        }
        if !self.consume_char(b't') && !self.consume_char(b'T') {
            return None;
        }
        let e = self.parse_expr()?;
        if !self.consume_char(b'E') {
            return None;
        }
        self.make(Node::EnclosingExpr {
            prefix: b"decltype",
            infix: e,
        })
    }

    pub(super) fn parse_array_type(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'A') {
            return None;
        }
        let mut dimension = None;
        if self.look(0).is_ascii_digit() {
            let n = self.parse_number(false);
            dimension = Some(self.name(n)?);
            if !self.consume_char(b'_') {
                return None;
            }
        } else if !self.consume_char(b'_') {
            let e = self.parse_expr()?;
            if !self.consume_char(b'_') {
                return None;
            }
            dimension = Some(e);
        }
        let base = self.parse_type()?;
        self.make(Node::ArrayType { base, dimension })
    }

    pub(super) fn parse_pointer_to_member_type(&mut self) -> Option<NodeId> {
        if !self.consume_char(b'M') {
            return None;
        }
        let class = self.parse_type()?;
        let member = self.parse_type()?;
        self.make(Node::PointerToMemberType { class, member })
    }

    pub(super) fn parse_class_enum_type(&mut self) -> Option<NodeId> {
        let kind: &'static [u8] = if self.consume_if(b"Ts") {
            b"struct"
        } else if self.consume_if(b"Tu") {
            b"union"
        } else if self.consume_if(b"Te") {
            b"enum"
        } else {
            b""
        };
        let name = self.parse_name(None)?;
        if !kind.is_empty() {
            return self.make(Node::ElaboratedTypeSpefType { kind, child: name });
        }
        Some(name)
    }

    pub(super) fn parse_qualified_type(&mut self) -> Option<NodeId> {
        self.deeper(Goal::QualifiedType, None, |p, _| {
            p.parse_qualified_type_inner()
        })
    }

    pub(super) fn parse_qualified_type_inner(&mut self) -> Option<NodeId> {
        if self.consume_char(b'U') {
            let qual = self.parse_bare_source_name();
            if qual.is_empty() {
                return None;
            }
            if let Some(rest) = qual.strip_prefix(b"objcproto") {
                // The protocol is a source name within the qualifier.
                let proto = {
                    let (s, pos, end) = (self.s, self.pos, self.end);
                    let start = rest.as_ptr() as usize - s.as_ptr() as usize;
                    self.pos = start;
                    self.end = start + rest.len();
                    let p = self.parse_bare_source_name();
                    self.pos = pos;
                    self.end = end;
                    p
                };
                if proto.is_empty() {
                    return None;
                }
                let child = self.parse_qualified_type()?;
                return self.make(Node::ObjCProtoName {
                    ty: child,
                    protocol: proto,
                });
            }
            let mut args = None;
            if self.look(0) == b'I' {
                args = Some(self.parse_template_args(false)?);
            }
            let child = self.parse_qualified_type()?;
            return self.make(Node::VendorExtQualType {
                ty: child,
                ext: qual,
                args,
            });
        }
        let quals = self.parse_cv_qualifiers();
        let mut ty = self.parse_type()?;
        if quals != 0 {
            ty = self.make(Node::QualType { child: ty, quals })?;
        }
        Some(ty)
    }

    pub fn parse_type(&mut self) -> Option<NodeId> {
        self.deeper(Goal::Type, None, |p, _| p.parse_type_inner())
    }

    pub(super) fn parse_type_inner(&mut self) -> Option<NodeId> {
        let builtin = |p: &mut Self, n: usize, s: &'static [u8]| {
            p.pos += n;
            p.name(s)
        };
        let result = match self.look(0) {
            b'r' | b'V' | b'K' => {
                let mut after = 0;
                if self.look(after) == b'r' {
                    after += 1;
                }
                if self.look(after) == b'V' {
                    after += 1;
                }
                if self.look(after) == b'K' {
                    after += 1;
                }
                if self.look(after) == b'F'
                    || (self.look(after) == b'D'
                        && matches!(self.look(after + 1), b'o' | b'O' | b'w' | b'x'))
                {
                    self.parse_function_type()?
                } else {
                    self.parse_qualified_type()?
                }
            }
            b'U' => self.parse_qualified_type()?,
            b'v' => return builtin(self, 1, b"void"),
            b'w' => return builtin(self, 1, b"wchar_t"),
            b'b' => return builtin(self, 1, b"bool"),
            b'c' => return builtin(self, 1, b"char"),
            b'a' => return builtin(self, 1, b"signed char"),
            b'h' => return builtin(self, 1, b"unsigned char"),
            b's' => return builtin(self, 1, b"short"),
            b't' => return builtin(self, 1, b"unsigned short"),
            b'i' => return builtin(self, 1, b"int"),
            b'j' => return builtin(self, 1, b"unsigned int"),
            b'l' => return builtin(self, 1, b"long"),
            b'm' => return builtin(self, 1, b"unsigned long"),
            b'x' => return builtin(self, 1, b"long long"),
            b'y' => return builtin(self, 1, b"unsigned long long"),
            b'n' => return builtin(self, 1, b"__int128"),
            b'o' => return builtin(self, 1, b"unsigned __int128"),
            b'f' => return builtin(self, 1, b"float"),
            b'd' => return builtin(self, 1, b"double"),
            b'e' => return builtin(self, 1, b"long double"),
            b'g' => return builtin(self, 1, b"__float128"),
            b'z' => return builtin(self, 1, b"..."),
            b'u' => {
                self.pos += 1;
                let res = self.parse_bare_source_name();
                if res.is_empty() {
                    return None;
                }
                if self.consume_char(b'I') {
                    let base = self.parse_type()?;
                    if !self.consume_char(b'E') {
                        return None;
                    }
                    self.make(Node::TransformedType {
                        transform: res,
                        base,
                    })?
                } else {
                    self.name(res)?
                }
            }
            b'D' => match self.look(1) {
                b'd' => return builtin(self, 2, b"decimal64"),
                b'e' => return builtin(self, 2, b"decimal128"),
                b'f' => return builtin(self, 2, b"decimal32"),
                b'h' => return builtin(self, 2, b"half"),
                b'F' => {
                    self.pos += 2;
                    if self.consume_if(b"16b") {
                        return self.name(b"std::bfloat16_t");
                    }
                    let n = self.parse_number(false);
                    let dim = self.name(n)?;
                    if !self.consume_char(b'_') {
                        return None;
                    }
                    return self.make(Node::BinaryFPType(dim));
                }
                b'A' | b'R' => {
                    let accum = self.look(1) == b'A';
                    let c = self.look(2);
                    self.pos += 3;
                    return self.name(fixed_point(c, accum, false)?);
                }
                b'S' => {
                    self.pos += 2;
                    if self.look(0) != b'D' {
                        return None;
                    }
                    let accum = match self.look(1) {
                        b'A' => true,
                        b'R' => false,
                        _ => return None,
                    };
                    let c = self.look(2);
                    self.pos += 3;
                    return self.name(fixed_point(c, accum, true)?);
                }
                b'B' | b'U' => {
                    let signed = self.look(1) == b'B';
                    self.pos += 2;
                    let size = if self.look(0).is_ascii_digit() {
                        let n = self.parse_number(false);
                        self.name(n)?
                    } else {
                        self.parse_expr()?
                    };
                    if !self.consume_char(b'_') {
                        return None;
                    }
                    self.make(Node::BitIntType { size, signed })?
                }
                b'i' => return builtin(self, 2, b"char32_t"),
                b's' => return builtin(self, 2, b"char16_t"),
                b'u' => return builtin(self, 2, b"char8_t"),
                b'a' => return builtin(self, 2, b"auto"),
                b'c' => return builtin(self, 2, b"decltype(auto)"),
                b'k' | b'K' => {
                    let kind: &'static [u8] = if self.look(1) == b'k' {
                        b" auto"
                    } else {
                        b" decltype(auto)"
                    };
                    self.pos += 2;
                    let constraint = self.parse_name(None)?;
                    return self.make(Node::PostfixQualifiedType {
                        ty: constraint,
                        postfix: kind,
                    });
                }
                b'n' => return builtin(self, 2, b"std::nullptr_t"),
                b't' | b'T' => self.parse_decltype()?,
                b'v' => self.parse_vector_type()?,
                b'p' => {
                    self.pos += 2;
                    let child = self.parse_type()?;
                    self.make(Node::ParameterPackExpansion(child))?
                }
                b'y' => {
                    self.pos += 2;
                    let pattern = self.parse_type()?;
                    let index = self.parse_expr()?;
                    self.make(Node::PackIndexing { pattern, index })?
                }
                b'o' | b'O' | b'w' | b'x' => self.parse_function_type()?,
                _ => return None,
            },
            b'F' => self.parse_function_type()?,
            b'A' => self.parse_array_type()?,
            b'M' => self.parse_pointer_to_member_type()?,
            b'T' => {
                if matches!(self.look(1), b's' | b'u' | b'e') {
                    self.parse_class_enum_type()?
                } else {
                    let mut r = self.parse_template_param()?;
                    if self.try_template_args && self.look(0) == b'I' {
                        self.subs.push(r);
                        let args = self.parse_template_args(false)?;
                        r = self.make(Node::NameWithTemplateArgs { name: r, args })?;
                    }
                    r
                }
            }
            b'P' => {
                self.pos += 1;
                let p = self.parse_type()?;
                self.make(Node::PointerType(p))?
            }
            b'R' => {
                self.pos += 1;
                let p = self.parse_type()?;
                self.make(Node::ReferenceType {
                    pointee: p,
                    rvalue: false,
                })?
            }
            b'O' => {
                self.pos += 1;
                let p = self.parse_type()?;
                self.make(Node::ReferenceType {
                    pointee: p,
                    rvalue: true,
                })?
            }
            b'C' => {
                self.pos += 1;
                let p = self.parse_type()?;
                self.make(Node::PostfixQualifiedType {
                    ty: p,
                    postfix: b" complex",
                })?
            }
            b'G' => {
                self.pos += 1;
                let p = self.parse_type()?;
                self.make(Node::PostfixQualifiedType {
                    ty: p,
                    postfix: b" imaginary",
                })?
            }
            b'S' if self.look(1) != b't' => {
                let mut is_subst = false;
                let mut r = self.parse_unscoped_name(None, Some(&mut is_subst))?;
                if self.look(0) == b'I' && (!is_subst || self.try_template_args) {
                    if !is_subst {
                        self.subs.push(r);
                    }
                    let args = self.parse_template_args(false)?;
                    r = self.make(Node::NameWithTemplateArgs { name: r, args })?;
                } else if is_subst {
                    return Some(r);
                }
                r
            }
            _ => self.parse_class_enum_type()?,
        };
        self.subs.push(result);
        Some(result)
    }
}

/// The `_Accum`/`_Fract` fixed-point type for size code `c`.
pub(super) fn fixed_point(c: u8, accum: bool, sat: bool) -> Option<&'static [u8]> {
    let i = match c {
        b's' => 0,
        b't' => 1,
        b'i' => 2,
        b'j' => 3,
        b'l' => 4,
        b'm' => 5,
        _ => return None,
    };
    const ACCUM: [&[u8]; 6] = [
        b"short _Accum",
        b"unsigned short _Accum",
        b"_Accum",
        b"unsigned _Accum",
        b"long _Accum",
        b"unsigned long _Accum",
    ];
    const FRACT: [&[u8]; 6] = [
        b"short _Fract",
        b"unsigned short _Fract",
        b"_Fract",
        b"unsigned _Fract",
        b"long _Fract",
        b"unsigned long _Fract",
    ];
    const SAT_ACCUM: [&[u8]; 6] = [
        b"_Sat short _Accum",
        b"_Sat unsigned short _Accum",
        b"_Sat _Accum",
        b"_Sat unsigned _Accum",
        b"_Sat long _Accum",
        b"_Sat unsigned long _Accum",
    ];
    const SAT_FRACT: [&[u8]; 6] = [
        b"_Sat short _Fract",
        b"_Sat unsigned short _Fract",
        b"_Sat _Fract",
        b"_Sat unsigned _Fract",
        b"_Sat long _Fract",
        b"_Sat unsigned long _Fract",
    ];
    Some(match (accum, sat) {
        (true, false) => ACCUM[i],
        (false, false) => FRACT[i],
        (true, true) => SAT_ACCUM[i],
        (false, true) => SAT_FRACT[i],
    })
}
