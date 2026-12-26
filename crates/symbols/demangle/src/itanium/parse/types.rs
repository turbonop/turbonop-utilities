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
        let builtin = |p: &mut Self, s: &'static [u8]| {
            p.pos += 1;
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
            b'v' => return builtin(self, b"void"),
            b'w' => return builtin(self, b"wchar_t"),
            b'b' => return builtin(self, b"bool"),
            b'c' => return builtin(self, b"char"),
            b'a' => return builtin(self, b"signed char"),
            b'h' => return builtin(self, b"unsigned char"),
            b's' => return builtin(self, b"short"),
            b't' => return builtin(self, b"unsigned short"),
            b'i' => return builtin(self, b"int"),
            b'j' => return builtin(self, b"unsigned int"),
            b'l' => return builtin(self, b"long"),
            b'm' => return builtin(self, b"unsigned long"),
            b'x' => return builtin(self, b"long long"),
            b'y' => return builtin(self, b"unsigned long long"),
            b'n' => return builtin(self, b"__int128"),
            b'o' => return builtin(self, b"unsigned __int128"),
            b'f' => return builtin(self, b"float"),
            b'd' => return builtin(self, b"double"),
            b'e' => return builtin(self, b"long double"),
            b'g' => return builtin(self, b"__float128"),
            b'z' => return builtin(self, b"..."),
            b'u' => self.parse_vendor_type()?,
            b'D' => match self.look(1) {
                b'B' | b'U' => self.parse_bit_int_type()?,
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
                _ => return self.parse_extended_builtin_type(),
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

    /// A vendor's type (`u`), or a transformation of one (`u <name> I <type> E`).
    fn parse_vendor_type(&mut self) -> Option<NodeId> {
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
            })
        } else {
            self.name(res)
        }
    }

    /// `_BitInt(N)` or `unsigned _BitInt(N)`.
    fn parse_bit_int_type(&mut self) -> Option<NodeId> {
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
        self.make(Node::BitIntType { size, signed })
    }

    /// The built-in types whose codes are two letters or more (`D` and
    /// another): never substituted for.
    fn parse_extended_builtin_type(&mut self) -> Option<NodeId> {
        let builtin = |p: &mut Self, s: &'static [u8]| {
            p.pos += 2;
            p.name(s)
        };
        match self.look(1) {
            b'd' => builtin(self, b"decimal64"),
            b'e' => builtin(self, b"decimal128"),
            b'f' => builtin(self, b"decimal32"),
            b'h' => builtin(self, b"half"),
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
                self.make(Node::BinaryFPType(dim))
            }
            b'A' | b'R' => {
                let accum = self.look(1) == b'A';
                let c = self.look(2);
                self.pos += 3;
                self.name(fixed_point(c, accum, false)?)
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
                self.name(fixed_point(c, accum, true)?)
            }
            b'i' => builtin(self, b"char32_t"),
            b's' => builtin(self, b"char16_t"),
            b'u' => builtin(self, b"char8_t"),
            b'a' => builtin(self, b"auto"),
            b'c' => builtin(self, b"decltype(auto)"),
            b'k' | b'K' => {
                let kind: &'static [u8] = if self.look(1) == b'k' {
                    b" auto"
                } else {
                    b" decltype(auto)"
                };
                self.pos += 2;
                let constraint = self.parse_name(None)?;
                self.make(Node::PostfixQualifiedType {
                    ty: constraint,
                    postfix: kind,
                })
            }
            b'n' => builtin(self, b"std::nullptr_t"),
            _ => None,
        }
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
