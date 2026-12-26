// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Declarators: the part of a type or function before the name, and the
//! part after it.

use super::super::ast::*;
use super::Printer;

impl<'a> Printer<'_, 'a> {
    /// The part of `id` before the name. The kinds most names are made of are
    /// here, the others each with their family.
    pub(super) fn left_inner(&mut self, id: NodeId) {
        let node = self.node(id);
        match node {
            Node::NodeArray(l) | Node::TemplateArgumentPack(l) => self.print_with_comma(l),
            Node::QualType { child, quals } => {
                self.left(child);
                self.quals(quals);
            }
            Node::ConversionOperatorType(ty) => {
                self.push(b"operator ");
                self.print(ty);
            }
            Node::NameType(n) => self.push(n),
            Node::AbiTagAttr { base, tag } => {
                self.left(base);
                self.push(b"[abi:");
                self.push(tag);
                self.push(b"]");
            }
            Node::PointerToMemberType { class, member } => {
                self.left(member);
                if self.has_array(member) || self.has_function(member) {
                    self.push(b"(");
                } else {
                    self.push(b" ");
                }
                self.print(class);
                self.push(b"::*");
            }
            Node::ArrayType { base, .. } => self.left(base),
            Node::FunctionType { ret, .. } => {
                self.left(ret);
                self.push(b" ");
            }
            Node::FunctionEncoding { ret, name, .. } => {
                if let Some(r) = ret {
                    self.left(r);
                    if !self.has_rhs(r) {
                        self.push(b" ");
                    }
                }
                self.print(name);
            }
            Node::SpecialName { special, child } => {
                self.push(special);
                self.print(child);
            }
            Node::NestedName { qual, name } => {
                self.print(qual);
                self.push(b"::");
                self.print(name);
            }
            Node::LocalName { encoding, entity } => {
                self.print(encoding);
                self.push(b"::");
                self.print(entity);
            }
            Node::ParameterPack(l) => {
                if let Some(e) = self.pack_element(l) {
                    self.left(e);
                }
            }
            Node::ParameterPackExpansion(child) => self.pack_expansion(child),
            Node::TemplateArgs { params, .. } => {
                self.with_template(|p| {
                    p.push(b"<");
                    p.print_with_comma(params);
                    p.push(b">");
                });
            }
            Node::ForwardTemplateReference { slot, .. } => {
                if !self.guard(id) {
                    return;
                }
                if let Some(t) = self.forward_target(slot) {
                    self.left(t);
                }
                self.unguard(id);
            }
            Node::NameWithTemplateArgs { name, args } => {
                self.print(name);
                self.print(args);
            }
            Node::SpecialSubstitution(_) => {
                self.push(b"std::");
                self.push(self.ast.base_name(id));
            }
            Node::CtorDtorName { base, dtor, .. } => {
                if dtor {
                    self.push(b"~");
                }
                self.push(self.ast.base_name(base));
            }
            Node::DtorName(base) => {
                self.push(b"~");
                self.left(base);
            }
            Node::PointerType(p) => self.left_pointer(p),
            Node::ReferenceType { pointee, rvalue } => self.left_reference(id, pointee, rvalue),
            Node::ExpandedSpecialSubstitution(k) => self.expanded_substitution(id, k),
            Node::VendorExtQualType { .. }
            | Node::PostfixQualifiedType { .. }
            | Node::ElaboratedTypeSpefType { .. }
            | Node::TransformedType { .. }
            | Node::ObjCProtoName { .. }
            | Node::NoexceptSpec(..)
            | Node::DynamicExceptionSpec(..)
            | Node::ExplicitObjectParameter(..)
            | Node::VectorType { .. }
            | Node::PixelVectorType(..)
            | Node::BinaryFPType(..)
            | Node::BitIntType { .. } => self.left_uncommon_type(node),
            Node::DotSuffix { .. }
            | Node::EnableIfAttr(..)
            | Node::LiteralOperator(..)
            | Node::CtorVtableSpecialName { .. }
            | Node::MemberLikeFriendName { .. }
            | Node::ModuleName { .. }
            | Node::ModuleEntity { .. }
            | Node::QualifiedName { .. }
            | Node::GlobalQualifiedName(..)
            | Node::UnnamedTypeName(..)
            | Node::ClosureTypeName { .. }
            | Node::StructuredBindingName(..) => self.uncommon_name(node),
            Node::SyntheticTemplateParamName { .. }
            | Node::TemplateParamQualifiedArg { .. }
            | Node::TypeTemplateParamDecl(..)
            | Node::ConstrainedTypeTemplateParamDecl { .. }
            | Node::NonTypeTemplateParamDecl { .. }
            | Node::TemplateTemplateParamDecl { .. }
            | Node::TemplateParamPackDecl(..) => self.left_template_param(node),
            Node::PackIndexing { .. }
            | Node::BinaryExpr { .. }
            | Node::ArraySubscriptExpr { .. }
            | Node::PostfixExpr { .. }
            | Node::ConditionalExpr { .. }
            | Node::MemberExpr { .. }
            | Node::SubobjectExpr { .. }
            | Node::EnclosingExpr { .. }
            | Node::CastExpr { .. }
            | Node::SizeofParamPackExpr(..)
            | Node::CallExpr { .. }
            | Node::DeleteExpr { .. }
            | Node::PrefixExpr { .. }
            | Node::FunctionParam(..)
            | Node::ConversionExpr { .. }
            | Node::PointerToMemberConversionExpr { .. }
            | Node::ThrowExpr(..)
            | Node::NewExpr { .. }
            | Node::FoldExpr { .. } => self.expression(id, node),
            Node::InitListExpr { .. }
            | Node::BoolExpr(..)
            | Node::StringLiteral(..)
            | Node::LambdaExpr(..)
            | Node::EnumLiteral { .. }
            | Node::IntegerLiteral { .. }
            | Node::FloatLiteral { .. }
            | Node::BracedExpr { .. }
            | Node::BracedRangeExpr { .. } => self.literal(node),
            Node::RequiresExpr { .. }
            | Node::ExprRequirement { .. }
            | Node::TypeRequirement(..)
            | Node::NestedRequirement(..) => self.requirement(node),
        }
    }

    /// The part of a pointer before the name.
    fn left_pointer(&mut self, p: NodeId) {
        if let Some(proto) = self.is_objc_object(p) {
            self.push(b"id<");
            self.push(proto);
            self.push(b">");
        } else {
            self.left(p);
            let array = self.has_array(p);
            if array {
                self.push(b" ");
            }
            if array || self.has_function(p) {
                self.push(b"(");
            }
            self.push(b"*");
        }
    }

    /// The part of the reference `id` before the name.
    fn left_reference(&mut self, id: NodeId, pointee: NodeId, rvalue: bool) {
        if !self.guard(id) {
            return;
        }
        if let Some((rv, p)) = self.collapse(rvalue, pointee) {
            self.left(p);
            let array = self.has_array(p);
            if array {
                self.push(b" ");
            }
            if array || self.has_function(p) {
                self.push(b"(");
            }
            self.push(if rv { b"&&" } else { b"&" });
        }
        self.unguard(id);
    }

    /// The part of a type before the name, for the types few names have.
    fn left_uncommon_type(&mut self, node: Node<'a>) {
        match node {
            Node::VendorExtQualType { ty, ext, args } => {
                self.print(ty);
                self.push(b" ");
                self.push(ext);
                if let Some(a) = args {
                    self.print(a);
                }
            }
            Node::PostfixQualifiedType { ty, postfix } => {
                self.left(ty);
                self.push(postfix);
            }
            Node::ElaboratedTypeSpefType { kind, child } => {
                self.push(kind);
                self.push(b" ");
                self.print(child);
            }
            Node::TransformedType { transform, base } => {
                self.push(transform);
                self.push(b"(");
                self.print(base);
                self.push(b")");
            }
            Node::ObjCProtoName { ty, protocol } => {
                self.print(ty);
                self.push(b"<");
                self.push(protocol);
                self.push(b">");
            }
            Node::NoexceptSpec(e) => {
                self.push(b"noexcept");
                self.open(b'(');
                self.print_as_operand(e, Prec::Default, false);
                self.close(b')');
            }
            Node::DynamicExceptionSpec(l) => {
                self.push(b"throw");
                self.open(b'(');
                self.print_with_comma(l);
                self.close(b')');
            }
            Node::ExplicitObjectParameter(base) => {
                self.push(b"this ");
                self.print(base);
            }
            Node::VectorType { base, dimension } => {
                self.print(base);
                self.push(b" vector[");
                if let Some(d) = dimension {
                    self.print(d);
                }
                self.push(b"]");
            }
            Node::PixelVectorType(d) => {
                self.push(b"pixel vector[");
                self.print(d);
                self.push(b"]");
            }
            Node::BinaryFPType(d) => {
                self.push(b"_Float");
                self.print(d);
            }
            Node::BitIntType { size, signed } => {
                if !signed {
                    self.push(b"unsigned ");
                }
                self.push(b"_BitInt");
                self.open(b'(');
                self.print_as_operand(size, Prec::Default, false);
                self.close(b')');
            }
            _ => self.failed = true,
        }
    }

    pub(super) fn right_inner(&mut self, id: NodeId) {
        match self.node(id) {
            Node::QualType { child, .. } => self.right(child),
            Node::PointerType(p) => {
                if self.is_objc_object(p).is_none() {
                    if self.has_array(p) || self.has_function(p) {
                        self.push(b")");
                    }
                    self.right(p);
                }
            }
            Node::ReferenceType { pointee, rvalue } => {
                if !self.guard(id) {
                    return;
                }
                if let Some((_, p)) = self.collapse(rvalue, pointee) {
                    if self.has_array(p) || self.has_function(p) {
                        self.push(b")");
                    }
                    self.right(p);
                }
                self.unguard(id);
            }
            Node::PointerToMemberType { member, .. } => {
                if self.has_array(member) || self.has_function(member) {
                    self.push(b")");
                }
                self.right(member);
            }
            Node::ArrayType { base, dimension } => {
                if self.out.last() != Some(&b']') {
                    self.push(b" ");
                }
                self.push(b"[");
                if let Some(d) = dimension {
                    self.print(d);
                }
                self.push(b"]");
                self.right(base);
            }
            Node::FunctionType {
                ret,
                params,
                cv,
                ref_qual,
                exception,
            } => {
                self.open(b'(');
                self.print_with_comma(params);
                self.close(b')');
                self.right(ret);
                self.quals(cv);
                self.ref_qual(ref_qual);
                if let Some(e) = exception {
                    self.push(b" ");
                    self.print(e);
                }
            }
            Node::FunctionEncoding {
                ret,
                params,
                attrs,
                requires,
                cv,
                ref_qual,
                ..
            } => {
                self.open(b'(');
                self.print_with_comma(params);
                self.close(b')');
                if let Some(r) = ret {
                    self.right(r);
                }
                self.quals(cv);
                self.ref_qual(ref_qual);
                if let Some(a) = attrs {
                    self.print(a);
                }
                if let Some(r) = requires {
                    self.push(b" requires ");
                    self.print(r);
                }
            }
            Node::TypeTemplateParamDecl(name)
            | Node::ConstrainedTypeTemplateParamDecl { name, .. } => self.print(name),
            Node::NonTypeTemplateParamDecl { name, ty } => {
                self.print(name);
                self.right(ty);
            }
            Node::TemplateTemplateParamDecl { name, requires, .. } => {
                self.print(name);
                if let Some(r) = requires {
                    self.push(b" requires ");
                    self.print(r);
                }
            }
            Node::TemplateParamPackDecl(param) => self.right(param),
            Node::ParameterPack(l) => {
                if let Some(e) = self.pack_element(l) {
                    self.right(e);
                }
            }
            Node::ForwardTemplateReference { slot, .. } => {
                if !self.guard(id) {
                    return;
                }
                if let Some(t) = self.forward_target(slot) {
                    self.right(t);
                }
                self.unguard(id);
            }
            _ => {}
        }
    }

    fn quals(&mut self, q: u8) {
        if q & QUAL_CONST != 0 {
            self.push(b" const");
        }
        if q & QUAL_VOLATILE != 0 {
            self.push(b" volatile");
        }
        if q & QUAL_RESTRICT != 0 {
            self.push(b" restrict");
        }
    }

    fn ref_qual(&mut self, r: RefQual) {
        match r {
            RefQual::None => {}
            RefQual::LValue => self.push(b" &"),
            RefQual::RValue => self.push(b" &&"),
        }
    }
}
