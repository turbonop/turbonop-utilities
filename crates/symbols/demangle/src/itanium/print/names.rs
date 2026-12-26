// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Names, and the parameters of templates.

use super::super::ast::*;
use super::Printer;

impl<'a> Printer<'_, 'a> {
    /// A name of a kind few symbols have.
    pub(super) fn uncommon_name(&mut self, node: Node<'a>) {
        match node {
            Node::DotSuffix { prefix, suffix } => {
                self.print(prefix);
                self.push(b" (");
                self.push(suffix);
                self.push(b")");
            }
            Node::EnableIfAttr(l) => {
                self.push(b" [enable_if:");
                self.print_with_comma(l);
                self.push(b"]");
            }
            Node::LiteralOperator(op) => {
                self.push(b"operator\"\" ");
                self.print(op);
            }
            Node::CtorVtableSpecialName { first, second } => {
                self.push(b"construction vtable for ");
                self.print(first);
                self.push(b"-in-");
                self.print(second);
            }
            Node::MemberLikeFriendName { qual, name } => {
                self.print(qual);
                self.push(b"::friend ");
                self.print(name);
            }
            Node::ModuleName {
                parent,
                name,
                partition,
            } => {
                if let Some(p) = parent {
                    self.print(p);
                }
                if parent.is_some() || partition {
                    self.push_byte(if partition { b':' } else { b'.' });
                }
                self.print(name);
            }
            Node::ModuleEntity { module, name } => {
                self.print(name);
                self.push_byte(b'@');
                self.print(module);
            }
            Node::QualifiedName { qualifier, name } => {
                self.print(qualifier);
                self.push(b"::");
                self.print(name);
            }
            Node::GlobalQualifiedName(child) => {
                self.push(b"::");
                self.print(child);
            }
            Node::UnnamedTypeName(count) => {
                self.push(b"'unnamed");
                self.push(count);
                self.push(b"'");
            }
            Node::ClosureTypeName {
                template_params,
                requires1,
                params,
                requires2,
                count,
            } => {
                self.push(b"'lambda");
                self.push(count);
                self.push(b"'");
                self.closure_declarator(template_params, requires1, params, requires2);
            }
            Node::StructuredBindingName(l) => {
                self.open(b'[');
                self.print_with_comma(l);
                self.close(b']');
            }
            _ => self.failed = true,
        }
    }

    /// A substitution for a class of `std` (`Ss`), in full.
    pub(super) fn expanded_substitution(&mut self, id: NodeId, k: SpecialSub) {
        self.push(b"std::");
        self.push(self.ast.base_name(id));
        if k >= SpecialSub::String {
            self.push(b"<char, std::char_traits<char>");
            if k == SpecialSub::String {
                self.push(b", std::allocator<char>");
            }
            self.push(b">");
        }
    }

    /// A template parameter's declaration before its name, or its name.
    pub(super) fn left_template_param(&mut self, node: Node<'a>) {
        match node {
            Node::SyntheticTemplateParamName { kind, index } => {
                self.push(match kind {
                    ParamKind::Type => b"$T",
                    ParamKind::NonType => b"$N",
                    ParamKind::Template => b"$TT",
                });
                if index > 0 {
                    self.push_number(u64::from(index - 1));
                }
            }
            Node::TemplateParamQualifiedArg { arg, .. } => self.print(arg),
            Node::TypeTemplateParamDecl(_) => self.push(b"typename "),
            Node::ConstrainedTypeTemplateParamDecl { constraint, .. } => {
                self.print(constraint);
                self.push(b" ");
            }
            Node::NonTypeTemplateParamDecl { ty, .. } => {
                self.left(ty);
                if !self.has_rhs(ty) {
                    self.push(b" ");
                }
            }
            Node::TemplateTemplateParamDecl { params, .. } => {
                self.with_template(|p| {
                    p.push(b"template<");
                    p.print_with_comma(params);
                    p.push(b"> typename ");
                });
            }
            Node::TemplateParamPackDecl(param) => {
                self.left(param);
                self.push(b"...");
            }
            _ => self.failed = true,
        }
    }

    pub(super) fn closure_declarator(
        &mut self,
        template_params: List,
        requires1: Option<NodeId>,
        params: List,
        requires2: Option<NodeId>,
    ) {
        if !template_params.is_empty() {
            self.with_template(|p| {
                p.push(b"<");
                p.print_with_comma(template_params);
                p.push(b">");
            });
        }
        if let Some(r) = requires1 {
            self.push(b" requires ");
            self.print(r);
            self.push(b" ");
        }
        self.open(b'(');
        self.print_with_comma(params);
        self.close(b')');
        if let Some(r) = requires2 {
            self.push(b" requires ");
            self.print(r);
        }
    }
}
