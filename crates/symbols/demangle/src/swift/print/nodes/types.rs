// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Types as source code writes them.

use super::super::*;

impl Printer<'_> {
    /// A function, tuple, pack, built-in, bound generic, or sugared type, or a part of one.
    pub(super) fn print_type_node(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::FunctionType
            | K::UncurriedFunctionType
            | K::NoEscapeFunctionType
            | K::CalledOnceFunctionType
            | K::CalledAtMostOnceFunctionType
            | K::AutoClosureType
            | K::EscapingAutoClosureType
            | K::ThinFunctionType
            | K::CFunctionPointer
            | K::ObjCBlock
            | K::EscapingObjCBlock => self.print_function_type(None, n, depth),
            K::ArgumentTuple | K::YieldTypes => {
                let show = self.options.show_function_argument_types;
                self.print_function_parameters(None, n, depth, show);
            }
            K::Tuple => {
                self.s("(");
                self.print_children(n, depth, Some(", "));
                self.s(")");
            }
            K::TupleElement => {
                if let Some(label) = self.child_if(n, K::TupleElementName) {
                    let t = self.text(label);
                    self.s(t);
                    self.s(": ");
                }
                match self.child_if(n, K::Type) {
                    Some(ty) => {
                        self.print(ty, depth + 1, false);
                    }
                    None => self.valid = false,
                }
                if self.child_if(n, K::VariadicMarker).is_some() {
                    self.s("...");
                }
            }
            K::TupleElementName => {
                let t = self.text(n);
                self.s(t);
                self.s(": ");
            }
            K::Pack | K::SILPackDirect | K::SILPackIndirect => {
                match kind {
                    K::SILPackDirect => self.s("@direct Pack{"),
                    K::SILPackIndirect => self.s("@indirect Pack{"),
                    _ => self.s("Pack{"),
                }
                self.print_children(n, depth, Some(", "));
                self.s("}");
            }
            K::PackElement => {
                self.s("/* level: ");
                let c = self.c(n, 1);
                let i = self.index(c);
                self.num(i);
                self.s(" */ each ");
                self.pc(n, 0, depth);
            }
            K::ReturnType => {
                if self.nc(n) == 0 {
                    let t = self.text(n);
                    self.s(t);
                } else {
                    self.print_children(n, depth, None);
                }
            }
            K::DifferentiableFunctionType => {
                self.s("@differentiable");
                match self.index(n) as u8 {
                    b'f' => self.s("(_forward)"),
                    b'r' => self.s("(reverse)"),
                    b'l' => self.s("(_linear)"),
                    _ => {}
                }
                self.s(" ");
            }
            K::GlobalActorFunctionType => {
                if self.nc(n) > 0 {
                    self.s("@");
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
            }
            K::TypedThrowsAnnotation => {
                self.s(" throws(");
                if self.nc(n) == 1 {
                    self.pc(n, 0, depth);
                }
                self.s(")");
            }
            K::BuiltinFixedArray => {
                self.s("Builtin.FixedArray<");
                self.pc(n, 0, depth);
                self.s(", ");
                self.pc(n, 1, depth);
                self.s(">");
            }
            K::BuiltinBorrow => {
                self.s("Builtin.Borrow<");
                self.pc(n, 0, depth);
                self.s(">");
            }
            K::BoundGenericClass
            | K::BoundGenericStructure
            | K::BoundGenericEnum
            | K::BoundGenericProtocol
            | K::BoundGenericOtherNominalType
            | K::BoundGenericTypeAlias => self.print_bound_generic(n, depth),
            K::SugaredOptional => {
                let c = self.c(n, 0);
                self.print_with_parens(c, depth);
                self.s("?");
            }
            K::SugaredArray => {
                self.s("[");
                self.pc(n, 0, depth);
                self.s("]");
            }
            K::SugaredInlineArray | K::SugaredDictionary => {
                self.s("[");
                self.pc(n, 0, depth);
                self.s(if kind == K::SugaredInlineArray {
                    " of "
                } else {
                    " : "
                });
                self.pc(n, 1, depth);
                self.s("]");
            }
            K::SugaredParen => {
                self.s("(");
                self.pc(n, 0, depth);
                self.s(")");
            }
            K::OpaqueReturnTypeOf => {
                self.s("<<opaque return type of ");
                self.print_children(n, depth, None);
                self.s(">>");
            }
            K::OpaqueType => {
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
            }
            _ => self.valid = false,
        }
    }

    /// A metatype, a list of protocols, or an existential type or its shape.
    pub(super) fn print_existential(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::Metatype => {
                let mut idx = 0;
                if self.nc(n) == 2 {
                    self.pc(n, 0, depth);
                    self.s(" ");
                    idx = 1;
                }
                let c = self.c(n, idx);
                let ty = self.c(c, 0);
                self.print_with_parens(ty, depth);
                self.s(if self.is_existential_type(ty) {
                    ".Protocol"
                } else {
                    ".Type"
                });
            }
            K::ConstrainedExistential => {
                self.s("any ");
                self.pc(n, 0, depth);
                self.s("<");
                self.pc(n, 1, depth);
                self.s(">");
            }
            K::ConstrainedExistentialRequirementList => self.print_children(n, depth, Some(", ")),
            K::ExistentialMetatype => {
                let mut idx = 0;
                if self.nc(n) == 2 {
                    self.pc(n, 0, depth);
                    self.s(" ");
                    idx = 1;
                }
                self.pc(n, idx, depth);
                self.s(".Type");
            }
            K::ProtocolList => {
                let type_list = self.c(n, 0);
                if self.nc(type_list) == 0 {
                    self.s("Any");
                } else {
                    self.print_children(type_list, depth, Some(" & "));
                }
            }
            K::ProtocolListWithClass => {
                if self.nc(n) < 2 {
                    return;
                }
                let protocols = self.c(n, 0);
                self.pc(n, 1, depth);
                self.s(" & ");
                if self.nc(protocols) < 1 {
                    return;
                }
                let type_list = self.c(protocols, 0);
                self.print_children(type_list, depth, Some(" & "));
            }
            K::ProtocolListWithAnyObject => {
                if self.nc(n) < 1 {
                    return;
                }
                let protocols = self.c(n, 0);
                if self.nc(protocols) < 1 {
                    return;
                }
                let type_list = self.c(protocols, 0);
                if self.nc(type_list) > 0 {
                    self.print_children(type_list, depth, Some(" & "));
                    self.s(" & ");
                }
                if self.options.qualify_entities && self.options.display_stdlib_module {
                    self.s(STDLIB_NAME);
                    self.s(".");
                }
                self.s("AnyObject");
            }
            K::ExtendedExistentialTypeShape => {
                // Swift reads children 1 and 2 here, past the end of the
                // node its demangler builds; the signature (if any) is the
                // first child and the type the last.
                let saved = self.options.display_where_clauses;
                self.options.display_where_clauses = true;
                let gen_sig = if self.nc(n) == 2 {
                    Some(self.c(n, 0))
                } else {
                    None
                };
                let ty = self.last(n);
                self.s("existential shape for ");
                if let Some(g) = gen_sig {
                    self.print(g, depth + 1, false);
                    self.s(" ");
                }
                self.s("any ");
                self.print(ty, depth + 1, false);
                self.options.display_where_clauses = saved;
            }
            K::SymbolicExtendedExistentialType => {
                let shape = self.c(n, 0);
                let unique =
                    self.k(shape) == K::UniqueExtendedExistentialTypeShapeSymbolicReference;
                self.s("symbolic existential type (");
                self.s(if unique { "" } else { "non-" });
                self.s("unique) 0x");
                self.print_symbolic_reference_payload(shape);
                self.s(" <");
                self.pc(n, 1, depth);
                if self.nc(n) > 2 {
                    self.s(", ");
                    self.pc(n, 2, depth);
                }
                self.s(">");
            }
            _ => self.valid = false,
        }
    }
}
