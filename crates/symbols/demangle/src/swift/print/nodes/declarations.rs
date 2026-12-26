// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Declarations: entities, the functions that make and end them, and their
//! names and contexts.

use super::super::*;
use super::plus_one;

impl Printer<'_> {
    /// A declaration: an entity and, as the options have it, its type.
    pub(super) fn print_declaration(
        &mut self,
        n: NodeId,
        kind: Kind,
        depth: u32,
        apc: bool,
    ) -> Option<NodeId> {
        use Kind as K;
        use TypePrinting as TP;
        match kind {
            K::Variable => self.print_entity(n, depth, apc, TP::WithColon, true, "", -1, ""),
            K::Function | K::BoundGenericFunction => {
                self.print_entity(n, depth, apc, TP::FunctionStyle, true, "", -1, "")
            }
            K::Subscript => {
                self.print_entity(n, depth, apc, TP::FunctionStyle, false, "", -1, "subscript")
            }
            K::Macro => {
                let tp = if self.nc(n) == 3 {
                    TP::WithColon
                } else {
                    TP::FunctionStyle
                };
                self.print_entity(n, depth, apc, tp, true, "", -1, "")
            }
            K::FreestandingMacroExpansion | K::MacroExpansionUniqueName => {
                let extra = if kind == K::FreestandingMacroExpansion {
                    "freestanding macro expansion #"
                } else {
                    "unique name #"
                };
                let d = self.c(n, 2);
                let i = plus_one(self.index(d));
                self.print_entity(n, depth, apc, TP::NoType, true, extra, i, "")
            }
            K::GenericTypeParamDecl => {
                self.print_entity(n, depth, apc, TP::NoType, true, "", -1, "")
            }
            K::ExplicitClosure | K::ImplicitClosure => {
                let tp = if self.options.show_function_argument_types {
                    TP::FunctionStyle
                } else {
                    TP::NoType
                };
                let extra = if kind == K::ExplicitClosure {
                    "closure #"
                } else {
                    "implicit closure #"
                };
                let d = self.c(n, 1);
                let i = plus_one(self.index(d));
                self.print_entity(n, depth, apc, tp, false, extra, i, "")
            }
            K::Class
            | K::Structure
            | K::Enum
            | K::Protocol
            | K::TypeAlias
            | K::OtherNominalType => self.print_entity(n, depth, apc, TP::NoType, true, "", -1, ""),
            _ => {
                self.valid = false;
                None
            }
        }
    }

    /// A function that initializes, allocates, or destroys something.
    pub(super) fn print_lifetime_function(
        &mut self,
        n: NodeId,
        kind: Kind,
        depth: u32,
        apc: bool,
    ) -> Option<NodeId> {
        use Kind as K;
        use TypePrinting as TP;
        match kind {
            K::Initializer => self.print_entity(
                n,
                depth,
                apc,
                TP::NoType,
                false,
                "variable initialization expression",
                -1,
                "",
            ),
            K::PropertyWrapperBackingInitializer => self.print_entity(
                n,
                depth,
                apc,
                TP::NoType,
                false,
                "property wrapper backing initializer",
                -1,
                "",
            ),
            K::PropertyWrappedFieldInitAccessor => self.print_entity(
                n,
                depth,
                apc,
                TP::NoType,
                false,
                "property wrapped field init accessor",
                -1,
                "",
            ),
            K::PropertyWrapperInitFromProjectedValue => self.print_entity(
                n,
                depth,
                apc,
                TP::NoType,
                false,
                "property wrapper init from projected value",
                -1,
                "",
            ),
            K::DefaultArgumentInitializer => {
                let d = self.c(n, 1);
                let i = i64::from(self.index(d) as i32);
                self.print_entity(n, depth, apc, TP::NoType, false, "default argument ", i, "")
            }
            K::Allocator => {
                let c = self.c(n, 0);
                let name = if self.k(c) == K::Class {
                    "__allocating_init"
                } else {
                    "init"
                };
                self.print_entity(n, depth, apc, TP::FunctionStyle, false, name, -1, "")
            }
            K::Constructor => {
                let has_name = self.nc(n) > 2;
                self.print_entity(n, depth, apc, TP::FunctionStyle, has_name, "init", -1, "")
            }
            K::Destructor => self.print_entity(n, depth, apc, TP::NoType, false, "deinit", -1, ""),
            K::Deallocator | K::IsolatedDeallocator => {
                let c = self.c(n, 0);
                let name = match (self.k(c) == K::Class, kind == K::Deallocator) {
                    (true, true) => "__deallocating_deinit",
                    (true, false) => "__isolated_deallocating_deinit",
                    _ => "deinit",
                };
                self.print_entity(n, depth, apc, TP::NoType, false, name, -1, "")
            }
            K::IVarInitializer => self.print_entity(
                n,
                depth,
                apc,
                TP::NoType,
                false,
                "__ivar_initializer",
                -1,
                "",
            ),
            K::IVarDestroyer => {
                self.print_entity(n, depth, apc, TP::NoType, false, "__ivar_destroyer", -1, "")
            }
            _ => {
                self.valid = false;
                None
            }
        }
    }

    /// A declaration's name, or a context it is in.
    pub(super) fn print_name_or_context(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::AnonymousContext => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.pc(n, 1, depth);
                    self.s(".(unknown context at ");
                    self.pc(n, 0, depth);
                    self.s(")");
                    if self.nc(n) >= 3 {
                        let c2 = self.c(n, 2);
                        if self.nc(c2) > 0 {
                            self.s("<");
                            self.print(c2, depth + 1, false);
                            self.s(">");
                        }
                    }
                }
            }
            K::Extension => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.s("(extension in ");
                    let c = self.c(n, 0);
                    self.print(c, depth + 1, true);
                    self.s("):");
                }
                self.pc(n, 1, depth);
                if self.nc(n) == 3 && !self.options.print_for_type_name {
                    self.pc(n, 2, depth);
                }
            }
            K::MacroExpansionLoc => {
                for (i, label) in ["module ", " file ", " line ", " column "]
                    .iter()
                    .enumerate()
                {
                    if self.nc(n) > i {
                        self.s(label);
                        self.pc(n, i, depth);
                    }
                }
            }
            K::LocalDeclName => {
                self.pc(n, 1, depth);
                if self.options.display_local_name_contexts {
                    self.s(" #");
                    let c = self.c(n, 0);
                    let i = self.index(c).wrapping_add(1);
                    self.num(i);
                }
            }
            K::PrivateDeclName => {
                let show = self.options.show_private_discriminators;
                if self.nc(n) > 1 {
                    if show {
                        self.s("(");
                    }
                    self.pc(n, 1, depth);
                    if show {
                        self.s(" in ");
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                        self.s(")");
                    }
                } else if show {
                    self.s("(in ");
                    let c = self.c(n, 0);
                    let t = self.text(c);
                    self.s(t);
                    self.s(")");
                }
            }
            K::RelatedEntityDeclName => {
                self.s("related decl '");
                let c = self.first(n);
                let t = self.text(c);
                self.s(t);
                self.s("' for ");
                self.pc(n, 1, depth);
            }
            K::Module => {
                if self.options.display_module_names {
                    let t = self.text(n);
                    self.s(t);
                }
            }
            K::InfixOperator | K::PrefixOperator | K::PostfixOperator => {
                let t = self.text(n);
                self.s(t);
                self.s(match kind {
                    K::InfixOperator => " infix",
                    K::PrefixOperator => " prefix",
                    _ => " postfix",
                });
            }
            _ => self.valid = false,
        }
    }
}
