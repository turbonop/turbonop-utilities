// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Entities: storage, functions, and their types.

use super::types::need_space_before_type;
use super::*;

impl Printer<'_> {
    pub(super) fn print_abstract_storage(
        &mut self,
        n: NodeId,
        depth: u32,
        apc: bool,
        extra_name: &str,
    ) -> Option<NodeId> {
        match self.k(n) {
            Kind::Variable => self.print_entity(
                n,
                depth,
                apc,
                TypePrinting::WithColon,
                true,
                extra_name,
                -1,
                "",
            ),
            Kind::Subscript => self.print_entity(
                n,
                depth,
                apc,
                TypePrinting::WithColon,
                false,
                extra_name,
                -1,
                "subscript",
            ),
            _ => {
                self.valid = false;
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn print_entity(
        &mut self,
        mut entity: NodeId,
        depth: u32,
        apc: bool,
        mut tp: TypePrinting,
        has_name: bool,
        extra_name: &str,
        extra_index: i64,
        overwrite_name: &str,
    ) -> Option<NodeId> {
        let mut generic_function_type_list = None;
        if self.k(entity) == Kind::BoundGenericFunction {
            generic_function_type_list = Some(self.c(entity, 1));
            entity = self.first(entity);
        }
        let mut multi_word_name = extra_name.contains(' ');
        let local_name = has_name && {
            let c = self.c(entity, 1);
            self.k(c) == Kind::LocalDeclName
        };
        if local_name && self.options.display_local_name_contexts {
            multi_word_name = true;
        }
        if apc && (tp != TypePrinting::NoType || multi_word_name) {
            return Some(entity);
        }
        let mut postfix_context = None;
        let context = self.c(entity, 0);
        if self.print_context(context) {
            if multi_word_name {
                postfix_context = Some(context);
            } else {
                let pos = self.out.len();
                postfix_context = self.print(context, depth + 1, true);
                if self.out.len() != pos {
                    self.s(".");
                }
            }
        }
        self.print_function_name(
            has_name,
            overwrite_name,
            extra_name,
            multi_word_name,
            extra_index,
            entity,
            depth,
        );
        if tp != TypePrinting::NoType {
            let Some(ty) = self.child_if(entity, Kind::Type) else {
                self.valid = false;
                return None;
            };
            let ty = self.c(ty, 0);
            if tp == TypePrinting::FunctionStyle {
                let mut t = ty;
                let mut guard = 0;
                while self.k(t) == Kind::DependentGenericType {
                    guard += 1;
                    if guard > MAX_DEPTH {
                        self.valid = false;
                        return None;
                    }
                    let c = self.c(t, 1);
                    t = self.c(c, 0);
                }
                if !matches!(
                    self.k(t),
                    Kind::FunctionType
                        | Kind::NoEscapeFunctionType
                        | Kind::UncurriedFunctionType
                        | Kind::CFunctionPointer
                        | Kind::ThinFunctionType
                        | Kind::CalledOnceFunctionType
                        | Kind::CalledAtMostOnceFunctionType
                ) {
                    tp = TypePrinting::WithColon;
                }
            }
            if tp == TypePrinting::WithColon {
                if self.options.display_entity_types {
                    self.s(" : ");
                    self.print_entity_type(entity, ty, generic_function_type_list, depth);
                }
            } else {
                let ek = self.k(entity);
                let show = !matches!(ek, Kind::ExplicitClosure | Kind::ImplicitClosure)
                    || self.options.show_closure_signature;
                if show {
                    if multi_word_name || need_space_before_type(self, ty) {
                        self.s(" ");
                    }
                    self.print_entity_type(entity, ty, generic_function_type_list, depth);
                }
            }
        }
        if !apc
            && let Some(pc) = postfix_context
            && (!local_name || self.options.display_local_name_contexts)
        {
            let of = matches!(
                self.k(entity),
                Kind::DefaultArgumentInitializer
                    | Kind::Initializer
                    | Kind::PropertyWrapperBackingInitializer
                    | Kind::PropertyWrappedFieldInitAccessor
                    | Kind::PropertyWrapperInitFromProjectedValue
            );
            self.s(if of { " of " } else { " in " });
            self.print(pc, depth + 1, false);
            postfix_context = None;
        }
        postfix_context
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn print_function_name(
        &mut self,
        has_name: bool,
        overwrite_name: &str,
        mut extra_name: &str,
        multi_word_name: bool,
        mut extra_index: i64,
        entity: NodeId,
        depth: u32,
    ) {
        if has_name || !overwrite_name.is_empty() {
            if !extra_name.is_empty() && multi_word_name {
                self.s(extra_name);
                if extra_index >= 0 {
                    self.snum(extra_index);
                }
                self.s(" of ");
                extra_name = "";
                extra_index = -1;
            }
            let pos = self.out.len();
            if overwrite_name.is_empty() {
                let name = self.c(entity, 1);
                if self.k(name) != Kind::PrivateDeclName {
                    self.print(name, depth + 1, false);
                }
                if let Some(private_name) = self.child_if(entity, Kind::PrivateDeclName) {
                    self.print(private_name, depth + 1, false);
                }
            } else {
                self.s(overwrite_name);
            }
            if self.out.len() != pos && !extra_name.is_empty() {
                self.s(".");
            }
        }
        if !extra_name.is_empty() {
            self.s(extra_name);
            if extra_index >= 0 {
                self.snum(extra_index);
            }
        }
    }

    pub(super) fn print_entity_type(
        &mut self,
        entity: NodeId,
        mut ty: NodeId,
        generic_function_type_list: Option<NodeId>,
        depth: u32,
    ) {
        let label_list = self.child_if(entity, Kind::LabelList);
        if label_list.is_some() || generic_function_type_list.is_some() {
            if let Some(g) = generic_function_type_list {
                self.s("<");
                self.print_children(g, depth, Some(", "));
                self.s(">");
            }
            if self.k(ty) == Kind::DependentGenericType {
                if generic_function_type_list.is_none() {
                    self.pc(ty, 0, depth);
                }
                let dependent_type = self.c(ty, 1);
                if need_space_before_type(self, dependent_type) {
                    self.s(" ");
                }
                ty = self.first(dependent_type);
            }
            self.print_function_type(label_list, ty, depth);
        } else {
            self.print(ty, depth + 1, false);
        }
    }
}
