// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Protocol conformances, and what a bound generic type is given.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn pop_any_protocol_conformance_list(&mut self) -> N {
        let list = self.create(Kind::AnyProtocolConformanceList)?;
        if self.pop_kind(Kind::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(Kind::FirstElementMarker).is_some();
                let c = self.pop_any_protocol_conformance()?;
                self.tree.add_child(list, c);
                if first {
                    break;
                }
            }
            self.tree.reverse_children(list, 0);
        }
        Some(list)
    }

    pub(super) fn pop_any_protocol_conformance(&mut self) -> N {
        self.pop_if(|k| {
            matches!(
                k,
                Kind::ConcreteProtocolConformance
                    | Kind::PackProtocolConformance
                    | Kind::DependentProtocolConformanceRoot
                    | Kind::DependentProtocolConformanceInherited
                    | Kind::DependentProtocolConformanceAssociated
                    | Kind::DependentProtocolConformanceOpaque
            )
        })
    }

    pub(super) fn demangle_retroactive_protocol_conformance_ref(&mut self) -> N {
        let module = self.pop_module();
        let proto = self.pop_protocol();
        self.create_with_children(Kind::ProtocolConformanceRefInOtherModule, &[proto, module])
    }
}

/// Swift's `nodeConsumesGenericArgs`.
pub(crate) fn node_consumes_generic_args(k: Kind) -> bool {
    !matches!(
        k,
        Kind::Variable
            | Kind::Subscript
            | Kind::ImplicitClosure
            | Kind::ExplicitClosure
            | Kind::DefaultArgumentInitializer
            | Kind::Initializer
            | Kind::PropertyWrapperBackingInitializer
            | Kind::PropertyWrappedFieldInitAccessor
            | Kind::PropertyWrapperInitFromProjectedValue
            | Kind::Static
    )
}

impl Demangler<'_, '_> {
    pub(super) fn demangle_concrete_protocol_conformance(&mut self) -> N {
        let conditional = self.pop_any_protocol_conformance_list();
        let mut conformance_ref = self.pop_kind(Kind::ProtocolConformanceRefInTypeModule);
        if conformance_ref.is_none() {
            conformance_ref = self.pop_kind(Kind::ProtocolConformanceRefInProtocolModule);
        }
        if conformance_ref.is_none() {
            conformance_ref = self.demangle_retroactive_protocol_conformance_ref();
        }
        let ty = self.pop_kind(Kind::Type);
        self.create_with_children(
            Kind::ConcreteProtocolConformance,
            &[ty, conformance_ref, conditional],
        )
    }

    pub(super) fn demangle_pack_protocol_conformance(&mut self) -> N {
        let list = self.pop_any_protocol_conformance_list();
        self.create_with_child(Kind::PackProtocolConformance, list)
    }

    pub(super) fn pop_dependent_protocol_conformance(&mut self) -> N {
        self.pop_if(|k| {
            matches!(
                k,
                Kind::DependentProtocolConformanceRoot
                    | Kind::DependentProtocolConformanceInherited
                    | Kind::DependentProtocolConformanceAssociated
            )
        })
    }

    pub(super) fn demangle_dependent_protocol_conformance_root(&mut self) -> N {
        let index = self.demangle_dependent_conformance_index();
        let protocol = self.pop_protocol();
        let dependent_type = self.pop_kind(Kind::Type);
        self.create_with_children(
            Kind::DependentProtocolConformanceRoot,
            &[dependent_type, protocol, index],
        )
    }

    pub(super) fn demangle_dependent_protocol_conformance_inherited(&mut self) -> N {
        let index = self.demangle_dependent_conformance_index();
        let protocol = self.pop_protocol();
        let nested = self.pop_dependent_protocol_conformance();
        self.create_with_children(
            Kind::DependentProtocolConformanceInherited,
            &[nested, protocol, index],
        )
    }

    pub(super) fn pop_dependent_associated_conformance(&mut self) -> N {
        let protocol = self.pop_protocol();
        let dependent_type = self.pop_kind(Kind::Type);
        self.create_with_children(
            Kind::DependentAssociatedConformance,
            &[dependent_type, protocol],
        )
    }

    pub(super) fn demangle_dependent_protocol_conformance_associated(&mut self) -> N {
        let index = self.demangle_dependent_conformance_index();
        let associated = self.pop_dependent_associated_conformance();
        let nested = self.pop_dependent_protocol_conformance();
        self.create_with_children(
            Kind::DependentProtocolConformanceAssociated,
            &[nested, associated, index],
        )
    }

    pub(super) fn demangle_dependent_conformance_index(&mut self) -> N {
        let index = self.demangle_index();
        if index <= 0 {
            return None;
        }
        if index == 1 {
            return self.create(Kind::UnknownIndex);
        }
        self.create_index(Kind::Index, (index as u32 - 2).into())
    }

    pub(super) fn demangle_dependent_protocol_conformance_opaque(&mut self) -> N {
        let ty = self.pop_kind(Kind::Type);
        let conformance = self.pop_dependent_protocol_conformance();
        self.create_with_children(Kind::DependentProtocolConformanceOpaque, &[conformance, ty])
    }

    pub(super) fn demangle_retroactive_conformance(&mut self) -> N {
        let index = self.demangle_index_as_node();
        let conformance = self.pop_any_protocol_conformance();
        self.create_with_children(Kind::RetroactiveConformance, &[index, conformance])
    }

    pub(super) fn pop_retroactive_conformances(&mut self) -> N {
        let mut list = None;
        while let Some(c) = self.pop_kind(Kind::RetroactiveConformance) {
            if list.is_none() {
                list = self.create(Kind::TypeList);
            }
            self.add_child(list, Some(c));
        }
        if let Some(l) = list {
            self.tree.reverse_children(l, 0);
        }
        list
    }

    pub(super) fn demangle_bound_generics(&mut self, lists: &mut Vec<NodeId>) -> Option<N> {
        let retroactive = self.pop_retroactive_conformances();
        loop {
            let list = self.create(Kind::TypeList)?;
            lists.push(list);
            while let Some(ty) = self.pop_kind(Kind::Type) {
                self.tree.add_child(list, ty);
            }
            self.tree.reverse_children(list, 0);
            if self.pop_kind(Kind::EmptyList).is_some() {
                break;
            }
            self.pop_kind(Kind::FirstElementMarker)?;
        }
        Some(retroactive)
    }

    pub(super) fn demangle_bound_generic_type(&mut self) -> N {
        let mut lists = Vec::with_capacity(4);
        let retroactive = self.demangle_bound_generics(&mut lists)?;
        let nominal = self.pop_type_and_get_any_generic()?;
        let bound = self.demangle_bound_generic_args(Some(nominal), &lists, 0, 0)?;
        self.add_child(Some(bound), retroactive);
        let nty = self.create_type(Some(bound));
        self.add_substitution(nty);
        nty
    }

    /// Swift's `demangleBoundGenericArgs`, whose recursion (down a
    /// nominal type's contexts) is here a loop down, then one back up.
    pub(crate) fn demangle_bound_generic_args(
        &mut self,
        nominal: N,
        lists: &[NodeId],
        idx: usize,
        depth: u32,
    ) -> N {
        /// A level whose context's result it waits for.
        struct Level {
            nominal: NodeId,
            kind: Kind,
            consumes: bool,
            args: NodeId,
            /// The context, if an extension (whose second child is bound).
            extension: Option<NodeId>,
        }
        let mut levels: Vec<Level> = Vec::new();
        let (mut nominal, mut idx, mut depth) = (nominal, idx, depth);
        let mut result = loop {
            let Some(nom) = nominal else { break None };
            if idx >= lists.len() || depth > MAX_DEPTH {
                break None;
            }
            let nk = self.kind(nom);
            if nk == Kind::TypeSymbolicReference || nk == Kind::ProtocolSymbolicReference {
                break self.bind_symbolic_reference(nom, &lists[idx..]);
            }
            let Some(context) = self.first_child(nom) else {
                break None;
            };
            let consumes = node_consumes_generic_args(nk);
            let args = lists[idx];
            if consumes {
                idx += 1;
            }
            if idx >= lists.len() {
                break self.bind_generic_args(nom, consumes, args);
            }
            let extension = (self.kind(context) == Kind::Extension).then_some(context);
            nominal = match extension {
                Some(c) => self.child(c, 1),
                None => Some(context),
            };
            levels.push(Level {
                nominal: nom,
                kind: nk,
                consumes,
                args,
                extension,
            });
            depth += 1;
        };
        while let Some(l) = levels.pop() {
            let bound_parent = match l.extension {
                Some(context) => {
                    let c0 = self.first_child(context);
                    let bp = self.create_with_children(Kind::Extension, &[c0, result]);
                    if self.num_children(context) == 3 {
                        let c2 = self.child(context, 2);
                        self.add_child(bp, c2);
                    }
                    bp
                }
                None => result,
            };
            let Some(new_nominal) = self.create_with_child(l.kind, bound_parent) else {
                result = None;
                continue;
            };
            for i in 1..self.num_children(l.nominal) {
                let c = self.child(l.nominal, i);
                self.add_child(Some(new_nominal), c);
            }
            result = self.bind_generic_args(new_nominal, l.consumes, l.args);
        }
        result
    }

    /// A symbolic reference bound to the rest of the argument lists.
    pub(super) fn bind_symbolic_reference(&mut self, nominal: NodeId, lists: &[NodeId]) -> N {
        let remaining = self.create(Kind::TypeList)?;
        for &list in lists.iter().rev() {
            let children: Vec<NodeId> = self.tree.children(list).to_vec();
            for c in children {
                self.tree.add_child(remaining, c);
            }
        }
        let t = self.create_type(Some(nominal));
        self.create_with_children(Kind::BoundGenericOtherNominalType, &[t, Some(remaining)])
    }

    /// `nominal` with its (bound) context, bound to `args` if it takes them.
    pub(super) fn bind_generic_args(&mut self, nominal: NodeId, consumes: bool, args: NodeId) -> N {
        if !consumes || self.num_children(args) == 0 {
            return Some(nominal);
        }
        let kind = match self.kind(nominal) {
            Kind::Class => Kind::BoundGenericClass,
            Kind::Structure => Kind::BoundGenericStructure,
            Kind::Enum => Kind::BoundGenericEnum,
            Kind::Protocol => Kind::BoundGenericProtocol,
            Kind::OtherNominalType => Kind::BoundGenericOtherNominalType,
            Kind::TypeAlias => Kind::BoundGenericTypeAlias,
            Kind::Function | Kind::Constructor => {
                return self.create_with_children(
                    Kind::BoundGenericFunction,
                    &[Some(nominal), Some(args)],
                );
            }
            _ => return None,
        };
        let t = self.create_type(Some(nominal));
        self.create_with_children(kind, &[t, Some(args)])
    }
}
