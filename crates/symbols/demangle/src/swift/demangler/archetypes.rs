// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Archetypes, associated types, and generic parameters.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_archetype(&mut self) -> N {
        match self.next_char() {
            b'a' => {
                let ident = self.pop_kind(Kind::Identifier);
                let arche = self.pop_type_and_get_child();
                let r = self.create_with_children(Kind::AssociatedTypeRef, &[arche, ident]);
                let t = self.create_type(r);
                self.add_substitution(t);
                t
            }
            b'O' => {
                let ctx = self.pop_context();
                self.create_with_child(Kind::OpaqueReturnTypeOf, ctx)
            }
            b'o' => {
                let index = self.demangle_index();
                let mut args = Vec::new();
                let retro = self.demangle_bound_generics(&mut args)?;
                let name = self.pop_node()?;
                let i = self.create_index(Kind::Index, idx(index));
                let opaque = self.create_with_children(Kind::OpaqueType, &[Some(name), i])?;
                let bound = self.create(Kind::TypeList)?;
                for &a in args.iter().rev() {
                    self.tree.add_child(bound, a);
                }
                self.tree.add_child(opaque, bound);
                self.add_child(Some(opaque), retro);
                let t = self.create_type(Some(opaque));
                self.add_substitution(t);
                t
            }
            b'r' => {
                let n = self.create(Kind::OpaqueReturnType);
                self.create_type(n)
            }
            b'R' => {
                let ordinal = self.demangle_index();
                if ordinal < 0 {
                    return None;
                }
                let i = self.create_index(Kind::OpaqueReturnTypeIndex, idx(ordinal));
                let n = self.create_with_child(Kind::OpaqueReturnType, i);
                self.create_type(n)
            }
            b'x' => {
                let t = self.demangle_associated_type_simple(None);
                self.add_substitution(t);
                t
            }
            b'X' => {
                let t = self.demangle_associated_type_compound(None);
                self.add_substitution(t);
                t
            }
            b'y' => {
                let b = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_simple(b);
                self.add_substitution(t);
                t
            }
            b'Y' => {
                let b = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_compound(b);
                self.add_substitution(t);
                t
            }
            b'z' => {
                let b = self.get_dependent_generic_param_type(0, 0);
                let t = self.demangle_associated_type_simple(b);
                self.add_substitution(t);
                t
            }
            b'Z' => {
                let b = self.get_dependent_generic_param_type(0, 0);
                let t = self.demangle_associated_type_compound(b);
                self.add_substitution(t);
                t
            }
            b'p' => {
                let count = self.pop_type_and_get_child();
                let pattern = self.pop_type_and_get_child();
                let n = self.create_with_children(Kind::PackExpansion, &[pattern, count]);
                self.create_type(n)
            }
            b'e' => {
                let pack = self.pop_type_and_get_child();
                let level = self.demangle_index();
                if level < 0 {
                    return None;
                }
                let l = self.create_index(Kind::PackElementLevel, idx(level));
                let n = self.create_with_children(Kind::PackElement, &[pack, l]);
                self.create_type(n)
            }
            b'P' => self.pop_pack(),
            b'S' => self.pop_sil_pack(),
            _ => None,
        }
    }

    pub(super) fn demangle_associated_type_simple(&mut self, base: N) -> N {
        let at_name = self.pop_assoc_type_name();
        let base_ty = if base.is_some() {
            self.create_type(base)
        } else {
            self.pop_kind(Kind::Type)
        };
        let n = self.create_with_children(Kind::DependentMemberType, &[base_ty, at_name]);
        self.create_type(n)
    }

    pub(super) fn demangle_associated_type_compound(&mut self, base: N) -> N {
        let mut names = Vec::with_capacity(4);
        loop {
            let first = self.pop_kind(Kind::FirstElementMarker).is_some();
            let name = self.pop_assoc_type_name()?;
            names.push(name);
            if first {
                break;
            }
        }
        let mut base_ty = if base.is_some() {
            self.create_type(base)
        } else {
            self.pop_kind(Kind::Type)
        };
        while let Some(assoc) = names.pop() {
            let dep = self.create(Kind::DependentMemberType);
            let dep = self.add_child(dep, base_ty);
            let dep = self.add_child(dep, Some(assoc));
            base_ty = self.create_type(dep);
        }
        base_ty
    }

    pub(super) fn pop_assoc_type_name(&mut self) -> N {
        let mut proto = self.pop_kind(Kind::Type);
        if proto.is_some() && !self.is_protocol_node(proto, 0) {
            return None;
        }
        if proto.is_none() {
            proto = self.pop_kind(Kind::ProtocolSymbolicReference);
        }
        if proto.is_none() {
            proto = self.pop_kind(Kind::ObjectiveCProtocolSymbolicReference);
        }
        let id = self.pop_kind(Kind::Identifier);
        let assoc = self.create_with_child(Kind::DependentAssociatedTypeRef, id);
        self.add_child(assoc, proto);
        assoc
    }

    pub(super) fn pop_assoc_type_path(&mut self) -> N {
        let path = self.create(Kind::AssocTypePath)?;
        loop {
            let first = self.pop_kind(Kind::FirstElementMarker).is_some();
            let a = self.pop_assoc_type_name()?;
            self.tree.add_child(path, a);
            if first {
                break;
            }
        }
        self.tree.reverse_children(path, 0);
        Some(path)
    }

    pub(crate) fn get_dependent_generic_param_type(&mut self, depth: i32, index: i32) -> N {
        if depth < 0 || index < 0 {
            return None;
        }
        let p = self.create(Kind::DependentGenericParamType)?;
        let d = self.create_index(Kind::Index, idx(depth))?;
        let i = self.create_index(Kind::Index, idx(index))?;
        self.tree.add_child(p, d);
        self.tree.add_child(p, i);
        Some(p)
    }

    pub(super) fn demangle_generic_param_index(&mut self) -> N {
        if self.next_if(b'd') {
            let depth = self.demangle_index().wrapping_add(1);
            let index = self.demangle_index();
            return self.get_dependent_generic_param_type(depth, index);
        }
        if self.next_if(b'z') {
            return self.get_dependent_generic_param_type(0, 0);
        }
        if self.next_if(b's') {
            return self.create(Kind::ConstrainedExistentialSelf);
        }
        let i = self.demangle_index().wrapping_add(1);
        self.get_dependent_generic_param_type(0, i)
    }

    pub(super) fn pop_protocol_conformance(&mut self) -> N {
        let gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        let module = self.pop_module();
        let proto = self.pop_protocol();
        let mut ty = self.pop_kind(Kind::Type);
        let mut ident = None;
        if ty.is_none() {
            ident = self.pop_kind(Kind::Identifier);
            ty = self.pop_kind(Kind::Type);
        }
        if gen_sig.is_some() {
            let d = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
            ty = self.create_type(d);
        }
        let conf = self.create_with_children(Kind::ProtocolConformance, &[ty, proto, module]);
        self.add_child(conf, ident);
        conf
    }

    /// Swift's `isGenericParamType`.
    pub(super) fn is_generic_param_type(&self, n: N, depth: u32) -> bool {
        let (mut n, mut depth) = (n, depth);
        loop {
            let Some(id) = n else { return false };
            if depth > MAX_DEPTH {
                return false;
            }
            match self.kind(id) {
                Kind::Type => (n, depth) = (self.child(id, 0), depth + 1),
                Kind::DependentGenericParamType => return true,
                _ => return false,
            }
        }
    }

    pub(super) fn pop_associated_conformance_witness_accessor_subject(&mut self) -> N {
        if let Some(ty) = self.pop_kind(Kind::Type) {
            if self.is_generic_param_type(Some(ty), 0) {
                return Some(ty);
            }
            self.push_node(ty);
        }
        self.pop_assoc_type_path()
    }
}
