// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Thunks, specializations, and what differentiates functions.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_thunk_or_specialization(&mut self) -> N {
        let c = self.next_char();
        match c {
            b'T' => match self.next_char() {
                b'I' => {
                    let e = self.pop_if(is_entity);
                    self.create_with_child(Kind::SILThunkIdentity, e)
                }
                _ => None,
            },
            b'c' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::CurryThunk, e)
            }
            b'j' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::DispatchThunk, e)
            }
            b'q' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::MethodDescriptor, e)
            }
            b'o' => self.create(Kind::ObjCAttribute),
            b'O' => self.create(Kind::NonObjCAttribute),
            b'D' => self.create(Kind::DynamicAttribute),
            b'd' => self.create(Kind::DirectMethodReferenceAttribute),
            b'E' => self.create(Kind::DistributedThunk),
            b'F' => self.create(Kind::DistributedAccessor),
            b'a' => self.create(Kind::PartialApplyObjCForwarder),
            b'A' => self.create(Kind::PartialApplyForwarder),
            b'm' => self.create(Kind::MergedFunction),
            b'X' => self.create(Kind::DynamicallyReplaceableFunctionVar),
            b'x' => self.create(Kind::DynamicallyReplaceableFunctionKey),
            b'I' => self.create(Kind::DynamicallyReplaceableFunctionImpl),
            b'Y' | b'Q' => {
                let d = self.demangle_index_as_node();
                let k = if c == b'Q' {
                    Kind::AsyncAwaitResumePartialFunction
                } else {
                    Kind::AsyncSuspendResumePartialFunction
                };
                self.create_with_child(k, d)
            }
            b'C' => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_child(Kind::CoroutineContinuationPrototype, t)
            }
            b'z' | b'Z' => {
                let flag_mode = self.demangle_index_as_node();
                let sig = self.pop_kind(Kind::DependentGenericSignature);
                let result_type = self.pop_kind(Kind::Type);
                let impl_type = self.pop_kind(Kind::Type);
                let k = if c == b'z' {
                    Kind::ObjCAsyncCompletionHandlerImpl
                } else {
                    Kind::CheckedObjCAsyncCompletionHandlerImpl
                };
                let node = self.create_with_children(k, &[impl_type, result_type, flag_mode]);
                if sig.is_some() {
                    self.add_child(node, sig);
                }
                node
            }
            b'V' => {
                let base = self.pop_if(is_entity);
                let derived = self.pop_if(is_entity);
                self.create_with_children(Kind::VTableThunk, &[derived, base])
            }
            b'W' => {
                let entity = self.pop_if(is_entity);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::ProtocolWitness, &[conf, entity])
            }
            b'S' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::ProtocolSelfConformanceWitness, e)
            }
            b'R' | b'r' | b'y' => {
                let kind = match c {
                    b'R' => Kind::ReabstractionThunkHelper,
                    b'y' => Kind::ReabstractionThunkHelperWithSelf,
                    _ => Kind::ReabstractionThunk,
                };
                let thunk = self.create(kind);
                if let Some(sig) = self.pop_kind(Kind::DependentGenericSignature) {
                    self.add_child(thunk, Some(sig));
                }
                if kind == Kind::ReabstractionThunkHelperWithSelf {
                    let t = self.pop_kind(Kind::Type);
                    self.add_child(thunk, t);
                }
                let t = self.pop_kind(Kind::Type);
                self.add_child(thunk, t);
                let t = self.pop_kind(Kind::Type);
                self.add_child(thunk, t);
                thunk
            }
            b'g' => self.demangle_generic_specialization(Kind::GenericSpecialization, None),
            b'G' => self
                .demangle_generic_specialization(Kind::GenericSpecializationNotReAbstracted, None),
            b'B' => self.demangle_generic_specialization(
                Kind::GenericSpecializationInResilienceDomain,
                None,
            ),
            b't' => self.demangle_generic_specialization_with_dropped_arguments(),
            b's' => self
                .demangle_generic_specialization(Kind::GenericSpecializationPrespecialized, None),
            b'i' => self.demangle_generic_specialization(Kind::InlinedGenericFunction, None),
            b'p' | b'P' => {
                let k = if c == b'p' {
                    Kind::GenericPartialSpecialization
                } else {
                    Kind::GenericPartialSpecializationNotReAbstracted
                };
                let spec = self.demangle_spec_attributes(k);
                let t = self.pop_kind(Kind::Type);
                let param = self.create_with_child(Kind::GenericSpecializationParam, t);
                self.add_child(spec, param)
            }
            b'f' => self.demangle_function_specialization(),
            b'K' | b'k' => {
                let node_kind = if self.next_if_str(b"mu") {
                    Kind::KeyPathUnappliedMethodThunkHelper
                } else if self.next_if_str(b"MA") {
                    Kind::KeyPathAppliedMethodThunkHelper
                } else if c == b'K' {
                    Kind::KeyPathGetterThunkHelper
                } else {
                    Kind::KeyPathSetterThunkHelper
                };
                let is_serialized = self.next_if(b'q');
                let mut types = Vec::new();
                let mut node = self.pop_node();
                if node.is_none_or(|n| self.kind(n) != Kind::Type) {
                    return None;
                }
                while let Some(n) = node {
                    if self.kind(n) != Kind::Type {
                        break;
                    }
                    types.push(n);
                    node = self.pop_node();
                }
                let node = node?;
                let result = if self.kind(node) == Kind::DependentGenericSignature {
                    let decl = self.pop_node()?;
                    self.create_with_children(node_kind, &[Some(decl), Some(node)])?
                } else {
                    self.create_with_child(node_kind, Some(node))?
                };
                for &t in types.iter().rev() {
                    self.tree.add_child(result, t);
                }
                if is_serialized {
                    let s = self.create(Kind::IsSerialized);
                    self.add_child(Some(result), s);
                }
                Some(result)
            }
            b'l' => {
                let name = self.pop_assoc_type_name()?;
                self.create_with_child(Kind::AssociatedTypeDescriptor, Some(name))
            }
            b'L' => {
                let p = self.pop_protocol();
                self.create_with_child(Kind::ProtocolRequirementsBaseDescriptor, p)
            }
            b'M' => {
                let n = self.pop_assoc_type_name();
                self.create_with_child(Kind::DefaultAssociatedTypeMetadataAccessor, n)
            }
            b'n' | b'N' => {
                let requirement = self.pop_protocol();
                let subject = self.pop_associated_conformance_witness_accessor_subject();
                let proto = self.pop_kind(Kind::Type);
                let k = if c == b'n' {
                    Kind::AssociatedConformanceDescriptor
                } else {
                    Kind::DefaultAssociatedConformanceAccessor
                };
                self.create_with_children(k, &[proto, subject, requirement])
            }
            b'b' => {
                let requirement = self.pop_protocol();
                let proto = self.pop_kind(Kind::Type);
                self.create_with_children(Kind::BaseConformanceDescriptor, &[proto, requirement])
            }
            b'H' | b'h' => {
                let node_kind = if c == b'H' {
                    Kind::KeyPathEqualsThunkHelper
                } else {
                    Kind::KeyPathHashThunkHelper
                };
                let is_serialized = self.next_if(b'q');
                let mut generic_sig = None;
                let mut types = Vec::new();
                let node = self.pop_node()?;
                match self.kind(node) {
                    Kind::DependentGenericSignature => generic_sig = Some(node),
                    Kind::Type => types.push(node),
                    _ => return None,
                }
                while let Some(n) = self.pop_node() {
                    if self.kind(n) != Kind::Type {
                        return None;
                    }
                    types.push(n);
                }
                let result = self.create(node_kind)?;
                for &t in types.iter().rev() {
                    self.tree.add_child(result, t);
                }
                self.add_child(Some(result), generic_sig);
                if is_serialized {
                    let s = self.create(Kind::IsSerialized);
                    self.add_child(Some(result), s);
                }
                Some(result)
            }
            b'v' => {
                let i = self.demangle_index();
                if i < 0 {
                    return None;
                }
                if self.next_char() == b'r' {
                    return self.create_index(Kind::OutlinedReadOnlyObject, idx(i));
                }
                self.create_index(Kind::OutlinedVariable, idx(i))
            }
            b'e' => {
                let params = self.demangle_bridged_method_params();
                if params.is_empty() {
                    return None;
                }
                self.create_bytes(Kind::OutlinedBridgedMethod, &params)
            }
            b'u' => self.create(Kind::AsyncFunctionPointer),
            b'U' => {
                let global_actor = self.pop_kind(Kind::Type)?;
                let reabstraction = self.pop_node()?;
                let node = self.create(Kind::ReabstractionThunkHelperWithGlobalActor)?;
                self.tree.add_child(node, reabstraction);
                self.tree.add_child(node, global_actor);
                Some(node)
            }
            b'J' => match self.peek_char() {
                b'S' => {
                    self.next_char();
                    self.demangle_auto_diff_subset_parameters_thunk()
                }
                b'O' => {
                    self.next_char();
                    self.demangle_auto_diff_self_reordering_reabstraction_thunk()
                }
                b'V' => {
                    self.next_char();
                    self.demangle_auto_diff_function_or_simple_thunk(
                        Kind::AutoDiffDerivativeVTableThunk,
                    )
                }
                _ => self.demangle_auto_diff_function_or_simple_thunk(Kind::AutoDiffFunction),
            },
            b'w' => match self.next_char() {
                b'a' => self.create(Kind::BackDeploymentCopy),
                b'b' => self.create(Kind::BackDeploymentThunk),
                b'B' => self.create(Kind::BackDeploymentFallback),
                b'c' => self.create(Kind::CoroFunctionPointer),
                b'd' => self.create(Kind::DefaultOverride),
                b'S' => self.create(Kind::HasSymbolQuery),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Swift's `FunctionSigSpecializationParamKind`.
pub(crate) mod spec_param {
    pub const CONSTANT_PROP_FUNCTION: u64 = 0;
    pub const CONSTANT_PROP_GLOBAL: u64 = 1;
    pub const CONSTANT_PROP_INTEGER: u64 = 2;
    pub const CONSTANT_PROP_FLOAT: u64 = 3;
    pub const CONSTANT_PROP_STRING: u64 = 4;
    pub const CLOSURE_PROP: u64 = 5;
    pub const BOX_TO_VALUE: u64 = 6;
    pub const BOX_TO_STACK: u64 = 7;
    pub const IN_OUT_TO_OUT: u64 = 8;
    pub const CONSTANT_PROP_KEY_PATH: u64 = 9;
    pub const CONSTANT_PROP_STRUCT: u64 = 10;
    pub const CLOSURE_PROP_PREVIOUS_ARG: u64 = 11;
    pub const ESCAPING_CLOSURE_PROP: u64 = 12;
    pub const DEAD: u64 = 1 << 6;
    pub const OWNED_TO_GUARANTEED: u64 = 1 << 7;
    pub const SROA: u64 = 1 << 8;
    pub const GUARANTEED_TO_OWNED: u64 = 1 << 9;
    pub const EXISTENTIAL_TO_GENERIC: u64 = 1 << 10;
}

impl Demangler<'_, '_> {
    /// Pops every node into a new node of `kind`, in order.
    pub(super) fn pop_all_into(&mut self, kind: Kind) -> N {
        let mut result = self.create(kind);
        while let Some(n) = self.pop_node() {
            result = self.add_child(result, Some(n));
        }
        if let Some(r) = result {
            self.tree.reverse_children(r, 0);
        }
        result
    }

    pub(super) fn demangle_auto_diff_function_or_simple_thunk(&mut self, kind: Kind) -> N {
        let mut result = self.pop_all_into(kind);
        let k = self.demangle_auto_diff_function_kind();
        result = self.add_child(result, k);
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'p') {
            return None;
        }
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'r') {
            return None;
        }
        result
    }

    pub(super) fn demangle_auto_diff_function_kind(&mut self) -> N {
        let k = self.next_char();
        if !matches!(k, b'f' | b'r' | b'd' | b'p') {
            return None;
        }
        self.create_index(Kind::AutoDiffFunctionKind, u64::from(k))
    }

    pub(super) fn demangle_auto_diff_subset_parameters_thunk(&mut self) -> N {
        let mut result = self.pop_all_into(Kind::AutoDiffSubsetParametersThunk);
        let k = self.demangle_auto_diff_function_kind();
        result = self.add_child(result, k);
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'p') {
            return None;
        }
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'r') {
            return None;
        }
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'P') {
            return None;
        }
        result
    }

    pub(super) fn demangle_auto_diff_self_reordering_reabstraction_thunk(&mut self) -> N {
        let mut result = self.create(Kind::AutoDiffSelfReorderingReabstractionThunk);
        let sig = self.pop_kind(Kind::DependentGenericSignature);
        self.add_child(result, sig);
        let t = self.pop_kind(Kind::Type);
        result = self.add_child(result, t);
        let t = self.pop_kind(Kind::Type);
        result = self.add_child(result, t);
        if let Some(r) = result {
            self.tree.reverse_children(r, 0);
        }
        let k = self.demangle_auto_diff_function_kind();
        self.add_child(result, k)
    }

    pub(super) fn demangle_differentiability_witness(&mut self) -> N {
        let mut result = self.create(Kind::DifferentiabilityWitness);
        let sig = self.pop_kind(Kind::DependentGenericSignature);
        while let Some(n) = self.pop_node() {
            result = self.add_child(result, Some(n));
        }
        if let Some(r) = result {
            self.tree.reverse_children(r, 0);
        }
        let k @ (b'f' | b'r' | b'd' | b'l') = self.next_char() else {
            return None;
        };
        let i = self.create_index(Kind::Index, u64::from(k));
        result = self.add_child(result, i);
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'p') {
            return None;
        }
        let s = self.demangle_index_subset();
        result = self.add_child(result, s);
        if !self.next_if(b'r') {
            return None;
        }
        self.add_child(result, sig);
        result
    }

    pub(super) fn demangle_index_subset(&mut self) -> N {
        let start = self.pos;
        while matches!(self.peek_char(), b'S' | b'U') {
            self.next_char();
        }
        if self.pos == start {
            return None;
        }
        let s = &self.text[start..self.pos];
        self.create_bytes(Kind::IndexSubset, s)
    }

    pub(super) fn demangle_differentiable_function_type(&mut self) -> N {
        let k @ (b'f' | b'r' | b'd' | b'l') = self.next_char() else {
            return None;
        };
        self.create_index(Kind::DifferentiableFunctionType, u64::from(k))
    }

    pub(super) fn demangle_bridged_method_params(&mut self) -> Vec<u8> {
        if self.next_if(b'_') {
            return Vec::new();
        }
        let mut s = Vec::new();
        let k = self.next_char();
        match k {
            b'o' | b'p' | b'a' | b'm' => s.push(k),
            _ => return Vec::new(),
        }
        while !self.next_if(b'_') {
            let c = self.next_char();
            if c != b'n' && c != b'b' && c != b'g' {
                return Vec::new();
            }
            s.push(c);
        }
        s
    }

    pub(super) fn demangle_generic_specialization(&mut self, spec_kind: Kind, dropped: N) -> N {
        let spec = self.demangle_spec_attributes(spec_kind)?;
        if let Some(d) = dropped {
            let children: Vec<NodeId> = self.tree.children(d).to_vec();
            for a in children {
                self.tree.add_child(spec, a);
            }
        }
        let list = self.pop_type_list()?;
        let tys: Vec<NodeId> = self.tree.children(list).to_vec();
        for ty in tys {
            let p = self.create_with_child(Kind::GenericSpecializationParam, Some(ty))?;
            self.tree.add_child(spec, p);
        }
        Some(spec)
    }

    pub(super) fn demangle_generic_specialization_with_dropped_arguments(&mut self) -> N {
        self.push_back();
        let tmp = self.create(Kind::GenericSpecialization);
        while self.next_if(b't') {
            let n = self.demangle_natural();
            let v = if n < 0 { 0 } else { n as u64 + 1 };
            let d = self.create_index(Kind::DroppedArgument, v);
            self.add_child(tmp, d);
        }
        let spec_kind = match self.next_char() {
            b'g' => Kind::GenericSpecialization,
            b'G' => Kind::GenericSpecializationNotReAbstracted,
            b'B' => Kind::GenericSpecializationInResilienceDomain,
            _ => return None,
        };
        self.demangle_generic_specialization(spec_kind, tmp)
    }

    pub(super) fn demangle_function_specialization(&mut self) -> N {
        use spec_param::*;
        let mut spec = self.demangle_spec_attributes(Kind::FunctionSignatureSpecialization);
        if let Some(s) = spec
            && self.tree.child_kind(s, 0) == Some(Kind::RepresentationChanged)
        {
            return spec;
        }
        while spec.is_some() && !self.next_if(b'_') {
            let p = self.demangle_func_spec_param(Kind::FunctionSignatureSpecializationParam);
            spec = self.add_child(spec, p);
        }
        if !self.next_if(b'n') {
            let p = self.demangle_func_spec_param(Kind::FunctionSignatureSpecializationReturn);
            spec = self.add_child(spec, p);
        }
        let spec = spec?;
        let num = self.num_children(spec);
        for i in 0..num {
            let param = self.child(spec, num - i - 1)?;
            if self.kind(param) != Kind::FunctionSignatureSpecializationParam {
                continue;
            }
            let fixed = self.num_children(param);
            let mut to_add = Some(param);
            for ci in 0..fixed {
                let kind_nd = self.child(param, fixed - ci - 1)?;
                if self.kind(kind_nd) != Kind::FunctionSignatureSpecializationParamKind {
                    continue;
                }
                match self.tree.index(kind_nd) {
                    CLOSURE_PROP | ESCAPING_CLOSURE_PROP => {
                        while let Some(ty) = self.pop_kind(Kind::Type) {
                            to_add = self.add_child(to_add, Some(ty));
                        }
                    }
                    CONSTANT_PROP_KEY_PATH => {
                        let t = self.pop_kind(Kind::Type);
                        to_add = self.add_child(to_add, t);
                        let t = self.pop_kind(Kind::Type);
                        to_add = self.add_child(to_add, t);
                    }
                    CONSTANT_PROP_STRUCT => {
                        let t = self.pop_kind(Kind::Type);
                        to_add = self.add_child(to_add, t);
                        continue;
                    }
                    CONSTANT_PROP_FUNCTION | CONSTANT_PROP_GLOBAL | CONSTANT_PROP_STRING => {}
                    _ => continue,
                }
                let id = self.pop_kind(Kind::Identifier);
                to_add = self.add_child(to_add, id);
            }
            to_add?;
            self.tree.reverse_children(param, fixed);
        }
        Some(spec)
    }
}

pub(super) const MAX_SPECIALIZATION_PASS: i32 = 10;

impl Demangler<'_, '_> {
    pub(super) fn spec_param_kind(&mut self, value: u64) -> N {
        self.create_index(Kind::FunctionSignatureSpecializationParamKind, value)
    }

    pub(super) fn demangle_func_spec_param(&mut self, kind: Kind) -> N {
        use spec_param::*;
        let param = self.create(kind);
        match self.next_char() {
            b'n' => param,
            b'c' => {
                let k = self.spec_param_kind(CLOSURE_PROP);
                self.add_child(param, k)
            }
            b'E' => {
                let k = self.spec_param_kind(ESCAPING_CLOSURE_PROP);
                self.add_child(param, k)
            }
            b'C' => {
                let k = self.spec_param_kind(CLOSURE_PROP_PREVIOUS_ARG);
                self.add_child(param, k);
                let prev = self.demangle_natural();
                if prev < 0 {
                    return None;
                }
                let p =
                    self.create_index(Kind::FunctionSignatureSpecializationParamPayload, idx(prev));
                self.add_child(param, p)
            }
            b'p' => loop {
                match self.next_char() {
                    b'S' => {
                        let k = self.spec_param_kind(CONSTANT_PROP_STRUCT);
                        self.add_child(param, k);
                    }
                    b'f' => {
                        let k = self.spec_param_kind(CONSTANT_PROP_FUNCTION);
                        self.add_child(param, k);
                    }
                    b'g' => {
                        let k = self.spec_param_kind(CONSTANT_PROP_GLOBAL);
                        self.add_child(param, k);
                    }
                    b'i' => {
                        self.add_func_spec_param_number(param, CONSTANT_PROP_INTEGER)?;
                    }
                    b'd' => {
                        self.add_func_spec_param_number(param, CONSTANT_PROP_FLOAT)?;
                    }
                    b's' => {
                        let encoding = match self.next_char() {
                            b'b' => "u8",
                            b'w' => "u16",
                            b'c' => "objc",
                            _ => return None,
                        };
                        let k = self.spec_param_kind(CONSTANT_PROP_STRING);
                        self.add_child(param, k);
                        let p = self.create_text(
                            Kind::FunctionSignatureSpecializationParamPayload,
                            encoding,
                        );
                        self.add_child(param, p);
                    }
                    b'k' => {
                        let k = self.spec_param_kind(CONSTANT_PROP_KEY_PATH);
                        self.add_child(param, k);
                    }
                    _ => {
                        self.push_back();
                        return param;
                    }
                }
            },
            b'e' => {
                let mut v = EXISTENTIAL_TO_GENERIC;
                if self.next_if(b'D') {
                    v |= DEAD;
                }
                if self.next_if(b'G') {
                    v |= OWNED_TO_GUARANTEED;
                }
                if self.next_if(b'O') {
                    v |= GUARANTEED_TO_OWNED;
                }
                if self.next_if(b'X') {
                    v |= SROA;
                }
                let k = self.spec_param_kind(v);
                self.add_child(param, k)
            }
            b'd' => {
                let mut v = DEAD;
                if self.next_if(b'G') {
                    v |= OWNED_TO_GUARANTEED;
                }
                if self.next_if(b'O') {
                    v |= GUARANTEED_TO_OWNED;
                }
                if self.next_if(b'X') {
                    v |= SROA;
                }
                let k = self.spec_param_kind(v);
                self.add_child(param, k)
            }
            b'g' => {
                let mut v = OWNED_TO_GUARANTEED;
                if self.next_if(b'X') {
                    v |= SROA;
                }
                let k = self.spec_param_kind(v);
                self.add_child(param, k)
            }
            b'o' => {
                let mut v = GUARANTEED_TO_OWNED;
                if self.next_if(b'X') {
                    v |= SROA;
                }
                let k = self.spec_param_kind(v);
                self.add_child(param, k)
            }
            b'x' => {
                let k = self.spec_param_kind(SROA);
                self.add_child(param, k)
            }
            b'i' => {
                let k = self.spec_param_kind(BOX_TO_VALUE);
                self.add_child(param, k)
            }
            b's' => {
                let k = self.spec_param_kind(BOX_TO_STACK);
                self.add_child(param, k)
            }
            b'r' => {
                let k = self.spec_param_kind(IN_OUT_TO_OUT);
                self.add_child(param, k)
            }
            _ => None,
        }
    }

    pub(super) fn add_func_spec_param_number(&mut self, param: N, kind: u64) -> N {
        let param = param?;
        let k = self.spec_param_kind(kind)?;
        self.tree.add_child(param, k);
        let start = self.pos;
        while is_digit(self.peek_char()) {
            self.next_char();
        }
        if self.pos == start {
            return None;
        }
        let s = &self.text[start..self.pos];
        let p = self.create_bytes(Kind::FunctionSignatureSpecializationParamPayload, s);
        self.add_child(Some(param), p)
    }

    pub(super) fn demangle_spec_attributes(&mut self, spec_kind: Kind) -> N {
        let is_serialized = self.next_if(b'q');
        let async_removed = self.next_if(b'a');
        let representation_changed = self.next_if(b'r');
        // (A C `char`, signed.)
        let pass_id = i32::from(self.next_char() as i8) - i32::from(b'0');
        if !(0..MAX_SPECIALIZATION_PASS).contains(&pass_id) {
            return None;
        }
        let spec = self.create(spec_kind)?;
        if is_serialized {
            let n = self.create(Kind::IsSerialized)?;
            self.tree.add_child(spec, n);
        }
        if async_removed {
            let n = self.create(Kind::AsyncRemoved)?;
            self.tree.add_child(spec, n);
        }
        if representation_changed {
            let n = self.create(Kind::RepresentationChanged)?;
            self.tree.add_child(spec, n);
        }
        let n = self.create_index(Kind::SpecializationPassID, idx(pass_id))?;
        self.tree.add_child(spec, n);
        Some(spec)
    }
}
