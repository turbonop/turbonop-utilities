// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Thunks, and the other operators that begin with `T`.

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
            b'z' | b'Z' => self.demangle_completion_handler(c),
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
            b'R' | b'r' | b'y' => self.demangle_reabstraction_thunk(c),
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
            b'K' | b'k' => self.demangle_key_path_accessor(c),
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
            b'H' | b'h' => self.demangle_key_path_operator(c),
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
            b'J' => self.demangle_auto_diff(),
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

    /// `Tz`, `TZ`: the block that completes an Objective-C method called
    /// asynchronously.
    fn demangle_completion_handler(&mut self, c: u8) -> N {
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

    /// `TR`, `Tr`, `Ty`.
    fn demangle_reabstraction_thunk(&mut self, c: u8) -> N {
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

    /// `TK`, `Tk`: a getter, a setter, or a method of a key path.
    fn demangle_key_path_accessor(&mut self, c: u8) -> N {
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

    /// `TH`, `Th`: the equality or the hash of a key path's arguments.
    fn demangle_key_path_operator(&mut self, c: u8) -> N {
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
}
