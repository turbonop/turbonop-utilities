// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Types as SIL has them: how functions take and give their values, and
//! metatypes.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_impl_param_convention(&mut self, conv_kind: Kind) -> N {
        let attr = match self.next_char() {
            b'i' => "@in",
            b'c' => "@in_constant",
            b'l' => "@inout",
            b'b' => "@inout_aliasable",
            b'n' => "@in_guaranteed",
            b'X' => "@in_cxx",
            b'x' => "@owned",
            b'g' => "@guaranteed",
            b'e' => "@deallocating",
            b'y' => "@unowned",
            b'v' => "@pack_owned",
            b'p' => "@pack_guaranteed",
            b'm' => "@pack_inout",
            _ => {
                self.push_back();
                return None;
            }
        };
        let c = self.create_text(Kind::ImplConvention, attr);
        self.create_with_child(conv_kind, c)
    }

    pub(super) fn demangle_impl_result_convention(&mut self, conv_kind: Kind) -> N {
        let attr = match self.next_char() {
            b'r' => "@out",
            b'o' => "@owned",
            b'd' => "@unowned",
            b'u' => "@unowned_inner_pointer",
            b'a' => "@autoreleased",
            b'k' => "@pack_out",
            b'l' => "@guaranteed_address",
            b'g' => "@guaranteed",
            b'm' => "@inout",
            _ => {
                self.push_back();
                return None;
            }
        };
        let c = self.create_text(Kind::ImplConvention, attr);
        self.create_with_child(conv_kind, c)
    }

    pub(super) fn demangle_impl_parameter_sending(&mut self) -> N {
        if !self.next_if(b'T') {
            return None;
        }
        self.create_text(Kind::ImplParameterSending, "sending")
    }

    pub(super) fn demangle_impl_parameter_isolated(&mut self) -> N {
        if !self.next_if(b'I') {
            return None;
        }
        self.create_text(Kind::ImplParameterIsolated, "isolated")
    }

    pub(super) fn demangle_impl_parameter_implicit_leading(&mut self) -> N {
        if !self.next_if(b'L') {
            return None;
        }
        self.create_text(
            Kind::ImplParameterImplicitLeading,
            "sil_implicit_leading_param",
        )
    }

    pub(super) fn demangle_impl_parameter_result_differentiability(&mut self) -> N {
        let attr = if self.next_if(b'w') {
            "@noDerivative"
        } else {
            ""
        };
        self.create_text(Kind::ImplParameterResultDifferentiability, attr)
    }

    pub(super) fn demangle_clang_type(&mut self) -> N {
        let num_chars = self.demangle_natural();
        if num_chars <= 0 || num_chars as usize > self.remaining() {
            return None;
        }
        let n = num_chars as usize;
        let s = &self.text[self.pos..self.pos + n];
        self.pos += n;
        self.create_bytes(Kind::ClangType, s)
    }

    pub(super) fn demangle_impl_function_type(&mut self) -> N {
        let mut ty = self.create(Kind::ImplFunctionType);
        if self.next_if(b's') {
            let mut subs = Vec::new();
            let retro = self.demangle_bound_generics(&mut subs)?;
            let sig = self.pop_kind(Kind::DependentGenericSignature)?;
            let node = self.create(Kind::ImplPatternSubstitutions)?;
            self.tree.add_child(node, sig);
            // (Swift asserts there is one list; it adds the first.)
            let &first = subs.first()?;
            self.tree.add_child(node, first);
            self.add_child(Some(node), retro);
            self.add_child(ty, Some(node));
        }
        if self.next_if(b'I') {
            let mut subs = Vec::new();
            let retro = self.demangle_bound_generics(&mut subs)?;
            let node = self.create(Kind::ImplInvocationSubstitutions)?;
            if subs.len() != 1 {
                return None;
            }
            self.tree.add_child(node, subs[0]);
            self.add_child(Some(node), retro);
            self.add_child(ty, Some(node));
        }
        let mut gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        if gen_sig.is_some() && self.next_if(b'P') {
            gen_sig = self.change_kind(gen_sig, Kind::DependentPseudogenericSignature);
        }
        if self.next_if(b'e') {
            let n = self.create(Kind::ImplEscaping);
            self.add_child(ty, n);
        }
        if self.next_if(b'A') {
            let n = self.create(Kind::ImplErasedIsolation);
            self.add_child(ty, n);
        }
        if self.next_if(b'N') {
            let n = self.create(Kind::ImplNonisolatedNonsendingIsolation);
            self.add_child(ty, n);
        }
        if self.next_if(b'O') {
            let n = if self.next_if(b'o') {
                self.create(Kind::ImplCalledAtMostOnceFunction)
            } else {
                self.create(Kind::ImplCalledOnceFunction)
            };
            self.add_child(ty, n);
        }
        if matches!(self.peek_char(), b'd' | b'l' | b'f' | b'r') {
            let c = self.next_char();
            let n = self.create_index(Kind::ImplDifferentiabilityKind, u64::from(c));
            self.add_child(ty, n);
        }
        let c_attr = match self.next_char() {
            b'y' => "@callee_unowned",
            b'g' => "@callee_guaranteed",
            b'x' => "@callee_owned",
            b't' => "@convention(thin)",
            _ => return None,
        };
        let n = self.create_text(Kind::ImplConvention, c_attr);
        self.add_child(ty, n);
        let convention = self.demangle_impl_function_convention();
        self.add_child(ty, convention);
        let coro = if self.next_if(b'A') {
            Some("yield_once")
        } else if self.next_if(b'I') {
            Some("yield_once_2")
        } else if self.next_if(b'G') {
            Some("yield_many")
        } else {
            None
        };
        if let Some(c) = coro {
            let n = self.create_text(Kind::ImplCoroutineKind, c);
            self.add_child(ty, n);
        }
        if self.next_if(b'h') {
            let n = self.create_text(Kind::ImplFunctionAttribute, "@Sendable");
            self.add_child(ty, n);
        }
        if self.next_if(b'H') {
            let n = self.create_text(Kind::ImplFunctionAttribute, "@async");
            self.add_child(ty, n);
        }
        if self.next_if(b'T') {
            let n = self.create(Kind::ImplSendingResult);
            self.add_child(ty, n);
        }
        self.add_child(ty, gen_sig);
        let mut num_types_to_add = 0usize;
        while let Some(param) = self.demangle_impl_param_convention(Kind::ImplParameter) {
            ty = self.add_child(ty, Some(param));
            let mut param = Some(param);
            if let Some(d) = self.demangle_impl_parameter_result_differentiability() {
                param = self.add_child(param, Some(d));
            }
            if let Some(s) = self.demangle_impl_parameter_sending() {
                param = self.add_child(param, Some(s));
            }
            if let Some(s) = self.demangle_impl_parameter_isolated() {
                param = self.add_child(param, Some(s));
            }
            if let Some(s) = self.demangle_impl_parameter_implicit_leading() {
                self.add_child(param, Some(s));
            }
            num_types_to_add += 1;
        }
        while let Some(result) = self.demangle_impl_result_convention(Kind::ImplResult) {
            ty = self.add_child(ty, Some(result));
            if let Some(d) = self.demangle_impl_parameter_result_differentiability() {
                self.add_child(Some(result), Some(d));
            }
            num_types_to_add += 1;
        }
        while self.next_if(b'Y') {
            let y = self.demangle_impl_param_convention(Kind::ImplYield)?;
            ty = self.add_child(ty, Some(y));
            num_types_to_add += 1;
        }
        if self.next_if(b'z') {
            let e = self.demangle_impl_result_convention(Kind::ImplErrorResult)?;
            ty = self.add_child(ty, Some(e));
            num_types_to_add += 1;
        }
        if !self.next_if(b'_') {
            return None;
        }
        let t = ty?;
        for idx in 0..num_types_to_add {
            let conv_ty = self.pop_kind(Kind::Type)?;
            let n = self.num_children(t);
            let c = self.child(t, n.checked_sub(idx + 1)?)?;
            self.tree.add_child(c, conv_ty);
        }
        self.create_type(Some(t))
    }

    /// The convention of a lowered function's calls, if it isn't Swift's own.
    fn demangle_impl_function_convention(&mut self) -> N {
        let mut f_conv = None;
        let mut has_clang_type = false;
        match self.next_char() {
            b'B' => f_conv = Some("block"),
            b'C' => f_conv = Some("c"),
            b'z' => match self.next_char() {
                b'B' => {
                    has_clang_type = true;
                    f_conv = Some("block");
                }
                b'C' => {
                    has_clang_type = true;
                    f_conv = Some("c");
                }
                _ => {
                    self.push_back();
                    self.push_back();
                }
            },
            b'M' => f_conv = Some("method"),
            b'O' => f_conv = Some("objc_method"),
            b'K' => f_conv = Some("closure"),
            b'W' => f_conv = Some("witness_method"),
            b'V' => f_conv = Some("com_method"),
            _ => self.push_back(),
        }
        let attr = self.create(Kind::ImplFunctionConvention);
        let name = self.create_text(Kind::ImplFunctionConventionName, f_conv?);
        self.add_child(attr, name);
        if has_clang_type {
            let ct = self.demangle_clang_type();
            self.add_child(attr, ct);
        }
        attr
    }

    pub(super) fn demangle_metatype(&mut self) -> N {
        let popped = |d: &mut Self, k| d.create_with_popped_type(k);
        match self.next_char() {
            b'a' => popped(self, Kind::TypeMetadataAccessFunction),
            b'A' => {
                let c = self.pop_protocol_conformance();
                self.create_with_child(Kind::ReflectionMetadataAssocTypeDescriptor, c)
            }
            b'b' => popped(
                self,
                Kind::CanonicalSpecializedGenericTypeMetadataAccessFunction,
            ),
            b'B' => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_child(Kind::ReflectionMetadataBuiltinDescriptor, t)
            }
            b'c' => {
                let c = self.pop_protocol_conformance();
                self.create_with_child(Kind::ProtocolConformanceDescriptor, c)
            }
            b'C' => {
                let ty = self.pop_kind(Kind::Type)?;
                let c = self.child(ty, 0)?;
                if !is_any_generic(self.kind(c)) {
                    return None;
                }
                self.create_with_child(Kind::ReflectionMetadataSuperclassDescriptor, Some(c))
            }
            b'D' => popped(self, Kind::TypeMetadataDemanglingCache),
            b'f' => popped(self, Kind::FullTypeMetadata),
            b'F' => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_child(Kind::ReflectionMetadataFieldDescriptor, t)
            }
            b'g' => {
                let n = self.pop_node();
                self.create_with_child(Kind::OpaqueTypeDescriptorAccessor, n)
            }
            b'h' => {
                let n = self.pop_node();
                self.create_with_child(Kind::OpaqueTypeDescriptorAccessorImpl, n)
            }
            b'i' => popped(self, Kind::TypeMetadataInstantiationFunction),
            b'I' => popped(self, Kind::TypeMetadataInstantiationCache),
            b'j' => {
                let n = self.pop_node();
                self.create_with_child(Kind::OpaqueTypeDescriptorAccessorKey, n)
            }
            b'J' => {
                let n = self.pop_node();
                self.create_with_child(Kind::NoncanonicalSpecializedGenericTypeMetadataCache, n)
            }
            b'k' => {
                let n = self.pop_node();
                self.create_with_child(Kind::OpaqueTypeDescriptorAccessorVar, n)
            }
            b'K' => {
                let n = self.pop_node();
                self.create_with_child(Kind::MetadataInstantiationCache, n)
            }
            b'l' => popped(self, Kind::TypeMetadataSingletonInitializationCache),
            b'L' => popped(self, Kind::TypeMetadataLazyCache),
            b'm' => popped(self, Kind::Metaclass),
            b'M' => popped(self, Kind::CanonicalSpecializedGenericMetaclass),
            b'n' => popped(self, Kind::NominalTypeDescriptor),
            b'N' => popped(self, Kind::NoncanonicalSpecializedGenericTypeMetadata),
            b'o' => popped(self, Kind::ClassMetadataBaseOffset),
            b'p' => {
                let p = self.pop_protocol();
                self.create_with_child(Kind::ProtocolDescriptor, p)
            }
            b'P' => popped(self, Kind::GenericTypeMetadataPattern),
            b'q' => {
                let n = self.pop_node();
                self.create_with_child(Kind::Uniquable, n)
            }
            b'Q' => {
                let n = self.pop_node();
                self.create_with_child(Kind::OpaqueTypeDescriptor, n)
            }
            b'r' => popped(self, Kind::TypeMetadataCompletionFunction),
            b's' => popped(self, Kind::ObjCResilientClassStub),
            b'S' => {
                let p = self.pop_protocol();
                self.create_with_child(Kind::ProtocolSelfConformanceDescriptor, p)
            }
            b't' => popped(self, Kind::FullObjCResilientClassStub),
            b'u' => popped(self, Kind::MethodLookupFunction),
            b'U' => popped(self, Kind::ObjCMetadataUpdateFunction),
            b'V' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::PropertyDescriptor, e)
            }
            b'X' => self.demangle_private_context_descriptor(),
            b'z' => popped(
                self,
                Kind::CanonicalPrespecializedGenericTypeCachingOnceToken,
            ),
            _ => None,
        }
    }

    pub(super) fn demangle_private_context_descriptor(&mut self) -> N {
        match self.next_char() {
            b'E' => {
                let ext = self.pop_context()?;
                self.create_with_child(Kind::ExtensionDescriptor, Some(ext))
            }
            b'M' => {
                let m = self.pop_module()?;
                self.create_with_child(Kind::ModuleDescriptor, Some(m))
            }
            b'Y' => {
                let discriminator = self.pop_node()?;
                let context = self.pop_context()?;
                let node = self.create(Kind::AnonymousDescriptor)?;
                self.tree.add_child(node, context);
                self.tree.add_child(node, discriminator);
                Some(node)
            }
            b'X' => {
                let context = self.pop_context()?;
                self.create_with_child(Kind::AnonymousDescriptor, Some(context))
            }
            b'A' => {
                let path = self.pop_assoc_type_path()?;
                let base = self.pop_kind(Kind::Type)?;
                self.create_with_children(
                    Kind::AssociatedTypeGenericParamRef,
                    &[Some(base), Some(path)],
                )
            }
            _ => None,
        }
    }
}
