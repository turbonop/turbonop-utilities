// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Witnesses, accessors, and the special types.

use super::*;

impl Demangler<'_, '_> {
    pub(super) fn demangle_witness(&mut self) -> N {
        let c = self.next_char();
        match c {
            b'C' => {
                let e = self.pop_if(is_entity);
                self.create_with_child(Kind::EnumCase, e)
            }
            b'V' => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_child(Kind::ValueWitnessTable, t)
            }
            b'v' => {
                let directness = match self.next_char() {
                    b'd' => 0,
                    b'i' => 1,
                    _ => return None,
                };
                let d = self.create_index(Kind::Directness, directness);
                let e = self.pop_if(is_entity);
                self.create_with_children(Kind::FieldOffset, &[d, e])
            }
            b'S' => {
                let p = self.pop_protocol();
                self.create_with_child(Kind::ProtocolSelfConformanceWitnessTable, p)
            }
            b'P' | b'p' | b'G' | b'I' | b'r' | b'a' => {
                let k = match c {
                    b'P' => Kind::ProtocolWitnessTable,
                    b'p' => Kind::ProtocolWitnessTablePattern,
                    b'G' => Kind::GenericProtocolWitnessTable,
                    b'I' => Kind::GenericProtocolWitnessTableInstantiationFunction,
                    b'r' => Kind::ResilientProtocolWitnessTable,
                    _ => Kind::ProtocolWitnessTableAccessor,
                };
                let conf = self.pop_protocol_conformance();
                self.create_with_child(k, conf)
            }
            b'l' | b'L' => {
                let conf = self.pop_protocol_conformance();
                let ty = self.pop_kind(Kind::Type);
                let k = if c == b'l' {
                    Kind::LazyProtocolWitnessTableAccessor
                } else {
                    Kind::LazyProtocolWitnessTableCacheVariable
                };
                self.create_with_children(k, &[ty, conf])
            }
            b't' => {
                let name = self.pop_if(is_decl_name);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::AssociatedTypeMetadataAccessor, &[conf, name])
            }
            b'T' => {
                let proto = self.pop_kind(Kind::Type);
                let conforming = self.pop_assoc_type_path();
                let conf = self.pop_protocol_conformance();
                self.create_with_children(
                    Kind::AssociatedTypeWitnessTableAccessor,
                    &[conf, conforming, proto],
                )
            }
            b'b' => {
                let proto = self.pop_kind(Kind::Type);
                let conf = self.pop_protocol_conformance();
                self.create_with_children(Kind::BaseWitnessTableAccessor, &[conf, proto])
            }
            b'O' => {
                let oc = self.next_char();
                let k = match oc {
                    b'B' => Kind::OutlinedInitializeWithTakeNoValueWitness,
                    b'C' => Kind::OutlinedInitializeWithCopyNoValueWitness,
                    b'D' => Kind::OutlinedAssignWithTakeNoValueWitness,
                    b'F' => Kind::OutlinedAssignWithCopyNoValueWitness,
                    b'H' => Kind::OutlinedDestroyNoValueWitness,
                    b'y' => Kind::OutlinedCopy,
                    b'e' => Kind::OutlinedConsume,
                    b'r' => Kind::OutlinedRetain,
                    b's' => Kind::OutlinedRelease,
                    b'b' => Kind::OutlinedInitializeWithTake,
                    b'c' => Kind::OutlinedInitializeWithCopy,
                    b'd' => Kind::OutlinedAssignWithTake,
                    b'f' => Kind::OutlinedAssignWithCopy,
                    b'h' => Kind::OutlinedDestroy,
                    b'g' => Kind::OutlinedEnumGetTag,
                    b'i' => Kind::OutlinedEnumTagStore,
                    b'j' => Kind::OutlinedEnumProjectDataForLoad,
                    _ => return None,
                };
                if matches!(oc, b'i' | b'j') {
                    let case_idx = self.demangle_index_as_node();
                    if let Some(sig) = self.pop_kind(Kind::DependentGenericSignature) {
                        let t = self.pop_kind(Kind::Type);
                        return self.create_with_children(k, &[t, Some(sig), case_idx]);
                    }
                    let t = self.pop_kind(Kind::Type);
                    return self.create_with_children(k, &[t, case_idx]);
                }
                if let Some(sig) = self.pop_kind(Kind::DependentGenericSignature) {
                    let t = self.pop_kind(Kind::Type);
                    return self.create_with_children(k, &[t, Some(sig)]);
                }
                let t = self.pop_kind(Kind::Type);
                self.create_with_child(k, t)
            }
            b'Z' | b'z' => {
                let decl_list = self.create(Kind::GlobalVariableOnceDeclList)?;
                let mut vars = Vec::new();
                while self.pop_kind(Kind::FirstElementMarker).is_some() {
                    let ident = self.pop_if(is_decl_name)?;
                    vars.push(ident);
                }
                for &v in vars.iter().rev() {
                    self.tree.add_child(decl_list, v);
                }
                let context = self.pop_context()?;
                let k = if c == b'Z' {
                    Kind::GlobalVariableOnceFunction
                } else {
                    Kind::GlobalVariableOnceToken
                };
                self.create_with_children(k, &[Some(context), Some(decl_list)])
            }
            b'J' => self.demangle_differentiability_witness(),
            _ => None,
        }
    }

    pub(super) fn wrap_popped_type(&mut self, kind: Kind) -> N {
        let t = self.pop_kind(Kind::Type);
        let n = self.create_with_child(kind, t);
        self.create_type(n)
    }

    pub(super) fn demangle_special_type(&mut self) -> N {
        let special = self.next_char();
        match special {
            b'E' => self.pop_function_type(Kind::NoEscapeFunctionType, false),
            b'A' => self.pop_function_type(Kind::EscapingAutoClosureType, false),
            b'f' => self.pop_function_type(Kind::ThinFunctionType, false),
            b'K' => self.pop_function_type(Kind::AutoClosureType, false),
            b'U' => self.pop_function_type(Kind::UncurriedFunctionType, false),
            b'L' => self.pop_function_type(Kind::EscapingObjCBlock, false),
            b'B' => self.pop_function_type(Kind::ObjCBlock, false),
            b'C' => self.pop_function_type(Kind::CFunctionPointer, false),
            b'O' => {
                if self.next_if(b'o') {
                    self.pop_function_type(Kind::CalledAtMostOnceFunctionType, false)
                } else {
                    self.pop_function_type(Kind::CalledOnceFunctionType, false)
                }
            }
            b'g' | b'G' => self.demangle_extended_existential_shape(special),
            b'j' => self.demangle_symbolic_extended_existential_type(),
            b'y' => {
                let yields = if self.pop_kind(Kind::EmptyList).is_some() {
                    let t = self.create(Kind::Tuple);
                    self.create_type(t)
                } else {
                    self.pop_kind(Kind::Type)
                };
                self.create_with_child(Kind::YieldTypes, yields)
            }
            b'z' => match self.next_char() {
                b'B' => self.pop_function_type(Kind::ObjCBlock, true),
                b'C' => self.pop_function_type(Kind::CFunctionPointer, true),
                _ => None,
            },
            b'o' => self.wrap_popped_type(Kind::Unowned),
            b'u' => self.wrap_popped_type(Kind::Unmanaged),
            b'w' => self.wrap_popped_type(Kind::Weak),
            b'b' => self.wrap_popped_type(Kind::SILBoxType),
            b'D' => self.wrap_popped_type(Kind::DynamicSelf),
            b'M' | b'm' => {
                let mtr = self.demangle_metatype_representation();
                let ty = self.pop_kind(Kind::Type);
                let k = if special == b'M' {
                    Kind::Metatype
                } else {
                    Kind::ExistentialMetatype
                };
                let n = self.create_with_children(k, &[mtr, ty]);
                self.create_type(n)
            }
            b'P' => {
                let reqs = self.demangle_constrained_existential_requirement_list();
                let base = self.pop_kind(Kind::Type);
                let n = self.create_with_children(Kind::ConstrainedExistential, &[base, reqs]);
                self.create_type(n)
            }
            b'p' => self.wrap_popped_type(Kind::ExistentialMetatype),
            b'c' => {
                let superclass = self.pop_kind(Kind::Type);
                let protocols = self.demangle_protocol_list();
                let n = self
                    .create_with_children(Kind::ProtocolListWithClass, &[protocols, superclass]);
                self.create_type(n)
            }
            b'l' => {
                let protocols = self.demangle_protocol_list();
                let n = self.create_with_child(Kind::ProtocolListWithAnyObject, protocols);
                self.create_type(n)
            }
            b'X' | b'x' => {
                let mut signature = None;
                let mut generic_args = None;
                if special == b'X' {
                    signature = Some(self.pop_kind(Kind::DependentGenericSignature)?);
                    generic_args = Some(self.pop_type_list()?);
                }
                let field_types = self.pop_type_list()?;
                let layout = self.create(Kind::SILBoxLayout)?;
                for i in 0..self.num_children(field_types) {
                    let mut field_type = self.child(field_types, i)?;
                    let mut is_mutable = false;
                    let c0 = self.child(field_type, 0)?;
                    if self.kind(c0) == Kind::InOut {
                        is_mutable = true;
                        let inner = self.child(c0, 0);
                        field_type = self.create_type(inner)?;
                    }
                    let field = self.create(if is_mutable {
                        Kind::SILBoxMutableField
                    } else {
                        Kind::SILBoxImmutableField
                    })?;
                    self.tree.add_child(field, field_type);
                    self.tree.add_child(layout, field);
                }
                let box_ty = self.create(Kind::SILBoxTypeWithLayout)?;
                self.tree.add_child(box_ty, layout);
                if let Some(sig) = signature {
                    self.tree.add_child(box_ty, sig);
                    self.add_child(Some(box_ty), generic_args);
                }
                self.create_type(Some(box_ty))
            }
            b'Y' => self.demangle_any_generic_type(Kind::OtherNominalType),
            b'Z' => {
                let types = self.pop_type_list();
                let name = self.pop_kind(Kind::Identifier);
                let parent = self.pop_context();
                let mut anon = self.create(Kind::AnonymousContext);
                anon = self.add_child(anon, name);
                anon = self.add_child(anon, parent);
                self.add_child(anon, types)
            }
            b'e' => {
                let n = self.create(Kind::ErrorType);
                self.create_type(n)
            }
            b'S' => match self.next_char() {
                b'q' => self.wrap_popped_type(Kind::SugaredOptional),
                b'a' => self.wrap_popped_type(Kind::SugaredArray),
                b'A' => {
                    let element = self.pop_kind(Kind::Type);
                    let count = self.pop_kind(Kind::Type);
                    let n = self.create_with_children(Kind::SugaredInlineArray, &[count, element]);
                    self.create_type(n)
                }
                b'D' => {
                    let value = self.pop_kind(Kind::Type);
                    let key = self.pop_kind(Kind::Type);
                    let n = self.create_with_children(Kind::SugaredDictionary, &[key, value]);
                    self.create_type(n)
                }
                b'p' => self.wrap_popped_type(Kind::SugaredParen),
                _ => None,
            },
            _ => None,
        }
    }

    pub(super) fn demangle_symbolic_extended_existential_type(&mut self) -> N {
        let retro = self.pop_retroactive_conformances();
        let args = self.create(Kind::TypeList)?;
        while let Some(ty) = self.pop_kind(Kind::Type) {
            self.tree.add_child(args, ty);
        }
        self.tree.reverse_children(args, 0);
        let shape = self.pop_node()?;
        if !matches!(
            self.kind(shape),
            Kind::UniqueExtendedExistentialTypeShapeSymbolicReference
                | Kind::NonUniqueExtendedExistentialTypeShapeSymbolicReference
        ) {
            return None;
        }
        let ty = if retro.is_none() {
            self.create_with_children(
                Kind::SymbolicExtendedExistentialType,
                &[Some(shape), Some(args)],
            )
        } else {
            self.create_with_children(
                Kind::SymbolicExtendedExistentialType,
                &[Some(shape), Some(args), retro],
            )
        };
        self.create_type(ty)
    }

    pub(super) fn demangle_extended_existential_shape(&mut self, kind: u8) -> N {
        let ty = self.pop_kind(Kind::Type);
        let mut gen_sig = None;
        if kind == b'G' {
            gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        }
        if gen_sig.is_some() {
            self.create_with_children(Kind::ExtendedExistentialTypeShape, &[gen_sig, ty])
        } else {
            self.create_with_child(Kind::ExtendedExistentialTypeShape, ty)
        }
    }

    pub(super) fn demangle_metatype_representation(&mut self) -> N {
        let s = match self.next_char() {
            b't' => "@thin",
            b'T' => "@thick",
            b'o' => "@objc_metatype",
            _ => return None,
        };
        self.create_text(Kind::MetatypeRepresentation, s)
    }

    pub(super) fn demangle_accessor(&mut self, child: N) -> N {
        let kind = match self.next_char() {
            b'm' => Kind::MaterializeForSet,
            b's' => Kind::Setter,
            b'g' => Kind::Getter,
            b'G' => Kind::GlobalGetter,
            b'w' => Kind::WillSet,
            b'W' => Kind::DidSet,
            b'r' => Kind::ReadAccessor,
            b'y' => Kind::YieldingBorrowAccessor,
            b'M' => Kind::ModifyAccessor,
            b'x' => Kind::YieldingMutateAccessor,
            b'i' => Kind::InitAccessor,
            b'b' => Kind::BorrowAccessor,
            b'z' => Kind::MutateAccessor,
            b'a' => match self.next_char() {
                b'O' => Kind::OwningMutableAddressor,
                b'o' => Kind::NativeOwningMutableAddressor,
                b'P' => Kind::NativePinningMutableAddressor,
                b'u' => Kind::UnsafeMutableAddressor,
                _ => return None,
            },
            b'l' => match self.next_char() {
                b'O' => Kind::OwningAddressor,
                b'o' => Kind::NativeOwningAddressor,
                b'p' => Kind::NativePinningAddressor,
                b'u' => Kind::UnsafeAddressor,
                _ => return None,
            },
            b'p' => return child,
            _ => return None,
        };
        self.create_with_child(kind, child)
    }
}
