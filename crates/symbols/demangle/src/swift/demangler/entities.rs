// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Entities: functions, variables, and macros; and generic signatures.

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum EntityArgs {
    None,
    TypeAndMaybePrivateName,
    TypeAndIndex,
    Index,
}

impl Demangler<'_, '_> {
    pub(super) fn demangle_function_entity(&mut self) -> N {
        use EntityArgs as A;
        let (args, kind) = match self.next_char() {
            b'D' => (A::None, Kind::Deallocator),
            b'd' => (A::None, Kind::Destructor),
            b'Z' => (A::None, Kind::IsolatedDeallocator),
            b'E' => (A::None, Kind::IVarDestroyer),
            b'e' => (A::None, Kind::IVarInitializer),
            b'i' => (A::None, Kind::Initializer),
            b'C' => (A::TypeAndMaybePrivateName, Kind::Allocator),
            b'c' => (A::TypeAndMaybePrivateName, Kind::Constructor),
            b'U' => (A::TypeAndIndex, Kind::ExplicitClosure),
            b'u' => (A::TypeAndIndex, Kind::ImplicitClosure),
            b'A' => (A::Index, Kind::DefaultArgumentInitializer),
            b'm' => return self.demangle_entity(Kind::Macro),
            b'M' => return self.demangle_macro_expansion(),
            b'p' => return self.demangle_entity(Kind::GenericTypeParamDecl),
            b'P' => (A::None, Kind::PropertyWrapperBackingInitializer),
            b'F' => (A::None, Kind::PropertyWrappedFieldInitAccessor),
            b'W' => (A::None, Kind::PropertyWrapperInitFromProjectedValue),
            _ => return None,
        };
        let (mut name_or_index, mut param_type, mut label_list) = (None, None, None);
        match args {
            A::None => {}
            A::TypeAndMaybePrivateName => {
                name_or_index = self.pop_kind(Kind::PrivateDeclName);
                param_type = self.pop_kind(Kind::Type);
                label_list = self.pop_function_param_labels(param_type);
            }
            A::TypeAndIndex => {
                name_or_index = self.demangle_index_as_node();
                param_type = self.pop_kind(Kind::Type);
            }
            A::Index => name_or_index = self.demangle_index_as_node(),
        }
        let ctx = self.pop_context();
        let mut entity = self.create_with_child(kind, ctx);
        match args {
            A::None => {}
            A::Index => entity = self.add_child(entity, name_or_index),
            A::TypeAndMaybePrivateName => {
                self.add_child(entity, label_list);
                entity = self.add_child(entity, param_type);
                self.add_child(entity, name_or_index);
            }
            A::TypeAndIndex => {
                entity = self.add_child(entity, name_or_index);
                entity = self.add_child(entity, param_type);
            }
        }
        entity
    }

    pub(super) fn demangle_entity(&mut self, kind: Kind) -> N {
        let ty = self.pop_kind(Kind::Type);
        let label_list = self.pop_function_param_labels(ty);
        let name = self.pop_if(is_decl_name);
        let context = self.pop_context();
        let result = if label_list.is_some() {
            self.create_with_children(kind, &[context, name, label_list, ty])
        } else {
            self.create_with_children(kind, &[context, name, ty])
        };
        self.set_parent_for_opaque_return_type_nodes(result, ty)
    }

    pub(super) fn demangle_variable(&mut self) -> N {
        let v = self.demangle_entity(Kind::Variable);
        self.demangle_accessor(v)
    }

    pub(super) fn demangle_subscript(&mut self) -> N {
        let private_name = self.pop_kind(Kind::PrivateDeclName);
        let ty = self.pop_kind(Kind::Type);
        let label_list = self.pop_function_param_labels(ty);
        let context = self.pop_context();
        ty?;
        let mut sub = self.create(Kind::Subscript);
        sub = self.add_child(sub, context);
        self.add_child(sub, label_list);
        sub = self.add_child(sub, ty);
        self.add_child(sub, private_name);
        sub = self.set_parent_for_opaque_return_type_nodes(sub, ty);
        self.demangle_accessor(sub)
    }

    pub(super) fn demangle_protocol_list(&mut self) -> N {
        let list = self.create(Kind::TypeList)?;
        let proto_list = self.create_with_child(Kind::ProtocolList, Some(list));
        if self.pop_kind(Kind::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(Kind::FirstElementMarker).is_some();
                let p = self.pop_protocol()?;
                self.tree.add_child(list, p);
                if first {
                    break;
                }
            }
            self.tree.reverse_children(list, 0);
        }
        proto_list
    }

    pub(super) fn demangle_protocol_list_type(&mut self) -> N {
        let l = self.demangle_protocol_list();
        self.create_type(l)
    }

    pub(super) fn demangle_constrained_existential_requirement_list(&mut self) -> N {
        let list = self.create(Kind::ConstrainedExistentialRequirementList)?;
        loop {
            let first = self.pop_kind(Kind::FirstElementMarker).is_some();
            let r = self.pop_if(is_requirement)?;
            self.tree.add_child(list, r);
            if first {
                break;
            }
        }
        self.tree.reverse_children(list, 0);
        Some(list)
    }

    pub(super) fn demangle_generic_signature(&mut self, has_param_counts: bool) -> N {
        let sig = self.create(Kind::DependentGenericSignature)?;
        if has_param_counts {
            while !self.next_if(b'l') {
                let mut count = 0;
                if !self.next_if(b'z') {
                    count = self.demangle_index().wrapping_add(1);
                }
                if count < 0 {
                    return None;
                }
                let c = self.create_index(Kind::DependentGenericParamCount, idx(count))?;
                self.tree.add_child(sig, c);
                if self.pos >= self.text.len() && self.peek_char() == 0 {
                    // (Swift loops on: each `nextIf` fails and each count is
                    // an index of -1000 + 1, which stops it above.)
                }
            }
        } else {
            let c = self.create_index(Kind::DependentGenericParamCount, 1)?;
            self.tree.add_child(sig, c);
        }
        let num_counts = self.num_children(sig);
        while let Some(r) = self.pop_if(is_requirement) {
            self.tree.add_child(sig, r);
        }
        self.tree.reverse_children(sig, num_counts);
        Some(sig)
    }
}

/// Swift's `ValueWitnessKind`s, in order, with their manglings.
pub(crate) const VALUE_WITNESSES: [(&[u8; 2], &str); 24] = [
    (b"al", "allocateBuffer"),
    (b"ca", "assignWithCopy"),
    (b"ta", "assignWithTake"),
    (b"de", "deallocateBuffer"),
    (b"xx", "destroy"),
    (b"XX", "destroyBuffer"),
    (b"Xx", "destroyArray"),
    (b"CP", "initializeBufferWithCopyOfBuffer"),
    (b"Cp", "initializeBufferWithCopy"),
    (b"cp", "initializeWithCopy"),
    (b"Tk", "initializeBufferWithTake"),
    (b"tk", "initializeWithTake"),
    (b"pr", "projectBuffer"),
    (b"TK", "initializeBufferWithTakeOfBuffer"),
    (b"Cc", "initializeArrayWithCopy"),
    (b"Tt", "initializeArrayWithTakeFrontToBack"),
    (b"tT", "initializeArrayWithTakeBackToFront"),
    (b"xs", "storeExtraInhabitant"),
    (b"xg", "getExtraInhabitantIndex"),
    (b"ug", "getEnumTag"),
    (b"up", "destructiveProjectEnumData"),
    (b"ui", "destructiveInjectEnumTag"),
    (b"et", "getEnumTagSinglePayload"),
    (b"st", "storeEnumTagSinglePayload"),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TypeKind {
    Generic,
    Assoc,
    CompoundAssoc,
    Substitution,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ConstraintKind {
    Protocol,
    BaseClass,
    SameType,
    SameShape,
    Layout,
    PackMarker,
    Inverse,
    ValueMarker,
}

pub(super) fn is_macro_expansion_node_kind(k: Kind) -> bool {
    matches!(
        k,
        Kind::AccessorAttachedMacroExpansion
            | Kind::MemberAttributeAttachedMacroExpansion
            | Kind::FreestandingMacroExpansion
            | Kind::MemberAttachedMacroExpansion
            | Kind::PeerAttachedMacroExpansion
            | Kind::ConformanceAttachedMacroExpansion
            | Kind::ExtensionAttachedMacroExpansion
            | Kind::MacroExpansionLoc
    )
}

impl Demangler<'_, '_> {
    pub(super) fn demangle_generic_requirement(&mut self) -> N {
        use ConstraintKind as C;
        use TypeKind as T;
        let mut inverse_kind = None;
        let (ck, tk) = match self.next_char() {
            b'V' => (C::ValueMarker, T::Generic),
            b'v' => (C::PackMarker, T::Generic),
            b'c' => (C::BaseClass, T::Assoc),
            b'C' => (C::BaseClass, T::CompoundAssoc),
            b'b' => (C::BaseClass, T::Generic),
            b'B' => (C::BaseClass, T::Substitution),
            b't' => (C::SameType, T::Assoc),
            b'T' => (C::SameType, T::CompoundAssoc),
            b's' => (C::SameType, T::Generic),
            b'S' => (C::SameType, T::Substitution),
            b'm' => (C::Layout, T::Assoc),
            b'M' => (C::Layout, T::CompoundAssoc),
            b'l' => (C::Layout, T::Generic),
            b'L' => (C::Layout, T::Substitution),
            b'p' => (C::Protocol, T::Assoc),
            b'P' => (C::Protocol, T::CompoundAssoc),
            b'Q' => (C::Protocol, T::Substitution),
            b'h' => (C::SameShape, T::Generic),
            c @ (b'i' | b'I' | b'j' | b'J') => {
                inverse_kind = Some(self.demangle_index_as_node()?);
                let t = match c {
                    b'i' => T::Generic,
                    b'I' => T::Substitution,
                    b'j' => T::Assoc,
                    _ => T::CompoundAssoc,
                };
                (C::Inverse, t)
            }
            _ => {
                self.push_back();
                (C::Protocol, T::Generic)
            }
        };
        let constr_ty = match tk {
            T::Generic => {
                let p = self.demangle_generic_param_index();
                self.create_type(p)
            }
            T::Assoc => {
                let p = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_simple(p);
                self.add_substitution(t);
                t
            }
            T::CompoundAssoc => {
                let p = self.demangle_generic_param_index();
                let t = self.demangle_associated_type_compound(p);
                self.add_substitution(t);
                t
            }
            T::Substitution => self.pop_kind(Kind::Type),
        };
        match ck {
            C::ValueMarker => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_children(Kind::DependentGenericParamValueMarker, &[constr_ty, t])
            }
            C::PackMarker => {
                self.create_with_child(Kind::DependentGenericParamPackMarker, constr_ty)
            }
            C::Protocol => {
                let p = self.pop_protocol();
                self.create_with_children(
                    Kind::DependentGenericConformanceRequirement,
                    &[constr_ty, p],
                )
            }
            C::Inverse => self.create_with_children(
                Kind::DependentGenericInverseConformanceRequirement,
                &[constr_ty, inverse_kind],
            ),
            C::BaseClass => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_children(
                    Kind::DependentGenericConformanceRequirement,
                    &[constr_ty, t],
                )
            }
            C::SameType => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_children(
                    Kind::DependentGenericSameTypeRequirement,
                    &[constr_ty, t],
                )
            }
            C::SameShape => {
                let t = self.pop_kind(Kind::Type);
                self.create_with_children(
                    Kind::DependentGenericSameShapeRequirement,
                    &[constr_ty, t],
                )
            }
            C::Layout => {
                let c = self.next_char();
                let mut size = None;
                let mut alignment = None;
                let name: &str = match c {
                    b'U' => "U",
                    b'R' => "R",
                    b'N' => "N",
                    b'C' => "C",
                    b'D' => "D",
                    b'T' => "T",
                    b'B' => "B",
                    b'E' | b'M' => {
                        size = Some(self.demangle_index_as_node()?);
                        alignment = self.demangle_index_as_node();
                        if c == b'E' { "E" } else { "M" }
                    }
                    b'e' | b'm' | b'S' => {
                        size = Some(self.demangle_index_as_node()?);
                        match c {
                            b'e' => "e",
                            b'm' => "m",
                            _ => "S",
                        }
                    }
                    _ => return None,
                };
                let name_node = self.create_text(Kind::Identifier, name);
                let req = self.create_with_children(
                    Kind::DependentGenericLayoutRequirement,
                    &[constr_ty, name_node],
                );
                self.add_child(req, size);
                self.add_child(req, alignment);
                req
            }
        }
    }

    pub(super) fn demangle_generic_type(&mut self) -> N {
        let gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        let ty = self.pop_kind(Kind::Type);
        let n = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
        self.create_type(n)
    }

    pub(super) fn demangle_value_witness(&mut self) -> N {
        let code = [self.next_char(), self.next_char()];
        let kind = VALUE_WITNESSES.iter().position(|(m, _)| **m == code)?;
        let vw = self.create(Kind::ValueWitness);
        let i = self.create_index(Kind::Index, kind as u64);
        self.add_child(vw, i);
        let t = self.pop_kind(Kind::Type);
        self.add_child(vw, t)
    }

    pub(super) fn demangle_macro_expansion(&mut self) -> N {
        let (kind, is_attached, is_freestanding) = match self.next_char() {
            b'a' => (Kind::AccessorAttachedMacroExpansion, true, false),
            b'r' => (Kind::MemberAttributeAttachedMacroExpansion, true, false),
            b'm' => (Kind::MemberAttachedMacroExpansion, true, false),
            b'p' => (Kind::PeerAttachedMacroExpansion, true, false),
            b'c' => (Kind::ConformanceAttachedMacroExpansion, true, false),
            b'e' => (Kind::ExtensionAttachedMacroExpansion, true, false),
            b'q' => (Kind::PreambleAttachedMacroExpansion, true, false),
            b'b' => (Kind::BodyAttachedMacroExpansion, true, false),
            b'f' => (Kind::FreestandingMacroExpansion, false, true),
            b'u' => (Kind::MacroExpansionUniqueName, false, false),
            b'X' => {
                let line = self.demangle_index();
                let col = self.demangle_index();
                let line_node = self.create_index(Kind::Index, idx(line));
                let col_node = self.create_index(Kind::Index, idx(col));
                let buffer = self.pop_kind(Kind::Identifier);
                let module = self.pop_kind(Kind::Identifier);
                return self.create_with_children(
                    Kind::MacroExpansionLoc,
                    &[module, buffer, line_node, col_node],
                );
            }
            _ => return None,
        };
        let macro_name = self.pop_kind(Kind::Identifier);
        let mut private_discriminator = None;
        if is_freestanding {
            private_discriminator = self.pop_kind(Kind::PrivateDeclName);
        }
        let mut attached_name = None;
        if is_attached {
            attached_name = self.pop_if(is_decl_name);
        }
        let mut context = self.pop_if(is_macro_expansion_node_kind);
        if context.is_none() {
            context = self.pop_context();
        }
        let discriminator = self.demangle_index_as_node();
        let result = if is_attached && attached_name.is_some() {
            self.create_with_children(kind, &[context, attached_name, macro_name, discriminator])
        } else {
            self.create_with_children(kind, &[context, macro_name, discriminator])
        }?;
        self.add_child(Some(result), private_discriminator);
        Some(result)
    }

    pub(super) fn demangle_integer_type(&mut self) -> N {
        let integer = if self.peek_char() == b'n' {
            self.next_char();
            let i = self.demangle_index();
            self.create_index(Kind::NegativeInteger, idx(i.wrapping_neg()))
        } else {
            let i = self.demangle_index();
            self.create_index(Kind::Integer, idx(i))
        };
        self.create_type(integer)
    }
}
