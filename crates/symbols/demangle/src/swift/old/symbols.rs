// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! What a symbol is: metadata, a witness, a thunk, or an entity.

use super::*;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_global(&mut self, depth: u32) -> N {
        if self.too_deep(depth) || self.is_empty() {
            return None;
        }
        let d = depth + 1;
        if self.next_if(b'M') {
            let kind = if self.next_if(b'P') {
                Kind::GenericTypeMetadataPattern
            } else if self.next_if(b'a') {
                Kind::TypeMetadataAccessFunction
            } else if self.next_if(b'L') {
                Kind::TypeMetadataLazyCache
            } else if self.next_if(b'm') {
                Kind::Metaclass
            } else if self.next_if(b'n') {
                Kind::NominalTypeDescriptor
            } else if self.next_if(b'f') {
                Kind::FullTypeMetadata
            } else if self.next_if(b'p') {
                return self.with_child(Kind::ProtocolDescriptor, |s| s.demangle_protocol_name(d));
            } else {
                Kind::TypeMetadata
            };
            return self.with_child(kind, |s| s.demangle_type(d));
        }
        if self.next_if_str("PA") {
            let kind = if self.next_if(b'o') {
                Kind::PartialApplyObjCForwarder
            } else {
                Kind::PartialApplyForwarder
            };
            let forwarder = self.create(kind)?;
            if self.next_if_str("__T") {
                let g = self.demangle_global(d)?;
                self.add(forwarder, g);
            }
            return Some(forwarder);
        }
        if self.next_if(b't') {
            return self.with_child(Kind::TypeMangling, |s| s.demangle_type(d));
        }
        if self.next_if(b'w') {
            let w = self.demangle_value_witness_kind()?;
            let witness = self.create(Kind::ValueWitness)?;
            let i = self.create_index(Kind::Index, w)?;
            self.add(witness, i);
            let t = self.demangle_type(d)?;
            self.add(witness, t);
            return Some(witness);
        }
        if self.next_if(b'W') {
            return self.demangle_witness(d);
        }
        if self.next_if(b'T') {
            let reabstraction = if self.next_if(b'R') {
                Some(Kind::ReabstractionThunkHelper)
            } else if self.next_if(b'r') {
                Some(Kind::ReabstractionThunk)
            } else {
                None
            };
            if let Some(kind) = reabstraction {
                let thunk = self.create(kind)?;
                self.demangle_reabstract_signature(thunk, d)?;
                return Some(thunk);
            }
            if self.next_if(b'W') {
                let thunk = self.create(Kind::ProtocolWitness)?;
                let c = self.demangle_protocol_conformance(d)?;
                self.add(thunk, c);
                let e = self.demangle_entity(d)?;
                self.add(thunk, e);
                return Some(thunk);
            }
            return None;
        }
        self.demangle_entity(d)
    }

    /// `W`: a table of witnesses, or an accessor of one, or a field's offset.
    fn demangle_witness(&mut self, d: u32) -> N {
        if self.next_if(b'V') {
            return self.with_child(Kind::ValueWitnessTable, |s| s.demangle_type(d));
        }
        if self.next_if(b'v') {
            let field_offset = self.create(Kind::FieldOffset)?;
            let dir = self.demangle_directness()?;
            let dn = self.create_index(Kind::Directness, dir)?;
            self.add(field_offset, dn);
            let e = self.demangle_entity(d)?;
            self.add(field_offset, e);
            return Some(field_offset);
        }
        let simple = if self.next_if(b'P') {
            Some(Kind::ProtocolWitnessTable)
        } else if self.next_if(b'G') {
            Some(Kind::GenericProtocolWitnessTable)
        } else if self.next_if(b'I') {
            Some(Kind::GenericProtocolWitnessTableInstantiationFunction)
        } else if self.next_if(b'a') {
            Some(Kind::ProtocolWitnessTableAccessor)
        } else {
            None
        };
        if let Some(kind) = simple {
            return self.with_child(kind, |s| s.demangle_protocol_conformance(d));
        }
        let lazy = if self.next_if(b'l') {
            Some(Kind::LazyProtocolWitnessTableAccessor)
        } else if self.next_if(b'L') {
            Some(Kind::LazyProtocolWitnessTableCacheVariable)
        } else {
            None
        };
        if let Some(kind) = lazy {
            let accessor = self.create(kind)?;
            let t = self.demangle_type(d)?;
            self.add(accessor, t);
            let c = self.demangle_protocol_conformance(d)?;
            self.add(accessor, c);
            return Some(accessor);
        }
        if self.next_if(b't') {
            let accessor = self.create(Kind::AssociatedTypeMetadataAccessor)?;
            let c = self.demangle_protocol_conformance(d)?;
            self.add(accessor, c);
            let n = self.demangle_decl_name(d)?;
            self.add(accessor, n);
            return Some(accessor);
        }
        if self.next_if(b'T') {
            let accessor = self.create(Kind::AssociatedTypeWitnessTableAccessor)?;
            let c = self.demangle_protocol_conformance(d)?;
            self.add(accessor, c);
            let n = self.demangle_decl_name(d)?;
            self.add(accessor, n);
            let p = self.demangle_protocol_name(d)?;
            self.add(accessor, p);
            return Some(accessor);
        }
        None
    }

    fn demangle_value_witness_kind(&mut self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        let c0 = self.next();
        if self.is_empty() {
            return None;
        }
        let c1 = self.next();
        VALUE_WITNESSES
            .iter()
            .position(|(m, _)| **m == [c0, c1])
            .map(|i| i as u64)
    }
}
