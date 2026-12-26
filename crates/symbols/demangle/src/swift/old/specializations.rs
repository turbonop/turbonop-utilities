// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Specializations of functions.

use super::*;

// FunctionSigSpecializationParamKind.
const FSSP_CONSTANT_PROP_FUNCTION: u64 = 0;

const FSSP_CONSTANT_PROP_GLOBAL: u64 = 1;

const FSSP_CONSTANT_PROP_INTEGER: u64 = 2;

const FSSP_CONSTANT_PROP_FLOAT: u64 = 3;

const FSSP_CONSTANT_PROP_STRING: u64 = 4;

const FSSP_CLOSURE_PROP: u64 = 5;

const FSSP_BOX_TO_VALUE: u64 = 6;

const FSSP_BOX_TO_STACK: u64 = 7;

const FSSP_IN_OUT_TO_OUT: u64 = 8;

const FSSP_DEAD: u64 = 1 << 6;

const FSSP_OWNED_TO_GUARANTEED: u64 = 1 << 7;

const FSSP_SROA: u64 = 1 << 8;

const FSSP_GUARANTEED_TO_OWNED: u64 = 1 << 9;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_generic_specialization(&mut self, spec: NodeId, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        while !self.next_if(b'_') {
            let param = self.create(Kind::GenericSpecializationParam)?;
            let t = self.demangle_type(depth + 1)?;
            self.add(param, t);
            while !self.next_if(b'_') {
                let c = self.demangle_protocol_conformance(depth + 1)?;
                self.add(param, c);
            }
            self.add(spec, param);
        }
        Some(spec)
    }

    fn param_kind(&mut self, parent: NodeId, kind: u64) -> Option<()> {
        let k = self.create_index(Kind::FunctionSignatureSpecializationParamKind, kind)?;
        self.add(parent, k);
        Some(())
    }

    fn param_payload(&mut self, parent: NodeId, payload: &[u8]) -> Option<()> {
        let p = self.create_bytes(Kind::FunctionSignatureSpecializationParamPayload, payload)?;
        self.add(parent, p);
        Some(())
    }

    fn demangle_func_sig_specialization_constant_prop(
        &mut self,
        parent: NodeId,
        depth: u32,
    ) -> Option<()> {
        let named = if self.next_if_str("fr") {
            Some(FSSP_CONSTANT_PROP_FUNCTION)
        } else if self.next_if(b'g') {
            Some(FSSP_CONSTANT_PROP_GLOBAL)
        } else {
            None
        };
        if let Some(kind) = named {
            let name = self.demangle_identifier(depth + 1, None)?;
            if !self.next_if(b'_') {
                return None;
            }
            self.param_kind(parent, kind)?;
            let t = String::from(self.tree.text(name));
            let pl = self.create_text(Kind::Identifier, &t)?;
            self.add(parent, pl);
            return Some(());
        }
        let number = if self.next_if(b'i') {
            Some(FSSP_CONSTANT_PROP_INTEGER)
        } else if self.next_if_str("fl") {
            Some(FSSP_CONSTANT_PROP_FLOAT)
        } else {
            None
        };
        if let Some(kind) = number {
            let s = self.read_until(b'_')?;
            if !self.next_if(b'_') {
                return None;
            }
            self.param_kind(parent, kind)?;
            self.param_payload(parent, &s)?;
            return Some(());
        }
        if self.next_if(b's') {
            if !self.next_if(b'e') {
                return None;
            }
            let encoding = match self.peek() {
                b'0' => "u8",
                b'1' => "u16",
                _ => return None,
            };
            self.pos += 1;
            if !self.next_if(b'v') {
                return None;
            }
            let s = self.demangle_identifier(depth + 1, None)?;
            if !self.next_if(b'_') {
                return None;
            }
            self.param_kind(parent, FSSP_CONSTANT_PROP_STRING)?;
            self.param_payload(parent, encoding.as_bytes())?;
            let t = String::from(self.tree.text(s));
            let pl = self.create_text(Kind::Identifier, &t)?;
            self.add(parent, pl);
            return Some(());
        }
        None
    }

    fn demangle_func_sig_specialization_closure_prop(
        &mut self,
        parent: NodeId,
        depth: u32,
    ) -> Option<()> {
        let name = self.demangle_identifier(depth + 1, None)?;
        self.param_kind(parent, FSSP_CLOSURE_PROP)?;
        let t = String::from(self.tree.text(name));
        self.param_payload(parent, t.as_bytes())?;
        while self.peek() != b'_' {
            let Some(ty) = self.demangle_type(depth + 1) else {
                break;
            };
            self.add(parent, ty);
        }
        self.next_if(b'_').then_some(())
    }

    fn demangle_function_signature_specialization(&mut self, spec: NodeId, depth: u32) -> N {
        while !self.next_if(b'_') {
            let param = self.create(Kind::FunctionSignatureSpecializationParam)?;
            if self.next_if_str("n_") {
            } else if self.next_if_str("cp") {
                self.demangle_func_sig_specialization_constant_prop(param, depth + 1)?;
            } else if self.next_if_str("cl") {
                self.demangle_func_sig_specialization_closure_prop(param, depth + 1)?;
            } else if self.next_if_str("i_") {
                self.param_kind(param, FSSP_BOX_TO_VALUE)?;
            } else if self.next_if_str("k_") {
                self.param_kind(param, FSSP_BOX_TO_STACK)?;
            } else if self.next_if_str("r_") {
                self.param_kind(param, FSSP_IN_OUT_TO_OUT)?;
            } else {
                let mut value = 0;
                if self.next_if(b'd') {
                    value |= FSSP_DEAD;
                }
                if self.next_if(b'g') {
                    value |= FSSP_OWNED_TO_GUARANTEED;
                }
                if self.next_if(b'o') {
                    value |= FSSP_GUARANTEED_TO_OWNED;
                }
                if self.next_if(b's') {
                    value |= FSSP_SROA;
                }
                if !self.next_if(b'_') || value == 0 {
                    return None;
                }
                self.param_kind(param, value)?;
            }
            self.add(spec, param);
        }
        Some(spec)
    }

    /// The pass ID: Swift's `unsigned(Mangled.next() - 48)`.
    pub(super) fn pass_id(&mut self) -> N {
        let c = self.next();
        let id = u64::from((i32::from(c) - 48) as u32);
        self.create_index(Kind::SpecializationPassID, id)
    }

    pub(super) fn demangle_specialized_attribute(&mut self, depth: u32) -> N {
        let generic = if self.next_if(b'g') {
            Some(Kind::GenericSpecialization)
        } else if self.next_if(b'r') {
            Some(Kind::GenericSpecializationNotReAbstracted)
        } else {
            None
        };
        if let Some(kind) = generic {
            let spec = self.create(kind)?;
            if self.next_if(b'q') {
                let s = self.create(Kind::IsSerialized)?;
                self.add(spec, s);
            }
            let p = self.pass_id()?;
            self.add(spec, p);
            return self.demangle_generic_specialization(spec, depth + 1);
        }
        if self.next_if(b'f') {
            let spec = self.create(Kind::FunctionSignatureSpecialization)?;
            if self.next_if(b'q') {
                let s = self.create(Kind::IsSerialized)?;
                self.add(spec, s);
            }
            let p = self.pass_id()?;
            self.add(spec, p);
            return self.demangle_function_signature_specialization(spec, depth + 1);
        }
        None
    }
}
