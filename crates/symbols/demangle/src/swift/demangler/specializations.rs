// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Specializations of functions.

use super::*;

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
