// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! What differentiates functions: derivatives, their thunks, and witnesses.

use super::*;

impl Demangler<'_, '_> {
    /// `TJ`: derivatives, and thunks of them.
    pub(super) fn demangle_auto_diff(&mut self) -> N {
        match self.peek_char() {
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
        }
    }

    fn demangle_auto_diff_function_or_simple_thunk(&mut self, kind: Kind) -> N {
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

    fn demangle_auto_diff_function_kind(&mut self) -> N {
        let k = self.next_char();
        if !matches!(k, b'f' | b'r' | b'd' | b'p') {
            return None;
        }
        self.create_index(Kind::AutoDiffFunctionKind, u64::from(k))
    }

    fn demangle_auto_diff_subset_parameters_thunk(&mut self) -> N {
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

    fn demangle_auto_diff_self_reordering_reabstraction_thunk(&mut self) -> N {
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

    fn demangle_index_subset(&mut self) -> N {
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
}
