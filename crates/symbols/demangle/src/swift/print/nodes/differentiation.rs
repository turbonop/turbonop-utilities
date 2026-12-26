// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Automatic differentiation: derivatives, their thunks, and witnesses.

use super::super::*;

impl Printer<'_> {
    /// A derivative, a thunk of one, or the parameters it's by.
    pub(super) fn print_derivative(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::AutoDiffFunction | K::AutoDiffDerivativeVTableThunk => {
                let num = self.nc(n);
                let mut prefix_end = 0;
                while prefix_end != num {
                    let c = self.c(n, prefix_end);
                    if self.k(c) == K::AutoDiffFunctionKind {
                        break;
                    }
                    prefix_end += 1;
                }
                let func_kind = self.c(n, prefix_end);
                let param_indices = self.c(n, prefix_end + 1);
                let result_indices = self.c(n, prefix_end + 2);
                if kind == K::AutoDiffDerivativeVTableThunk {
                    self.s("vtable thunk for ");
                }
                self.print(func_kind, depth + 1, false);
                self.s(" of ");
                let mut optional_gen_sig = None;
                for i in 0..prefix_end {
                    let c = self.c(n, i);
                    if i == prefix_end - 1 && self.k(c) == K::DependentGenericSignature {
                        optional_gen_sig = Some(c);
                        break;
                    }
                    self.print(c, depth + 1, false);
                }
                if self.options.shorten_thunk {
                    return;
                }
                self.s(" with respect to parameters ");
                self.print(param_indices, depth + 1, false);
                self.s(" and results ");
                self.print(result_indices, depth + 1, false);
                if let Some(g) = optional_gen_sig
                    && self.options.display_where_clauses
                {
                    self.s(" with ");
                    self.print(g, depth + 1, false);
                }
            }
            K::AutoDiffSelfReorderingReabstractionThunk => {
                self.s("autodiff self-reordering reabstraction thunk ");
                let from = self.c(n, 0);
                let to = self.c(n, 1);
                if self.options.shorten_thunk {
                    self.s("for ");
                    self.print(from, depth + 1, false);
                    return;
                }
                let mut i = 2;
                let c = self.c(n, i);
                let gen_sig = if self.k(c) == K::DependentGenericSignature {
                    i += 1;
                    Some(c)
                } else {
                    None
                };
                self.s("for ");
                self.pc(n, i, depth);
                if let Some(g) = gen_sig {
                    self.print(g, depth + 1, false);
                    self.s(" ");
                }
                self.s(" from ");
                self.print(from, depth + 1, false);
                self.s(" to ");
                self.print(to, depth + 1, false);
            }
            K::AutoDiffSubsetParametersThunk => {
                let num = self.nc(n);
                if num < 5 {
                    self.valid = false;
                    return;
                }
                self.s("autodiff subset parameters thunk for ");
                let to_param_indices = self.c(n, num - 1);
                let result_indices = self.c(n, num - 2);
                let param_indices = self.c(n, num - 3);
                let kind_node = self.c(n, num - 4);
                let current = num - 5;
                self.print(kind_node, depth + 1, false);
                self.s(" from ");
                if current == 0 {
                    self.pc(n, 0, depth);
                } else {
                    for i in 0..current {
                        self.pc(n, i, depth);
                    }
                }
                if self.options.shorten_thunk {
                    return;
                }
                self.s(" with respect to parameters ");
                self.print(param_indices, depth + 1, false);
                self.s(" and results ");
                self.print(result_indices, depth + 1, false);
                self.s(" to parameters ");
                self.print(to_param_indices, depth + 1, false);
                if current > 0 {
                    self.s(" of type ");
                    self.pc(n, current, depth);
                }
            }
            K::AutoDiffFunctionKind => match self.index(n) as u8 {
                b'f' => self.s("forward-mode derivative"),
                b'r' => self.s("reverse-mode derivative"),
                b'd' => self.s("differential"),
                b'p' => self.s("pullback"),
                _ => {}
            },
            K::IndexSubset => {
                self.s("{");
                let t = self.text(n);
                let mut any = false;
                for (i, c) in t.bytes().enumerate() {
                    if c != b'S' {
                        continue;
                    }
                    if any {
                        self.s(", ");
                    }
                    self.num(i as u64);
                    any = true;
                }
                self.s("}");
            }
            _ => self.valid = false,
        }
    }

    /// The witness that a function is differentiable.
    pub(super) fn print_differentiability_witness(&mut self, n: NodeId, depth: u32) {
        use Kind as K;
        let num = self.nc(n);
        let last = self.last(n);
        let back = if self.k(last) == K::DependentGenericSignature {
            4
        } else {
            3
        };
        let Some(kind_index) = num.checked_sub(back) else {
            self.valid = false;
            return;
        };
        let kn = self.c(n, kind_index);
        match self.index(kn) as u8 {
            b'f' => self.s("forward-mode"),
            b'r' => self.s("reverse-mode"),
            b'd' => self.s("normal"),
            b'l' => self.s("linear"),
            _ => {}
        }
        self.s(" differentiability witness for ");
        let mut idx = 0;
        while idx < num {
            let c = self.c(n, idx);
            if self.k(c) == K::Index {
                break;
            }
            self.print(c, depth + 1, false);
            idx += 1;
        }
        idx += 1;
        self.s(" with respect to parameters ");
        self.pc(n, idx, depth);
        self.s(" and results ");
        self.pc(n, idx + 1, depth);
        idx += 2;
        if idx < num {
            self.s(" with ");
            self.pc(n, idx, depth);
        }
    }
}
