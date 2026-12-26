// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Types as Swift's intermediate language (SIL) has them.

use super::super::*;

impl Printer<'_> {
    /// A lowered function type or box, or a part of one.
    pub(super) fn print_lowered_type(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::ImplDifferentiabilityKind => {
                self.s("@differentiable");
                match self.index(n) as u8 {
                    b'l' => self.s("(_linear)"),
                    b'f' => self.s("(_forward)"),
                    b'r' => self.s("(reverse)"),
                    _ => {}
                }
            }
            K::ImplCoroutineKind => {
                let t = self.text(n);
                if !t.is_empty() {
                    self.s("@");
                    self.s(t);
                }
            }
            K::ImplParameterResultDifferentiability
            | K::ImplParameterSending
            | K::ImplParameterIsolated
            | K::ImplParameterImplicitLeading => {
                let t = self.text(n);
                if !t.is_empty() {
                    self.s(t);
                    self.s(" ");
                }
            }
            K::ImplFunctionConvention => {
                self.s("@convention(");
                match self.nc(n) {
                    1 => {
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                    }
                    2 => {
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                        self.s(", mangledCType: \"");
                        self.pc(n, 1, depth);
                        self.s("\"");
                    }
                    _ => {}
                }
                self.s(")");
            }
            K::ImplFunctionConventionName => {}
            K::ImplErrorResult | K::ImplYield => {
                self.s(if kind == K::ImplErrorResult {
                    "@error "
                } else {
                    "@yields "
                });
                self.print_children(n, depth, Some(" "));
            }
            K::ImplParameter | K::ImplResult => {
                self.pc(n, 0, depth);
                self.s(" ");
                if self.nc(n) == 3 {
                    self.pc(n, 1, depth);
                }
                if self.nc(n) == 4 {
                    self.pc(n, 1, depth);
                    self.pc(n, 2, depth);
                }
                let l = self.last(n);
                self.print(l, depth + 1, false);
            }
            K::ImplFunctionType => self.print_impl_function_type(n, depth),
            K::ImplInvocationSubstitutions => {
                self.s("for <");
                let c = self.c(n, 0);
                self.print_children(c, depth, Some(", "));
                self.s(">");
            }
            K::ImplPatternSubstitutions => {
                self.s("@substituted ");
                self.pc(n, 0, depth);
                self.s(" for <");
                let c = self.c(n, 1);
                self.print_children(c, depth, Some(", "));
                self.s(">");
            }
            K::SILBoxTypeWithLayout => {
                let layout = self.c(n, 0);
                let mut generic_args = None;
                if self.nc(n) == 3 {
                    self.pc(n, 1, depth);
                    self.s(" ");
                    generic_args = Some(self.c(n, 2));
                }
                self.print(layout, depth + 1, false);
                if let Some(args) = generic_args {
                    self.s(" <");
                    self.print_children(args, depth, Some(", "));
                    self.s(">");
                }
            }
            K::SILBoxLayout => {
                self.s("{");
                for i in 0..self.nc(n) {
                    if i > 0 {
                        self.s(",");
                    }
                    self.s(" ");
                    self.pc(n, i, depth);
                }
                self.s(" }");
            }
            K::SILBoxImmutableField | K::SILBoxMutableField => {
                self.s(if kind == K::SILBoxImmutableField {
                    "let "
                } else {
                    "var "
                });
                self.pc(n, 0, depth);
            }
            _ => self.valid = false,
        }
    }
}
