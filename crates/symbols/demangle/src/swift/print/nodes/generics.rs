// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Generic signatures: their parameters, requirements, and members.

use super::super::types::need_space_before_type;
use super::super::*;

impl Printer<'_> {
    /// A generic signature, a requirement, or a type that depends on one.
    pub(super) fn print_generic_node(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::DependentPseudogenericSignature | K::DependentGenericSignature => {
                self.print_generic_signature(n, depth);
            }
            K::DependentGenericConformanceRequirement => {
                self.pc(n, 0, depth);
                self.s(": ");
                self.pc(n, 1, depth);
            }
            K::DependentGenericInverseConformanceRequirement => {
                self.pc(n, 0, depth);
                self.s(": ~");
                let c = self.c(n, 1);
                match self.index(c) {
                    0 => self.s("Swift.Copyable"),
                    1 => self.s("Swift.Escapable"),
                    2 => self.s("Swift.Deinitable"),
                    i => {
                        self.s("Swift.<bit ");
                        self.num(i);
                        self.s(">");
                    }
                }
            }
            K::DependentGenericLayoutRequirement => {
                self.pc(n, 0, depth);
                self.s(": ");
                let layout = self.c(n, 1);
                let name = match self.text(layout).as_bytes().first() {
                    Some(b'U') => "_UnknownLayout",
                    Some(b'R') => "_RefCountedObject",
                    Some(b'N') => "_NativeRefCountedObject",
                    Some(b'C') => "AnyObject",
                    Some(b'D') => "_NativeClass",
                    Some(b'T' | b'E' | b'e') => "_Trivial",
                    Some(b'M' | b'm') => "_TrivialAtMost",
                    _ => "",
                };
                self.s(name);
                if self.nc(n) > 2 {
                    self.s("(");
                    self.pc(n, 2, depth);
                    if self.nc(n) > 3 {
                        self.s(", ");
                        self.pc(n, 3, depth);
                    }
                    self.s(")");
                }
            }
            K::DependentGenericSameTypeRequirement => {
                self.pc(n, 0, depth);
                self.s(" == ");
                self.pc(n, 1, depth);
            }
            K::DependentGenericSameShapeRequirement => {
                self.pc(n, 0, depth);
                self.s(".shape == ");
                self.pc(n, 1, depth);
                self.s(".shape");
            }
            K::DependentGenericParamType => {
                // (`unsigned`s in Swift.)
                let c1 = self.c(n, 1);
                let index = u64::from(self.index(c1) as u32);
                let c0 = self.c(n, 0);
                let d = u64::from(self.index(c0) as u32);
                generic_parameter_name(&mut self.out, d, index);
            }
            K::DependentGenericType => {
                self.pc(n, 0, depth);
                let dep_ty = self.c(n, 1);
                if need_space_before_type(self, dep_ty) {
                    self.s(" ");
                }
                self.print(dep_ty, depth + 1, false);
            }
            K::DependentMemberType => {
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
            }
            K::DependentAssociatedTypeRef => {
                if self.nc(n) > 1 {
                    self.pc(n, 1, depth);
                    self.s(".");
                }
                self.pc(n, 0, depth);
            }
            K::AssociatedTypeRef => {
                self.pc(n, 0, depth);
                self.s(".");
                let c = self.c(n, 1);
                let t = self.text(c);
                self.s(t);
            }
            _ => self.valid = false,
        }
    }
}
