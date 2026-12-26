// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! What the compiler makes for storage and for metadata.

use super::super::*;

impl Printer<'_> {
    /// An outlined operation or object, an offset of a field, or the one-time
    /// initialization of a global variable.
    pub(super) fn print_storage_helper(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::OutlinedBridgedMethod => {
                self.s("outlined bridged method (");
                let t = self.text(n);
                self.s(t);
                self.s(") of ");
            }
            K::OutlinedCopy | K::OutlinedConsume => {
                self.s(if kind == K::OutlinedCopy {
                    "outlined copy of "
                } else {
                    "outlined consume of "
                });
                self.pc(n, 0, depth);
                if self.nc(n) > 1 {
                    self.pc(n, 1, depth);
                }
            }
            K::OutlinedVariable | K::OutlinedReadOnlyObject => {
                self.s(if kind == K::OutlinedVariable {
                    "outlined variable #"
                } else {
                    "outlined read-only object #"
                });
                let i = self.index(n);
                self.num(i);
                self.s(" of ");
            }
            K::Directness => match self.index(n) {
                0 => self.s("direct "),
                1 => self.s("indirect "),
                _ => self.valid = false,
            },
            K::FieldOffset => {
                self.pc(n, 0, depth);
                self.s("field offset for ");
                self.pc(n, 1, depth);
            }
            K::GlobalVariableOnceToken | K::GlobalVariableOnceFunction => {
                self.s(if kind == K::GlobalVariableOnceToken {
                    "one-time initialization token for "
                } else {
                    "one-time initialization function for "
                });
                // (Swift calls `printContext` here and ignores its answer.)
                self.pc(n, 1, depth);
            }
            K::GlobalVariableOnceDeclList => {
                if self.nc(n) == 1 {
                    self.pc(n, 0, depth);
                } else {
                    self.s("(");
                    self.print_children(n, depth, Some(", "));
                    self.s(")");
                }
            }
            _ => self.valid = false,
        }
    }

    /// A reference to a descriptor or accessor by its address.
    pub(super) fn print_symbolic_reference(&mut self, n: NodeId, kind: Kind) {
        use Kind as K;
        match kind {
            K::TypeSymbolicReference | K::OpaqueTypeDescriptorSymbolicReference => {
                self.s(if kind == K::TypeSymbolicReference {
                    "type symbolic reference 0x"
                } else {
                    "opaque type symbolic reference 0x"
                });
                match self.tree.payload(n) {
                    Payload::RemoteAddress(a, space) => {
                        self.hex(a);
                        self.s(" (");
                        self.num(u64::from(space));
                        self.s(")");
                    }
                    Payload::Index(i) => self.hex(i),
                    _ => {}
                }
            }
            K::ProtocolSymbolicReference => {
                self.s("protocol symbolic reference 0x");
                let i = self.index(n);
                self.hex(i);
            }
            K::UniqueExtendedExistentialTypeShapeSymbolicReference
            | K::NonUniqueExtendedExistentialTypeShapeSymbolicReference
            | K::ObjectiveCProtocolSymbolicReference => {
                self.s(match kind {
                    K::UniqueExtendedExistentialTypeShapeSymbolicReference => {
                        "unique existential shape symbolic reference 0x"
                    }
                    K::NonUniqueExtendedExistentialTypeShapeSymbolicReference => {
                        "non-unique existential shape symbolic reference 0x"
                    }
                    _ => "objective-c protocol symbolic reference 0x",
                });
                self.print_symbolic_reference_payload(n);
            }
            K::AccessorFunctionReference => {
                self.s("accessor function at ");
                let i = self.index(n);
                self.num(i);
            }
            _ => self.valid = false,
        }
    }
}
