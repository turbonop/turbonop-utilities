// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Conformances to protocols, and the witnesses that make them.

use super::super::*;

impl Printer<'_> {
    /// A conformance, or a reference to one.
    pub(super) fn print_conformance(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::ProtocolConformance => {
                let c0 = self.c(n, 0);
                let c1 = self.c(n, 1);
                let c2 = self.c(n, 2);
                if self.nc(n) == 4 {
                    self.s("property behavior storage of ");
                    self.print(c2, depth + 1, false);
                    self.s(" in ");
                    self.print(c0, depth + 1, false);
                    self.s(" : ");
                    self.print(c1, depth + 1, false);
                } else {
                    self.print(c0, depth + 1, false);
                    if self.options.display_protocol_conformances {
                        self.s(" : ");
                        self.print(c1, depth + 1, false);
                        self.s(" in ");
                        self.print(c2, depth + 1, false);
                    }
                }
            }
            K::RetroactiveConformance => {
                if self.nc(n) == 2 {
                    self.s("retroactive @ ");
                    self.pc(n, 0, depth);
                    self.pc(n, 1, depth);
                }
            }
            K::AssocTypePath => self.print_children(n, depth, Some(".")),
            K::AssociatedTypeGenericParamRef => {
                self.s("generic parameter reference for associated type ");
                self.print_children(n, depth, None);
            }
            K::AnyProtocolConformanceList => {
                if self.nc(n) > 0 {
                    self.s("(");
                    self.print_children(n, depth, Some(", "));
                    self.s(")");
                }
            }
            K::ConcreteProtocolConformance => {
                self.s("concrete protocol conformance ");
                if self.has_index(n) {
                    self.s("#");
                    let i = self.index(n);
                    self.num(i);
                    self.s(" ");
                }
                self.pc(n, 0, depth);
                self.s(" to ");
                self.pc(n, 1, depth);
                if self.nc(n) > 2 {
                    let c2 = self.c(n, 2);
                    if self.nc(c2) > 0 {
                        self.s(" with conditional requirements: ");
                        self.print(c2, depth + 1, false);
                    }
                }
            }
            K::PackProtocolConformance
            | K::DependentAssociatedConformance
            | K::ProtocolConformanceRefInTypeModule
            | K::ProtocolConformanceRefInProtocolModule
            | K::ProtocolConformanceRefInOtherModule => {
                self.s(match kind {
                    K::PackProtocolConformance => "pack protocol conformance ",
                    K::DependentAssociatedConformance => "dependent associated conformance ",
                    K::ProtocolConformanceRefInTypeModule => {
                        "protocol conformance ref (type's module) "
                    }
                    K::ProtocolConformanceRefInProtocolModule => {
                        "protocol conformance ref (protocol's module) "
                    }
                    _ => "protocol conformance ref (retroactive) ",
                });
                self.print_children(n, depth, None);
            }
            K::DependentProtocolConformanceAssociated
            | K::DependentProtocolConformanceInherited
            | K::DependentProtocolConformanceRoot => {
                self.s(match kind {
                    K::DependentProtocolConformanceAssociated => {
                        "dependent associated protocol conformance "
                    }
                    K::DependentProtocolConformanceInherited => {
                        "dependent inherited protocol conformance "
                    }
                    _ => "dependent root protocol conformance ",
                });
                let c2 = self.c(n, 2);
                self.print_optional_index(c2);
                self.pc(n, 0, depth);
                self.s(" to ");
                self.pc(n, 1, depth);
            }
            K::DependentProtocolConformanceOpaque => {
                self.s("opaque result conformance ");
                self.pc(n, 0, depth);
                self.s(" of ");
                self.pc(n, 1, depth);
            }
            _ => self.valid = false,
        }
    }

    /// A witness, or the descriptor or accessor of a table of them.
    pub(super) fn print_witness(&mut self, n: NodeId, kind: Kind, depth: u32) {
        use Kind as K;
        match kind {
            K::LazyProtocolWitnessTableAccessor | K::LazyProtocolWitnessTableCacheVariable => {
                self.s(if kind == K::LazyProtocolWitnessTableAccessor {
                    "lazy protocol witness table accessor for type "
                } else {
                    "lazy protocol witness table cache variable for type "
                });
                self.pc(n, 0, depth);
                self.s(" and conformance ");
                self.pc(n, 1, depth);
            }
            K::ProtocolWitness => {
                self.s("protocol witness for ");
                self.pc(n, 1, depth);
                self.s(" in conformance ");
                self.pc(n, 0, depth);
            }
            K::AssociatedConformanceDescriptor | K::DefaultAssociatedConformanceAccessor => {
                self.s(if kind == K::AssociatedConformanceDescriptor {
                    "associated conformance descriptor for "
                } else {
                    "default associated conformance accessor for "
                });
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
                self.s(": ");
                self.pc(n, 2, depth);
            }
            K::AssociatedTypeMetadataAccessor => {
                self.s("associated type metadata accessor for ");
                self.pc(n, 1, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::BaseConformanceDescriptor => {
                self.s("base conformance descriptor for ");
                self.pc(n, 0, depth);
                self.s(": ");
                self.pc(n, 1, depth);
            }
            K::AssociatedTypeWitnessTableAccessor => {
                self.s("associated type witness table accessor for ");
                self.pc(n, 1, depth);
                self.s(" : ");
                self.pc(n, 2, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::BaseWitnessTableAccessor => {
                self.s("base witness table accessor for ");
                self.pc(n, 1, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::ValueWitness => {
                let c = self.first(n);
                match Self::value_witness_name(self.index(c)) {
                    Some(name) => self.s(name),
                    None => self.valid = false,
                }
                self.s(if self.options.shorten_value_witness {
                    " for "
                } else {
                    " value witness for "
                });
                self.pc(n, 1, depth);
            }
            _ => self.valid = false,
        }
    }
}
