// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The short form of a name.

use super::super::ast::*;
use super::Printer;
use super::deep::Goal;

impl Printer<'_, '_> {
    /// The short form of a name, as abseil's demangler (and so bloaty's
    /// `shortsymbols`) prints it: no parameter types (`f()`), no template
    /// arguments (`f<>()`), no return types, qualifiers, or clone
    /// suffixes; closures and unnamed types as `{lambda()#1}` and
    /// `{unnamed type#1}`. Types that are part of a name (conversion
    /// operators, special names) print in full.
    pub fn short(&mut self, id: NodeId) {
        if self.failed || self.depth >= self.limit {
            return self.boundary(Goal::Short(id));
        }
        self.depth += 1;
        self.short_inner(id);
        self.depth -= 1;
    }

    pub(super) fn short_inner(&mut self, id: NodeId) {
        match self.node(id) {
            Node::DotSuffix { prefix, .. } => self.short(prefix),
            Node::FunctionEncoding { name, .. } => {
                self.short(name);
                self.push(b"()");
            }
            Node::NameWithTemplateArgs { name, .. } => {
                self.short(name);
                // (`operator<< <>`, not `operator<<<>`.)
                if self.out.last() == Some(&b'<') {
                    self.push(b" ");
                }
                self.push(b"<>");
            }
            Node::NestedName { qual, name } => {
                self.short(qual);
                self.push(b"::");
                self.short(name);
            }
            Node::MemberLikeFriendName { qual, name } => {
                self.short(qual);
                self.push(b"::friend ");
                self.short(name);
            }
            Node::LocalName { encoding, entity } => {
                self.short(encoding);
                self.push(b"::");
                self.short(entity);
            }
            Node::QualifiedName { qualifier, name } => {
                self.short(qualifier);
                self.push(b"::");
                self.short(name);
            }
            Node::GlobalQualifiedName(child) => {
                self.push(b"::");
                self.short(child);
            }
            Node::AbiTagAttr { base, tag } => {
                self.short(base);
                self.push(b"[abi:");
                self.push(tag);
                self.push(b"]");
            }
            Node::ModuleEntity { name, .. } => self.short(name),
            Node::SpecialName { special, child } => {
                self.push(special);
                self.short(child);
            }
            Node::ClosureTypeName { count, .. } => {
                self.push(b"{lambda()#");
                self.push_number(discriminator(count));
                self.push(b"}");
            }
            Node::UnnamedTypeName(count) => {
                self.push(b"{unnamed type#");
                self.push_number(discriminator(count));
                self.push(b"}");
            }
            Node::QualType { child, .. } => self.short(child),
            Node::ForwardTemplateReference { slot, .. } => {
                if self.guard(id) {
                    if let Some(t) = self.forward_target(slot) {
                        self.short(t);
                    }
                    self.unguard(id);
                }
            }
            _ => self.print(id),
        }
    }
}

/// A closure's or unnamed type's number as abseil shows it: the mangled
/// number plus 2 (none is 1).
fn discriminator(count: &[u8]) -> u64 {
    if count.is_empty() {
        return 1;
    }
    let mut n: u64 = 0;
    for &c in count {
        n = n.saturating_mul(10).saturating_add(u64::from(c - b'0'));
    }
    n.saturating_add(2)
}
