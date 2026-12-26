// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! What a type is behind its qualifiers, packs, and forward references:
//! whether it has a part after the name, and what it refers to.

use alloc::vec::Vec;

use super::super::ast::*;
use super::Printer;

/// What [`Printer::has`] asks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Has {
    Rhs,
    Array,
    Function,
}

impl<'a> Printer<'_, 'a> {
    pub(super) fn has_rhs(&mut self, id: NodeId) -> bool {
        self.has(id, Has::Rhs)
    }

    pub(super) fn has_array(&mut self, id: NodeId) -> bool {
        self.has(id, Has::Array)
    }

    pub(super) fn has_function(&mut self, id: NodeId) -> bool {
        self.has(id, Has::Function)
    }

    /// Whether `id` has a part after the name, is an array, or is a
    /// function: following qualifiers, pointers (for `Has::Rhs`), pack
    /// elements, and forward references down to a node that knows.
    fn has(&mut self, id: NodeId, what: Has) -> bool {
        let mut id = id;
        // The forward references followed (each guarded on the way).
        let mut guarded = Vec::new();
        let r = loop {
            let m = self.meta(id);
            match match what {
                Has::Rhs => m.rhs,
                Has::Array => m.array,
                Has::Function => m.function,
            } {
                Cache::Yes => break true,
                Cache::No => break false,
                Cache::Unknown => {}
            }
            match (self.node(id), what) {
                (Node::QualType { child, .. }, _) => id = child,
                (Node::PointerType(p) | Node::ReferenceType { pointee: p, .. }, Has::Rhs) => {
                    id = p;
                }
                (Node::PointerToMemberType { member, .. }, Has::Rhs) => id = member,
                (Node::ArrayType { .. }, Has::Rhs | Has::Array)
                | (
                    Node::FunctionType { .. } | Node::FunctionEncoding { .. },
                    Has::Rhs | Has::Function,
                ) => {
                    break true;
                }
                (Node::ParameterPack(l), _) => match self.pack_element(l) {
                    Some(e) => id = e,
                    None => break false,
                },
                (Node::ForwardTemplateReference { slot, .. }, _) => {
                    if !self.guard(id) {
                        break false;
                    }
                    guarded.push(id);
                    match self.forward_target(slot) {
                        Some(t) => id = t,
                        None => break false,
                    }
                }
                _ => break false,
            }
        };
        for g in guarded {
            self.unguard(g);
        }
        r
    }

    /// The node a pack element or forward reference stands for.
    fn syntax_node(&mut self, id: NodeId) -> NodeId {
        let mut id = id;
        let mut guarded = Vec::new();
        let r = loop {
            match self.node(id) {
                Node::ParameterPack(l) => match self.pack_element(l) {
                    Some(e) => id = e,
                    None => break id,
                },
                Node::ForwardTemplateReference { slot, .. } => {
                    if !self.guard(id) {
                        break id;
                    }
                    guarded.push(id);
                    match self.forward_target(slot) {
                        Some(t) => id = t,
                        None => break id,
                    }
                }
                _ => break id,
            }
        };
        for g in guarded {
            self.unguard(g);
        }
        r
    }

    /// A reference to a reference collapses: `&` unless both are `&&`.
    /// `None` on a cycle.
    pub(super) fn collapse(&mut self, rvalue: bool, pointee: NodeId) -> Option<(bool, NodeId)> {
        let (mut rv, mut p) = (rvalue, pointee);
        let mut prev: Vec<NodeId> = Vec::new();
        loop {
            let sn = self.syntax_node(p);
            let Node::ReferenceType { pointee, rvalue } = self.node(sn) else {
                break;
            };
            p = pointee;
            rv = rv && rvalue;
            prev.push(p);
            if prev.len() > 1 && p == prev[(prev.len() - 1) / 2] {
                return None;
            }
            if self.failed {
                return None;
            }
        }
        Some((rv, p))
    }

    pub(super) fn is_objc_object(&self, pointee: NodeId) -> Option<&'a [u8]> {
        match self.node(pointee) {
            Node::ObjCProtoName { ty, protocol }
                if self.node(ty) == Node::NameType(b"objc_object") =>
            {
                Some(protocol)
            }
            _ => None,
        }
    }
}
