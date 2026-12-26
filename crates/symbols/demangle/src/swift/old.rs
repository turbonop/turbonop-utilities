// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! The demangler for Swift's old mangling (`_T`, before Swift 4).

mod entities;
mod generics;
mod names;
mod specializations;
mod symbols;
mod types;

use alloc::string::String;
use alloc::vec::Vec;

use super::demangler::{
    MANGLING_MODULE_CLANG_IMPORTER, MANGLING_MODULE_OBJC, STDLIB_NAME, VALUE_WITNESSES,
};
use super::kinds::Kind;
use super::node::{NodeId, Tree};
use super::punycode;

type N = Option<NodeId>;

/// The deepest the demangler recurses: Swift's `OldDemangler::MaxDepth` is
/// 1024, but this recursion is on the thread's stack, so it stops sooner
/// (and fails the name) at a constant depth. Real names nest far less (the
/// deepest of Swift's test manglings is 14 levels).
const MAX_DEPTH: u32 = 64;

/// Swift's `demangleOldSymbolAsNode`.
pub fn demangle_old_symbol_as_node(tree: &mut Tree, name: &[u8]) -> Option<NodeId> {
    let mut d = OldDemangler {
        tree,
        text: name,
        pos: 0,
        subs: Vec::new(),
    };
    let root = d.demangle_top_level();
    if d.tree.overflow {
        return None;
    }
    root
}

fn is_start_of_identifier(c: u8) -> bool {
    c.is_ascii_digit() || c == b'o'
}

fn is_start_of_nominal_type(c: u8) -> bool {
    matches!(c, b'C' | b'V' | b'O')
}

fn is_start_of_entity(c: u8) -> bool {
    matches!(c, b'F' | b'I' | b'v' | b'P' | b's' | b'Z') || is_start_of_nominal_type(c)
}

fn nominal_type_marker_to_node_kind(c: u8) -> Kind {
    match c {
        b'C' => Kind::Class,
        b'V' => Kind::Structure,
        b'O' => Kind::Enum,
        _ => Kind::Identifier,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IsVariadic {
    Yes,
    No,
}

/// Swift's `OldDemangler` (with its `NameSource`).
struct OldDemangler<'t, 'a> {
    tree: &'t mut Tree,
    text: &'a [u8],
    pos: usize,
    subs: Vec<NodeId>,
}

impl OldDemangler<'_, '_> {
    /// Whether recursion has gone too deep ([`MAX_DEPTH`]): the name fails
    /// outright, as too complex.
    fn too_deep(&mut self, depth: u32) -> bool {
        if depth > MAX_DEPTH {
            self.tree.overflow = true;
            return true;
        }
        false
    }

    fn rest(&self) -> &[u8] {
        &self.text[self.pos..]
    }

    fn has_at_least(&self, len: u64) -> bool {
        len <= (self.text.len() - self.pos) as u64
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.text.len()
    }

    fn peek(&self) -> u8 {
        // ('.' is otherwise unused, so a malformed name stops there.)
        self.text.get(self.pos).copied().unwrap_or(b'.')
    }

    fn next(&mut self) -> u8 {
        let c = self.peek();
        if !self.is_empty() {
            self.pos += 1;
        }
        c
    }

    fn next_if(&mut self, c: u8) -> bool {
        if self.is_empty() || self.peek() != c {
            return false;
        }
        self.pos += 1;
        true
    }

    fn next_if_str(&mut self, s: &str) -> bool {
        if !self.rest().starts_with(s.as_bytes()) {
            return false;
        }
        self.pos += s.len();
        true
    }

    fn get_string(&mut self) -> &[u8] {
        let start = self.pos;
        self.pos = self.text.len();
        &self.text[start..]
    }

    /// Reads up to `c`; whether `c` was found (Swift's `readUntil`, which
    /// is also true if the last character read was `c`, so never).
    fn read_until(&mut self, c: u8) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut last = None;
        while !self.is_empty() {
            let c2 = self.peek();
            last = Some(c2);
            if c2 == c {
                break;
            }
            out.push(c2);
            self.pos += 1;
        }
        (last == Some(c)).then_some(out)
    }

    fn create(&mut self, k: Kind) -> N {
        self.tree.create(k)
    }

    fn create_text(&mut self, k: Kind, t: &str) -> N {
        self.tree.create_text(k, t)
    }

    fn create_bytes(&mut self, k: Kind, t: &[u8]) -> N {
        let s = String::from_utf8_lossy(t);
        self.tree.create_text(k, &s)
    }

    fn create_index(&mut self, k: Kind, i: u64) -> N {
        self.tree.create_index(k, i)
    }

    fn add(&mut self, parent: NodeId, child: NodeId) {
        self.tree.add_child(parent, child);
    }

    fn kind(&self, n: NodeId) -> Kind {
        self.tree.kind(n)
    }

    fn demangle_top_level(&mut self) -> N {
        if !self.next_if_str("_T") {
            return None;
        }
        let top = self.create(Kind::Global)?;
        if self.next_if_str("TS") {
            loop {
                let c = self.demangle_specialized_attribute(0)?;
                self.add(top, c);
                // (The substitutions of a specialization are its own.)
                self.subs.clear();
                if !self.next_if_str("_TTS") {
                    break;
                }
            }
            if !self.next_if_str("_T") {
                return None;
            }
        } else {
            let attr = if self.next_if_str("To") {
                Some(Kind::ObjCAttribute)
            } else if self.next_if_str("TO") {
                Some(Kind::NonObjCAttribute)
            } else if self.next_if_str("TD") {
                Some(Kind::DynamicAttribute)
            } else if self.next_if_str("Td") {
                Some(Kind::DirectMethodReferenceAttribute)
            } else if self.next_if_str("TV") {
                Some(Kind::VTableAttribute)
            } else {
                None
            };
            if let Some(k) = attr {
                let a = self.create(k)?;
                self.add(top, a);
            }
        }
        let g = self.demangle_global(0)?;
        self.add(top, g);
        if !self.is_empty() {
            let rest = self.get_string();
            let rest = String::from_utf8_lossy(rest).into_owned();
            let s = self.create_text(Kind::Suffix, &rest)?;
            self.add(top, s);
        }
        Some(top)
    }

    fn demangle_directness(&mut self) -> Option<u64> {
        if self.next_if(b'd') {
            Some(0)
        } else if self.next_if(b'i') {
            Some(1)
        } else {
            None
        }
    }

    fn demangle_natural(&mut self) -> Option<u64> {
        if self.is_empty() {
            return None;
        }
        let c = self.next();
        if !c.is_ascii_digit() {
            return None;
        }
        let mut num = u64::from(c - b'0');
        while !self.is_empty() {
            let c = self.peek();
            if !c.is_ascii_digit() {
                break;
            }
            num = num.wrapping_mul(10).wrapping_add(u64::from(c - b'0'));
            self.next();
        }
        Some(num)
    }

    fn demangle_builtin_size(&mut self) -> Option<u64> {
        let n = self.demangle_natural()?;
        self.next_if(b'_').then_some(n)
    }

    /// `kind` with one child, demangled by `f`.
    fn with_child(&mut self, kind: Kind, f: impl FnOnce(&mut Self) -> N) -> N {
        let n = self.create(kind)?;
        let c = f(self)?;
        self.add(n, c);
        Some(n)
    }
}
