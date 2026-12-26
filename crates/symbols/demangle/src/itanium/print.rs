// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Printing a tree as C++, by LLVM's rules (`ItaniumDemangle.h`'s
//! `printLeft`/`printRight`, Apache-2.0 WITH LLVM-exception): a declarator
//! prints the part of its type before the name, then the part after
//! (`int (*f(float))(char)`), and expressions are parenthesized by
//! precedence. Unexpanded parameter packs print one element at a time as
//! the enclosing expansion iterates over them.
//!
//! Printing is bounded as parsing is: a tree that nests too deeply, or
//! whose shared subtrees (substitutions) would print too much, fails; and
//! the thread's stack holds a bounded number of levels (see
//! [`Printer::drive`]).

mod declarators;
mod deep;
mod expressions;
mod floats;
mod names;
mod shape;
mod short;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use super::ast::*;
use deep::{Deep, Goal};

/// Printing nested deeper than this fails.
const MAX_DEPTH: u32 = 384;
/// How many levels of nesting the printer recurses through on the
/// thread's stack (a constant bound on what that takes). Deeper levels:
/// see [`Printer::drive`].
pub const NATIVE_DEPTH: u32 = if cfg!(debug_assertions) { 24 } else { 128 };

/// Output longer than this fails.
const MAX_OUTPUT: usize = 1 << 20;
const NO_PACK: u32 = u32::MAX;

pub struct Printer<'p, 'a> {
    ast: &'p Ast<'a>,
    pub out: Vec<u8>,
    pack_index: u32,
    pack_max: u32,
    paren_depth: u32,
    inside_template: bool,
    /// Guards against cycles through references and forward references.
    printing: Vec<bool>,
    /// Levels of nesting of this run (on the thread's stack).
    depth: u32,
    /// How many there may be before a call goes to [`Printer::boundary`]:
    /// `native_depth`, fewer near [`MAX_DEPTH`], or 0 once a run is
    /// unwinding.
    limit: u32,
    /// [`NATIVE_DEPTH`], or fewer for testing.
    native_depth: u32,
    /// Only while printing a deep tree, which takes it back before
    /// returning. (Not dropped with the printer: a field to drop makes
    /// every name measurably slower.)
    deep: ManuallyDrop<Option<Box<Deep>>>,
    pub failed: bool,
}

impl<'p, 'a> Printer<'p, 'a> {
    pub fn new(ast: &'p Ast<'a>, out: Vec<u8>) -> Self {
        Self {
            ast,
            out,
            pack_index: NO_PACK,
            pack_max: NO_PACK,
            paren_depth: 0,
            inside_template: false,
            printing: vec![false; ast.nodes.len()],
            depth: 0,
            limit: NATIVE_DEPTH,
            native_depth: NATIVE_DEPTH,
            deep: ManuallyDrop::new(None),
            failed: false,
        }
    }

    /// Recurses at most `n` (at least 1) levels on the thread's stack, for
    /// testing.
    pub fn set_native_depth(&mut self, n: u32) {
        self.native_depth = n.clamp(1, MAX_DEPTH);
        self.limit = self.native_depth;
    }

    /// Prints the tree at `id`.
    pub fn print_all(&mut self, id: NodeId) {
        self.top(Goal::Print(id));
    }

    /// Prints the short form of the tree at `id` (see [`Printer::short`]).
    pub fn short_all(&mut self, id: NodeId) {
        self.top(Goal::TopShort(id));
    }

    #[inline]
    fn node(&self, id: NodeId) -> Node<'a> {
        *self.ast.node(id)
    }

    #[inline]
    fn meta(&self, id: NodeId) -> Meta {
        self.ast.meta[id as usize]
    }

    #[inline]
    fn list(&self, l: List) -> &'p [NodeId] {
        let ast: &'p Ast<'a> = self.ast;
        ast.list(l)
    }

    #[inline]
    fn push(&mut self, s: &[u8]) {
        if self.out.len() + s.len() > MAX_OUTPUT {
            self.failed = true;
            return;
        }
        self.out.extend_from_slice(s);
    }

    #[inline]
    fn push_byte(&mut self, c: u8) {
        self.push(&[c]);
    }

    fn open(&mut self, c: u8) {
        if self.inside_template {
            self.paren_depth = self.paren_depth.wrapping_add(1);
        }
        self.push_byte(c);
    }

    fn close(&mut self, c: u8) {
        if self.inside_template {
            self.paren_depth = self.paren_depth.wrapping_sub(1);
        }
        self.push_byte(c);
    }

    fn push_number(&mut self, n: u64) {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        let mut n = n;
        loop {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.push(&buf[i..]);
    }

    /// A number as mangled (`n` for minus).
    fn push_signed(&mut self, s: &[u8]) {
        match s.split_first() {
            Some((b'n', rest)) => {
                self.push_byte(b'-');
                self.push(rest);
            }
            _ => self.push(s),
        }
    }

    pub fn print(&mut self, id: NodeId) {
        self.left(id);
        if self.meta(id).rhs != Cache::No {
            self.right(id);
        }
    }

    fn print_as_operand(&mut self, id: NodeId, prec: Prec, strictly_worse: bool) {
        let paren = self.meta(id).prec as u32 >= prec as u32 + u32::from(strictly_worse);
        if paren {
            self.open(b'(');
        }
        self.print(id);
        if paren {
            self.close(b')');
        }
    }

    fn print_with_comma(&mut self, l: List) {
        let mut first = true;
        for &e in self.list(l) {
            let before = self.out.len();
            if !first {
                self.push(b", ");
            }
            let after = self.out.len();
            self.print_as_operand(e, Prec::Comma, false);
            // An empty pack expansion: take back the comma.
            if self.out.len() == after {
                self.out.truncate(before);
                continue;
            }
            first = false;
        }
    }

    fn guard(&mut self, id: NodeId) -> bool {
        let p = &mut self.printing[id as usize];
        if *p {
            return false;
        }
        *p = true;
        true
    }

    fn unguard(&mut self, id: NodeId) {
        self.printing[id as usize] = false;
    }

    fn forward_target(&mut self, slot: u32) -> Option<NodeId> {
        let t = self.ast.forward.get(slot as usize).copied().flatten();
        if t.is_none() {
            self.failed = true;
        }
        t
    }

    fn init_pack(&mut self, len: u32) {
        if self.pack_max == NO_PACK {
            self.pack_max = len;
            self.pack_index = 0;
        }
    }

    /// The pack element being printed, if any.
    fn pack_element(&mut self, l: List) -> Option<NodeId> {
        self.init_pack(l.len);
        self.list(l).get(self.pack_index as usize).copied()
    }

    fn left(&mut self, id: NodeId) {
        if self.failed || self.depth >= self.limit {
            return self.boundary(Goal::Left(id));
        }
        self.depth += 1;
        self.left_inner(id);
        self.depth -= 1;
    }

    fn right(&mut self, id: NodeId) {
        if self.failed || self.depth >= self.limit {
            return self.boundary(Goal::Right(id));
        }
        self.depth += 1;
        self.right_inner(id);
        self.depth -= 1;
    }

    fn with_template<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let saved = core::mem::replace(&mut self.inside_template, true);
        let r = f(self);
        self.inside_template = saved;
        r
    }

    /// A `ParameterPackExpansion` of `child`: each element of the pack
    /// inside, comma-separated.
    fn pack_expansion(&mut self, child: NodeId) {
        let saved = (self.pack_index, self.pack_max);
        self.pack_index = NO_PACK;
        self.pack_max = NO_PACK;
        let start = self.out.len();
        self.print(child);
        if self.pack_max == NO_PACK {
            self.push(b"...");
        } else if self.pack_max == 0 {
            self.out.truncate(start);
        } else {
            for i in 1..self.pack_max {
                if self.failed {
                    break;
                }
                self.push(b", ");
                self.pack_index = i;
                self.print(child);
            }
        }
        (self.pack_index, self.pack_max) = saved;
    }
}
