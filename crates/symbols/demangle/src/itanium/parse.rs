// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! The parser: the Itanium C++ ABI's mangling grammar, with the GNU, Clang,
//! and Apple extensions LLVM's demangler accepts, producing an [`Ast`].
//!
//! The structure follows LLVM's `ItaniumDemangle.h` (Apache-2.0 WITH
//! LLVM-exception), production for production, so that names parse — and
//! fail to parse — as they do there. Unlike it, node counts are bounded,
//! and so is the thread's stack: see [`Parser::drive`].

mod encodings;
mod expressions;
mod names;
mod operators;
mod templates;
mod types;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem::{self, ManuallyDrop};

use super::ast::*;

/// Nesting deeper than this fails the parse.
const MAX_DEPTH: u32 = 256;

/// How many levels of nesting the parser recurses through on the thread's
/// stack (a constant bound on what that takes; real names rarely nest past
/// 20). Deeper levels: see [`Parser::drive`].
pub const NATIVE_DEPTH: u32 = if cfg!(debug_assertions) { 24 } else { 128 };

/// The most work (state copied, input rescanned) parsing a name nested
/// past [`NATIVE_DEPTH`] may take, beyond the parse itself: this much per
/// byte of the name (and a little more), which keeps parsing linear in the
/// name's length.
const DEEP_WORK_PER_BYTE: usize = 64;

/// More nodes than this fails the parse.
const MAX_NODES: usize = 1 << 20;

/// Longer names than this are not parsed (which keeps every count and
/// index well within a `u32`).
const MAX_INPUT: usize = 1 << 24;

/// What a template parameter scope refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tp {
    /// The outermost template arguments.
    Outer,
    /// A lambda's or template template parameter's own parameters.
    Scoped(usize),
    /// A generic lambda's parameters, with no explicit list.
    Null,
}

/// What [`Parser::parse_name`] learns of a name that heads an encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NameState {
    ctor_dtor_conversion: bool,
    ends_with_template_args: bool,
    cv: u8,
    ref_qual: RefQual,
    forward_refs_begin: usize,
    explicit_object_param: bool,
}

/// A production called one level deeper (see [`Parser::deeper`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goal {
    /// The whole name.
    Whole,
    Name,
    QualifiedType,
    Type,
    BracedExpr,
    Expr,
    Encoding(bool),
    TemplateParamDecl(Option<usize>),
    TemplateArg,
}

/// Everything parsing depends on and changes, but the tree's contents: the
/// parser at a call into a production, or at its return.
#[derive(Clone, Debug, Default)]
struct State {
    pos: usize,
    end: usize,
    /// The tree's lengths.
    nodes: usize,
    lists: usize,
    forward: usize,
    names: Vec<NodeId>,
    subs: Vec<NodeId>,
    outer: Vec<NodeId>,
    scoped: Vec<Vec<NodeId>>,
    tparams: Vec<Tp>,
    forward_refs: Vec<(u32, u32)>,
    try_template_args: bool,
    permit_forward: bool,
    incomplete_tracking: bool,
    lambda_level: usize,
    synthetic: [u32; 3],
    /// The call's name state (`parse_name`'s), going in or coming out.
    name_state: Option<NameState>,
}

impl State {
    /// What copying it costs.
    fn weight(&self) -> usize {
        1 + self.names.len()
            + self.subs.len()
            + self.outer.len()
            + self.scoped.iter().map(Vec::len).sum::<usize>()
            + self.tparams.len()
            + self.forward_refs.len()
    }
}

/// A vector's change across a call: cut back to `keep` entries, then
/// `tail` added.
#[derive(Debug, Default)]
struct Change<T> {
    keep: usize,
    tail: Vec<T>,
}

impl<T: Copy + PartialEq> Change<T> {
    fn of(before: &[T], after: &[T]) -> Self {
        let keep = before.iter().zip(after).take_while(|(a, b)| a == b).count();
        Self {
            keep,
            tail: after[keep..].to_vec(),
        }
    }

    fn apply(&self, v: &mut Vec<T>) {
        v.truncate(self.keep);
        v.extend_from_slice(&self.tail);
    }
}

/// The parser after a call, as changed from before it (what replaying the
/// call takes is what the call changed, not the whole state).
struct Exit {
    pos: usize,
    end: usize,
    nodes: usize,
    names: Change<NodeId>,
    subs: Change<NodeId>,
    outer: Change<NodeId>,
    scoped: Vec<Vec<NodeId>>,
    tparams: Change<Tp>,
    forward_refs: Change<(u32, u32)>,
    try_template_args: bool,
    permit_forward: bool,
    incomplete_tracking: bool,
    lambda_level: usize,
    synthetic: [u32; 3],
    name_state: Option<NameState>,
}

impl Exit {
    fn weight(&self) -> usize {
        1 + self.names.tail.len()
            + self.subs.tail.len()
            + self.outer.tail.len()
            + self.scoped.iter().map(Vec::len).sum::<usize>()
            + self.tparams.tail.len()
            + self.forward_refs.tail.len()
    }
}

/// A production called past a run's levels, for [`Parser::drive`] to run.
struct Call {
    goal: Goal,
    entry: State,
    /// The depth it is called from.
    base: u32,
}

/// A call [`Parser::drive`] has run: what it returned, the parser after
/// it, and the part of the tree it built.
struct Done<'a> {
    goal: Goal,
    result: Option<NodeId>,
    exit: Exit,
    nodes: Vec<Node<'a>>,
    meta: Vec<Meta>,
    lists: Vec<NodeId>,
    forward: Vec<Option<NodeId>>,
}

impl Done<'_> {
    fn weight(&self) -> usize {
        self.exit.weight() + self.nodes.len() + self.lists.len() + self.forward.len()
    }
}

/// A call [`Parser::drive`] is running, with the results of the calls
/// past its levels it has made so far.
struct Task<'a> {
    goal: Goal,
    entry: State,
    base: u32,
    depth: u32,
    done: Vec<Done<'a>>,
}

/// The parser's state while [`Parser::drive`] parses a deep name.
#[derive(Default)]
struct Deep<'a> {
    /// The depth of this run's level 0.
    base: u32,
    /// The results of this run's calls past its levels, in call order, and
    /// how many it has made.
    done: Vec<Done<'a>>,
    done_at: usize,
    /// A call past this run's levels with no result yet: the run is
    /// unwinding.
    pending: Option<Call>,
    /// Work so far (see [`DEEP_WORK_PER_BYTE`]).
    spent: usize,
}

pub struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    end: usize,
    pub ast: Ast<'a>,
    names: Vec<NodeId>,
    subs: Vec<NodeId>,
    outer: Vec<NodeId>,
    scoped: Vec<Vec<NodeId>>,
    tparams: Vec<Tp>,
    /// Unresolved forward references: (slot, template parameter index).
    forward_refs: Vec<(u32, u32)>,
    try_template_args: bool,
    permit_forward: bool,
    incomplete_tracking: bool,
    lambda_level: usize,
    synthetic: [u32; 3],
    /// Levels of nesting of this run (on the thread's stack).
    depth: u32,
    /// How many there may be before a call goes to [`Parser::boundary`]:
    /// `native_depth`, fewer near [`MAX_DEPTH`], or 0 once a run is
    /// unwinding.
    limit: u32,
    /// [`NATIVE_DEPTH`], or fewer for testing.
    native_depth: u32,
    /// Only while parsing a deep name, which takes it back before
    /// returning. (Not dropped with the parser: a field to drop makes
    /// every parse measurably slower.)
    deep: ManuallyDrop<Option<Box<Deep<'a>>>>,
}

/// Scratch buffers kept between parses, so that parsing a name allocates
/// nothing once they have grown.
#[derive(Default)]
pub struct Buffers {
    node_capacity: usize,
    meta: Vec<Meta>,
    lists: Vec<NodeId>,
    forward: Vec<Option<NodeId>>,
    names: Vec<NodeId>,
    subs: Vec<NodeId>,
    outer: Vec<NodeId>,
    tparams: Vec<Tp>,
    forward_refs: Vec<(u32, u32)>,
}

fn cleared<T>(mut v: Vec<T>) -> Vec<T> {
    v.clear();
    v
}

impl<'a> Parser<'a> {
    pub fn new(s: &'a [u8], buffers: Buffers) -> Self {
        Self {
            s,
            pos: 0,
            end: s.len(),
            ast: Ast {
                nodes: Vec::with_capacity(buffers.node_capacity),
                meta: cleared(buffers.meta),
                lists: cleared(buffers.lists),
                forward: cleared(buffers.forward),
                root: None,
            },
            names: cleared(buffers.names),
            subs: cleared(buffers.subs),
            outer: cleared(buffers.outer),
            scoped: Vec::new(),
            tparams: cleared(buffers.tparams),
            forward_refs: cleared(buffers.forward_refs),
            try_template_args: true,
            permit_forward: false,
            incomplete_tracking: false,
            lambda_level: usize::MAX,
            synthetic: [0; 3],
            depth: 0,
            limit: NATIVE_DEPTH,
            native_depth: NATIVE_DEPTH,
            deep: ManuallyDrop::new(None),
        }
    }

    /// Recurses at most `n` (at least 1) levels on the thread's stack, for
    /// testing.
    pub fn set_native_depth(&mut self, n: u32) {
        self.native_depth = n.clamp(1, MAX_DEPTH);
        self.limit = self.native_depth;
    }

    /// The scratch buffers of a finished tree, for the next parse.
    pub fn buffers_of(ast: Ast<'_>, rest: Buffers) -> Buffers {
        Buffers {
            node_capacity: ast.nodes.capacity(),
            meta: cleared(ast.meta),
            lists: cleared(ast.lists),
            forward: cleared(ast.forward),
            ..rest
        }
    }

    /// Splits off the tree, returning the other buffers.
    pub fn finish(self) -> (Ast<'a>, Buffers) {
        let rest = Buffers {
            node_capacity: 0,
            meta: Vec::new(),
            lists: Vec::new(),
            forward: Vec::new(),
            names: cleared(self.names),
            subs: cleared(self.subs),
            outer: cleared(self.outer),
            tparams: cleared(self.tparams),
            forward_refs: cleared(self.forward_refs),
        };
        (self.ast, rest)
    }

    // -- Input --

    fn look(&self, ahead: usize) -> u8 {
        let i = self.pos + ahead;
        if i < self.end { self.s[i] } else { 0 }
    }

    fn num_left(&self) -> usize {
        self.end - self.pos
    }

    fn consume_if(&mut self, s: &[u8]) -> bool {
        if self.s[self.pos..self.end].starts_with(s) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn consume_char(&mut self, c: u8) -> bool {
        if self.pos < self.end && self.s[self.pos] == c {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn consume(&mut self) -> u8 {
        if self.pos < self.end {
            self.pos += 1;
            self.s[self.pos - 1]
        } else {
            0
        }
    }

    // -- Tree building --

    fn make(&mut self, node: Node<'a>) -> Option<NodeId> {
        self.make_prec(node, Prec::Primary)
    }

    fn make_prec(&mut self, node: Node<'a>, prec: Prec) -> Option<NodeId> {
        if self.ast.nodes.len() >= MAX_NODES {
            return None;
        }
        let meta = self.meta_of(&node, prec);
        let id = NodeId::try_from(self.ast.nodes.len()).ok()?;
        self.ast.nodes.push(node);
        self.ast.meta.push(meta);
        Some(id)
    }

    fn meta_of(&self, node: &Node<'a>, prec: Prec) -> Meta {
        let m = |id: NodeId| self.ast.meta[id as usize];
        let no = Meta {
            prec,
            rhs: Cache::No,
            array: Cache::No,
            function: Cache::No,
        };
        match *node {
            Node::QualType { child: c, .. } | Node::AbiTagAttr { base: c, .. } => {
                Meta { prec, ..m(c) }
            }
            Node::PointerType(p)
            | Node::ReferenceType { pointee: p, .. }
            | Node::PointerToMemberType { member: p, .. } => Meta {
                rhs: m(p).rhs,
                ..no
            },
            Node::ArrayType { .. } => Meta {
                rhs: Cache::Yes,
                array: Cache::Yes,
                ..no
            },
            Node::FunctionType { .. } | Node::FunctionEncoding { .. } => Meta {
                rhs: Cache::Yes,
                function: Cache::Yes,
                ..no
            },
            Node::TypeTemplateParamDecl(_)
            | Node::ConstrainedTypeTemplateParamDecl { .. }
            | Node::NonTypeTemplateParamDecl { .. }
            | Node::TemplateTemplateParamDecl { .. }
            | Node::TemplateParamPackDecl(_) => Meta {
                rhs: Cache::Yes,
                ..no
            },
            Node::ParameterPack(l) => {
                let all_no = |f: fn(&Meta) -> Cache| {
                    if self.ast.list(l).iter().all(|&e| f(&m(e)) == Cache::No) {
                        Cache::No
                    } else {
                        Cache::Unknown
                    }
                };
                Meta {
                    prec,
                    rhs: all_no(|m| m.rhs),
                    array: all_no(|m| m.array),
                    function: all_no(|m| m.function),
                }
            }
            Node::ForwardTemplateReference { .. } => Meta {
                prec,
                rhs: Cache::Unknown,
                array: Cache::Unknown,
                function: Cache::Unknown,
            },
            _ => no,
        }
    }

    fn name(&mut self, s: &'a [u8]) -> Option<NodeId> {
        self.make(Node::NameType(s))
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "lists are bounded by MAX_INPUT"
    )]
    fn pop_trailing(&mut self, from: usize) -> List {
        let start = self.ast.lists.len() as u32;
        self.ast.lists.extend_from_slice(&self.names[from..]);
        self.names.truncate(from);
        List {
            start,
            len: self.ast.lists.len() as u32 - start,
        }
    }

    fn kind(&self, id: NodeId) -> &Node<'a> {
        self.ast.node(id)
    }

    /// Calls `f` (which parses `goal`) one level deeper: on the thread's
    /// stack for the first [`NATIVE_DEPTH`] levels; past that, see
    /// [`Parser::boundary`].
    fn deeper(
        &mut self,
        goal: Goal,
        state: Option<&mut NameState>,
        f: impl FnOnce(&mut Self, Option<&mut NameState>) -> Option<NodeId>,
    ) -> Option<NodeId> {
        if self.depth >= self.limit {
            return self.boundary(goal, state);
        }
        self.depth += 1;
        let r = f(self, state);
        self.depth -= 1;
        r
    }

    /// `goal`, for [`Parser::drive`] (as [`Parser::deeper`] calls it).
    fn call(&mut self, goal: Goal, state: Option<&mut NameState>) -> Option<NodeId> {
        match goal {
            Goal::Whole => self.parse_whole(),
            Goal::Name => self.parse_name_inner(state),
            Goal::QualifiedType => self.parse_qualified_type_inner(),
            Goal::Type => self.parse_type_inner(),
            Goal::BracedExpr => self.parse_braced_expr_inner(),
            Goal::Expr => self.parse_expr_inner(),
            Goal::Encoding(params) => {
                self.with_saved_template_params(|p| p.parse_encoding_inner(params))
            }
            Goal::TemplateParamDecl(list) => self.parse_template_param_decl_inner(list),
            Goal::TemplateArg => self.parse_template_arg_inner(),
        }
    }

    /// A call past this run's levels: failing past [`MAX_DEPTH`]; the
    /// result [`Parser::drive`] has for it, if it has run it; else the
    /// call is left for it to run, and this run unwinds (every call
    /// failing from here on).
    #[cold]
    #[inline(never)]
    fn boundary(&mut self, goal: Goal, state: Option<&mut NameState>) -> Option<NodeId> {
        let depth = self.depth;
        let deep = match self.deep.as_deref_mut() {
            Some(deep) if deep.pending.is_some() || deep.base + depth >= MAX_DEPTH => {
                return None;
            }
            Some(deep) => deep,
            None if depth >= MAX_DEPTH => return None,
            None => {
                let deep = Box::default();
                self.deep = ManuallyDrop::new(Some(deep));
                self.deep.as_deref_mut()?
            }
        };
        if deep.done_at < deep.done.len() {
            let done = mem::take(&mut deep.done);
            let i = deep.done_at;
            deep.done_at += 1;
            let d = &done[i];
            deep.spent += d.weight();
            debug_assert_eq!(d.goal, goal);
            debug_assert_eq!(self.ast.nodes.len() + d.nodes.len(), d.exit.nodes);
            self.ast.nodes.extend_from_slice(&d.nodes);
            self.ast.meta.extend_from_slice(&d.meta);
            self.ast.lists.extend_from_slice(&d.lists);
            self.ast.forward.extend_from_slice(&d.forward);
            let e = &d.exit;
            self.pos = e.pos;
            self.end = e.end;
            e.names.apply(&mut self.names);
            e.subs.apply(&mut self.subs);
            e.outer.apply(&mut self.outer);
            self.scoped.clone_from(&e.scoped);
            e.tparams.apply(&mut self.tparams);
            e.forward_refs.apply(&mut self.forward_refs);
            self.try_template_args = e.try_template_args;
            self.permit_forward = e.permit_forward;
            self.incomplete_tracking = e.incomplete_tracking;
            self.lambda_level = e.lambda_level;
            self.synthetic = e.synthetic;
            if let (Some(st), Some(out)) = (state, d.exit.name_state) {
                *st = out;
            }
            let r = d.result;
            if let Some(deep) = self.deep.as_deref_mut() {
                deep.done = done;
            }
            return r;
        }
        let base = deep.base + depth;
        let entry = self.snapshot(state.map(|s| *s));
        if let Some(deep) = self.deep.as_deref_mut() {
            deep.pending = Some(Call { goal, entry, base });
        }
        self.limit = 0;
        None
    }

    fn snapshot(&self, name_state: Option<NameState>) -> State {
        State {
            pos: self.pos,
            end: self.end,
            nodes: self.ast.nodes.len(),
            lists: self.ast.lists.len(),
            forward: self.ast.forward.len(),
            names: self.names.clone(),
            subs: self.subs.clone(),
            outer: self.outer.clone(),
            scoped: self.scoped.clone(),
            tparams: self.tparams.clone(),
            forward_refs: self.forward_refs.clone(),
            try_template_args: self.try_template_args,
            permit_forward: self.permit_forward,
            incomplete_tracking: self.incomplete_tracking,
            lambda_level: self.lambda_level,
            synthetic: self.synthetic,
            name_state,
        }
    }

    /// Back to `st`, the tree cut back to its lengths.
    fn restore(&mut self, st: &State) {
        self.pos = st.pos;
        self.end = st.end;
        self.ast.nodes.truncate(st.nodes);
        self.ast.meta.truncate(st.nodes);
        self.ast.lists.truncate(st.lists);
        self.ast.forward.truncate(st.forward);
        self.names.clone_from(&st.names);
        self.subs.clone_from(&st.subs);
        self.outer.clone_from(&st.outer);
        self.scoped.clone_from(&st.scoped);
        self.tparams.clone_from(&st.tparams);
        self.forward_refs.clone_from(&st.forward_refs);
        self.try_template_args = st.try_template_args;
        self.permit_forward = st.permit_forward;
        self.incomplete_tracking = st.incomplete_tracking;
        self.lambda_level = st.lambda_level;
        self.synthetic = st.synthetic;
    }

    /// Parses a name nested past [`NATIVE_DEPTH`], once a run has left a
    /// call for it ([`Parser::boundary`]). The thread's stack holds at
    /// most `NATIVE_DEPTH` levels at a time: a call that would go deeper
    /// is instead run here, by itself, from the parser as it was at the
    /// call, and the run that made it is run again from its start. The
    /// parse is deterministic, so that run makes the same calls in the
    /// same order, with the same tree so far; each time it reaches a call
    /// run here, it takes that call's result (and the parser after it, and
    /// the tree it built) and goes on, until it reaches a call not yet run
    /// (which runs next) or its end. The tree built is the one parsing on
    /// the thread's stack alone would build.
    ///
    /// A run is run again once per call it makes past its levels (twice,
    /// on a name that is deep but not wide), so the work is bounded
    /// ([`DEEP_WORK_PER_BYTE`]): a name built to make it large fails.
    #[cold]
    #[inline(never)]
    fn drive(&mut self) -> Option<NodeId> {
        let mut tasks: Vec<Task<'a>> = Vec::new();
        tasks.push(Task {
            goal: Goal::Whole,
            entry: State {
                end: self.s.len(),
                try_template_args: true,
                lambda_level: usize::MAX,
                ..State::default()
            },
            base: 0,
            depth: 0,
            done: Vec::new(),
        });
        let mut result = None;
        let mut name_state = None;
        loop {
            let deep = self.deep.as_deref_mut()?;
            if let Some(call) = deep.pending.take() {
                let top = tasks.last_mut()?;
                top.done = mem::take(&mut deep.done);
                deep.spent += call.entry.weight();
                tasks.push(Task {
                    goal: call.goal,
                    entry: call.entry,
                    base: call.base,
                    depth: 1,
                    done: Vec::new(),
                });
            } else {
                let task = tasks.pop()?;
                if tasks.is_empty() {
                    return result;
                }
                let e = &task.entry;
                let d = Done {
                    goal: task.goal,
                    result,
                    nodes: self.ast.nodes[e.nodes..].to_vec(),
                    meta: self.ast.meta[e.nodes..].to_vec(),
                    lists: self.ast.lists[e.lists..].to_vec(),
                    forward: self.ast.forward[e.forward..].to_vec(),
                    exit: Exit {
                        pos: self.pos,
                        end: self.end,
                        nodes: self.ast.nodes.len(),
                        names: Change::of(&e.names, &self.names),
                        subs: Change::of(&e.subs, &self.subs),
                        outer: Change::of(&e.outer, &self.outer),
                        scoped: self.scoped.clone(),
                        tparams: Change::of(&e.tparams, &self.tparams),
                        forward_refs: Change::of(&e.forward_refs, &self.forward_refs),
                        try_template_args: self.try_template_args,
                        permit_forward: self.permit_forward,
                        incomplete_tracking: self.incomplete_tracking,
                        lambda_level: self.lambda_level,
                        synthetic: self.synthetic,
                        name_state,
                    },
                };
                let deep = self.deep.as_deref_mut()?;
                deep.spent += d.weight();
                tasks.last_mut()?.done.push(d);
            }
            let top = tasks.last_mut()?;
            self.restore(&top.entry);
            let deep = self.deep.as_deref_mut()?;
            deep.spent += top.entry.weight();
            if deep.spent > self.s.len() * DEEP_WORK_PER_BYTE + (1 << 16) {
                return None;
            }
            deep.base = top.base;
            deep.done = mem::take(&mut top.done);
            deep.done_at = 0;
            self.depth = top.depth;
            self.limit = self.native_depth.min(MAX_DEPTH - top.base);
            name_state = top.entry.name_state;
            let goal = top.goal;
            result = self.call(goal, name_state.as_mut());
            // The run's work: the input it read, the nodes it built.
            let e = &tasks.last()?.entry;
            let work =
                self.pos.saturating_sub(e.pos) + self.ast.nodes.len().saturating_sub(e.nodes);
            self.deep.as_deref_mut()?.spent += work;
        }
    }

    /// `SaveTemplateParams`: `f` sees no enclosing template parameters.
    fn with_saved_template_params<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let tparams = mem::take(&mut self.tparams);
        let outer = mem::take(&mut self.outer);
        let r = f(self);
        self.tparams = tparams;
        self.outer = outer;
        r
    }

    /// `ScopedTemplateParamList`: `f` gets a fresh parameter list (by its
    /// index in `scoped`), pushed as the innermost scope.
    fn with_scoped_list<T>(&mut self, f: impl FnOnce(&mut Self, usize) -> T) -> T {
        let old = self.tparams.len();
        let idx = self.scoped.len();
        self.scoped.push(Vec::new());
        self.tparams.push(Tp::Scoped(idx));
        let r = f(self, idx);
        self.tparams.truncate(old);
        self.scoped.truncate(idx);
        r
    }

    fn tparam_list(&self, tp: Tp) -> Option<&[NodeId]> {
        match tp {
            Tp::Outer => Some(&self.outer),
            Tp::Scoped(i) => self.scoped.get(i).map(Vec::as_slice),
            Tp::Null => None,
        }
    }

    // -- Entry point --

    /// `<mangled-name>`, the whole input.
    pub fn parse(&mut self) -> Option<NodeId> {
        if self.s.len() > MAX_INPUT {
            return None;
        }
        let r = self.parse_whole();
        if self.deep.is_none() {
            return r;
        }
        let r = self.drive();
        // (Dropped here, not with the parser.)
        *self.deep = None;
        r
    }

    fn parse_whole(&mut self) -> Option<NodeId> {
        let alloc_token = self.consume_if(b"__alloc_token_");
        if alloc_token {
            let saved = self.pos;
            if self.parse_number(false).is_empty() || !self.consume_char(b'_') {
                self.pos = saved;
            }
        }
        if self.consume_if(b"_Z") || self.consume_if(b"__Z") {
            let mut enc = self.parse_encoding(true)?;
            if self.look(0) == b'.' {
                let suffix = &self.s[self.pos..self.end];
                enc = self.make(Node::DotSuffix {
                    prefix: enc,
                    suffix,
                })?;
                self.pos = self.end;
            }
            if alloc_token {
                enc = self.make(Node::DotSuffix {
                    prefix: enc,
                    suffix: b".alloc_token",
                })?;
            }
            if self.num_left() != 0 {
                return None;
            }
            return Some(enc);
        }
        if self.consume_if(b"___Z") || self.consume_if(b"____Z") {
            let enc = self.parse_encoding(true)?;
            if !self.consume_if(b"_block_invoke") {
                return None;
            }
            let require_number = self.consume_char(b'_');
            if self.parse_number(false).is_empty() && require_number {
                return None;
            }
            if self.look(0) == b'.' {
                self.pos = self.end;
            }
            if self.num_left() != 0 {
                return None;
            }
            return self.make(Node::SpecialName {
                special: b"invocation function for block in ",
                child: enc,
            });
        }
        let ty = self.parse_type()?;
        if self.num_left() != 0 {
            return None;
        }
        Some(ty)
    }
}
