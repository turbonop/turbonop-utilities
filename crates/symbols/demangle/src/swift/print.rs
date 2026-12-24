// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Prints a demangling tree as `swift-demangle` does (Swift's
//! `NodePrinter`).
//!
//! Swift's printer assumes the trees its demangler builds; here a child
//! that isn't there reads as a sentinel that makes the output invalid (an
//! empty string, so the caller shows the mangled name, as Swift does when
//! its printer gives up), rather than undefined behavior.

mod entities;
mod nodes;
mod specializations;
mod types;
mod words;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::mem::{self, ManuallyDrop};

use super::demangler::{MANGLING_MODULE_OBJC, STDLIB_NAME, VALUE_WITNESSES};
use super::kinds::Kind;
use super::node::{NodeId, Payload, Tree};

use specializations::specialization;
use words::{accessor_name, fixed_text, is_text_kind, prefix_then_child};

/// Swift's `DemangleOptions`.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub synthesize_sugar_on_types: bool,
    pub qualify_entities: bool,
    pub display_extension_contexts: bool,
    pub display_unmangled_suffix: bool,
    pub display_module_names: bool,
    pub display_generic_specializations: bool,
    pub display_protocol_conformances: bool,
    pub display_where_clauses: bool,
    pub display_entity_types: bool,
    pub display_local_name_contexts: bool,
    pub shorten_partial_apply: bool,
    pub shorten_thunk: bool,
    pub shorten_value_witness: bool,
    pub shorten_archetype: bool,
    pub show_private_discriminators: bool,
    pub show_function_argument_types: bool,
    pub display_debugger_generated_module: bool,
    pub display_stdlib_module: bool,
    pub display_objc_module: bool,
    pub print_for_type_name: bool,
    pub show_async_resume_partial: bool,
    pub show_closure_signature: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            synthesize_sugar_on_types: false,
            qualify_entities: true,
            display_extension_contexts: true,
            display_unmangled_suffix: true,
            display_module_names: true,
            display_generic_specializations: true,
            display_protocol_conformances: true,
            display_where_clauses: true,
            display_entity_types: true,
            display_local_name_contexts: true,
            shorten_partial_apply: false,
            shorten_thunk: false,
            shorten_value_witness: false,
            shorten_archetype: false,
            show_private_discriminators: true,
            show_function_argument_types: true,
            display_debugger_generated_module: true,
            display_stdlib_module: true,
            display_objc_module: true,
            print_for_type_name: false,
            show_async_resume_partial: true,
            show_closure_signature: true,
        }
    }
}

impl Options {
    /// The options `swift-demangle` uses by default: Swift's defaults, with
    /// sugar (`[T]`, `T?`, ...).
    pub fn swift_demangle() -> Self {
        Self {
            synthesize_sugar_on_types: true,
            ..Self::default()
        }
    }

    /// Swift's `SimplifiedUIDemangleOptions` (`swift-demangle -simplified`).
    pub fn simplified() -> Self {
        Self {
            synthesize_sugar_on_types: true,
            qualify_entities: true,
            display_extension_contexts: false,
            display_unmangled_suffix: false,
            display_module_names: false,
            display_generic_specializations: false,
            display_protocol_conformances: false,
            display_where_clauses: false,
            display_entity_types: false,
            shorten_partial_apply: true,
            shorten_thunk: true,
            shorten_value_witness: true,
            shorten_archetype: true,
            show_private_discriminators: false,
            show_function_argument_types: false,
            show_async_resume_partial: false,
            ..Self::default()
        }
    }
}

/// Swift's `genericParameterName`: `A`, `B`, ..., `Z`, `BA`, ... and the
/// depth if it isn't 0.
pub fn generic_parameter_name(out: &mut String, depth: u64, mut index: u64) {
    loop {
        out.push((b'A' + (index % 26) as u8) as char);
        index /= 26;
        if index == 0 {
            break;
        }
    }
    if depth != 0 {
        let _ = write!(out, "{depth}");
    }
}

/// The deepest the printer goes (Swift's `NodePrinter::MaxDepth`).
pub const MAX_DEPTH: u32 = 768;

/// How many levels of nesting the printer recurses through on the
/// thread's stack (a constant bound on what that takes; real names nest
/// far less). Deeper levels: see `Printer::drive`.
pub const NATIVE_DEPTH: u32 = if cfg!(debug_assertions) { 12 } else { 128 };

/// The most work (output copied) printing a name nested past
/// [`NATIVE_DEPTH`] may take, beyond the printing itself.
const MAX_DEEP_WORK: usize = 16 * MAX_OUTPUT;

/// How deeply symbols nested in specializations are demangled.
pub const MAX_NESTING: u32 = 4;

/// The most output one name may produce.
pub const MAX_OUTPUT: usize = 1 << 20;

/// A child that isn't there.
const MISSING: NodeId = NodeId::MAX;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SugarType {
    None,
    Optional,
    ImplicitlyUnwrappedOptional,
    Array,
    Dictionary,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypePrinting {
    NoType,
    WithColon,
    FunctionStyle,
}

/// The printer's state but its output: at a call, or at its return.
#[derive(Clone, Copy)]
struct State {
    /// The output's length.
    out: usize,
    options: Options,
    specialization_prefix_printed: bool,
    valid: bool,
}

/// A call to `print` past a run's levels, for [`Printer::drive`] to run.
struct Call {
    n: NodeId,
    depth: u32,
    as_prefix_context: bool,
    entry: State,
    /// The output before it (which the run that made the call may change
    /// as it unwinds).
    prefix: String,
}

/// A call [`Printer::drive`] has run: what it returned, the printer after
/// it, and what it wrote.
struct Done {
    n: NodeId,
    result: Option<NodeId>,
    exit: State,
    text: String,
}

/// A call [`Printer::drive`] is running (or the root), with the results
/// of the calls past its levels it has made so far.
struct Task {
    call: Option<(NodeId, u32, bool)>,
    entry: State,
    prefix: Option<String>,
    done: Vec<Done>,
}

/// The printer's state while [`Printer::drive`] prints a deep tree.
#[derive(Default)]
struct Deep {
    /// The results of this run's calls past its levels, in call order, and
    /// how many it has made.
    done: Vec<Done>,
    done_at: usize,
    /// A call past this run's levels with no result yet: the run is
    /// unwinding (every call returning at once).
    pending: Option<Call>,
    /// Work so far (see [`MAX_DEEP_WORK`]).
    spent: usize,
}

/// Swift's `NodePrinter`.
pub struct Printer<'t> {
    pub(crate) tree: &'t Tree,
    pub(crate) out: String,
    pub(crate) options: Options,
    pub(crate) specialization_prefix_printed: bool,
    pub(crate) valid: bool,
    /// How many names this one is nested in (the symbols specializations
    /// name are demangled in turn).
    pub(crate) nesting: u32,
    /// Levels of nesting of this run (on the thread's stack).
    level: u32,
    /// How many there may be before a call goes to [`Printer::boundary`]:
    /// `native_depth`, or 0 once a run is unwinding.
    limit: u32,
    /// [`NATIVE_DEPTH`], fewer for a nested symbol's printer (which runs
    /// on top of this one's levels), or fewer for testing.
    pub(crate) native_depth: u32,
    /// Only while printing a deep tree, which takes it back before
    /// returning. (Not dropped with the printer: a field to drop makes
    /// every name slower.)
    deep: ManuallyDrop<Option<Box<Deep>>>,
}

impl<'t> Printer<'t> {
    pub fn new(tree: &'t Tree, options: Options) -> Self {
        Self {
            tree,
            out: String::new(),
            options,
            specialization_prefix_printed: false,
            valid: true,
            nesting: 0,
            level: 0,
            limit: NATIVE_DEPTH,
            native_depth: NATIVE_DEPTH,
            deep: ManuallyDrop::new(None),
        }
    }

    /// Recurses at most `n` (at least 1) levels on the thread's stack.
    pub fn set_native_depth(&mut self, n: u32) {
        self.native_depth = n.max(1);
        self.limit = self.native_depth;
    }

    /// Prints the tree from `root`; the text, or empty if the tree can't be
    /// printed (Swift's `printRoot` and `takeString`).
    pub fn print_root(mut self, root: NodeId) -> String {
        self.valid = true;
        self.print(root, 0, false);
        if self.deep.is_some() {
            self.drive(root);
            // (Dropped here, not with the printer.)
            *self.deep = None;
        }
        if self.valid && self.out.len() <= MAX_OUTPUT {
            self.out
        } else {
            String::new()
        }
    }

    pub(crate) fn k(&self, n: NodeId) -> Kind {
        if n == MISSING {
            Kind::UnknownIndex
        } else {
            self.tree.kind(n)
        }
    }

    pub(crate) fn nc(&self, n: NodeId) -> usize {
        if n == MISSING {
            0
        } else {
            self.tree.num_children(n)
        }
    }

    /// Child `i`; if there isn't one, the output is invalid.
    pub(crate) fn c(&mut self, n: NodeId, i: usize) -> NodeId {
        if n != MISSING
            && let Some(c) = self.tree.child(n, i)
        {
            return c;
        }
        self.valid = false;
        MISSING
    }

    pub(crate) fn first(&mut self, n: NodeId) -> NodeId {
        self.c(n, 0)
    }

    pub(crate) fn last(&mut self, n: NodeId) -> NodeId {
        let num = self.nc(n);
        match num.checked_sub(1) {
            Some(i) => self.c(n, i),
            None => {
                self.valid = false;
                MISSING
            }
        }
    }

    pub(crate) fn children(&self, n: NodeId) -> &'t [NodeId] {
        if n == MISSING {
            &[]
        } else {
            self.tree.children(n)
        }
    }

    pub(crate) fn text(&self, n: NodeId) -> &'t str {
        if n == MISSING { "" } else { self.tree.text(n) }
    }

    pub(crate) fn has_text(&self, n: NodeId) -> bool {
        n != MISSING && self.tree.has_text(n)
    }

    pub(crate) fn index(&self, n: NodeId) -> u64 {
        if n == MISSING { 0 } else { self.tree.index(n) }
    }

    pub(crate) fn has_index(&self, n: NodeId) -> bool {
        n != MISSING && self.tree.has_index(n)
    }

    pub(crate) fn has_children(&self, n: NodeId) -> bool {
        self.nc(n) != 0
    }

    pub(crate) fn s(&mut self, t: &str) {
        if self.out.len() <= MAX_OUTPUT {
            self.out.push_str(t);
        } else {
            self.valid = false;
        }
    }

    pub(crate) fn num(&mut self, n: u64) {
        let _ = write!(self.out, "{n}");
    }

    pub(crate) fn snum(&mut self, n: i64) {
        let _ = write!(self.out, "{n}");
    }

    /// Swift's `DemanglerPrinter::writeHex`: uppercase, no prefix.
    pub(crate) fn hex(&mut self, n: u64) {
        let _ = write!(self.out, "{n:X}");
    }

    /// Swift's `QuotedString`.
    pub(crate) fn quoted(&mut self, v: &str) {
        let mut s = String::with_capacity(v.len() + 2);
        s.push('"');
        for &c in v.as_bytes() {
            match c {
                b'\\' => s.push_str("\\\\"),
                b'\t' => s.push_str("\\t"),
                b'\n' => s.push_str("\\n"),
                b'\r' => s.push_str("\\r"),
                b'"' => s.push_str("\\\""),
                0 => s.push_str("\\0"),
                c if !(0x20..0x7F).contains(&c) => {
                    let _ = write!(s, "\\x{c:02X}");
                }
                c => s.push(c as char),
            }
        }
        s.push('"');
        self.s(&s);
    }

    pub(crate) fn print_symbolic_reference_payload(&mut self, n: NodeId) {
        if n == MISSING {
            return;
        }
        match self.tree.payload(n) {
            Payload::RemoteAddress(a, _) => self.hex(a),
            Payload::Index(i) => self.hex(i),
            _ => {}
        }
    }

    pub(crate) fn print_children(&mut self, n: NodeId, depth: u32, sep: Option<&str>) {
        let children = self.children(n);
        for (i, &c) in children.iter().enumerate() {
            self.print(c, depth + 1, false);
            if let Some(sep) = sep
                && i + 1 != children.len()
            {
                self.s(sep);
            }
        }
    }

    pub(crate) fn first_child_of_kind(&self, n: NodeId, kind: Kind) -> Option<NodeId> {
        self.children(n)
            .iter()
            .copied()
            .find(|&c| self.k(c) == kind)
    }

    /// The name of value witness `i`.
    pub(crate) fn value_witness_name(i: u64) -> Option<&'static str> {
        VALUE_WITNESSES.get(i as usize).map(|(_, n)| *n)
    }
}

impl Printer<'_> {
    /// Prints child `i` of `n`, one level deeper.
    fn pc(&mut self, n: NodeId, i: usize, depth: u32) {
        let c = self.c(n, i);
        self.print(c, depth + 1, false);
    }

    /// Swift's `NodePrinter::print`: prints `n`, and returns the context
    /// that's left to print after it (`asPrefixContext`).
    pub(crate) fn print(
        &mut self,
        n: NodeId,
        depth: u32,
        as_prefix_context: bool,
    ) -> Option<NodeId> {
        // (Swift's depth limit.)
        if depth > MAX_DEPTH {
            self.s("<<too complex>>");
            return None;
        }
        if self.level >= self.limit {
            return self.boundary(n, depth, as_prefix_context);
        }
        self.level += 1;
        let r = self.print_inner(n, depth, as_prefix_context);
        self.level -= 1;
        r
    }

    fn state(&self) -> State {
        State {
            out: self.out.len(),
            options: self.options,
            specialization_prefix_printed: self.specialization_prefix_printed,
            valid: self.valid,
        }
    }

    /// A call to `print` past this run's levels: what [`Printer::drive`]
    /// has for it, if it has run it; else the call is left for it to run,
    /// and this run unwinds (every call to `print` returning at once).
    #[cold]
    #[inline(never)]
    fn boundary(&mut self, n: NodeId, depth: u32, as_prefix_context: bool) -> Option<NodeId> {
        let deep = match self.deep.as_deref_mut() {
            Some(deep) if deep.pending.is_some() => return None,
            Some(deep) => deep,
            None => {
                self.deep = ManuallyDrop::new(Some(Box::default()));
                self.deep.as_deref_mut()?
            }
        };
        if let Some(d) = deep.done.get(deep.done_at) {
            deep.done_at += 1;
            deep.spent += d.text.len() + 1;
            debug_assert_eq!(d.n, n);
            self.out.push_str(&d.text);
            self.options = d.exit.options;
            self.specialization_prefix_printed = d.exit.specialization_prefix_printed;
            self.valid = d.exit.valid;
            return d.result;
        }
        let entry = self.state();
        let prefix = self.out.clone();
        if let Some(deep) = self.deep.as_deref_mut() {
            deep.spent += prefix.len() + 1;
            deep.pending = Some(Call {
                n,
                depth,
                as_prefix_context,
                entry,
                prefix,
            });
        }
        self.limit = 0;
        None
    }

    /// Prints a tree nested past [`NATIVE_DEPTH`], once a run has left a
    /// call for it ([`Printer::boundary`]). The thread's stack holds at
    /// most `NATIVE_DEPTH` levels at a time: a call that would go deeper
    /// is instead run here, by itself, from the printer as it was at the
    /// call, and the run that made it is run again from its start.
    /// Printing is deterministic, so that run makes the same calls in the
    /// same order with the same output so far; each time it reaches a call
    /// run here, it takes what the call wrote (and the printer after it)
    /// and goes on, until it reaches a call not yet run (which runs next)
    /// or its end. The output is what printing on the thread's stack alone
    /// would write. The work is bounded ([`MAX_DEEP_WORK`]).
    #[cold]
    #[inline(never)]
    fn drive(&mut self, root: NodeId) {
        let mut tasks = alloc::vec![Task {
            call: None,
            entry: State {
                out: 0,
                options: self.options,
                specialization_prefix_printed: false,
                valid: true,
            },
            prefix: Some(String::new()),
            done: Vec::new(),
        }];
        let mut result = None;
        loop {
            let Some(deep) = self.deep.as_deref_mut() else {
                return;
            };
            if let Some(call) = deep.pending.take() {
                let Some(top) = tasks.last_mut() else {
                    return;
                };
                top.done = mem::take(&mut deep.done);
                tasks.push(Task {
                    call: Some((call.n, call.depth, call.as_prefix_context)),
                    entry: call.entry,
                    prefix: Some(call.prefix),
                    done: Vec::new(),
                });
            } else {
                let Some(task) = tasks.pop() else {
                    return;
                };
                let (Some((n, _, _)), Some(parent)) = (task.call, tasks.last_mut()) else {
                    return;
                };
                let text = String::from(self.out.get(task.entry.out..).unwrap_or(""));
                deep.spent += text.len() + 1;
                parent.done.push(Done {
                    n,
                    result,
                    exit: self.state(),
                    text,
                });
            }
            let Some(top) = tasks.last_mut() else {
                return;
            };
            if let Some(prefix) = &top.prefix {
                self.out.clone_from(prefix);
            }
            self.out.truncate(top.entry.out);
            self.options = top.entry.options;
            self.specialization_prefix_printed = top.entry.specialization_prefix_printed;
            self.valid = top.entry.valid;
            let Some(deep) = self.deep.as_deref_mut() else {
                return;
            };
            deep.spent += self.out.len() / 8 + 1;
            if deep.spent > MAX_DEEP_WORK {
                self.valid = false;
                return;
            }
            deep.done = mem::take(&mut top.done);
            deep.done_at = 0;
            self.limit = self.native_depth;
            let start = self.out.len();
            result = match top.call {
                Some((n, depth, apc)) => {
                    self.level = 1;
                    self.print_inner(n, depth, apc)
                }
                None => {
                    self.level = 0;
                    self.print(root, 0, false)
                }
            };
            let work = self.out.len().saturating_sub(start);
            if let Some(deep) = self.deep.as_deref_mut() {
                deep.spent += work;
            }
        }
    }

    fn print_inner(&mut self, n: NodeId, depth: u32, as_prefix_context: bool) -> Option<NodeId> {
        if n == MISSING {
            self.valid = false;
            return None;
        }
        if self.out.len() > MAX_OUTPUT {
            self.valid = false;
            return None;
        }
        let kind = self.k(n);
        if let Some(prefix) = prefix_then_child(kind) {
            self.s(prefix);
            self.pc(n, 0, depth);
            return None;
        }
        if let Some(t) = fixed_text(kind, &self.options) {
            self.s(t);
            return None;
        }
        if is_text_kind(kind) {
            let t = self.text(n);
            self.s(t);
            return None;
        }
        if let Some(name) = accessor_name(kind) {
            let c = self.first(n);
            return self.print_abstract_storage(c, depth, as_prefix_context, name);
        }
        if let Some((description, param_prefix)) = specialization(kind) {
            self.print_specialization_prefix(n, description, depth, param_prefix);
            return None;
        }
        self.print_other(n, kind, depth, as_prefix_context)
    }
}
