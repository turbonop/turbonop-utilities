// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Printing a tree nested deeper than the thread's stack may recurse (see
//! [`Printer::drive`]).

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::{self, ManuallyDrop};

use super::super::ast::NodeId;
use super::{MAX_DEPTH, MAX_OUTPUT, NO_PACK, Printer};

/// The most work (output and state copied) printing a tree nested past
/// [`super::NATIVE_DEPTH`] may take, beyond the printing itself.
const MAX_DEEP_WORK: usize = 1 << 24;

/// Charges `n` to a deep print's work.
fn deep_spent_extra(deep: &mut ManuallyDrop<Option<Box<Deep>>>, n: usize) {
    if let Some(deep) = deep.as_deref_mut() {
        deep.spent += n;
    }
}

/// What the printer prints, one level deeper (see [`Printer::boundary`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Goal {
    /// The whole tree, in full or short.
    Print(NodeId),
    TopShort(NodeId),
    Left(NodeId),
    Right(NodeId),
    Short(NodeId),
}

/// The printer's state but its output: at a call, or at its return.
#[derive(Clone, Debug, Default)]
struct State {
    out: usize,
    pack_index: u32,
    pack_max: u32,
    paren_depth: u32,
    inside_template: bool,
    failed: bool,
    /// The nodes being printed (guarded against cycles), at a call.
    guarded: Vec<NodeId>,
}

/// A call past a run's levels, for [`Printer::drive`] to run.
struct Call {
    goal: Goal,
    entry: State,
    /// The output before it (which printing may look at, and which the run
    /// that made it may change as it unwinds).
    prefix: Vec<u8>,
    /// The depth it is called from.
    base: u32,
}

/// A call [`Printer::drive`] has run: the printer after it, and what it
/// wrote.
struct Done {
    goal: Goal,
    exit: State,
    text: Vec<u8>,
}

/// A call [`Printer::drive`] is running, with the results of the calls
/// past its levels it has made so far.
struct Task {
    goal: Goal,
    entry: State,
    /// The output before it, for a call (else the run's own).
    prefix: Option<Vec<u8>>,
    base: u32,
    depth: u32,
    done: Vec<Done>,
}

/// The printer's state while [`Printer::drive`] prints a deep tree.
#[derive(Default)]
pub(super) struct Deep {
    /// The depth of this run's level 0.
    base: u32,
    /// The results of this run's calls past its levels, in call order, and
    /// how many it has made.
    done: Vec<Done>,
    done_at: usize,
    /// A call past this run's levels with no result yet: the run is
    /// unwinding (as if failed).
    pending: Option<Call>,
    /// Work so far (see [`MAX_DEEP_WORK`]).
    spent: usize,
}

impl Printer<'_, '_> {
    pub(super) fn top(&mut self, goal: Goal) {
        let start = self.out.len();
        self.call(goal);
        if self.deep.is_some() {
            self.drive(goal, start);
            // (Dropped here, not with the printer.)
            *self.deep = None;
        }
    }

    fn call(&mut self, goal: Goal) {
        match goal {
            Goal::Print(id) => self.print(id),
            Goal::TopShort(id) => self.short(id),
            Goal::Left(id) => self.left_inner(id),
            Goal::Right(id) => self.right_inner(id),
            Goal::Short(id) => self.short_inner(id),
        }
    }

    /// A call past this run's levels: failing past [`MAX_DEPTH`]; what
    /// [`Printer::drive`] has for it, if it has run it; else the call is
    /// left for it to run, and this run unwinds (as if it had failed).
    #[cold]
    #[inline(never)]
    pub(super) fn boundary(&mut self, goal: Goal) {
        if self.failed {
            return;
        }
        let depth = self.depth;
        let deep = match self.deep.as_deref_mut() {
            Some(deep) if deep.base + depth >= MAX_DEPTH => {
                self.failed = true;
                return;
            }
            Some(deep) => deep,
            None if depth >= MAX_DEPTH => {
                self.failed = true;
                return;
            }
            None => {
                self.deep = ManuallyDrop::new(Some(Box::default()));
                let Some(deep) = self.deep.as_deref_mut() else {
                    return;
                };
                deep
            }
        };
        if let Some(d) = deep.done.get(deep.done_at) {
            deep.done_at += 1;
            deep.spent += d.text.len() + 1;
            debug_assert_eq!(d.goal, goal);
            if self.out.len() + d.text.len() > MAX_OUTPUT {
                self.failed = true;
                return;
            }
            self.out.extend_from_slice(&d.text);
            let e = &d.exit;
            self.pack_index = e.pack_index;
            self.pack_max = e.pack_max;
            self.paren_depth = e.paren_depth;
            self.inside_template = e.inside_template;
            self.failed = e.failed;
            return;
        }
        let base = deep.base + depth;
        let entry = self.snapshot(true);
        let prefix = self.out.clone();
        if let Some(deep) = self.deep.as_deref_mut() {
            deep.spent += prefix.len();
            deep.pending = Some(Call {
                goal,
                entry,
                prefix,
                base,
            });
        }
        self.limit = 0;
        self.failed = true;
    }

    fn snapshot(&self, guards: bool) -> State {
        let guarded = if guards {
            (0..self.printing.len())
                .filter(|&i| self.printing[i])
                .filter_map(|i| NodeId::try_from(i).ok())
                .collect()
        } else {
            Vec::new()
        };
        State {
            out: self.out.len(),
            pack_index: self.pack_index,
            pack_max: self.pack_max,
            paren_depth: self.paren_depth,
            inside_template: self.inside_template,
            failed: self.failed,
            guarded,
        }
    }

    /// Prints a tree nested past [`super::NATIVE_DEPTH`], once a run has left a
    /// call for it ([`Printer::boundary`]); as `Parser::drive` parses a
    /// name nested that deep. The thread's stack holds at most
    /// `NATIVE_DEPTH` levels at a time: a call that would go deeper is
    /// instead run here, by itself, from the printer as it was at the
    /// call, and the run that made it is run again from its start. Printing
    /// is deterministic, so that run makes the same calls in the same
    /// order, with the same output so far; each time it reaches a call run
    /// here, it takes what that call wrote (and the printer after it) and
    /// goes on, until it reaches a call not yet run (which runs next) or
    /// its end. The output is what printing on the thread's stack alone
    /// would write. The work is bounded ([`MAX_DEEP_WORK`]).
    #[cold]
    #[inline(never)]
    fn drive(&mut self, root: Goal, start: usize) {
        let mut tasks = vec![Task {
            goal: root,
            entry: State {
                out: start,
                pack_index: NO_PACK,
                pack_max: NO_PACK,
                ..State::default()
            },
            prefix: None,
            base: 0,
            depth: 0,
            done: Vec::new(),
        }];
        loop {
            let Some(deep) = self.deep.as_deref_mut() else {
                return;
            };
            if let Some(call) = deep.pending.take() {
                let Some(top) = tasks.last_mut() else {
                    return;
                };
                top.done = mem::take(&mut deep.done);
                deep.spent += call.entry.guarded.len() + self.printing.len() / 8 + 1;
                tasks.push(Task {
                    goal: call.goal,
                    entry: call.entry,
                    prefix: Some(call.prefix),
                    base: call.base,
                    depth: 1,
                    done: Vec::new(),
                });
            } else {
                let Some(task) = tasks.pop() else {
                    return;
                };
                let Some(parent) = tasks.last_mut() else {
                    return;
                };
                let text = self.out[task.entry.out..].to_vec();
                deep.spent += text.len() + 1;
                parent.done.push(Done {
                    goal: task.goal,
                    exit: self.snapshot(false),
                    text,
                });
            }
            let Some(top) = tasks.last_mut() else {
                return;
            };
            // Back to the printer at the call.
            let e = &top.entry;
            match &top.prefix {
                Some(prefix) => {
                    self.out.clone_from(prefix);
                    deep_spent_extra(&mut self.deep, prefix.len());
                }
                None => self.out.truncate(e.out),
            }
            self.pack_index = e.pack_index;
            self.pack_max = e.pack_max;
            self.paren_depth = e.paren_depth;
            self.inside_template = e.inside_template;
            self.failed = e.failed;
            self.printing.fill(false);
            for &g in &e.guarded {
                self.printing[g as usize] = true;
            }
            let Some(deep) = self.deep.as_deref_mut() else {
                return;
            };
            deep.spent += self.printing.len() / 8 + 1;
            if deep.spent > MAX_DEEP_WORK {
                self.failed = true;
                return;
            }
            deep.base = top.base;
            deep.done = mem::take(&mut top.done);
            deep.done_at = 0;
            self.depth = top.depth;
            self.limit = self.native_depth.min(MAX_DEPTH - top.base);
            let goal = top.goal;
            self.call(goal);
        }
    }
}
