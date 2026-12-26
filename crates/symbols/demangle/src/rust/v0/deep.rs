// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Follows the LLVM Project's demangler (see LICENSE-LLVM at the crate root).

//! Printing a name nested deeper than the thread's stack may recurse (see
//! [`Printer::drive`]).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::{self, ManuallyDrop};

use super::super::{MAX_DEPTH, MAX_OUTPUT};
use super::Printer;

/// The most work (output copied) a name nested past
/// [`super::super::NATIVE_DEPTH`] may
/// take, beyond the printing itself: this much per byte of the name (and
/// a few times the most output).
const DEEP_WORK_PER_BYTE: usize = 64;

/// A production called one level deeper (see `Printer::boundary`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Goal {
    Path { in_type: bool, leave_open: bool },
    Ty,
    Konst,
}

/// The printer's state but its output: at a call, or at its return.
#[derive(Clone, Copy, Debug)]
struct State {
    pos: usize,
    /// The output's length.
    out: usize,
    print: bool,
    error: bool,
    bound_lifetimes: u64,
}

/// A call past a run's levels, for `Printer::drive` to run.
struct Call {
    goal: Goal,
    entry: State,
    /// The depth it is called from.
    base: u32,
}

/// A call `Printer::drive` has run: what it returned, the printer after
/// it, and what it wrote.
struct Done {
    goal: Goal,
    open: bool,
    exit: State,
    text: String,
}

/// A call `Printer::drive` is running (or the whole name), with the
/// results of the calls past its levels it has made so far.
struct Task {
    goal: Option<Goal>,
    entry: State,
    base: u32,
    depth: u32,
    done: Vec<Done>,
}

/// The printer's state while `Printer::drive` prints a deep name.
#[derive(Default)]
pub(super) struct Deep {
    /// The depth of this run's level 0.
    base: u32,
    /// The results of this run's calls past its levels, in call order, and
    /// how many it has made.
    done: Vec<Done>,
    done_at: usize,
    /// A call past this run's levels with no result yet: the run is
    /// unwinding (as if in error, which writes nothing).
    pending: Option<Call>,
    /// Work so far (see [`DEEP_WORK_PER_BYTE`]).
    spent: usize,
}

impl Printer<'_, '_> {
    pub(super) fn call(&mut self, goal: Goal) -> bool {
        match goal {
            Goal::Path {
                in_type,
                leave_open,
            } => self.path_inner(in_type, leave_open),
            Goal::Ty => {
                self.ty_inner();
                false
            }
            Goal::Konst => {
                self.konst_inner();
                false
            }
        }
    }

    fn state(&self) -> State {
        State {
            pos: self.pos,
            out: self.out.len(),
            print: self.print,
            error: self.error,
            bound_lifetimes: self.bound_lifetimes,
        }
    }

    /// A call past this run's levels: an error past [`MAX_DEPTH`]; what
    /// `Printer::drive` has for it, if it has run it; else the call is
    /// left for it to run, and this run unwinds (as if in error, which
    /// writes nothing more).
    #[cold]
    #[inline(never)]
    pub(super) fn boundary(&mut self, goal: Goal) -> bool {
        if self.error {
            return false;
        }
        let depth = self.depth;
        let deep = match self.deep.as_deref_mut() {
            Some(deep) if deep.base + depth < MAX_DEPTH => deep,
            None if depth < MAX_DEPTH => {
                self.deep = ManuallyDrop::new(Some(Box::default()));
                let Some(deep) = self.deep.as_deref_mut() else {
                    return false;
                };
                deep
            }
            _ => {
                self.error = true;
                return false;
            }
        };
        if let Some(d) = deep.done.get(deep.done_at) {
            deep.done_at += 1;
            deep.spent += d.text.len() + 1;
            debug_assert_eq!(d.goal, goal);
            self.out.push_str(&d.text);
            self.pos = d.exit.pos;
            self.print = d.exit.print;
            self.error = d.exit.error;
            self.bound_lifetimes = d.exit.bound_lifetimes;
            return d.open;
        }
        let base = deep.base + depth;
        let entry = self.state();
        if let Some(deep) = self.deep.as_deref_mut() {
            deep.pending = Some(Call { goal, entry, base });
        }
        self.limit = 0;
        self.error = true;
        false
    }

    /// Prints a name nested past [`super::super::NATIVE_DEPTH`], once a run has left a
    /// call for it (`Printer::boundary`): the thread's stack holds at most
    /// `NATIVE_DEPTH` levels at a time. A call that would go deeper is
    /// instead run here, by itself, from the printer as it was at the
    /// call, and the run that made it is run again from its start.
    /// Printing is deterministic, so that run makes the same calls in the
    /// same order with the same output so far; each time it reaches a call
    /// run here, it takes what the call wrote (and the printer after it)
    /// and goes on, until it reaches a call not yet run (which runs next)
    /// or its end. The output is what printing on the thread's stack alone
    /// would write. The work is bounded ([`DEEP_WORK_PER_BYTE`]).
    #[cold]
    #[inline(never)]
    pub(super) fn drive(&mut self) {
        let mut tasks = alloc::vec![Task {
            goal: None,
            entry: State {
                pos: 0,
                out: self.start,
                print: true,
                error: false,
                bound_lifetimes: 0,
            },
            base: 0,
            depth: 0,
            done: Vec::new(),
        }];
        let mut open = false;
        // (Output can be far longer than the name: backrefs repeat.)
        let budget = self.input.len() * DEEP_WORK_PER_BYTE + 8 * MAX_OUTPUT;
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
                    goal: Some(call.goal),
                    entry: call.entry,
                    base: call.base,
                    depth: 1,
                    done: Vec::new(),
                });
            } else {
                let Some(task) = tasks.pop() else {
                    return;
                };
                let (Some(goal), Some(parent)) = (task.goal, tasks.last_mut()) else {
                    return;
                };
                let text = String::from(&self.out[task.entry.out..]);
                deep.spent += text.len() + 1;
                parent.done.push(Done {
                    goal,
                    open,
                    exit: self.state(),
                    text,
                });
            }
            let Some(top) = tasks.last_mut() else {
                return;
            };
            let e = top.entry;
            self.out.truncate(e.out);
            self.pos = e.pos;
            self.print = e.print;
            self.error = e.error;
            self.bound_lifetimes = e.bound_lifetimes;
            let Some(deep) = self.deep.as_deref_mut() else {
                return;
            };
            deep.spent += 1;
            if deep.spent > budget {
                self.error = true;
                return;
            }
            deep.base = top.base;
            deep.done = mem::take(&mut top.done);
            deep.done_at = 0;
            self.depth = top.depth;
            self.limit = self.native_depth.min(MAX_DEPTH - top.base);
            open = match top.goal {
                Some(goal) => self.call(goal),
                None => {
                    self.whole();
                    false
                }
            };
            // The run's work: what it read and wrote.
            let work = self.pos.abs_diff(e.pos) + (self.out.len() - e.out);
            if let Some(deep) = self.deep.as_deref_mut() {
                deep.spent += work;
            }
        }
    }
}
