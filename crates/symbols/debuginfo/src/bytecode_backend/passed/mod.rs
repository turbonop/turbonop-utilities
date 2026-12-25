//! What strings a file's methods pass to the methods they call, as far as
//! their code alone shows it: a string's constant, or an argument of the
//! caller's own, by whichever way it gets to the call.
//!
//! A method's code is followed by every path through it, its registers (or
//! its locals and operand stack) each holding whatever some path put there;
//! where paths meet, what either had. So nothing that can be passed is left
//! out: what isn't a string's constant or an argument is said to be
//! something else ([`Passed::others`]).

mod class;
mod dex;

use std::collections::{BTreeMap, BTreeSet};

use super::{Body, BytecodeInfo, Control, Handler, Member, Method, Named, index};

/// A method whose argument is wanted, wherever the file's methods call it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The method.
    pub callee: Callee,
    /// Which argument: how many slots of others are before it (the object's
    /// own first, unless the method is static; a `long`'s or `double`'s
    /// two).
    pub argument: u32,
}

/// A method that is called.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Callee {
    /// One of a class that the file needn't have, as it is called.
    Named {
        /// Its class: `java/lang/System`.
        class: String,
        /// Its name.
        name: String,
        /// Its descriptor.
        descriptor: String,
    },
    /// One of the file's: an index into
    /// [`Contents::methods`](super::Contents::methods).
    Own(u32),
}

/// A call of a [`Wanted`] method, and what it passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passed {
    /// The method that makes it: an index into
    /// [`Contents::methods`](super::Contents::methods).
    pub method: u32,
    /// Its offset in that method's instructions, in bytes.
    pub offset: u32,
    /// Which of the methods wanted it calls.
    pub wanted: usize,
    /// The strings it may pass, by the paths there.
    pub strings: Vec<String>,
    /// The caller's own arguments it may pass, each by its slot (as
    /// [`Wanted::argument`] is).
    pub arguments: Vec<u32>,
    /// Whether it may pass something else: read from a field, computed, given
    /// by another method.
    pub others: bool,
}

impl Passed {
    /// The call at `offset` of `method`, nothing known of what it passes.
    fn unknown(method: u32, offset: u32, wanted: usize) -> Self {
        Self {
            method,
            offset,
            wanted,
            strings: Vec::new(),
            arguments: Vec::new(),
            others: true,
        }
    }
}

/// Where what a register holds is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    /// A string's constant, by its number.
    Text(u32),
    /// The method's argument, by its slot.
    Argument(u32),
}

/// What a register may hold: one of the sources, or (`others`) anything
/// else. (Nothing at all: no path has put anything there.)
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Held {
    sources: BTreeSet<Source>,
    others: bool,
}

impl Held {
    /// How many sources are kept.
    const MOST: usize = 32;

    fn of(source: Source) -> Self {
        Self {
            sources: BTreeSet::from([source]),
            others: false,
        }
    }

    fn other() -> Self {
        Self {
            sources: BTreeSet::new(),
            others: true,
        }
    }

    /// Adds what `other` may hold; whether that is more.
    fn merge(&mut self, other: &Self) -> bool {
        let before = (self.sources.len(), self.others);
        self.others |= other.others;
        for &s in &other.sources {
            if self.sources.len() < Self::MOST {
                self.sources.insert(s);
            } else if !self.sources.contains(&s) {
                self.others = true;
            }
        }
        before != (self.sources.len(), self.others)
    }
}

/// What a method's registers and operand stack hold at a place in its code.
#[derive(Clone, Debug, Default)]
struct State {
    registers: Vec<Held>,
    /// (What is below the first isn't known.)
    stack: Vec<Held>,
}

impl State {
    fn pop(&mut self) -> Held {
        self.stack.pop().unwrap_or_else(Held::other)
    }

    fn set(&mut self, register: u32, held: Held) {
        if let Some(r) = self.registers.get_mut(register as usize) {
            *r = held;
        }
    }

    fn get(&self, register: u32) -> Held {
        let held = self.registers.get(register as usize);
        held.cloned().unwrap_or_else(Held::other)
    }

    /// Adds what `other` may hold; whether that is more.
    fn merge(&mut self, other: &Self) -> bool {
        let mut more = false;
        for (r, o) in self.registers.iter_mut().zip(&other.registers) {
            more |= r.merge(o);
        }
        // (As deep on every path, in code that a virtual machine takes.)
        let depth = self.stack.len().min(other.stack.len());
        more |= self.stack.len() > depth;
        self.stack.drain(..self.stack.len() - depth);
        let of_other = &other.stack[other.stack.len() - depth..];
        for (s, o) in self.stack.iter_mut().zip(of_other) {
            more |= s.merge(o);
        }
        more
    }
}

/// What a format's instructions do to a [`State`].
trait Machine {
    /// How many registers (or locals) there are.
    fn registers(&self) -> usize;
    /// The register that the method's first argument is in.
    fn first_argument(&self) -> usize;
    /// Does what the instruction at `offset` does.
    fn step(&self, offset: u32, state: &mut State);
    /// What the call at `offset` passes as its argument at `slot`.
    fn argument(&self, offset: u32, slot: u32, state: &State) -> Held;
}

/// How many registers may be looked at in following a method: enough for any
/// but one made to take forever, whose calls pass what isn't known.
const MOST_WORK: usize = 1 << 28;

/// What each of `calls` (its offset, and the slot of the argument wanted)
/// passes, in the code `body` as `machine` runs it.
fn follow(body: &Body, machine: &dyn Machine, calls: &[(u32, u32)]) -> Vec<Held> {
    let mut found = vec![Held::default(); calls.len()];
    let mut calls_at: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (c, (offset, _)) in calls.iter().enumerate() {
        calls_at.entry(*offset).or_default().push(c);
    }
    let mut start = State {
        registers: vec![Held::default(); machine.registers()],
        stack: Vec::new(),
    };
    let first = machine.first_argument();
    for (slot, r) in start.registers.iter_mut().skip(first).enumerate() {
        *r = Held::of(Source::Argument(index(slot)));
    }
    // What is held where paths come together, or part: at the start of each
    // run of instructions that only its first is jumped to.
    let mut states: BTreeMap<u32, State> = BTreeMap::from([(0, start)]);
    let mut starts: BTreeSet<u32> = BTreeSet::from([0]);
    starts.extend(body.handlers.iter().map(|h| h.handler));
    starts.extend(body.instructions.iter().flat_map(|i| &i.targets));
    let mut queue: BTreeSet<u32> = BTreeSet::from([0]);
    let mut work = 0usize;
    while let Some(at) = queue.pop_first() {
        let Some(mut state) = states.get(&at).cloned() else {
            continue;
        };
        let mut to = |offset: u32, state: &State| {
            let more = match states.entry(offset) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(state.clone());
                    true
                }
                std::collections::btree_map::Entry::Occupied(mut e) => e.get_mut().merge(state),
            };
            if more {
                queue.insert(offset);
            }
        };
        let run = body.instructions.partition_point(|i| i.offset < at);
        for i in &body.instructions[run..] {
            if i.offset != at && starts.contains(&i.offset) {
                to(i.offset, &state);
                break;
            }
            let covers = |h: &&Handler| h.start <= i.offset && i.offset < h.end;
            let handlers = body.handlers.iter().filter(covers);
            let mut caught = 0;
            for h in handlers {
                let thrown = State {
                    registers: state.registers.clone(),
                    stack: vec![Held::other()],
                };
                to(h.handler, &thrown);
                caught += 1;
            }
            work += (1 + caught) * (1 + state.registers.len()) + body.handlers.len();
            if work > MOST_WORK {
                return vec![Held::other(); calls.len()];
            }
            for &c in calls_at.get(&i.offset).map_or(&[][..], Vec::as_slice) {
                found[c].merge(&machine.argument(i.offset, calls[c].1, &state));
            }
            machine.step(i.offset, &mut state);
            for &t in &i.targets {
                to(t, &state);
            }
            let goes_on = match i.control {
                Control::Next | Control::Call | Control::Branch => true,
                Control::Switch { falls } => falls,
                Control::Jump | Control::Return | Control::Throw | Control::Data => false,
            };
            if !goes_on {
                break;
            }
        }
    }
    found
}

impl BytecodeInfo<'_> {
    /// Every call that the file's methods make of a method `wanted`, and what
    /// each passes as the argument wanted of it: by method, and in the order
    /// of its code. (A call no path comes to passes nothing.)
    pub fn passed(&self, wanted: &[Wanted]) -> Vec<Passed> {
        let methods = &self.contents().methods;
        let is = |from: &Method, named: &Named<'_>| -> Vec<usize> {
            let is = |w: &Wanted| match &w.callee {
                Callee::Named {
                    class,
                    name,
                    descriptor,
                } => named.name == name && named.class == class && named.descriptor == descriptor,
                Callee::Own(m) => {
                    let own = methods.get(*m as usize);
                    let is_like =
                        |m: &Method| m.simple == named.name && m.descriptor == named.descriptor;
                    own.is_some_and(is_like)
                        && matches!(self.member(from.class, named), Some(Member::Method(f)) if f == *m)
                }
            };
            let all = wanted.iter().enumerate();
            all.filter(|(_, w)| is(w)).map(|(i, _)| i).collect()
        };
        let names: BTreeSet<&str> = wanted
            .iter()
            .filter_map(|w| match &w.callee {
                Callee::Named { name, .. } => Some(name.as_str()),
                Callee::Own(m) => Some(methods.get(*m as usize)?.simple.as_str()),
            })
            .collect();
        let search = Search {
            names,
            is: &is,
            wanted,
        };
        let mut found = self.each_unit(|data, dex, methods| match dex {
            Some(at) => dex::passed(data, at, methods, &search),
            None => class::passed(data, methods, &search),
        });
        found.sort_by_key(|p| (p.method, p.offset, p.wanted));
        found
    }
}

/// What calls are looked for.
struct Search<'s> {
    /// The names of the methods wanted.
    names: BTreeSet<&'s str>,
    /// Which of those wanted what a method names is.
    is: &'s (dyn Fn(&Method, &Named<'_>) -> Vec<usize> + Sync),
    wanted: &'s [Wanted],
}

impl Search<'_> {
    /// What `calls` (each an offset, and the method wanted) of `method`
    /// pass.
    fn of(
        &self,
        method: u32,
        body: &Body,
        machine: &dyn Machine,
        calls: &[(u32, usize)],
        text: &dyn Fn(u32) -> Option<String>,
    ) -> Vec<Passed> {
        let slots = calls.iter().map(|&(at, w)| (at, self.wanted[w].argument));
        let held = follow(body, machine, &slots.collect::<Vec<_>>());
        let one = |(&(offset, wanted), held): (&(u32, usize), Held)| {
            let mut passed = Passed {
                others: held.others,
                ..Passed::unknown(method, offset, wanted)
            };
            for source in held.sources {
                match source {
                    Source::Argument(slot) => passed.arguments.push(slot),
                    Source::Text(t) => match text(t) {
                        Some(text) => passed.strings.push(text),
                        None => passed.others = true,
                    },
                }
            }
            passed.strings.sort_unstable();
            passed.strings.dedup();
            passed
        };
        calls.iter().zip(held).map(one).collect()
    }
}
