//! What exception handling costs a WebAssembly module's functions, in
//! either encoding: `try` with its `catch`es (or `delegate`), and
//! `try_table`, whose handlers are at labels.
//!
//! A runtime unwinds the stack itself, so there is no unwind information as
//! other formats have it. What there is instead is code:
//!
//! - the instructions that say what is caught (`try`, `catch`, `catch_all`,
//!   `delegate`, `try_table`, and the `end` of each `try`): counted as
//!   unwind information;
//! - the handlers: the code that only an exception leads to. A function's
//!   blocks nest, and only a `loop` is branched back to, so one pass over
//!   them finds it exactly.
//!
//! Not counted: the tables in its data that C++'s personality routine
//! reads (nothing in a linked module says where they are), its tags, and
//! its instructions that throw.

use rustc_hash::{FxHashMap, FxHashSet};
use turbonop_wasm::Module;
use turbonop_wasm_isa::code::{self, Catch, Imm};

use crate::xref::Xref;

/// What a function's exception handling is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Handling {
    /// The bytes of the instructions that say what is caught.
    trying: u64,
    /// The bytes of the code only an exception leads to.
    handlers: u64,
    /// Whether, but in its handlers, it throws, or calls what may: through
    /// a table or a reference.
    throws: bool,
    /// The functions it calls, but in its handlers.
    calls: Vec<u32>,
}

/// Whether a place in the code is reached: `normally`, or at all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reached {
    normally: bool,
    at_all: bool,
}

impl Reached {
    const NOT: Self = Self {
        normally: false,
        at_all: false,
    };

    fn or(self, other: Self) -> Self {
        Self {
            normally: self.normally || other.normally,
            at_all: self.at_all || other.at_all,
        }
    }

    /// What an exception thrown here leads to.
    fn by_exception(self) -> Self {
        Self {
            normally: false,
            at_all: self.at_all,
        }
    }
}

/// A block open where the code is being read.
struct Block {
    kind: Kind,
    /// How it was entered.
    entry: Reached,
    /// How its end is reached, by what is read so far of it.
    end: Reached,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Block,
    Loop,
    /// An `if` with no `else` yet.
    If,
    /// A `try`, or a `try_table`.
    Try,
}

/// The exception handling of the function of `body` (after its size);
/// `None` if its code can't all be read.
fn handling(body: &[u8]) -> Option<Handling> {
    let mut out = Handling::default();
    let start = code::locals(body).ok()?.code_start;
    let code = body.get(start..)?;
    let always = Reached {
        normally: true,
        at_all: true,
    };
    // (The function itself is a block.)
    let mut blocks = vec![Block {
        kind: Kind::Block,
        entry: always,
        end: Reached::NOT,
    }];
    let mut now = always;
    for (at, instruction) in code::instructions(code) {
        let instruction = instruction.ok()?;
        let immediates = instruction.immediates_in(code.get(at..)?);
        let opcode = instruction.opcode();
        let length = instruction.len() as u64;
        let here = now;
        let mut trying = false;
        let mut open = |kind| {
            blocks.push(Block {
                kind,
                entry: here,
                end: Reached::NOT,
            });
        };
        match (opcode.prefix(), opcode.code()) {
            (0, 0x02) => open(Kind::Block),
            (0, 0x03) => open(Kind::Loop),
            (0, 0x04) => open(Kind::If),
            // try
            (0, 0x06) => {
                trying = true;
                open(Kind::Try);
            }
            // try_table: its labels are counted from outside it.
            (0, 0x1F) => {
                trying = true;
                let Imm::TryTable(_, catches) = immediates else {
                    return None;
                };
                for catch in catches {
                    let (Catch::Catch { label, .. }
                    | Catch::CatchRef { label, .. }
                    | Catch::CatchAll { label }
                    | Catch::CatchAllRef { label }) = catch;
                    branch(&mut blocks, label, here.by_exception())?;
                }
                blocks.push(Block {
                    kind: Kind::Try,
                    entry: here,
                    end: Reached::NOT,
                });
            }
            // else
            (0, 0x05) => {
                let block = blocks.last_mut()?;
                block.end = block.end.or(here);
                block.kind = Kind::Block;
                now = block.entry;
            }
            // catch, catch_all
            (0, 0x07 | 0x19) => {
                trying = true;
                let block = blocks.last_mut()?;
                block.end = block.end.or(here);
                now = block.entry.by_exception();
            }
            // end, delegate
            (0, 0x0B | 0x18) => {
                let block = blocks.pop()?;
                trying = block.kind == Kind::Try;
                now = here.or(block.end);
                if block.kind == Kind::If {
                    now = now.or(block.entry);
                }
            }
            // br
            (0, 0x0C) => {
                let Imm::Index(label) = immediates else {
                    return None;
                };
                branch(&mut blocks, label, here)?;
                now = Reached::NOT;
            }
            // br_if, br_on_null, br_on_non_null
            (0, 0x0D | 0xD5 | 0xD6) => {
                let Imm::Index(label) = immediates else {
                    return None;
                };
                branch(&mut blocks, label, here)?;
            }
            // br_table
            (0, 0x0E) => {
                let Imm::BrTable(labels) = immediates else {
                    return None;
                };
                for label in labels {
                    branch(&mut blocks, label, here)?;
                }
                now = Reached::NOT;
            }
            // br_on_cast, br_on_cast_fail
            (0xFB, 0x18 | 0x19) => {
                let Imm::BrOnCast { label, .. } = immediates else {
                    return None;
                };
                branch(&mut blocks, label, here)?;
            }
            // unreachable, return
            (0, 0x00 | 0x0F) => now = Reached::NOT,
            // throw, rethrow, throw_ref
            (0, 0x08..=0x0A) => {
                out.throws |= here.normally;
                now = Reached::NOT;
            }
            // call, return_call
            (0, 0x10 | 0x12) => {
                let Imm::Index(function) = immediates else {
                    return None;
                };
                if here.normally {
                    out.calls.push(function);
                }
                if opcode.code() == 0x12 {
                    now = Reached::NOT;
                }
            }
            // call_indirect, call_ref; return_call_indirect, return_call_ref
            (0, 0x11 | 0x14) => out.throws |= here.normally,
            (0, 0x13 | 0x15) => {
                out.throws |= here.normally;
                now = Reached::NOT;
            }
            _ => {}
        }
        if trying {
            out.trying += length;
        } else if here.at_all && !here.normally {
            out.handlers += length;
        }
    }
    out.calls.sort_unstable();
    out.calls.dedup();
    blocks.is_empty().then_some(out)
}

/// Notes a branch to `label` from code reached as `from`; `None` if there
/// is no such label. (A loop's is its start, which is reached already.)
fn branch(blocks: &mut [Block], label: u32, from: Reached) -> Option<()> {
    let index = blocks
        .len()
        .checked_sub(usize::try_from(label).ok()?.checked_add(1)?)?;
    let block = &mut blocks[index];
    if block.kind != Kind::Loop {
        block.end = block.end.or(from);
    }
    Some(())
}

/// What exception handling costs each function of `m`, by its node of graph
/// `x`: what says what is caught, and its handlers; and those of them that
/// may throw. (An import may, and what can't be read.)
pub(super) fn costs(m: &Module<'_>, x: &Xref) -> (FxHashMap<u32, (u64, u64)>, FxHashSet<u32>) {
    let pieces = m.functions();
    let code_at = m
        .sections()
        .iter()
        .find(|s| s.id == turbonop_wasm::SECTION_CODE)
        .map_or(0, |s| s.contents_offset);
    let read: FxHashMap<u32, (Option<u32>, Option<Handling>)> = pieces
        .iter()
        .filter_map(|p| {
            let (at, body) = m.body(p)?;
            let node = x.graph.node_at(at - code_at);
            Some((p.index, (node, handling(body))))
        })
        .collect();
    // Who calls whom, backwards from what throws.
    let mut callers: FxHashMap<u32, Vec<u32>> = FxHashMap::default();
    let mut throws: FxHashSet<u32> = FxHashSet::default();
    for (&function, (_, handling)) in &read {
        let Some(handling) = handling else {
            throws.insert(function);
            continue;
        };
        if handling.throws || handling.calls.iter().any(|c| !read.contains_key(c)) {
            throws.insert(function);
        }
        for &c in &handling.calls {
            callers.entry(c).or_default().push(function);
        }
    }
    let mut left: Vec<u32> = throws.iter().copied().collect();
    while let Some(function) = left.pop() {
        for &caller in callers.get(&function).map_or(&[][..], Vec::as_slice) {
            if throws.insert(caller) {
                left.push(caller);
            }
        }
    }
    let costs = read
        .values()
        .filter_map(|(node, h)| Some(((*node)?, (h.as_ref()?.trying, h.as_ref()?.handlers))))
        .collect();
    let throws = throws
        .iter()
        .filter_map(|f| read.get(f).and_then(|r| r.0))
        .collect();
    (costs, throws)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body with no locals, of `code`: what says what is caught, the
    /// handlers, and whether it throws.
    fn read(code: &[u8]) -> Option<(u64, u64, bool)> {
        let body = [&[0], code].concat();
        handling(&body).map(|h| (h.trying, h.handlers, h.throws))
    }

    const NOP: u8 = 0x01;
    const END: u8 = 0x0B;
    const EMPTY: u8 = 0x40;

    #[test]
    fn a_try_and_its_catches() {
        // try nop catch 0 nop nop catch_all nop rethrow 0 end nop end
        let code = [
            0x06, EMPTY, NOP, 0x07, 0, NOP, NOP, 0x19, NOP, 0x09, 0, END, NOP, END,
        ];
        assert_eq!(read(&code), Some((2 + 2 + 1 + 1, 2 + 1 + 2, false)));
        // try try nop delegate 0 catch_all end end
        let code = [0x06, EMPTY, 0x06, EMPTY, NOP, 0x18, 0, 0x19, END, END];
        assert_eq!(read(&code), Some((2 + 2 + 2 + 1 + 1, 0, false)));
    }

    #[test]
    fn a_try_table_and_its_handler() {
        // block block try_table (catch_all 0) nop br 2 end end
        // nop nop end nop end: what follows the inner block's end is only
        // reached by an exception, to the outer one's.
        let table = |body: &[u8]| {
            let mut code = vec![0x02, EMPTY, 0x02, EMPTY, 0x1F, EMPTY, 1, 0x02, 0];
            code.extend(body);
            code.extend([END, END, NOP, NOP, END, NOP, END]);
            read(&code)
        };
        // (The try_table's end isn't reached; the inner block's is, by an
        // exception: its `end` is before the label.)
        assert_eq!(table(&[NOP, 0x0C, 2]), Some((5 + 1, 2 + 1, false)));
        // Its body may go on to the same place: then it is no handler.
        assert_eq!(table(&[NOP]), Some((5 + 1, 0, false)));
        assert_eq!(table(&[0x41, 0, 0x0D, 1, 0x0C, 2]), Some((6, 0, false)));
    }

    #[test]
    fn what_throws() {
        // throw 0; return, and then throw 0, which nothing reaches.
        assert_eq!(read(&[0x08, 0, END]), Some((0, 0, true)));
        assert_eq!(read(&[0x0F, 0x08, 0, END]), Some((0, 0, false)));
        // i32.const 0, call_indirect 0 0.
        assert_eq!(read(&[0x41, 0, 0x11, 0, 0, END]), Some((0, 0, true)));
        // No handling at all, with a loop.
        assert_eq!(read(&[0x03, EMPTY, 0x0C, 0, END, END]), Some((0, 0, false)));
    }

    #[test]
    fn code_that_can_t_be_read() {
        // No such label; blocks left open; more `end`s than blocks; not an
        // instruction; nothing.
        for code in [
            &[0x0C, 5, END][..],
            &[0x02, EMPTY, END],
            &[END, END, END],
            &[0xFF, END],
            &[],
        ] {
            assert_eq!(read(code), None, "{code:x?}");
        }
    }
}
