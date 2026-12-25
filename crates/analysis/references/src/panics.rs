//! What a Rust program's panics cost, as its code and references prove:
//! the functions that do nothing but panic, the code of other functions
//! that runs only on the way to one, the source locations given them, and
//! what nothing but a panic reaches.
//!
//! A block of code is a panic's if every way on from it is a call of a
//! function that only panics; a function only panics if every way through
//! it does (and none goes around a loop, which may never end), and, but for
//! the standard library's, it calls nothing else (one that does its work,
//! and then panics, isn't there to panic). What isn't certain (an indirect
//! jump, code that isn't read) isn't counted.

use turbonop_flow::blocks;
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView, Section, SectionFlags};
use turbonop_isa_code::{Flow, InstructionFlow};
use turbonop_xref::{Arch, Edge, Via};

use crate::xref::Xref;

/// What panics cost a program: its parts are of the nodes of its graph of
/// references ([`Xref`]), none counted twice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Panics {
    /// The functions that only panic.
    pub functions: Vec<u32>,
    /// The calls of them, from functions that needn't panic.
    pub calls: Vec<Call>,
    /// The code of the functions that needn't panic that runs only on the
    /// way to one: (the function, its bytes).
    pub code: Vec<(u32, u64)>,
    /// The source locations that code gives them.
    pub locations: Vec<Location>,
    /// What else nothing but a panic reaches: functions, and data
    /// (`locations` among it).
    pub reached: Vec<u32>,
}

/// A call of a function that only panics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    /// Where the call is.
    pub address: u64,
    /// The function it is in.
    pub from: u32,
    /// The function it calls.
    pub to: u32,
}

/// A source location (`core::panic::Location`): what a `#[track_caller]`
/// function, as those that panic are, is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    /// Where it is, and its size.
    pub address: u64,
    pub size: u64,
    /// The source file, and where its name is.
    pub file: String,
    pub file_address: u64,
    pub line: u32,
    pub column: u32,
    /// The functions whose code refers to it on the way to a panic.
    pub users: Vec<u32>,
}

/// A function's code, read.
struct Code {
    instructions: Vec<InstructionFlow>,
    /// Whether it was read to its end.
    whole: bool,
}

/// A program's code, as this reads it.
struct Reader<'a, 'data> {
    image: &'a AnyImage<'data>,
    xref: &'a Xref,
    /// A WebAssembly module's functions: their code's addresses, by index.
    functions: HashMap<u32, u64>,
    pointers: Pointers<'a, 'data>,
}

impl<'a, 'data> Reader<'a, 'data> {
    fn new(image: &'a AnyImage<'data>, xref: &'a Xref) -> Self {
        let mut functions = HashMap::default();
        if let Some(m) = image.wasm() {
            let code_at = m
                .sections()
                .iter()
                .find(|s| s.id == turbonop_wasm::SECTION_CODE)
                .map_or(0, |s| s.contents_offset);
            for p in m.functions() {
                if let Some((at, _)) = m.body(&p) {
                    functions.insert(p.index, at.wrapping_sub(code_at));
                }
            }
        }
        Self {
            image,
            xref,
            functions,
            pointers: Pointers::new(image, u64::from(xref.arch.pointer_size().unwrap_or(8))),
        }
    }

    fn bytes(&self, node: u32) -> &'data [u8] {
        let n = self.xref.graph.nodes()[node as usize];
        self.image
            .bytes_at(n.start, n.end.saturating_sub(n.start))
            .unwrap_or_default()
    }

    /// The code of `node`, its direct calls' targets nodes' addresses.
    fn code(&self, node: u32) -> Code {
        let start = self.xref.graph.nodes()[node as usize].start;
        let mut bytes = self.bytes(node);
        let mut at = start;
        if self.image.wasm().is_some() {
            // (Its locals come first.)
            let Ok(locals) = turbonop_wasm_isa::code::locals(bytes) else {
                return Code {
                    instructions: Vec::new(),
                    whole: false,
                };
            };
            bytes = bytes.get(locals.code_start..).unwrap_or_default();
            at = at.wrapping_add(locals.code_start as u64);
        }
        let (mut instructions, stop) = turbonop_isa_code::sweep_in(
            self.xref.arch,
            self.xref.mode,
            bytes,
            self.xref.code_entry(at),
        );
        if self.image.wasm().is_some() {
            // (A call's function is by its index.)
            for i in &mut instructions {
                let offset = i.address.wrapping_sub(at) as usize;
                if i.target.is_none()
                    && matches!(i.flow, Flow::Call | Flow::Jump)
                    && let Some(code) = bytes.get(offset..)
                    && let Some((_, Ok(inst))) = turbonop_wasm_isa::code::instructions(code).next()
                    && let turbonop_wasm_isa::code::Imm::Index(f) = inst.immediates()
                    && inst.opcode().prefix() == 0
                    && matches!(inst.opcode().code(), 0x10 | 0x12)
                {
                    i.target = self.functions.get(&f).copied();
                }
            }
        } else if instructions
            .iter()
            .any(|i| i.target.is_none() && matches!(i.flow, Flow::Call | Flow::Jump))
        {
            // (A call through the GOT is of what its entry points to; one
            // whose address several instructions make, of that.)
            let mut refs = Vec::new();
            self.scan(node, &mut refs);
            for r in refs {
                if let Ok(i) = instructions.binary_search_by_key(&r.from, |i| i.address)
                    && instructions[i].target.is_none()
                    && matches!(instructions[i].flow, Flow::Call | Flow::Jump)
                {
                    instructions[i].target = match r.via {
                        Via::Call | Via::Jump => Some(r.to),
                        _ => self.pointers.through(r.to),
                    };
                }
            }
        }
        // (64-bit PowerPC's calls are of functions' local entry points.)
        if self.xref.arch == Arch::PowerPc64 {
            let graph = &self.xref.graph;
            for i in &mut instructions {
                if let Some(to) = i.target
                    && graph.node_starting_at(to).is_none()
                    && let Some(n) = graph.local_entry_of(to)
                {
                    i.target = Some(graph.nodes()[n as usize].start);
                }
            }
        }
        // (A function's traceback table follows its code there, which begins
        // with a word of zeros.)
        let table = || {
            let end = instructions.last().map_or(at, InstructionFlow::end);
            let rest = bytes.get(end.wrapping_sub(at) as usize..);
            self.xref.arch == Arch::PowerPc64 && rest.is_some_and(|r| r.starts_with(&[0; 4]))
        };
        Code {
            whole: (stop.is_none() || table()) && !instructions.is_empty(),
            instructions,
        }
    }

    /// The addresses the code of `node` refers to, and where from.
    fn references(&self, node: u32) -> Vec<(u64, u64)> {
        let start = self.xref.graph.nodes()[node as usize].start;
        let bytes = self.bytes(node);
        if self.image.wasm().is_some() {
            use turbonop_wasm_isa::code::{self, Imm};
            let Ok(locals) = code::locals(bytes) else {
                return Vec::new();
            };
            let body = bytes.get(locals.code_start..).unwrap_or_default();
            let at = start.wrapping_add(locals.code_start as u64);
            return code::instructions(body)
                .map_while(|(offset, i)| Some((offset, i.ok()?)))
                .filter_map(|(offset, i)| {
                    let memory = |v: u64| {
                        (v != 0)
                            .then(|| turbonop_image::WASM_MEMORY.checked_add(v))
                            .flatten()
                    };
                    let to = match i.immediates() {
                        Imm::I32(v) => memory(u64::from(v.cast_unsigned())),
                        Imm::I64(v) => memory(v.cast_unsigned()),
                        Imm::MemArg(a) | Imm::MemArgLane(a, _) => memory(a.offset),
                        Imm::Index(f)
                            if i.opcode().prefix() == 0
                                && matches!(i.opcode().code(), 0x10 | 0x12 | 0xD2) =>
                        {
                            self.functions.get(&f).copied()
                        }
                        _ => None,
                    };
                    Some((at.wrapping_add(offset as u64), to?))
                })
                .collect();
        }
        let mut refs = Vec::new();
        self.scan(node, &mut refs);
        let through = |to: u64| self.pointers.through(to).unwrap_or(to);
        refs.into_iter().map(|r| (r.from, through(r.to))).collect()
    }

    /// The references the code of `node` makes, as it makes them.
    fn scan(&self, node: u32, refs: &mut Vec<turbonop_xref::CodeRef>) {
        turbonop_xref::scan_with(
            self.xref.arch,
            self.xref.mode,
            self.bytes(node),
            self.xref
                .code_entry(self.xref.graph.nodes()[node as usize].start),
            self.image.coff().is_some().then_some(0),
            self.image.pointer_base(),
            &turbonop_xref::Memory {
                got: &|slot| self.pointers.through(slot),
                literal: &|at| self.pointers.literal(at),
            },
            refs,
        );
    }
}

/// How a function's code panics.
#[derive(Default)]
struct Paths {
    /// Whether every way through it does.
    only: bool,
    /// Its code that runs only on the way to one: (start, end), in order.
    ranges: Vec<(u64, u64)>,
    /// The calls: (address, target).
    calls: Vec<(u64, u64)>,
    /// Whether it calls anything else.
    others: bool,
}

/// How `code`, which begins at `entry`, panics: by calling what `panics`
/// says only does.
fn paths(code: &Code, panics: impl Fn(u64) -> bool) -> Paths {
    let all = &code.instructions;
    let blocks = blocks(all);
    // Each block's end, if it calls one: the call, and the trap after it.
    let mut out = Paths::default();
    let mut ends: Vec<Option<u64>> = Vec::with_capacity(blocks.len());
    for b in &blocks {
        let block = &all[b.first..b.first + b.count];
        let call = block.iter().position(|i| {
            matches!(i.flow, Flow::Call | Flow::Jump) && i.target.is_some_and(&panics)
        });
        ends.push(call.map(|c| {
            out.calls
                .push((block[c].address, block[c].target.unwrap_or_default()));
            let after = all.get(b.first + c + 1);
            after
                .filter(|i| i.flow == Flow::Stop && i.address == block[c].end())
                .map_or(block[c].end(), InstructionFlow::end)
        }));
    }
    if out.calls.is_empty() {
        return out;
    }
    out.others = all.iter().filter(|i| i.flow == Flow::Call).count()
        > out.calls.iter().filter(|c| is_call(all, c.0)).count();
    // Then those before them that only go there. (A way out of the
    // function, or one not known, isn't among a block's successors.)
    let goes_nowhere_else = |b: &turbonop_flow::Block| {
        let Some(last) = all[b.first..b.first + b.count].last() else {
            return false;
        };
        let ways = match last.flow {
            Flow::Return | Flow::Stop => return false,
            Flow::Branch => 2,
            Flow::Next | Flow::Call | Flow::Jump => 1,
        };
        b.successors.len() == ways
    };
    let mut before: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
    let mut left: Vec<usize> = vec![usize::MAX; blocks.len()];
    for (i, b) in blocks.iter().enumerate() {
        if ends[i].is_none() && goes_nowhere_else(b) {
            left[i] = b.successors.len();
            for s in &b.successors {
                before[s.0].push(i);
            }
        }
    }
    let mut ready: Vec<usize> = (0..blocks.len()).filter(|&i| ends[i].is_some()).collect();
    while let Some(i) = ready.pop() {
        for &p in &before[i] {
            left[p] -= 1;
            if left[p] == 0 {
                let b = &blocks[p];
                ends[p] = all[b.first..b.first + b.count]
                    .last()
                    .map(InstructionFlow::end);
                ready.push(p);
            }
        }
    }
    out.only = ends.first().is_some_and(Option::is_some);
    out.ranges = blocks
        .iter()
        .zip(&ends)
        .filter_map(|(b, end)| Some((all[b.first].address, (*end)?)))
        .collect();
    out
}

/// Whether the instruction at `address` is a call.
fn is_call(instructions: &[InstructionFlow], address: u64) -> bool {
    instructions
        .binary_search_by_key(&address, |i| i.address)
        .is_ok_and(|i| instructions[i].flow == Flow::Call)
}

/// Finds what panics cost: `named` says which of the graph's nodes are
/// functions known to do nothing else (`core::panicking`'s), `std` which are
/// the standard library's.
pub fn find(
    image: &AnyImage<'_>,
    xref: &Xref,
    named: impl Fn(u32) -> bool,
    std: impl Fn(u32) -> bool,
) -> Panics {
    let graph = &xref.graph;
    let nodes = graph.nodes();
    let mut out = Panics::default();
    let reader = Reader::new(image, xref);
    // The functions that only panic: those known, then those that only call
    // them, and so on.
    let mut only: Vec<bool> = vec![false; nodes.len()];
    let mut callers: HashMap<u32, Code> = HashMap::default();
    let mut round: Vec<u32> = xref
        .ids()
        .filter(|&i| nodes[i as usize].code && named(i))
        .collect();
    while !round.is_empty() {
        for &i in &round {
            only[i as usize] = true;
        }
        let mut asked: HashSet<u32> = HashSet::default();
        let ask: Vec<u32> = round
            .iter()
            .flat_map(|&i| graph.referrers(i))
            .filter(|(from, how)| {
                // (A call through the GOT refers to it.)
                matches!(how, Edge::Call | Edge::Jump | Edge::Address)
                    && nodes[*from as usize].code
                    && !only[*from as usize]
                    && asked.insert(*from)
            })
            .map(|r| r.0)
            .collect();
        let new: Vec<u32> = ask
            .iter()
            .copied()
            .filter(|i| !callers.contains_key(i))
            .collect();
        let read = turbonop_par::map_balanced(&new, 16, |&i| reader.code(i));
        callers.extend(new.into_iter().zip(read));
        let panics = |to: u64| graph.node_starting_at(to).is_some_and(|n| only[n as usize]);
        round = ask
            .into_iter()
            .filter(|i| {
                let code = &callers[i];
                if !code.whole {
                    return false;
                }
                let paths = paths(code, panics);
                paths.only && (!paths.others || std(*i))
            })
            .collect();
    }
    out.functions = xref.ids().filter(|&i| only[i as usize]).collect();
    // The others' code on the way to them, and what it alone refers to.
    let panics = |to: u64| graph.node_starting_at(to).filter(|&n| only[n as usize]);
    let mut from: Vec<u32> = callers.keys().copied().collect();
    from.retain(|&i| !only[i as usize]);
    from.sort_unstable();
    let read = turbonop_par::map_balanced(&from, 16, |&i| {
        let paths = paths(&callers[&i], |to| panics(to).is_some());
        let references = reader.references(i);
        // (A function called on the way to a panic may do more than that
        // needs: it isn't there only for it.)
        let called: HashSet<u64> = callers[&i]
            .instructions
            .iter()
            .filter(|i| matches!(i.flow, Flow::Call | Flow::Jump))
            .filter_map(|i| i.target)
            .collect();
        (paths, references, called)
    });
    let mut found: HashMap<u64, Location> = HashMap::default();
    let mut locate = |node: u32, to: u64| {
        if let Some(l) = found.get_mut(&to) {
            if l.users.last() != Some(&node) {
                l.users.push(node);
            }
        } else if let Some(mut l) = reader.pointers.location(to) {
            l.users.push(node);
            found.insert(to, l);
        }
    };
    let mut cut: HashSet<(u32, u32)> = HashSet::default();
    for (&node, (paths, references, called)) in from.iter().zip(&read) {
        for &(address, to) in &paths.calls {
            if let Some(to) = panics(to) {
                out.calls.push(Call {
                    address,
                    from: node,
                    to,
                });
            }
        }
        let bytes: u64 = paths.ranges.iter().map(|r| r.1.saturating_sub(r.0)).sum();
        if bytes > 0 {
            out.code.push((node, bytes));
        }
        let panicking = |at: u64| {
            let i = paths.ranges.partition_point(|r| r.0 <= at);
            i > 0 && at < paths.ranges[i - 1].1
        };
        let mut elsewhere: HashSet<u32> = HashSet::default();
        let mut there: HashSet<u32> = HashSet::default();
        for &(at, to) in references {
            let panicking = panicking(at);
            if panicking {
                locate(node, to);
            }
            if let Some(n) = graph.node_at(to) {
                if panicking && !called.contains(&to) {
                    there.insert(n);
                } else {
                    elsewhere.insert(n);
                }
            }
        }
        cut.extend(there.difference(&elsewhere).map(|&n| (node, n)));
    }
    for &node in &out.functions {
        for (_, to) in reader.references(node) {
            locate(node, to);
        }
    }
    out.locations = found.into_values().collect();
    out.locations.sort_unstable_by_key(|l| l.address);
    // What is reached without them.
    let mut reached: Vec<bool> = vec![false; nodes.len()];
    let mut queue: Vec<u32> = Vec::new();
    for &(r, _) in &xref.roots {
        if !only[r as usize] && !std::mem::replace(&mut reached[r as usize], true) {
            queue.push(r);
        }
    }
    while let Some(f) = queue.pop() {
        for &(t, how) in graph.references(f) {
            let skipped = only[t as usize] || how != Edge::Attached && cut.contains(&(f, t));
            if !skipped && !std::mem::replace(&mut reached[t as usize], true) {
                queue.push(t);
            }
        }
    }
    out.reached = xref
        .ids()
        .filter(|&i| !reached[i as usize] && !only[i as usize] && xref.reach.is_reached(i))
        .collect();
    out
}

/// The longest path a location's file has.
const MAX_PATH: u64 = 4096;

/// A reader of an image's pointers, as its loader leaves them.
struct Pointers<'a, 'data> {
    image: &'a AnyImage<'data>,
    /// Those the loader writes.
    slots: HashMap<u64, u64>,
    /// Where the linker's own are (a GOT), which nothing else writes:
    /// (start, end).
    tables: Vec<(u64, u64)>,
    /// Where code is, whose literals may be parts of addresses.
    executable: Vec<(u64, u64)>,
    width: u64,
    big: bool,
}

impl<'a, 'data> Pointers<'a, 'data> {
    fn new(image: &'a AnyImage<'data>, width: u64) -> Self {
        let ranges = |wanted: &dyn Fn(&Section<'_>) -> bool| {
            let sections = image.sections().iter().filter(|s| wanted(s));
            sections
                .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
                .collect()
        };
        Self {
            image,
            slots: image
                .pointer_slots()
                .iter()
                .filter_map(|s| Some((s.address, s.target?)))
                .collect(),
            // (32-bit PowerPC's objects have theirs in `.got2`, 64-bit
            // PowerPC's in `.toc`.)
            tables: ranges(&|s| matches!(s.name, b".got" | b"__got" | b".got2" | b".toc")),
            executable: ranges(&|s| s.flags.contains(SectionFlags::CODE)),
            width,
            big: image.endian() == turbonop_core::Endian::Big,
        }
    }

    fn word(&self, address: u64, width: u64) -> Option<u64> {
        let bytes = self.image.bytes_at(address, width)?;
        let add = |v: u64, b: &u8| v << 8 | u64::from(*b);
        Some(if self.big {
            bytes.iter().fold(0, add)
        } else {
            bytes.iter().rev().fold(0, add)
        })
    }

    /// Where the pointer at `address` points.
    fn target(&self, address: u64) -> Option<u64> {
        match self.slots.get(&address) {
            Some(&to) => Some(to),
            None => Some(
                self.word(address, self.width)?
                    .wrapping_sub(self.image.pointer_base()),
            ),
        }
    }

    /// Where the linker's own pointer at `address` points, if one is there.
    fn through(&self, address: u64) -> Option<u64> {
        let there = |t: &(u64, u64)| (t.0..t.1).contains(&address);
        self.tables
            .iter()
            .any(there)
            .then(|| self.target(address))?
    }

    /// The word at `address`, among code.
    fn literal(&self, address: u64) -> Option<u64> {
        let there = |t: &(u64, u64)| (t.0..t.1).contains(&address);
        self.executable
            .iter()
            .any(there)
            .then(|| self.word(address, self.width))?
    }

    /// The location at `address`, if that is one: a pointer to a source
    /// file's name, its length, a line, and a column.
    fn location(&self, address: u64) -> Option<Location> {
        let w = self.width;
        if !address.is_multiple_of(w) {
            return None;
        }
        let len = self.word(address.checked_add(w)?, w)?;
        let line = self.word(address.checked_add(2 * w)?, 4)?;
        let column = self.word(address.checked_add(2 * w + 4)?, 4)?;
        if !(4..=MAX_PATH).contains(&len) || line == 0 || column == 0 {
            return None;
        }
        let file_address = self.target(address)?;
        let file = std::str::from_utf8(self.image.bytes_at(file_address, len)?).ok()?;
        if !file.ends_with(".rs") || file.contains(char::is_control) {
            return None;
        }
        Some(Location {
            address,
            size: 2 * w + 8,
            file: file.to_string(),
            file_address,
            line: u32::try_from(line).ok()?,
            column: u32::try_from(column).ok()?,
            users: Vec::new(),
        })
    }
}

#[cfg(test)]
#[path = "panics_tests.rs"]
mod tests;
