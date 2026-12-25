//! The libraries a program loads by name as it runs, and the symbols it
//! looks up in them, as its file alone shows them ([`find`]): what its code
//! gives `LoadLibrary`, `GetProcAddress`, `dlopen`, `dlsym`, and their like
//! ([`Routine`]).
//!
//! The calls are those of the program's graph of references ([`Xref`]) to
//! the imports of those names, or to functions of its own that pass an
//! argument on to one. Each call's arguments are followed back through the
//! code that makes it ([`follow`]), and each name says how it is known
//! ([`Known`]): a constant the call passes, certainly or as far as can be
//! seen; or not at all, computed as the program runs. For those, the strings
//! that look like a library's name in what the function refers to, or in a
//! table it refers to, are given apart: it may load them ([`Possible`]).

use std::borrow::Cow;

use rustc_hash::{FxHashMap, FxHashSet};
use turbonop_core::{Arch, Endian};
use turbonop_image::{AnyImage, Format, ImageView, Imported, SectionFlags};
use turbonop_isa_code::Flow;

use crate::xref::Xref;

mod bytecode;
mod follow;
mod routines;
#[cfg(test)]
mod tests;
mod wasm;

pub use bytecode::{NativeLoad, native_loads};
use follow::{ARGUMENTS, Followed, Held, Memory, Site, Value};
use routines::Text;
pub use routines::{Does, Routine};

/// What a program loads and looks up by name, as far as its file shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Loads {
    /// Every call, by its address.
    pub calls: Vec<Call>,
    /// The names that calls whose own name isn't known may be given.
    pub possible: Vec<Possible>,
    /// The functions of [`Routine`]s the program has, though no call of
    /// them was found.
    pub uncalled: Vec<&'static str>,
    /// Why no call could be followed, if none could.
    pub unread: Option<&'static str>,
}

/// A call of a [`Routine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// Where it is.
    pub address: u64,
    /// The function that makes it (a node of the graph).
    pub node: u32,
    /// What it calls, in the end.
    pub routine: &'static Routine,
    /// The program's own function it calls, that passes the name on, if it
    /// is through one.
    pub through: Option<u32>,
    /// The name.
    pub name: Name,
    /// The flags that say how the library is looked for: `None`, the
    /// routine takes none; `Some(None)`, they aren't known.
    pub flags: Option<Option<u32>>,
    /// Of a symbol: what it is looked up in.
    pub library: Library,
}

/// A name a call is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// This text.
    Constant { text: String, known: Known },
    /// No name (the program itself is meant).
    None,
    /// An address, not a name: the library that has it is meant.
    Address,
    /// An export's number, not its name.
    Ordinal(u16),
    /// The function's own argument: its callers say.
    Passed,
    /// It isn't in the code: computed, or read from memory that changes.
    Unknown,
}

/// How a constant is known to be the one passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Known {
    /// The call passes it whenever it is made.
    Certain,
    /// It does by all the code read; a way there that can't be seen (an
    /// exception's handler, a table of jumps) may pass another.
    Likely,
}

/// What a symbol is looked up in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Library {
    /// The call isn't of a symbol's name.
    None,
    /// What the call at this address (one of [`Loads::calls`]) gave, by
    /// all the code read.
    Of(u64),
    /// Every library loaded (`RTLD_DEFAULT`, `RTLD_NEXT`).
    All,
    /// Not known.
    Unknown,
}

/// A library's name near a call whose own isn't known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Possible {
    /// The name.
    pub name: String,
    /// Where it is.
    pub address: u64,
    /// The function that refers to it, and makes the call.
    pub node: u32,
    /// The table of pointers it is in, if that is what the function refers
    /// to.
    pub table: Option<u64>,
}

/// How many functions a name is followed back through.
const MAX_PASSED: usize = 4;

/// What loads a library, as a function calls it: a routine, or a function
/// of the program's that passes its arguments on.
#[derive(Clone, Copy, Debug)]
struct Loader {
    routine: &'static Routine,
    /// The name, the flags, and the library.
    name: Source,
    flags: Option<Source>,
    library: Source,
    through: Option<u32>,
}

/// Where a loader's argument comes from.
#[derive(Clone, Copy, Debug)]
enum Source {
    /// Its caller's argument.
    Argument(u8, bool),
    /// The loader has it.
    Fixed(Held),
    Unknown,
}

impl Source {
    /// It, at a call that passes `arguments`.
    fn at(self, arguments: &[Option<Held>; ARGUMENTS]) -> Source {
        match self {
            Source::Argument(n, certain) => match arguments.get(usize::from(n)) {
                Some(Some(h)) => {
                    let certain = certain && h.certain;
                    match h.value {
                        Value::Argument(n) => Source::Argument(n, certain),
                        value => Source::Fixed(Held { value, certain }),
                    }
                }
                _ => Source::Unknown,
            },
            other => other,
        }
    }
}

/// What a loader is called as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Callee {
    /// An import, by its slot (a WebAssembly module's, by its index).
    Import(u64),
    /// A function, by its address.
    Function(u64),
}

/// What `image`, whose graph is `x`, loads and looks up by name.
pub fn find(image: &AnyImage<'_>, x: &Xref) -> Loads {
    let mut out = Loads::default();
    let reader = Reader::new(image, x);
    let mut loaders: FxHashMap<Callee, Vec<Loader>> = FxHashMap::default();
    for (callee, routine, pointers) in reader.routines() {
        let argument = |n: u8| Source::Argument(n + pointers, true);
        loaders.entry(callee).or_default().push(Loader {
            routine,
            name: argument(routine.argument),
            flags: routine.flags.map(argument),
            library: routine.library.map_or(Source::Unknown, argument),
            through: None,
        });
    }
    if loaders.is_empty() {
        return out;
    }
    if !reader.reads() {
        out.unread = Some("code of its architecture isn't followed to its calls' arguments");
        return out;
    }
    let mut asked: FxHashSet<u32> = FxHashSet::default();
    let mut followed: FxHashMap<u32, Followed> = FxHashMap::default();
    let mut round: FxHashMap<Callee, Vec<Loader>> = loaders.clone();
    let mut calls: Vec<Call> = Vec::new();
    for depth in 0..=MAX_PASSED {
        // (Their callers, read once each.)
        let callers = reader.callers(round.keys().copied());
        let new: Vec<u32> = callers
            .iter()
            .copied()
            .filter(|n| asked.insert(*n))
            .collect();
        let read = turbonop_par::map_balanced(&new, 16, |&n| reader.follow(n));
        followed.extend(new.into_iter().zip(read));
        let mut next: FxHashMap<Callee, Vec<Loader>> = FxHashMap::default();
        for &node in &callers {
            // (A stub's jump is its callers' call.)
            if reader.is_stub(x.graph.nodes()[node as usize].start) {
                continue;
            }
            let f = &followed[&node];
            for site in &f.sites {
                let Some(callee) = reader.callee(site.to, site.base) else {
                    continue;
                };
                for loader in round.get(&callee).into_iter().flatten() {
                    let name = loader.name.at(&site.arguments);
                    let flags = loader.flags.map(|s| s.at(&site.arguments));
                    let library = loader.library.at(&site.arguments);
                    calls.push(reader.call(node, f, site, loader, (name, flags, library)));
                    let start = x.graph.nodes()[node as usize].start;
                    if matches!(name, Source::Argument(..)) && depth < MAX_PASSED {
                        let through = Loader {
                            routine: loader.routine,
                            name,
                            flags,
                            library,
                            through: Some(node),
                        };
                        next.entry(Callee::Function(start))
                            .or_default()
                            .push(through);
                    }
                }
            }
        }
        // (A function that calls itself, or another that calls it: once.)
        next.retain(|callee, _| !loaders.contains_key(callee));
        loaders.extend(next.iter().map(|(&c, l)| (c, l.clone())));
        round = next;
        if round.is_empty() {
            break;
        }
    }
    calls.sort_by_key(|c| (c.address, c.routine.name));
    calls.dedup();
    out.possible = reader.possible(&calls, &followed);
    let called: FxHashSet<&str> = calls.iter().map(|c| c.routine.name).collect();
    out.uncalled = loaders
        .values()
        .flatten()
        .map(|l| l.routine.name)
        .filter(|n| !called.contains(n))
        .collect();
    out.uncalled.sort_unstable();
    out.uncalled.dedup();
    out.calls = calls;
    out
}

/// The longest name read.
const MAX_NAME: u64 = 4096;

/// The most words of a table of names read.
const MAX_TABLE: u64 = 1 << 16;

/// How many words in a row of a table may be of something else than a name
/// (a structure's other members).
const MAX_BETWEEN: u64 = 8;

/// An image, as this reads it.
struct Reader<'a, 'data> {
    image: &'a AnyImage<'data>,
    x: &'a Xref,
    /// What each import slot is of (a WebAssembly module's, by its index).
    imports: FxHashMap<u64, Vec<u8>>,
    /// What the loader writes in the others.
    pointers: FxHashMap<u64, u64>,
    sections: Vec<Range>,
    /// The global offset table, as 32-bit x86's code finds it.
    global: Option<u64>,
    width: u32,
    wasm: Option<wasm::Module<'data>>,
}

/// A section, as far as reading what it holds goes.
struct Range {
    start: u64,
    end: u64,
    /// Whether the program may change it as it runs.
    changes: bool,
    /// Whether it is stubs that jump to imports, one after another.
    stubs: bool,
}

impl<'a, 'data> Reader<'a, 'data> {
    fn new(image: &'a AnyImage<'data>, x: &'a Xref) -> Self {
        let wasm = image.wasm().map(wasm::Module::new);
        let imports = match &wasm {
            Some(m) => m.imported.clone(),
            None => image
                .import_slots()
                .iter()
                .filter_map(|s| match s.imported {
                    Imported::Name(n) => Some((s.address, n.to_vec())),
                    _ => None,
                })
                .collect(),
        };
        // (What the loader fills in and then protects isn't changed.)
        let protected = |s: &turbonop_image::Section<'_>| {
            s.segment == b"__DATA_CONST"
                || s.segment == b"__AUTH_CONST"
                || s.name == b".got"
                || s.name == b".got2"
                || s.name == b".data.rel.ro"
        };
        Reader {
            image,
            x,
            imports,
            pointers: image
                .pointer_slots()
                .iter()
                .filter_map(|s| Some((s.address, s.target?)))
                .collect(),
            sections: image
                .sections()
                .iter()
                .filter(|s| !s.flags.contains(SectionFlags::NOT_LOADED))
                .map(|s| Range {
                    start: s.address,
                    end: s.end().unwrap_or(u64::MAX),
                    changes: s.flags.contains(SectionFlags::WRITE) && !protected(s),
                    stubs: s.name.starts_with(b".plt")
                        || s.name == b"__stubs"
                        || s.name == b"__auth_stubs",
                })
                .collect(),
            global: [&b".got.plt"[..], b".got"]
                .into_iter()
                .find_map(|name| image.sections().iter().find(|s| s.name == name))
                .map(|s| s.address),
            width: x.arch.pointer_size().map_or(8, u32::from),
            wasm,
        }
    }

    /// Whether the image's code can be followed.
    fn reads(&self) -> bool {
        self.wasm.is_some() || follow::reads(self.x.arch)
    }

    /// The routines the program has: each as it is called, and how many
    /// arguments come before the documented ones.
    fn routines(&self) -> Vec<(Callee, &'static Routine, u8)> {
        let format = self.image.format();
        let mut out: Vec<(Callee, &'static Routine, u8)> = self
            .imports
            .iter()
            .filter_map(|(&slot, name)| {
                Some((Callee::Import(slot), routines::named(format, name)?, 0))
            })
            .collect();
        // (Linked in: a static C library's.)
        let nodes = self.x.graph.nodes();
        for n in self.x.ids().filter(|&n| nodes[n as usize].code) {
            let at = Callee::Function(nodes[n as usize].start);
            let names =
                std::iter::once(&self.x.names[n as usize]).chain(&self.x.aliases[n as usize]);
            for name in names {
                // (An import's stub, named for it, is followed to it.)
                if let Some(r) = routines::named(format, name.as_bytes())
                    && format != Format::Pe
                    && self.stub(nodes[n as usize].start, None).is_none()
                {
                    out.push((at, r, 0));
                    break;
                }
                if let Some(r) = routines::libloading(name) {
                    // (Its result is larger than registers hold: a pointer
                    // to it comes first, but in ARM64's own register.)
                    let first = self.x.arch != Arch::Arm64;
                    out.push((at, r, u8::from(first)));
                    break;
                }
            }
        }
        out
    }

    /// The import that the code at `address` only jumps to (a stub, a
    /// thunk), if that is all it does. `base`: what its caller's register
    /// for the global offset table holds, if known.
    fn stub(&self, address: u64, base: Option<u64>) -> Option<u64> {
        if self.wasm.is_some() || !follow::reads(self.x.arch) {
            return None;
        }
        let code = Memory::code(self, address);
        let code = &code[..code.len().min(32)];
        let entry = self.x.code_entry(address);
        let (flows, _) = turbonop_isa_code::sweep_in(self.x.arch, self.x.mode, code, entry);
        // (Straight to its one jump.)
        let last = flows.iter().find(|i| i.flow != Flow::Next)?;
        // (RISC-V's links as it jumps, for the loader to know which it is.)
        let links = last.flow == Flow::Call && self.section(address).is_some_and(|s| s.stubs);
        if last.flow != Flow::Jump && !links {
            return None;
        }
        // (And the instruction in its delay slot.)
        let end = match self.x.arch {
            Arch::Mips | Arch::Mips64 => flows
                .iter()
                .find(|i| i.address >= last.end())
                .map_or(last.end(), turbonop_isa_code::InstructionFlow::end),
            _ => last.end(),
        };
        let code = &code[..usize::try_from(end.checked_sub(address)?).ok()?];
        let f = self.read(
            code,
            address,
            &[],
            base.or_else(|| {
                self.global
                    .filter(|_| self.section(address).is_some_and(|s| s.stubs))
            }),
        );
        let site = f.sites.first()?;
        // (One that makes an argument itself calls the import: no stub.)
        let passes = (0u8..)
            .zip(&site.arguments)
            .all(|(n, a)| a.is_some_and(|h| h.value == Value::Argument(n)));
        match site.to {
            Value::Import(slot) if passes => Some(slot),
            _ => None,
        }
    }

    /// Whether the code at `address` is there only for others to call an
    /// import through.
    fn is_stub(&self, address: u64) -> bool {
        self.section(address).is_some_and(|s| s.stubs) || self.stub(address, None).is_some()
    }

    /// What is called by calling `to`.
    fn callee(&self, to: Value, base: Option<u64>) -> Option<Callee> {
        match to {
            Value::Import(slot) => Some(Callee::Import(slot)),
            Value::Address(a) => {
                let a = self.x.graph.forwarded(a).unwrap_or(a);
                // (PowerPC's, past where it sets its `r2` up.)
                let graph = &self.x.graph;
                let a = match graph.node_starting_at(a) {
                    None if self.x.arch == Arch::PowerPc64 => graph
                        .local_entry_of(a)
                        .map_or(a, |n| graph.nodes()[n as usize].start),
                    _ => a,
                };
                Some(match self.stub(a, base) {
                    Some(slot) => Callee::Import(slot),
                    None => Callee::Function(a),
                })
            }
            _ => None,
        }
    }

    /// The functions whose code may call one of `callees`: those that refer
    /// to it, or to a stub that jumps to it. All, where the graph has none
    /// for an import.
    fn callers(&self, callees: impl Iterator<Item = Callee>) -> Vec<u32> {
        let graph = &self.x.graph;
        let nodes = graph.nodes();
        let mut out: FxHashSet<u32> = FxHashSet::default();
        for callee in callees {
            let of = |node: u32| {
                graph
                    .referrers(node)
                    .iter()
                    .map(|r| r.0)
                    .filter(|&n| nodes[n as usize].code)
            };
            let found: Vec<u32> = match callee {
                Callee::Import(slot) if self.wasm.is_none() => {
                    let direct: Vec<u32> = graph.node_at(slot).into_iter().flat_map(of).collect();
                    // (Those that are stubs are called instead; a node may
                    // be all of them.)
                    let through: Vec<u32> = direct
                        .iter()
                        .filter(|&&n| self.is_stub(nodes[n as usize].start))
                        .flat_map(|&n| of(n))
                        .collect();
                    direct.into_iter().chain(through).collect()
                }
                Callee::Import(_) => Vec::new(),
                Callee::Function(a) => graph.node_starting_at(a).into_iter().flat_map(of).collect(),
            };
            if found.is_empty() && matches!(callee, Callee::Import(_)) {
                return self.x.ids().filter(|&n| nodes[n as usize].code).collect();
            }
            out.extend(found);
        }
        let mut out: Vec<u32> = out.into_iter().collect();
        out.sort_unstable();
        out
    }

    /// What the function `node` calls, and with what.
    fn follow(&self, node: u32) -> Followed {
        let n = self.x.graph.nodes()[node as usize];
        let code = self
            .image
            .bytes_at(n.start, n.end.saturating_sub(n.start))
            .unwrap_or_default();
        match &self.wasm {
            Some(m) => m.follow(code, n.start),
            None => self.read(code, n.start, &self.entries(code, n.start, n.end), None),
        }
    }

    fn read(&self, code: &[u8], address: u64, entries: &[u64], base: Option<u64>) -> Followed {
        let windows = self.image.format() == Format::Pe;
        let (arch, mode) = (self.x.arch, self.x.mode);
        let entry = self.x.code_entry(address);
        follow::follow(arch, mode, windows, code, entry, entries, base, self)
    }

    /// Where code apart from a function, that it jumps to (its cold part),
    /// jumps back into it.
    fn entries(&self, code: &[u8], start: u64, end: u64) -> Vec<u64> {
        let (arch, mode) = (self.x.arch, self.x.mode);
        let graph = &self.x.graph;
        let jumps = |code: &[u8], at: u64| {
            turbonop_isa_code::sweep_in(arch, mode, code, self.x.code_entry(at))
                .0
                .into_iter()
                .filter(|i| matches!(i.flow, Flow::Jump | Flow::Branch))
                .filter_map(|i| i.target)
                .collect::<Vec<u64>>()
        };
        let mut parts: Vec<u32> = jumps(code, start)
            .into_iter()
            .filter(|t| !(start..end).contains(t))
            .filter_map(|t| graph.node_starting_at(t))
            .collect();
        parts.sort_unstable();
        parts.dedup();
        parts
            .into_iter()
            .map(|p| graph.nodes()[p as usize])
            .flat_map(|p| {
                let code = self.image.bytes_at(p.start, p.end.saturating_sub(p.start));
                jumps(code.unwrap_or_default(), p.start)
            })
            .filter(|t| *t > start && *t < end)
            .collect()
    }

    /// A call, its arguments as text.
    fn call(
        &self,
        node: u32,
        f: &Followed,
        site: &Site,
        loader: &Loader,
        (name, flags, library): (Source, Option<Source>, Source),
    ) -> Call {
        let routine = loader.routine;
        let known = |certain: bool| {
            // (Rust's own way of passing a string isn't promised.)
            if certain && !f.jumps && f.whole && routine.text != Text::Slice {
                Known::Certain
            } else {
                Known::Likely
            }
        };
        // (GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS.)
        let by_address = routine.name.starts_with("GetModuleHandleEx")
            && matches!(flags, Some(Source::Fixed(h)) if matches!(h.value, Value::Constant(f) if f & 4 != 0));
        let name = match name {
            _ if by_address => Name::Address,
            Source::Argument(..) => Name::Passed,
            Source::Unknown => Name::Unknown,
            Source::Fixed(h) => match h.value {
                Value::Constant(0) => Name::None,
                Value::Constant(n)
                    if n < 0x1_0000
                        && routine.does == Does::LooksUp
                        && self.image.format() == Format::Pe =>
                {
                    Name::Ordinal(n as u16)
                }
                value => {
                    let length = match loader.name {
                        Source::Argument(n, _) => site.arguments.get(usize::from(n) + 1),
                        _ => None,
                    };
                    let length = length.copied().flatten().map(|h| h.value);
                    match self.text(value, routine.text, length) {
                        Some(text) => Name::Constant {
                            text,
                            known: known(h.certain),
                        },
                        None => Name::Unknown,
                    }
                }
            },
        };
        let flags = flags.map(|s| match s {
            Source::Fixed(Held {
                value: Value::Constant(v),
                ..
            }) => Some(v as u32),
            _ => None,
        });
        let library = match (routine.library, library) {
            (None, _) => Library::None,
            // (RTLD_DEFAULT and RTLD_NEXT: 0 and -1, or -2 and -1; a
            // handle is none of these.)
            (_, Source::Fixed(h)) => match h.value {
                Value::Result(at) => Library::Of(at),
                Value::Constant(v)
                    if self.image.format() != Format::Pe
                        && (v == 0 || (v as u32).cast_signed() < 0) =>
                {
                    Library::All
                }
                _ => Library::Unknown,
            },
            _ => Library::Unknown,
        };
        Call {
            address: site.at,
            node,
            routine,
            through: loader.through,
            name,
            flags,
            library,
        }
    }

    // ------------------------------------------------- what memory holds

    fn section(&self, address: u64) -> Option<&Range> {
        self.sections
            .iter()
            .find(|s| (s.start..s.end).contains(&address))
    }

    /// The bytes at `address`, to its section's end, `most` at most.
    fn bytes(&self, address: u64, most: u64) -> &'data [u8] {
        let Some(s) = self.section(address) else {
            return &[];
        };
        let len = (s.end - address).min(most);
        // (Fewer are in the file than in memory, perhaps.)
        self.image
            .bytes_at(address, len)
            .unwrap_or_else(|| turbonop_program_model::data::file_bytes(self.image, address, len))
    }

    fn number(&self, bytes: &[u8]) -> u64 {
        let add = |v: u64, b: &u8| v << 8 | u64::from(*b);
        if self.image.endian() == Endian::Big {
            bytes.iter().fold(0, add)
        } else {
            bytes.iter().rev().fold(0, add)
        }
    }

    fn word(&self, address: u64, size: u32) -> Option<u64> {
        let size = u64::from(size);
        let bytes = self.bytes(address, size);
        (bytes.len() as u64 == size).then(|| self.number(bytes))
    }

    /// Where the pointer at `address` points.
    fn pointer(&self, address: u64) -> Option<u64> {
        if let Some(&to) = self.pointers.get(&address) {
            return Some(to);
        }
        let v = self.word(address, self.width).filter(|&v| v != 0)?;
        Some(Memory::address(self, v))
    }

    /// The text a routine is given: `value`, as `text` says it is passed;
    /// `length`, the next argument.
    fn text(&self, value: Value, text: Text, length: Option<Value>) -> Option<String> {
        let at = match value {
            Value::Address(a) => a,
            Value::Constant(c) => Memory::address(self, c),
            _ => return None,
        };
        // (What the program may write over isn't known.)
        if self.section(at)?.changes {
            return None;
        }
        let u16_at = |a: u64| self.word(a, 2);
        let width = u64::from(self.width);
        match text {
            Text::Narrow => self.narrow(at),
            Text::Wide => self.wide(at, None),
            Text::Unicode => {
                self.wide(self.pointer(at.checked_add(width)?)?, Some(u16_at(at)? / 2))
            }
            Text::Ansi => self.exactly(self.pointer(at.checked_add(width)?)?, u16_at(at)?),
            Text::CoreFoundation => self.exactly(
                self.pointer(at.checked_add(2 * width)?)?,
                self.word(at.checked_add(3 * width)?, self.width)?,
            ),
            Text::Slice => match length? {
                Value::Constant(n) => {
                    let text = self.exactly(at, n)?;
                    // (`b"name\0"`, as symbols are often given.)
                    Some(text.trim_end_matches('\0').to_string()).filter(|t| is_text(t))
                }
                _ => None,
            },
        }
    }

    fn exactly(&self, at: u64, length: u64) -> Option<String> {
        if length == 0 || length > MAX_NAME {
            return None;
        }
        let bytes = self.bytes(at, length);
        (bytes.len() as u64 == length)
            .then(|| String::from_utf8(bytes.to_vec()).ok())
            .flatten()
    }

    fn narrow(&self, at: u64) -> Option<String> {
        let bytes = self.bytes(at, MAX_NAME);
        let end = bytes.iter().position(|&b| b == 0)?;
        let text = String::from_utf8_lossy(&bytes[..end]);
        is_text(&text).then(|| Cow::into_owned(text))
    }

    /// UTF-16 at `at`, so long (or to its zero).
    fn wide(&self, at: u64, length: Option<u64>) -> Option<String> {
        let most = length.unwrap_or(MAX_NAME).min(MAX_NAME);
        let bytes = self.bytes(at, most * 2);
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes(*b))
            .collect();
        let end = match length {
            Some(n) if n > MAX_NAME || units.len() as u64 != n => return None,
            Some(_) => units.len(),
            None => units.iter().position(|&u| u == 0)?,
        };
        String::from_utf16(&units[..end])
            .ok()
            .filter(|t| is_text(t))
    }

    // ------------------------------------------- names near unknown calls

    /// What the calls whose library's name isn't known may load.
    fn possible(&self, calls: &[Call], followed: &FxHashMap<u32, Followed>) -> Vec<Possible> {
        let mut nodes: Vec<u32> = calls
            .iter()
            .filter(|c| c.routine.does != Does::LooksUp && c.name == Name::Unknown)
            .map(|c| c.node)
            .collect();
        nodes.sort_unstable();
        nodes.dedup();
        // (Those a call in the same function does pass aren't what another
        // may.)
        let passed: FxHashSet<(u32, &str)> = calls
            .iter()
            .filter_map(|c| match &c.name {
                Name::Constant { text, .. } => Some((c.node, text.as_str())),
                _ => None,
            })
            .collect();
        let mut out: Vec<Possible> = Vec::new();
        for node in nodes {
            let mut seen: FxHashSet<String> = FxHashSet::default();
            let mut add = |name: String, address: u64, table: Option<u64>| {
                if !passed.contains(&(node, name.as_str())) && seen.insert(name.clone()) {
                    out.push(Possible {
                        name,
                        address,
                        node,
                        table,
                    });
                }
            };
            for &at in &followed[&node].addresses {
                // (A table first: an address just before one, as a loop
                // has it, may be the end of some text.)
                let table = self.table(at);
                if table.is_empty()
                    && let Some(name) = self.library_name(at)
                {
                    add(name, at, None);
                }
                for (name, address) in table {
                    add(name, address, Some(at));
                }
            }
        }
        out
    }

    /// The libraries' names a table at `at` points to, and where each is: a
    /// table of pointers, or of 32-bit distances from its start (as clang
    /// makes one, that needs no relocations).
    fn table(&self, at: u64) -> Vec<(String, u64)> {
        let pointers = self.table_of(at, u64::from(self.width), |slot| self.pointer(slot));
        if !pointers.is_empty() {
            return pointers;
        }
        self.table_of(at, 4, |slot| {
            let distance = (self.word(slot, 4)? as u32).cast_signed();
            (distance != 0).then(|| at.wrapping_add_signed(i64::from(distance)))
        })
    }

    fn table_of(
        &self,
        at: u64,
        width: u64,
        target: impl Fn(u64) -> Option<u64>,
    ) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        if !at.is_multiple_of(width) || self.section(at).is_none() {
            return out;
        }
        let mut between = 0;
        for i in 0..MAX_TABLE {
            let Some(slot) = at.checked_add(i * width) else {
                break;
            };
            if self.section(slot).is_none() {
                break;
            }
            let name = target(slot).and_then(|to| Some((self.library_name(to)?, to)));
            match name {
                Some(found) => {
                    out.push(found);
                    between = 0;
                }
                None => between += 1,
            }
            if between > MAX_BETWEEN || (out.is_empty() && between > 2) {
                break;
            }
        }
        out
    }

    /// The library's name at `at`, if what is there looks like one: ended by
    /// a zero, or (Rust's, whose length is elsewhere) by where the name's
    /// own ending is.
    fn library_name(&self, at: u64) -> Option<String> {
        let format = self.image.format();
        let bytes = self.bytes(at, 520);
        let narrow = library_name(format, bytes);
        if narrow.is_some() || format != Format::Pe {
            return narrow;
        }
        let units: Vec<u8> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map_while(|b| (b[1] == 0 && b[0] != 0).then_some(b[0]))
            .collect();
        library_name(format, &units)
    }
}

/// Whether a name is text a person would write.
fn is_text(name: &str) -> bool {
    !name.contains(|c: char| c.is_control() || c == char::REPLACEMENT_CHARACTER)
}

/// The library's name `bytes` begin with, if they do: characters of file
/// names, to an ending libraries of the format have.
fn library_name(format: Format, bytes: &[u8]) -> Option<String> {
    let of_name = |b: &u8| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'-' | b'_' | b'+' | b'/' | b'@' | b'~')
            || (format == Format::Pe && matches!(b, b'\\' | b':'))
    };
    let end = bytes
        .iter()
        .position(|b| !of_name(b))
        .unwrap_or(bytes.len());
    let name = &bytes[..end];
    let endings: &[&[u8]] = match format {
        Format::Pe => &[b".dll", b".drv", b".ocx", b".cpl"],
        Format::MachO => &[b".dylib", b".so", b".bundle"],
        Format::Wasm => &[b".wasm", b".so"],
        _ => &[b".so"],
    };
    let mut cut = None;
    for ending in endings {
        let at = name
            .windows(ending.len())
            .position(|w| w.eq_ignore_ascii_case(ending));
        if let Some(at) = at.filter(|&at| at > 0) {
            let end = at + ending.len();
            cut = Some(cut.map_or(end, |c: usize| c.min(end)));
        }
    }
    if cut.is_none() && format == Format::MachO {
        // (`/System/Library/Frameworks/Name.framework/Name`.)
        let whole = std::str::from_utf8(name).ok()?;
        let (before, after) = whole.split_once(".framework/")?;
        let base = before.rsplit('/').next()?;
        return (after.ends_with(base) && !base.is_empty()).then(|| whole.to_string());
    }
    let mut cut = cut?;
    // (Its version, after `.so`.)
    if name[..cut].ends_with(b".so") {
        let more = |n: &[u8]| n.iter().take_while(|b| b.is_ascii_digit()).count();
        while name.get(cut) == Some(&b'.') {
            let digits = more(&name[cut + 1..]);
            if digits == 0 {
                break;
            }
            cut += 1 + digits;
        }
    }
    // (`foo.dll.mui`, `libx.source`: other files'. But one right after
    // another, as Rust's strings are, may be cut anywhere.)
    if cut < name.len() && bytes.get(end) == Some(&0) {
        return None;
    }
    // (`/.so`, `..so`: an ending, or a part of a path to put together.)
    let base = name[..cut].rsplit(|b| matches!(b, b'/' | b'\\')).next()?;
    base.first()
        .is_some_and(|b| *b != b'.')
        .then(|| String::from_utf8_lossy(&name[..cut]).into_owned())
}

impl Memory for Reader<'_, '_> {
    fn load(&self, address: u64, size: u32) -> Option<Value> {
        if size == self.width && self.imports.contains_key(&address) && self.wasm.is_none() {
            return Some(Value::Import(address));
        }
        if self.section(address)?.changes {
            return None;
        }
        if size == self.width
            && let Some(&to) = self.pointers.get(&address)
        {
            return Some(Value::Address(to));
        }
        matches!(size, 1 | 2 | 4 | 8)
            .then(|| self.word(address, size))
            .flatten()
            .map(Value::Constant)
    }

    fn address(&self, constant: u64) -> u64 {
        let a = constant.wrapping_sub(self.image.pointer_base());
        if self.width == 4 && self.wasm.is_none() {
            a & 0xFFFF_FFFF
        } else {
            a
        }
    }

    fn code(&self, address: u64) -> &[u8] {
        self.bytes(address, 64)
    }
}
