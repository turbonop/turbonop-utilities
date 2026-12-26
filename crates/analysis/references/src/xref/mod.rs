//! The cross-reference graph of a PE image (see `turbonop_xref`), built
//! from its symbols, code, relocations, and exception data, and what its
//! roots reach.
//!
//! - Nodes: the image's symbols (folded names are aliases of one node), and
//!   the CRT's initializer groups (`.CRT$X*`, `.rtc$*`), so that an entry
//!   with no symbol of its own still counts.
//! - Code: every symbol in an executable section is disassembled.
//! - Pointers: the base relocations. One in data is a pointer to what it
//!   holds; one in (32-bit x86) code, an address the code uses. The slot
//!   just before a vtable, its RTTI complete object locator's, belongs to
//!   the vtable.
//! - Exception data: a function owns its `.pdata` entries, which own their
//!   unwind data. Unwind data, C++ EH tables, and x64 RTTI refer to one
//!   another and to funclets (catch blocks, unwind actions, SEH filters) by
//!   RVA: every 32-bit value in them, at any offset (FH4 packs them
//!   unaligned), that is the start of a code symbol or of another such
//!   table counts. These tables hang off their function, so a value that
//!   only happens to match can make a funclet seem reached only where its
//!   function is.
//! - Roots: the entry point, the exports, the loader's directories (load
//!   config, TLS, imports, resources, debug, delay-load) and what else it
//!   reads (import names, tables the headers locate, resources),
//!   thread-local data (which code reaches by offsets from the thread's
//!   block), and the initializer groups, whose entries the CRT calls
//!   between bounds it names, not entry by entry.

mod bitcode;
mod bytecode;
mod clr;
mod elf;
mod error;
mod macho;
mod native_aot;
mod nodes;
mod object;
mod pe;
mod pointers;
mod wasm;

pub use error::Error;
use nodes::*;
use pointers::*;

pub use bitcode::bitcode;
pub use bytecode::bytecode;
pub use clr::clr;
pub use elf::elf;
pub use macho::macho;
pub use object::object;
pub use pe::pe;
pub use wasm::wasm;

use turbonop_core::Rva;
use turbonop_image::ImageView;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;
use turbonop_pe_image::relocation::base_relocation_type;
pub use turbonop_xref::Edge;
use turbonop_xref::{Arch, Builder, Graph, Node, Reach};

use turbonop_elf::{SectionType, SegmentType, SymbolBinding, SymbolVisibility, section_index};
use turbonop_image::PointerSlot;
use turbonop_program_model::Model;
use turbonop_program_model::data::{Loaded, data_words, file_bytes, file_bytes_in};
use turbonop_program_model::symbols::{BLOCK_OF, Symbol, SymbolKind};

/// Why a node is a root.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Root {
    EntryPoint,
    Export(String),
    /// A loader directory, by name.
    Directory(&'static str),
    /// An initializer group, by name.
    Initializers(String),
    /// Data the loader reads, by what it is.
    LoaderData(&'static str),
    /// What the linker keeps whatever reaches it, and why: a section it
    /// must not strip (Mach-O's `S_ATTR_NO_DEAD_STRIP`), one `__start_`
    /// and `__stop_` symbols enumerate (ELF's), or a runtime's list
    /// (Objective-C's classes, Swift's types).
    Kept(String),
}

impl std::fmt::Display for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Root::EntryPoint => f.write_str("the entry point"),
            Root::Export(name) => write!(f, "exported as {name}"),
            Root::Directory(name) => write!(f, "the {name} directory"),
            Root::Initializers(group) => write!(f, "the initializers in {group}"),
            Root::LoaderData(what) => write!(f, "{what}, which the loader reads"),
            Root::Kept(why) => f.write_str(why),
        }
    }
}

/// Whose linker's terms the graph's input sections are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Linker {
    /// link.exe and lld-link: COMDATs, `/OPT:REF`, `/Gy`, `/Gw`.
    Msvc,
    /// ELF linkers (ld, lld, gold): sections of their own
    /// (`-ffunction-sections`, `-fdata-sections`), `--gc-sections`.
    Elf,
    /// ld64 and ld64.lld: atoms, `-dead_strip`.
    MachO,
    /// A .NET compiler: it writes every member of an assembly, and no
    /// linker chooses among them.
    Managed,
    /// A compiler of bytecode (Java's, Android's): it writes every member
    /// of a class.
    Bytecode,
    /// None yet: LLVM bitcode, whose functions and variables link-time
    /// optimization can each drop or fold.
    Bitcode,
}

/// Why what a file's roots reach doesn't say what is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unknown {
    /// An object file: what is used of it is its link's to decide.
    Object,
    /// Debug information apart from its program: no code to read.
    NoCode,
    /// Nothing in it is known to be where it starts, or is entered.
    NoRoots,
    /// A .NET assembly: it can be used by name as it runs.
    Managed,
    /// A program that .NET compiled ahead of time: the runtime finds some of
    /// it by tables.
    NativeAot,
    /// Bytecode: a virtual machine finds it by name as it runs.
    Bytecode,
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unknown::Object => {
                "it is an object file: what is used of it is known once it is linked"
            }
            Unknown::NoCode => "it describes a program's code without holding it",
            Unknown::NoRoots => "it has no entry point, exports, or initializers to start from",
            Unknown::Managed => {
                "it is a .NET assembly: reflection, the runtime, and overrides use methods no instruction names"
            }
            Unknown::NativeAot => {
                "it is a .NET program compiled ahead of time: its runtime finds methods and types by tables too, and the compiler kept only what it found used"
            }
            Unknown::Bytecode => {
                "it is bytecode: reflection, the virtual machine, and other files' classes whose methods it overrides use methods no instruction names"
            }
        })
    }
}

/// Which of the data no symbol names is in a graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unnamed {
    /// What holds pointers: enough to say what reaches what.
    WithPointers,
    /// All of it, each address something refers to a node's start: to say
    /// what refers to an address, whether or not anything names it.
    All,
}

/// The graph of an image, its nodes' names, and what its roots reach.
pub struct Xref {
    /// Whose terms its input sections are in.
    pub linker: Linker,
    /// The instruction set of the image's code.
    pub arch: Arch,
    /// That of a .NET image's native code, if it has any beside its IL.
    pub native: Option<Arch>,
    /// How its code is read (its words' byte order, MIPS's flags).
    pub mode: turbonop_isa_code::Mode,
    /// Which of its code is 32-bit ARM's T32.
    pub thumb: turbonop_image::ThumbCode,
    pub graph: Graph,
    /// Each node's name (its first symbol's, or a group's in brackets).
    pub names: Vec<String>,
    /// Each node's other names (symbols folded into it).
    pub aliases: Vec<Vec<String>>,
    /// Each node's symbol kind (`None` for a group).
    pub kinds: Vec<Option<SymbolKind>>,
    /// Each root, and why.
    pub roots: Vec<(u32, Root)>,
    /// What the roots reach. What they don't is unused only if `unknown` is
    /// `None`: ask [`Xref::unreached`].
    pub reach: Reach,
    /// Why what is used can't be known from this file, if it can't: nothing
    /// in it is then known to be unused.
    pub unknown: Option<Unknown>,
    /// Whether there was no debug information: its functions are those the
    /// image shows, and why the linker kept one isn't known.
    pub inferred: bool,
    /// Each node's input section, from the debug information's section
    /// contributions: the compiland (an index into `compilands`), and
    /// whether the section was a COMDAT (which `/OPT:REF` can drop alone).
    pub contribution: Vec<Option<(u32, bool)>>,
    /// The debug information's modules' names (their objects' paths), which
    /// `contribution` indexes.
    pub compilands: Vec<String>,
    /// Each module's library (its object's path again, for an object given
    /// to the linker directly).
    pub libraries: Vec<String>,
    /// The nodes of what an object refers to and doesn't define: they are
    /// another's, and have no bytes here. In order.
    pub undefined: Vec<u32>,
    /// What the linker must keep reaches: from the roots and every node
    /// whose section is not a COMDAT (which `/OPT:REF` never drops).
    pub kept_reach: Reach,
}

/// Why the linker kept a node nothing reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Its input section was not a COMDAT: the linker keeps such a section
    /// whole when anything in it is used. Code compiled with `/Gy`, and data
    /// with `/Gw`, is in COMDATs.
    WithSection { code: bool },
    /// A COMDAT (or the linker's own data) that something kept for the
    /// first reason refers to, directly or not: that node.
    ReferencedBy(u32),
    /// A COMDAT: kept for a reason the graph doesn't see (`/OPT:NOREF`,
    /// `/INCLUDE`, or a reference it misses).
    Comdat,
    /// No contribution covers it (the linker's own data).
    Unknown,
}

impl Xref {
    /// The instruction set of node `n`'s code: the image's, but of a .NET
    /// method's native code, and of the IL among native code.
    pub fn arch_of(&self, n: u32) -> Arch {
        match self.kinds.get(n as usize) {
            Some(Some(SymbolKind::NativeCode)) => self.native.unwrap_or(self.arch),
            Some(Some(SymbolKind::IlCode)) => Arch::Msil,
            _ => self.arch,
        }
    }

    /// Whether node `n` is IL (if it is code).
    pub fn is_il(&self, n: u32) -> bool {
        self.arch_of(n) == Arch::Msil
    }

    /// Whether the code at `address` is 32-bit ARM's T32: what the image
    /// says, and a .NET image's native code for that machine, all of it.
    pub fn is_thumb(&self, address: u64) -> bool {
        match self.native {
            Some(Arch::Arm) => {
                let node = self.graph.node_at(address);
                node.is_some_and(|n| self.arch_of(n) == Arch::Arm)
            }
            _ => self.thumb.at(address),
        }
    }

    /// `address`, its low bit set if the code there is 32-bit ARM's T32, as
    /// what decodes it expects.
    pub fn code_entry(&self, address: u64) -> u64 {
        address | u64::from(self.is_thumb(address))
    }

    /// Every node's index.
    pub fn ids(&self) -> std::ops::Range<u32> {
        // The builder holds the count below u32::MAX.
        0..self.names.len() as u32
    }

    /// The nodes named `name` (or with it as an alias).
    pub fn find(&self, name: &str) -> Vec<u32> {
        self.ids()
            .filter(|&i| {
                self.names[i as usize] == name || self.aliases[i as usize].iter().any(|a| a == name)
            })
            .collect()
    }

    /// The functions and data nothing reaches, in order. None where that
    /// can't be known (`unknown`).
    pub fn unreached(&self) -> Vec<u32> {
        if self.unknown.is_some() {
            return Vec::new();
        }
        self.ids()
            .filter(|&n| !self.reach.is_reached(n) && self.kinds[n as usize].is_some())
            .collect()
    }

    /// Why `node` is a root, if it is one.
    pub fn root_reason(&self, node: u32) -> Option<&Root> {
        self.roots.iter().find(|r| r.0 == node).map(|r| &r.1)
    }

    /// Why the linker kept `node` (meaningful for nodes nothing reaches).
    pub fn kept(&self, node: u32) -> Kept {
        if let Some((_, false)) = self.contribution[node as usize] {
            return Kept::WithSection {
                code: self.graph.nodes()[node as usize].code,
            };
        }
        if let Some(root) = self.kept_reach.root_of(node)
            && root != node
        {
            return Kept::ReferencedBy(root);
        }
        match self.contribution[node as usize] {
            Some(_) => Kept::Comdat,
            None => Kept::Unknown,
        }
    }

    /// The object `node` came from, if known.
    pub fn object(&self, node: u32) -> Option<&str> {
        let (c, _) = self.contribution[node as usize]?;
        self.compilands.get(c as usize).map(String::as_str)
    }

    /// Whether `node` is another file's: an object refers to it, and doesn't
    /// define it.
    pub fn is_undefined(&self, node: u32) -> bool {
        self.undefined.binary_search(&node).is_ok()
    }

    /// A node's size in memory (none, if it isn't here).
    pub fn size(&self, node: u32) -> u64 {
        if self.is_undefined(node) {
            return 0;
        }
        let n = self.graph.nodes()[node as usize];
        n.end - n.start
    }
}

fn is_rva_table(kind: SymbolKind, name: &str) -> bool {
    use SymbolKind as K;
    matches!(
        kind,
        K::Unwind
            | K::ChainUnwind
            | K::CppXdata
            | K::StateUnwindMap
            | K::TryMap
            | K::HandlerMap
            | K::IpToStateMap
            | K::SegmentMap
    ) || name.contains("`RTTI ")
        || is_throw_info(name)
}

/// C++ throw information (`_TI`, `_CTA`, `_CT`): x64 links it by RVA, as
/// RTTI.
fn is_throw_info(name: &str) -> bool {
    name.starts_with("_TI") || name.starts_with("_CTA") || name.starts_with("_CT??")
}

/// What the loader reads, for a symbol of `kind`.
fn loader_data(kind: SymbolKind) -> Option<&'static str> {
    use SymbolKind as K;
    Some(match kind {
        K::ImportDescriptor | K::ImportThunk | K::ImportByName | K::ImportString => "an import",
        K::PeDirectory => "a table the headers locate",
        K::LoadConfigTable => "a load config table",
        K::RsrcDirectory
        | K::RsrcDataEntry
        | K::RsrcString
        | K::RsrcData
        | K::RsrcGroupIcon
        | K::RsrcGroupCursor
        | K::RsrcStringTables => "a resource",
        _ => return None,
    })
}

/// The nodes wholly within `[start, end)`.
/// Exception data, attached to each function its frame description (an
/// ELF image's `.eh_frame`, a Mach-O image's `__eh_frame`) names it for:
/// its LSDA (what is in it: its
/// type table's slots, which point to type information) and its
/// personality routine (or the pointer to it).
fn attach_exception_data(b: &mut Builder, image: &turbonop_image::AnyImage<'_>) {
    let frames = turbonop_program_model::frames::frames(image);
    let lsdas = frames.iter().filter_map(|f| f.lsda);
    let tables = turbonop_program_model::frames::ExceptionTables::new(image, lsdas);
    for f in &frames {
        let Some(func) = b.node_starting_at(f.function) else {
            continue;
        };
        let mut attached: Vec<u32> = Vec::new();
        if let Some(at) = f.lsda {
            let end = at.saturating_add(tables.size(image, at));
            attached.extend(b.node_at(at));
            attached.extend(within(b, at, end));
            let types = tables.types(image, at);
            attached.extend(types.into_iter().filter_map(|t| b.node_at(t)));
        }
        attached.extend(f.personality.and_then(|p| b.node_at(p)));
        attached.sort_unstable();
        attached.dedup();
        for t in attached.into_iter().filter(|&t| t != func) {
            b.edge(func, t, Edge::Attached);
        }
    }
}

fn within(b: &Builder, start: u64, end: u64) -> Vec<u32> {
    let nodes = b.nodes();
    let i = nodes.partition_point(|n| n.start < start);
    (i..nodes.len())
        .take_while(|&j| nodes[j].start < end)
        .filter(|&j| nodes[j].end <= end)
        .map(|j| j as u32)
        .collect()
}

/// The graph built, and what its roots (and the linker's keeping)
/// reach. `comdat` says whether a contribution's input section is one the
/// linker could have dropped alone.
fn finish(
    b: Builder,
    infos: &[Info],
    roots: Vec<(u32, Root)>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    arch: Arch,
    linker: Linker,
    comdat: impl Fn(&turbonop_debuginfo::Contribution) -> bool,
) -> Result<Xref, Error> {
    let mode = b.code_mode();
    let graph = b.finish();
    // Roots and names, for the graph's nodes (pieces of split ones).
    let roots: Vec<(u32, Root)> = roots
        .into_iter()
        .flat_map(|(n, why)| graph.pieces(n).map(move |p| (p, why.clone())))
        .collect();
    let ids: Vec<u32> = roots.iter().map(|r| r.0).collect();
    let reach = graph.reach(&ids);
    let count = graph.nodes().len() as u32;
    let info = |j: u32| &infos[graph.origin(j) as usize];
    let kinds = (0..count).map(|j| info(j).kind).collect();
    let aliases = (0..count).map(|j| info(j).aliases.clone()).collect();
    let names = (0..count)
        .map(|j| match &info(j).unlabeled {
            Some(section) => format!(
                "[unnamed data in {section} at {:#x}]",
                graph.nodes()[j as usize].start
            ),
            None => info(j).name.clone(),
        })
        .collect();
    // Each node's input section.
    let mut contributions = debug.contributions().map_err(Error::Debug)?;
    contributions.sort_by_key(|c| c.addr);
    let (compilands, libraries) = debug
        .compilands()
        .map_err(Error::Debug)?
        .into_iter()
        .map(|c| (c.name, c.library))
        .unzip();
    let contribution: Vec<Option<(u32, bool)>> = graph
        .nodes()
        .iter()
        .map(|n| {
            let i = contributions.partition_point(|c| c.addr <= n.start);
            let c = contributions[..i]
                .last()
                .filter(|c| n.start < c.addr.saturating_add(c.size))?;
            Some((c.compiland, comdat(c)))
        })
        .collect();
    // What the linker must keep: the roots, and every section that is not
    // a COMDAT (whole, if anything in it is used; here, every one, since
    // only linked objects contribute).
    let mut kept: Vec<u32> = ids;
    kept.extend((0..count).filter(|&j| matches!(contribution[j as usize], Some((_, false)))));
    let kept_reach = graph.reach(&kept);
    Ok(Xref {
        linker,
        arch,
        native: None,
        mode,
        thumb: turbonop_image::ThumbCode::default(),
        graph,
        names,
        aliases,
        kinds,
        roots,
        reach,
        unknown: None,
        inferred: debug.is_none(),
        contribution,
        compilands,
        libraries,
        undefined: Vec::new(),
        kept_reach,
    })
}

/// The cross-reference graph of an image: PE's (see [`pe`]), ELF's (see
/// [`elf`]), Mach-O's, or WebAssembly's; or of an object ([`object`]).
///
/// # Errors
///
/// If its format or machine isn't one whose references are read, or its
/// debug information can't be.
pub fn build(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    if debug.clr().is_some() {
        return clr(image, debug, symbols);
    }
    if debug.bytecode().is_some() {
        return bytecode(image, debug, symbols);
    }
    if debug.bitcode().is_some() {
        return bitcode(image, debug, symbols);
    }
    let mut x = if image.representative().wasm().is_some() {
        wasm(image, debug, model, symbols, unnamed)?
    } else if image.placement().is_some() {
        object(image, debug, model, symbols, unnamed)?
    } else if image.coff().is_some() {
        pe(image, debug, model, symbols, unnamed)?
    } else if image.elf().is_some() {
        elf(image, debug, model, symbols, unnamed)?
    } else if image.macho().is_some() {
        macho(image, debug, model, symbols, unnamed)?
    } else {
        return Err(Error::Format);
    };
    x.thumb = turbonop_image::ThumbCode::of(image);
    let is_mixed = x.kinds.contains(&Some(SymbolKind::IlCode));
    let is_aot = debug.native_aot().is_some();
    x.unknown = unknown(image, &x)
        .or(is_mixed.then_some(Unknown::Managed))
        .or(is_aot.then_some(Unknown::NativeAot));
    Ok(x)
}

/// Why what `x`'s roots reach doesn't say what is used, if it doesn't.
fn unknown(image: &turbonop_image::AnyImage<'_>, x: &Xref) -> Option<Unknown> {
    match image.kind() {
        turbonop_image::FileType::Object => return Some(Unknown::Object),
        turbonop_image::FileType::Debug => return Some(Unknown::NoCode),
        turbonop_image::FileType::Dump | turbonop_image::FileType::Linked => {}
    }
    // (A debug file not marked as one: MinGW's, of `--only-keep-debug`.)
    let sections = image.sections();
    let mut code = x.graph.nodes().iter().filter(|n| n.code).peekable();
    if code.peek().is_some()
        && code.all(|n| file_bytes_in(image, sections, n.start, n.end - n.start).is_empty())
    {
        return Some(Unknown::NoCode);
    }
    x.roots.is_empty().then_some(Unknown::NoRoots)
}

/// What a format's builder knows of an image beyond its symbols.
#[derive(Default)]
struct Given<'a> {
    /// The words that hold addresses, by address.
    slots: &'a [PointerSlot],
    /// Of an image whose linker resolved its own addresses in place (see
    /// [`turbonop_image::AnyImage::holds_pointers_in_place`]), what address a
    /// word of its data is ([`data_words`]).
    in_place: Option<&'a dyn Fn(u64) -> Option<u64>>,
    /// Nodes beside its symbols'.
    nodes: Vec<(Node, Info)>,
    /// Where else something in its data refers to something.
    filled: &'a [u64],
    /// The entries of a global offset table it doesn't have in its file,
    /// and what each holds.
    table: &'a [(u64, u64)],
}

/// The parts of a graph every format's builder makes the same way: the
/// symbols' nodes (with unlabeled data where pointers are), their code's
/// references, and the pointers `given`'s slots hold. The builder, and the
/// nodes' names.
fn common(
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    symbols: &[Symbol],
    arch: Arch,
    given: Given<'_>,
    unnamed: Unnamed,
) -> (Builder, Vec<Info>) {
    let code = Loaded::of(model.sections.iter().filter(|s| s.code()));
    let executable = |addr: u64| code.holds(addr);
    let mut nodes = symbol_nodes(symbols, &executable);
    nodes.extend(given.nodes);
    let slots = given.slots;
    let width = u64::from(arch.pointer_size().unwrap_or(8));
    let words = match given.in_place {
        Some(target) if image.holds_pointers_in_place(slots) => {
            let target = |v: u64| {
                let to = target(v)?;
                // (T32 code's address, its low bit set.)
                let thumb = arch == Arch::Arm && to & 1 == 1 && executable(to);
                Some(to - u64::from(thumb))
            };
            data_words(image, &model.sections, width, target)
        }
        _ => Vec::new(),
    };
    let filled = slots.iter().map(|s| s.address);
    let filled = filled.chain(word_slots(&words, &nodes));
    let filled = filled.chain(given.filled.iter().copied());
    unlabeled_data(
        &mut nodes,
        filled.collect::<Vec<u64>>().into_iter(),
        model,
        unnamed,
    );
    let (mut b, mut infos) = builder(nodes);
    b.mode(turbonop_listing::disasm::code_mode(image));
    for &(slot, to) in given.table {
        b.through(slot, to);
    }
    if arch == Arch::Arm {
        let thumb = turbonop_image::ThumbCode::of(image);
        let nodes = b.nodes().iter();
        let a32 = nodes.filter(|n| n.code && !thumb.at(n.start));
        let a32 = a32.map(|n| n.start).collect();
        b.a32(a32);
    }
    // (What refers into a table is said of the address it refers to, if every
    // address is asked about.)
    if image.coff().is_none() && unnamed == Unnamed::WithPointers {
        let filled = slots.iter().filter_map(|s| Some((s.address, s.target?)));
        let filled: Vec<(u64, u64)> = filled.chain(words.iter().copied()).collect();
        vtable_starts(&mut b, &infos, image, width, &filled, &executable);
    }
    got_entries(&mut b, image, model, slots);
    // (Code's literals: its sections' words.)
    let big = image.endian() == turbonop_core::Endian::Big;
    let sections = image.sections();
    let literal = |at: u64| -> Option<u64> {
        if !executable(at) {
            return None;
        }
        let w = file_bytes_in(image, sections, at, width);
        (w.len() as u64 == width).then(|| {
            if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            }
        })
    };
    let code: Vec<(u32, &[u8])> = (0..b.nodes().len() as u32)
        .filter(|&i| b.nodes()[i as usize].code)
        .map(|i| {
            let n = b.nodes()[i as usize];
            (i, file_bytes_in(image, sections, n.start, n.end - n.start))
        })
        .collect();
    b.code_all(arch, &code, &literal);
    unnamed_functions(&mut b, &mut infos, image, model, symbols, arch, &literal);
    if unnamed == Unnamed::All {
        unnamed_in_code(&mut b, &mut infos, model, arch);
    }
    for s in slots {
        if let Some(to) = s.target {
            pointer_edge(&mut b, s.address, to);
        }
    }
    word_edges(&mut b, &infos, &words);
    attach_blocks(&mut b, symbols);
    (b, infos)
}

/// A function's code away from the rest of it (its cold part, with the
/// landing pads that only its exception data names) is there for it.
fn attach_blocks(b: &mut Builder, symbols: &[Symbol]) {
    let mut functions: rustc_hash::FxHashMap<(Option<u32>, &str), Vec<u64>> =
        rustc_hash::FxHashMap::default();
    for s in symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::PrimaryBlock)
    {
        let of = functions.entry((s.compiland, &s.name)).or_default();
        of.push(s.addr);
    }
    if functions.is_empty() {
        return;
    }
    for s in symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::SeparatedBlock)
    {
        let name = s.name.strip_prefix(BLOCK_OF).unwrap_or(&s.name);
        let Some(block) = b.node_starting_at(s.addr) else {
            continue;
        };
        // (Several of one name, in one unit: any of them may be its.)
        for &function in functions.get(&(s.compiland, name)).into_iter().flatten() {
            if let Some(function) = b.node_starting_at(function).filter(|&f| f != block) {
                b.edge(function, block, Edge::Attached);
            }
        }
    }
}

/// The function an entry point's `address` is in. (Data isn't one: a file
/// whose header gives an address in data has no entry point to speak of.)
fn code_at(b: &Builder, address: u64) -> Option<u32> {
    b.node_at(address).filter(|&n| b.nodes()[n as usize].code)
}

/// The functions the loader calls (see
/// [`turbonop_image::ImageView::initializers`]): roots,
/// with what is in their lists' sections.
fn loader_roots(b: &Builder, image: &turbonop_image::AnyImage<'_>, roots: &mut Vec<(u32, Root)>) {
    for l in image.initializers() {
        for &(_, to) in &l.entries {
            if let Some(n) = b.node_at(to) {
                roots.push((n, Root::Initializers(l.full_name.clone())));
            }
        }
        if let Some((start, end)) = l.section {
            for n in within(b, start, end) {
                roots.push((n, Root::Initializers(l.full_name.clone())));
            }
        }
    }
}

/// Nodes without a contribution take their symbol's compiland (DWARF
/// records compile units' ranges of code only); `comdat` says whether a
/// compiland's data is in sections the linker could drop alone. (What the
/// linker must keep grows by the data that isn't.)
fn units_of_data(x: &mut Xref, symbols: &[Symbol], comdat: impl Fn(u32) -> bool) {
    let units: rustc_hash::FxHashMap<u64, u32> = symbols
        .iter()
        .filter_map(|s| Some((s.addr, s.compiland?)))
        .collect();
    let mut shared = false;
    for (j, n) in x.graph.nodes().iter().enumerate() {
        if x.contribution[j].is_none() {
            x.contribution[j] = units.get(&n.start).map(|&c| (c, comdat(c)));
            shared |= matches!(x.contribution[j], Some((_, false)));
        }
    }
    if shared {
        let mut kept: Vec<u32> = x.roots.iter().map(|r| r.0).collect();
        kept.extend(
            x.ids()
                .filter(|&j| matches!(x.contribution[j as usize], Some((_, false)))),
        );
        x.kept_reach = x.graph.reach(&kept);
    }
}

/// `IMAGE_SCN_LNK_COMDAT`.
const LNK_COMDAT: u32 = 0x1000;
