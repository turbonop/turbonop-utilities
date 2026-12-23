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

use turbonop_coff::Machine;
use turbonop_core::Rva;
use turbonop_image::ImageView;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;
use turbonop_pe_image::relocation::base_relocation_type;
use turbonop_xref::{Arch, Builder, Edge, Graph, Node, Reach};

use crate::Model;
use crate::symbols::{Symbol, SymbolKind};
use turbonop_elf::{SectionType, SegmentType, SymbolBinding, SymbolVisibility, section_index};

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
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Unknown::Object => {
                "it is an object file: what is used of it is known once it is linked"
            }
            Unknown::NoCode => "it describes a program's code without holding it",
            Unknown::NoRoots => "it has no entry point, exports, or initializers to start from",
        })
    }
}

/// The graph of an image, its nodes' names, and what its roots reach.
pub struct Xref {
    /// Whose terms its input sections are in.
    pub linker: Linker,
    /// The instruction set of the image's code.
    pub arch: Arch,
    /// How its code is read (its words' byte order, MIPS's flags).
    pub mode: turbonop_isa_code::Mode,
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

    /// A node's size in memory.
    pub fn size(&self, node: u32) -> u64 {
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

fn is_initializer_group(name: &str) -> bool {
    name.starts_with(".CRT$X") || name.starts_with(".rtc$")
}

/// The graph of a PE image or a COFF object, with its debug information
/// and the model and symbols built from it. (An object has only what its
/// symbols and data give: no code at RVAs, relocations, or tables.)
pub fn pe(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
) -> Result<Xref, String> {
    let coff = image.coff().ok_or("not a PE image")?;
    let file = image.pe();
    let bytes_at = |rva: u32, len: u32| file.and_then(|f| f.bytes_at_rva(Rva(rva), len).ok());
    let arch = match coff.machine() {
        Machine::AMD64 => Arch::X64,
        Machine::I386 => Arch::X86,
        Machine::ARM64 | Machine::ARM64X => Arch::Arm64,
        Machine::ARMNT | Machine::THUMB => Arch::Arm,
        m => return Err(format!("no cross-references for machine {m:#06x}")),
    };
    let executable = |addr: u64| {
        model.sections.iter().any(|s| {
            s.code() && addr >= s.addr && addr < s.addr.saturating_add(s.size.vm.max(s.size.file))
        })
    };

    let mut nodes = symbol_nodes(symbols, &executable);
    for g in model
        .groups
        .iter()
        .filter(|g| is_initializer_group(&g.name))
    {
        nodes.push((
            Node {
                start: g.addr,
                end: g.addr.saturating_add(g.extent()),
                code: false,
            },
            Info {
                name: format!("[{}]", g.name),
                aliases: Vec::new(),
                kind: None,
                unlabeled: None,
            },
        ));
    }
    // The base relocations: (slot, width).
    let relocs: Vec<(u64, u32)> = file
        .into_iter()
        .flat_map(ImageFile::base_relocations)
        .filter_map(|r| match r.kind {
            base_relocation_type::DIR64 => Some((u64::from(r.rva.0), 8)),
            base_relocation_type::HIGHLOW => Some((u64::from(r.rva.0), 4)),
            _ => None,
        })
        .collect();
    // Linked /FIXED (no base relocations): its data's words that are its
    // addresses, as an ELF executable's without relocations are.
    let pointer_size: u64 = if file.is_some_and(|f| f.optional_header().is_64()) {
        8
    } else {
        4
    };
    let base = file.map_or(0, |f| f.optional_header().image_base().get());
    let words = if relocs.is_empty() {
        data_words(image, &model.sections, pointer_size, |v| {
            v.checked_sub(base)
        })
    } else {
        Vec::new()
    };
    let slots = relocs.iter().map(|r| r.0);
    let slots = slots.chain(word_slots(&words, &nodes));
    unlabeled_data(&mut nodes, slots.collect::<Vec<u64>>().into_iter(), model);
    let (mut b, mut infos) = builder(nodes);
    // Nodes are at RVAs: the image starts at 0, and an absolute address
    // code builds (32-bit ARM's) is its preferred base more.
    b.image_base(0);
    b.absolute_bias(base);
    b.mode(turbonop_isa_code::Mode {
        x86_absolute: relocs.is_empty(),
        ..crate::disasm::code_mode(image)
    });
    let bytes = |start: u64, end: u64| -> &[u8] { file_bytes(image, start, end - start) };
    jumps(&mut b, model, arch, &bytes);

    // Code (scanned on every core).
    let mut code: Vec<(u32, &[u8])> = Vec::new();
    for i in 0..b.nodes().len() as u32 {
        let n = b.nodes()[i as usize];
        if !n.code {
            continue;
        }
        let len = u32::try_from(n.end - n.start).unwrap_or(u32::MAX);
        let Ok(rva) = u32::try_from(n.start) else {
            continue;
        };
        if let Some(bytes) = bytes_at(rva, len).or_else(|| {
            // A function's last bytes can lie past its section's file data.
            bytes_at(rva, 0).map(|_| &[][..])
        }) {
            code.push((i, bytes));
        }
    }
    b.code_all(arch, &code, &|_| None);
    unnamed_functions(&mut b, &mut infos, image, model, symbols, arch, &|_| None);

    // Each vtable's RTTI slot: the pointer just before it.
    let mut rtti_slots = rustc_hash::FxHashMap::default();
    for (i, info) in infos.iter().enumerate() {
        if info.name.contains("`vftable'") || info.aliases.iter().any(|a| a.contains("`vftable'")) {
            let start = b.nodes()[i].start;
            if let Some(slot) = start.checked_sub(pointer_size) {
                rtti_slots.insert(slot, i as u32);
            }
        }
    }

    // Pointers, from the base relocations.
    for &(slot, width) in &relocs {
        let Some(bytes) = bytes_at(slot as u32, width) else {
            continue;
        };
        let value = if width == 8 {
            u64::from_le_bytes(bytes.try_into().unwrap_or_default())
        } else {
            u64::from(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
        };
        let Some(to) = value.checked_sub(base) else {
            continue;
        };
        // (Only if it is one: without RTTI, the slot is the last of the
        // vtable before.)
        if let Some(&vtable) = rtti_slots.get(&slot)
            && let Some(t) = b.node_at(to)
            && infos[t as usize]
                .name
                .contains("`RTTI Complete Object Locator'")
        {
            b.edge(vtable, t, Edge::Attached);
            continue;
        }
        let in_code = b.node_at(slot).is_some_and(|f| b.nodes()[f as usize].code);
        b.edge_at(
            slot,
            to,
            if in_code {
                Edge::Address
            } else {
                Edge::Pointer
            },
        );
    }
    word_edges(&mut b, &infos, &words);

    // Without debug information: what a function runs on into, and what
    // data no name tells the use of (a throw's copy constructors) holds by
    // image-relative address.
    let mut held: Vec<u32> = Vec::new();
    if debug.is_none() {
        if arch == Arch::Arm64 {
            runs_on(&mut b, &bytes);
        }
        if pointer_size == 8 {
            let pdata = file
                .and_then(|f| f.data_directory(directory::EXCEPTION))
                .map_or(0..0, |d| {
                    let start = u64::from(d.virtual_address.get());
                    start..start + u64::from(d.size.get())
                });
            for (slot, to) in data_words(image, &model.sections, 4, Some) {
                let known = pdata.contains(&slot)
                    || b.node_at(slot).is_some_and(|n| {
                        let info = &infos[n as usize];
                        info.kind.is_some_and(|k| is_rva_table(k, &info.name))
                    });
                if !known
                    && let Some(n) = b.node_starting_at(to)
                    && b.nodes()[n as usize].code
                {
                    held.push(n);
                }
            }
            held.sort_unstable();
            held.dedup();
        }
    }

    // Exception data: functions own their .pdata entries, which own their
    // unwind data.
    for e in file.into_iter().flat_map(ImageFile::runtime_functions) {
        let entry = u64::from(e.rva.0);
        let (Some(func), Some(pdata)) =
            (b.node_at(u64::from(e.function.begin().0)), b.node_at(entry))
        else {
            continue;
        };
        b.edge(func, pdata, Edge::Attached);
        let unwind = match e.function {
            RuntimeFunction::X64 { unwind, .. } => Some(unwind.0),
            RuntimeFunction::Arm { unwind, .. } => (unwind & 3 == 0).then_some(unwind),
        };
        if let Some(u) = unwind.and_then(|u| b.node_at(u64::from(u))) {
            b.edge(pdata, u, Edge::Attached);
        }
    }
    // What delay-load descriptors name by RVA (the module handle, and each
    // table's entries up to and including the zero that ends it): the
    // delay-load helper reads it, as the loader reads imports.
    let mut delay_data: Vec<u32> = Vec::new();
    for dll in file.into_iter().flat_map(ImageFile::delay_imports) {
        let d = dll.descriptor;
        if let Some(h) = dll.rva(d.module_handle.get())
            && let Some(n) = b.node_at(u64::from(h.0))
        {
            delay_data.push(n);
        }
        for table in [
            d.import_address_table.get(),
            d.import_name_table.get(),
            d.bound_import_address_table.get(),
            d.unload_information_table.get(),
        ] {
            let Some(start) = dll.rva(table) else {
                continue;
            };
            for i in 0..1 << 16 {
                let at = u64::from(start.0) + i * pointer_size;
                // (An RVA is 32 bits: a table that runs past them ends.)
                let Ok(rva) = u32::try_from(at) else {
                    break;
                };
                let Some(entry) = bytes_at(rva, pointer_size as u32) else {
                    break;
                };
                if let Some(n) = b.node_at(at) {
                    delay_data.push(n);
                }
                if entry.iter().all(|&x| x == 0) {
                    break;
                }
            }
        }
    }
    delay_data.sort_unstable();
    delay_data.dedup();

    // RVA tables: values that are the start of code or of another table.
    let tables: Vec<u32> = (0..infos.len() as u32)
        .filter(|&i| {
            infos[i as usize]
                .kind
                .is_some_and(|k| is_rva_table(k, &infos[i as usize].name))
        })
        .collect();
    let mut targets = rustc_hash::FxHashMap::default();
    for (i, n) in b.nodes().iter().enumerate() {
        let table = tables.binary_search(&(i as u32)).is_ok();
        if n.code || table {
            targets.entry(n.start).or_insert((i as u32, table));
        }
    }
    for (at, to) in b.forwards() {
        if let Some(n) = b.node_starting_at(to) {
            targets.entry(at).or_insert((n, false));
        }
    }
    for &t in &tables {
        let n = b.nodes()[t as usize];
        let (Ok(rva), Ok(len)) = (u32::try_from(n.start), u32::try_from(n.end - n.start)) else {
            continue;
        };
        let Some(bytes) = bytes_at(rva, len) else {
            continue;
        };
        for w in bytes.windows(4) {
            let v = u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            if let Some(&(to, table)) = targets.get(&v) {
                b.edge(t, to, if table { Edge::Attached } else { Edge::Pointer });
            }
        }
    }

    // Roots.
    let mut roots: Vec<(u32, Root)> = Vec::new();
    if let Some(h) = file.map(ImageFile::optional_header)
        && let Some(n) = code_at(&b, u64::from(h.address_of_entry_point()))
    {
        roots.push((n, Root::EntryPoint));
    }
    if let Some(exports) = file.and_then(ImageFile::exports) {
        for e in exports.iter() {
            if let turbonop_pe_image::exports::ExportTarget::Rva(rva) = e.target
                && let Some(n) = b.node_at(u64::from(rva.0))
            {
                let name = e.name.map_or_else(
                    || format!("#{}", e.ordinal),
                    |n| String::from_utf8_lossy(n).into_owned(),
                );
                roots.push((n, Root::Export(name)));
            }
        }
    }
    for (index, name) in [
        (directory::LOAD_CONFIG, "load config"),
        (directory::TLS, "TLS"),
        (directory::IMPORT, "import"),
        (directory::IAT, "import address table"),
        (directory::RESOURCE, "resource"),
        (directory::DEBUG, "debug"),
        (directory::DELAY_IMPORT, "delay-load import"),
    ] {
        if let Some(d) = file.and_then(|f| f.data_directory(index)) {
            let start = u64::from(d.virtual_address.get());
            let end = start + u64::from(d.size.get());
            let mut inside = within(&b, start, end);
            if inside.is_empty()
                && let Some(n) = b.node_at(start)
            {
                inside.push(n);
            }
            roots.extend(inside.into_iter().map(|n| (n, Root::Directory(name))));
        }
    }
    // Thread-local data: code reaches it by offsets from the thread's
    // block, which no relocation or address shows.
    if let Some(t) = file.and_then(ImageFile::tls) {
        let start = t.start_of_raw_data.get().wrapping_sub(base);
        let end = t.end_of_raw_data.get().wrapping_sub(base) + u64::from(t.size_of_zero_fill);
        if start < end {
            for n in within(&b, start, end) {
                roots.push((n, Root::LoaderData("thread-local data")));
            }
        }
    }
    roots.extend(held.into_iter().map(|n| {
        let why = "data with no name to tell its use holds its address";
        (n, Root::Kept(why.to_string()))
    }));
    roots.extend(
        delay_data
            .into_iter()
            .map(|n| (n, Root::LoaderData("a delay-load import"))),
    );
    for (i, info) in infos.iter().enumerate() {
        if let Some(what) = info.kind.and_then(loader_data) {
            roots.push((i as u32, Root::LoaderData(what)));
        }
    }
    for g in model
        .groups
        .iter()
        .filter(|g| is_initializer_group(&g.name))
    {
        for n in within(&b, g.addr, g.addr.saturating_add(g.extent())) {
            roots.push((n, Root::Initializers(g.name.clone())));
        }
    }

    if crate::toolchain::Toolchain::of(image, Some(debug)) == crate::toolchain::Toolchain::Msvc {
        return finish(b, &infos, roots, debug, arch, Linker::Msvc, |c| {
            c.characteristics & LNK_COMDAT != 0
        });
    }
    // With DWARF, MinGW's linkers (GNU ld, and lld's MinGW driver) link
    // as ELF linkers do: a function's code is a section of its own if its
    // object was compiled with -ffunction-sections, dropped by
    // --gc-sections when nothing refers to it.
    let compiled = crate::compiled::Compiled::of(debug);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |c| {
        compiled.function_sections(c.compiland) != Some(false)
    })?;
    units_of_data(&mut x, symbols, |c| {
        compiled.data_sections(c) != Some(false)
    });
    Ok(x)
}

/// ARM64 code that runs on into the code right after it: a function whose
/// unwind data is in pieces, each found as a function where none is named.
/// (Code that ends in a call which doesn't return reads as this too: what
/// follows it isn't called unreachable for it.)
fn runs_on<'d>(b: &mut Builder, bytes: &dyn Fn(u64, u64) -> &'d [u8]) {
    let mut on: Vec<(u64, u64)> = Vec::new();
    for pair in b.nodes().windows(2) {
        let (from, to) = (pair[0], pair[1]);
        if !from.code || !to.code || from.end != to.start || from.end - from.start < 4 {
            continue;
        }
        let Ok(last) = <[u8; 4]>::try_from(bytes(from.end - 4, from.end)) else {
            continue;
        };
        let last = u32::from_le_bytes(last);
        let ends = last >> 26 == 0b00_0101 // b
            || last >> 25 == 0b110_1011 && last >> 21 & 0b11 != 1 // br, ret (not blr)
            || last >> 21 == 0b110_1010_0001 // brk
            || last == 0xD503_201F // nop: padding
            || last >> 16 == 0; // udf, zeros: padding
        if !ends {
            on.push((from.end - 4, to.start));
        }
    }
    for (at, to) in on {
        b.edge_at(at, to, Edge::Jump);
    }
}

/// What the graph says of each node, while it is built.
struct Info {
    name: String,
    aliases: Vec<String>,
    kind: Option<SymbolKind>,
    /// For unlabeled data, its section: it is split where referred
    /// to, and each piece named for its address.
    unlabeled: Option<String>,
}

/// Nodes: one per address range of the symbols; folded names are aliases.
fn symbol_nodes(symbols: &[Symbol], executable: &dyn Fn(u64) -> bool) -> Vec<(Node, Info)> {
    let mut nodes: Vec<(Node, Info)> = Vec::new();
    let mut sorted: Vec<&Symbol> = symbols.iter().collect();
    sorted.sort_by_key(|s| (s.addr, s.folded));
    for s in sorted {
        let size = s.size.vm.max(s.size.file);
        if let Some((n, info)) = nodes.last_mut()
            && n.start == s.addr
            && (s.folded || size == n.end - n.start)
        {
            info.aliases.push(s.name.clone());
            continue;
        }
        if s.folded || size == 0 {
            continue;
        }
        nodes.push((
            Node {
                start: s.addr,
                end: s.addr.saturating_add(size),
                code: executable(s.addr),
            },
            Info {
                name: s.name.clone(),
                aliases: Vec::new(),
                kind: Some(s.kind),
                unlabeled: None,
            },
        ));
    }
    nodes
}

/// Adds the functions no symbol gives the extent of that something refers
/// to ([`crate::inferred`]), so that what they refer to is reached through
/// them: each is named by the symbol there, if one is (without a size: an
/// assembler's, or a stripped PDB's), else by its address.
fn unnamed_functions(
    b: &mut Builder,
    infos: &mut Vec<Info>,
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    symbols: &[Symbol],
    arch: Arch,
    literal: &(dyn Fn(u64) -> Option<u64> + Sync),
) {
    use crate::inferred::{How, Reference, Wanted};
    if image.kind() == turbonop_image::FileType::Object {
        return;
    }
    let references: Vec<Reference> = b
        .missed()
        .map(|r| Reference {
            to: r.to,
            how: match r.via {
                turbonop_xref::Via::Call => How::Call,
                turbonop_xref::Via::Jump => How::Jump,
                _ => How::Address,
            },
            from: r.from,
        })
        .collect();
    let mut covered: Vec<(u64, u64)> = b.nodes().iter().map(|n| (n.start, n.end)).collect();
    covered.extend(b.forwards().map(|(at, _)| (at, at.saturating_add(1))));
    let named: Vec<(u64, &str)> = symbols
        .iter()
        .filter(|s| s.size.vm.max(s.size.file) == 0 && !s.folded)
        .map(|s| (s.addr, s.name.as_str()))
        .collect();
    let found = crate::inferred::functions(
        image,
        &model.sections,
        &covered,
        &named,
        Wanted::ReferredTo(&references),
    );
    let nodes: Vec<Node> = found
        .iter()
        .map(|f| Node {
            start: f.start,
            end: f.end,
            code: true,
        })
        .collect();
    let placed = b.insert(arch, &nodes);
    let mut added = placed
        .iter()
        .copied()
        .zip(found.into_iter().map(|f| Info {
            kind: Some(f.kind()),
            name: f.name,
            aliases: Vec::new(),
            unlabeled: None,
        }))
        .peekable();
    let mut old = std::mem::take(infos).into_iter();
    for i in 0..b.nodes().len() as u32 {
        match added.next_if(|a| a.0 == i) {
            Some((_, info)) => infos.push(info),
            None => infos.extend(old.next()),
        }
    }
    let sections = image.sections();
    let code: Vec<(u32, &[u8])> = placed
        .iter()
        .zip(&nodes)
        .map(|(&i, n)| (i, file_bytes_in(image, sections, n.start, n.end - n.start)))
        .collect();
    b.code_all(arch, &code, literal);
}

/// The jumps in code no symbol names, to functions one does: an
/// incremental link's table of them (`/INCREMENTAL`: every call and every
/// pointer goes to a function's jump there, so that the function can move
/// without them), as what refers to a jump means the function
/// ([`Builder::forward`]). Each is taken only if it goes to a function's
/// first byte.
fn jumps<'d>(b: &mut Builder, model: &Model, arch: Arch, bytes: &dyn Fn(u64, u64) -> &'d [u8]) {
    let mut found: Vec<(u64, u64)> = Vec::new();
    for s in model.sections.iter().filter(|s| s.code()) {
        let end = s.addr.saturating_add(s.size.vm.max(s.size.file));
        let mut at = s.addr;
        let first = b.nodes().partition_point(|n| n.start < s.addr);
        let nodes = b.nodes()[first..].iter().take_while(|n| n.start < end);
        for (start, past) in nodes.map(|n| (n.start, n.end)).chain([(end, end)]) {
            if start > at {
                jumps_in(b, arch, at, bytes(at, start), &mut found);
            }
            at = at.max(past);
        }
    }
    for (at, to) in found {
        b.forward(at, to);
    }
}

/// The jumps to functions in `code`, at `start`, in no function: (each
/// one's address, where it goes).
fn jumps_in(b: &Builder, arch: Arch, start: u64, code: &[u8], out: &mut Vec<(u64, u64)>) {
    let function = |to: u64| {
        b.node_starting_at(to)
            .is_some_and(|n| b.nodes()[n as usize].code)
    };
    match arch {
        // `jmp rel32`, one after another, not aligned.
        Arch::X64 | Arch::X86 => {
            let mut i = 0;
            // (Where one may start: at the start, after padding, or after
            // another; not a function's last instruction.)
            let mut apart = true;
            while let Some(&[op, a, b, c, d]) = code.get(i..i + 5) {
                let next = start.wrapping_add(i as u64 + 5);
                let to = next.wrapping_add_signed(i64::from(i32::from_le_bytes([a, b, c, d])));
                if op == 0xE9 && apart && function(to) {
                    out.push((next.wrapping_sub(5), to));
                    i += 5;
                } else {
                    apart = op == 0xCC;
                    i += 1;
                }
            }
        }
        // `b`, or, farther, `adrp x16`, `add x16, x16`, `br x16`.
        Arch::Arm64 => {
            let skip = start.wrapping_neg() % 4;
            let words = code.get(skip as usize..).unwrap_or_default();
            let words: Vec<u32> = words
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            let mut apart = true;
            // (The rest of one just found.)
            let mut rest = 0;
            for (i, &w) in words.iter().enumerate() {
                if rest > 0 {
                    rest -= 1;
                    continue;
                }
                // (Padding: zeros, or `brk`.)
                let padding = w == 0 || w & 0xFFE0_001F == 0xD420_0000;
                let starts = std::mem::replace(&mut apart, padding);
                if !starts {
                    continue;
                }
                let pc = start.wrapping_add(skip + 4 * i as u64);
                let to = if w >> 26 == 0b00_0101 {
                    let words = (w << 6).cast_signed() >> 6;
                    pc.wrapping_add_signed(i64::from(words) * 4)
                } else if let Some(&[adrp, add, br]) = words.get(i..i + 3)
                    && adrp & 0x9F00_001F == 0x9000_0010
                    && add & 0xFFC0_03FF == 0x9100_0210
                    && br == 0xD61F_0200
                {
                    let pages = ((adrp >> 5 & 0x7_FFFF) << 2 | adrp >> 29 & 3) << 11;
                    let page = i64::from(pages.cast_signed() >> 11) << 12;
                    (pc & !0xFFF)
                        .wrapping_add_signed(page)
                        .wrapping_add(u64::from(add >> 10 & 0xFFF))
                } else {
                    continue;
                };
                if function(to) {
                    out.push((pc, to));
                    apart = true;
                    rest = if w >> 26 == 0b00_0101 { 0 } else { 2 };
                }
            }
        }
        _ => {}
    }
}

/// Data that holds pointers (at `slots`) but has no symbol (a Rust trait
/// object's vtable, a compiler's anonymous table): the range between its
/// neighbors in its section, as a node, so that what refers to it and
/// what it points to stay connected; split where it is referred to (an
/// object starts where code takes its address), so that one object
/// doesn't make the others in the range reached.
fn unlabeled_data(nodes: &mut Vec<(Node, Info)>, slots: impl Iterator<Item = u64>, model: &Model) {
    let mut spans: Vec<(u64, u64)> = nodes.iter().map(|(n, _)| (n.start, n.end)).collect();
    spans.sort_unstable();
    let mut covered = Vec::with_capacity(spans.len());
    let mut end = 0;
    for s in &spans {
        end = end.max(s.1);
        covered.push(end);
    }
    let mut gaps = std::collections::BTreeMap::new();
    for slot in slots {
        let i = spans.partition_point(|s| s.0 <= slot);
        let before = if i == 0 { 0 } else { covered[i - 1] };
        if before > slot {
            continue;
        }
        let Some(sec) = model
            .sections
            .iter()
            .find(|s| slot >= s.addr && slot < s.addr.saturating_add(s.size.vm.max(s.size.file)))
            .filter(|s| !s.code())
        else {
            continue;
        };
        let lo = before.max(sec.addr);
        let hi = spans
            .get(i)
            .map_or(u64::MAX, |s| s.0)
            .min(sec.addr.saturating_add(sec.size.vm.max(sec.size.file)));
        gaps.entry(lo).or_insert((hi, sec.name.clone()));
    }
    for (lo, (hi, section)) in gaps {
        nodes.push((
            Node {
                start: lo,
                end: hi,
                code: false,
            },
            Info {
                name: String::new(),
                aliases: Vec::new(),
                kind: None,
                unlabeled: Some(section),
            },
        ));
    }
}

/// The builder of `nodes` (in its order: by start, outer first), with
/// their names along; unlabeled data split where referred to.
fn builder(mut nodes: Vec<(Node, Info)>) -> (Builder, Vec<Info>) {
    nodes.sort_by_key(|(n, _)| (n.start, std::cmp::Reverse(n.end)));
    let (nodes, infos): (Vec<Node>, Vec<Info>) = nodes.into_iter().unzip();
    let mut b = Builder::new(nodes);
    for (i, info) in infos.iter().enumerate() {
        if info.unlabeled.is_some() {
            b.split(i as u32);
        }
    }
    debug_assert!(
        b.nodes()
            .windows(2)
            .all(|w| (w[0].start, std::cmp::Reverse(w[0].end))
                <= (w[1].start, std::cmp::Reverse(w[1].end)))
    );
    (b, infos)
}

/// The nodes wholly within `[start, end)`.
/// Exception data, attached to each function its frame description (an
/// ELF image's `.eh_frame`, a Mach-O image's `__eh_frame`) names it for:
/// its LSDA (what is in it, to the next LSDA or its section's end: its
/// type table's slots, which point to type information) and its
/// personality routine (or the pointer to it).
fn attach_exception_data(b: &mut Builder, image: &turbonop_image::AnyImage<'_>) {
    let frames = crate::frames::frames(image);
    let tables: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| s.name == b".gcc_except_table" || s.name == b"__gcc_except_tab")
        .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
        .collect();
    let mut lsdas: Vec<u64> = frames.iter().filter_map(|f| f.lsda).collect();
    lsdas.sort_unstable();
    lsdas.dedup();
    for f in &frames {
        let Some(func) = b.node_starting_at(f.function) else {
            continue;
        };
        let mut attached: Vec<u32> = Vec::new();
        if let Some(at) = f.lsda {
            let end = tables
                .iter()
                .find(|t| (t.0..t.1).contains(&at))
                .map_or(at, |t| t.1);
            let next = lsdas
                .get(lsdas.partition_point(|&l| l <= at))
                .copied()
                .filter(|&n| n < end)
                .unwrap_or(end);
            attached.extend(b.node_at(at));
            attached.extend(within(b, at, next));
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
) -> Result<Xref, String> {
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
    let mut contributions = debug.contributions().map_err(|e| e.to_string())?;
    contributions.sort_by_key(|c| c.addr);
    let (compilands, libraries) = debug
        .compilands()
        .map_err(|e| e.to_string())?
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
        mode,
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
        kept_reach,
    })
}

/// The cross-reference graph of an image: PE's (see [`pe`]) or ELF's
/// (see [`elf`]).
pub fn build(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
) -> Result<Xref, String> {
    let mut x = if image.coff().is_some() {
        pe(image, debug, model, symbols)?
    } else if image.elf().is_some() {
        elf(image, debug, model, symbols)?
    } else if image.macho().is_some() {
        macho(image, debug, model, symbols)?
    } else if image.wasm().is_some() {
        wasm(image, debug, model, symbols)?
    } else {
        return Err(
            "cross-references are of PE, ELF, Mach-O, and WebAssembly images, so far".into(),
        );
    };
    x.unknown = unknown(image, &x);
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

/// The parts of a graph every format's builder makes the same way: the
/// symbols' nodes (with unlabeled data where pointers are), their code's
/// references, and the pointers the image's slots hold. The builder, the
/// nodes' names, and the slots. `in_place`: of an image whose linker
/// resolved every address in place (one with no slots), what address a word
/// of its data is ([`data_words`]).
fn common(
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    symbols: &[Symbol],
    arch: Arch,
    in_place: Option<&dyn Fn(u64) -> Option<u64>>,
) -> (Builder, Vec<Info>, Vec<turbonop_image::PointerSlot>) {
    let executable = |addr: u64| {
        model.sections.iter().any(|s| {
            s.code() && addr >= s.addr && addr < s.addr.saturating_add(s.size.vm.max(s.size.file))
        })
    };
    let mut nodes = symbol_nodes(symbols, &executable);
    let slots = image.pointer_slots();
    let width = u64::from(arch.pointer_size().unwrap_or(8));
    let words = match in_place {
        Some(target) if slots.is_empty() => data_words(image, &model.sections, width, target),
        _ => Vec::new(),
    };
    let filled = slots.iter().map(|s| s.address);
    let filled = filled.chain(word_slots(&words, &nodes));
    unlabeled_data(&mut nodes, filled.collect::<Vec<u64>>().into_iter(), model);
    let (mut b, mut infos) = builder(nodes);
    b.mode(crate::disasm::code_mode(image));
    if arch == Arch::Arm {
        const EF_ARM_BE8: u32 = 0x0080_0000;
        let big = image.endian() == turbonop_core::Endian::Big
            && image
                .elf()
                .is_some_and(|e| e.header().flags & EF_ARM_BE8 == 0);
        b.a32(a32_functions(image, b.nodes()), big);
    }
    got_entries(&mut b, image, model, &slots);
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
    for s in &slots {
        if let Some(to) = s.target {
            pointer_edge(&mut b, s.address, to);
        }
    }
    word_edges(&mut b, &infos, &words);
    (b, infos, slots)
}

/// Which of a 32-bit ARM ELF image's `nodes` (by start) are A32 code: a
/// function's symbol says by its address's low bit (set for T32). Where no
/// symbol says, as the program's first instruction is.
fn a32_functions(image: &turbonop_image::AnyImage<'_>, nodes: &[Node]) -> turbonop_hash::Set<u64> {
    let Some(elf) = image.elf() else {
        return turbonop_hash::Set::default();
    };
    let mut set: rustc_hash::FxHashMap<u64, bool> = rustc_hash::FxHashMap::default();
    for table in elf
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
    {
        for s in elf.symbols_in(table) {
            if s.kind == turbonop_elf::SymbolType::FUNC {
                set.insert(s.value & !1, s.value & 1 == 0);
            }
        }
    }
    let entry = elf.header().entry;
    let otherwise = entry != 0 && entry & 1 == 0;
    nodes
        .iter()
        .filter(|n| n.code && set.get(&n.start).copied().unwrap_or(otherwise))
        .map(|n| n.start)
        .collect()
}

/// An ELF image's GOT entries (`.got`'s and `.got2`'s words), each one's target (its
/// relocation's, or the word itself, in place: a static image's), for
/// code that loads them (see [`Builder::through`]).
fn got_entries(
    b: &mut Builder,
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    slots: &[turbonop_image::PointerSlot],
) {
    if image.elf().is_none() {
        return;
    }
    let width = u64::from(image.arch().pointer_size().unwrap_or(8));
    let big = image.endian() == turbonop_core::Endian::Big;
    let relocated: rustc_hash::FxHashMap<u64, u64> = slots
        .iter()
        .filter_map(|s| Some((s.address, s.target?)))
        .collect();
    // (32-bit PowerPC's PIC code's entries are `.got2`'s.)
    for s in model
        .sections
        .iter()
        .filter(|s| s.name == ".got" || s.name == ".got2")
    {
        let data = file_bytes(image, s.addr, s.size.file.min(s.size.vm.max(s.size.file)));
        for (i, w) in data.chunks_exact(width as usize).enumerate() {
            let slot = s.addr.saturating_add(i as u64 * width);
            let word = if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            };
            // (MIPS's local entries hold pages' addresses: no node's.)
            let to = relocated.get(&slot).copied().unwrap_or(word);
            if to != 0 {
                b.through(slot, to);
            }
        }
    }
}

/// The file's bytes at an address: as many as its section has there.
fn file_bytes<'d>(image: &turbonop_image::AnyImage<'d>, start: u64, len: u64) -> &'d [u8] {
    file_bytes_in(image, image.sections(), start, len)
}

/// [`file_bytes`], of `sections` (the image's, listed once: a
/// WebAssembly module's take reading its names).
fn file_bytes_in<'d>(
    image: &turbonop_image::AnyImage<'d>,
    sections: &[turbonop_image::Section<'d>],
    start: u64,
    len: u64,
) -> &'d [u8] {
    let Some(s) = sections
        .iter()
        .find(|s| s.file_size > 0 && start >= s.address && start - s.address < s.file_size)
    else {
        return &[];
    };
    let len = len.min(s.file_size - (start - s.address));
    image.bytes_at(start, len).unwrap_or(&[])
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

/// The addresses in the data of an image whose linker resolved them in
/// place (a static ELF executable; a PE image linked `/FIXED`: no
/// relocations to say where they are; a WebAssembly module): its aligned
/// words that are addresses in its sections (as `target` gives a word's
/// address in the image: less a PE image's preferred base, or in a module's
/// linear memory). Each one's slot, and what it holds.
pub fn data_words(
    image: &turbonop_image::AnyImage<'_>,
    sections: &[crate::Section],
    width: u64,
    target: impl Fn(u64) -> Option<u64>,
) -> Vec<(u64, u64)> {
    if width == 0 {
        return Vec::new();
    }
    let loaded: Vec<(u64, u64)> = sections
        .iter()
        .map(|s| {
            let size = s.size.vm.max(s.size.file);
            (s.addr, s.addr.saturating_add(size))
        })
        .collect();
    let big = image.endian() == turbonop_core::Endian::Big;
    let mut out = Vec::new();
    for s in sections
        .iter()
        .filter(|s| !s.code() && s.size.file > 0)
        // (A GOT's entry is its code's reference: see [`got_entries`].)
        .filter(|s| s.name != ".got" && s.name != ".got2")
    {
        // (The bytes the file has: a section's size is what its header
        // says, which a damaged file can make anything.)
        // (A PE section's file size is padded past its contents.)
        let size = if s.size.vm > 0 {
            s.size.file.min(s.size.vm)
        } else {
            s.size.file
        };
        let first = s.addr.checked_next_multiple_of(width).unwrap_or(u64::MAX);
        let data = file_bytes(image, first, size.saturating_sub(first - s.addr));
        for (i, w) in data.chunks_exact(width as usize).enumerate() {
            let v = if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            };
            if let Some(to) = target(v)
                && loaded.iter().any(|&(start, end)| to >= start && to < end)
            {
                out.push((first + i as u64 * width, to));
            }
        }
    }
    out
}

/// The slots of `words` that hold the start of one of `nodes`: pointers,
/// whether or not a symbol names the data they are in.
fn word_slots(words: &[(u64, u64)], nodes: &[(Node, Info)]) -> Vec<u64> {
    if words.is_empty() {
        return Vec::new();
    }
    let starts: rustc_hash::FxHashSet<u64> = nodes.iter().map(|(n, _)| n.start).collect();
    words
        .iter()
        .filter(|w| starts.contains(&w.1))
        .map(|w| w.0)
        .collect()
}

/// `words` as pointers: those that are a node's start, or in unlabeled data
/// (which has pointers of its own, and so is no number's likely value).
fn word_edges(b: &mut Builder, infos: &[Info], words: &[(u64, u64)]) {
    for &(slot, to) in words {
        if let Some(n) = b.node_at(to)
            && (b.nodes()[n as usize].start == to || infos[n as usize].unlabeled.is_some())
        {
            pointer_edge(b, slot, to);
        }
    }
}

/// A pointer at `slot` to `to`: an address code takes, or data's pointer.
fn pointer_edge(b: &mut Builder, slot: u64, to: u64) {
    let in_code = b.node_at(slot).is_some_and(|f| b.nodes()[f as usize].code);
    b.edge_at(
        slot,
        to,
        if in_code {
            Edge::Address
        } else {
            Edge::Pointer
        },
    );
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

/// The cross-reference graph of a Mach-O image (an executable, dylib, or
/// bundle), from its symbols, code, and fixups (rebases; binds are
/// imports'). Roots: the entry point (`LC_MAIN`), a dylib's or bundle's
/// exports (its exports trie), the initializers and terminators dyld calls
/// (`S_MOD_INIT_FUNC_POINTERS`, `S_MOD_TERM_FUNC_POINTERS`,
/// `S_INIT_FUNC_OFFSETS`), and thread-local data (an executable's exports
/// aren't: `-dead_strip` drops them). Contributions are
/// compile units', taken as atoms `-dead_strip` could drop alone.
pub fn macho(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
) -> Result<Xref, String> {
    use turbonop_macho::{FileType, SectionType};
    let m = image.macho().ok_or("not a Mach-O image")?;
    let arch = image.arch();
    if !matches!(arch, Arch::X64 | Arch::X86 | Arch::Arm64 | Arch::Arm) {
        return Err(format!("no cross-references for {}", arch.name()));
    }
    let (mut b, infos, slots) = common(image, model, symbols, arch, None);
    attach_exception_data(&mut b, image);

    let mut roots: Vec<(u32, Root)> = Vec::new();
    let mi = image.macho_image();
    if let Some(n) = mi
        .and_then(turbonop_macho_image::ImageFile::entry)
        .and_then(|e| code_at(&b, e))
    {
        roots.push((n, Root::EntryPoint));
    }
    // An executable exports its global symbols, but they aren't roots:
    // -dead_strip drops what nothing reaches of them (unless linked with
    // -export_dynamic, which the image doesn't record). A dylib's or a
    // bundle's are.
    if m.header().filetype != FileType::EXECUTE {
        for e in mi
            .map(turbonop_macho_image::ImageFile::exports)
            .unwrap_or_default()
        {
            if let Some(n) = e.address.and_then(|a| b.node_at(a)) {
                roots.push((
                    n,
                    Root::Export(String::from_utf8_lossy(&e.name).into_owned()),
                ));
            }
        }
    }
    for s in m.sections() {
        let name = format!(
            "{},{}",
            String::from_utf8_lossy(s.segname),
            String::from_utf8_lossy(s.sectname)
        );
        let (start, end) = (s.addr, s.addr.saturating_add(s.size));
        // What -dead_strip keeps whatever reaches it: a section marked
        // so, and the lists the Objective-C and Swift runtimes read (and
        // what they point to).
        if let Some(why) = macho_kept(s.sectname, s.flags) {
            let why = format!("{why} ({name})");
            for n in within(&b, start, end) {
                roots.push((n, Root::Kept(why.clone())));
            }
            if s.sectname.starts_with(b"__objc_") {
                let i = slots.partition_point(|p| p.address < start);
                for p in slots[i..].iter().take_while(|p| p.address < end) {
                    if let Some(n) = p.target.and_then(|t| b.node_at(t)) {
                        roots.push((n, Root::Kept(why.clone())));
                    }
                }
            } else if s.sectname.starts_with(b"__swift5_") {
                // (Arrays of 32-bit offsets from each entry, the low bits
                // of a type's its kind.)
                let bytes = file_bytes(image, start, s.size);
                for (i, w) in bytes.as_chunks::<4>().0.iter().enumerate().take(1 << 20) {
                    let off = i64::from(i32::from_le_bytes(*w));
                    let at = start.saturating_add(4 * i as u64);
                    let to = at.wrapping_add_signed(off) & !3;
                    if let Some(n) = b.node_at(to) {
                        roots.push((n, Root::Kept(why.clone())));
                    }
                }
            }
            continue;
        }
        match s.kind() {
            SectionType::THREAD_LOCAL_REGULAR
            | SectionType::THREAD_LOCAL_ZEROFILL
            | SectionType::THREAD_LOCAL_VARIABLES
            | SectionType::THREAD_LOCAL_VARIABLE_POINTERS => {
                for n in within(&b, start, end) {
                    roots.push((n, Root::LoaderData("thread-local data")));
                }
            }
            _ => continue,
        }
        for n in within(&b, start, end) {
            roots.push((n, Root::Initializers(name.clone())));
        }
    }
    // dyld's initializers and terminators.
    loader_roots(&b, image, &mut roots);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::MachO, |_| true)?;
    units_of_data(&mut x, symbols, |_| true);
    Ok(x)
}

/// Why ld64 keeps a Mach-O section whatever reaches it, if it does: it's
/// marked `S_ATTR_NO_DEAD_STRIP`, or the Objective-C runtime enumerates
/// it (its classes, categories, and protocols), or Swift's (its types,
/// protocols, conformances, and dynamic replacements).
fn macho_kept(sectname: &[u8], flags: u32) -> Option<&'static str> {
    use turbonop_macho::section_flags::S_ATTR_NO_DEAD_STRIP;
    let kept = match sectname {
        b"__objc_classlist" | b"__objc_nlclslist" => {
            Some("an Objective-C class, which the runtime registers from its list")
        }
        b"__objc_catlist" | b"__objc_catlist2" | b"__objc_nlcatlist" => {
            Some("an Objective-C category, which the runtime attaches from its list")
        }
        b"__objc_protolist" => Some("an Objective-C protocol, which the runtime registers"),
        b"__swift5_types" | b"__swift5_types2" => {
            Some("a Swift type, which the runtime finds by its list")
        }
        b"__swift5_protos" => Some("a Swift protocol, which the runtime finds by its list"),
        b"__swift5_proto" => Some("a Swift conformance, which the runtime finds by its list"),
        b"__swift5_replace" | b"__swift5_replac2" => {
            Some("a Swift dynamic replacement, which the runtime applies")
        }
        b"__swift5_acfuncs" => Some("a Swift accessible function, which the runtime finds"),
        _ => None,
    };
    kept.or_else(|| {
        (flags & S_ATTR_NO_DEAD_STRIP != 0)
            .then_some("in a section -dead_strip keeps (S_ATTR_NO_DEAD_STRIP)")
    })
}

/// The cross-reference graph of a WebAssembly module, from its symbols
/// (functions at their bodies' code-section offsets, as DWARF has them;
/// data at its addresses in linear memory, `WASM_MEMORY` on) and code: its
/// calls, tail calls, and `ref.func`s; its constants and memory accesses'
/// offsets that are data's addresses (as wasm-ld resolves them in place);
/// and its data's words that are data's addresses. Roots: its exports
/// (functions, and data an exported global holds the address of), its
/// start function, and the functions its element segments put in tables
/// (any of them can be called indirectly). Its linker is taken to be
/// wasm-ld, which drops functions and data as ELF linkers drop sections
/// (`--gc-sections`).
pub fn wasm(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
) -> Result<Xref, String> {
    use turbonop_wasm_isa::code;
    let m = image.wasm().ok_or("not a WebAssembly module")?;
    let arch = image.arch();
    // (Its data's pointers to data: a module's pointers are linear memory's
    // addresses; its functions' are table indices.)
    let in_place = |v: u64| {
        (v != 0)
            .then(|| turbonop_image::WASM_MEMORY.checked_add(v))
            .flatten()
    };
    let (mut b, infos, _) = common(image, model, symbols, arch, Some(&in_place));
    let code_at = m
        .sections()
        .iter()
        .find(|s| s.id == turbonop_wasm::SECTION_CODE)
        .map_or(0, |s| s.contents_offset);
    // Each defined function's address: its body's (after its size), in
    // the code section.
    let mut address: rustc_hash::FxHashMap<u32, u64> = rustc_hash::FxHashMap::default();
    let pieces = m.functions();
    for p in &pieces {
        if let Some((at, _)) = m.body(p) {
            address.insert(p.index, at - code_at);
        }
    }
    for p in &pieces {
        let (Some((at, body)), Some(&from)) = (m.body(p), address.get(&p.index)) else {
            continue;
        };
        let Ok(locals) = code::locals(body) else {
            continue;
        };
        let Some(instructions) = body.get(locals.code_start..) else {
            continue;
        };
        let first = at - code_at + locals.code_start as u64;
        for (off, inst) in code::instructions(instructions) {
            let Ok(i) = inst else { break };
            let pc = first + off as u64;
            // A constant or an access's offset that is data's address
            // (wasm-ld resolves them in place: `i32.const`, or a load's
            // offset from a zero base).
            let imm = i.immediates();
            let memory = match &imm {
                code::Imm::I32(v) => Some(u64::from(v.cast_unsigned())),
                code::Imm::I64(v) => Some(v.cast_unsigned()),
                code::Imm::MemArg(a) | code::Imm::MemArgLane(a, _) => Some(a.offset),
                _ => None,
            };
            if let Some(v) = memory.filter(|&v| v != 0)
                && let Some(to) = turbonop_image::WASM_MEMORY.checked_add(v)
                && let Some(n) = b.node_at(to)
                && !b.nodes()[n as usize].code
            {
                let to = b.nodes()[n as usize].start;
                if b.node_at(pc).is_some() {
                    b.edge_at(pc, to, Edge::Address);
                } else {
                    b.edge_at(from, to, Edge::Address);
                }
                continue;
            }
            let code::Imm::Index(f) = imm else { continue };
            let opcode = i.opcode();
            let kind = match (opcode.prefix(), opcode.code()) {
                // call, return_call, ref.func
                (0, 0x10) => Edge::Call,
                (0, 0x12) => Edge::Jump,
                (0, 0xD2) => Edge::Address,
                _ => continue,
            };
            if let Some(&to) = address.get(&f) {
                // (From the instruction, in the calling function.)
                if b.node_at(pc).is_some() {
                    b.edge_at(pc, to, kind);
                } else {
                    b.edge_at(from, to, kind);
                }
            }
        }
    }
    let mut roots: Vec<(u32, Root)> = Vec::new();
    for e in m.exports() {
        if e.kind != 0 {
            continue;
        }
        if let Some(n) = address.get(&e.index).and_then(|&a| b.node_at(a)) {
            roots.push((
                n,
                Root::Export(String::from_utf8_lossy(e.name).into_owned()),
            ));
        }
    }
    if let Some(n) = m
        .start_function()
        .and_then(|f| address.get(&f))
        .and_then(|&a| b.node_at(a))
    {
        roots.push((n, Root::EntryPoint));
    }
    for f in m.element_functions() {
        if let Some(n) = address.get(&f).and_then(|&a| b.node_at(a)) {
            roots.push((
                n,
                Root::LoaderData("a table's functions (called indirectly)"),
            ));
        }
    }
    // Exported data: the image's data symbols from exported globals.
    for s in image.symbols() {
        if s.kind == turbonop_image::SymbolKind::Data
            && s.source == turbonop_image::SymbolSource::Exported
            && let Some(n) = b.node_at(s.address)
            && b.nodes()[n as usize].start == s.address
        {
            roots.push((
                n,
                Root::Export(String::from_utf8_lossy(s.name).into_owned()),
            ));
        }
    }
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |_| true)?;
    units_of_data(&mut x, symbols, |_| true);
    Ok(x)
}

/// The cross-reference graph of an ELF image (an executable or shared
/// object), from its symbols, code, and pointers:
///
/// - Pointers: the slots its dynamic relocations (and packed relative
///   ones) fill. An executable with none (not position-independent: the
///   linker resolved every address in place) has its data's aligned words
///   that are the start of a symbol taken as pointers to it.
/// - Roots: the entry point, the exported (dynamic) symbols, the
///   initializers and finalizers the loader calls (`.preinit_array`,
///   `.init_array`, `.fini_array`, `.ctors`, `.dtors`, `DT_INIT`,
///   `DT_FINI`), and thread-local data.
///
/// - Exception data: a function's LSDA (its catch clauses and cleanups, in
///   `.gcc_except_table`, with the type information they name) and its
///   personality routine are attached to it, as its `.eh_frame` FDE says.
///
/// Contributions are compile units', whose input sections
/// DWARF doesn't record: each is taken as one the linker could drop alone
/// (as `-ffunction-sections` and `--gc-sections` make them).
pub fn elf(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
) -> Result<Xref, String> {
    let file = image.elf().ok_or("not an ELF image")?;
    let arch = image.arch();
    if !matches!(
        arch,
        Arch::X64
            | Arch::X86
            | Arch::Arm64
            | Arch::Arm
            | Arch::RiscV32
            | Arch::RiscV64
            | Arch::LoongArch32
            | Arch::LoongArch64
            | Arch::PowerPc
            | Arch::PowerPc64
            | Arch::Mips
            | Arch::Mips64
    ) {
        return Err(format!("no cross-references for {}", arch.name()));
    }
    let (mut b, infos, _) = common(
        image,
        model,
        symbols,
        arch,
        (!file.is_object()).then_some(&Some),
    );

    attach_exception_data(&mut b, image);

    // Roots.
    let mut roots: Vec<(u32, Root)> = Vec::new();
    if let Some(n) = code_at(&b, file.header().entry) {
        roots.push((n, Root::EntryPoint));
    }
    for sym in file
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::DYNSYM)
        .flat_map(|t| file.symbols_in(t))
    {
        let exported = sym.shndx != section_index::UNDEF
            && matches!(sym.bind, SymbolBinding::GLOBAL | SymbolBinding::WEAK)
            && matches!(
                sym.visibility,
                SymbolVisibility::DEFAULT | SymbolVisibility::PROTECTED
            );
        if exported
            && !sym.name.is_empty()
            && let Some(n) = b.node_at(sym.value)
        {
            roots.push((
                n,
                Root::Export(String::from_utf8_lossy(sym.name).into_owned()),
            ));
        }
    }
    // The loader's initializers and finalizers: arrays of them, and the
    // dynamic table's single ones.
    loader_roots(&b, image, &mut roots);
    // Thread-local data: code reaches it by offsets from the thread's
    // block, which no relocation or address shows.
    for p in image
        .elf_image()
        .iter()
        .flat_map(|i| i.segments())
        .filter(|p| p.kind == SegmentType::TLS)
    {
        for n in within(&b, p.vaddr, p.vaddr.saturating_add(p.memsz)) {
            roots.push((n, Root::LoaderData("thread-local data")));
        }
    }
    // What --gc-sections keeps whatever reaches it: sections named as C
    // identifiers that `__start_` and `__stop_` symbols enumerate (lld's
    // and GNU ld's default; -z start-stop-gc collects them instead). (Not
    // by SHF_GNU_RETAIN, `__attribute__((retain))`: the linker marks the
    // whole output section, `.text` say, if one input section had it.)
    let starts_of: std::collections::HashSet<Vec<u8>> = file
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
        .flat_map(|t| file.symbols_in(t))
        .filter_map(|s| s.name.strip_prefix(b"__start_").map(<[u8]>::to_vec))
        .collect();
    for s in file
        .sections()
        .iter()
        .filter(|s| s.is_alloc() && s.size > 0)
    {
        let name = String::from_utf8_lossy(s.name).into_owned();
        if !starts_of.contains(s.name) {
            continue;
        }
        let why = format!("in {name}, which __start_{name} and __stop_{name} enumerate");
        for n in within(&b, s.addr, s.addr.saturating_add(s.size)) {
            roots.push((n, Root::Kept(why.clone())));
        }
    }
    // A function's code is a section of its own, which the linker can drop
    // alone, unless its object was compiled without -ffunction-sections
    // (as recorded): then the object's code is one section, kept whole.
    let compiled = crate::compiled::Compiled::of(debug);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |c| {
        compiled.function_sections(c.compiland) != Some(false)
    })?;
    units_of_data(&mut x, symbols, |c| {
        compiled.data_sections(c) != Some(false)
    });
    Ok(x)
}

/// `IMAGE_SCN_LNK_COMDAT`.
const LNK_COMDAT: u32 = 0x1000;
