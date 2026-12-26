//! Fingerprints of a PE image's functions and data (see
//! `turbonop_fingerprint`), over its cross-reference graph's nodes.
//!
//! Code is hashed from its instructions; data from its bytes with its
//! pointers (the base relocations in it) masked; imports by name. The
//! classes compare across images: two builds' functions with the same
//! class do the same thing and refer to things that are the same.

use turbonop_fingerprint::{Item, Resolve, code, data, named, refine};
use turbonop_image::{AnyImage, Format, ImageView};
use turbonop_xref::Arch;

use crate::xref::Xref;
use turbonop_program_model::Model;
use turbonop_program_model::data::Loaded;
use turbonop_program_model::symbols::SymbolKind;

/// How many rounds of refinement at most (each splits classes until none
/// do; a chain of references this long is far past what images have).
const ROUNDS: usize = 64;

/// How many nodes a thread takes at a time: few enough that a run of large
/// functions is shared, enough that taking them costs nothing.
const BATCH: usize = 64;

struct Nodes<'a>(&'a turbonop_xref::Graph);

impl Resolve for Nodes<'_> {
    fn node_at(&self, address: u64) -> Option<u32> {
        self.0.node_at(address)
    }

    fn node_starting_at(&self, address: u64) -> Option<u32> {
        self.0.node_starting_at(address)
    }
}

/// What two nodes with the same class have in common.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// They do the same thing (for matching across builds): code and
    /// read-only data by contents, variables by name.
    Same,
    /// The linker could fold them into one (`/OPT:ICF`, `--icf=all`):
    /// COMDAT code and read-only COMDAT data by contents; everything else
    /// is only itself. On ELF, as lld's `--icf=all` folds: never a
    /// function with an LSDA (its exception table, which the linker
    /// doesn't compare), one in `.init` or `.fini` or a section named as a
    /// C identifier (which `__start_`/`__stop_` symbols enumerate), nor
    /// two in different output sections. (Without debug information, which
    /// were COMDATs isn't known: any function could have been one.)
    Foldable,
}

/// Each node's local hash and references, its class, and its identity (a
/// name that says which node it is across builds: the import table's
/// `dll!function` for an import address table slot, else its name).
pub struct Fingerprints {
    pub items: Vec<Item>,
    pub classes: Vec<u64>,
    pub identities: Vec<String>,
}

/// What the linker could fold ([`Mode::Foldable`]): each node's class,
/// and the shapes found on the way.
pub struct Foldable {
    pub classes: Vec<u64>,
    /// The shape ([`turbonop_fingerprint::shape`]) of each function that
    /// could be folded and isn't alone in its size, by node.
    shapes: Vec<Option<u64>>,
}

/// Each slot that holds an import's address, and the import, by slot
/// address, of any format (see [`ImageView::import_slots`]): `dll!function`
/// (or `dll!#ordinal`) for PE's, `dylib!symbol` for Mach-O's binds, and
/// `function` for ELF's GOT and PLT entries.
fn imports(image: &AnyImage<'_>) -> rustc_hash::FxHashMap<u64, String> {
    image
        .import_slots()
        .into_iter()
        .map(|s| (s.address, s.qualified_name()))
        .collect()
}

/// The functions an ELF image's `.eh_frame` gives an LSDA (a language's
/// exception table: catch clauses, cleanups), by address.
fn lsda_functions(image: &AnyImage<'_>) -> rustc_hash::FxHashSet<u64> {
    if image.format() != Format::Elf {
        return rustc_hash::FxHashSet::default();
    }
    turbonop_program_model::frames::frames(image)
        .into_iter()
        .filter(|f| f.lsda.is_some())
        .map(|f| f.function)
        .collect()
}

/// Whether ELF's linkers fold nothing in an output section named `name`:
/// `.init` and `.fini` (instructions run in order), and a name that is a C
/// identifier (its sections enumerated by `__start_` and `__stop_`).
fn elf_unfoldable(name: &str) -> bool {
    name == ".init"
        || name == ".fini"
        || name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The fingerprints of `x`'s nodes (of `image`, of any format), as `mode`
/// says.
pub fn build(image: &AnyImage<'_>, model: &Model, x: &Xref, mode: Mode) -> Fingerprints {
    let slots = imports(image);
    let (items, _) = items(image, model, x, mode, &slots, true);
    let classes = refine(&items, ROUNDS);
    let identities = x
        .ids()
        .map(|n| match slots.get(&x.graph.nodes()[n as usize].start) {
            Some(import) => import.clone(),
            None => x.names[n as usize].clone(),
        })
        .collect();
    Fingerprints {
        items,
        classes,
        identities,
    }
}

/// What the linker could fold in `image`: [`build`]'s classes, of
/// [`Mode::Foldable`].
pub fn foldable(image: &AnyImage<'_>, model: &Model, x: &Xref) -> Foldable {
    let (items, shapes) = items(image, model, x, Mode::Foldable, &imports(image), true);
    Foldable {
        classes: refine(&items, ROUNDS),
        shapes,
    }
}

/// The functions `candidates` (nodes, with their code) that may do what
/// another does: those with another's size and shape, which are a small
/// part of their fingerprints' cost. And the shapes this took, by node (of
/// `nodes`).
fn alike(x: &Xref, candidates: &[(u32, &[u8])], nodes: usize) -> (Vec<bool>, Vec<Option<u64>>) {
    let mut of_size: rustc_hash::FxHashMap<usize, u32> = rustc_hash::FxHashMap::default();
    for (_, code) in candidates {
        *of_size.entry(code.len()).or_default() += 1;
    }
    let of_size = &of_size;
    let found: Vec<Option<Option<u64>>> =
        turbonop_par::map_balanced(candidates, BATCH, |(n, code)| {
            let start = x.graph.nodes()[*n as usize].start;
            (of_size.get(&code.len()).copied() > Some(1)).then(|| {
                turbonop_fingerprint::shape(x.arch_of(*n), x.mode, code, x.code_entry(start))
            })
        });
    // (Code without a shape: alike by its size alone.)
    let mut of_shape: rustc_hash::FxHashMap<(usize, Option<u64>), u32> =
        rustc_hash::FxHashMap::default();
    for ((_, code), shape) in candidates.iter().zip(&found) {
        if let Some(shape) = shape {
            *of_shape.entry((code.len(), *shape)).or_default() += 1;
        }
    }
    let mut may = vec![false; nodes];
    let mut shapes = vec![None; nodes];
    for ((n, code), shape) in candidates.iter().zip(found) {
        if let Some(shape) = shape {
            may[*n as usize] = of_shape.get(&(code.len(), shape)).copied() > Some(1);
            shapes[*n as usize] = shape;
        }
    }
    (may, shapes)
}

/// Each node's local hash and references, as `mode` says (`slots`: the
/// image's [`imports`]); and, of [`Mode::Foldable`], the functions' shapes
/// (see [`Foldable`]). `screen`: whether functions no other is like may be
/// told by that alone (see [`alike`]), as is as good but for tests.
fn items(
    image: &AnyImage<'_>,
    model: &Model,
    x: &Xref,
    mode: Mode,
    slots: &rustc_hash::FxHashMap<u64, String>,
    screen: bool,
) -> (Vec<Item>, Vec<Option<u64>>) {
    let graph = &x.graph;
    let resolve = Nodes(graph);
    // The pointers the loader fills: (slot, width, target), by slot.
    let pointers: Vec<(u64, u32, u64)> = image
        .pointer_slots()
        .into_iter()
        .filter_map(|p| Some((p.address, u32::from(p.width), p.target?)))
        .collect();
    // A node's file bytes (what its section has in the file of it).
    let bytes =
        |start: u64, end: u64| -> &[u8] {
            let Some(sec) = model.sections.iter().find(|s| {
                start >= s.addr && start < s.addr.saturating_add(s.size.vm.max(s.size.file))
            }) else {
                return &[];
            };
            let available = sec.addr.saturating_add(sec.size.file).saturating_sub(start);
            let len = (end - start).min(available);
            image.bytes_at(start, len).unwrap_or(&[])
        };
    let written = Loaded::of(model.sections.iter().filter(|s| s.writable()));
    let writable = |at: u64| written.holds(at);
    let in_range = |start: u64, end: u64| {
        let i = pointers.partition_point(|p| p.0 < start);
        let j = pointers.partition_point(|p| p.0 < end);
        &pointers[i..j]
    };
    // (ELF, as lld folds: see [`Mode::Foldable`].)
    let elf = image.format() == Format::Elf && mode == Mode::Foldable;
    let lsda = if elf {
        lsda_functions(image)
    } else {
        Default::default()
    };
    let section_of = |at: u64| {
        model
            .sections
            .iter()
            .position(|s| at >= s.addr && at < s.addr.saturating_add(s.size.vm.max(s.size.file)))
    };
    // What is known by its name: an import address table slot (the
    // function it imports), and what the linker made for imports.
    let import = |n: u32| -> Option<&str> {
        if let Some(import) = slots.get(&graph.nodes()[n as usize].start) {
            return Some(import);
        }
        matches!(
            x.kinds[n as usize],
            Some(SymbolKind::ImportThunk | SymbolKind::ImportByName | SymbolKind::ImportString)
        )
        .then(|| x.names[n as usize].as_str())
    };
    // Whether the linker can fold a node (of `section`): see
    // [`Mode::Foldable`].
    let folds = |n: u32, section: Option<usize>| {
        let node = graph.nodes()[n as usize];
        // (Without debug information, whether its section was its own isn't
        // known: a function's could have been.)
        let alone = match x.contribution[n as usize] {
            Some((_, comdat)) => comdat,
            None => x.inferred && node.code,
        };
        alone
            && !(elf
                && (node.code && lsda.contains(&node.start)
                    || section.is_none_or(|i| elf_unfoldable(&model.sections[i].name))))
    };
    // A function no other is like is in a class of its own, whatever it
    // does: only the others' code is worth reading closely.
    let screened = screen && mode == Mode::Foldable;
    let (may_match, shapes) = if screened {
        let candidates: Vec<(u32, &[u8])> = x
            .ids()
            .filter_map(|n| {
                let node = graph.nodes()[n as usize];
                (node.code
                    && !x.is_il(n)
                    && import(n).is_none()
                    && folds(n, section_of(node.start)))
                .then(|| (n, bytes(node.start, node.end)))
            })
            .collect();
        alike(x, &candidates, graph.nodes().len())
    } else {
        (Vec::new(), Vec::new())
    };
    let tables = crate::jump_tables::JumpTables::of(image, x);
    let wasm = image.wasm().map(crate::wasm_fingerprint::Module::new);
    let has_il = |n: &u32| x.is_il(*n);
    let managed = (x.linker == crate::xref::Linker::Managed || x.ids().any(|n| has_il(&n)))
        .then(|| crate::clr::Assembly::of(image))
        .flatten();
    let of_its_own = match x.linker {
        crate::xref::Linker::Bytecode => {
            turbonop_debuginfo::bytecode_backend::BytecodeInfo::parse(image.data())
                .map(|info| crate::bytecode::codes(&info))
                .unwrap_or_default()
        }
        crate::xref::Linker::Bitcode => {
            turbonop_debuginfo::bitcode_backend::BitcodeInfo::parse(image.data())
                .map(|info| crate::bitcode::items(&info))
                .unwrap_or_default()
        }
        _ => turbonop_hash::Map::default(),
    };
    // (Each node's fingerprint is its own: on every core, a few at a time.
    // Nodes are by address, and code, whose cost is nearly all of it, is
    // together: an equal share each would be one thread's work.)
    let ids: Vec<u32> = x.ids().collect();
    let items: Vec<Item> = turbonop_par::map_balanced(&ids, BATCH, |&n| {
        let node = graph.nodes()[n as usize];
        if let Some(import) = import(n) {
            return named(import);
        }
        // Writable data is a variable: two are never the same, however
        // alike their starting values (code that uses one isn't code
        // that uses the other). So it is known by its name; read-only
        // data, which a linker may fold, by its contents.
        // (Data with no symbol has no name to be known by.)
        // (Within one image, two variables of one name, a file-scope
        // `static` in each of several objects, are two: code that uses
        // one doesn't do what code that uses the other does.)
        if !node.code && writable(node.start) && x.kinds[n as usize].is_some() {
            return match mode {
                Mode::Same => named(&format!(
                    "{}\0{}",
                    x.names[n as usize],
                    node.end - node.start
                )),
                Mode::Foldable => named(&format!("{}\0{:#x}", x.names[n as usize], node.start)),
            };
        }
        // What the linker can't fold, or is like nothing else, is only
        // itself.
        let section = section_of(node.start);
        if mode == Mode::Foldable
            && (!folds(n, section) || screened && node.code && !may_match[n as usize])
        {
            return named(&format!("{}\0{:#x}", x.names[n as usize], node.start));
        }
        let here = in_range(node.start, node.end);
        // (Nor across output sections.)
        let apart = |mut item: Item| {
            if elf && let Some(i) = section {
                item.local ^= (i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            item
        };
        if let Some(wasm) = wasm.as_ref().filter(|_| node.code) {
            return wasm.code(bytes(node.start, node.end), graph);
        }
        // (Never as the processor's its header names: it is IL, but for what
        // is compiled from it.)
        let arch = x.arch_of(n);
        if x.is_il(n) && node.code {
            let item = managed.as_ref().and_then(|m| m.code(node.start, graph));
            return item
                .unwrap_or_else(|| data(bytes(node.start, node.end), node.end - node.start, &[]));
        }
        let is_bitcode = x.linker == crate::xref::Linker::Bitcode;
        if is_bitcode || x.linker == crate::xref::Linker::Bytecode && node.code {
            return of_its_own
                .get(&node.start)
                .cloned()
                .unwrap_or_else(|| data(bytes(node.start, node.end), node.end - node.start, &[]));
        }
        if node.code {
            let absolute: Vec<(u64, u64)> = if arch == Arch::X86 {
                here.iter().map(|&(s, _, t)| (s, t)).collect()
            } else {
                Vec::new()
            };
            let image_base = (arch == Arch::X64).then_some(0);
            apart(code(
                arch,
                x.mode,
                bytes(node.start, node.end),
                x.code_entry(node.start),
                image_base,
                image.pointer_base(),
                &absolute,
                &turbonop_xref::Memory {
                    got: &|slot| graph.through(slot),
                    literal: &|_| None,
                },
                &resolve,
            ))
        } else {
            let ptrs: Vec<(u64, u32, Option<u32>)> = here
                .iter()
                .map(|&(s, w, t)| (s - node.start, w, graph.node_at(t)))
                .collect();
            let own = bytes(node.start, node.end);
            // (Within one image, two tables whose words are alike are what a
            // linker folds, wherever their functions are.)
            let settled = (mode == Mode::Same && here.is_empty())
                .then(|| tables.settled(x, n, own))
                .flatten();
            let own = settled.as_deref().unwrap_or(own);
            let mut item = data(own, node.end - node.start, &ptrs);
            // What belongs to it is part of it (a vtable's RTTI slot,
            // which the linker keeps in the vtable's COMDAT).
            item.refs.extend(
                graph
                    .references(n)
                    .iter()
                    .filter(|r| r.1 == turbonop_xref::Edge::Attached)
                    .map(|r| r.0),
            );
            apart(item)
        }
    });
    (items, shapes)
}

/// A family of near-identical functions: instantiations of one template
/// (one name, its template arguments aside) whose code has one shape
/// ([`turbonop_fingerprint::shape`]) but isn't identical: they differ
/// only in constants, the sizes of what they work on, or what they call,
/// which a shared, non-template core could take as arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NearFamily {
    /// The template's name, its arguments elided: `Vector<>::grow()`.
    pub family: String,
    /// The name of its largest function (a template can have several
    /// families: each of another shape).
    pub largest: String,
    /// Its functions, largest first.
    pub members: Vec<u32>,
    /// How many of them differ (by [`Mode::Foldable`] class): copies
    /// identical to another are ICF's to fold.
    pub versions: usize,
    /// What one copy of their code would save, at most: each version's
    /// size, less the largest's (the shared core's; the wrappers left, and
    /// the arguments passed, cost some of it back).
    pub saving: u64,
}

/// The smallest function counted in a [`NearFamily`]: below it, unrelated
/// code shares shapes, and sharing saves little.
pub const NEAR_MIN_SIZE: u64 = 32;

/// The families of near-identical functions of an image's graph `x`
/// (`folds`: what of it could be folded; `family`: what gives a name's
/// template), largest saving first.
pub fn near_identical(
    image: &AnyImage<'_>,
    model: &Model,
    x: &Xref,
    folds: &Foldable,
    family: fn(&str) -> Option<String>,
) -> Vec<NearFamily> {
    let functions: Vec<u32> = x
        .ids()
        .filter(|&n| {
            x.graph.nodes()[n as usize].code
                && x.kinds[n as usize].is_some()
                && x.size(n) >= NEAR_MIN_SIZE
        })
        .collect();
    let bytes =
        |start: u64, end: u64| -> &[u8] {
            let Some(sec) = model.sections.iter().find(|s| {
                start >= s.addr && start < s.addr.saturating_add(s.size.vm.max(s.size.file))
            }) else {
                return &[];
            };
            let available = sec.addr.saturating_add(sec.size.file).saturating_sub(start);
            image
                .bytes_at(start, (end - start).min(available))
                .unwrap_or(&[])
        };
    // Each template's instantiation: its template's name, and its shape.
    let candidates: Vec<Option<(String, u64)>> =
        turbonop_par::map_balanced(&functions, BATCH, |&n| {
            let family = family(&x.names[n as usize])?;
            let node = x.graph.nodes()[n as usize];
            let code = bytes(node.start, node.end);
            // (Code not all in the file: no shape.)
            if code.len() as u64 != node.end - node.start {
                return None;
            }
            let known = folds.shapes.get(n as usize).copied().flatten();
            let shape = known.or_else(|| {
                turbonop_fingerprint::shape(x.arch_of(n), x.mode, code, x.code_entry(node.start))
            })?;
            Some((family, shape))
        });
    let mut groups: rustc_hash::FxHashMap<(&str, u64), Vec<u32>> = rustc_hash::FxHashMap::default();
    for (&n, candidate) in functions.iter().zip(&candidates) {
        if let Some((family, shape)) = candidate {
            groups.entry((family.as_str(), *shape)).or_default().push(n);
        }
    }
    let classes = &folds.classes;
    let mut out: Vec<NearFamily> = groups
        .into_iter()
        .filter_map(|((family, _), mut members)| {
            // Each version's size, once.
            let mut sizes: rustc_hash::FxHashMap<u64, u64> = rustc_hash::FxHashMap::default();
            for &n in &members {
                sizes.entry(classes[n as usize]).or_insert(x.size(n));
            }
            if sizes.len() < 2 {
                return None;
            }
            let total: u64 = sizes.values().sum();
            let largest = sizes.values().copied().max().unwrap_or(0);
            members.sort_by_key(|&n| (std::cmp::Reverse(x.size(n)), n));
            Some(NearFamily {
                largest: x.names[*members.first()? as usize].clone(),
                family: family.to_string(),
                members,
                versions: sizes.len(),
                saving: total - largest,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.saving
            .cmp(&a.saving)
            .then_with(|| a.family.cmp(&b.family))
            .then_with(|| a.members.cmp(&b.members))
    });
    out
}

/// Groups of code nodes with the same class (of [`Mode::Foldable`]: code
/// the linker could have folded but didn't), largest saving first: each
/// group's nodes, and the bytes folding it would save (all but one copy).
pub fn identical(x: &Xref, classes: &[u64]) -> Vec<(Vec<u32>, u64)> {
    // (Functions with no code here to compare aren't alike.)
    if x.unknown == Some(crate::xref::Unknown::NoCode) {
        return Vec::new();
    }
    let mut code: Vec<u32> = x
        .ids()
        .filter(|&n| {
            x.graph.nodes()[n as usize].code && x.kinds[n as usize].is_some() && x.size(n) > 0
        })
        .collect();
    code.sort_by_key(|&n| (classes[n as usize], n));
    let mut out: Vec<(Vec<u32>, u64)> = code
        .chunk_by(|&a, &b| classes[a as usize] == classes[b as usize])
        .filter(|g| g.len() > 1)
        .map(|g| (g.to_vec(), x.size(g[0]) * (g.len() as u64 - 1)))
        .collect();
    out.sort_by_key(|(g, saved)| (std::cmp::Reverse(*saved), g[0]));
    out
}

/// Two builds' functions compared (each a node of its own graph): pairs
/// `(old, new)` and lone nodes, largest (or largest change) first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionDiff {
    /// How many are the same: by name, with the same code referring to the
    /// same things.
    pub unchanged: usize,
    /// The same name, other code.
    pub changed: Vec<(u32, u32)>,
    /// The same code (by fingerprint) under another name.
    pub renamed: Vec<(u32, u32)>,
    pub added: Vec<u32>,
    pub removed: Vec<u32>,
}

/// Compares two builds' functions: paired by name (several of one name:
/// the same code first), then the rest by fingerprint class (renamed: the
/// same code under another name); unchanged where the code and what it
/// refers to (by identity, or a renamed pair) are the same.
///
/// A function found without a symbol is called by its address, which isn't
/// a name and says nothing of which one it is in another build: it is
/// paired only by its code, and is then unchanged, not renamed.
pub fn compare(
    old: &Xref,
    old_fp: &Fingerprints,
    new: &Xref,
    new_fp: &Fingerprints,
) -> FunctionDiff {
    compare_nodes(old, old_fp, new, new_fp, true)
}

/// [`compare`], of the two builds' functions, or (not `code`) their data:
/// the same if it holds the same bytes and refers to the same things.
pub fn compare_nodes(
    old: &Xref,
    old_fp: &Fingerprints,
    new: &Xref,
    new_fp: &Fingerprints,
    code: bool,
) -> FunctionDiff {
    let (old_classes, new_classes) = (&old_fp.classes, &new_fp.classes);
    let functions = |x: &Xref| -> Vec<u32> {
        x.ids()
            .filter(|&n| x.graph.nodes()[n as usize].code == code && x.kinds[n as usize].is_some())
            .collect()
    };
    let (olds, news) = (functions(old), functions(new));
    // Pair them: by name (several of one name: the same class first), then
    // the rest by class (renamed: the same code under another name).
    let mut by_name: std::collections::HashMap<&str, Vec<u32>> = std::collections::HashMap::new();
    let nameless = |x: &Xref, n: u32| match x.kinds[n as usize] {
        Some(kind) => kind == SymbolKind::Inferred,
        None => x.names[n as usize].starts_with("[unnamed data"),
    };
    for &n in olds.iter().filter(|&&n| !nameless(old, n)) {
        by_name
            .entry(old.names[n as usize].as_str())
            .or_default()
            .push(n);
    }
    let mut old_used = vec![false; old.names.len()];
    let (mut named_pairs, mut unmatched) = (Vec::new(), Vec::new());
    for &n in &news {
        let cands = by_name
            .get_mut(new.names[n as usize].as_str())
            .filter(|c| !c.is_empty() && !nameless(new, n));
        let Some(cands) = cands else {
            unmatched.push(n);
            continue;
        };
        let pick = cands
            .iter()
            .position(|&o| old_classes[o as usize] == new_classes[n as usize])
            .unwrap_or(0);
        let o = cands.remove(pick);
        old_used[o as usize] = true;
        named_pairs.push((o, n));
    }
    let mut by_class: std::collections::HashMap<u64, Vec<u32>> = std::collections::HashMap::new();
    for &o in olds.iter().filter(|&&o| !old_used[o as usize]) {
        by_class.entry(old_classes[o as usize]).or_default().push(o);
    }
    let (mut renamed, mut added) = (Vec::new(), Vec::new());
    // (In the order they are in, so that of several alike each goes with
    // its own.)
    for list in by_class.values_mut() {
        list.reverse();
    }
    for n in unmatched {
        match by_class
            .get_mut(&new_classes[n as usize])
            .and_then(Vec::pop)
        {
            Some(o) => {
                old_used[o as usize] = true;
                renamed.push((o, n));
            }
            None => added.push(n),
        }
    }
    // Unchanged: the same code, referring to the same things (by identity,
    // or the pair of a renamed one). What it refers to may itself have
    // changed: that is its change, not this one's.
    let paired: std::collections::HashMap<u32, u32> = renamed.iter().copied().collect();
    let same_code = |o: u32, n: u32| {
        let (a, b) = (&old_fp.items[o as usize], &new_fp.items[n as usize]);
        a.local == b.local
            && a.refs.len() == b.refs.len()
            && a.refs.iter().zip(&b.refs).all(|(&x, &y)| {
                paired.get(&x) == Some(&y)
                    || if nameless(old, x) && nameless(new, y) {
                        old_classes[x as usize] == new_classes[y as usize]
                    } else {
                        old_fp.identities[x as usize] == new_fp.identities[y as usize]
                    }
            })
    };
    type Pairs = Vec<(u32, u32)>;
    let (same, mut changed): (Pairs, Pairs) =
        named_pairs.into_iter().partition(|&(o, n)| same_code(o, n));
    // (With no name in one of them, it hasn't another.)
    let all = renamed.len();
    renamed.retain(|&(o, n)| !nameless(old, o) && !nameless(new, n));
    let nameless_pairs = all - renamed.len();
    let mut removed: Vec<u32> = olds
        .iter()
        .copied()
        .filter(|&o| !old_used[o as usize])
        .collect();
    changed.sort_by_key(|&(o, n)| (std::cmp::Reverse(new.size(n).abs_diff(old.size(o))), n));
    renamed.sort_by_key(|&(_, n)| (std::cmp::Reverse(new.size(n)), n));
    added.sort_by_key(|&n| (std::cmp::Reverse(new.size(n)), n));
    removed.sort_by_key(|&o| (std::cmp::Reverse(old.size(o)), o));
    FunctionDiff {
        unchanged: same.len() + nameless_pairs,
        changed,
        renamed,
        added,
        removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Screening functions by size and shape finds the classes that
    /// reading every one closely does, in every format.
    #[test]
    fn screening_changes_no_class() {
        let testdata = format!("{}/../../../testdata", env!("CARGO_MANIFEST_DIR"));
        let read = |path: &str| {
            let path = format!("{testdata}/{path}");
            std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
        };
        let mut folded = 0;
        for (image, debug) in IMAGES {
            let (image_data, debug_data) = (read(image), read(debug));
            let parsed = AnyImage::parse(&image_data).unwrap();
            let debug = turbonop_debuginfo::DebugInfo::parse(&debug_data).unwrap();
            let model = turbonop_program_model::model::model(&parsed, &debug).unwrap();
            let symbols = turbonop_program_model::symbols::build(&parsed, &debug, &model).unwrap();
            let x = crate::xref::build(
                &parsed,
                &debug,
                &model,
                &symbols,
                crate::xref::Unnamed::WithPointers,
            )
            .unwrap();
            let slots = imports(&parsed);
            let (every, _) = items(&parsed, &model, &x, Mode::Foldable, &slots, false);
            let want = refine(&every, ROUNDS);
            let got = foldable(&parsed, &model, &x).classes;
            // (The classes' values differ; which nodes share one doesn't.)
            assert_eq!(first_of_class(&got), first_of_class(&want), "{image}");
            folded += identical(&x, &got).len();
        }
        assert!(folded > 0, "no image has identical functions");
    }

    /// Each node's class, as the first node of it.
    fn first_of_class(classes: &[u64]) -> Vec<usize> {
        let mut first = rustc_hash::FxHashMap::default();
        let by_node = classes.iter().enumerate();
        by_node
            .map(|(n, class)| *first.entry(class).or_insert(n))
            .collect()
    }

    /// Images, and the files with their debug information.
    const IMAGES: [(&str, &str); 7] = [
        (
            "sizebench/bin/PEParser.Tests.Dllx64.dll",
            "sizebench/bin/PEParser.Tests.Dllx64.pdb",
        ),
        (
            "sizebench/bin/PEParser.Tests.Dllx86.dll",
            "sizebench/bin/PEParser.Tests.Dllx86.pdb",
        ),
        (
            "sizebench/bin/PEParser.Tests.Dllarm32.dll",
            "sizebench/bin/PEParser.Tests.Dllarm32.pdb",
        ),
        ("linkopts/funcs-plain", "linkopts/funcs-plain"),
        ("linkopts/near", "linkopts/near"),
        ("macho/program-arm64", "macho/program-arm64.dwarf"),
        ("wasm/sample-dwarf.wasm", "wasm/sample-dwarf.wasm"),
    ];
}
