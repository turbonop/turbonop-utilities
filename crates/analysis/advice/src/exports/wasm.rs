//! A WebAssembly module's exports: each one's entry in the export section,
//! and the functions the module keeps for its exports alone.
//!
//! Which functions those are is exact: a function is called by its index,
//! or through a table, whose functions all count as used. If any of what
//! says so can't be read, none is said to be.

use rustc_hash::{FxHashMap, FxHashSet};
use turbonop_wasm::{Init, Module, NAME_FUNCTION, SECTION_TABLE};
use turbonop_wasm_isa::code;

use super::{Export, Exporter, Exports};

/// An export's kind: a function, a memory.
const FUNCTION: u8 = 0;
const MEMORY: u8 = 2;

/// Whether a host calls or reads the export by its name, whatever imports
/// it: WASI's, the component model's, and the dynamic linking convention's.
fn for_the_host(export: &turbonop_wasm::Export<'_>) -> bool {
    let name = export.name;
    export.kind == MEMORY
        || matches!(
            name,
            b"_start" | b"_initialize" | b"__wasm_call_ctors" | b"__wasm_apply_data_relocs"
        )
        || name.starts_with(b"cabi_")
        || name.contains(&b'#')
}

/// The bytes a number takes (LEB128).
fn leb128(n: u64) -> u64 {
    u64::from((u64::BITS - n.leading_zeros()).div_ceil(7).max(1))
}

/// The exports of `m`, but those that are the host's by convention; none of
/// an object, whose link decides.
pub(super) fn exports<'d>(m: &Module<'d>) -> Option<Exports<'d>> {
    if m.is_object() {
        return None;
    }
    let (hosts, others): (Vec<_>, Vec<_>) = m.exports().into_iter().partition(for_the_host);
    if others.is_empty() {
        return None;
    }
    let list = others
        .iter()
        .map(|e| {
            let name = e.name.len() as u64;
            Export {
                name: e.name,
                table: leb128(name) + name + 1 + leb128(u64::from(e.index)),
                plt: 0,
                function: e.kind == FUNCTION,
                ordinal: None,
                vague: false,
            }
        })
        .collect();
    let function = |e: &turbonop_wasm::Export<'d>| (e.kind == FUNCTION).then_some(e.index);
    Some(Exports {
        exporter: Exporter::Wasm,
        // (Importers name a module as its host does: usually its file.)
        name: None,
        list,
        calls: Some(Calls::of(
            m,
            hosts.iter().filter_map(function).collect(),
            others
                .iter()
                .filter_map(|e| Some((e.name, function(e)?)))
                .collect(),
        )),
    })
}

/// Which of a module's functions call which, and what else uses them.
#[derive(Clone, Debug)]
pub(super) struct Calls<'d> {
    /// The functions used whatever is exported.
    used: Vec<u32>,
    /// The exported ones, by the names they are exported by.
    exported: FxHashMap<&'d [u8], u32>,
    /// Each defined function, and those it calls or refers to.
    functions: FxHashMap<u32, Function<'d>>,
    /// Whether all of it could be read.
    complete: bool,
}

#[derive(Clone, Debug, Default)]
struct Function<'d> {
    /// Its size in the code section.
    size: u64,
    name: Option<&'d [u8]>,
    calls: Vec<u32>,
}

impl<'d> Calls<'d> {
    fn of(m: &Module<'d>, mut used: Vec<u32>, exported: FxHashMap<&'d [u8], u32>) -> Self {
        used.extend(m.start_function());
        used.extend(m.element_functions());
        let pieces = m.functions();
        let mut functions: FxHashMap<u32, Function<'d>> = FxHashMap::default();
        // (An initializer that isn't a number may be a function: a global's,
        // or a table's.)
        let mut complete = pieces.len() == m.function_type_indices().len()
            && !m.globals().iter().any(|g| g.init == Init::Other)
            && !tables_have_initializers(m);
        for piece in &pieces {
            let calls = m.body(piece).and_then(|(_, body)| calls(body));
            complete &= calls.is_some();
            functions.insert(
                piece.index,
                Function {
                    size: piece.size,
                    name: None,
                    calls: calls.unwrap_or_default(),
                },
            );
        }
        for n in m.names(NAME_FUNCTION) {
            if let Some(f) = functions.get_mut(&n.index) {
                f.name = Some(n.name);
            }
        }
        Self {
            used,
            exported,
            functions,
            complete,
        }
    }

    /// The functions `from` reach.
    fn reached(&self, from: impl Iterator<Item = u32>) -> FxHashSet<u32> {
        let mut out: FxHashSet<u32> = from.collect();
        let mut left: Vec<u32> = out.iter().copied().collect();
        while let Some(function) = left.pop() {
            let calls = self.functions.get(&function).map_or(&[][..], |f| &f.calls);
            left.extend(calls.iter().copied().filter(|&c| out.insert(c)));
        }
        out
    }

    /// The functions that only the exports `unused` keep, each with its
    /// name (one of `unused`'s, if it is exported) and its size.
    pub(super) fn kept_for(&self, unused: &[&Export<'d>]) -> Vec<(Vec<u8>, u64)> {
        if !self.complete {
            return Vec::new();
        }
        let names: FxHashSet<&[u8]> = unused.iter().map(|e| e.name).collect();
        let (gone, kept): (Vec<_>, Vec<_>) = self
            .exported
            .iter()
            .map(|(&name, &function)| (name, function))
            .partition(|(name, _)| names.contains(name));
        let kept = kept.iter().map(|e| e.1).chain(self.used.iter().copied());
        let still = self.reached(kept);
        let mut exported: FxHashMap<u32, &[u8]> = FxHashMap::default();
        for &(name, function) in &gone {
            // (Of a function exported twice, the first name.)
            let known = exported.entry(function).or_insert(name);
            *known = (*known).min(name);
        }
        let mut dropped: Vec<u32> = self
            .reached(gone.iter().map(|e| e.1))
            .into_iter()
            .filter(|f| !still.contains(f))
            .collect();
        dropped.sort_unstable();
        dropped
            .into_iter()
            .filter_map(|index| {
                let function = self.functions.get(&index)?;
                let name = exported.get(&index).copied().or(function.name);
                let name =
                    name.map_or_else(|| format!("function[{index}]").into_bytes(), <[u8]>::to_vec);
                Some((name, function.size))
            })
            .collect()
    }
}

/// The functions a body calls or refers to; `None` if it can't all be read.
fn calls(body: &[u8]) -> Option<Vec<u32>> {
    let start = code::locals(body).ok()?.code_start;
    let mut out = Vec::new();
    for (_, instruction) in code::instructions(body.get(start..)?) {
        let instruction = instruction.ok()?;
        let opcode = instruction.opcode();
        // call, return_call, ref.func
        if let (0, 0x10 | 0x12 | 0xD2) = (opcode.prefix(), opcode.code())
            && let code::Imm::Index(function) = instruction.immediates()
        {
            out.push(function);
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// Whether a table may have an initializer of its own, which can be a
/// function (0x40, 0x00, before its type).
fn tables_have_initializers(m: &Module<'_>) -> bool {
    let table = m.sections().iter().filter(|s| s.id == SECTION_TABLE);
    table.into_iter().any(|s| {
        let range = usize::try_from(s.contents_offset)
            .ok()
            .zip(usize::try_from(s.contents_offset + s.contents_size).ok());
        let bytes = range.and_then(|(from, to)| m.data().get(from..to));
        bytes.is_none_or(|b| b.windows(2).any(|w| w == [0x40, 0x00]))
    })
}

/// What `m`, a module, imports of one named `name` that exports `exports`:
/// the names of all it imports, if any of it can be that module's. Its
/// imports name modules as their host does, which needn't be as the files
/// are: so one that names another module, but something of that name is
/// exported here, counts too.
pub(super) fn imports_from(
    m: &Module<'_>,
    exports: &Exports<'_>,
    name: Option<&[u8]>,
) -> Option<Vec<Vec<u8>>> {
    let imports = m.imports();
    let stem = |n: &[u8]| {
        let base = n.rsplit(|&c| c == b'/' || c == b'\\').next().unwrap_or(n);
        base.strip_suffix(b".wasm").unwrap_or(base).to_vec()
    };
    let exported: FxHashSet<&[u8]> = exports.list.iter().map(|e| e.name).collect();
    let named = name.is_some_and(|name| {
        let this = stem(name);
        imports.iter().any(|i| stem(i.module) == this) || m.needed().iter().any(|n| stem(n) == this)
    });
    (named || imports.iter().any(|i| exported.contains(i.field)))
        .then(|| imports.iter().map(|i| i.field.to_vec()).collect())
}
