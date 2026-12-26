//! WebAssembly modules' references.

use turbonop_image::{AnyImage, Placement, Reference};

use super::object::{outside_nodes, undefined};
use super::*;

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
///
/// Of an object, or a library of them, each relocation is a reference from
/// its instruction, or its place in data, to its symbol, undefined ones too
/// (see [`object`]); and nothing is a root.
pub fn wasm(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    use turbonop_wasm_isa::code;
    let m = image.representative().wasm().ok_or(Error::Format)?;
    let placement = image.placement();
    let arch = image.arch();
    // (Its data's pointers to data: a module's pointers are linear memory's
    // addresses; its functions' are table indices.)
    let in_place = |v: u64| {
        (v != 0)
            .then(|| turbonop_image::WASM_MEMORY.checked_add(v))
            .flatten()
    };
    let filled: Vec<u64> = placement.map_or_else(Vec::new, |p| {
        let data = p.references.iter().filter(in_data(image));
        data.map(|r| r.address).collect()
    });
    let given = Given {
        slots: &image.pointer_slots(),
        in_place: placement.is_none().then_some(&in_place),
        nodes: placement.map_or_else(Vec::new, |p| outside_nodes(image, p)),
        filled: &filled,
        ..Given::default()
    };
    let (mut b, infos) = common(image, model, symbols, arch, given, unnamed);
    if let Some(placement) = placement {
        object_edges(image, placement, &mut b);
        let mut x = finish(b, &infos, Vec::new(), debug, arch, Linker::Elf, |_| true)?;
        units_of_data(&mut x, symbols, |_| true);
        x.undefined = undefined(&x, placement);
        return Ok(x);
    }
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
    // (Read on every core; each function's references are then added, in
    // order.)
    let found = turbonop_par::map_balanced(&pieces, 64, |p| {
        let mut out: Vec<(u64, u64, Edge)> = Vec::new();
        let (Some((at, body)), Some(&from)) = (m.body(p), address.get(&p.index)) else {
            return out;
        };
        let Ok(locals) = code::locals(body) else {
            return out;
        };
        let Some(instructions) = body.get(locals.code_start..) else {
            return out;
        };
        let first = at - code_at + locals.code_start as u64;
        // (From the instruction, in the calling function.)
        let from = |pc: u64| b.node_at(pc).map_or(from, |_| pc);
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
                && let Some(to) = datum_of(b.nodes(), b.node_at(to), to)
            {
                // (That address: unlabeled data is split there.)
                out.push((from(pc), to, Edge::Address));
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
                out.push((from(pc), to, kind));
            }
        }
        out
    });
    for (from, to, kind) in found.into_iter().flatten() {
        b.edge_at(from, to, kind);
    }
    let roots = roots(image, m, &address, &b);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |_| true)?;
    units_of_data(&mut x, symbols, |_| true);
    Ok(x)
}

/// The most bytes between two data that align the second.
const PADDING: u64 = 16;

/// The address that `to`, which code has, in linear memory, refers to data
/// by: itself, in the datum `at` of `nodes`; or, in the padding after one,
/// that one's start. (A loop that counts up to zero has the address of its
/// table's end, and no other.)
fn datum_of(nodes: &[Node], at: Option<u32>, to: u64) -> Option<u64> {
    if let Some(n) = at {
        return (!nodes.get(n as usize)?.code).then_some(to);
    }
    let after = nodes.partition_point(|n| n.start <= to);
    let before = nodes.get(after.checked_sub(1)?)?;
    let past = to.checked_sub(before.end)?;
    (!before.code && past < PADDING).then_some(before.start)
}

/// A module's roots: its exports, its start function, and the functions its
/// element segments put in tables, each function being where `address` says,
/// by its index.
fn roots(
    image: &AnyImage<'_>,
    m: &turbonop_wasm::Module<'_>,
    address: &rustc_hash::FxHashMap<u32, u64>,
    b: &Builder,
) -> Vec<(u32, Root)> {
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
    roots
}

/// The objects of `image`, and what is added to the addresses of each.
fn modules<'i, 'd>(image: &'i AnyImage<'d>) -> Vec<(u64, &'i turbonop_wasm::Module<'d>)> {
    match image.static_library() {
        Some(library) => {
            let members = library.members().iter();
            members
                .filter_map(|m| Some((m.base, m.image.wasm()?)))
                .collect()
        }
        None => image.wasm().map(|m| (0, m)).into_iter().collect(),
    }
}

/// Whether a reference is from the data of an object, or of a library's (each
/// of which has its own memory, after its code).
fn in_data(image: &AnyImage<'_>) -> impl Fn(&&Reference) -> bool {
    let bases: Vec<u64> = modules(image).iter().map(|m| m.0).collect();
    move |r| {
        let after = bases.partition_point(|&b| b <= r.address);
        let base = after.checked_sub(1).map_or(0, |i| bases[i]);
        r.address - base >= turbonop_image::WASM_MEMORY
    }
}

/// What an object's relocations refer to: those in code, from the
/// instructions they are in, whose operation says what each does.
fn object_edges(image: &AnyImage<'_>, placement: &Placement<'_>, b: &mut Builder) {
    use turbonop_wasm_isa::code;
    let references = &placement.references;
    for r in references.iter().filter(in_data(image)) {
        if let Some(to) = r.symbol.map(|symbol| referred(b, symbol, r.target)) {
            pointer_edge(b, r.address, to);
        }
    }
    let mut bodies: Vec<(u64, &[u8])> = Vec::new();
    for (base, m) in modules(image) {
        for f in &m.functions() {
            if let (Some((at, _)), Some((_, body))) =
                (turbonop_image::wasm_function_range(m, f), m.body(f))
            {
                bodies.push((base.saturating_add(at), body));
            }
        }
    }
    let nodes = &*b;
    let found = turbonop_par::map_balanced(&bodies, 64, |&(at, body)| {
        let mut out: Vec<(u64, u64, Edge)> = Vec::new();
        let first = references.partition_point(|r| r.address < at);
        let mut left = references[first..].iter().peekable();
        let mut upto = |end: u64, from: Option<(u64, Edge)>| {
            while let Some(r) = left.next_if(|r| r.address < end) {
                if let (Some((pc, kind)), Some(symbol)) = (from, r.symbol) {
                    out.push((pc, referred(nodes, symbol, r.target), kind));
                }
            }
        };
        let Some((locals, instructions)) = code::locals(body)
            .ok()
            .and_then(|l| Some((l.code_start, body.get(l.code_start..)?)))
        else {
            return out;
        };
        let mut before = None;
        for (offset, instruction) in code::instructions(instructions) {
            let pc = at.saturating_add((locals + offset) as u64);
            upto(pc, before);
            before = instruction.ok().map(|i| {
                let opcode = i.opcode();
                let kind = match (opcode.prefix(), opcode.code()) {
                    // call, return_call
                    (0, 0x10) => Edge::Call,
                    (0, 0x12) => Edge::Jump,
                    _ => Edge::Address,
                };
                (pc, kind)
            });
        }
        upto(at.saturating_add(body.len() as u64), before);
        out
    });
    for (from, to, kind) in found.into_iter().flatten() {
        b.edge_at(from, to, kind);
    }
}

/// Where a relocation of `symbol` and an addend, `target`, refers to. (Past
/// the symbol's end is arithmetic, not another's.)
fn referred(b: &Builder, symbol: u64, target: Option<u64>) -> u64 {
    target
        .filter(|&to| b.node_at(to) == b.node_at(symbol))
        .unwrap_or(symbol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_by_its_end() {
        let node = |start, end, code| Node { start, end, code };
        let nodes = [
            node(0x10, 0x20, true),
            node(0x100, 0x1a2, false),
            node(0x1a4, 0x1b0, false),
        ];
        let of = |to: u64| {
            let at = nodes.iter().position(|n| n.start <= to && to < n.end);
            datum_of(&nodes, at.map(|i| i as u32), to)
        };
        assert_eq!(of(0x120), Some(0x120));
        // (The padding after it; then the next, by its start.)
        assert_eq!(of(0x1a2), Some(0x100));
        assert_eq!(of(0x1a3), Some(0x100));
        assert_eq!(of(0x1a4), Some(0x1a4));
        // The last's end; and what is too far to be one's padding, before
        // all, or code's.
        assert_eq!(of(0x1b0), Some(0x1a4));
        for to in [0x1c0, 0x8, 0x18, 0x20, u64::MAX] {
            assert_eq!(of(to), None, "{to:#x}");
        }
    }
}
