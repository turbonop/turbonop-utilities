//! WebAssembly modules' references.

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
pub fn wasm(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    use turbonop_wasm_isa::code;
    let m = image.wasm().ok_or(Error::Format)?;
    let arch = image.arch();
    // (Its data's pointers to data: a module's pointers are linear memory's
    // addresses; its functions' are table indices.)
    let in_place = |v: u64| {
        (v != 0)
            .then(|| turbonop_image::WASM_MEMORY.checked_add(v))
            .flatten()
    };
    let given = Given {
        slots: &image.pointer_slots(),
        in_place: Some(&in_place),
        ..Given::default()
    };
    let (mut b, infos) = common(image, model, symbols, arch, given, unnamed);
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
                && let Some(n) = b.node_at(to)
                && !b.nodes()[n as usize].code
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
