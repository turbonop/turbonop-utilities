//! bloaty's data sources for WebAssembly modules (`webassembly.cc`). A
//! module has no address space of its own, so only file bytes are labeled.
//!
//! - The base map, `sections`, and `segments` name each section (`Code`,
//!   `Data`, a custom section by its name).
//! - `symbols` (and `fullsymbols`, `rawsymbols`) charge each function body
//!   to its name from the `name` section (`func[i]` without one), each
//!   variable its bytes, each data segment's others to its name
//!   (`data[i]`), and each `name` section entry to what it names. Only an
//!   object has a symbol table with its variables; a linked module's are
//!   those its DWARF describes. A module with neither has its data by
//!   segment, as bloaty has every module's.
//! - `compileunits` and `inlines` come from the module's DWARF, or from a
//!   source map (see [`crate::sourcemap`]), which bloaty needs:
//!   each segment's bytes, to its next segment's, are charged to its
//!   source file (`compileunits`) or `file:line` (`inlines`).
//! - Every source falls back to `[section Code]`, `[WASM Header]`, and
//!   `[Unmapped]`.
//!
//! Where bloaty is wrong we are not: a function's `name` section entry is
//! its own whatever way names are shown (bloaty gives it to the mangled
//! name, and the body to the demangled one); an object's functions have
//! their names (bloaty's `func[i]`); a segment stops at the end of the
//! function body it is in (bloaty runs it on into the next function's size
//! and locals), and nothing runs on into a function's size or a data segment's
//! header; the last segment runs to the end of its function body
//! (bloaty drops it); and `inlines` lines are one-based, as in source
//! files and in the DWARF `inlines` (bloaty prints the map's zero-based
//! lines).

use turbonop_hash::Map as HashMap;
use turbonop_image::ImageView;

use turbonop_core::Result;
use turbonop_debuginfo::DataSymbol;
use turbonop_demangle::itanium::Demangler;
use turbonop_wasm::{Module, NAME_DATA_SEGMENT, NAME_FUNCTION, SYMBOL_FUNCTION, SYMBOL_UNDEFINED};

use crate::crates::Crates;
use crate::rangemap::{DualMap, Labels, Starts};
use crate::sourcemap::SourceMap;
use crate::sources::{Maps, Source, UNMAPPED};

pub const WASM_HEADER: &str = "[WASM Header]";

pub fn is_wasm_input(data: &[u8]) -> bool {
    turbonop_wasm::is_wasm(data)
}

fn add(
    map: &mut DualMap,
    s: u64,
    n: u64,
    label: crate::rangemap::Label,
    base: Option<&DualMap>,
    len: u64,
) {
    let e = s.saturating_add(n).min(len);
    if s >= e {
        return;
    }
    match base {
        Some(b) => {
            map.add_file(s, e, label, b);
        }
        None => map.file.add(s, e, label),
    }
}

/// Builds the maps of a WebAssembly module for `sources`.
/// A module's own DWARF (its `.debug_*` custom sections), its code's
/// addresses its code section's offsets.
fn dwarf_input<'d>(m: &Module<'d>) -> Option<crate::dwarf_units::DwarfInput<'d>> {
    let code = m
        .sections()
        .iter()
        .find(|s| s.id == turbonop_wasm::SECTION_CODE)?;
    let data = m.data();
    let sections: Vec<crate::dwarf_units::DwarfSection<'d>> = m
        .sections()
        .iter()
        .filter_map(|s| {
            let name = s.name.strip_prefix(b".debug_")?;
            let start = usize::try_from(s.data_offset).ok()?;
            let end = usize::try_from(s.contents_offset + s.contents_size).ok()?;
            Some((name, data.get(start..end)?.into(), Some(s.data_offset)))
        })
        .collect();
    sections
        .iter()
        .any(|(n, _, _)| *n == b"info")
        .then_some(crate::dwarf_units::DwarfInput {
            endian: turbonop_core::Endian::Little,
            sections,
            code_at: Some(code.contents_offset),
            moved: 0,
            thread_storage: None,
            data_at: data_segments(m.data()),
        })
}

/// The module's active data segments: (address in linear memory, size,
/// file offset), as the image places them. A segment the image adds for the
/// memory that starts as zeros has no bytes in the file: it isn't one.
fn data_segments(data: &[u8]) -> Vec<(u64, u64, u64)> {
    let Ok(image) = turbonop_image::AnyImage::parse(data) else {
        return Vec::new();
    };
    image
        .sections()
        .iter()
        .filter(|s| s.raw_flags == u32::from(turbonop_wasm::SECTION_DATA) && s.file_size > 0)
        .filter_map(|s| {
            Some((
                s.address.checked_sub(turbonop_image::WASM_MEMORY)?,
                s.vm_size.min(s.file_size),
                s.file_offset,
            ))
        })
        .collect()
}

/// Its variables, as its DWARF describes them, at their addresses in
/// linear memory.
fn variables(data: &[u8]) -> Vec<DataSymbol> {
    let Ok(debug) = turbonop_debuginfo::DebugInfo::parse(data) else {
        return Vec::new();
    };
    debug
        .data_symbols()
        .into_iter()
        .filter_map(|s| {
            Some(DataSymbol {
                addr: s.addr.checked_sub(turbonop_image::WASM_MEMORY)?,
                ..s
            })
        })
        .collect()
}

/// A module's data symbols that have bytes in it: (file offset, size,
/// name). An object's are in its `linking` section's symbol table; a
/// linked module has no table of them, but its DWARF, if it has any,
/// describes its variables.
fn data_symbols(m: &Module<'_>) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    if m.is_object() {
        // Where each segment's contents are, and how large.
        let contents: Vec<(u64, u64)> = m
            .data_segments()
            .iter()
            .zip(m.data_segment_details())
            .map(|(piece, d)| ((piece.offset + piece.size).saturating_sub(d.size), d.size))
            .collect();
        for s in m.linking_symbols() {
            if let (Some(name), Some((segment, offset, size))) = (s.name, s.data)
                && let Some(&(start, len)) = usize::try_from(segment)
                    .ok()
                    .and_then(|segment| contents.get(segment))
                && offset < len
            {
                let name = String::from_utf8_lossy(name).into_owned();
                out.push((start + offset, size.min(len - offset), name));
            }
        }
    } else if m.custom(b".debug_info").is_some() {
        let mut segments = data_segments(m.data());
        segments.sort_unstable();
        for s in variables(m.data()) {
            if s.name.is_empty() {
                continue;
            }
            let after = segments.partition_point(|&(address, _, _)| address <= s.addr);
            if let Some(&(address, size, offset)) =
                after.checked_sub(1).and_then(|i| segments.get(i))
                && s.addr - address < size
            {
                let within = s.addr - address;
                out.push((offset + within, s.size.min(size - within), s.name));
            }
        }
    }
    out
}

pub fn maps(data: &[u8], file_name: &str, sources: &[Source]) -> Result<Maps> {
    maps_with_source_map(data, file_name, sources, None, &Crates::default())
}

/// [`maps`], with the module's source map for `compileunits` and
/// `inlines`.
pub fn maps_with_source_map(
    data: &[u8],
    file_name: &str,
    sources: &[Source],
    source_map: Option<&SourceMap>,
    crates: &Crates,
) -> Result<Maps> {
    let m = Module::parse(data)?;
    let len = data.len() as u64;
    let mut labels = Labels::default();
    let sections_into = |labels: &mut Labels, map: &mut DualMap, base: Option<&DualMap>| {
        for s in m.sections() {
            let l = labels.intern(&String::from_utf8_lossy(s.name));
            add(map, s.offset, s.size, l, base, len);
        }
    };
    let fallback_into = |labels: &mut Labels, map: &mut DualMap, base: Option<&DualMap>| {
        for s in m.sections() {
            let l = labels.intern(&format!("[section {}]", String::from_utf8_lossy(s.name)));
            add(map, s.offset, s.size, l, base, len);
        }
        let l = labels.intern(WASM_HEADER);
        add(map, 0, 8, l, base, len);
        let l = labels.intern(UNMAPPED);
        add(map, 0, len, l, base, len);
    };

    let mut base = DualMap::default();
    sections_into(&mut labels, &mut base, None);
    fallback_into(&mut labels, &mut base, None);
    base.file.compress();

    let mut sections = DualMap::default();
    sections_into(&mut labels, &mut sections, None);
    let pieces = [m.functions(), m.data_segments()].concat();
    let starts = Starts::of(&sections, |_| true, pieces.iter().map(|p| p.offset));

    let mut out = Vec::new();
    let mut inferred = false;
    for &source in sources {
        let mut map = DualMap::default();
        match source {
            Source::Sections | Source::Segments => {
                sections_into(&mut labels, &mut map, Some(&base));
            }
            Source::Symbols
            | Source::RawSymbols
            | Source::FullSymbols
            | Source::Crates
            | Source::CrateOrigins => {
                let mut demangler = Demangler::new();
                let mut show = |raw: &[u8], address: Option<u64>| -> String {
                    let raw = String::from_utf8_lossy(raw);
                    let mut buf = String::new();
                    let ok = match source {
                        Source::Symbols => demangler.demangle_short_into(&raw, &mut buf),
                        Source::FullSymbols | Source::Crates | Source::CrateOrigins => {
                            demangler.demangle_symbol_into(&raw, &mut buf)
                        }
                        _ => false,
                    };
                    let name: &str = if ok { &buf } else { &raw };
                    source
                        .is_crates()
                        .then(|| crates.label(source, name, Some(&raw), address))
                        .flatten()
                        .unwrap_or_else(|| name.to_string())
                };
                // (Where a function's body is, as DWARF has it.)
                let code = m
                    .sections()
                    .iter()
                    .find(|s| s.id == turbonop_wasm::SECTION_CODE);
                let address =
                    |f: &turbonop_wasm::Piece| m.body(f)?.0.checked_sub(code?.contents_offset);
                let addresses: HashMap<u32, u64> = m
                    .functions()
                    .iter()
                    .filter_map(|f| Some((f.index, address(f)?)))
                    .collect();
                let funcs = m.names(NAME_FUNCTION);
                let segs = m.names(NAME_DATA_SEGMENT);
                // The name section's entries, to what they name.
                for n in &funcs {
                    let l = labels.intern(&show(n.name, addresses.get(&n.index).copied()));
                    add(&mut map, n.offset, n.size, l, Some(&base), len);
                }
                for n in &segs {
                    let l = labels.intern(&String::from_utf8_lossy(n.name));
                    add(&mut map, n.offset, n.size, l, Some(&base), len);
                }
                let base_index = m.imported_functions();
                // (By index, the first of each: a lookup per function, not
                // a search of every name.)
                let (mut func_names, mut seg_names) = (HashMap::default(), HashMap::default());
                for n in &funcs {
                    func_names.entry(n.index).or_insert(n.name);
                }
                // (Without names: its exports'.)
                if funcs.is_empty() {
                    inferred = !m.is_object();
                    func_names = exported_names(&m);
                }
                for n in &segs {
                    seg_names.entry(n.index).or_insert(n.name);
                }
                // (An object has no name section: its symbol table.)
                let linking = m.linking_symbols();
                for s in &linking {
                    if s.kind == SYMBOL_FUNCTION
                        && s.flags & SYMBOL_UNDEFINED == 0
                        && let Some(name) = s.name
                    {
                        func_names.entry(s.index).or_insert(name);
                    }
                }
                for (i, f) in m.functions().iter().enumerate() {
                    let name = match func_names.get(&f.index) {
                        Some(n) => show(n, addresses.get(&f.index).copied()),
                        None => format!("func[{}]", f.index - base_index),
                    };
                    debug_assert_eq!(i as u32, f.index - base_index);
                    let l = labels.intern(&name);
                    add(&mut map, f.offset, f.size, l, Some(&base), len);
                }
                // Variables, then what else their segments hold.
                for (offset, size, name) in data_symbols(&m) {
                    let l = labels.intern(&show(name.as_bytes(), None));
                    add(&mut map, offset, size, l, Some(&base), len);
                }
                for d in m.data_segments() {
                    let name = match seg_names.get(&d.index) {
                        Some(n) => String::from_utf8_lossy(n).into_owned(),
                        None => format!("data[{}]", d.index),
                    };
                    let l = labels.intern(&name);
                    add(&mut map, d.offset, d.size, l, Some(&base), len);
                }
            }
            Source::InputFiles | Source::ArMembers => {
                let l = labels.intern(file_name);
                map.fill_from(&base, |_| l);
            }
            Source::Archs => {
                // (A module with a 64-bit memory: wasm64.)
                let l = labels.intern(if m.is_memory64() { "wasm64" } else { "wasm32" });
                map.fill_from(&base, |_| l);
            }
            Source::CompileUnits | Source::Inlines | Source::SourceFiles
                if source_map.is_none() =>
            {
                // Its DWARF's, if it has any: its code's units and lines,
                // and its DWARF's own bytes.
                if let Some(input) = dwarf_input(&m) {
                    match source {
                        Source::CompileUnits => {
                            let mut sizes = HashMap::default();
                            for v in variables(data) {
                                sizes.entry(v.addr).or_insert(v.size);
                            }
                            crate::dwarf_units::compile_units(
                                &input,
                                &sizes,
                                len,
                                &mut labels,
                                &mut map,
                                &base,
                            );
                            // A function's size and locals, before its
                            // instructions, are its unit's too.
                            for f in m.functions() {
                                let end = f.offset.saturating_add(f.size);
                                let unit = map.file.overlapping(f.offset, end).next();
                                if let Some(e) = unit {
                                    add(&mut map, f.offset, f.size, e.label, Some(&base), len);
                                }
                            }
                        }
                        Source::Inlines => {
                            crate::dwarf_units::inlines(&input, &mut labels, &mut map, &base);
                        }
                        _ => crate::dwarf_units::source_files(&input, &mut labels, &mut map, &base),
                    }
                }
            }
            Source::CompileUnits | Source::Inlines | Source::SourceFiles => {
                if let Some(sm) = source_map {
                    let mut bodies: Vec<(u64, u64)> = m
                        .functions()
                        .iter()
                        .map(|f| (f.offset, f.offset + f.size))
                        .collect();
                    bodies.sort_unstable();
                    let body_of = |at: u64| {
                        let i = bodies.partition_point(|b| b.0 <= at).checked_sub(1)?;
                        (at < bodies[i].1).then_some(bodies[i])
                    };
                    for (i, seg) in sm.segments.iter().enumerate() {
                        let Some(o) = seg.source else { continue };
                        let next = sm.segments.get(i + 1).map(|n| n.offset);
                        let end = match (next, body_of(seg.offset)) {
                            (Some(n), Some(b)) => n.min(b.1),
                            (Some(n), None) => n,
                            (None, Some(b)) => b.1,
                            (None, None) => continue,
                        };
                        if end <= seg.offset {
                            continue;
                        }
                        let file = &sm.sources[o.file as usize];
                        let name = if source == Source::Inlines {
                            format!("{file}:{}", u64::from(o.line) + 1)
                        } else {
                            file.clone()
                        };
                        let l = labels.intern(&name);
                        add(&mut map, seg.offset, end - seg.offset, l, Some(&base), len);
                    }
                }
            }
            // PE notions.
            Source::Groups | Source::Libraries => {}
        }
        fallback_into(&mut labels, &mut map, Some(&base));
        map.file.compress();
        out.push((source, map));
    }
    Ok(Maps {
        inferred,
        labels,
        base,
        sources: out,
        file_size: len,
        absorb_padding: true,
        starts,
    })
}

/// The names a module exports its functions by, by index: what names them
/// in one stripped of its `name` section.
fn exported_names<'d>(m: &Module<'d>) -> HashMap<u32, &'d [u8]> {
    let mut out: HashMap<u32, &'d [u8]> = HashMap::default();
    // (`externkind`'s function.)
    const EXPORT_FUNCTION: u8 = 0;
    for e in m.exports() {
        if e.kind == EXPORT_FUNCTION {
            out.entry(e.index).or_insert(e.name);
        }
    }
    out
}

/// `-disassemble` for a module: the function named `function` (its name
/// from the `name` section, demangled or not, or `func[i]` as the symbols
/// source names one without), as a listing: each instruction's offset in
/// the module and its text, indented by block, with calls annotated with
/// their callees' names.
/// How deep a listing indents nested blocks; deeper ones say their depth.
const MAX_INDENT: usize = 32;

pub fn listing(data: &[u8], function: &str) -> std::result::Result<String, String> {
    use std::fmt::Write as _;
    use turbonop_wasm_isa::code;
    let m = Module::parse(data).map_err(|e| e.to_string())?;
    let funcs = m.names(NAME_FUNCTION);
    let base = m.imported_functions();
    let mut demangler = Demangler::new();
    let mut demangled = |raw: &[u8]| -> String {
        let raw = String::from_utf8_lossy(raw);
        let mut buf = String::new();
        if demangler.demangle_symbol_into(&raw, &mut buf) {
            buf
        } else {
            raw.into_owned()
        }
    };
    // Every function's name (demangled), by index.
    let mut raw_names = HashMap::default();
    for n in &funcs {
        raw_names.entry(n.index).or_insert(n.name);
    }
    let mut names: Vec<(u32, String)> =
        funcs.iter().map(|n| (n.index, demangled(n.name))).collect();
    if funcs.is_empty() {
        raw_names = exported_names(&m);
        names = raw_names.iter().map(|(&i, n)| (i, demangled(n))).collect();
    }
    names.sort_by_key(|n| n.0);
    let name_of = |index: u32| {
        names
            .binary_search_by_key(&index, |n| n.0)
            .ok()
            .map(|i| names[i].1.as_str())
    };
    let pieces = m.functions();
    // As the name section has it, demangled short or in full (as for ELF
    // symbols), or by its index; else the one function whose name is it
    // with parameters (as for PE images).
    let exact = pieces.iter().find(|p| {
        raw_names.get(&p.index).is_some_and(|n| {
            crate::elf::names_symbol(&mut demangler, &String::from_utf8_lossy(n), function)
        }) || format!("func[{}]", p.index - base) == function
    });
    let piece = match exact {
        Some(p) => p,
        None => {
            let mut alone = turbonop_program_model::lookup::Lookup::new(function);
            for p in &pieces {
                if let Some(n) = name_of(p.index) {
                    alone.offer(u64::from(p.index), n, || p);
                }
            }
            alone.take().map_err(|e| e.describe("function"))?
        }
    };
    let (at, body) = m
        .body(piece)
        .ok_or_else(|| format!("{function}: body out of bounds"))?;
    let title = name_of(piece.index)
        .map_or_else(|| format!("func[{}]", piece.index - base), str::to_string);
    let mut out = String::new();
    let _ = writeln!(out, "{title}:");
    let locals = code::locals(body).map_err(|e| format!("{title}: locals: {e}"))?;
    if !locals.groups.is_empty() {
        let mut s = String::from("(local");
        for (n, t) in &locals.groups {
            // (A group can claim billions of locals; show the count.)
            if *n <= 8 {
                for _ in 0..*n {
                    let _ = write!(s, " {t}");
                }
            } else {
                let _ = write!(s, " {t}*{n}");
            }
        }
        s.push(')');
        let _ = writeln!(out, " {at:>16x}  {s}");
    }
    let code_at = at + locals.code_start as u64;
    let mut depth: i32 = 0;
    for (off, inst) in code::instructions(&body[locals.code_start..]) {
        let pc = code_at + off as u64;
        let i = match inst {
            Ok(i) => i,
            Err(e) => {
                let rest = &body[locals.code_start + off..];
                let bytes: Vec<String> = rest.iter().take(32).map(|b| format!("{b:02x}")).collect();
                let _ = writeln!(
                    out,
                    " {pc:>16x}  (not instructions: {}) {}{}",
                    e.what,
                    bytes.join(" "),
                    match rest.len().saturating_sub(bytes.len()) {
                        0 => String::new(),
                        more => format!(" ... ({more} more bytes)"),
                    }
                );
                break;
            }
        };
        let change = code::nesting(i.opcode());
        if change < 0 || code::is_continuation(i.opcode()) {
            depth = (depth - 1).max(0);
        }
        let mut text = i.text(&body[locals.code_start + off..]).to_string();
        // Calls (`call`, `return_call`) and `ref.func`: the callee's name.
        let opcode = i.opcode();
        if let (code::Imm::Index(f), (0, 0x10 | 0x12 | 0xD2)) =
            (i.immediates(), (opcode.prefix(), opcode.code()))
            && let Some(name) = name_of(f)
        {
            let _ = write!(text, " <{name}>");
        }
        // (Indented by nesting up to a point: blocks nested without end
        // would make the listing grow as the square of the code.)
        let depth_now = usize::try_from(depth).unwrap_or(0);
        let indent = if depth_now <= MAX_INDENT {
            "  ".repeat(depth_now)
        } else {
            format!("{}[depth {depth_now}] ", "  ".repeat(MAX_INDENT))
        };
        let _ = writeln!(out, " {pc:>16x}  {indent}{text}");
        if change > 0 || code::is_continuation(i.opcode()) {
            depth += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use turbonop_hash::Map as HashMap;

    use super::*;
    use crate::rangemap::sweep;

    fn fixture() -> Vec<u8> {
        std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/wasm/module.wasm"),
        )
        .unwrap()
    }

    fn file_totals(maps: &Maps, k: usize) -> HashMap<String, u64> {
        let mut out = HashMap::default();
        sweep(&[&maps.base.file, &maps.sources[k].1.file], |s, e, l| {
            *out.entry(l[1].map_or("<none>", |l| maps.labels.name(l)).to_string())
                .or_default() += e - s;
        });
        out
    }

    #[test]
    fn sections_symbols_and_fallbacks() {
        let data = fixture();
        let m = Module::parse(&data).unwrap();
        let all = [
            Source::Sections,
            Source::Symbols,
            Source::Archs,
            Source::InputFiles,
            Source::CompileUnits,
        ];
        let maps = maps(&data, "module.wasm", &all).unwrap();
        assert_eq!(maps.base.file.total(), data.len() as u64);
        assert_eq!(maps.base.vm.total(), 0);
        for k in 0..all.len() {
            let t = file_totals(&maps, k);
            assert_eq!(t.get("<none>"), None, "{k}");
            assert_eq!(t.values().sum::<u64>(), data.len() as u64);
        }
        let sections = file_totals(&maps, 0);
        for s in m.sections() {
            assert_eq!(sections[&*String::from_utf8_lossy(s.name)], s.size);
        }
        assert_eq!(sections[WASM_HEADER], 8);
        let symbols = file_totals(&maps, 1);
        // A function: its body and its name-section entry.
        let names = m.names(NAME_FUNCTION);
        for f in m.functions() {
            let name = names.iter().find(|n| n.index == f.index).map_or_else(
                || format!("func[{}]", f.index - 1),
                |n| String::from_utf8_lossy(n.name).into_owned(),
            );
            let entry = names
                .iter()
                .find(|n| n.index == f.index)
                .map_or(0, |n| n.size);
            assert_eq!(symbols[&name], f.size + entry, "{name}");
        }
        assert!(symbols.contains_key("func[3]"));
        assert!(symbols.contains_key("data[2]") && symbols.contains_key(".rodata"));
        // The imported function's name entry has no body.
        assert_eq!(symbols["log"], names[0].size);
        assert!(symbols.contains_key("[section Code]"));
        assert_eq!(file_totals(&maps, 2)["wasm32"], data.len() as u64);
        // A module with a 64-bit memory (one page, the memory64 flag): wasm64.
        let m64 = b"\0asm\x01\0\0\0\x05\x03\x01\x04\x01";
        let maps64 = super::maps(m64, "m64.wasm", &[Source::Archs]).unwrap();
        assert_eq!(file_totals(&maps64, 0)["wasm64"], m64.len() as u64);
        assert!(super::maps(b"\0asm", "x", &all).is_err());
    }

    fn read(name: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata")
            .join(name);
        std::fs::read(path).unwrap()
    }

    /// What `source` gives each segment-or-section's bytes: (section,
    /// label) to size.
    fn within(data: &[u8], source: Source) -> HashMap<(String, String), u64> {
        let maps = maps(data, "m", &[source]).unwrap();
        let mut out = HashMap::default();
        sweep(&[&maps.base.file, &maps.sources[0].1.file], |s, e, l| {
            let name = |l: Option<_>| l.map_or("<none>", |l| maps.labels.name(l)).to_string();
            *out.entry((name(l[0]), name(l[1]))).or_default() += e - s;
        });
        out
    }

    /// Variables have their names: a linked module's from its DWARF, an
    /// object's from its symbol table. What no variable has is its
    /// segment's, as is everything in a module with neither.
    #[test]
    fn variables_by_name() {
        let of = |file: &str, source: Source, name: &str| {
            within(&read(file), source)
                .get(&("Data".to_string(), name.to_string()))
                .copied()
                .unwrap_or(0)
        };
        for file in ["wasm/data.wasm", "wasm/data.o"] {
            assert_eq!(of(file, Source::RawSymbols, "primes"), 32, "{file}");
            assert_eq!(of(file, Source::RawSymbols, "counter"), 4, "{file}");
        }
        // (The string literal has no variable.)
        assert!(of("wasm/data.wasm", Source::RawSymbols, ".rodata") > 0);
        let shop = "four-formats/shop.wasm";
        let raw = "_ZN4shop11price_tableE";
        assert_eq!(of(shop, Source::RawSymbols, raw), 1024);
        assert_eq!(of(shop, Source::Symbols, "shop::price_table"), 1024);
        assert_eq!(of(shop, Source::FullSymbols, "shop::price_table"), 1024);
        // A class's vtable isn't the one pointer DWARF says it is.
        for name in ["_ZTVN4shop6CircleE", "_ZTVN4shop6SquareE"] {
            assert_eq!(of(shop, Source::RawSymbols, name), 0, "{name}");
        }
        // Neither DWARF nor symbols: by segment.
        assert_eq!(of("wasm/module.wasm", Source::RawSymbols, ".data"), 14);
    }

    /// Memory that starts as zeros has no bytes in the file: a variable in it
    /// (`scratch`) isn't charged the module's first bytes.
    #[test]
    fn zeros_have_no_bytes() {
        let data = read("wasm/data-pic.wasm");
        assert!(variables(&data).iter().any(|v| v.name == "scratch"));
        let all = [Source::RawSymbols, Source::CompileUnits];
        let maps = maps(&data, "m", &all).unwrap();
        let first_section = Module::parse(&data).unwrap().sections()[0].offset;
        for k in 0..all.len() {
            assert_eq!(file_totals(&maps, k).get("scratch"), None);
            for at in 0..first_section {
                let e = maps.sources[k].1.file.get(at).unwrap();
                assert_eq!(maps.labels.name(e.label), WASM_HEADER, "{at}");
            }
        }
    }

    /// A function is all its compile unit's, its size and locals too, and no
    /// other's: they aren't padding of the function before it.
    #[test]
    fn functions_are_whole() {
        let data = read("four-formats/shop.wasm");
        let m = Module::parse(&data).unwrap();
        let sources = [Source::RawSymbols, Source::CompileUnits];
        let maps = maps(&data, "m", &sources).unwrap();
        let units = maps.counted(1, false);
        let mut seen = turbonop_hash::Set::default();
        for f in m.functions() {
            let of: Vec<_> = units
                .overlapping(f.offset, f.offset + f.size)
                .map(|e| maps.labels.name(e.label))
                .collect();
            assert_eq!(of.len(), 1, "{} {of:?}", f.index);
            seen.insert(of[0]);
        }
        assert!(seen.contains("shop.cpp") && seen.contains("shapes.cpp"));
        // (What the linker makes is no unit's.)
        assert!(seen.contains("[section Code]"), "{seen:?}");
    }

    /// An object's functions have their symbols' names (it has no name
    /// section), and a name section's entry goes with its function however
    /// names are shown.
    #[test]
    fn functions_by_name() {
        let code = |data: &[u8], source: Source, name: &str| {
            within(data, source)
                .get(&("Code".to_string(), name.to_string()))
                .copied()
                .unwrap_or(0)
        };
        let object = read("wasm/data.o");
        assert!(code(&object, Source::Symbols, "lookup") > 0);
        assert_eq!(code(&object, Source::Symbols, "func[0]"), 0);
        let module = functions(&["_ZN3app4mainEv"]);
        for (source, name) in [
            (Source::RawSymbols, "_ZN3app4mainEv"),
            (Source::Symbols, "app::main()"),
            (Source::FullSymbols, "app::main()"),
        ] {
            assert!(code(&module, source, name) > 0, "{name}");
            let entry = within(&module, source)
                .get(&("name".to_string(), name.to_string()))
                .copied();
            assert_eq!(entry, Some(16), "{name}");
        }
    }

    /// A module of functions, each `() -> ()` and empty, named `names` in
    /// its name section (all small enough for one-byte lengths).
    fn functions(names: &[&str]) -> Vec<u8> {
        let n = names.len() as u8;
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.extend_from_slice(&[1, 4, 1, 0x60, 0, 0]); // type 0: () -> ()
        m.extend_from_slice(&[3, n + 1, n]); // each function: type 0
        m.extend(std::iter::repeat_n(0, names.len()));
        m.extend_from_slice(&[10, 3 * n + 1, n]); // each body: no locals; end
        for _ in names {
            m.extend_from_slice(&[2, 0, 0x0B]);
        }
        let mut sub = vec![n];
        for (i, name) in names.iter().enumerate() {
            sub.extend_from_slice(&[i as u8, name.len() as u8]);
            sub.extend_from_slice(name.as_bytes());
        }
        let mut payload = b"\x04name".to_vec();
        payload.extend_from_slice(&[1, sub.len() as u8]);
        payload.extend_from_slice(&sub);
        m.extend_from_slice(&[0, payload.len() as u8]);
        m.extend_from_slice(&payload);
        m
    }

    /// A function is named as its name section has it, demangled (short or
    /// in full), by its index, or, if just one matches, without its
    /// parameters.
    #[test]
    fn listing_finds_functions_by_any_of_their_names() {
        let data = functions(&["_ZN3app4mainEv", "_Z1fi", "_Z1fl"]);
        for name in [
            "_ZN3app4mainEv",
            "app::main()",
            "app::main",
            "main",
            "func[0]",
        ] {
            let text = listing(&data, name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(text.starts_with("app::main():\n"), "{name}: {text}");
            assert!(text.ends_with("end\n"), "{name}: {text}");
        }
        let text = listing(&data, "f(long)").unwrap();
        assert!(text.starts_with("f(long):\n"), "{text}");
        // Either of two: neither.
        assert_eq!(
            listing(&data, "f"),
            Err("'f' could be any of 2: give more of its name:\n  f(int)\n  f(long)".into())
        );
        for name in ["app", "app::main(int)", "func[3]", ""] {
            assert_eq!(
                listing(&data, name),
                Err(format!("no function named '{name}'")),
                "{name}"
            );
        }
    }

    /// Where a function body's instructions start: after its size and its
    /// locals (a count, then (count, type) pairs).
    fn code_start(data: &[u8], body: u64) -> u64 {
        let mut at = body as usize;
        let mut uleb = || turbonop_core::leb128::read_unsigned(data, &mut at).unwrap();
        uleb();
        let groups = uleb();
        for _ in 0..groups {
            uleb();
            uleb(); // the type: one byte, as LEB128 reads it
        }
        at as u64
    }

    /// The fixture's source map (tools/wasm/make.py): each function's
    /// instructions to their source, to the end of the body; the bodies'
    /// sizes and locals (and the gap the map leaves) to `[section Code]`.
    #[test]
    fn compile_units_and_inlines_from_a_source_map() {
        let data = fixture();
        let text = std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../testdata/wasm/module.wasm.map"),
        )
        .unwrap();
        let sm = crate::sourcemap::parse(&text).unwrap();
        assert_eq!(sm.sources, ["src/math.c", "src/main.c"]);
        let m = Module::parse(&data).unwrap();
        let f = m.functions();
        let span =
            |i: usize, skip: u64| f[i].offset + f[i].size - (code_start(&data, f[i].offset) + skip);
        let sources = [Source::CompileUnits, Source::Inlines];
        let maps =
            maps_with_source_map(&data, "m", &sources, Some(&sm), &Crates::default()).unwrap();
        let units = file_totals(&maps, 0);
        assert_eq!(units["src/math.c"], span(0, 0) + span(1, 0) + span(3, 0));
        assert_eq!(units["src/main.c"], span(2, 0));
        let code = m.sections().iter().find(|s| s.name == b"Code").unwrap();
        assert_eq!(
            units["[section Code]"],
            code.size - units["src/math.c"] - units["src/main.c"]
        );
        let lines = file_totals(&maps, 1);
        let want = [
            ("src/math.c:2", 4),
            ("src/math.c:3", span(0, 4)),
            ("src/math.c:6", span(1, 0)),
            ("src/main.c:3", 4),
            ("src/main.c:4", span(2, 4)),
            // The last segment, which bloaty drops.
            ("src/math.c:10", span(3, 0)),
        ];
        for (name, size) in want {
            assert_eq!(lines.get(name).copied(), Some(size), "{name}: {lines:?}");
        }
        // Without a map, both sources are the fallbacks alone.
        let maps = super::maps(&data, "m", &sources).unwrap();
        assert!(file_totals(&maps, 0).keys().all(|k| k.starts_with('[')));
    }
}
