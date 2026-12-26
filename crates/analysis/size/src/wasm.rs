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
use turbonop_listing::disasm;

use turbonop_core::Result;
use turbonop_debuginfo::DataSymbol;
use turbonop_demangle::itanium::Demangler;
use turbonop_wasm::{Module, NAME_DATA_SEGMENT, NAME_FUNCTION, SYMBOL_FUNCTION, SYMBOL_UNDEFINED};

use crate::builder::{self, Architecture, Extent, Format, Image, Input, Name, Part, Place, Symbol};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::rangemap::{Label, Labels};
use crate::sourcemap::SourceMap;
use crate::sources::{Maps, Source};

pub const WASM_HEADER: &str = "[WASM Header]";

pub fn is_wasm_input(data: &[u8]) -> bool {
    turbonop_wasm::is_wasm(data)
}

/// A module's own DWARF (its `.debug_*` custom sections), its code's
/// addresses its code section's offsets.
fn dwarf_input<'d>(m: &Module<'d>) -> Option<DwarfInput<'d>> {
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
        .then_some(DwarfInput {
            endian: turbonop_core::Endian::Little,
            sections,
            code_at: Some(code.contents_offset),
            moved: 0,
            first_section: 0,
            thread_storage: None,
            data_at: data_segments(m.data()),
            elf: None,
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
        .flatten()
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

/// Builds the maps of a WebAssembly module for `sources`.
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
    let input = WasmFile {
        m: Module::parse(data)?,
        source_map,
    };
    let len = data.len() as u64;
    Ok(builder::maps(&input, len, file_name, sources, crates))
}

/// A module, and its source map, if it has one.
struct WasmFile<'d> {
    m: Module<'d>,
    source_map: Option<&'d SourceMap>,
}

/// A piece of the module's file: it has no memory of its own.
fn piece(offset: u64, size: u64) -> Extent {
    (None, (offset, offset.saturating_add(size)))
}

impl<'d> Format<'d> for WasmFile<'d> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        match part {
            Part::Segments | Part::Sections => {
                for s in self.m.sections() {
                    add(&String::from_utf8_lossy(s.name), piece(s.offset, s.size));
                }
                if part == Part::Segments {
                    add(WASM_HEADER, piece(0, 8));
                }
            }
            Part::Fallback => {
                for s in self.m.sections() {
                    let name = format!("[section {}]", String::from_utf8_lossy(s.name));
                    add(&name, piece(s.offset, s.size));
                }
                add(WASM_HEADER, piece(0, 8));
            }
            Part::Archive | Part::Unsegmented | Part::Headers => {}
        }
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        vec![Input {
            image: self,
            offset: 0,
            moved: 0,
            memory: (0, 0),
            member: None,
        }]
    }

    fn architectures(&self) -> Vec<Architecture> {
        // (A module with a 64-bit memory: wasm64.)
        let name = if self.is_wide() { "wasm64" } else { "wasm32" };
        vec![Architecture {
            name: name.to_string(),
            bytes: (0, u64::MAX),
            memory: Vec::new(),
        }]
    }

    fn starts(&self) -> Vec<u64> {
        let pieces = [self.m.functions(), self.m.data_segments()].concat();
        pieces.iter().map(|p| p.offset).collect()
    }
}

impl<'d> Image<'d> for WasmFile<'d> {
    fn data(&self) -> &'d [u8] {
        self.m.data()
    }

    fn is_wide(&self) -> bool {
        self.m.is_memory64()
    }

    /// Each entry of the `name` section, which is what it names' (an
    /// import has no other bytes), then the functions, variables, and data
    /// segments.
    fn symbols(&self) -> Vec<Symbol<'d>> {
        let m = &self.m;
        let symbol = |name, start: u64, size: u64, address| Symbol {
            name,
            place: Place::File(start, start.saturating_add(size)),
            address,
            is_function: false,
            strong: false,
        };
        // (Where a function's body is, as DWARF has it.)
        let code = m
            .sections()
            .iter()
            .find(|s| s.id == turbonop_wasm::SECTION_CODE);
        let functions = m.functions();
        let addresses: HashMap<u32, u64> = functions
            .iter()
            .filter_map(|f| Some((f.index, m.body(f)?.0.checked_sub(code?.contents_offset)?)))
            .collect();
        let mut out = Vec::new();
        // The functions' names: the name section's; and which each function
        // has (the first of its index).
        let mut name_of: HashMap<u32, Name<'d>> = HashMap::default();
        for n in m.names(NAME_FUNCTION) {
            name_of.entry(n.index).or_insert(Name::Same(out.len()));
            let address = addresses.get(&n.index).copied();
            out.push(symbol(Name::Raw(n.name.into()), n.offset, n.size, address));
        }
        // (Without: its exports'.)
        if out.is_empty() {
            for (index, exported) in exported_names(m) {
                name_of.insert(index, Name::Raw(exported.into()));
            }
        }
        // (An object has no name section: its symbol table.)
        for s in m.linking_symbols() {
            if s.kind == SYMBOL_FUNCTION
                && s.flags & SYMBOL_UNDEFINED == 0
                && let Some(symbol) = s.name
            {
                name_of
                    .entry(s.index)
                    .or_insert_with(|| Name::Raw(symbol.into()));
            }
        }
        let mut segment_names: HashMap<u32, String> = HashMap::default();
        for n in m.names(NAME_DATA_SEGMENT) {
            let name = String::from_utf8_lossy(n.name).into_owned();
            segment_names.entry(n.index).or_insert_with(|| name.clone());
            out.push(symbol(Name::Shown(name.into()), n.offset, n.size, None));
        }
        let first = m.imported_functions();
        for f in functions {
            let name = name_of
                .remove(&f.index)
                .unwrap_or_else(|| Name::Shown(format!("func[{}]", f.index - first).into()));
            let address = addresses.get(&f.index).copied();
            out.push(symbol(name, f.offset, f.size, address));
        }
        // Variables, then what else their segments hold.
        for (offset, size, name) in data_symbols(m) {
            let name = Name::Raw(name.into_bytes().into());
            out.push(symbol(name, offset, size, None));
        }
        for d in m.data_segments() {
            let name = segment_names
                .remove(&d.index)
                .unwrap_or_else(|| format!("data[{}]", d.index));
            out.push(symbol(Name::Shown(name.into()), d.offset, d.size, None));
        }
        out
    }

    fn is_inferred(&self) -> bool {
        !self.m.is_object() && self.m.names(NAME_FUNCTION).is_empty()
    }

    /// Its source map's: each segment's bytes, to its next segment's.
    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        let of_lines = matches!(
            source,
            Source::CompileUnits | Source::Inlines | Source::SourceFiles
        );
        let map = self.source_map.filter(|_| of_lines)?;
        let mut bodies: Vec<(u64, u64)> = self
            .m
            .functions()
            .iter()
            .map(|f| (f.offset, f.offset + f.size))
            .collect();
        bodies.sort_unstable();
        let body_of = |at: u64| {
            let i = bodies.partition_point(|b| b.0 <= at).checked_sub(1)?;
            (at < bodies[i].1).then_some(bodies[i])
        };
        let mut out = Vec::new();
        for (i, segment) in map.segments.iter().enumerate() {
            let Some(o) = segment.source else { continue };
            let next = map.segments.get(i + 1).map(|n| n.offset);
            let end = match (next, body_of(segment.offset)) {
                (Some(n), Some(b)) => n.min(b.1),
                (Some(n), None) => n,
                (None, Some(b)) => b.1,
                (None, None) => continue,
            };
            let file = &map.sources[o.file as usize];
            let label = if source == Source::Inlines {
                labels.intern(&format!("{file}:{}", u64::from(o.line) + 1))
            } else {
                labels.intern(file)
            };
            out.push((Place::File(segment.offset, end), label));
        }
        Some(out)
    }

    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        dwarf_input(&self.m).into_iter().collect()
    }

    /// Its variables', in linear memory.
    fn sizes(&self) -> Option<HashMap<u64, u64>> {
        let mut sizes = HashMap::default();
        for v in variables(self.data()) {
            sizes.entry(v.addr).or_insert(v.size);
        }
        Some(sizes)
    }

    /// A function's size and locals, before its instructions, are no part
    /// of what DWARF gives it.
    fn whole_functions(&self) -> Vec<(u64, u64)> {
        let functions = self.m.functions();
        functions
            .iter()
            .map(|f| (f.offset, f.offset.saturating_add(f.size)))
            .collect()
    }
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

/// The names of a module's functions, by index: its `name` section's, or
/// else its exports'; and an object's, its symbol table's (an undefined one's
/// may be its import's).
fn function_names<'d>(m: &Module<'d>) -> HashMap<u32, &'d [u8]> {
    let mut out: HashMap<u32, &'d [u8]> = HashMap::default();
    for n in m.names(NAME_FUNCTION) {
        out.entry(n.index).or_insert(n.name);
    }
    if out.is_empty() {
        out = exported_names(m);
    }
    if m.is_object() {
        for s in m.linking_symbols() {
            if let (SYMBOL_FUNCTION, Some(name)) = (s.kind, s.name) {
                out.entry(s.index).or_insert(name);
            }
        }
        // (`externkind`'s function.)
        let imported = m.imports().into_iter().filter(|i| i.kind == 0);
        for (index, i) in (0..).zip(imported) {
            out.entry(index).or_insert(i.field);
        }
    }
    out
}

/// A function of a module, to list.
pub struct Function<'d> {
    /// Its name, demangled.
    pub name: String,
    /// Its body: its locals, and its instructions.
    pub body: &'d [u8],
    /// The body's address: its offset into the code section, as in DWARF.
    pub address: u64,
    /// Every function's name, demangled, by its index.
    names: Vec<(u32, String)>,
    /// The address of each the module defines, by its index.
    addresses: HashMap<u32, u64>,
}

impl Function<'_> {
    /// The same, of an object whose addresses start at `base`: one of a
    /// static library's.
    #[must_use]
    pub fn at_base(mut self, base: u64) -> Self {
        self.address = self.address.saturating_add(base);
        for address in self.addresses.values_mut() {
            *address = address.saturating_add(base);
        }
        self
    }

    /// Its instructions, with its callees' names.
    ///
    /// # Errors
    ///
    /// Locals that can't be read.
    pub fn decode(&self, labels: disasm::Labels) -> std::result::Result<disasm::Listing, String> {
        let name_of = |index: u32| {
            let i = self.names.binary_search_by_key(&index, |n| n.0).ok()?;
            let address = self.addresses.get(&index).copied();
            Some((self.names[i].1.clone(), address))
        };
        turbonop_listing::wasm::decode(self.name.clone(), self.body, self.address, &name_of, labels)
            .map_err(|e| format!("{}: locals: {e}", self.name))
    }
}

/// The function `function` names of a module, as text, indented by block,
/// with calls annotated with their callees' names.
///
/// # Errors
///
/// If no one function has the name, or it can't be read.
pub fn listing(data: &[u8], function: &str) -> std::result::Result<String, String> {
    let found = self::function(data, function)?.decode(disasm::Labels::Structured)?;
    Ok(disasm::text(&found))
}

/// The function `function` names of a module: its name (see
/// [`function_names`]), demangled or not, or `func[i]`, as the symbols source
/// names one without, or its address (`0x` and hexadecimal).
///
/// # Errors
///
/// If no one function has the name.
pub fn function<'d>(data: &'d [u8], function: &str) -> std::result::Result<Function<'d>, String> {
    let m = Module::parse(data).map_err(|e| e.to_string())?;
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
    let raw_names = function_names(&m);
    let mut names: Vec<(u32, String)> = raw_names.iter().map(|(&i, n)| (i, demangled(n))).collect();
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
    let asked = crate::stripped::address(function);
    let exact = pieces.iter().find(|p| {
        let start = asked.and_then(|_| turbonop_image::wasm_function_range(&m, p));
        if let Some((start, _)) = start {
            return asked == Some(start);
        }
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
    let (Some((_, body)), Some((address, _))) = (
        m.body(piece),
        turbonop_image::wasm_function_range(&m, piece),
    ) else {
        return Err(format!("{function}: body out of bounds"));
    };
    let title = name_of(piece.index)
        .map_or_else(|| format!("func[{}]", piece.index - base), str::to_string);
    Ok(Function {
        name: title,
        body,
        address,
        names,
        addresses: turbonop_image::wasm_function_addresses(&m).collect(),
    })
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
        // What a source map says nothing of is as it is without one.
        let others = [Source::Groups, Source::Libraries, Source::ArMembers];
        let with = maps_with_source_map(&data, "m", &others, Some(&sm), &Crates::default());
        let (with, without) = (with.unwrap(), super::maps(&data, "m", &others).unwrap());
        for i in 0..others.len() {
            assert_eq!(file_totals(&with, i), file_totals(&without, i), "{i}");
        }
        // Without a map, both sources are the fallbacks alone.
        let maps = super::maps(&data, "m", &sources).unwrap();
        assert!(file_totals(&maps, 0).keys().all(|k| k.starts_with('[')));
    }
}
