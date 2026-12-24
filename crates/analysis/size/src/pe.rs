//! The data sources of a PE image, whose program is a
//! [`turbonop_program_model::Model`] (from its PDB, its DWARF, or a map
//! file): its groups, compilands, and libraries are the model's pieces, and
//! its symbols the model's. The numbers are `SizeBench`'s: padding is counted
//! apart, and a function has its exception data.

use turbonop_image::{AnyImage, Arch, ImageView};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;
use turbonop_program_model::Model;
use turbonop_program_model::symbols::Symbol;

use crate::builder::{self, Architecture, Extent, Format, Image, Input, Part, Place};
use crate::charging::{Code, charge};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::rangemap::{DualMap, Entry, Label, Labels, RangeMap};
use crate::sources::{Inputs, Maps, Source, object_name};

pub const HEADERS: &str = "[PE Headers]";
pub const SECTION_HEADERS: &str = "[PE Section Headers]";
pub const CERTIFICATES: &str = "[PE Certificate Table]";
pub const COFF_SYMBOLS: &str = "[COFF Symbol Table]";
pub const COFF_STRINGS: &str = "[COFF String Table]";
pub const DEBUG_DATA: &str = "[PE Debug Data]";

/// Builds the maps of `image` for `sources`. Sources that need debug
/// information get only their fallback labels without it.
pub fn maps(image: &AnyImage<'_>, inputs: Inputs<'_>, sources: &[Source]) -> Maps {
    let Some(pe) = image.pe() else {
        return Maps::default();
    };
    let unread = Crates::default();
    let file = PeFile {
        pe,
        arch: image.arch(),
        inputs,
    };
    let len = pe.data().len() as u64;
    let crates = inputs.crates.unwrap_or(&unread);
    builder::maps(&file, len, inputs.file_name, sources, crates)
}

/// An image, and what is known of its program.
struct PeFile<'a, 'd> {
    pe: &'a ImageFile<'d>,
    arch: Arch,
    inputs: Inputs<'a>,
}

impl PeFile<'_, '_> {
    /// The headers, the sections, and what the headers locate outside them.
    fn parts(&self, add: &mut dyn FnMut(&str, Extent)) {
        let pe = self.pe;
        let data = pe.data();
        let len = data.len() as u64;
        let clamp = |start: u64, size: u64| -> (u64, u64) {
            let start = start.min(len);
            (start, size.min(len - start))
        };
        // The headers are loaded at the image's base, byte for byte.
        let headers = u64::from(pe.optional_header().size_of_headers());
        let table = pe.file_header_offset()
            + 20
            + u64::from(pe.file_header().size_of_optional_header.get());
        let table_size = 40 * pe.sections().len() as u64;
        for (name, (at, size)) in [
            (SECTION_HEADERS, clamp(table, table_size)),
            (HEADERS, clamp(0, headers.max(table + table_size))),
        ] {
            add(name, (Some((at, size)), (at, at + size)));
        }
        for s in pe.sections() {
            let raw = u64::from(s.size_of_raw_data.get());
            let ptr = u64::from(s.pointer_to_raw_data.get());
            let (ptr, raw) = if ptr == 0 { (0, 0) } else { clamp(ptr, raw) };
            let size = match s.virtual_size.get() {
                0 => raw,
                v => u64::from(v),
            };
            let memory = Some((u64::from(s.virtual_address.get()), size));
            let name = String::from_utf8_lossy(pe.section_name(s));
            add(&name, (memory, (ptr, ptr + raw)));
        }
        // Structures the headers locate by file offset, outside the sections.
        let mut file_only = |start: u64, size: u64, name: &str| {
            let (at, size) = clamp(start, size);
            add(name, (None, (at, at + size)));
        };
        if let Some(d) = pe.data_directory(directory::SECURITY) {
            file_only(
                u64::from(d.virtual_address.get()),
                u64::from(d.size.get()),
                CERTIFICATES,
            );
        }
        let header = pe.file_header();
        let symbols = u64::from(header.pointer_to_symbol_table.get());
        if symbols != 0 {
            let size = 18 * u64::from(header.number_of_symbols.get());
            file_only(symbols, size, COFF_SYMBOLS);
            let strings = symbols + size;
            if let Some(b) = data.get(strings as usize..(strings as usize).saturating_add(4))
                && let Ok(b) = <[u8; 4]>::try_from(b)
            {
                file_only(
                    strings,
                    u64::from(u32::from_le_bytes(b)).max(4),
                    COFF_STRINGS,
                );
            }
        }
        for d in pe.debug_directories().unwrap_or(&[]) {
            let ptr = u64::from(d.pointer_to_raw_data.get());
            if ptr != 0 {
                file_only(ptr, u64::from(d.size_of_data.get()), DEBUG_DATA);
            }
        }
    }
}

impl<'d> Format<'d> for PeFile<'_, 'd> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        match part {
            // (A PE image has no segments but its sections.)
            Part::Segments | Part::Sections => self.parts(add),
            Part::Fallback => self.parts(&mut |name, extent| add(&fallback(name), extent)),
            Part::Archive | Part::Unsegmented | Part::Headers => {}
        }
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        vec![Input {
            image: self,
            offset: 0,
            moved: 0,
            memory: (0, u64::MAX),
            member: None,
        }]
    }

    fn architectures(&self) -> Vec<Architecture> {
        vec![Architecture {
            name: self.arch.name().to_string(),
            bytes: (0, u64::MAX),
            memory: vec![(0, u64::MAX)],
        }]
    }

    fn absorbs_padding(&self) -> bool {
        false
    }
}

impl<'d> Image<'d> for PeFile<'_, 'd> {
    fn data(&self) -> &'d [u8] {
        self.pe.data()
    }

    fn arch(&self) -> Arch {
        self.arch
    }

    fn is_wide(&self) -> bool {
        matches!(self.arch, Arch::X64 | Arch::Arm64)
    }

    /// (What its debug information says is in the model.)
    fn is_relocated(&self) -> bool {
        false
    }

    fn symbols(&self) -> Vec<builder::Symbol<'d>> {
        Vec::new()
    }

    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        Vec::new()
    }

    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        let mut out = Vec::new();
        let model = self.inputs.model;
        match source {
            Source::Inlines | Source::SourceFiles => {
                let lines = self.inputs.lines?;
                // (Spans may overlap: the first to cover a byte has it.)
                let mut end = 0u64;
                let ids: Vec<_> = match source {
                    Source::SourceFiles => lines.files.iter().map(|f| labels.intern(f)).collect(),
                    _ => Vec::new(),
                };
                for s in &lines.spans {
                    let start = s.addr.max(end);
                    let stop = s.addr.saturating_add(s.size);
                    if stop > start {
                        let l = match source {
                            Source::SourceFiles => ids.get(s.file as usize).copied(),
                            _ => (lines.files.get(s.file as usize))
                                .map(|f| labels.intern(&format!("{f}:{}", s.line))),
                        };
                        if let Some(l) = l {
                            out.push((Place::Memory(start, stop), l));
                        }
                        end = stop;
                    }
                }
            }
            Source::Groups => {
                for g in model.iter().flat_map(|m| &m.groups) {
                    let place = Place::Memory(g.addr, g.addr.saturating_add(g.extent()));
                    out.push((place, labels.intern(&g.name)));
                }
            }
            Source::CompileUnits | Source::ArMembers => {
                let Some(model) = model else {
                    return Some(out);
                };
                let mut name = |name: &str| {
                    labels.intern(if name.is_empty() {
                        "[unknown compiland]"
                    } else {
                        name
                    })
                };
                let names: Vec<Label> = model.compilands.iter().map(|c| name(&c.name)).collect();
                for p in &model.pieces {
                    if let Some(&l) = names.get(p.compiland as usize) {
                        out.push((Place::Memory(p.range.addr, p.range.end()), l));
                    }
                }
            }
            Source::Libraries => {
                for (place, l) in model.iter().flat_map(|m| library_pieces(m, labels)) {
                    out.push((place, l));
                }
            }
            _ => return None,
        }
        Some(out)
    }

    fn symbols_into(
        &self,
        source: Source,
        crates: &Crates,
        labels: &mut Labels,
        map: &mut DualMap,
        base: &DualMap,
    ) -> bool {
        let (pe, inputs) = (self.pe, &self.inputs);
        pe_header_symbols(pe, labels, map, base);
        let kept: Vec<_> = inputs
            .symbols
            .unwrap_or_default()
            .iter()
            .filter(|s| !s.folded && s.size.vm.max(s.size.file) > 0)
            .collect();
        // A function's exception data (`[pdata] f`, `[unwind]
        // f`, its C++ EH tables) is charged to the function, as
        // ELF's unwind entries are; the sections source still
        // tells them apart.
        let names: Vec<&str> = kept
            .iter()
            .map(|s| {
                s.kind
                    .prefix()
                    .and_then(|p| s.name.strip_prefix(p))
                    .and_then(|n| n.strip_prefix(' '))
                    .unwrap_or(&s.name)
            })
            .collect();
        // (A managed image's symbols are IL and metadata: its
        // crates are its namespaces, and it has no native code to
        // read for references.)
        let managed = pe
            .data_directory(directory::COM_DESCRIPTOR)
            .is_some_and(|d| d.virtual_address.get() != 0 && d.size.get() != 0);
        let namespace = |at: u64| {
            let model = inputs.model.filter(|_| managed)?;
            let i = model.pieces.partition_point(|p| p.range.addr <= at);
            let p = model.pieces.get(i.checked_sub(1)?)?;
            let p = (at < p.range.end()).then_some(p)?;
            turbonop_program_model::clr::namespace_of(model, p.compiland).map(str::to_string)
        };
        let ls = if source.is_crates() {
            // (Unwind data is its function's, wherever it is.)
            let mut functions = turbonop_hash::Map::default();
            for e in pe.runtime_functions() {
                let function = u64::from(e.function.begin().0);
                functions.entry(u64::from(e.rva.0)).or_insert(function);
                if let RuntimeFunction::X64 { unwind, .. } = e.function {
                    functions.entry(u64::from(unwind.0)).or_insert(function);
                }
            }
            let of = |(s, name): (&&Symbol, &&str)| {
                let at = functions.get(&s.addr).copied().unwrap_or(s.addr);
                namespace(s.addr)
                    .filter(|_| source == Source::Crates)
                    .or_else(|| crates.label(source, name, None, Some(at)))
                    .unwrap_or_else(|| (*name).to_string())
            };
            let whose: Vec<String> = kept.iter().zip(&names).map(of).collect();
            let whose: Vec<&str> = whose.iter().map(String::as_str).collect();
            labels.intern_many(&whose)
        } else {
            labels.intern_many(&names)
        };
        // An object's piece: its crate's; or, unread, a Rust
        // object's by its name (another object's has a dot).
        let named = |object: &str, at: u64| {
            if !source.is_crates() {
                return None;
            }
            crates.unit_label(source, at).or_else(|| {
                (source == Source::Crates
                    && !crates.is_rust()
                    && !object.is_empty()
                    && !object.contains(['.', ' ', '[', ']']))
                .then(|| object.to_string())
            })
        };
        // The objects' pieces, laid out while the code is read for
        // references (which they don't depend on).
        let objects = std::thread::scope(|scope| {
            let objects = inputs
                .model
                .map(|m| scope.spawn(|| object_overlay(m, labels, base, &named)));
            for (s, l) in kept.iter().zip(ls) {
                let size = s.size.vm.max(s.size.file);
                map.add_vm(s.addr, s.addr.saturating_add(size), l, base);
            }
            if let Some(symbols) = inputs.symbols
                && !managed
            {
                pe_references(pe, symbols, inputs.model, map, base);
            }
            objects.map(|h| h.join().unwrap_or_default())
        });
        if let Some((vm, file)) = objects {
            map.fill_from_entries(&vm, &file);
        }
        true
    }
}

/// Each of a model's pieces, and the library it is from (`[no library]`, if
/// none; or that it isn't known: see `turbonop_program_model::libraries`).
pub(crate) fn library_pieces(model: &Model, labels: &mut Labels) -> Vec<(Place, Label)> {
    let libraries: Vec<Label> = (0u32..)
        .take(model.compilands.len())
        .map(|c| labels.intern(model.library_label(c)))
        .collect();
    let pieces = model.pieces.iter();
    pieces
        .filter_map(|p| {
            let place = Place::Memory(p.range.addr, p.range.end());
            Some((place, *libraries.get(p.compiland as usize)?))
        })
        .collect()
}

/// Header structures, for the symbols source.
fn pe_header_symbols(pe: &ImageFile<'_>, labels: &mut Labels, out: &mut DualMap, base: &DualMap) {
    let data_len = pe.data().len() as u64;
    let nt = pe.file_header_offset().saturating_sub(4);
    let optional = pe.file_header_offset() + 20;
    let optional_size = u64::from(pe.file_header().size_of_optional_header.get());
    let directories = pe.data_directories().len() as u64 * 8;
    let mut add = |start: u64, end: u64, name: &str| {
        let end = end.min(data_len);
        if start < end {
            let l = labels.intern(name);
            out.add_file(start, end, l, base);
        }
    };
    add(0, 64, "[DOS Header]");
    add(64, nt, "[DOS Stub]");
    add(nt, optional, "[PE File Header]");
    let dirs_start = (optional + optional_size).saturating_sub(directories);
    add(optional, dirs_start, "[PE Optional Header]");
    add(
        dirs_start,
        optional + optional_size,
        "[PE Data Directories]",
    );
}

/// What a source calls a part of the image it doesn't name: a section,
/// `[section <name>]`.
fn fallback(name: &str) -> String {
    if name.starts_with('[') {
        name.to_string()
    } else {
        format!("[section {name}]")
    }
}

/// bloaty's `DisassembleFindReferences` for a PE image: data that no
/// symbol labels, which functions' code refers to (string literals, jump
/// tables, constants a PDB leaves unnamed), to the first function that
/// refers to it. x64 (RIP-relative operands) and ARM64 (ADRP pairs, ADR,
/// literal loads) code; x86's references are absolute addresses, which
/// the base relocations say better (as ELF's x86 is left).
fn pe_references(
    pe: &ImageFile<'_>,
    symbols: &[Symbol],
    model: Option<&Model>,
    map: &mut DualMap,
    base: &DualMap,
) {
    use turbonop_coff::Machine;
    use turbonop_program_model::symbols::SymbolKind;
    let arch = match pe.machine() {
        Machine::AMD64 => Arch::X64,
        Machine::ARM64 => Arch::Arm64,
        _ => return,
    };
    let loaded: Vec<(u64, u64)> = pe
        .sections()
        .iter()
        .map(|s| {
            let at = u64::from(s.virtual_address.get());
            (at, at + u64::from(s.virtual_size.get()))
        })
        .collect();
    let functions: Vec<(u64, &[u8])> = symbols
        .iter()
        .filter(|s| {
            !s.folded
                && s.size.file > 0
                && matches!(
                    s.kind,
                    SymbolKind::Function | SymbolKind::PrimaryBlock | SymbolKind::SeparatedBlock
                )
        })
        .filter_map(|s| {
            let rva = u32::try_from(s.addr).ok()?;
            let size = u32::try_from(s.size.file).ok()?;
            Some((s.addr, pe.bytes_at_rva(turbonop_core::Rva(rva), size).ok()?))
        })
        .collect();
    // The objects' contributions (sorted by start: the model's are).
    let pieces: Vec<&turbonop_program_model::Piece> = model
        .map(|m| m.pieces.iter().filter(|p| p.range.len > 0).collect())
        .unwrap_or_default();
    let compiland = |at: u64| {
        let i = pieces.partition_point(|p| p.range.addr <= at);
        let p = pieces.get(i.checked_sub(1)?)?;
        (at < p.range.end()).then_some(p.compiland)
    };
    let labeled = &map.vm;
    let code = Code {
        arch,
        // (See `disasm::code_mode`.)
        position_independent: pe.optional_header().image_base().get() > u64::from(u32::MAX),
        // (Addresses are RVAs: the image starts at 0.)
        image_base: Some(0),
    };
    // What a symbol labels isn't charged (most references); nor another
    // object's data, which is that object's, not a referrer's (an identical
    // constant folded into it, say, or a table it exports).
    let refs = code.references(&functions, |r| {
        labeled.get(r.to).is_none()
            && compiland(r.to).is_none_or(|to| compiland(r.from) == Some(to))
    });
    let bounds: Vec<(u64, u64)> = pieces
        .iter()
        .map(|p| (p.range.addr, p.range.end()))
        .collect();
    charge(map, base, &refs, &loaded, &bounds);
}

/// The base's ranges as [`Part::Fallback`] names them, but for the objects'
/// pieces, which are the objects': `[.rdata of turbonop_powerpc]` (a Rust
/// object's crate), `[.data of foo.obj]` (another's file name), not the
/// section's; in memory and in the file (each disjoint, in order), for
/// [`DualMap::fill_from_entries`] (what no symbol nor reference has).
/// `named`: another label for an object's piece at an address.
fn object_overlay(
    model: &Model,
    labels: &mut Labels,
    base: &DualMap,
    named: &(dyn Fn(&str, u64) -> Option<String> + Sync),
) -> (Vec<Entry>, Vec<Entry>) {
    let mut cache: turbonop_hash::Map<(u32, u32), Label> = turbonop_hash::Map::default();
    let mut pieces: Vec<Entry> = Vec::with_capacity(model.pieces.len());
    let mut done = 0u64;
    for p in &model.pieces {
        let (Some(section), Some(compiland)) = (
            model.sections.get(p.section as usize),
            model.compilands.get(p.compiland as usize),
        ) else {
            continue;
        };
        let (start, end) = (p.range.addr.max(done), p.range.end());
        if start >= end || compiland.name.is_empty() {
            continue;
        }
        done = end;
        let label = *cache.entry((p.section, p.compiland)).or_insert_with(|| {
            let object = object_name(&compiland.name);
            let name = named(object, p.range.addr)
                .unwrap_or_else(|| format!("[{} of {object}]", section.name));
            labels.intern(&name)
        });
        pieces.push(Entry {
            start,
            end,
            label,
            other: None,
        });
    }
    let mut fallbacks = turbonop_hash::Map::default();
    let mut fallback_of = |l: Label| {
        *fallbacks.entry(l).or_insert_with(|| {
            let name = fallback(labels.name(l));
            labels.intern(&name)
        })
    };
    // In memory: the pieces where the base has the image, translated to
    // the file where it is there; the rest, the base's fallbacks.
    let (vm, placed) = overlay(&base.vm, &pieces, true, &mut fallback_of);
    // In the file: the same pieces, where they are there.
    let mut in_file: Vec<Entry> = placed
        .iter()
        .filter_map(|e| {
            let o = e.other?;
            Some(Entry {
                start: o,
                end: o.wrapping_add(e.end - e.start),
                label: e.label,
                other: Some(e.start),
            })
        })
        .collect();
    in_file.sort_by_key(|e| e.start);
    let mut reach = 0;
    in_file.retain(|e| {
        let keep = e.start >= reach;
        reach = reach.max(e.end);
        keep
    });
    let (file, _) = overlay(&base.file, &in_file, false, &mut fallback_of);
    (vm, file)
}

/// `base`'s ranges, with `pieces` (disjoint, in order) where they lie in
/// them, and `fallback` of `base`'s labels elsewhere: disjoint, in order.
/// `translate`: a piece's place in the other domain is the base's there.
/// Also the parts of the pieces placed (with their places there).
fn overlay(
    base: &RangeMap,
    pieces: &[Entry],
    translate: bool,
    fallback: &mut impl FnMut(Label) -> Label,
) -> (Vec<Entry>, Vec<Entry>) {
    let mut out = Vec::with_capacity(pieces.len() * 2 + base.len());
    let mut placed = Vec::with_capacity(pieces.len());
    let mut i = 0usize;
    for b in base.iter() {
        let other_at = |at: u64| b.other.map(|o| o.wrapping_add(at - b.start));
        let mut cur = b.start;
        let mut label = None;
        let mut gap = |out: &mut Vec<Entry>, from: u64, to: u64| {
            if from < to {
                let l = *label.get_or_insert_with(|| fallback(b.label));
                out.push(Entry {
                    start: from,
                    end: to,
                    label: l,
                    other: other_at(from),
                });
            }
        };
        while i < pieces.len() && pieces[i].end <= cur {
            i += 1;
        }
        while let Some(p) = pieces.get(i).filter(|p| p.start < b.end) {
            let start = p.start.max(cur);
            let end = p.end.min(b.end);
            gap(&mut out, cur, start);
            let other = if translate {
                other_at(start)
            } else {
                p.other.map(|o| o.wrapping_add(start - p.start))
            };
            let e = Entry {
                start,
                end,
                label: p.label,
                other,
            };
            out.push(e);
            placed.push(e);
            cur = end;
            if p.end > b.end {
                break;
            }
            i += 1;
        }
        gap(&mut out, cur, b.end);
    }
    (out, placed)
}
