//! The data sources of a PE image, whose program is a
//! [`turbonop_program_model::Model`] (from its PDB, its DWARF, or a map
//! file): its groups, compilands, and libraries are the model's pieces, and
//! its symbols the model's. The numbers are `SizeBench`'s: padding is counted
//! apart, and a function has its exception data.

use std::cell::OnceCell;

use turbonop_image::{AnyImage, Arch, ImageView};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;
use turbonop_pe_image::exception::RuntimeFunction;
use turbonop_program_model::Model;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use crate::attached::Attached;
use crate::builder::{
    self, Architecture, Extent, Format, Image, Input, Loaded, Name, Part, Piece, Place,
};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::rangemap::{Label, Labels};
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
        return match image {
            AnyImage::Bytecode(_) | AnyImage::Bitcode(_) => {
                crate::bytecode::maps(image, inputs, sources)
            }
            _ => Maps::default(),
        };
    };
    let unread = Crates::default();
    let file = PeFile {
        pe,
        arch: image.arch(),
        inputs,
        // (A mixed image's symbols, of its PDB, say which are IL.)
        is_managed: pe
            .data_directory(directory::COM_DESCRIPTOR)
            .is_some_and(|d| d.virtual_address.get() != 0 && d.size.get() != 0)
            && !inputs
                .symbols
                .unwrap_or_default()
                .iter()
                .any(|s| s.kind == SymbolKind::IlCode),
        described: OnceCell::new(),
        linkage: OnceCell::new(),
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
    /// Whether it is a .NET assembly: its symbols are IL and metadata, and
    /// its crates its namespaces.
    is_managed: bool,
    /// See [`described`].
    described: OnceCell<turbonop_hash::Map<u64, u64>>,
    /// The linker's name of each symbol that has one, by address.
    linkage: OnceCell<turbonop_hash::Map<u64, &'a str>>,
}

impl PeFile<'_, '_> {
    /// The namespace of what a managed image has at `at`.
    fn namespace(&self, at: u64) -> Option<String> {
        let model = self.inputs.model.filter(|_| self.is_managed)?;
        let i = model.pieces.partition_point(|p| p.range.addr <= at);
        let p = model.pieces.get(i.checked_sub(1)?)?;
        let p = (at < p.range.end()).then_some(p)?;
        turbonop_program_model::clr::namespace_of(model, p.compiland).map(str::to_string)
    }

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

    fn attached(&self) -> Option<Attached> {
        let sections = self.pe.sections().iter();
        let data = sections.filter(|s| self.pe.section_name(s) == b".data");
        let places = data.map(|s| {
            let start = u64::from(s.pointer_to_raw_data.get());
            start..start + u64::from(s.size_of_raw_data.get())
        });
        Attached::find(self.pe.data(), places)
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

    /// The headers' structures, then the model's symbols.
    fn symbols(&self) -> Vec<builder::Symbol<'_>> {
        let headers = header_structures(self.pe).map(|(start, end, name)| builder::Symbol {
            name: Name::Shown(name.into()),
            place: Place::File(start, end),
            address: None,
            is_function: false,
            strong: false,
        });
        // (A managed image's functions are IL: no native code to read.)
        let is_function = |s: &Symbol| {
            !self.is_managed
                && s.size.file > 0
                && matches!(
                    s.kind,
                    SymbolKind::Function | SymbolKind::PrimaryBlock | SymbolKind::SeparatedBlock
                )
        };
        let symbols = self.inputs.symbols.unwrap_or_default().iter();
        let symbols = symbols
            .filter(|s| !s.folded && s.size.vm.max(s.size.file) > 0)
            .map(|s| {
                let size = s.size.vm.max(s.size.file);
                builder::Symbol {
                    name: Name::Shown(shown_name(s).into()),
                    place: Place::Memory(s.addr, s.addr.saturating_add(size)),
                    address: Some(s.addr),
                    is_function: is_function(s),
                    strong: false,
                }
            });
        headers.into_iter().chain(symbols).collect()
    }

    /// (What its debug information says is in the model.)
    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        Vec::new()
    }

    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        stated(&self.inputs, source, labels)
    }

    /// What `source` calls the symbol of the model at `address`.
    fn name_for(
        &self,
        source: Source,
        crates: &Crates,
        shown: &str,
        address: Option<u64>,
    ) -> Option<String> {
        let at = address?;
        if source == Source::RawSymbols {
            let linkage = self.inputs.linkage?;
            let symbols = self.inputs.symbols.unwrap_or_default();
            let names = self.linkage.get_or_init(|| linkage.of(symbols));
            return names.get(&at).map(|n| (*n).to_string());
        }
        self.namespace(at)
            .filter(|_| source == Source::Crates)
            .or_else(|| {
                // (Exception data is its function's, wherever it is.)
                let functions = self.described.get_or_init(|| described(self.pe));
                let at = functions.get(&at).copied().unwrap_or(at);
                crates.label(source, shown, None, Some(at))
            })
    }

    /// The model's pieces.
    fn pieces(&self, source: Source, crates: &Crates, labels: &mut Labels) -> Vec<Piece> {
        let Some(model) = self.inputs.model else {
            return Vec::new();
        };
        // An object's piece: its crate's; or, unread, a Rust object's by its
        // name (another object's has a dot).
        let whose = |object: &str, at: u64| {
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
        // What nothing names is `[.rdata of turbonop_powerpc]` (a Rust
        // object's crate), `[.data of foo.obj]` (another's file name).
        let mut named: turbonop_hash::Map<(u32, u32), Option<Label>> =
            turbonop_hash::Map::default();
        let pieces = model.pieces.iter().filter(|p| p.range.len > 0);
        pieces
            .map(|p| {
                let rest = *named.entry((p.section, p.compiland)).or_insert_with(|| {
                    let section = model.sections.get(p.section as usize)?;
                    let compiland = model.compilands.get(p.compiland as usize)?;
                    if compiland.name.is_empty() {
                        return None;
                    }
                    let object = object_name(&compiland.name);
                    let name = whose(object, p.range.addr)
                        .unwrap_or_else(|| format!("[{} of {object}]", section.name));
                    Some(labels.intern(&name))
                });
                Piece {
                    start: p.range.addr,
                    end: p.range.end(),
                    object: p.compiland,
                    rest,
                }
            })
            .collect()
    }

    fn image_base(&self) -> Option<u64> {
        // (Addresses are RVAs: the image starts at 0.)
        Some(0)
    }

    fn is_position_independent(&self) -> bool {
        // (See `disasm::code_mode`.)
        self.pe.optional_header().image_base().get() > u64::from(u32::MAX)
    }

    fn loaded(&self) -> Vec<Loaded> {
        let sections = self.pe.sections().iter();
        sections
            .map(|s| {
                let start = u64::from(s.virtual_address.get());
                Loaded {
                    start,
                    end: start + u64::from(s.virtual_size.get()),
                    is_pointers: false,
                }
            })
            .collect()
    }

    fn bytes(&self, start: u64, end: u64) -> Option<&'d [u8]> {
        let at = u32::try_from(start).ok()?;
        // (The rest may be zero-filled.)
        let in_file = self.pe.sections().iter().find_map(|s| {
            let into = at.checked_sub(s.virtual_address.get())?;
            let size = s.size_of_raw_data.get().min(s.virtual_size.get());
            size.checked_sub(into).filter(|&left| left > 0)
        })?;
        let size = u32::try_from(end.checked_sub(start)?).ok()?.min(in_file);
        self.pe.bytes_at_rva(turbonop_core::Rva(at), size).ok()
    }
}

/// What `inputs` say outright of each part of memory for `source`: `None`,
/// if it is a source that symbols answer.
pub(crate) fn stated(
    inputs: &Inputs<'_>,
    source: Source,
    labels: &mut Labels,
) -> Option<Vec<(Place, Label)>> {
    let mut out = Vec::new();
    let model = inputs.model;
    match source {
        Source::SourceFiles | Source::Inlines => {
            let lines = inputs.lines?;
            // (Spans may overlap: the first to cover a byte has it.)
            let mut end = 0u64;
            let mut ids: turbonop_hash::Map<(u32, u32), Label> = turbonop_hash::Map::default();
            let mut label = |file: u32, line: u32| {
                let name = lines.files.get(file as usize)?;
                // (All of a file's lines are one, for the source files.)
                let with_line = source == Source::Inlines;
                let key = (file, if with_line { line } else { 0 });
                Some(*ids.entry(key).or_insert_with(|| {
                    if with_line {
                        labels.intern(&format!("{name}:{line}"))
                    } else {
                        labels.intern(name)
                    }
                }))
            };
            for s in &lines.spans {
                let start = s.addr.max(end);
                let stop = s.addr.saturating_add(s.size);
                if stop > start {
                    if let Some(l) = label(s.file, s.line) {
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

/// Whose each function's exception data is: the function each unwind entry,
/// and the information it leads to, is about.
fn described(pe: &ImageFile<'_>) -> turbonop_hash::Map<u64, u64> {
    let mut functions = turbonop_hash::Map::default();
    for e in pe.runtime_functions() {
        let function = u64::from(e.function.begin().0);
        functions.entry(u64::from(e.rva.0)).or_insert(function);
        if let RuntimeFunction::X64 { unwind, .. } = e.function {
            functions.entry(u64::from(unwind.0)).or_insert(function);
        }
    }
    functions
}

/// A symbol's name, without what it is to the function that it is named for
/// (`[pdata] f`, `[unwind] f`, its C++ exception tables): the function has
/// its exception data, as ELF's have their unwind entries. The sections
/// source still tells them apart.
pub(crate) fn shown_name(s: &Symbol) -> &str {
    s.kind
        .prefix()
        .and_then(|p| s.name.strip_prefix(p))
        .and_then(|n| n.strip_prefix(' '))
        .unwrap_or(&s.name)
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

/// The headers' structures: where each is in the file, and its name.
fn header_structures(pe: &ImageFile<'_>) -> [(u64, u64, &'static str); 5] {
    let nt = pe.file_header_offset().saturating_sub(4);
    let optional = pe.file_header_offset() + 20;
    let end = optional + u64::from(pe.file_header().size_of_optional_header.get());
    let directories = end.saturating_sub(pe.data_directories().len() as u64 * 8);
    [
        (0, 64, "[DOS Header]"),
        (64, nt, "[DOS Stub]"),
        (nt, optional, "[PE File Header]"),
        (optional, directories, "[PE Optional Header]"),
        (directories, end, "[PE Data Directories]"),
    ]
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
