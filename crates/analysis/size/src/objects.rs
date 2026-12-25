//! bloaty-style data sources for COFF objects (`.obj`, `/bigobj`
//! included), import objects, and archives of them (`.lib`).
//!
//! Objects have no address space, so the sections the linker would load
//! (all but debug information, linker directives, and removed sections)
//! are given synthetic addresses, laid out one after another at their
//! alignments, member after member: memory sizes are what the object adds
//! to an image before the linker merges or discards anything.
//!
//! The `sections` source (and the base map) labels each section by the image
//! section it becomes (`.text`), and the `groups` source by its full name
//! (`.text$mn`, the COFF group). The `symbols` source
//! charges each section to the symbol it defines: a COMDAT's whole section
//! (its relocations, and its associative sections such as `.pdata` and
//! `.xdata`, too) to its COMDAT symbol, and other sections' bytes to the
//! symbol at or before them.
//!
//! A `/GL` object holds its functions' intermediate language, not code, so
//! it has file sizes only: the `sections` source labels each IL section by name, and
//! the `symbols` source charges each function's IL, locals, and record, and
//! each variable's record and initializer, to it.
//!
//! A library's members may be LLVM bitcode, in any format's library: see
//! [`BitcodeMember`].

use std::rc::Rc;

use turbonop_archive::{Archive, MemberKind};
use turbonop_coff::raw::SectionHeader;
use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{CoffSymbol, ComdatSelection, Machine};
use turbonop_coff_object::ObjectFile;
use turbonop_coff_object::import_object::ImportObject;
use turbonop_coff_object::ltcg::{LtcgObject, stream_name};
use turbonop_core::Result;
use turbonop_image::Arch;

use crate::bitcode_member::BitcodeMember;
use crate::builder::{
    self, Architecture, At, Entry, Extent, Format, Image, Input, Name, Part, Place, Symbol,
};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::rangemap::{Label, Labels};
use crate::sources::{Maps, Source};

pub const COFF_HEADER: &str = "[COFF Header]";
pub const COFF_SECTION_HEADERS: &str = "[COFF Section Headers]";
pub const COFF_RELOCATIONS: &str = "[COFF Relocations]";
pub const COFF_LINE_NUMBERS: &str = "[COFF Line Numbers]";
pub const COFF_SYMBOLS: &str = "[COFF Symbol Table]";
pub const COFF_STRINGS: &str = "[COFF String Table]";
pub const IMPORT_OBJECT: &str = "[Import Object]";
pub const AR_HEADERS: &str = "[AR Headers]";
pub const AR_SYMBOLS: &str = "[AR Symbol Table]";
pub const AR_LONG_NAMES: &str = "[AR Long Names]";
pub const UNPARSED_MEMBER: &str = "[Unparsed Member]";
pub const LTCG_HEADER: &str = "[LTCG Header]";
/// The IL of functions with no record: ones nothing refers to (inline or
/// `static`), whose IL the compiler keeps.
pub const LTCG_UNREFERENCED: &str = "[IL of functions nothing refers to]";

/// Whether `data` is a COFF object (a `/GL` one included), an import
/// object, or an archive.
#[must_use]
pub fn is_input(data: &[u8]) -> bool {
    // (A COFF object's header has no magic: an ELF, Mach-O, or WebAssembly
    // file's start can read as one, and isn't.)
    let other = crate::elf::is_elf_input(data)
        || crate::macho::is_macho_input(data)
        || crate::wasm::is_wasm_input(data);
    turbonop_archive::Archive::is_archive(data)
        || turbonop_coff_object::import_object::ImportObject::is_import_object(data)
        || turbonop_coff_object::ltcg::LtcgObject::is_ltcg(data)
        || (!other
            && !data.starts_with(b"MZ")
            && turbonop_coff_object::ObjectFile::detect(data).is_some())
}

/// The image section an object section becomes: its name before `$`
/// (debug information and a `/GL` object's IL, which become no image
/// section, keep their names).
pub fn image_section_name(name: &str) -> &str {
    if name.starts_with(".debug$") || name.starts_with(".cil$") {
        return name;
    }
    name.split_once('$').map_or(name, |(s, _)| s)
}

/// Whether the linker loads an object section into the image.
fn loaded(characteristics: u32, name: &[u8]) -> bool {
    characteristics & (scn::LNK_REMOVE | scn::LNK_INFO | scn::MEM_DISCARDABLE) == 0
        && !name.starts_with(b".debug$")
}

/// One object's place in the input: where its data starts, its member
/// name (the input's name outside a library), and its contents.
struct CoffFile<'d> {
    data: &'d [u8],
    offset: u64,
    name: String,
    in_library: bool,
    pe: Option<ObjectFile<'d>>,
    import: Option<ImportObject<'d>>,
    /// A `/GL` object (its IL).
    ltcg: Option<LtcgObject<'d>>,
    /// Each section's synthetic address, if loaded.
    addresses: Vec<Option<u64>>,
    /// All of them (start, end).
    memory: (u64, u64),
}

/// A labeled byte range of one object section: offsets in the section, and
/// what has it.
#[derive(Clone, Debug)]
struct Piece {
    start: u64,
    end: u64,
    name: Rc<str>,
}

/// Each section's synthetic address, if loaded.
fn layout(pe: &ObjectFile<'_>, vm_next: &mut u64) -> Vec<Option<u64>> {
    pe.sections()
        .iter()
        .map(|s| {
            let flags = s.characteristics.get();
            if !loaded(flags, pe.section_name(s)) {
                return None;
            }
            let align = u64::from(scn::alignment(flags).unwrap_or(16));
            let addr = vm_next.next_multiple_of(align);
            *vm_next = addr + u64::from(s.size_of_raw_data.get());
            Some(addr)
        })
        .collect()
}

impl CoffFile<'_> {
    /// Every byte of it: its structures as `[COFF Header]` and the like, and
    /// its sections by name (in full: `.text$mn`).
    fn parts(&self, add: &mut dyn FnMut(&str, Extent)) {
        if let Some(pe) = &self.pe {
            self.object(pe, add);
        } else if let Some(l) = &self.ltcg {
            self.ltcg(l, add);
        } else {
            let name = if self.import.is_some() {
                IMPORT_OBJECT
            } else {
                UNPARSED_MEMBER
            };
            add(name, self.bytes(0, self.data.len() as u64));
        }
    }

    /// `len` bytes at `start` of its file.
    fn bytes(&self, start: u64, len: u64) -> Extent {
        let at = self.offset.saturating_add(start);
        (None, (at, at.saturating_add(len)))
    }

    fn object(&self, pe: &ObjectFile<'_>, add: &mut dyn FnMut(&str, Extent)) {
        let header = if pe.is_bigobj() { 56 } else { 20 };
        let header = header + u64::from(pe.file_header().size_of_optional_header.get());
        add(COFF_HEADER, self.bytes(0, header));
        let headers = 40 * pe.sections().len() as u64;
        add(COFF_SECTION_HEADERS, self.bytes(header, headers));
        for (s, address) in pe.sections().iter().zip(&self.addresses) {
            let raw = u64::from(s.size_of_raw_data.get());
            let at = u64::from(s.pointer_to_raw_data.get());
            let (_, bytes) = self.bytes(at, contents_len(pe, s));
            let name = String::from_utf8_lossy(pe.section_name(s));
            add(&name, (address.map(|a| (a, raw)), bytes));
            add(
                COFF_RELOCATIONS,
                self.bytes(
                    s.pointer_to_relocations.get().into(),
                    relocation_bytes(pe, s),
                ),
            );
            add(
                COFF_LINE_NUMBERS,
                self.bytes(
                    s.pointer_to_linenumbers.get().into(),
                    6 * u64::from(s.number_of_linenumbers.get()),
                ),
            );
        }
        if let Ok(Some(symbols)) = pe.symbols() {
            let at = u64::from(pe.file_header().pointer_to_symbol_table.get());
            let size = (symbols.len() * symbols.record_size()) as u64;
            add(COFF_SYMBOLS, self.bytes(at, size));
            let strings = symbols.strings().size() as u64;
            add(COFF_STRINGS, self.bytes(at + size, strings));
        }
    }

    /// A `/GL` object's: its header, the IL object's headers and symbol
    /// table, and each IL section by name. (IL has no memory size: what code
    /// it becomes is the back end's to say.)
    fn ltcg(&self, l: &LtcgObject<'_>, add: &mut dyn FnMut(&str, Extent)) {
        let header = turbonop_coff_object::ltcg::HEADER_SIZE as u64;
        add(LTCG_HEADER, self.bytes(0, header));
        add(COFF_HEADER, self.bytes(header, 20));
        let headers = (l.headers_end as u64).saturating_sub(header + 20);
        add(COFF_SECTION_HEADERS, self.bytes(header + 20, headers));
        for st in l.streams() {
            let name = String::from_utf8_lossy(st.name);
            add(&name, self.bytes(st.offset, st.data.len() as u64));
        }
        let (at, len) = l.symbol_table;
        if len > 0 {
            add(COFF_SYMBOLS, self.bytes(at, len));
        }
    }
}

/// How many bytes of a section are in its object's file.
fn contents_len(pe: &ObjectFile<'_>, s: &SectionHeader) -> u64 {
    match u64::from(s.pointer_to_raw_data.get()) {
        0 => 0,
        at => u64::from(s.size_of_raw_data.get()).min((pe.data().len() as u64).saturating_sub(at)),
    }
}

/// What a `/GL` object names: each function's IL (its `.cil$ex` unit and its
/// `.cil$sy` stream), each variable's initializer (`.cil$in`), and each
/// symbol's record (`.cil$gl`), charged to the symbol; the IL of functions
/// with no record to [`LTCG_UNREFERENCED`].
fn ltcg_symbols<'d>(l: &LtcgObject<'_>, out: &mut Vec<Symbol<'d>>) {
    let Ok(g) = l.globals() else { return };
    let mut demangler = turbonop_demangle::msvc::Demangler::default();
    let name_of: Vec<Rc<str>> = g
        .symbols
        .iter()
        .map(|s| display(&mut demangler, s.name).into())
        .collect();
    let mut add = |section: &[u8], start: u64, end: u64, name: &Rc<str>| {
        if let Some(at) = l.stream_offset(section)
            && start < end
        {
            out.push(symbol(name, Place::File(at + start, at + end)));
        }
    };
    for (s, name) in g.symbols.iter().zip(&name_of) {
        add(stream_name::GLOBALS, s.offset as u64, s.end as u64, name);
    }
    let units = l.il_units();
    let locals = l.locals().ok();
    let agrees = locals.as_ref().is_some_and(|x| units.agrees_with(x));
    let unreferenced = Rc::from(LTCG_UNREFERENCED);
    if agrees && let Some(locals) = &locals {
        let mut owner = vec![&unreferenced; units.len()];
        for (s, label) in g.symbols.iter().zip(&name_of) {
            if let Some(il) = s.il
                && let Some(k) = units.index_of(il.il_offset)
            {
                owner[k] = label;
            }
        }
        for (k, label) in owner.iter().enumerate() {
            if let Some((a, e)) = units.range(k) {
                add(stream_name::IL, a.into(), e.into(), label);
            }
            if let Some(f) = locals.functions.get(k) {
                add(stream_name::LOCALS, f.offset as u64, f.end as u64, label);
            }
        }
    } else {
        // (Units not found: each function's IL from its offset to the
        // next one's.)
        let len = l.stream(stream_name::IL).map_or(0, <[u8]>::len);
        for ((s, size), label) in g.symbols.iter().zip(g.il_sizes(len)).zip(&name_of) {
            if let (Some(il), Some(size)) = (s.il, size) {
                let a = u64::from(il.il_offset);
                add(stream_name::IL, a, a + u64::from(size), label);
            }
        }
    }
    if let Ok(init) = l.initializers() {
        let mut by_id: Vec<(u32, &Rc<str>)> =
            g.symbols.iter().map(|s| s.id).zip(&name_of).collect();
        by_id.sort_unstable_by_key(|e| e.0);
        for i in &init.list {
            if let Ok(k) = by_id.binary_search_by_key(&i.id, |e| e.0) {
                add(
                    stream_name::INITIALIZERS,
                    i.offset as u64,
                    i.end as u64,
                    by_id[k].1,
                );
            }
        }
    }
}

/// Something `name` has at `place`.
fn symbol<'d>(name: &str, place: Place) -> Symbol<'d> {
    Symbol {
        name: Name::Shown(name.to_string().into()),
        place,
        address: None,
        is_function: false,
        strong: false,
    }
}

/// The bytes of a section's relocation table (with the count entry of an
/// overflowed one).
fn relocation_bytes(pe: &ObjectFile<'_>, s: &SectionHeader) -> u64 {
    if s.pointer_to_relocations.get() == 0 {
        return 0;
    }
    let n = pe.relocations(s).len() as u64;
    let overflow = s.characteristics.get() & scn::LNK_NRELOC_OVFL != 0
        && s.number_of_relocations.get() == 0xFFFF;
    10 * (n + u64::from(overflow))
}

/// A symbol's name as reports show it: undecorated, if decorated.
fn display(demangler: &mut turbonop_demangle::msvc::Demangler, name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name);
    if name.starts_with('?') {
        demangler
            .demangle(&name, turbonop_demangle::msvc::flags::NO_PTR64)
            .unwrap_or_else(|| name.into_owned())
    } else {
        turbonop_demangle::swift::demangle(&name).unwrap_or_else(|| name.into_owned())
    }
}

/// Whether a symbol names a place worth charging bytes to (not a label,
/// a section's own symbol, or a file name).
fn charges(symbols: &turbonop_coff::SymbolTable<'_>, s: &CoffSymbol<'_>) -> bool {
    use turbonop_coff::StorageClass;
    if s.section <= 0 || s.section_definition().is_some() {
        return false;
    }
    if !matches!(
        s.storage_class,
        StorageClass::EXTERNAL | StorageClass::STATIC
    ) {
        return false;
    }
    let name = symbols.name(s).unwrap_or(b"");
    !(name.is_empty()
        || name.starts_with(b"$LN")
        || name.starts_with(b".")
        || name.starts_with(b"$M"))
}

/// The symbols source's pieces of each section of an object (by index).
fn symbol_pieces(pe: &ObjectFile<'_>) -> Vec<Vec<Piece>> {
    let sections = pe.sections();
    let mut out = vec![Vec::new(); sections.len()];
    let Ok(Some(symbols)) = pe.symbols() else {
        return out;
    };
    let mut demangler = turbonop_demangle::msvc::Demangler::default();
    let comdats = symbols.comdat_symbols(sections.len());
    // Section definitions, for COMDAT selection and associations.
    let mut defs = vec![None; sections.len() + 1];
    // Symbols at offsets in non-COMDAT sections.
    let mut at: Vec<Vec<(u32, String)>> = vec![Vec::new(); sections.len()];
    for s in symbols.iter() {
        let Ok(n) = usize::try_from(s.section) else {
            continue;
        };
        if n == 0 || n > sections.len() {
            continue;
        }
        if let Some(d) = s.section_definition() {
            defs[n].get_or_insert(d);
        } else if charges(&symbols, &s) {
            at[n - 1].push((
                s.value,
                display(&mut demangler, symbols.name(&s).unwrap_or(b"")),
            ));
        }
    }
    // A COMDAT's name, following associations to their parents.
    let comdat_name =
        |n: usize, demangler: &mut turbonop_demangle::msvc::Demangler| -> Option<Rc<str>> {
            let mut n = n;
            for _ in 0..8 {
                let comdat =
                    sections.get(n.checked_sub(1)?)?.characteristics.get() & scn::LNK_COMDAT != 0;
                if !comdat {
                    return None;
                }
                match defs.get(n).copied().flatten() {
                    Some(d) if d.selection == ComdatSelection::ASSOCIATIVE => {
                        n = usize::try_from(d.number).ok()?;
                    }
                    _ => {
                        let s = comdats.get(n).copied().flatten()?;
                        return Some(display(demangler, symbols.name(&s)?).into());
                    }
                }
            }
            None
        };
    for (i, s) in sections.iter().enumerate() {
        let size = u64::from(s.size_of_raw_data.get());
        if let Some(name) = comdat_name(i + 1, &mut demangler) {
            out[i].push(Piece {
                start: 0,
                end: size,
                name,
            });
            continue;
        }
        let list = &mut at[i];
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        list.dedup_by_key(|e| e.0);
        for (k, (value, name)) in list.iter().enumerate() {
            let start = u64::from(*value).min(size);
            let end = list.get(k + 1).map_or(size, |n| u64::from(n.0).min(size));
            if start < end {
                let name = name.as_str().into();
                out[i].push(Piece { start, end, name });
            }
        }
    }
    out
}

impl<'d> Image<'d> for CoffFile<'d> {
    fn data(&self) -> &'d [u8] {
        self.data
    }

    fn arch(&self) -> Arch {
        self.machine().map_or(Arch::Unknown, Machine::arch)
    }

    fn is_wide(&self) -> bool {
        false
    }

    fn is_relocated(&self) -> bool {
        false
    }

    fn symbols(&self) -> Vec<Symbol<'d>> {
        let mut out = Vec::new();
        if let Some(i) = &self.import {
            let name = format!(
                "[import] {} ({})",
                String::from_utf8_lossy(i.symbol),
                String::from_utf8_lossy(i.dll)
            );
            out.push(symbol(&name, Place::File(0, self.data.len() as u64)));
        } else if let Some(l) = &self.ltcg {
            ltcg_symbols(l, &mut out);
        } else if let Some(pe) = &self.pe {
            let pieces = symbol_pieces(pe);
            for ((s, pieces), address) in pe.sections().iter().zip(&pieces).zip(&self.addresses) {
                let at = u64::from(s.pointer_to_raw_data.get());
                for p in pieces {
                    let place = match (at, address) {
                        (0, Some(a)) => Place::Memory(a + p.start, a + p.end),
                        (0, None) => continue,
                        _ => Place::File(at + p.start, at + p.end),
                    };
                    out.push(symbol(&p.name, place));
                }
            }
        }
        out
    }

    /// The crates are as the symbols' names say.
    fn name_for(
        &self,
        source: Source,
        crates: &Crates,
        shown: &str,
        _: Option<u64>,
    ) -> Option<String> {
        if !source.is_crates() {
            return None;
        }
        let mut name = String::new();
        let rust = turbonop_demangle::rust::demangle_into(shown, &mut name);
        let name = if rust { &name } else { shown };
        crates.label(source, name, rust.then_some(shown), None)
    }

    /// Relocations, of what they patch.
    fn entries(&self, add: &mut dyn FnMut(Entry)) {
        let Some(pe) = &self.pe else { return };
        for s in pe.sections() {
            let relocations = pe.relocations(s);
            // (An overflowed table's first entry is its count.)
            let counted = relocations.len() as u64 * 10 < relocation_bytes(pe, s);
            let table = u64::from(s.pointer_to_relocations.get()) + if counted { 10 } else { 0 };
            for (k, r) in relocations.iter().enumerate() {
                let within = u64::from(r.virtual_address.get());
                if within < contents_len(pe, s) {
                    let of = At::File(u64::from(s.pointer_to_raw_data.get()) + within);
                    add(Entry::new(of, table + 10 * k as u64, 10));
                }
            }
        }
    }

    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        Vec::new()
    }

    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        match source {
            // The object itself.
            Source::CompileUnits => {
                let l = labels.intern(&self.name);
                let (start, end) = self.memory;
                Some(vec![
                    (Place::File(0, self.data.len() as u64), l),
                    (Place::Memory(start, end), l),
                ])
            }
            Source::Groups => {
                let mut out = Vec::new();
                self.parts(&mut |name, (memory, (start, end))| {
                    let l = labels.intern(name);
                    out.push((Place::File(start - self.offset, end - self.offset), l));
                    if let Some((at, size)) = memory {
                        out.push((Place::Memory(at, at.saturating_add(size)), l));
                    }
                });
                Some(out)
            }
            _ => None,
        }
    }
}

impl CoffFile<'_> {
    fn machine(&self) -> Option<Machine> {
        let ltcg = || self.ltcg.as_ref().map(|l| l.machine);
        self.pe.as_ref().map(ObjectFile::machine).or_else(ltcg)
    }
}

/// An object, an import object, or an archive of them.
struct CoffInput<'d> {
    files: Vec<CoffFile<'d>>,
    /// The bitcode among a library's members.
    bitcode: Vec<BitcodeMember<'d>>,
    /// The archive's own structures: (offset, size, name).
    archive: Vec<(u64, u64, &'static str)>,
    library: String,
}

impl<'d> Format<'d> for CoffInput<'d> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        self.bitcode.iter().for_each(|b| b.parts(part, add));
        let mut each = |name: &dyn Fn(&str) -> String| {
            for f in &self.files {
                f.parts(&mut |part, extent| {
                    // (Structures have their own names.)
                    if part.starts_with('[') {
                        add(part, extent);
                    } else {
                        add(&name(part), extent);
                    }
                });
            }
        };
        match part {
            Part::Archive => {
                for &(at, size, name) in &self.archive {
                    add(name, (None, (at, at.saturating_add(size))));
                }
            }
            Part::Segments | Part::Sections => each(&|name| image_section_name(name).to_string()),
            Part::Fallback => each(&|name| format!("[section {name}]")),
            Part::Unsegmented | Part::Headers => {}
        }
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        self.files
            .iter()
            .map(|f| Input {
                image: f,
                offset: f.offset,
                moved: 0,
                memory: f.memory,
                member: f.in_library.then(|| f.name.clone()),
            })
            .chain(self.bitcode.iter().map(BitcodeMember::input))
            .collect()
    }

    fn architectures(&self) -> Vec<Architecture> {
        let machine = self.files.iter().find_map(CoffFile::machine);
        // (A library of bitcode alone: its headers are of that too.)
        let none = match (self.files.is_empty(), self.bitcode.is_empty()) {
            (true, false) => Arch::LlvmIr.name(),
            _ => "unknown",
        };
        let native = Architecture {
            name: machine.map_or(none, Machine::short_name).to_string(),
            bytes: (0, u64::MAX),
            memory: vec![(0, u64::MAX)],
        };
        let bitcode = self.bitcode.iter().map(BitcodeMember::architecture);
        bitcode.chain([native]).collect()
    }

    fn library(&self) -> Option<&str> {
        Some(&self.library)
    }

    fn absorbs_padding(&self) -> bool {
        false
    }
}

/// Builds the maps of an object, an import object, or an archive of them.
pub fn maps(data: &[u8], file_name: &str, sources: &[Source]) -> Result<Maps> {
    let mut input = CoffInput {
        files: Vec::new(),
        bitcode: Vec::new(),
        archive: Vec::new(),
        library: String::from("[no library]"),
    };
    let mut next = 0x1000;
    if Archive::is_archive(data) {
        let ar = Archive::parse(data)?;
        input.library = file_name.to_string();
        let archive = &mut input.archive;
        archive.push((0, 8, AR_HEADERS));
        for m in ar.members() {
            let size = m.data.len() as u64;
            let end = m.data_offset + size;
            archive.push((m.header_offset, m.data_offset - m.header_offset, AR_HEADERS));
            archive.push((end, m.end().saturating_sub(end), AR_HEADERS));
            match m.kind {
                MemberKind::SymbolTable | MemberKind::EcSymbolTable | MemberKind::XfgHashMap => {
                    archive.push((m.data_offset, size, AR_SYMBOLS));
                }
                MemberKind::LongNames => archive.push((m.data_offset, size, AR_LONG_NAMES)),
                MemberKind::File => {
                    if let Some(b) = BitcodeMember::new(m.data, m.data_offset, &m.name) {
                        input.bitcode.push(b);
                        continue;
                    }
                    let name = String::from_utf8_lossy(&m.name).into_owned();
                    let file = coff_file(m.data, m.data_offset, name, true, &mut next);
                    input.files.push(file);
                }
            }
        }
    } else {
        let file = coff_file(data, 0, file_name.to_string(), false, &mut next);
        input.files.push(file);
    }
    let len = data.len() as u64;
    let crates = Crates::default();
    Ok(builder::maps(&input, len, file_name, sources, &crates))
}

fn coff_file<'d>(
    data: &'d [u8],
    offset: u64,
    name: String,
    in_library: bool,
    next: &mut u64,
) -> CoffFile<'d> {
    let import = ImportObject::is_import_object(data)
        .then(|| ImportObject::parse(data).ok())
        .flatten();
    let ltcg = LtcgObject::parse(data).ok();
    let pe = if import.is_some() || ltcg.is_some() {
        None
    } else {
        ObjectFile::parse(data).ok()
    };
    let start = *next;
    let addresses = pe.as_ref().map(|pe| layout(pe, next)).unwrap_or_default();
    CoffFile {
        data,
        offset,
        name,
        in_library,
        pe,
        import,
        ltcg,
        addresses,
        memory: (start, *next),
    }
}

#[cfg(test)]
#[path = "objects_tests.rs"]
mod tests;
