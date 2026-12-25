//! What only PE images have: their headers' fields, their data directories,
//! resources, debug directory, COFF groups, and Rich header; and what every
//! format has, as theirs has it.

use turbonop_pe_image::exception::{RuntimeFunction, arm_xdata_extent};
use turbonop_pe_image::imports::ImportName;
use turbonop_pe_image::{CodeView, ImageFile, debug_type};

use turbonop_image::initializers::relocated_words;

use crate::layout::hex;
use crate::side::Side;
use crate::tables::{Compare, Imports, Initializers, Relocation, Row, Tables, Tls, Unwind, Value};
use crate::{Options, Part, linkage, load_config};

/// The PE file `s` is.
pub(crate) fn file<'s, 'd>(s: &'s Side<'_, 'd>) -> &'s ImageFile<'d> {
    s.image
        .pe()
        .expect("the tables of a PE image are asked for of one")
}

/// Data directory `i`: (RVA, size).
fn directory(s: &Side<'_, '_>, i: usize) -> (u32, u32) {
    file(s)
        .data_directory(i)
        .map_or((0, 0), |d| (d.virtual_address.get(), d.size.get()))
}

/// Where the parts of its headers are in the file.
struct Headers {
    /// The file header (after the signature).
    file: u64,
    optional: u64,
    directories: u64,
    sections: u64,
    is64: bool,
}

impl Headers {
    fn of(s: &Side<'_, '_>) -> Headers {
        let pe = file(s);
        let at = pe.file_header_offset();
        let is64 = pe.optional_header().is_64();
        let directories = at + 20 + if is64 { 112 } else { 96 };
        Headers {
            file: at,
            optional: at + 20,
            directories,
            sections: directories + 8 * 16,
            is64,
        }
    }
}

/// The value at `at` in the file, `width` bytes wide (0 past its end).
fn number(s: &Side<'_, '_>, at: u64, width: u8) -> u64 {
    let bytes = || {
        let start = usize::try_from(at).ok()?;
        s.data.get(start..start.checked_add(usize::from(width))?)
    };
    bytes().map_or(0, |b| s.word(b))
}

/// A PE image's tables.
pub(crate) struct PeFile;

impl Tables for PeFile {
    fn parts(&self) -> &'static [(&'static str, Compare)] {
        &[
            ("bytes", crate::layout::bytes),
            ("headers", crate::layout::headers),
            ("sections", crate::layout::sections),
            ("directories", directories),
            ("libraries", linkage::libraries),
            ("imports", linkage::imports),
            ("exports", linkage::exports),
            ("relocations", linkage::relocations),
            ("exceptions", crate::runtime::exceptions),
            ("loadconfig", load_config::compare),
            ("initializers", crate::runtime::initializers),
            ("tls", crate::runtime::tls),
            ("resources", resources),
            ("debug", debug),
            ("coffgroups", coff_groups),
            ("rich", rich),
            ("functions", crate::contents::functions),
            ("data", crate::contents::data),
        ]
    }

    fn class(&self, s: &Side<'_, '_>) -> Option<(&'static str, &'static str)> {
        let is64 = file(s).optional_header().is_64();
        Some(("optional header", if is64 { "PE32+" } else { "PE32" }))
    }

    fn headers(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let h = Headers::of(s);
        let field = |name: &'static str, at: u64, width: u8| {
            let mut v = Value::number(name, number(s, at, width), at, u64::from(width));
            v.layout = LAYOUT_FIELDS.contains(&name);
            if name == "AddressOfEntryPoint" {
                v.place = Some(s.describe(number(s, at, width)));
            }
            v
        };
        let mut out = vec![Row {
            holds: None,
            name: "file header".into(),
            values: FILE_HEADER
                .iter()
                .map(|&(name, at, width)| field(name, h.file + at, width))
                .collect(),
        }];
        out.push(Row {
            holds: None,
            name: "optional header".into(),
            values: OPTIONAL
                .iter()
                .map(|&(name, at, at64, width, width64)| {
                    if h.is64 {
                        (name, at64, width64)
                    } else {
                        (name, at, width)
                    }
                })
                .filter(|&(_, _, width)| width > 0)
                .map(|(name, at, width)| field(name, h.optional + at, width))
                .collect(),
        });
        // (Compared as the data directories.)
        for (i, name) in DIRECTORIES.iter().enumerate() {
            let at = h.directories + 8 * i as u64;
            out.push(Row {
                holds: None,
                name: format!("data directory {name}"),
                values: vec![
                    field("RVA", at, 4).aside(),
                    field("Size", at + 4, 4).aside(),
                ],
            });
        }
        out
    }

    fn sections(&self, s: &Side<'_, '_>) -> Vec<Row> {
        let at = Headers::of(s).sections;
        s.sections
            .iter()
            .enumerate()
            .map(|(i, x)| Row {
                holds: None,
                name: x.name.clone(),
                values: SECTION_FIELDS
                    .iter()
                    .map(|&(name, field, width)| {
                        let at = at + 40 * i as u64 + field;
                        let v = Value::number(name, number(s, at, width), at, u64::from(width));
                        // (What the two are paired by.)
                        if name == "Name" { v.aside() } else { v }
                    })
                    .collect(),
            })
            .collect()
    }

    fn elsewhere(&self, s: &Side<'_, '_>, offset: u64) -> String {
        let h = Headers::of(s);
        let end = h.sections + 40 * s.sections.len() as u64;
        if offset < 0x40 {
            "DOS header"
        } else if offset < h.file.saturating_sub(4) {
            "DOS stub / Rich header"
        } else if offset < h.file {
            "PE signature"
        } else if (h.optional..h.directories).contains(&offset) {
            "optional header"
        } else if offset < end.max(0x400) {
            "headers' padding"
        } else {
            "outside every section (padding or overlay)"
        }
        .into()
    }

    fn within(&self, s: &Side<'_, '_>, address: u64) -> String {
        /// (The certificates' address is where they are in the file.)
        const CERTIFICATES: usize = 4;
        let mut what = String::new();
        for (i, name) in DIRECTORIES.iter().enumerate() {
            let (start, size) = directory(s, i);
            if i != CERTIFICATES
                && address
                    .checked_sub(start.into())
                    .is_some_and(|into| into < size.into())
            {
                what.push_str(&format!(" (in the {name} directory)"));
            }
        }
        what
    }

    fn imports(&self, s: &Side<'_, '_>) -> Vec<Imports> {
        let name = |import: ImportName<'_>| match import {
            ImportName::Name { hint, name } => format!("{} (hint {hint})", linkage::text(name)),
            ImportName::Ordinal(n) => format!("#{n}"),
        };
        let pe = file(s);
        let mut out: Vec<Imports> = pe
            .imports()
            .map(|d| {
                let of = d.descriptor;
                Imports {
                    library: Some(linkage::text(d.name)),
                    delayed: false,
                    names: d.thunks().map(|t| name(t.import)).collect(),
                    stamp: Some(format!(
                        "{:#x}/{:#x}",
                        of.time_date_stamp.get(),
                        of.forwarder_chain.get()
                    )),
                    tables: Some([
                        of.import_name_table.get().into(),
                        of.import_address_table.get().into(),
                    ]),
                }
            })
            .collect();
        out.extend(pe.delay_imports().map(|d| Imports {
            library: Some(linkage::text(d.name)),
            delayed: true,
            names: d.thunks().map(|t| name(t.import)).collect(),
            stamp: None,
            tables: None,
        }));
        out
    }

    fn export_table(&self, s: &Side<'_, '_>) -> Option<(String, u32)> {
        let e = file(s).exports()?;
        let name = e.dll_name().map(linkage::text).unwrap_or_default();
        Some((name, e.ordinal_base()))
    }

    fn relocations(&self, s: &Side<'_, '_>) -> Vec<Relocation> {
        file(s)
            .base_relocations()
            .filter(|r| r.kind != 0)
            .map(|r| (r.rva.0.into(), format!("type {}", r.kind)))
            .collect()
    }

    fn relocation_pages(&self, s: &Side<'_, '_>) -> Option<usize> {
        Some(file(s).base_relocation_blocks().count())
    }

    fn unwind(&self, s: &Side<'_, '_>) -> Vec<Unwind> {
        let pe = file(s);
        let arm32 = s.arch() == turbonop_core::Arch::Arm;
        // The record's bytes, and the handler that follows them: an RVA,
        // which says where it is, not what.
        let record = |bytes: &[u8], used: usize, handler: Option<u64>| {
            let mut rules = bytes.get(..used).unwrap_or(bytes).to_vec();
            let mut text = hex(bytes);
            if let Some(h) = handler {
                let name = s.describe(h);
                text.push_str(&format!(" (handler {name})"));
                rules.extend_from_slice(name.as_bytes());
            }
            (rules, text)
        };
        pe.runtime_functions()
            .map(|e| match e.function {
                RuntimeFunction::X64 { begin, end, unwind } => {
                    let (rules, text) =
                        pe.x64_unwind_info(unwind)
                            .map_or_else(Default::default, |u| {
                                let bytes = s.bytes(unwind.0.into(), u.size().into());
                                let handler = u.handler().map(|h| u64::from(h.0));
                                let (mut rules, text) = record(&bytes, 4 + u.codes.len(), handler);
                                rules.push(u8::from(u.chained().is_some()));
                                (rules, text)
                            });
                    Unwind {
                        function: begin.0.into(),
                        length: end.0.saturating_sub(begin.0).into(),
                        rules,
                        text,
                    }
                }
                RuntimeFunction::Arm { begin, unwind } => {
                    // (Packed in the entry, or the RVA of a record.)
                    let (rules, text) = if unwind & 3 != 0 {
                        record(&unwind.to_le_bytes(), 4, None)
                    } else {
                        match arm_xdata_extent(pe, turbonop_core::Rva(unwind), arm32) {
                            Some((size, handler)) => {
                                let bytes = s.bytes(unwind.into(), size.into());
                                let used = bytes.len() - if handler.is_some() { 4 } else { 0 };
                                record(&bytes, used, handler.map(|h| u64::from(h.0)))
                            }
                            None => Default::default(),
                        }
                    };
                    Unwind {
                        function: begin.0.into(),
                        length: 0,
                        rules,
                        text,
                    }
                }
            })
            .collect()
    }

    fn tls(&self, s: &Side<'_, '_>) -> Option<Tls> {
        let t = file(s).tls()?;
        let place = |va: turbonop_core::Va| s.describe_pointer(va.0);
        let mut fields = vec![
            ("StartOfRawData", place(t.start_of_raw_data)),
            ("EndOfRawData", place(t.end_of_raw_data)),
            ("AddressOfIndex", place(t.address_of_index)),
            ("AddressOfCallBacks", place(t.address_of_callbacks)),
            ("SizeOfZeroFill", t.size_of_zero_fill.to_string()),
            ("Characteristics", t.characteristics.to_string()),
        ];
        // (Comparing for equivalence, the template's layout isn't: its
        // data are compared by name.)
        if !s.through_stubs {
            let size = t.end_of_raw_data.0.saturating_sub(t.start_of_raw_data.0);
            fields.push(("template size", size.to_string()));
        }
        Some(Tls {
            fields,
            callbacks: file(s).tls_callbacks().map(place).collect(),
        })
    }

    fn initializers(&self, s: &Side<'_, '_>) -> Vec<Initializers> {
        // (The C runtime calls them, from tables the compiler's sections
        // make.)
        let wide = s.pointer == 8;
        s.called
            .iter()
            .map(|(name, at, size)| {
                let words = relocated_words(s.image, *at, at.saturating_add(*size), wide, &[]);
                Initializers {
                    name: name.clone(),
                    // (Their first and last words are zero: only marks
                    // of where each starts and ends.)
                    entries: words
                        .into_iter()
                        .filter(|&(_, to)| to != 0)
                        .map(|(_, to)| s.pointed(to))
                        .collect(),
                }
            })
            .filter(|l| !l.entries.is_empty())
            .collect()
    }

    fn more_of_headers(&self, a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options, p: &mut Part) {
        // The DOS header and stub, and the Rich header's place, as bytes.
        fn before<'d>(s: &Side<'_, 'd>) -> &'d [u8] {
            let end = usize::try_from(Headers::of(s).file).unwrap_or(usize::MAX);
            &s.data[..end.min(s.data.len())]
        }
        let (x, y) = (before(a), before(b));
        if x == y {
            return;
        }
        let line = format!(
            "DOS header and stub (with the Rich header): {} | {} bytes, {}",
            x.len(),
            y.len(),
            if x.len() == y.len() {
                "contents differ"
            } else {
                "sizes differ"
            }
        );
        // (Comparing for equivalence, a note: the Rich header isn't
        // compared.)
        if o.equivalent {
            p.note(line);
        } else {
            p.add(line);
        }
    }
}

/// The file header's fields: (name, offset from the file header, width).
const FILE_HEADER: &[(&str, u64, u8)] = &[
    ("Machine", 0, 2),
    ("NumberOfSections", 2, 2),
    ("TimeDateStamp", 4, 4),
    ("PointerToSymbolTable", 8, 4),
    ("NumberOfSymbols", 12, 4),
    ("SizeOfOptionalHeader", 16, 2),
    ("Characteristics", 18, 2),
];

/// The optional header's fields: (name, PE32 offset, PE32+ offset,
/// PE32 width, PE32+ width), a width of 0 for a field one lacks.
const OPTIONAL: &[(&str, u64, u64, u8, u8)] = &[
    ("Magic", 0, 0, 2, 2),
    ("MajorLinkerVersion", 2, 2, 1, 1),
    ("MinorLinkerVersion", 3, 3, 1, 1),
    ("SizeOfCode", 4, 4, 4, 4),
    ("SizeOfInitializedData", 8, 8, 4, 4),
    ("SizeOfUninitializedData", 12, 12, 4, 4),
    ("AddressOfEntryPoint", 16, 16, 4, 4),
    ("BaseOfCode", 20, 20, 4, 4),
    ("BaseOfData", 24, 0, 4, 0),
    ("ImageBase", 28, 24, 4, 8),
    ("SectionAlignment", 32, 32, 4, 4),
    ("FileAlignment", 36, 36, 4, 4),
    ("MajorOperatingSystemVersion", 40, 40, 2, 2),
    ("MinorOperatingSystemVersion", 42, 42, 2, 2),
    ("MajorImageVersion", 44, 44, 2, 2),
    ("MinorImageVersion", 46, 46, 2, 2),
    ("MajorSubsystemVersion", 48, 48, 2, 2),
    ("MinorSubsystemVersion", 50, 50, 2, 2),
    ("Win32VersionValue", 52, 52, 4, 4),
    ("SizeOfImage", 56, 56, 4, 4),
    ("SizeOfHeaders", 60, 60, 4, 4),
    ("CheckSum", 64, 64, 4, 4),
    ("Subsystem", 68, 68, 2, 2),
    ("DllCharacteristics", 70, 70, 2, 2),
    ("SizeOfStackReserve", 72, 72, 4, 8),
    ("SizeOfStackCommit", 76, 80, 4, 8),
    ("SizeOfHeapReserve", 80, 88, 4, 8),
    ("SizeOfHeapCommit", 84, 96, 4, 8),
    ("LoaderFlags", 88, 104, 4, 4),
    ("NumberOfRvaAndSizes", 92, 108, 4, 4),
];

const DIRECTORIES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificates",
    "BaseRelocation",
    "Debug",
    "Architecture",
    "GlobalPointer",
    "TLS",
    "LoadConfig",
    "BoundImport",
    "IAT",
    "DelayImport",
    "COMDescriptor",
    "Reserved",
];

const SECTION_FIELDS: &[(&str, u64, u8)] = &[
    ("Name", 0, 8),
    ("VirtualSize", 8, 4),
    ("VirtualAddress", 12, 4),
    ("SizeOfRawData", 16, 4),
    ("PointerToRawData", 20, 4),
    ("PointerToRelocations", 24, 4),
    ("PointerToLinenumbers", 28, 4),
    ("NumberOfRelocations", 32, 2),
    ("NumberOfLinenumbers", 34, 2),
    ("Characteristics", 36, 4),
];

/// Header fields that only say how an image is laid out (and when it was
/// linked): not compared for equivalence.
const LAYOUT_FIELDS: &[&str] = &[
    "NumberOfSections",
    "TimeDateStamp",
    "PointerToSymbolTable",
    "NumberOfSymbols",
    "SizeOfCode",
    "SizeOfInitializedData",
    "SizeOfUninitializedData",
    "BaseOfCode",
    "BaseOfData",
    "SizeOfImage",
    "SizeOfHeaders",
    "CheckSum",
];

pub(crate) fn directories(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("directories", "Data directories", o.rows);
    for (i, name) in DIRECTORIES.iter().enumerate() {
        let (x, y) = (directory(a, i), directory(b, i));
        if x != y {
            // (An RVA that names the same thing in both differs only by
            // layout.)
            let (dx, dy) = (a.describe(x.0.into()), b.describe(y.0.into()));
            let same = if x.0 != 0 && dx == dy && !dx.starts_with("0x") {
                format!(" (both {dx})")
            } else {
                String::new()
            };
            p.add(format!(
                "{name}: {:#x} [{:#x}] | {:#x} [{:#x}]{same}",
                x.0, x.1, y.0, y.1
            ));
        }
    }
    p
}

fn resources(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    use turbonop_pe_image::resources::ResourceTarget;
    let mut p = Part::new("resources", "Resources", o.rows);
    // Each resource, by its path (type/name/language): its size and data.
    let read = |s: &Side<'_, '_>| -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut out = std::collections::BTreeMap::new();
        let Some(root) = file(s).resource_root() else {
            return out;
        };
        let base = root.base();
        let mut work = vec![(root, String::new(), 0)];
        while let Some((dir, path, depth)) = work.pop() {
            if depth > 3 || out.len() > 100_000 {
                continue;
            }
            for e in dir.iter() {
                let name = e.name.map_or_else(|| "?".into(), |n| n.text());
                let path = if path.is_empty() {
                    name
                } else {
                    format!("{path}/{name}")
                };
                match e.target {
                    ResourceTarget::Directory(rva) => {
                        if let Some(d) = file(s).resource_directory(base, rva) {
                            work.push((d, path, depth + 1));
                        }
                    }
                    ResourceTarget::Data(rva) => {
                        if let Some(entry) = file(s).resource_data_entry(rva) {
                            let data = s.bytes(entry.data.get().into(), entry.size.get().into());
                            out.insert(path, data.to_vec());
                        }
                    }
                }
            }
        }
        out
    };
    let (ra, rb) = (read(a), read(b));
    for (k, x) in &ra {
        match rb.get(k) {
            None => p.add(format!("{k}: only in a")),
            Some(y) if x != y => p.add(format!(
                "{k}: {} | {} bytes, contents differ",
                x.len(),
                y.len()
            )),
            _ => {}
        }
    }
    for k in rb.keys() {
        if !ra.contains_key(k) {
            p.add(format!("{k}: only in b"));
        }
    }
    p
}

fn debug(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("debug", "Debug directory", o.rows);
    let kind_name = |k: u32| match k {
        debug_type::COFF => "COFF".to_owned(),
        debug_type::CODEVIEW => "CODEVIEW".into(),
        debug_type::FPO => "FPO".into(),
        debug_type::MISC => "MISC".into(),
        debug_type::BORLAND => "BORLAND".into(),
        debug_type::VC_FEATURE => "VC_FEATURE".into(),
        debug_type::POGO => "POGO".into(),
        debug_type::ILTCG => "ILTCG".into(),
        debug_type::REPRO => "REPRO".into(),
        debug_type::EX_DLLCHARACTERISTICS => "EX_DLLCHARACTERISTICS".into(),
        k => format!("type {k}"),
    };
    fn read<'d>(s: &Side<'_, 'd>) -> Vec<turbonop_pe_image::DebugEntry<'d>> {
        file(s).debug_entries().collect()
    }
    let (ea, eb) = (read(a), read(b));
    let kinds = |e: &[turbonop_pe_image::DebugEntry<'_>]| {
        e.iter()
            .map(|x| kind_name(x.kind()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if kinds(&ea) != kinds(&eb) {
        p.add(format!("entries: {} | {}", kinds(&ea), kinds(&eb)));
    }
    for (x, y) in ea.iter().zip(&eb) {
        if x.kind() != y.kind() {
            continue;
        }
        let k = kind_name(x.kind());
        let (hx, hy) = (x.header, y.header);
        // (Comparing for equivalence, when each was linked, and the
        // CodeView record's PDB (its path, GUID, and age: the PDBs are
        // compared on their own), aren't compared.)
        if o.equivalent && x.codeview().is_some() && y.codeview().is_some() {
            continue;
        }
        if hx.time_date_stamp.get() != hy.time_date_stamp.get() && !o.equivalent {
            p.add(format!(
                "{k}: time stamp {:#x} | {:#x}",
                hx.time_date_stamp.get(),
                hy.time_date_stamp.get()
            ));
        }
        if (hx.major_version.get(), hx.minor_version.get())
            != (hy.major_version.get(), hy.minor_version.get())
        {
            p.add(format!("{k}: version differs"));
        }
        // (Comparing for equivalence, the POGO entry is its COFF groups,
        // which only say where things are: not compared.)
        if o.equivalent && k.starts_with("POGO") {
            continue;
        }
        if hx.size_of_data.get() != hy.size_of_data.get() {
            p.add(format!(
                "{k}: size {:#x} | {:#x}",
                hx.size_of_data.get(),
                hy.size_of_data.get()
            ));
        }
        match (x.codeview(), y.codeview()) {
            (Some(cx), Some(cy)) => {
                for (of, x, y) in codeview_differences(&cx, &cy) {
                    p.add(format!("{k}: {of} {x} | {y}"));
                }
                continue;
            }
            (None, None) => {}
            _ => p.add(format!("{k}: only one is a CodeView record")),
        }
        if x.pogo().is_some() && y.pogo().is_some() {
            // (Its groups are the COFF groups part's.)
            continue;
        }
        if x.data != y.data {
            p.add(format!(
                "{k}: data {} | {}",
                hex(x
                    .data
                    .unwrap_or(&[])
                    .get(..32)
                    .unwrap_or(x.data.unwrap_or(&[]))),
                hex(y
                    .data
                    .unwrap_or(&[])
                    .get(..32)
                    .unwrap_or(y.data.unwrap_or(&[])))
            ));
        }
    }
    p
}

/// One COFF group of the POGO debug entry: its name, section, offset in
/// the section, size.
type Group = (String, String, u64, u32);

fn groups(s: &Side<'_, '_>) -> Option<Vec<Group>> {
    let pogo = file(s).debug_entries().find_map(|e| e.pogo())?;
    Some(
        pogo.groups()
            .map(|g| {
                let rva = u64::from(g.rva.0);
                let (section, start) = s
                    .section_at(rva)
                    .map_or((String::new(), 0), |x| (x.name.clone(), x.address));
                (
                    String::from_utf8_lossy(g.name).into_owned(),
                    section,
                    rva - start,
                    g.size,
                )
            })
            .collect(),
    )
}

/// The COFF groups (the POGO debug entry: link.exe writes it for every
/// image): how each image's linker laid it out, group by group. The best
/// account of a layout: each group's section, where in it, and its size,
/// and the groups' order.
fn coff_groups(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("coffgroups", "COFF groups (the POGO entry's)", o.rows);
    let (ga, gb) = match (groups(a), groups(b)) {
        (None, None) => return p,
        (Some(_), None) => {
            p.add("only a has them");
            return p;
        }
        (None, Some(_)) => {
            p.add("only b has them");
            return p;
        }
        (Some(x), Some(y)) => (x, y),
    };
    p.note(format!("{} | {} groups", ga.len(), gb.len()));
    fn order(g: &[Group]) -> Vec<&str> {
        g.iter().map(|x| x.0.as_str()).collect()
    }
    let (oa, ob) = (order(&ga), order(&gb));
    if oa != ob {
        let first = oa
            .iter()
            .zip(&ob)
            .position(|(x, y)| x != y)
            .unwrap_or(oa.len().min(ob.len()));
        p.add(format!(
            "order differs from group {first}: {} | {}",
            oa.get(first).copied().unwrap_or("(none)"),
            ob.get(first).copied().unwrap_or("(none)")
        ));
    }
    let named = |g: &[Group]| -> std::collections::BTreeMap<String, Group> {
        g.iter().map(|x| (x.0.clone(), x.clone())).collect()
    };
    let (na, nb) = (named(&ga), named(&gb));
    for g in &ga {
        match nb.get(&g.0) {
            None => p.add(format!(
                "{}: only in a ({}+{:#x}, {:#x} bytes)",
                g.0, g.1, g.2, g.3
            )),
            Some(h) if (&g.1, g.2, g.3) != (&h.1, h.2, h.3) => p.add(format!(
                "{}: {}+{:#x}, {:#x} bytes | {}+{:#x}, {:#x} bytes",
                g.0, g.1, g.2, g.3, h.1, h.2, h.3
            )),
            _ => {}
        }
    }
    for h in &gb {
        if !na.contains_key(&h.0) {
            p.add(format!(
                "{}: only in b ({}+{:#x}, {:#x} bytes)",
                h.0, h.1, h.2, h.3
            ));
        }
    }
    p
}

fn rich(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    let mut p = Part::new("rich", "Rich header", o.rows);
    let show = |r: &Option<turbonop_pe_image::extras::Rich>| match r {
        None => "none".to_owned(),
        Some(r) => r
            .entries
            .iter()
            .map(|e| format!("{}.{}x{}", e.product, e.build, e.count))
            .collect::<Vec<_>>()
            .join(" "),
    };
    let (ra, rb) = (file(a).rich(), file(b).rich());
    let (sa, sb) = (show(&ra), show(&rb));
    if sa != sb {
        p.add(format!("{sa} | {sb}"));
    }
    p
}

/// What two CodeView records say differently: each field, and its value in
/// each.
fn codeview_differences(a: &CodeView<'_>, b: &CodeView<'_>) -> Vec<(&'static str, String, String)> {
    let fields = |c: &CodeView<'_>| -> [(&'static str, String); 3] {
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        match *c {
            CodeView::Rsds { guid, age, path } => [
                ("PDB", text(path)),
                ("GUID", guid_text(&guid)),
                ("age", age.to_string()),
            ],
            CodeView::Nb10 {
                signature,
                age,
                path,
                ..
            } => [
                ("PDB", text(path)),
                ("signature", format!("{signature:#x}")),
                ("age", age.to_string()),
            ],
            CodeView::Elf { build_id } => {
                let id = build_id.iter().map(|b| format!("{b:02x}")).collect();
                [
                    ("record", "LEpB".to_owned()),
                    ("build ID", id),
                    ("age", String::new()),
                ]
            }
            CodeView::Other { signature } => [
                ("record", signature.escape_ascii().to_string()),
                ("signature", String::new()),
                ("age", String::new()),
            ],
        }
    };
    let (a, b) = (fields(a), fields(b));
    if (0..3).any(|i| a[i].0 != b[i].0) {
        let whole = |f: &[(&'static str, String); 3]| {
            f.iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| format!("{k} {v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        return vec![("record:", whole(&a), whole(&b))];
    }
    a.into_iter()
        .zip(b)
        .filter(|((_, x), (_, y))| x != y)
        .map(|((of, x), (_, y))| (of, x, y))
        .collect()
}

/// A GUID, as Windows writes one.
fn guid_text(g: &[u8; 16]) -> String {
    let rest: String = g[10..].iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{rest}}}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
    )
}

#[cfg(test)]
mod codeview_tests {
    use super::*;

    #[test]
    fn codeview_records_by_what_differs() {
        let guid = [
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let record = |guid, path| CodeView::Rsds { guid, age: 1, path };
        let of = |a: &CodeView<'_>, b: &CodeView<'_>| -> Vec<String> {
            codeview_differences(a, b)
                .iter()
                .map(|(of, x, y)| format!("{of} {x} | {y}"))
                .collect()
        };
        let (a, b) = (record(guid, b"C:\\a.pdb"), record([0; 16], b"C:\\b.pdb"));
        assert!(of(&a, &a).is_empty());
        assert_eq!(
            of(&a, &b),
            [
                r"PDB C:\a.pdb | C:\b.pdb",
                "GUID {00112233-4455-6677-8899-AABBCCDDEEFF} | {00000000-0000-0000-0000-000000000000}",
            ]
        );
        assert_eq!(
            of(
                &CodeView::Elf {
                    build_id: &[1, 0xab]
                },
                &CodeView::Other {
                    signature: *b"NB09"
                }
            ),
            ["record: record LEpB, build ID 01ab | record NB09"]
        );
    }
}
