//! `/MAP`: the map file, in link.exe's format, line for line: its header
//! (the image's name, time stamp, and preferred load address), the groups
//! of each section ("Start Length Name Class"), the public symbols by
//! address ("Publics by Value", with each one's address relative to the
//! image base and where it came from), the entry point, the static
//! symbols, and with `/MAPINFO:EXPORTS` the exports. Lines end in CRLF.
//!
//! Only the time stamp's date differs from link.exe's: link.exe prints it
//! in local time, turbonop-link in UTC.

use std::fmt::Write as _;

use super::{Children, Image};
use crate::layout::ChunkKind;
use crate::object::{Selection, SymbolKind};
use crate::resolve::{Def, FileKind, IdataPiece, NONE, Synthetic};

/// The absolute symbols link.exe defines in every x64 image (listed whether
/// or not anything refers to them), each 0 unless the link gives it a
/// value.
const ABSOLUTES: &[&[u8]] = &[
    b"__AbsoluteZero",
    b"___safe_se_handler_count",
    b"___safe_se_handler_table",
    b"__arm64x_extra_rfe_table",
    b"__arm64x_extra_rfe_table_size",
    b"__arm64x_native_entrypoint",
    b"__arm64x_redirection_metadata",
    b"__arm64x_redirection_metadata_count",
    b"__dynamic_value_reloc_table",
    b"__enclave_config",
    b"__guard_check_icall_a64n_fptr",
    b"__guard_eh_cont_count",
    b"__guard_eh_cont_table",
    b"__guard_fids_count",
    b"__guard_fids_table",
    b"__guard_flags",
    b"__guard_iat_count",
    b"__guard_iat_table",
    b"__guard_longjmp_count",
    b"__guard_longjmp_table",
    b"__hybrid_auxiliary_delayload_iat",
    b"__hybrid_auxiliary_delayload_iat_copy",
    b"__hybrid_auxiliary_iat",
    b"__hybrid_auxiliary_iat_copy",
    b"__hybrid_code_map",
    b"__hybrid_code_map_count",
    b"__hybrid_image_info_bitfield",
    b"__x64_code_ranges_to_entry_points",
    b"__x64_code_ranges_to_entry_points_count",
];

/// The export object's place among the files, for the statics' order (no
/// file's index).
const EXPORT_OBJECT: u32 = u32::MAX - 1;

/// The sections `/GUARD:CF` reads its tables from (and drops), whose
/// static symbols link.exe lists at their values.
const GUARD_INPUTS: &[&[u8]] = &[b".gfids$y", b".giats$y", b".gljmp$y", b".gehcont$y"];

/// One line of the publics or the statics.
struct Entry {
    /// The address (VA), what the lines are sorted by (after the section).
    va: u64,
    /// "section:offset" (section 0 for an absolute symbol).
    section: u16,
    offset: u32,
    name: Vec<u8>,
    function: bool,
    inline: bool,
    origin: String,
}

/// What a file is called in a map: `lib:member` for a library's member (the
/// library as the link named it, without its extension; the member without
/// its directories), else the object's name without its directories.
pub(crate) fn origin(name: &str, library: bool) -> String {
    let base = |s: &str| s.rsplit(['\\', '/']).next().unwrap_or(s).to_owned();
    if library && let Some((lib, member)) = crate::diagnostic::library_and_member(name) {
        let lib = std::path::Path::new(lib)
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        return format!("{lib}:{}", base(member));
    }
    base(name)
}

impl Image<'_> {
    /// The map of the image written as `bytes`, named `path`: its header
    /// ([`Image::map_header`]) and its body ([`Image::map_body`]).
    pub fn map(&self, bytes: &[u8], path: &std::path::Path) -> Vec<u8> {
        let mut out = self.map_header(bytes, path);
        out.extend_from_slice(&self.map_body(path));
        out
    }

    /// The map of the image named `path`, its time stamp `stamp` (for one
    /// made before the image is written: `/PDBINJECT:MAPFILE`'s).
    pub fn map_stamped(&self, stamp: u32, path: &std::path::Path) -> Vec<u8> {
        let mut out = self.map_header_stamped(stamp, path);
        out.extend_from_slice(&self.map_body(path));
        out
    }

    /// The map's first lines: the image's name (`path`'s), and its time
    /// stamp (as written in `bytes`, the image: /Brepro's is known only
    /// then).
    pub fn map_header(&self, bytes: &[u8], path: &std::path::Path) -> Vec<u8> {
        let pe = bytes
            .get(0x3C..0x40)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) as usize;
        let stamp = bytes
            .get(pe + 8..pe + 12)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        self.map_header_stamped(stamp, path)
    }

    /// [`Image::map_header`] for the time stamp `stamp`.
    pub fn map_header_stamped(&self, stamp: u32, path: &std::path::Path) -> Vec<u8> {
        let r = self.r;
        let mut out = Vec::new();
        let line = |out: &mut Vec<u8>, s: &[u8]| {
            out.extend_from_slice(s);
            out.extend_from_slice(b"\r\n");
        };
        let stem = path
            .file_stem()
            .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
        line(&mut out, format!(" {stem}").as_bytes());
        line(&mut out, b"");
        line(
            &mut out,
            if r.config.repro {
                // (/Brepro's stamp is a hash, not a time: link.exe says so.)
                format!(" Timestamp is {stamp:08x} (reproducible build file hash)")
            } else {
                format!(" Timestamp is {stamp:08x} ({})", ctime(stamp))
            }
            .as_bytes(),
        );
        out
    }

    /// The map after its header: everything the layout says (made while
    /// the image and the PDB are written).
    pub fn map_body(&self, path: &std::path::Path) -> Vec<u8> {
        let r = self.r;
        let l = self.l;
        let mut out = Vec::new();
        let line = |out: &mut Vec<u8>, s: &[u8]| {
            out.extend_from_slice(s);
            out.extend_from_slice(b"\r\n");
        };
        line(&mut out, b"");
        line(
            &mut out,
            // (A 32-bit image's in 8 digits.)
            if r.config.target_machine().is_64() {
                format!(" Preferred load address is {:016x}", self.base)
            } else {
                format!(" Preferred load address is {:08x}", self.base)
            }
            .as_bytes(),
        );
        line(&mut out, b"");
        line(
            &mut out,
            b" Start         Length     Name                   Class",
        );
        // The groups, empty ones too.
        let mut sections: Vec<(u32, u32)> = Vec::new(); // (rva, end) of each listed section
        for (i, s) in l.sections.iter().enumerate() {
            if s.name == b".reloc" {
                continue;
            }
            sections.push((s.rva, s.rva + s.virtual_size));
            let class = if s.characteristics & crate::object::scn::CNT_CODE != 0 {
                "CODE"
            } else {
                "DATA"
            };
            // A group starts at its first chunk, the padding before that
            // included; one with no chunks (a
            // table /GUARD's sections leave empty) where what's before it
            // ends. A group with contents runs to the next group with a
            // chunk (its padding with it); an empty one has no length.
            let starts: Vec<Option<u32>> = s
                .groups
                .iter()
                .map(|(_, chunks)| {
                    let first = chunks.first().and_then(|c| l.group_starts.get(c));
                    let lowest = || chunks.iter().map(|&c| l.chunks[c as usize].rva).min();
                    first.copied().or_else(lowest)
                })
                .collect();
            let ends: Vec<Option<u32>> = s
                .groups
                .iter()
                .map(|(_, chunks)| {
                    chunks
                        .iter()
                        .map(|&c| {
                            let chunk = &l.chunks[c as usize];
                            chunk.rva + chunk.size
                        })
                        .max()
                })
                .collect();
            let end = s.rva + s.virtual_size;
            for (g, (name, chunks)) in s.groups.iter().enumerate() {
                let next = starts[g + 1..]
                    .iter()
                    .flatten()
                    .next()
                    .copied()
                    .unwrap_or(end);
                // (A guard table's empty group on 4, as its sections are:
                // after a table of 5-byte entries too.)
                let start = starts[g].unwrap_or_else(|| {
                    let after = ends[..g].iter().flatten().max().copied().unwrap_or(s.rva);
                    if GUARD_INPUTS.contains(&name.as_slice()) {
                        after.next_multiple_of(4)
                    } else {
                        after
                    }
                });
                let full = chunks.iter().any(|&c| l.chunks[c as usize].size > 0);
                let length = if full { next.saturating_sub(start) } else { 0 };
                let mut text =
                    format!(" {:04x}:{:08x} {:08x}H ", i + 1, start - s.rva, length).into_bytes();
                text.extend_from_slice(name);
                let pad = 23usize.saturating_sub(name.len());
                text.extend(std::iter::repeat_n(b' ', pad));
                text.push(b' ');
                text.extend_from_slice(class.as_bytes());
                line(&mut out, &text);
            }
        }
        // Where an RVA is: (section number, offset).
        let place = |rva: u32| -> (u16, u32) {
            sections
                .iter()
                .enumerate()
                .find(|&(_, &(lo, hi))| rva >= lo && rva < hi.max(lo + 1))
                .map_or((0, rva), |(i, &(lo, _))| {
                    (u16::try_from(i + 1).unwrap_or(0), rva - lo)
                })
        };
        let at = |rva: u32, name: Vec<u8>, function: bool, inline: bool, origin: String| {
            let (section, offset) = place(rva);
            Entry {
                va: self.base + u64::from(rva),
                section,
                offset,
                name,
                function,
                inline,
                origin,
            }
        };

        // (With /TIME+, each step's time.)
        let mut lap_at = std::time::Instant::now();
        let mut lap = |what: &str| {
            if r.config.time_detail {
                crate::tell(&format!(
                    "turbonop-link:   map, {what}: {:.3} ms",
                    lap_at.elapsed().as_secs_f64() * 1e3
                ));
            }
            lap_at = std::time::Instant::now();
        };
        lap("groups");
        // The publics.
        let mut publics: Vec<Entry> = Vec::new();
        let machine = r.config.target_machine();
        // (x86's decorated, but for the SafeSEH table's names, which are
        // the same on every machine.)
        let absolutes: Vec<Vec<u8>> = ABSOLUTES
            .iter()
            .map(|&name| {
                if name.starts_with(b"___safe_se") {
                    name.to_vec()
                } else {
                    machine.symbol(name)
                }
            })
            .collect();
        for name in &absolutes {
            let name = &name[..];
            let target = r.names.get(name).map(|g| self.global(g));
            if let Some(super::Target::Rva(rva)) = target {
                // (A /GUARD table: where it is.)
                publics.push(at(
                    rva,
                    name.to_vec(),
                    false,
                    false,
                    "<linker-defined>".into(),
                ));
                continue;
            }
            let value = match target {
                Some(super::Target::Absolute(v)) => v,
                _ => 0,
            };
            publics.push(Entry {
                va: value,
                section: 0,
                offset: u32::try_from(value).unwrap_or(0),
                name: name.to_vec(),
                function: false,
                inline: false,
                origin: "<absolute>".into(),
            });
        }
        // With /GUARD and no load configuration (LNK4266), link.exe
        // lists `_load_config_used` at the image base, its own.
        let load_config = machine.symbol(b"_load_config_used");
        if r.config.guarded()
            && let Some(g) = r.names.get(&load_config[..])
            && r.globals[g as usize].def == Def::Undefined
        {
            publics.push(Entry {
                va: self.base,
                section: 0,
                offset: 0,
                name: load_config,
                function: false,
                inline: false,
                origin: "<linker-defined>".into(),
            });
        }
        let file_origin = |f: u32| {
            let file = &r.files[f as usize];
            // (The code generated for /GL objects: as a library's member.)
            let generated = file.name == crate::resolve::LTCG_FILE;
            origin(&file.name, file.library.is_some() || generated)
        };
        // A symbol's object: for a generated one, the /GL object its
        // definition came from (as link.exe names it), else its file's.
        let symbol_origin = |f: u32, k: Option<usize>| {
            if r.files[f as usize].name == crate::resolve::LTCG_FILE
                && let Some(object) = k.and_then(|k| r.gl_object(k))
            {
                return origin(&object.name, object.library.is_some());
            }
            file_origin(f)
        };
        // A chunk's section's "inline" mark: an external "any" COMDAT.
        let inline_chunk = |c: u32| -> bool {
            let Some(chunk) = l.chunks.get(c as usize) else {
                return false;
            };
            let ChunkKind::Input(f, s) = chunk.kind else {
                return false;
            };
            let FileKind::Object { object, .. } = &r.files[f as usize].kind else {
                return false;
            };
            matches!(object.sections[s as usize].comdat, Some(Selection::Any))
                && object
                    .comdat_leaders
                    .get(s as usize)
                    .and_then(|&k| object.symbols.get(k as usize))
                    .is_some_and(crate::object::Symbol::is_external)
        };
        let chunk_of = |f: u32, s: u32| self.chunk_of(f, s);
        let names_rva = self.names_rva();
        // (Each global's place, on every core: its symbol in its defining
        // object found by an index made once, not by a search of the
        // object's symbols for each one.)
        let symbol_of = symbols_of_globals(r);
        let all: Vec<u32> = (0..crate::n32(r.globals.len())).collect();
        let found = turbonop_par::map_chunks(&all, 4096, |run| {
            let mut publics = Vec::new();
            for &g in run {
                let global = &r.globals[g as usize];
                let name = global.name;
                if absolutes.iter().any(|a| a == name) {
                    continue;
                }
                match global.def {
                    Def::Section {
                        file,
                        section,
                        value,
                    } => {
                        let fi = &r.files[file as usize];
                        // An import library's own pieces: where turbonop-link's
                        // tables put them.
                        if let Some(piece) = &fi.idata {
                            if let Some(rva) = self.piece_rva(piece, name) {
                                publics.push(at(
                                    rva,
                                    name.to_vec(),
                                    false,
                                    false,
                                    file_origin(file),
                                ));
                            }
                            continue;
                        }
                        let Some(c) = chunk_of(file, section) else {
                            continue;
                        };
                        let FileKind::Object {
                            object, globals, ..
                        } = &fi.kind
                        else {
                            continue;
                        };
                        let k = symbol_of[g as usize];
                        let k = (k != u32::MAX && globals.get(k as usize) == Some(&g))
                            .then_some(k as usize);
                        let function = k
                            .and_then(|k| object.symbols.get(k))
                            .is_some_and(|s| s.ty & 0x30 == 0x20);
                        let rva = l.chunks[c as usize].rva.wrapping_add(value);
                        publics.push(at(
                            rva,
                            name.to_vec(),
                            function,
                            function && inline_chunk(c),
                            symbol_origin(file, k),
                        ));
                    }
                    Def::Alias(_) => {
                        // An alternate name: listed at what it names, as that.
                        let mut t = g;
                        for _ in 0..64 {
                            match r.globals[t as usize].def {
                                Def::Alias(to) => t = to,
                                _ => break,
                            }
                        }
                        if let Def::Section {
                            file,
                            section,
                            value,
                        } = r.globals[t as usize].def
                            && r.files[file as usize].idata.is_none()
                            && let Some(c) = self.chunk_of(file, section)
                            && let FileKind::Object {
                                object, globals, ..
                            } = &r.files[file as usize].kind
                        {
                            let k = symbol_of[t as usize];
                            let function = (k != u32::MAX && globals.get(k as usize) == Some(&t))
                                .then_some(k as usize)
                                .and_then(|k| object.symbols.get(k))
                                .is_some_and(|s| s.ty & 0x30 == 0x20);
                            let rva = l.chunks[c as usize].rva.wrapping_add(value);
                            publics.push(at(
                                rva,
                                name.to_vec(),
                                function,
                                function && inline_chunk(c),
                                file_origin(file),
                            ));
                        }
                        // (An alias of an import's thunk or address: as that.)
                        match r.globals[t as usize].def {
                            Def::ImportThunk(f) => {
                                if let Some(&c) = l.thunk_chunks.get(&f) {
                                    publics.push(at(
                                        l.chunks[c as usize].rva,
                                        name.to_vec(),
                                        true,
                                        false,
                                        file_origin(f),
                                    ));
                                }
                            }
                            Def::ImportAddress(f) => {
                                if let Some(rva) = self.import_slot(f) {
                                    publics.push(at(
                                        rva,
                                        name.to_vec(),
                                        false,
                                        false,
                                        file_origin(f),
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                    Def::Common { .. } => {
                        if let Some(rva) = self.rva_of(g) {
                            publics.push(at(rva, name.to_vec(), false, false, "<common>".into()));
                        }
                    }
                    Def::ImportAddress(f) => {
                        if let Some(rva) = self.import_slot(f) {
                            publics.push(at(rva, name.to_vec(), false, false, file_origin(f)));
                        }
                        // A delay-loaded import's thunk, `__imp_load_x`.
                        if l.delay_slots.contains_key(&f)
                            && let Some(rest) = name.strip_prefix(b"__imp_")
                            && let Some(rva) = self.delay_rva(ChunkKind::DelayThunk(f))
                        {
                            let mut n = b"__imp_load_".to_vec();
                            n.extend_from_slice(rest);
                            publics.push(at(rva, n, true, false, file_origin(f)));
                        }
                    }
                    Def::ImportThunk(f) => {
                        if let Some(&c) = l.thunk_chunks.get(&f) {
                            publics.push(at(
                                l.chunks[c as usize].rva,
                                name.to_vec(),
                                true,
                                false,
                                file_origin(f),
                            ));
                        }
                    }
                    Def::Absolute(v) => {
                        // An object's absolute symbol.
                        publics.push(Entry {
                            va: v,
                            section: 0,
                            offset: u32::try_from(v).unwrap_or(0),
                            name: name.to_vec(),
                            function: false,
                            inline: false,
                            origin: "<absolute>".into(),
                        });
                    }
                    Def::Synthetic(Synthetic::ImageBase) => {
                        // (Only __ImageBase itself: not a function override's
                        // name, `f_$fo$`, which link.exe doesn't list.)
                        if global.referenced_by != NONE && name == machine.symbol(b"__ImageBase") {
                            publics.push(Entry {
                                va: self.base,
                                section: 0,
                                offset: 0,
                                name: name.to_vec(),
                                function: false,
                                inline: false,
                                origin: "<linker-defined>".into(),
                            });
                        }
                    }
                    Def::LocalImport(_) => {
                        if let Some(rva) = self.rva_of(g) {
                            publics.push(at(
                                rva,
                                name.to_vec(),
                                false,
                                false,
                                "<linker-defined>".into(),
                            ));
                        }
                    }
                    Def::Synthetic(Synthetic::VolatileMetadata) => {
                        if let Some(rva) = self.rva_of(g) {
                            publics.push(at(
                                rva,
                                name.to_vec(),
                                false,
                                false,
                                "<linker-defined>".into(),
                            ));
                        } else if r.config.target_machine().is_arm64() {
                            // (ARM64's has none: link.exe lists it absolute, 0.)
                            publics.push(Entry {
                                va: 0,
                                section: 0,
                                offset: 0,
                                name: name.to_vec(),
                                function: false,
                                inline: false,
                                origin: "<absolute>".into(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            publics
        });
        publics.extend(found);
        let _ = names_rva;
        // The delay-load tables' symbols, as link.exe names what it builds
        // for each delay-loaded DLL (from its first import's library).
        for (d, dll) in l.delay_dlls.iter().enumerate() {
            let d = crate::n32(d);
            let Some(&first) = dll.imports.first() else {
                continue;
            };
            let from = file_origin(first);
            let underscored: Vec<u8> = dll
                .name
                .iter()
                .map(|&b| if b == b'.' { b'_' } else { b })
                .collect();
            let lower = underscored.to_ascii_lowercase();
            let stem = crate::resolve::dll_stem(dll.name);
            let named = |prefix: &[u8], rest: &[u8]| [prefix, rest].concat();
            let n = l.pointer * crate::n32(dll.imports.len());
            let mut put = |kind: ChunkKind, plus: u32, name: Vec<u8>| {
                if let Some(rva) = self.delay_rva(kind) {
                    publics.push(at(rva + plus, name, false, false, from.clone()));
                }
            };
            put(
                ChunkKind::TailMerge(d),
                0,
                crate::layout::tail_merge_name(dll.name),
            );
            put(ChunkKind::DelayDllName(d), 0, named(b"__sz_", &underscored));
            put(
                ChunkKind::DelayHandle(d),
                0,
                named(b"__hmod__", &underscored),
            );
            put(
                ChunkKind::DelayDirectory,
                32 * d,
                named(b"__DELAY_IMPORT_DESCRIPTOR_", &lower),
            );
            if d == 0 {
                put(
                    ChunkKind::DelayNullDescriptor,
                    0,
                    b"__NULL_DELAY_IMPORT_DESCRIPTOR".to_vec(),
                );
            }
            let thunk = |suffix: &[u8]| [b"\x7f", stem, b"_NULL_THUNK_DATA_", suffix].concat();
            put(ChunkKind::DelayNames(d), n, thunk(b"DLN"));
            let mark = l.delay_bound_mark.get(d as usize).copied().unwrap_or(1);
            put(ChunkKind::DelayBound(d), l.pointer * mark, thunk(b"DLB"));
            put(ChunkKind::DelayAddresses(d), n, thunk(b"DLA"));
            put(ChunkKind::DelayUnload(d), n, thunk(b"DLU"));
        }
        // (link.exe lists __volatile_metadata whenever it writes it.)
        let volatile = machine.symbol(b"__volatile_metadata");
        if !r.names.contains_key(&volatile[..])
            && let Some(c) = self.own_chunk(ChunkKind::VolatileMetadata)
        {
            publics.push(at(c.rva, volatile, false, false, "<linker-defined>".into()));
        }
        lap("publics");
        sort(&mut publics);
        lap("publics sorted");
        line(&mut out, b"");
        let wide = r.config.target_machine().is_64();
        line(
            &mut out,
            if wide {
                b"  Address         Publics by Value              Rva+Base               Lib:Object"
            } else {
                b"  Address         Publics by Value              Rva+Base       Lib:Object"
            },
        );
        line(&mut out, b"");
        write_entries(&mut out, &publics, wide);
        lap("publics written");

        // The entry point.
        let (es, eo) = r.entry.and_then(|g| self.rva_of(g)).map_or((0, 0), place);
        line(&mut out, b"");
        line(
            &mut out,
            format!(" entry point at        {es:04x}:{eo:08x}").as_bytes(),
        );
        line(&mut out, b"");

        // The statics: every object's static symbols (not its sections' or
        // labels), where they are in the image.
        // (With `/MAPINFO:PDATA`, the function table's statics: once the
        // table is sorted, where their entries went.)
        let moves = r.config.map_pdata.then(|| self.function_table_moves());
        let moved = |rva: u32| moves.as_ref().map_or(rva, |m| m(rva));
        let files: Vec<u32> = (0..crate::n32(r.files.len())).collect();
        let statics = turbonop_par::map(&files, 16, |&f| {
            let file = &r.files[f as usize];
            let mut mine = Vec::new();
            let FileKind::Object {
                object, globals, ..
            } = &file.kind
            else {
                return mine;
            };
            for (k, sym) in object.symbols.iter().enumerate() {
                let SymbolKind::Local { section, value } = sym.kind else {
                    continue;
                };
                // (Not a section's, a label, or .pdata's (unless
                // `/MAPINFO:PDATA`): link.exe lists none of those.)
                // (Nor one in an empty section: MASM's `$xdatasym` in the
                // empty `.xdata` it starts with.)
                if sym.class != turbonop_coff::StorageClass::STATIC
                    || sym.aux != 0
                    || object.sections.get(section as usize).is_some_and(|x| {
                        (x.name(object) == b".pdata" && !r.config.map_pdata) || x.size == 0
                    })
                {
                    continue;
                }
                let sec_name = object
                    .sections
                    .get(section as usize)
                    .map_or(&[][..], |x| x.name(object));
                // (Not one whose function was a COMDAT another object's
                // copy of won: its guard section is associated with it.
                // One whose function /OPT:REF dropped is listed.)
                let lost = match object.sections.get(section as usize).and_then(|x| x.comdat) {
                    Some(Selection::Associative(parent)) => object
                        .comdat_leaders
                        .get(parent as usize)
                        .and_then(|&k| globals.get(k as usize))
                        .filter(|&&g| g != NONE)
                        .is_some_and(|&g| {
                            matches!(r.globals[g as usize].def,
                                Def::Section { file, section, .. } if (file, section) != (f, parent))
                        }),
                    _ => false,
                };
                // (A static whose section isn't in the image: a guard
                // table's, or with `/MAPINFO:PDATA` a function table
                // entry's (its function dropped), or under `/OPT:NOREF`
                // any (a COMDAT dropped as a copy, a `.volmd` section's
                // `_volmd`): link.exe lists it anyway, at its value as an
                // RVA, by the section its group is in, or section 0.)
                let listed_anyway =
                    (r.config.guard_tables() && GUARD_INPUTS.contains(&sec_name) && !lost)
                        || (r.config.map_pdata && sec_name == b".pdata")
                        || (!r.config.gc_sections() && file.idata.is_none());
                if chunk_of(f, section).is_none() && listed_anyway {
                    let placed = l
                        .sections
                        .iter()
                        .enumerate()
                        .find(|(_, s)| s.groups.iter().any(|(g, _)| g == sec_name));
                    let (number, start) = placed.map_or((0, 0), |(i, s)| (i + 1, s.rva));
                    mine.push((
                        (f, crate::n32(k)),
                        Entry {
                            va: self.base + u64::from(value),
                            section: u16::try_from(number).unwrap_or(0),
                            offset: value.wrapping_sub(start),
                            name: sym.name(object).to_vec(),
                            function: false,
                            inline: false,
                            origin: origin(&file.name, file.library.is_some()),
                        },
                    ));
                    continue;
                }
                let rva = if let Some(piece) = &file.idata {
                    // The DLL's name, in the names table.
                    match (piece, sym.name(object)) {
                        (IdataPiece::Descriptor(_), b".idata$6") => {
                            let rva = self.dll_name_rva(piece);
                            // A DLL none of whose imports is left (all of
                            // them dead): link.exe lists its name's static
                            // anyway, at the image's base, by the section
                            // the names would be in (llvm-nm with /GL,
                            // whose user32 imports code generation drops).
                            if rva.is_none()
                                && let Some((i, s)) =
                                    l.sections.iter().enumerate().find(|(_, s)| {
                                        s.groups.iter().any(|(g, _)| g == b".idata$6")
                                    })
                            {
                                mine.push((
                                    (f, crate::n32(k)),
                                    Entry {
                                        va: self.base + u64::from(value),
                                        section: u16::try_from(i + 1).unwrap_or(0),
                                        offset: value.wrapping_sub(s.rva),
                                        name: sym.name(object).to_vec(),
                                        function: false,
                                        inline: false,
                                        origin: origin(&file.name, file.library.is_some()),
                                    },
                                ));
                                continue;
                            }
                            rva
                        }
                        _ => None,
                    }
                } else {
                    // (A function table entry's: where the sorted table
                    // has it.)
                    chunk_of(f, section)
                        .map(|c| moved(l.chunks[c as usize].rva.wrapping_add(value)))
                };
                if let Some(rva) = rva {
                    let c = chunk_of(f, section).unwrap_or(u32::MAX);
                    let function = sym.ty & 0x30 == 0x20;
                    mine.push((
                        (f, crate::n32(k)),
                        at(
                            rva,
                            sym.name(object).to_vec(),
                            function,
                            function && inline_chunk(c),
                            symbol_origin(f, Some(k)),
                        ),
                    ));
                }
            }
            mine
        });
        let mut statics: Vec<((u32, u32), Entry)> = statics.into_iter().flatten().collect();
        // Each import member's `.debug$S` (link.exe makes one for each import
        // it loads, kept or not): at the image's base, in section 0, its
        // offset back from the image's end with /DEBUG (else 0). (With
        // /DEBUG, or /OPT:NOREF:
        // under /OPT:REF without /DEBUG link.exe drops them unlisted.)
        let import_debug = r.config.debug != crate::config::Debug::None || !r.config.gc_sections();
        // (With /DEBUG, back from the image's end, where the debug sections
        // would go; else 0.)
        let debug_s = |origin: String| Entry {
            va: self.base,
            section: 0,
            offset: if r.config.debug == crate::config::Debug::None {
                0
            } else {
                0u32.wrapping_sub(l.image_size)
            },
            name: b".debug$S".to_vec(),
            function: false,
            inline: false,
            origin,
        };
        for (f, file) in r.files.iter().enumerate().filter(|_| import_debug) {
            if let FileKind::Import { .. } = file.kind {
                let f = crate::n32(f);
                statics.push(((f, u32::MAX), debug_s(file_origin(f))));
            }
        }
        // The resources' data, as cvtres names it (`$R000000`), from each
        // `.res` file.
        if let Some(res) = &l.resources
            && let Some(c) = self.own_chunk(ChunkKind::Resources)
        {
            for (name, offset, source) in res.symbols() {
                // (Not the embedded manifest's: no `.res` file's.)
                if source == u32::MAX {
                    continue;
                }
                let from = r
                    .resources
                    .get(source as usize)
                    .map_or_else(String::new, |(n, _)| origin(n, false));
                statics.push((
                    (u32::MAX, u32::MAX),
                    at(c.rva + offset, name.into_bytes(), false, false, from),
                ));
            }
        }
        // Each delay-loaded DLL's tail merge's unwind data, `xdata` (x64's:
        // ARM64's is packed in its function table entry).
        let arm64 = r.config.target_machine().is_arm64();
        for (d, dll) in l.delay_dlls.iter().enumerate().filter(|_| !arm64) {
            if let Some(&first) = dll.imports.first()
                && let Some(rva) = self.delay_rva(ChunkKind::TailMergeUnwind(crate::n32(d)))
            {
                statics.push((
                    (first, u32::MAX),
                    at(rva, b"xdata".to_vec(), false, false, file_origin(first)),
                ));
            }
        }
        // The export object's (link.exe links its .exp into the image, as
        // an object of the command line's), its `.debug$S` as an import
        // member's. (With /NOEXP link.exe's object is a temporary file,
        // `lnk{GUID}.tmp`, a new GUID each link, and lists only its
        // `.debug$S`: not done, its name being no one's to repeat.)
        let exp = r
            .config
            .implib
            .clone()
            .unwrap_or_else(|| path.to_path_buf())
            .with_extension("exp");
        let exp = origin(&exp.display().to_string(), false);
        if let Some(t) = &l.exports
            && let Some(c) = self.own_chunk(ChunkKind::Exports)
            && !r.config.no_exp
        {
            for (name, offset) in t.directory.symbols(&t.dll_name) {
                statics.push((
                    (EXPORT_OBJECT, u32::MAX),
                    at(c.rva + offset, name.into_bytes(), false, false, exp.clone()),
                ));
            }
            if import_debug {
                statics.push(((EXPORT_OBJECT, u32::MAX), debug_s(exp.clone())));
            }
        }
        // (At one address: the command line's objects, then libraries'
        // members, each by its whole name as the link has it (a library's
        // path, then the member's), then by name.)
        // (A generated static: by the /GL object it came from.)
        let key = |(f, k): (u32, u32)| -> (u8, &[u8]) {
            if f == EXPORT_OBJECT {
                return (0, exp.as_bytes());
            }
            r.files.get(f as usize).map_or((2, &[][..]), |file| {
                if file.name == crate::resolve::LTCG_FILE
                    && let Some(object) = r.gl_object(k as usize)
                {
                    return (u8::from(object.library.is_some()), object.name.as_bytes());
                }
                (u8::from(file.library.is_some()), file.name.as_bytes())
            })
        };
        turbonop_par::sort_by(&mut statics, |(fa, a), (fb, b)| {
            (a.va, key(*fa), &a.name).cmp(&(b.va, key(*fb), &b.name))
        });
        lap("statics");
        let statics: Vec<Entry> = statics.into_iter().map(|(_, e)| e).collect();
        line(&mut out, b" Static symbols");
        line(&mut out, b"");
        write_entries(&mut out, &statics, wide);
        lap("statics written");

        // The exports, with /MAPINFO:EXPORTS.
        if r.config.map_exports
            && let Some(t) = &l.exports
        {
            line(&mut out, b"");
            line(&mut out, b" Exports");
            line(&mut out, b"");
            line(&mut out, b"  ordinal    name");
            line(&mut out, b"");
            let mut by_ordinal: Vec<&crate::config::Export> = t.directory.exports.iter().collect();
            by_ordinal.sort_by_key(|e| e.ordinal);
            for e in by_ordinal {
                let ordinal = e.ordinal.unwrap_or(0);
                let exported = crate::exports::exported_name(e);
                let (what, internal) = match crate::exports::forwarder(e) {
                    Some(f) => ("Forwarded to ", f),
                    None => ("", crate::exports::target(e)),
                };
                line(
                    &mut out,
                    format!("{ordinal:>9}    {what}{internal}").as_bytes(),
                );
                if internal != exported && !e.noname {
                    line(
                        &mut out,
                        format!("               exported name: {exported}").as_bytes(),
                    );
                }
            }
        }
        out
    }
}

/// Publics and statics in link.exe's order: by section and address, then
/// name; in section 0, the absolute symbols by value, then the linker's
/// at the image base (`___ImageBase`), whatever the values (x86's
/// `___guard_flags`, 0x10017500, before an image base of 0x400000).
fn sort(v: &mut Vec<Entry>) {
    let key = |e: &Entry| {
        let at = if e.section == 0 && e.origin != "<absolute>" {
            u64::MAX
        } else {
            e.va
        };
        (e.section, at)
    };
    turbonop_par::sort_by(v, |a, b| (key(a), &a.name).cmp(&(key(b), &b.name)));
}

/// The lines of `entries`: " 0001:00000000       name  0000000140001000 f i origin"
/// (a 32-bit image's addresses, not `wide`, in 8 digits).
fn write_entries(out: &mut Vec<u8>, entries: &[Entry], wide: bool) {
    // (Formatted on every core: an LLVM link's map has a million lines.)
    let parts = turbonop_par::map_chunks(entries, 4096, |part| {
        let mut text = Vec::new();
        for e in part {
            let _ = write!(
                Bytes(&mut text),
                " {:04x}:{:08x}       ",
                e.section,
                e.offset
            );
            let name = escaped(&e.name);
            text.extend_from_slice(&name);
            text.extend(std::iter::repeat_n(
                b' ',
                26usize.saturating_sub(name.len()),
            ));
            let width = if wide { 16 } else { 8 };
            let _ = write!(
                Bytes(&mut text),
                " {:0width$x} {} {} {}\r\n",
                e.va,
                if e.function { 'f' } else { ' ' },
                if e.inline { 'i' } else { ' ' },
                e.origin
            );
        }
        vec![text]
    });
    for p in parts {
        out.extend_from_slice(&p);
    }
}

/// A name as link.exe prints it: a control character (the null thunks'
/// 0x7F) as a backslash and three octal digits.
fn escaped(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    for &b in name {
        if b < 0x20 || b == 0x7F {
            out.extend_from_slice(format!("\\{b:03o}").as_bytes());
        } else {
            out.push(b);
        }
    }
    out
}

/// A `fmt::Write` into bytes.
struct Bytes<'a>(&'a mut Vec<u8>);

impl std::fmt::Write for Bytes<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// `t` (seconds since 1970) as C's `ctime` writes it, in UTC: "Fri Nov 27
/// 14:13:35 2026".
fn ctime(t: u32) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = t / 86400;
    let secs = t % 86400;
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = i64::from(days) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let weekday = DAYS[(days % 7) as usize];
    let month_name = MONTHS[usize::try_from(month - 1).unwrap_or(0)];
    format!(
        "{weekday} {month_name} {day:>2} {:02}:{:02}:{:02} {year}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

impl Image<'_> {
    /// A section's chunk: its own, or (folded by `/OPT:ICF`) its leader's,
    /// or for the unwind data of a folded function its leader's.
    fn chunk_of(&self, f: u32, s: u32) -> Option<u32> {
        let own = |f: u32, s: u32| {
            let c = *self.l.section_chunks.get(f as usize)?.get(s as usize)?;
            (c != u32::MAX).then_some(c)
        };
        if let Some(c) = own(f, s) {
            return Some(c);
        }
        if let Some((lf, ls)) = self.l.folded.get(f, s) {
            return own(lf, ls);
        }
        // An associative section of a folded function: the leader's
        // associative section of the same name, in the same place.
        let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
            return None;
        };
        let sec = object.sections.get(s as usize)?;
        let Some(Selection::Associative(parent)) = sec.comdat else {
            return None;
        };
        let (lf, lp) = self.l.folded.get(f, parent)?;
        let FileKind::Object { object: leader, .. } = &self.r.files[lf as usize].kind else {
            return None;
        };
        let name = sec.name(object);
        let at = self
            .children(f, parent)
            .filter(|&k| object.sections[k as usize].name(object) == name)
            .position(|k| k == s)?;
        let theirs = self
            .children(lf, lp)
            .filter(|&k| leader.sections[k as usize].name(leader) == name)
            .nth(at)?;
        own(lf, theirs)
    }

    /// The sections of object `f` associated with its section `parent`.
    fn children(&self, f: u32, parent: u32) -> impl Iterator<Item = u32> {
        let files = self
            .children
            .get_or_init(|| self.r.files.iter().map(|_| Children::new()).collect());
        let all = files[f as usize].get_or_init(|| {
            let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                return Vec::new();
            };
            let mut all: Vec<(u32, u32)> = (0u32..)
                .zip(&object.sections)
                .filter_map(|(k, x)| match x.comdat {
                    Some(Selection::Associative(p)) => Some((p, k)),
                    _ => None,
                })
                .collect();
            all.sort_unstable();
            all
        });
        let first = all.partition_point(|&(p, _)| p < parent);
        all[first..]
            .iter()
            .take_while(move |&&(p, _)| p == parent)
            .map(|&(_, k)| k)
    }

    /// The DLL (its index among the import tables' DLLs) whose name's stem
    /// is `stem`.
    fn dll_by_stem(&self, stem: &[u8]) -> Option<usize> {
        self.l
            .dlls
            .iter()
            .position(|d| crate::resolve::dll_stem(d.name) == stem)
    }

    /// Where an import library's piece's symbol `name` is in the tables
    /// turbonop-link builds: a DLL's import descriptor (its directory entry),
    /// the null import descriptor, a DLL's null thunk (after its IAT).
    fn piece_rva(&self, piece: &IdataPiece, name: &[u8]) -> Option<u32> {
        let chunk = |k: ChunkKind| self.own_chunk(k);
        match piece {
            IdataPiece::Descriptor(stem) if name.starts_with(b"__IMPORT_DESCRIPTOR_") => {
                let d = self.dll_by_stem(stem)?;
                let slot = self
                    .l
                    .directory_order
                    .iter()
                    .position(|&x| x as usize == d)?;
                Some(chunk(ChunkKind::ImportDirectory)?.rva + 20 * crate::n32(slot))
            }
            IdataPiece::NullDescriptor => Some(chunk(ChunkKind::NullImportDescriptor)?.rva),
            IdataPiece::NullThunk(stem) => {
                let d = self.dll_by_stem(stem)?;
                let iat = chunk(ChunkKind::ImportAddresses(crate::n32(d)))?;
                Some(iat.rva + self.l.pointer * crate::n32(self.l.dlls[d].imports.len()))
            }
            IdataPiece::Descriptor(_) => None,
        }
    }

    /// Where a DLL's name is (its import descriptor's `.idata$6`).
    fn dll_name_rva(&self, piece: &IdataPiece) -> Option<u32> {
        let IdataPiece::Descriptor(stem) = piece else {
            return None;
        };
        let d = self.dll_by_stem(stem)?;
        Some(self.names_rva() + *self.l.dll_name_offsets.get(d)?)
    }
}

/// Each global's symbol (its index) in the object that defines it, the
/// first of its name there; `u32::MAX` for one no object's section
/// defines. Made on every core.
fn symbols_of_globals(r: &crate::resolve::Resolved) -> Vec<u32> {
    let files: Vec<u32> = (0..crate::n32(r.files.len())).collect();
    let found = turbonop_par::map(&files, 16, |&f| {
        let FileKind::Object { globals, .. } = &r.files[f as usize].kind else {
            return Vec::new();
        };
        globals
            .iter()
            .enumerate()
            .filter(|&(_, &g)| {
                g != NONE
                    && matches!(r.globals[g as usize].def, Def::Section { file, .. } if file == f)
            })
            .map(|(k, &g)| (g, crate::n32(k)))
            .collect::<Vec<_>>()
    });
    let mut out = vec![u32::MAX; r.globals.len()];
    for (g, k) in found.into_iter().flatten() {
        let slot = &mut out[g as usize];
        if *slot == u32::MAX {
            *slot = k;
        }
    }
    out
}
