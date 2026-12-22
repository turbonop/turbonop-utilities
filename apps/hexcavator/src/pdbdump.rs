//! `hexcavator pdb`: dumps PDB contents.

use std::io::{self, Write};
use std::process::ExitCode;

use turbonop_codeview::TypeIndex;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::{Symbol, kind};
use turbonop_codeview::types::{Field, TypeFormatter, leaf};
use turbonop_pdb::{Pdb, info::format_guid};

pub const USAGE: &str = "\
usage: hexcavator pdb [options] <file>

Dumps a PDB: the file given, or (given an image) the one found for it, as
every command finds an image's debug information (-debug gives it).

options:
  -summary          header, GUID/age, stream counts (default)
  -streams          stream directory
  -sizes            where the file's bytes go: each stream by its role (types,
                    ids, DBI substreams, globals, publics, modules' symbols,
                    lines, checksums, ...), the blocks each takes, and the
                    record kinds that take the most; modules of turbonop-lib's
                    synthesized members (S_OBJNAME turbonop-lib:...) apart
  -modules          modules and their source files
  -contribs         section contributions
  -publics          public symbols (in address order)
  -globals          global symbols
  -symbols          each module's symbols
  -lines            each module's line numbers
  -types            type records (TPI)
  -ids              id records (IPI)
  -linker           the linker's recorded environment (command line, ...)
  -find <name>      look up a global, public, and type by name
  -addr <sec:off>   the public symbol and source line at an address
  -lookup <address> the same, at an address relative to the image (an RVA,
                    hexadecimal), as hexcavator dwarf -lookup takes one
  -debug <path>     the image's PDB, if it isn't found from the image
  -all              everything above except -find/-addr/-lookup
  -diaformat        the line format of tools/diadump (for comparison tests)";

#[derive(Default)]
struct Options {
    summary: bool,
    streams: bool,
    sizes: bool,
    modules: bool,
    contribs: bool,
    publics: bool,
    globals: bool,
    symbols: bool,
    lines: bool,
    types: bool,
    ids: bool,
    linker: bool,
    find: Vec<String>,
    addr: Vec<(u16, u32)>,
    /// `-lookup`'s addresses (RVAs), to `section:offset` once the PDB's
    /// sections are read.
    lookup: Vec<u32>,
    dia: bool,
}

pub fn run(args: &[String], slice: turbonop_macho::SliceChoice) -> ExitCode {
    let mut o = Options::default();
    let mut path = None;
    let mut debug: Option<std::path::PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.trim_start_matches(['-', '/']) {
            "summary" => o.summary = true,
            "streams" => o.streams = true,
            "sizes" => o.sizes = true,
            "modules" => o.modules = true,
            "contribs" => o.contribs = true,
            "publics" => o.publics = true,
            "globals" => o.globals = true,
            "symbols" => o.symbols = true,
            "lines" => o.lines = true,
            "types" => o.types = true,
            "ids" => o.ids = true,
            "linker" => o.linker = true,
            "all" => {
                o.summary = true;
                o.streams = true;
                o.sizes = true;
                o.modules = true;
                o.contribs = true;
                o.publics = true;
                o.globals = true;
                o.symbols = true;
                o.lines = true;
                o.types = true;
                o.ids = true;
                o.linker = true;
            }
            "diaformat" => o.dia = true,
            "find" => o.find.extend(it.next().cloned()),
            "addr" => {
                let v = it.next().map_or("", String::as_str);
                match v.split_once(':').and_then(|(s, off)| {
                    Some((
                        u16::from_str_radix(s, 16).ok()?,
                        u32::from_str_radix(off, 16).ok()?,
                    ))
                }) {
                    Some(a) => o.addr.push(a),
                    None => {
                        ereport!("hexcavator pdb: -addr: not <section>:<offset> (hex): '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "lookup" => {
                let v = it.next().map_or("", String::as_str);
                let hex = v.trim_start_matches("0x").trim_start_matches("0X");
                match u32::from_str_radix(hex, 16) {
                    Ok(a) => o.lookup.push(a),
                    Err(_) => {
                        ereport!("hexcavator pdb: -lookup: not an address (hex): '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "debug" | "pdb" => debug = it.next().map(std::path::PathBuf::from),
            _ if !a.starts_with('-') => path = Some(a.clone()),
            _ => {
                crate::commands::misused("pdb", &format!("unknown option '{a}'"));
                return ExitCode::from(2);
            }
        }
    }
    let Some(path) = path else {
        ereport!("{USAGE}");
        return ExitCode::from(2);
    };
    let has_any = o.streams
        || o.sizes
        || o.modules
        || o.contribs
        || o.publics
        || o.globals
        || o.symbols
        || o.lines
        || o.types
        || o.ids
        || o.linker;
    if !has_any && !o.dia && o.find.is_empty() && o.addr.is_empty() && o.lookup.is_empty() {
        o.summary = true;
    }
    let map = match pdb_of(std::path::Path::new(&path), debug.as_deref(), slice) {
        Ok(m) => m,
        Err(e) => {
            ereport!("hexcavator: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pdb = match Pdb::parse(&map) {
        Ok(p) => p,
        Err(e) => {
            ereport!("hexcavator: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    // -lookup's addresses, by the image's sections (as the PDB has them).
    if !o.lookup.is_empty() {
        let sections = pdb.sections().unwrap_or_default();
        for &rva in &o.lookup {
            match sections
                .iter()
                .enumerate()
                .find(|(_, (va, size, _))| rva >= *va && rva - va < (*size).max(1))
            {
                Some((i, &(va, _, _))) => {
                    o.addr
                        .push((u16::try_from(i + 1).unwrap_or(u16::MAX), rva - va));
                }
                None => {
                    ereport!("hexcavator pdb: {rva:#x} is in none of the image's sections");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
    let mut out = io::BufWriter::new(crate::out::stdout());
    let result = if o.dia {
        dia_format(&mut out, &pdb)
    } else {
        dump(&mut out, &pdb, &o).and_then(|()| {
            if o.linker {
                linker(&mut out, &map, slice)
            } else {
                Ok(())
            }
        })
    };
    match result.and_then(|_| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            ereport!("hexcavator: {e}");
            ExitCode::FAILURE
        }
    }
}

/// A row of `-sizes`: how many streams (or records), their bytes, and the
/// blocks they take.
#[derive(Default, Clone, Copy)]
struct Size {
    count: u64,
    bytes: u64,
    blocks: u64,
}

/// `-sizes`' rows, in the order first added.
#[derive(Default)]
struct Sizes {
    rows: Vec<(String, Size)>,
}

impl Sizes {
    fn add(&mut self, name: &str, count: u64, bytes: u64, blocks: u64) {
        let i = match self.rows.iter().position(|(n, _)| n == name) {
            Some(i) => i,
            None => {
                self.rows.push((name.to_string(), Size::default()));
                self.rows.len() - 1
            }
        };
        let r = &mut self.rows[i].1;
        r.count += count;
        r.bytes += bytes;
        r.blocks += blocks;
    }
}

/// Record kinds by the bytes they take: (kind, count, bytes).
fn top_kinds(kinds: &std::collections::HashMap<u16, (u64, u64)>, n: usize) -> Vec<(u16, u64, u64)> {
    let mut v: Vec<_> = kinds.iter().map(|(&k, &(c, b))| (k, c, b)).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// The name a module's `S_OBJNAME` gives, if it is its first symbol.
fn obj_name<'s>(stream: &'s turbonop_pdb::ModuleStream<'_>) -> Option<&'s [u8]> {
    let r = stream.symbols().next()?;
    if r.kind != kind::S_OBJNAME || r.data.len() < 4 {
        return None;
    }
    let name = &r.data[4..];
    Some(&name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
}

/// `-sizes`: every stream by its role, with the modules of turbonop-lib's
/// synthesized members apart from the others.
fn sizes(out: &mut dyn Write, pdb: &Pdb<'_>, dbi: &turbonop_pdb::DbiStream<'_>) -> io::Result<()> {
    use std::collections::HashMap;
    let msf = pdb.msf();
    let bs = u64::from(msf.block_size());
    let count = u32::try_from(msf.stream_count()).unwrap_or(u32::MAX);
    let size = |i: u32| u64::from(msf.stream_size(i).unwrap_or(0));
    let blocks = |i: u32| msf.stream_blocks(i).map_or(0, |b| b.len() as u64);
    let mut seen = vec![false; count as usize];
    let mut rows = Sizes::default();
    let whole = |rows: &mut Sizes, seen: &mut [bool], name: &str, i: u32| {
        if (i as usize) < seen.len() && !seen[i as usize] && msf.stream_size(i).is_some() {
            seen[i as usize] = true;
            rows.add(name, 1, size(i), blocks(i));
        }
    };

    // The fixed streams, and the type streams' hashes.
    whole(&mut rows, &mut seen, "PDB info", turbonop_pdb::stream::INFO);
    whole(
        &mut rows,
        &mut seen,
        "old directory",
        turbonop_pdb::stream::OLD_DIRECTORY,
    );
    let mut kinds: [HashMap<u16, (u64, u64)>; 2] = Default::default();
    for (n, (label, stream)) in [
        ("TPI", turbonop_pdb::stream::TPI),
        ("IPI", turbonop_pdb::stream::IPI),
    ]
    .into_iter()
    .enumerate()
    {
        let t = if n == 0 { pdb.types() } else { pdb.ids() };
        let Ok(t) = t else { continue };
        let records = u64::from(t.header().type_record_bytes.get());
        if (stream as usize) < seen.len() && msf.stream_size(stream).is_some() {
            seen[stream as usize] = true;
            rows.add(
                &format!("{label} records"),
                t.len() as u64,
                records,
                blocks(stream),
            );
            rows.add(&format!("{label} header"), 1, size(stream) - records, 0);
        }
        for h in [
            t.header().hash_stream_index.get(),
            t.header().hash_aux_stream_index.get(),
        ] {
            whole(
                &mut rows,
                &mut seen,
                &format!("{label} hashes"),
                u32::from(h),
            );
        }
        for (_, r) in t.iter() {
            let e = kinds[n].entry(r.kind).or_default();
            e.0 += 1;
            e.1 += r.data.len() as u64 + 4;
        }
    }

    // The DBI's substreams.
    if msf.stream_size(turbonop_pdb::stream::DBI).is_some() {
        seen[turbonop_pdb::stream::DBI as usize] = true;
        let h = dbi.header;
        let n = |v: i32| u64::try_from(v).unwrap_or(0);
        let parts = [
            ("DBI module info", n(h.mod_info_size.get())),
            (
                "DBI section contributions",
                n(h.section_contribution_size.get()),
            ),
            ("DBI section map", n(h.section_map_size.get())),
            ("DBI source files", n(h.source_info_size.get())),
            ("DBI type server map", n(h.type_server_map_size.get())),
            ("DBI EC names", n(h.ec_substream_size.get())),
            ("DBI debug header", n(h.optional_dbg_header_size.get())),
        ];
        let total = size(turbonop_pdb::stream::DBI);
        let sum: u64 = parts.iter().map(|p| p.1).sum();
        rows.add(
            "DBI header",
            1,
            total.saturating_sub(sum),
            blocks(turbonop_pdb::stream::DBI),
        );
        for (name, bytes) in parts {
            rows.add(name, 0, bytes, 0);
        }
        for which in 0..16 {
            if let Some(s) = dbi.debug_stream(which) {
                whole(&mut rows, &mut seen, "DBI debug streams", s);
            }
        }
    }
    whole(&mut rows, &mut seen, "globals hash", dbi.globals_stream());
    whole(&mut rows, &mut seen, "publics hash", dbi.publics_stream());
    whole(
        &mut rows,
        &mut seen,
        "global and public records",
        dbi.symbol_records_stream(),
    );
    for (name, index) in pdb.info().named_streams() {
        whole(&mut rows, &mut seen, &format!("named {}", s(name)), *index);
    }

    // Modules: each stream's parts, the synthesized members' apart.
    let mut sym_kinds: [HashMap<u16, (u64, u64)>; 2] = Default::default();
    for m in dbi.modules() {
        let Some(i) = m.stream() else { continue };
        if (i as usize) >= seen.len() || seen[i as usize] {
            continue;
        }
        let Ok(Some(stream)) = pdb.module_stream(m) else {
            continue;
        };
        seen[i as usize] = true;
        let t = usize::from(obj_name(&stream).is_some_and(|n| n.starts_with(b"turbonop-lib:")));
        let g = ["modules", "turbonop-lib modules"][t];
        let h = m.header;
        let total = size(i);
        let sym = u64::from(h.sym_byte_size.get());
        let c11 = u64::from(h.c11_byte_size.get());
        let c13 = u64::from(h.c13_byte_size.get());
        rows.add(&format!("{g}: streams (blocks)"), 1, 0, blocks(i));
        let b = blocks(i);
        let bucket = match b {
            0..=1 => "1 block",
            2 => "2 blocks",
            3..=4 => "3-4 blocks",
            5..=16 => "5-16 blocks",
            _ => "17+ blocks",
        };
        rows.add(&format!("{g}: streams of {bucket}"), 1, size(i), b);
        rows.add(&format!("{g}: symbols"), 0, sym, 0);
        if c11 != 0 {
            rows.add(&format!("{g}: C11 lines"), 0, c11, 0);
        }
        let mut sub = 0;
        for (kind, body) in stream.subsections() {
            let name = match kind {
                subsection::DEBUG_S_LINES => "lines",
                subsection::DEBUG_S_STRINGTABLE => "string table",
                subsection::DEBUG_S_FILECHKSMS => "file checksums",
                subsection::DEBUG_S_FRAMEDATA => "frame data",
                subsection::DEBUG_S_INLINEELINES => "inlinee lines",
                subsection::DEBUG_S_CROSSSCOPEIMPORTS => "cross-scope imports",
                subsection::DEBUG_S_CROSSSCOPEEXPORTS => "cross-scope exports",
                _ => "other C13",
            };
            let bytes = 8 + body.len().next_multiple_of(4) as u64;
            sub += bytes;
            rows.add(&format!("{g}: C13 {name}"), 1, bytes, 0);
        }
        if c13 > sub {
            rows.add(&format!("{g}: C13 other"), 0, c13 - sub, 0);
        }
        rows.add(
            &format!("{g}: global refs"),
            0,
            total.saturating_sub(sym + c11 + c13),
            0,
        );
        for r in stream.symbols() {
            let e = sym_kinds[t].entry(r.kind).or_default();
            e.0 += 1;
            e.1 += r.data.len() as u64 + 4;
        }
    }
    for i in 0..count {
        whole(&mut rows, &mut seen, "other streams", i);
    }
    // (The streams by their blocks are counted once, as streams.)
    let used: u64 = rows
        .rows
        .iter()
        .filter(|r| !r.0.contains(": streams of "))
        .map(|r| r.1.blocks)
        .sum();
    let file = msf.file_len();
    rows.add(
        "MSF (superblock, free block maps, directory, free blocks)",
        0,
        0,
        file.div_ceil(bs).saturating_sub(used),
    );

    writeln!(out, "Sizes ({file} bytes, {bs}-byte blocks)")?;
    writeln!(
        out,
        "  {:<58} {:>9} {:>14} {:>14}",
        "", "count", "bytes", "in blocks"
    )?;
    for (name, r) in &rows.rows {
        let in_blocks = if r.blocks == 0 {
            String::new()
        } else {
            (r.blocks * bs).to_string()
        };
        writeln!(
            out,
            "  {name:<58} {:>9} {:>14} {in_blocks:>14}",
            r.count, r.bytes
        )?;
    }
    for (n, label) in ["TPI", "IPI"].iter().enumerate() {
        writeln!(out, "  {label} by kind:")?;
        for (k, c, b) in top_kinds(&kinds[n], 16) {
            writeln!(out, "    {:<56} {c:>9} {b:>14}", leaf::name(k))?;
        }
    }
    for (n, label) in ["modules", "turbonop-lib modules"].iter().enumerate() {
        if sym_kinds[n].is_empty() {
            continue;
        }
        writeln!(out, "  {label}' symbols by kind:")?;
        for (k, c, b) in top_kinds(&sym_kinds[n], 16) {
            writeln!(out, "    {:<56} {c:>9} {b:>14}", kind::name(k))?;
        }
    }
    writeln!(out)
}

/// The linker's environment block (`S_ENVBLOCK` in `* Linker *`).
fn linker(out: &mut impl Write, data: &[u8], slice: turbonop_macho::SliceChoice) -> io::Result<()> {
    let info = turbonop_debuginfo::DebugInfo::parse_with(data, slice)
        .and_then(|d| d.linker_info())
        .map_err(io::Error::other)?;
    writeln!(out, "Linker")?;
    if info.minimal {
        writeln!(out, "  minimal (/DEBUG:FASTLINK) PDB")?;
    }
    if info.environment.is_empty() {
        writeln!(out, "  (no environment recorded)")?;
    }
    for (key, value) in &info.environment {
        writeln!(out, "  {key:<4} {value}")?;
    }
    writeln!(out)
}

/// How deep the symbol dump indents nested scopes; deeper ones say their
/// depth.
const MAX_INDENT: usize = 32;

fn s(b: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(b)
}

fn err(e: turbonop_core::Error) -> io::Error {
    io::Error::other(e.to_string())
}

fn dump(out: &mut dyn Write, pdb: &Pdb<'_>, o: &Options) -> io::Result<()> {
    let dbi = pdb.dbi().map_err(err)?;
    if o.summary {
        let info = pdb.info();
        writeln!(out, "Summary")?;
        writeln!(out, "  Block size:        {}", pdb.msf().block_size())?;
        writeln!(out, "  Streams:           {}", pdb.msf().stream_count())?;
        writeln!(out, "  Version:           {}", info.version())?;
        writeln!(out, "  GUID:              {}", format_guid(&info.guid()))?;
        writeln!(out, "  Age:               {}", info.age())?;
        writeln!(out, "  Machine:           {:#06x}", dbi.machine())?;
        writeln!(out, "  Modules:           {}", dbi.modules().len())?;
        let types = pdb.types().map_err(err)?;
        let ids = pdb.ids().map_err(err)?;
        writeln!(
            out,
            "  Types:             {} ({:#x}..{:#x})",
            types.len(),
            types.begin().0,
            types.end().0
        )?;
        writeln!(
            out,
            "  Ids:               {} ({:#x}..{:#x})",
            ids.len(),
            ids.begin().0,
            ids.end().0
        )?;
        writeln!(
            out,
            "  Public symbols:    {}",
            pdb.publics().map_err(err)?.address_map().len()
        )?;
        writeln!(
            out,
            "  Global symbols:    {}",
            pdb.globals().map_err(err)?.records().len()
        )?;
        for (name, index) in info.named_streams() {
            writeln!(out, "  Named stream:      {} = {index}", s(name))?;
        }
        writeln!(out)?;
    }
    if o.streams {
        writeln!(out, "Streams")?;
        for i in 0..u32::try_from(pdb.msf().stream_count()).unwrap_or(u32::MAX) {
            match pdb.msf().stream_size(i) {
                Some(size) => writeln!(out, "  {i:5}: {size:10} bytes")?,
                None => writeln!(out, "  {i:5}: (nil)")?,
            }
        }
        writeln!(out)?;
    }
    if o.sizes {
        sizes(out, pdb, &dbi)?;
    }
    if o.modules {
        writeln!(out, "Modules")?;
        for m in dbi.modules() {
            writeln!(out, "  [{:4}] {}", m.index, m.name_str())?;
            writeln!(out, "         obj: {}", s(m.object_name))?;
            for f in dbi.module_files(m.index).map_err(err)? {
                writeln!(out, "         src: {}", s(f))?;
            }
        }
        writeln!(out)?;
    }
    if o.contribs {
        writeln!(out, "Section contributions")?;
        for c in dbi.section_contribs().map_err(err)?.iter() {
            writeln!(
                out,
                "  {:04X}:{:08X} size {:8X} chars {:08X} module {} crcs {:08X} {:08X}",
                c.section.get(),
                c.offset.get(),
                c.size.get(),
                c.characteristics.get(),
                c.module_index.get(),
                c.data_crc.get(),
                c.reloc_crc.get()
            )?;
        }
        writeln!(out)?;
    }
    let records = pdb.symbol_records();
    if o.publics {
        writeln!(out, "Public symbols")?;
        for off in pdb.publics().map_err(err)?.address_map() {
            if let Some(Ok(Symbol::Public {
                flags,
                offset,
                segment,
                name,
            })) = turbonop_pdb::gsi::symbol_at(records, off.get()).map(|r| r.parse())
            {
                writeln!(
                    out,
                    "  {segment:04X}:{offset:08X} flags {flags:X} {}",
                    s(name)
                )?;
            }
        }
        writeln!(out)?;
    }
    let types = pdb.types().map_err(err)?;
    let tf = TypeFormatter { types };
    if o.globals {
        writeln!(out, "Global symbols")?;
        for h in pdb.globals().map_err(err)?.records() {
            if let Some(rec) = turbonop_pdb::gsi::symbol_at(records, (h.offset.get() - 1) as u32) {
                writeln!(out, "  {}", describe(&rec, &tf))?;
            }
        }
        writeln!(out)?;
    }
    if o.symbols || o.lines {
        let names = pdb.names().map_err(err)?;
        for m in dbi.modules() {
            let Some(stream) = pdb.module_stream(m).map_err(err)? else {
                continue;
            };
            writeln!(out, "Module {} ({})", m.index, m.name_str())?;
            if o.symbols {
                let mut depth = 0usize;
                for rec in stream.symbols() {
                    if kind::closes_scope(rec.kind) {
                        depth = depth.saturating_sub(1);
                    }
                    // (Indented by depth up to a point: a hostile stream can
                    // open scope after scope, and the output would grow as
                    // its square.)
                    let indent = if depth <= MAX_INDENT {
                        "  ".repeat(depth)
                    } else {
                        format!("{}[depth {depth}] ", "  ".repeat(MAX_INDENT))
                    };
                    writeln!(out, "  {:08X} {indent}{}", rec.offset, describe(&rec, &tf))?;
                    if kind::opens_scope(rec.kind) {
                        depth += 1;
                    }
                }
            }
            if o.lines {
                for block in stream.line_blocks() {
                    let file = stream
                        .file_checksum(block.file)
                        .and_then(|c| names.get(c.name))
                        .map(s)
                        .unwrap_or_default();
                    writeln!(
                        out,
                        "  lines {:04X}:{:08X}+{:X} {file}",
                        block.segment, block.offset, block.code_size
                    )?;
                    for l in block.lines {
                        writeln!(
                            out,
                            "    {:08X} line {}",
                            // (Both from the file: shown as they add up.)
                            block.offset.wrapping_add(l.offset.get()),
                            l.line()
                        )?;
                    }
                }
            }
            writeln!(out)?;
        }
    }
    if o.types {
        writeln!(out, "Types")?;
        for (ti, rec) in types.iter() {
            writeln!(
                out,
                "  {:#x} {} {}",
                ti.0,
                leaf::name(rec.kind),
                describe_type(ti, &rec, &tf)
            )?;
        }
        writeln!(out)?;
    }
    if o.ids {
        writeln!(out, "Ids")?;
        let ids = pdb.ids().map_err(err)?;
        for (ti, rec) in ids.iter() {
            let name = rec.name().map(s).unwrap_or_default();
            writeln!(out, "  {:#x} {} {name}", ti.0, leaf::name(rec.kind))?;
        }
        writeln!(out)?;
    }
    for name in &o.find {
        writeln!(out, "Lookup {name}")?;
        for g in pdb.find_globals(name).map_err(err)? {
            writeln!(out, "  global: {}", describe(&g, &tf))?;
        }
        if let Some(p) = pdb.find_public(name).map_err(err)? {
            writeln!(out, "  public: {}", describe(&p, &tf))?;
        }
        if let Some(ti) = types.find_udt(name) {
            writeln!(out, "  type:   {:#x} {}", ti.0, tf.name(ti))?;
            if let Some(udt) = types.record(ti).and_then(|r| r.udt()) {
                writeln!(out, "          size {}", udt.size)?;
                if let Some(fl) = types.record(udt.field_list) {
                    for f in fl.fields() {
                        writeln!(out, "          {}", describe_field(&f, &tf))?;
                    }
                }
            }
        }
    }
    for &(sec, off) in &o.addr {
        writeln!(out, "Address {sec:04X}:{off:08X}")?;
        if let Some((p, delta)) = pdb.public_at(sec, off).map_err(err)? {
            writeln!(
                out,
                "  public: {}+{delta:#x}",
                p.name().map(s).unwrap_or_default()
            )?;
        }
        if let Some(l) = pdb.line_at(sec, off).map_err(err)? {
            writeln!(out, "  line:   {}({})", l.file, l.line)?;
        }
    }
    Ok(())
}

/// The PDB at `path`, or (an image) the one `debug` names or that is found
/// for it.
fn pdb_of(
    path: &std::path::Path,
    debug: Option<&std::path::Path>,
    slice: turbonop_macho::SliceChoice,
) -> Result<turbonop_mmap::Mmap, String> {
    let show = |p: &std::path::Path| p.display().to_string();
    let map = turbonop_mmap::Mmap::open(path).map_err(|e| format!("{}: {e}", show(path)))?;
    if debug.is_none() && Pdb::parse(&map).is_ok() {
        return Ok(map);
    }
    let image = turbonop_image::AnyImage::parse_with(&map, slice)
        .map_err(|e| format!("{}: not a PDB, nor an image: {e}", show(path)))?;
    let (found, pdb) = turbonop_program::find_debug(path, &image, debug, slice)?;
    if Pdb::parse(&pdb).is_err() {
        return Err(format!(
            "{}: its debug information ({}) isn't a PDB (hexcavator dwarf reads DWARF)",
            show(path),
            show(&found)
        ));
    }
    Ok(pdb)
}

fn describe(rec: &turbonop_codeview::SymbolRecord<'_>, tf: &TypeFormatter<'_>) -> String {
    let name = kind::name(rec.kind);
    match rec.parse() {
        Ok(Symbol::Public {
            flags,
            offset,
            segment,
            name: n,
        }) => format!(
            "{name} [{segment:04X}:{offset:08X}] flags {flags:X} {}",
            s(n)
        ),
        Ok(Symbol::Procedure {
            offset,
            segment,
            len,
            ty,
            name: n,
            ..
        }) => {
            format!(
                "{name} [{segment:04X}:{offset:08X}] len {len:X} {} type {}",
                s(n),
                type_name(ty, tf)
            )
        }
        Ok(Symbol::Data {
            offset,
            segment,
            ty,
            name: n,
            ..
        }) => {
            format!(
                "{name} [{segment:04X}:{offset:08X}] {} : {}",
                s(n),
                type_name(ty, tf)
            )
        }
        Ok(Symbol::Udt { ty, name: n }) => format!("{name} {} = {}", s(n), tf.name(ty)),
        Ok(Symbol::Constant { ty, value, name: n }) => {
            format!("{name} {} = {value} : {}", s(n), tf.name(ty))
        }
        Ok(Symbol::Reference {
            symbol_offset,
            module,
            name: n,
            ..
        }) => {
            format!(
                "{name} {} (module {module}, offset {symbol_offset:X})",
                s(n)
            )
        }
        Ok(Symbol::RegisterRelative {
            offset,
            ty,
            register,
            name: n,
        }) => {
            format!(
                "{name} {} : {} at reg {register}{offset:+#x}",
                s(n),
                tf.name(ty)
            )
        }
        Ok(Symbol::Local { ty, flags, name: n }) => {
            format!("{name} {} : {} flags {flags:X}", s(n), tf.name(ty))
        }
        Ok(Symbol::Block {
            offset,
            segment,
            len,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] len {len:X}"),
        Ok(Symbol::Label {
            offset,
            segment,
            name: n,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] {}", s(n)),
        Ok(Symbol::Thunk {
            offset,
            segment,
            len,
            name: n,
            ..
        }) => format!("{name} [{segment:04X}:{offset:08X}] len {len:X} {}", s(n)),
        Ok(Symbol::ObjName { name: n, .. }) => format!("{name} {}", s(n)),
        Ok(Symbol::Compile3 {
            machine,
            frontend,
            backend,
            version,
            flags,
        }) => format!(
            "{name} machine {machine:#x} lang {} fe {}.{}.{}.{} be {}.{}.{}.{} {}",
            flags & turbonop_codeview::symbols::COMPILE3_LANGUAGE_MASK,
            frontend[0],
            frontend[1],
            frontend[2],
            frontend[3],
            backend[0],
            backend[1],
            backend[2],
            backend[3],
            s(version)
        ),
        Ok(Symbol::FrameProc {
            frame_size,
            callee_saved_size,
            flags,
            ..
        }) => {
            format!("{name} frame {frame_size:X} saved {callee_saved_size:X} flags {flags:X}")
        }
        Ok(Symbol::Section {
            section,
            rva,
            size,
            name: n,
            ..
        }) => format!("{name} {section} rva {rva:X} size {size:X} {}", s(n)),
        Ok(Symbol::CoffGroup {
            offset,
            segment,
            size,
            name: n,
            ..
        }) => {
            format!("{name} [{segment:04X}:{offset:08X}] size {size:X} {}", s(n))
        }
        Ok(Symbol::InlineSite { inlinee, .. }) => format!("{name} inlinee {:#x}", inlinee.0),
        Ok(Symbol::BuildInfo { id }) => format!("{name} {:#x}", id.0),
        Ok(Symbol::Register {
            ty,
            register,
            name: n,
        }) => format!("{name} {} : {} reg {register}", s(n), tf.name(ty)),
        Ok(Symbol::BpRelative {
            offset,
            ty,
            name: n,
        }) => format!("{name} {} : {} bp{offset:+#x}", s(n), tf.name(ty)),
        Ok(_) if name == "S_???" => format!("S_??? ({:#06x})", rec.kind),
        Ok(_) => name.to_string(),
        Err(e) => format!("{name} <{e}>"),
    }
}

fn type_name(ti: TypeIndex, tf: &TypeFormatter<'_>) -> String {
    tf.name(ti)
}

pub(crate) fn describe_type(
    ti: TypeIndex,
    rec: &turbonop_codeview::TypeRecord<'_>,
    tf: &TypeFormatter<'_>,
) -> String {
    if let Some(u) = rec.udt() {
        let fwd = if u.is_forward_ref() { " (forward)" } else { "" };
        return format!("{} size {}{fwd}", s(u.name), u.size);
    }
    match rec.kind {
        leaf::LF_FIELDLIST => format!("{} fields", rec.fields().count()),
        leaf::LF_POINTER
        | leaf::LF_MODIFIER
        | leaf::LF_ARRAY
        | leaf::LF_PROCEDURE
        | leaf::LF_MFUNCTION
        | leaf::LF_ARGLIST
        | leaf::LF_BITFIELD => tf.name(ti),
        _ => String::new(),
    }
}

fn describe_field(f: &Field<'_>, tf: &TypeFormatter<'_>) -> String {
    match f {
        Field::BaseClass { ty, offset, .. } => format!("base {} at {offset}", tf.name(*ty)),
        Field::VirtualBaseClass { ty, .. } => format!("virtual base {}", tf.name(*ty)),
        Field::Member {
            ty, offset, name, ..
        } => format!("+{offset:#x} {} : {}", s(name), tf.name(*ty)),
        Field::StaticMember { ty, name, .. } => format!("static {} : {}", s(name), tf.name(*ty)),
        Field::Method { count, name, .. } => format!("method {} ({count} overloads)", s(name)),
        Field::OneMethod {
            name,
            vtable_offset,
            ..
        } => match vtable_offset {
            Some(v) => format!("method {} (vtable +{v:#x})", s(name)),
            None => format!("method {}", s(name)),
        },
        Field::NestedType { ty, name } => format!("nested {} = {}", s(name), tf.name(*ty)),
        Field::Enumerate { value, name, .. } => format!("{} = {value}", s(name)),
        Field::VFuncTab { ty } => format!("vftable {}", tf.name(*ty)),
        Field::Index { ty } => format!("continued in {:#x}", ty.0),
        Field::Unknown { kind } => format!("<field {kind:#x}>"),
    }
}

/// Prints the same lines as `tools/diadump`, for comparison with DIA.
fn dia_format(out: &mut dyn Write, pdb: &Pdb<'_>) -> io::Result<()> {
    let dbi = pdb.dbi().map_err(err)?;
    let sections = pdb.sections().map_err(err)?;
    let names = pdb.names().map_err(err)?;
    let rva = |sec: u16, off: u32| pdb.rva(&sections, sec, off);
    for m in dbi.modules() {
        writeln!(out, "MODULE {}", m.name_str())?;
        let Some(stream) = pdb.module_stream(m).map_err(err)? else {
            continue;
        };
        // A line extends to the next line of its block (which may be at the
        // same address); the last line of a block extends to the first line
        // of the next block of the subsection if that is higher, or to the
        // end of the subsection's code. (This is how DIA computes lengths.)
        let blocks = stream.line_blocks();
        let mut i = 0;
        while i < blocks.len() {
            let key = (blocks[i].segment, blocks[i].offset, blocks[i].code_size);
            let first = i;
            while i < blocks.len()
                && (blocks[i].segment, blocks[i].offset, blocks[i].code_size) == key
            {
                i += 1;
            }
            let group = &blocks[first..i];
            for (bi, b) in group.iter().enumerate() {
                let next_block = group
                    .get(bi + 1)
                    .and_then(|n| n.lines.first())
                    .map(|l| l.offset.get());
                let file = stream
                    .file_checksum(b.file)
                    .and_then(|c| names.get(c.name))
                    .map(s)
                    .unwrap_or_default();
                for (j, l) in b.lines.iter().enumerate() {
                    let start = l.offset.get();
                    let end = match b.lines.get(j + 1) {
                        Some(n) => n.offset.get(),
                        None => next_block.filter(|&o| o > start).unwrap_or(key.2),
                    };
                    if let Some(r) = rva(key.0, key.1 + start) {
                        writeln!(
                            out,
                            "LINE {r:X} {:X} {} {file}",
                            end.saturating_sub(start),
                            l.line()
                        )?;
                    }
                }
            }
        }
        for rec in stream.symbols() {
            if let Ok(Symbol::Procedure {
                offset,
                segment,
                len,
                name,
                ..
            }) = rec.parse()
                && let Some(r) = rva(segment, offset)
            {
                writeln!(out, "FUNC {r:X} {len:X} {}", s(name))?;
            }
        }
    }
    let records = pdb.symbol_records();
    for off in pdb.publics().map_err(err)?.address_map() {
        if let Some(Ok(Symbol::Public {
            offset,
            segment,
            name,
            ..
        })) = turbonop_pdb::gsi::symbol_at(records, off.get()).map(|r| r.parse())
        {
            writeln!(out, "PUBLIC {segment:X}:{offset:X} {}", s(name))?;
        }
    }
    for h in pdb.globals().map_err(err)?.records() {
        if let Some(Ok(Symbol::Data {
            offset,
            segment,
            name,
            thread: false,
            ..
        })) =
            turbonop_pdb::gsi::symbol_at(records, (h.offset.get() - 1) as u32).map(|r| r.parse())
            && let Some(r) = rva(segment, offset)
        {
            writeln!(out, "DATA {r:X} {}", s(name))?;
        }
    }
    // DIA lists each UDT name once, with the size of its definition (or 0
    // if there is only a forward reference).
    let types = pdb.types().map_err(err)?;
    type UdtKey<'a> = (&'a [u8], u32);
    let mut udts: std::collections::BTreeMap<UdtKey<'_>, (&[u8], u64)> =
        std::collections::BTreeMap::new();
    for (ti, rec) in types.iter() {
        if let Some(u) = rec.udt().filter(|u| u.kind != leaf::LF_ENUM) {
            // Anonymous types without a unique name are each distinct.
            let anonymous = u.name.starts_with(b"<");
            if anonymous && u.is_forward_ref() {
                continue;
            }
            let key = (
                u.unique_name.unwrap_or(u.name),
                if anonymous { ti.0 } else { 0 },
            );
            let e = udts.entry(key).or_insert((u.name, 0));
            if !u.is_forward_ref() {
                e.1 = u.size;
            }
        }
    }
    for (name, size) in udts.into_values() {
        writeln!(out, "UDT {size:X} {}", s(name))?;
    }
    Ok(())
}
