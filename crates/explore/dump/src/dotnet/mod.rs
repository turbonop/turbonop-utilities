//! .NET assemblies and portable PDBs: their headers, every row of their
//! metadata's tables with what it names, methods' IL, resources, and a
//! ReadyToRun image's native code; and what a program compiled ahead of time
//! without its IL (Native AOT) keeps for its runtime.
//!
//! The lines are `tools/clr/ClrDump.cs`'s, which are System.Reflection.
//! Metadata's view of the same file: that is how they are checked. What
//! that doesn't decode (a resource's value, a PDB's custom debug
//! information, native code) is on lines of its own, which start with
//! [`MORE`].

use std::fmt::Write as _;
use std::io::{self, Write};

use turbonop_clr::heaps::{BlobIndex, GuidIndex};
use turbonop_clr::r2r::ReadyToRun;
use turbonop_clr::{CliImage, CodedIndex, Metadata, TableId, Token};
use turbonop_pe_image::ImageFile;

pub use turbonop_clr::pdb::is_metadata_file;

use crate::Error;

mod ahead;
mod beside;
mod bodies;
mod native;
mod pdb;
mod tables;

/// How a line starts that says more than System.Reflection.Metadata does.
pub const MORE: &str = "    = ";

/// What to show.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// The CLI header, the metadata's streams, and how many rows each table
    /// has.
    pub headers: bool,
    /// Every table's rows.
    pub tables: bool,
    /// Of the rows, only those of these tables, if there are any.
    pub only: Vec<TableId>,
    /// Under each method, its body: its handlers and its IL.
    pub il: bool,
    /// Under each resource in the file, its size, and the entries of a
    /// `.resources` file.
    pub resources: bool,
    /// The user strings: those that IL loads.
    pub strings: bool,
    /// A ReadyToRun image's native methods, and what each needs; a Native
    /// AOT program's functions and method tables.
    pub native: bool,
    /// After an assembly, its portable PDB: the one embedded in it, or
    /// beside it.
    pub pdb: bool,
}

impl Options {
    /// Everything.
    pub fn all() -> Self {
        Self {
            headers: true,
            tables: true,
            only: Vec::new(),
            il: true,
            resources: true,
            strings: true,
            native: true,
            pdb: true,
        }
    }

    /// What is shown unless something is asked for.
    pub fn usual() -> Self {
        Self {
            headers: true,
            ..Self::default()
        }
    }

    /// Whether nothing is asked for.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the rows of `table` are shown.
    fn shows(&self, table: TableId) -> bool {
        match (self.only.is_empty(), table) {
            (false, _) => self.only.contains(&table),
            // (What is asked for is under these tables' rows.)
            (true, TableId::MethodDef) => self.tables || self.il,
            (true, TableId::ManifestResource) => self.tables || self.resources,
            (true, _) if turbonop_clr::pdb::is_table(table) => self.tables || self.pdb,
            (true, _) => self.tables,
        }
    }
}

/// The table `name` is, in any case (`TypeDef`, `methoddef`), or by its
/// number (`0x02`).
pub fn table_named(name: &str) -> Option<TableId> {
    let number = name.strip_prefix("0x");
    let number = number.and_then(|n| u8::from_str_radix(n, 16).ok());
    if let Some(number) = number {
        return TableId::from_u8(number);
    }
    (0..64)
        .filter_map(TableId::from_u8)
        .find(|t| t.name().eq_ignore_ascii_case(name))
}

/// Dumps the assembly, netmodule, or portable PDB at `path`, whose bytes are
/// `data`. The outer result is an output error; the inner one is a problem
/// with the file.
///
/// # Errors
///
/// `out`'s.
pub fn dump(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    data: &[u8],
) -> io::Result<Result<(), Error>> {
    if is_metadata_file(data) {
        return match Metadata::parse(data) {
            Ok(metadata) => {
                let assembly = beside::assembly(path, &metadata);
                let assembly = assembly.as_ref().map(|a| CliImage::parse_bytes(a));
                let assembly = assembly.and_then(|a| a.ok().flatten());
                let types = assembly.as_ref().map(CliImage::metadata);
                dump_metadata(out, options, path, None, &metadata, types).map(Ok)
            }
            Err(e) => Ok(Err(Error::damaged(path)(e))),
        };
    }
    match CliImage::parse_bytes(data) {
        Ok(Some(cli)) => {
            if options.headers {
                out.write_all(header(&cli).as_bytes())?;
            }
            dump_metadata(out, options, path, Some(&cli), cli.metadata(), None).map(Ok)
        }
        // (A composite image needn't have a CLI header.)
        Ok(None) => match composite(data) {
            Ok(Some(image)) => native::dump(out, path, image, None).map(Ok),
            Ok(None) => native_aot(out, options, path, data),
            Err(e) => Ok(Err(Error::damaged(path)(e))),
        },
        Err(e) if is_pe(data) => Ok(Err(Error::damaged(path)(e))),
        Err(_) => native_aot(out, options, path, data),
    }
}

/// Dumps what `data` is if .NET compiled it ahead of time, without any IL
/// (Native AOT): nothing else that has no CLI header is .NET's.
fn native_aot(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    data: &[u8],
) -> io::Result<Result<(), Error>> {
    let asked = Options {
        il: false,
        pdb: false,
        only: Vec::new(),
        ..options.clone()
    };
    // (What is asked for of what only an assembly has.)
    if asked.is_empty() || !options.only.is_empty() {
        let is_one = turbonop_image::AnyImage::parse(data)
            .is_ok_and(|image| turbonop_native_aot::NativeAot::find(&image).is_some());
        return Ok(Err(match is_one {
            true => Error::NativeAot { file: path.into() },
            false => Error::NotManaged { file: path.into() },
        }));
    }
    match ahead::dump(out, &asked, data) {
        Some(written) => written.map(Ok),
        None => Ok(Err(Error::NotManaged { file: path.into() })),
    }
}

/// Whether `data` says that it is a PE image, damaged or not.
fn is_pe(data: &[u8]) -> bool {
    turbonop_mz::MzFile::parse(data)
        .ok()
        .and_then(|mz| mz.new_header())
        .is_some_and(|h| h.kind == turbonop_mz::NewHeaderKind::Pe)
}

/// The native code of a composite ReadyToRun image, if `data` is one.
fn composite(data: &[u8]) -> turbonop_core::Result<Option<ReadyToRun<'_>>> {
    match ImageFile::parse(data) {
        Ok(pe) => ReadyToRun::read(&pe, None, None),
        // (What is no PE image is no damaged one either.)
        Err(_) => Ok(None),
    }
}

/// The CLI header.
fn header(cli: &CliImage<'_>) -> String {
    let mut out = String::new();
    let h = cli.header();
    let extent = |d: turbonop_clr::Directory| format!("0x{:x}+0x{:x}", d.rva, d.size);
    let _ = writeln!(
        out,
        "cor20 runtime={}.{} flags=0x{:08x} entrypoint=0x{:08x}",
        h.major_runtime_version, h.minor_runtime_version, h.flags, h.entry_point
    );
    let _ = writeln!(
        out,
        "cor20 metadata={} resources={} strongname={}",
        extent(h.metadata),
        extent(h.resources),
        extent(h.strong_name_signature)
    );
    let _ = writeln!(
        out,
        "cor20 codemanager={} vtablefixups={} eatjumps={} managednative={}",
        extent(h.code_manager_table),
        extent(h.vtable_fixups),
        extent(h.export_address_table_jumps),
        extent(h.managed_native_header)
    );
    out
}

/// The metadata's version, its heaps, its tables, and a PDB's id.
fn streams(md: &Metadata<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "metadata version={}", md.version());
    for (name, heap) in [
        ("String", &b"#Strings"[..]),
        ("UserString", b"#US"),
        ("Guid", b"#GUID"),
        ("Blob", b"#Blob"),
    ] {
        let (offset, mut size) = md.stream(heap).map_or((0, 0), |s| (s.offset, s.size));
        if name == "String" {
            // (Without the padding at its end.)
            size = u32::try_from(md.strings().unpadded_len()).unwrap_or(size);
        }
        let offset = if size == 0 { 0 } else { offset };
        let _ = writeln!(out, "heap {name} offset=0x{offset:x} size=0x{size:x}");
    }
    let tables_at = md.tables_stream().map_or(0, |s| s.offset);
    for (table, rows) in md.row_counts() {
        let layout = md.tables().layout(table);
        let _ = writeln!(
            out,
            "table {} rows={rows} rowsize={} offset=0x{:x}",
            table_name(table),
            layout.row_size,
            tables_at.saturating_add(layout.offset)
        );
    }
    if let Some(p) = md.pdb() {
        let id = hex(&p.id);
        let _ = writeln!(out, "pdb id={id} entrypoint={}", token(p.entry_point));
    }
    out
}

fn dump_metadata(
    out: &mut dyn Write,
    options: &Options,
    path: &str,
    cli: Option<&CliImage<'_>>,
    md: &Metadata<'_>,
    types: Option<&Metadata<'_>>,
) -> io::Result<()> {
    if options.headers {
        out.write_all(streams(md).as_bytes())?;
    }
    tables::dump(out, options, cli, md, types)?;
    if options.strings {
        let mut text = String::new();
        for (offset, s) in md.user_strings().iter() {
            let quoted = turbonop_clr::names::quote_utf16(s.units());
            let _ = writeln!(text, "US 0x{offset:x} {quoted}");
        }
        out.write_all(text.as_bytes())?;
    }
    if options.native
        && let Some(cli) = cli
    {
        match cli.native_image() {
            Ok(Some(image)) => native::dump(out, path, image, Some(md))?,
            Ok(None) => {}
            Err(e) => writeln!(out, "ReadyToRun undecodable: {e}")?,
        }
    }
    if options.pdb
        && let Some(cli) = cli
    {
        beside::dump_pdb(out, options, path, cli.pe(), md)?;
    }
    Ok(())
}

/// The rows of a table each written by `row`, on every core, and in order.
fn rows(out: &mut dyn Write, count: u32, row: impl Fn(u32, &mut String) + Sync) -> io::Result<()> {
    /// The rows of one text: many enough to be worth a core, few enough
    /// that a big table's text isn't all in memory at once.
    const BLOCK: u32 = 256;
    const AT_ONCE: usize = 256;
    let starts: Vec<u32> = (0..count).step_by(BLOCK as usize).collect();
    for starts in starts.chunks(AT_ONCE) {
        let texts = turbonop_par::map(starts, 1, |&start| {
            let mut text = String::new();
            for rid in start + 1..=start.saturating_add(BLOCK).min(count) {
                row(rid, &mut text);
            }
            text
        });
        for text in texts {
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

fn token(t: Token) -> String {
    format!("0x{:08x}", if t.is_null() { 0 } else { t.0 })
}

fn coded(c: CodedIndex) -> String {
    match c.is_null() {
        true => token(Token(0)),
        false => token(c.token_or_null()),
    }
}

fn row_token(table: TableId, rid: u32) -> String {
    token(Token::new(table, rid))
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn blob(md: &Metadata<'_>, b: BlobIndex) -> String {
    md.blob(b).map(hex).unwrap_or_default()
}

fn guid(md: &Metadata<'_>, g: GuidIndex) -> String {
    match md.guids().get(g) {
        Ok(Some(g)) => g.to_string(),
        _ => "null".into(),
    }
}

/// Row numbers, runs of them as `first-last`; `-`, if there are none.
fn ranges(rids: impl IntoIterator<Item = u32>) -> String {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for rid in rids {
        match runs.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(rid) => *last = rid,
            _ => runs.push((rid, rid)),
        }
    }
    let one = |&(first, last): &(u32, u32)| match first == last {
        true => first.to_string(),
        false => format!("{first}-{last}"),
    };
    let all: Vec<String> = runs.iter().map(one).collect();
    match all.is_empty() {
        true => "-".into(),
        false => all.join(","),
    }
}

/// What was decoded, or that it can't be.
fn or_undecodable(r: turbonop_core::Result<String>) -> String {
    r.unwrap_or_else(|_| "undecodable".into())
}

/// `True` or `False`, as .NET writes them.
fn boolean(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// A table's name, as System.Reflection.Metadata has it.
fn table_name(t: TableId) -> &'static str {
    match t {
        TableId::FieldRVA => "FieldRva",
        TableId::ENCLog => "EncLog",
        TableId::ENCMap => "EncMap",
        t => t.name(),
    }
}
