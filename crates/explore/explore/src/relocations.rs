//! What the loader patches when it loads an image, and what that costs (see
//! [`turbonop_size::relocations`]).

use std::path::Path;

use serde::Serialize;
use turbonop_image::{AnyImage, ImageView};
use turbonop_macho::SliceChoice;
use turbonop_size::relocations::{
    Relocations, image_symbols, merge_symbols, pointer_tables, relocations,
};

use crate::{Address, Error, Session};

/// Which image, and how much to list.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// The image.
    pub image: &'a Path,
    /// Its debug information, if it isn't to be found. (None is needed: it
    /// names more.)
    pub debug: Option<&'a Path>,
    /// How many rows of each breakdown to give, at most.
    pub limit: usize,
    /// Whether to list every relocation too.
    pub list: bool,
}

/// An image's relocations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// How many there are.
    pub count: usize,
    /// The bytes of the tables that hold them.
    pub bytes: u64,
    /// The size of an address in the image.
    pub word: u8,
    /// Those tables.
    pub tables: Vec<Table>,
    /// Whose symbols name what is patched and pointed to.
    pub symbols_from: SymbolsFrom,
    /// How many of each of the following there are (they are given to the
    /// limit).
    pub type_count: usize,
    /// As above.
    pub section_count: usize,
    /// As above.
    pub symbol_count: usize,
    /// As above.
    pub target_count: usize,
    /// As above.
    pub pointer_table_count: usize,
    /// By type.
    pub types: Vec<Row>,
    /// By the section each patches.
    pub sections: Vec<Row>,
    /// By the data or code each patches.
    pub symbols: Vec<Row>,
    /// By what each points to.
    pub targets: Vec<Row>,
    /// The data whose pointers offsets could replace.
    pub pointer_tables: Vec<PointerTable>,
    /// Every relocation, if it was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list: Option<Vec<Relocation>>,
}

/// Whose symbols name what relocations patch and point to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SymbolsFrom {
    /// The debug information's.
    Debug,
    /// The image's own symbol table.
    Image,
}

/// A table of relocations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Table {
    /// Its name.
    pub name: String,
    /// Its size.
    pub size: u64,
    /// How many relocations it holds.
    pub entries: u64,
}

/// A row of a breakdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    /// What its relocations have in common.
    pub name: String,
    /// How many there are.
    pub count: u64,
    /// Their share of the tables.
    pub bytes: u64,
}

/// Data that holds pointers, which offsets could replace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PointerTable {
    /// Its name.
    pub name: String,
    /// How many pointers it holds.
    pub pointers: u64,
    /// What their relocations take.
    pub relocation_bytes: u64,
    /// What offsets would save of the data itself.
    pub narrower_bytes: u64,
}

/// A relocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Relocation {
    /// The address it patches, relative to the image's start.
    pub rva: Address,
    /// Its type.
    #[serde(rename = "type")]
    pub kind: String,
    /// The address it points to, if it is known.
    pub target: Option<Address>,
    /// The symbol it binds, if it binds one.
    pub symbol: Option<String>,
    /// Whether it only moves with the image.
    pub relative: bool,
    /// The data or code it patches.
    #[serde(rename = "in")]
    pub patched: Option<String>,
    /// What it points to: the symbol it binds, or that (or the section) its
    /// target is in.
    pub to: Option<String>,
}

/// The names of addresses: (start, end, name), by start.
pub type Named = (u64, u64, String);

/// What the loader patches in an image.
///
/// # Errors
///
/// An image that can't be read; debug information that is given, or found,
/// and can't be.
pub fn compute(session: &Session, request: &Request<'_>) -> Result<Response, Error> {
    session.check()?;
    let path = request.image;
    let map = turbonop_mmap::Mmap::open(path).map_err(|error| turbonop_program::Error::Io {
        path: path.to_path_buf(),
        error,
    })?;
    let image = AnyImage::parse_with(&map, session.slice()).map_err(|error| {
        turbonop_program::Error::Format {
            path: path.to_path_buf(),
            error,
        }
    })?;
    // The debug information's symbols, if any is found; else the image's.
    let debug_symbols = match session.open(path, request.debug) {
        Ok(opened) => {
            let program = opened.program()?;
            let mut v: Vec<Named> = program
                .symbols()?
                .iter()
                .filter(|s| s.size.vm > 0)
                .map(|s| (s.addr, s.addr.saturating_add(s.size.vm), s.name.clone()))
                .collect();
            v.sort_by_key(|s| s.0);
            // (And the debug file's symbol table, a stripped image's
            // statics among them.)
            Some(merge_symbols(
                v,
                debug_file_symbols(&program.debug, session.slice()),
            ))
        }
        Err(Error::Program(turbonop_program::Error::NoDebug { .. })) if request.debug.is_none() => {
            None
        }
        Err(e) => return Err(e),
    };
    session.check()?;
    Ok(response(
        &Summary::new(&image, debug_symbols),
        request.limit,
        request.list,
    ))
}

/// An image's relocations, and the names of what they patch and point to.
struct Summary {
    relocs: Relocations,
    symbols: Vec<Named>,
    /// Whether those are the debug information's.
    from_debug: bool,
    sections: Vec<Named>,
}

impl Summary {
    /// Of `image`, named by `debug_symbols`, or else the image's own.
    fn new(image: &AnyImage<'_>, debug_symbols: Option<Vec<Named>>) -> Self {
        let from_debug = debug_symbols.is_some();
        // (The image's own where the debug information has none.)
        let own = demangled(image_symbols(image), image);
        let symbols = match debug_symbols {
            Some(d) => merge_symbols(d, own),
            None => own,
        };
        let mut sections: Vec<Named> = image
            .sections()
            .iter()
            .filter(|s| s.vm_size > 0)
            .map(|s| {
                (
                    s.address,
                    s.address.saturating_add(s.vm_size),
                    String::from_utf8_lossy(s.name).into_owned(),
                )
            })
            .collect();
        sections.sort_by_key(|s| s.0);
        Self {
            relocs: relocations(image),
            symbols,
            from_debug,
            sections,
        }
    }
}

fn response(s: &Summary, limit: usize, listed: bool) -> Response {
    let list = &s.relocs.list;
    let patched = |ranges: &[Named], i: usize| within(ranges, list[i].addr).map(str::to_string);
    let types = breakdown(s, |i| Some(list[i].kind.clone()));
    let sections = breakdown(s, |i| patched(&s.sections, i));
    let symbols = breakdown(s, |i| patched(&s.symbols, i));
    let targets = breakdown(s, |i| target_name(s, i));
    let pointers = pointer_tables(&s.relocs, &s.symbols, 2);
    let rows = |rows: Rows| -> Vec<Row> {
        rows.into_iter()
            .take(limit)
            .map(|(name, count, bytes)| Row {
                name,
                count,
                bytes: whole(bytes),
            })
            .collect()
    };
    Response {
        count: list.len(),
        bytes: s.relocs.total(),
        word: s.relocs.word,
        tables: s
            .relocs
            .tables
            .iter()
            .map(|t| Table {
                name: t.name.clone(),
                size: t.size,
                entries: t.entries,
            })
            .collect(),
        symbols_from: if s.from_debug {
            SymbolsFrom::Debug
        } else {
            SymbolsFrom::Image
        },
        type_count: types.len(),
        section_count: sections.len(),
        symbol_count: symbols.len(),
        target_count: targets.len(),
        pointer_table_count: pointers.len(),
        types: rows(types),
        sections: rows(sections),
        symbols: rows(symbols),
        targets: rows(targets),
        pointer_tables: pointers
            .iter()
            .take(limit)
            .map(|t| PointerTable {
                name: t.name.clone(),
                pointers: t.pointers,
                relocation_bytes: whole(t.relocations),
                narrower_bytes: t.narrower,
            })
            .collect(),
        list: listed.then(|| {
            let one = |(i, r): (usize, &turbonop_size::relocations::Relocation)| Relocation {
                rva: Address(r.addr),
                kind: r.kind.clone(),
                target: r.target.map(Address),
                symbol: r.symbol.clone(),
                relative: r.relative,
                patched: patched(&s.symbols, i),
                to: target_name(s, i),
            };
            list.iter().enumerate().map(one).collect()
        }),
    }
}

/// The symbol table of the file the DWARF is in (a separate debug file's,
/// which keeps what stripping the image removed), demangled.
pub(crate) fn debug_file_symbols(
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    slice: SliceChoice,
) -> Vec<Named> {
    let Some(data) = debug
        .dwarf()
        .map(turbonop_debuginfo::dwarf_backend::DwarfInfo::file_data)
    else {
        return Vec::new();
    };
    match AnyImage::parse_with(data, slice) {
        Ok(file) if file.elf().is_some() => demangled(image_symbols(&file), &file),
        _ => Vec::new(),
    }
}

/// The image's own symbols' names as their sources name them: demangled,
/// by whichever scheme mangled each (Microsoft's, Itanium's, Rust's,
/// Swift's), and C names as they are (Mach-O's less their `_`).
pub(crate) fn demangled(mut symbols: Vec<Named>, image: &AnyImage<'_>) -> Vec<Named> {
    let c_prefix = image.symbol_prefix();
    let mut d = turbonop_demangle::Demangler::new();
    for s in &mut symbols {
        s.2 = d.source_name(&s.2, turbonop_demangle::msvc::flags::NO_PTR64, c_prefix);
    }
    symbols
}

/// A symbol's name demangled, by whichever scheme mangled it, or as it is.
fn demangle(name: &str) -> String {
    turbonop_demangle::Demangler::new()
        .demangle(name, turbonop_demangle::msvc::flags::NO_PTR64)
        .unwrap_or_else(|| name.to_string())
}

/// The one of `ranges` (by start) holding `at`.
fn within(ranges: &[Named], at: u64) -> Option<&str> {
    turbonop_size::relocations::containing(ranges, at).map(|i| ranges[i].2.as_str())
}

/// Bytes (a sum of shares of tables), rounded to whole ones.
#[allow(clippy::cast_possible_truncation)] // (No more than the image's size.)
fn whole(b: f64) -> u64 {
    b.round().max(0.0) as u64
}

/// A breakdown: (name, count, bytes), largest first.
type Rows = Vec<(String, u64, f64)>;

fn breakdown(s: &Summary, key: impl Fn(usize) -> Option<String>) -> Rows {
    let mut by: std::collections::HashMap<String, (u64, f64)> = std::collections::HashMap::new();
    for (i, r) in s.relocs.list.iter().enumerate() {
        let k = key(i).unwrap_or_else(|| "(none)".to_string());
        let e = by.entry(k).or_default();
        e.0 += 1;
        e.1 += s.relocs.share(r);
    }
    let mut rows: Rows = by.into_iter().map(|(k, (n, b))| (k, n, b)).collect();
    rows.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    rows
}

/// What relocation `i` points to: the symbol it binds, or the symbol (or
/// else section) its target is in.
fn target_name(s: &Summary, i: usize) -> Option<String> {
    let r = &s.relocs.list[i];
    if let Some(sym) = &r.symbol {
        return Some(demangle(sym));
    }
    let t = r.target?;
    within(&s.symbols, t)
        .or_else(|| within(&s.sections, t))
        .map(str::to_string)
}
