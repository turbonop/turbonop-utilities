//! What differs between two images, or two PDBs, and why (the engine of
//! `hexcavator diff`): a build against the one before it, or a linker's
//! output against another's (turbonop-link's against link.exe's), down to
//! the byte.
//!
//! # Images
//!
//! One comparison, whatever the format. [`Report`] is a list of [`Part`]s;
//! which an image has, and in what order, its format says
//! (`tables::Tables::parts`). What every format has is compared once, over
//! the views every format gives (`turbonop_image::ImageView`, and the names
//! of `turbonop_program`):
//!
//! - `layout`: whether the images are identical; each range of bytes that
//!   differs, attributed to what holds it (a header's field, a section
//!   table's entry, a data directory, a function or datum); the headers,
//!   sections, and segments, field by field.
//! - `linkage`: the libraries, imports, exports, and the places the loader
//!   writes addresses into.
//! - `runtime`: unwind data, thread-local storage, initializers.
//! - `contents`: the functions and data by name: which are identical, which
//!   differ only where they refer to things that moved, which really
//!   differ, which have another name, are folded differently, or are in one
//!   image only.
//!
//! What a format's tables hold comes to these in one form (`tables`), from
//! `pe`, `elf`, `macho`, and `wasm`, which add the parts only their format
//! has (a load configuration, a dynamic table, load commands, globals...).
//!
//! An address is never compared as a number, but by what it is the address
//! of: `side` holds one image and the names of its addresses (`names`), and
//! says what a place is: a name both images have and how far into it, an
//! import, a stub. Where neither image has a name for it (a string literal,
//! a constant), `places` compares what is there. A function's code is
//! compared by its instructions, what they refer to aside, and then
//! reference by reference: `code` does so for x64 and ARM64, each access in
//! full, and `masked` for every other instruction set, WebAssembly's among
//! them; `fields` does what remains, bytes that aren't instructions.
//! Where it can't be told whether two places are the same, the comparison
//! says so ("where they refer to what only one image names"): it is neither
//! counted as the same nor as a difference.
//!
//! With [`Options::equivalent`], two links of the same inputs laid out
//! differently are compared: what is only layout is left out, and nothing
//! is guessed (no renames, no places taken as the same by their contents).
//!
//! # DWARF
//!
//! What it says, as a PDB's: units, types by what they are made of,
//! functions and variables, and lines (`dwarf`), wherever it is and in
//! whichever version, so that neither a renumbering nor another order of
//! units is a difference. Parts of an image's comparison, named as a PDB's
//! are.
//!
//! # PDBs
//!
//! Whether they say the same, not whether their bytes are: types and ids
//! compared as records whose indices name records (so a renumbering is no
//! difference), modules, section contributions and the section map, each
//! module's symbols (their offsets, which only say where they are, aside),
//! lines, checksums, and inlinee lines, the globals, the publics, and the
//! string table (`pdb`).

#[cfg(test)]
use turbonop_global_alloc as _;

mod code;
mod contents;
mod dwarf;
mod elf;
mod error;
mod fields;
mod images;
mod layout;
mod linkage;
mod load_config;
mod macho;
mod masked;
mod names;
mod pdb;
mod pe;
mod places;
mod runtime;
mod side;
mod tables;
mod wasm;

pub use error::Error;

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

/// What to compare, and how.
pub struct Options {
    pub a: PathBuf,
    pub b: PathBuf,
    pub debug: [Option<PathBuf>; 2],
    pub map: [Option<PathBuf>; 2],
    pub rows: usize,
    pub only: Option<Vec<String>>,
    /// Equivalence, not sameness (two links of the same inputs, laid out
    /// differently, as an incremental link and a full one): a reference
    /// to a stub (an unnamed `jmp` to a named place, as an incremental
    /// link's) is a reference to where it jumps.
    pub equivalent: bool,
}

impl Options {
    /// An error for an `-only` part this comparison doesn't have.
    pub fn check_parts(&self, known: &[&str]) -> Result<(), Error> {
        for p in self.only.iter().flatten() {
            if !known.contains(&p.as_str()) {
                return Err(Error::NoPart {
                    part: p.clone(),
                    known: known.iter().map(ToString::to_string).collect(),
                });
            }
        }
        Ok(())
    }

    /// Whether part `name` is to be compared.
    pub fn wants(&self, name: &str) -> bool {
        self.only
            .as_ref()
            .is_none_or(|o| o.iter().any(|p| p == name))
    }
}

/// One part of the comparison: its differences, the first few kept.
pub struct Part {
    pub key: &'static str,
    pub title: String,
    pub differences: usize,
    pub lines: Vec<String>,
    /// A line said whatever the differences (counts compared).
    pub summary: Vec<String>,
    /// Why it couldn't be compared, if it couldn't (nothing gives names to
    /// compare functions by, say): no difference seen then says nothing.
    pub not_compared: Option<String>,
    limit: usize,
}

impl Part {
    pub fn new(key: &'static str, title: impl Into<String>, limit: usize) -> Part {
        Part {
            key,
            title: title.into(),
            differences: 0,
            lines: Vec::new(),
            summary: Vec::new(),
            not_compared: None,
            limit,
        }
    }

    /// A difference.
    pub fn add(&mut self, line: impl Into<String>) {
        self.differences += 1;
        if self.lines.len() < self.limit {
            self.lines.push(line.into());
        }
    }

    /// A difference, its line made only if it is kept.
    pub fn add_with(&mut self, line: impl FnOnce() -> String) {
        self.differences += 1;
        if self.lines.len() < self.limit {
            self.lines.push(line());
        }
    }

    pub fn note(&mut self, line: impl Into<String>) {
        self.summary.push(line.into());
    }

    /// Compares two values of a named field.
    pub fn field<T: PartialEq + std::fmt::Display>(&mut self, name: &str, a: T, b: T) {
        if a != b {
            self.add(format!("{name}: {a} | {b}"));
        }
    }
}

/// The whole comparison.
pub struct Report {
    pub kind: &'static str,
    pub parts: Vec<Part>,
}

impl Report {
    /// Whether the two are the same, as far as was asked: no part differs,
    /// and each was compared, or every byte was, and is the same.
    pub fn identical(&self) -> bool {
        let same_bytes = || {
            let bytes = self.parts.iter().find(|p| p.key == "bytes");
            bytes.is_some_and(|p| p.not_compared.is_none())
        };
        self.parts.iter().all(|p| p.differences == 0)
            && (self.parts.iter().all(|p| p.not_compared.is_none()) || same_bytes())
    }

    /// The report as text.
    pub fn text(&self, o: &Options) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        let _ = writeln!(s, "a: {}", o.a.display());
        let _ = writeln!(s, "b: {}", o.b.display());
        if self.identical() {
            let _ = writeln!(
                s,
                "{}: the same",
                if self.kind == "pdb" {
                    "PDBs (logically)"
                } else {
                    "images"
                }
            );
        }
        for p in &self.parts {
            let _ = writeln!(s);
            if let Some(why) = &p.not_compared {
                let _ = writeln!(s, "{}: not compared: {why}", p.title);
            } else if p.differences == 0 {
                let _ = writeln!(s, "{}: the same", p.title);
            } else {
                let _ = writeln!(
                    s,
                    "{}: {} difference{}",
                    p.title,
                    p.differences,
                    if p.differences == 1 { "" } else { "s" }
                );
            }
            for l in &p.summary {
                let _ = writeln!(s, "  {l}");
            }
            for l in &p.lines {
                let _ = writeln!(s, "  {l}");
            }
            if p.differences > p.lines.len() {
                let _ = writeln!(
                    s,
                    "  ... and {} more (--limit 0 lists all)",
                    p.differences - p.lines.len()
                );
            }
        }
        s
    }

    /// The report as JSON.
    pub fn json(&self, o: &Options) -> Value {
        json!({
            "a": o.a.display().to_string(),
            "b": o.b.display().to_string(),
            "kind": self.kind,
            "identical": self.identical(),
            "parts": self.parts.iter().map(|p| json!({
                "part": p.key,
                "title": p.title,
                "differences": p.differences,
                "notCompared": p.not_compared,
                "summary": p.summary,
                "lines": p.lines,
            })).collect::<Vec<_>>(),
        })
    }
}

/// Whether `data` is a PDB (an MSF 7.00 file).
pub fn is_pdb(data: &[u8]) -> bool {
    data.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0")
}

fn open(path: &Path) -> Result<turbonop_mmap::Mmap, turbonop_program::Error> {
    turbonop_mmap::Mmap::open(path).map_err(turbonop_program::Error::io(path))
}

/// The ranges of bytes that differ between `x` and `y` (as far as both
/// go), those less than 8 apart joined, and how many bytes in all.
fn differing_ranges(x: &[u8], y: &[u8]) -> (Vec<(usize, usize)>, usize) {
    let n = x.len().min(y.len());
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    let mut differing = 0usize;
    while i < n {
        if x[i] == y[i] {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = i + 1;
        let mut j = i + 1;
        while j < n && j < end + 8 {
            if x[j] != y[j] {
                end = j + 1;
            }
            j += 1;
        }
        differing += x[start..end]
            .iter()
            .zip(&y[start..end])
            .filter(|(p, q)| p != q)
            .count();
        ranges.push((start, end));
        i = end;
    }
    (ranges, differing)
}

/// Compares `o.a` and `o.b`.
///
/// # Errors
///
/// If either can't be read, they aren't alike enough to compare, or what is
/// asked for isn't a part of the comparison.
pub fn compare(o: &Options, slice: turbonop_macho::SliceChoice) -> Result<Report, Error> {
    let a = open(&o.a)?;
    let b = open(&o.b)?;
    match (is_pdb(&a), is_pdb(&b)) {
        (true, true) => pdb::compare(&a, &b, o),
        (false, false) => images::compare(o, slice),
        _ => Err(Error::PdbAndNot),
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod equivalence_tests;

#[cfg(test)]
mod images_tests;
