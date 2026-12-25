//! A ReadyToRun image's native code: its header, the methods it has code
//! of, with each one's functions, what the runtime must resolve before it
//! runs, and which IL its code is of; and the cells the runtime fills in.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::ops::Range;

use turbonop_clr::r2r::names::Namer;
use turbonop_clr::r2r::{self, Cell, NativeMethod, ReadyToRun, debug, exceptions};
use turbonop_clr::tables::AssemblyRefRow;
use turbonop_clr::{CliImage, Metadata};
use turbonop_mmap::Mmap;

use super::{hex, ranges, rows};

/// Dumps the native code of `image`, the file at `path`, whose own metadata
/// is `metadata`.
pub(super) fn dump(
    out: &mut dyn Write,
    path: &str,
    image: ReadyToRun<'_>,
    metadata: Option<&Metadata<'_>>,
) -> io::Result<()> {
    let files = components(path, &image);
    let mut image = image;
    for (index, file) in files.iter().enumerate() {
        if let Some(file) = file
            && let Ok(Some(cli)) = CliImage::parse_bytes(file)
        {
            // (What isn't its, or can't be read, names nothing.)
            if let Ok(metadata) = Metadata::parse(cli.metadata().data()) {
                image.name_component(index, metadata);
            }
        }
    }
    let image = &image;
    out.write_all(header(image).as_bytes())?;
    let namer = Namer::new(image, metadata);
    let cells = image.cells();
    let native = Native {
        image,
        namer: &namer,
        cells: &cells,
    };
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    rows(out, count(image.methods().len()), |n, text| {
        if let Some(m) = image.methods().get(n as usize - 1) {
            native.method(n, m, text);
        }
    })?;
    let mut text = String::new();
    for (n, s) in (1..).zip(image.imports()) {
        let _ = writeln!(
            text,
            "ImportSection[{n}] rva=0x{:x} size=0x{:x} type={} flags=0x{:x} cellsize={} cells={}",
            s.rva,
            s.size,
            s.ty,
            s.flags,
            s.cell_size,
            s.cells()
        );
    }
    out.write_all(text.as_bytes())?;
    rows(out, count(cells.len()), |n, text| {
        if let Some(c) = cells.get(n as usize - 1) {
            let _ = writeln!(
                text,
                "ImportCell[{n}] rva=0x{:x} section={} signature=0x{:x} {}",
                c.rva,
                c.section + 1,
                c.signature,
                native.cell(c)
            );
        }
    })
}

/// The files of a composite image's assemblies, which are beside it: they
/// have their metadata, which names what its code is of.
fn components(path: &str, image: &ReadyToRun<'_>) -> Vec<Option<Mmap>> {
    let find = |name: String| {
        let mut files = [".dll", ".exe"].iter();
        files.find_map(|extension| super::beside::open(path, &format!("{name}{extension}")))
    };
    image.component_names().into_iter().map(find).collect()
}

/// The header, its sections, the assemblies its manifest names, and what
/// of it can't be read.
fn header(image: &ReadyToRun<'_>) -> String {
    let mut out = String::new();
    let h = image.header();
    let (machine, system) = image.target();
    let _ = writeln!(
        out,
        "ReadyToRun version={}.{} flags=0x{:x} ({}) machine={}{} rva=0x{:x}",
        h.major_version,
        h.minor_version,
        h.flags,
        h.flag_names().join(", "),
        machine.short_name(),
        system.map_or_else(String::new, |s| format!(" {s}")),
        image.header_rva()
    );
    if let Some(owner) = image.owner() {
        let _ = writeln!(out, "  its native code is in {owner}");
    }
    for s in &h.sections {
        let _ = writeln!(
            out,
            "  section {} {} rva=0x{:x} size=0x{:x}",
            s.ty,
            r2r::section_name(s.ty).unwrap_or("unknown"),
            s.rva,
            s.size
        );
    }
    for problem in image.problems() {
        let _ = writeln!(out, "  damaged: {problem}");
    }
    for (n, c) in (1..).zip(image.components()) {
        let _ = writeln!(
            out,
            "Component[{n}] cliheader=0x{:x}+0x{:x} sections=0x{:x}+0x{:x}",
            c.cli_header.0, c.cli_header.1, c.sections.0, c.sections.1
        );
    }
    if let Some(md) = image.manifest() {
        for (rid, a) in md.tables().iter::<AssemblyRefRow>() {
            let _ = writeln!(
                out,
                "ManifestAssemblyRef[{rid}] version={}.{}.{}.{} key={} name={}",
                a.major_version,
                a.minor_version,
                a.build_number,
                a.revision_number,
                md.blob(a.public_key_or_token).map(hex).unwrap_or_default(),
                md.string(a.name)
            );
        }
    }
    out
}

/// What the lines of a native method are made of.
struct Native<'a, 'd> {
    image: &'a ReadyToRun<'d>,
    namer: &'a Namer<'a, 'd>,
    /// By address.
    cells: &'a [Cell],
}

impl Native<'_, '_> {
    /// Method `n`: its functions, its fixups, and where the code of each
    /// piece of its IL starts.
    fn method(&self, n: u32, m: &NativeMethod, out: &mut String) {
        let numbers = |r: &Range<u32>| ranges(r.clone().map(|f| f.saturating_add(1)));
        let _ = writeln!(
            out,
            "NativeMethod[{n}] functions={} cold={} {}",
            numbers(&m.functions),
            numbers(&m.cold),
            self.namer.native_method(m)
        );
        for f in self.image.functions_of(m) {
            let _ = match f.end {
                Some(end) => writeln!(
                    out,
                    "  function 0x{:x}+0x{:x} unwind=0x{:x}",
                    f.start,
                    end.saturating_sub(f.start),
                    f.unwind
                ),
                None => writeln!(out, "  function 0x{:x} unwind=0x{:x}", f.start, f.unwind),
            };
        }
        match self.image.fixups(m) {
            Ok(fixups) => {
                for (section, cell) in fixups {
                    let _ = writeln!(out, "  needs {}", self.fixup(section, cell));
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  needs undecodable: {e}");
            }
        }
        match exceptions::clauses(self.image, m) {
            Ok(clauses) => {
                for c in clauses {
                    if c.is_copy() {
                        let Range { start, end } = c.handler;
                        let _ = writeln!(out, "  copy of a finally +0x{start:x}..+0x{end:x}");
                        continue;
                    }
                    let _ = writeln!(
                        out,
                        "  try +0x{:x}..+0x{:x} {} handler +0x{:x}..+0x{:x}{}",
                        c.block.start,
                        c.block.end,
                        self.namer.handled(&m.method, c.kind),
                        c.handler.start,
                        c.handler.end,
                        if c.repeated { " (again)" } else { "" }
                    );
                }
            }
            Err(e) => {
                let _ = writeln!(out, "  exception clauses undecodable: {e}");
            }
        }
        let Ok(bounds) = debug::bounds(self.image, m.functions.start) else {
            return;
        };
        for b in bounds {
            let what = match b.source {
                debug::Source::Il(il) => format!("IL_{il:04x}"),
                debug::Source::Prolog => "prolog".into(),
                debug::Source::Epilog => "epilog".into(),
                debug::Source::Unknown => "no IL".into(),
            };
            let call = if b.call { " call" } else { "" };
            let _ = writeln!(out, "  at +0x{:x} {what}{call}", b.native);
        }
    }

    /// What cell `cell` of import section `section` is filled with.
    fn fixup(&self, section: u32, cell: u32) -> String {
        let found = self
            .image
            .imports()
            .get(section as usize)
            .and_then(|s| {
                let at = cell.checked_mul(u32::from(s.cell_size))?;
                s.rva.checked_add(at)
            })
            .and_then(|rva| {
                let first = self.cells.partition_point(|c| c.rva < rva);
                let mut there = self.cells[first..].iter().take_while(|c| c.rva == rva);
                there.find(|c| c.section == section)
            });
        found.map_or_else(|| "undecodable".into(), |c| self.cell(c))
    }

    fn cell(&self, cell: &Cell) -> String {
        match &cell.fixup {
            Some(fixup) => self.namer.fixup(fixup),
            None => "undecodable".into(),
        }
    }
}
