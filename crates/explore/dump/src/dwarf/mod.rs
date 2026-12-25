//! A file's DWARF, as `llvm-dwarfdump` shows it: units and
//! their DIEs (`-info`, in llvm-dwarfdump's layout: each attribute's
//! value as it prints them, expressions, location and range lists, and
//! referenced types by name), line tables (`-lines`), address ranges
//! (`-aranges`), abbreviations (`-abbrev`), strings (`-str`), call frame
//! information (`-frames`: CIEs, FDEs, and their unwind rows), and a
//! summary of what is there (the default).
//!
//! The counterpart of [`crate::pdb`] for DWARF. The file is an ELF or Mach-O
//! image or object with its own DWARF, a separate debug file (a dSYM's
//! DWARF, a `.debug` file), or an image whose debug file is found as
//! [`turbonop_program::find_debug`] finds it.
//!
//! Every walk is bounded by the input: DIEs by their unit, nesting by
//! [`MAX_DEPTH`], type names by [`MAX_TYPE_DEPTH`], lists by their
//! sections.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;
use turbonop_image::ImageView;

use turbonop_core::Arch;
use turbonop_core::ErrorKind;
use turbonop_debuginfo::dwarf_backend::NO_DWARF;
use turbonop_dwarf::consts::*;
use turbonop_dwarf::spelling;
use turbonop_dwarf::{Abbrevs, Attr, Die, Reader, Sections, Unit, UnitSection, Value};

use turbonop_mmap::Mmap;

use crate::Error;

mod escape;
mod expressions;
mod find;
mod frames;
mod lists;
mod tables;
mod types;
mod values;
use escape::{block, escape, llvm_escaped, llvm_escaped_into, lossy};
pub use expressions::{BaseTypes, expression, expression_with, register_name};
use types::Types;
/// What to show, of which file.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// The sections, their sizes, and each unit.
    pub summary: bool,
    /// Each unit's DIEs and their attributes.
    pub info: bool,
    /// Each line table: its directories, files, and rows.
    pub lines: bool,
    /// `.debug_aranges`.
    pub aranges: bool,
    /// The abbreviation tables.
    pub abbrev: bool,
    /// `.debug_str`'s strings.
    pub str: bool,
    /// The call frame information.
    pub frames: bool,
    /// The DIEs of this name, and their children.
    pub find: Option<String>,
    /// The unit, function, and line at this address.
    pub lookup: Option<u64>,
    /// The debug file to read (else the file's own DWARF, or the debug
    /// file it names).
    pub debug: Option<String>,
    /// The file.
    pub file: Option<String>,
}

/// The deepest DIE nesting shown (deeper DIEs are counted, not shown).
pub const MAX_DEPTH: i64 = 256;

/// How deep a referenced type's name is followed.
pub const MAX_TYPE_DEPTH: usize = 16;

/// Where the dump is written as it goes (rather than all at the end: a
/// large file's DIEs are hundreds of megabytes of text), and the first
/// error writing it.
struct Spill<'o> {
    out: &'o mut dyn Write,
    error: Option<io::Error>,
}

/// How much text a dump holds before writing it out.
const SPILL_AT: usize = 1 << 20;

/// The file holding the DWARF to show: `-debug`'s, the file itself if it
/// has DWARF, or its debug file.
fn open(o: &Options, slice: turbonop_macho::SliceChoice) -> Result<(String, Mmap, Mmap), Error> {
    let file = o.file.as_deref().unwrap_or_default();
    let image = turbonop_member::open(file).map_err(Error::io(file))?;
    if let Some(d) = &o.debug {
        let map = turbonop_member::open(d).map_err(Error::io(d))?;
        return Ok((d.clone(), image, map));
    }
    if turbonop_debuginfo::dwarf_backend::DwarfInfo::parse_with(&image, slice).is_ok() {
        let again = turbonop_member::open(file).map_err(Error::io(file))?;
        return Ok((file.to_string(), image, again));
    }
    let parsed =
        turbonop_image::AnyImage::parse_with(&image, slice).map_err(Error::damaged(file))?;
    let (path, map) = turbonop_program::find_debug(Path::new(file), &parsed, None, slice)?;
    if turbonop_pdb::check(&map).is_ok() {
        return Err(Error::IsPdb {
            file: path.display().to_string(),
        });
    }
    Ok((path.display().to_string(), image, map))
}

/// Dumps what `o` asks for to `out`. The outer result is an output error;
/// the inner one, what is wrong with the file.
///
/// # Errors
///
/// `out`'s.
pub fn dump(
    out: &mut dyn Write,
    o: &Options,
    slice: turbonop_macho::SliceChoice,
) -> io::Result<Result<(), Error>> {
    let (path, image, debug) = match open(o, slice) {
        Ok(found) => found,
        Err(e) => {
            return match several(o, e, slice) {
                Ok(text) => out.write_all(text.as_bytes()).map(Ok),
                Err(e) => Ok(Err(e)),
            };
        }
    };
    let spill = Spill { out, error: None };
    match dump_one(o, &path, &image, &debug, Some(spill), slice) {
        Err(e) => Ok(Err(e)),
        Ok((_, Some(Spill { error: Some(e), .. }))) => Err(e),
        // (What is left of the text.)
        Ok((text, Some(spill))) => spill.out.write_all(text.as_bytes()).map(Ok),
        Ok((_, None)) => Ok(Ok(())),
    }
}

/// A Mach-O image without a dSYM: each object file of its debug map,
/// dumped in turn (as llvm-dwarfdump dumps each of several files). And a
/// static library: each of its objects that has DWARF.
fn several(o: &Options, why: Error, slice: turbonop_macho::SliceChoice) -> Result<String, Error> {
    let file = o.file.as_deref().unwrap_or_default();
    if o.debug.is_some() {
        return Err(why);
    }
    let data = turbonop_member::open(file).map_err(Error::io(file))?;
    if let Ok(image) = turbonop_image::AnyImage::parse_with(&data, slice)
        && let Some(library) = image.static_library()
    {
        let mut out = String::new();
        for m in library.members() {
            let name = format!("{file}({})", m.name());
            match dump_one(o, &name, m.image.data(), m.image.data(), None, slice) {
                Ok((text, _)) => out.push_str(&text),
                Err(Error::Damaged { error, .. }) if error.what == NO_DWARF => {}
                Err(e) => return Err(e),
            }
        }
        if out.is_empty() {
            return Err(Error::Damaged {
                file: file.to_string(),
                error: turbonop_core::Error::new(ErrorKind::BadMagic, 0, NO_DWARF),
            });
        }
        return Ok(out);
    }
    let Ok(opened) = turbonop_program::Opened::open_with(Path::new(file), None, slice) else {
        return Err(why);
    };
    if !opened.is_debug_map() {
        return Err(why);
    }
    let mut out = String::new();
    for (name, data) in opened.debug_map_files() {
        // (Each in full: an error in a later file shows nothing.)
        out.push_str(&dump_one(o, &name, data, data, None, slice)?.0);
    }
    Ok(out)
}

fn dump_one<'o>(
    o: &Options,
    path: &str,
    image: &[u8],
    debug: &[u8],
    spill: Option<Spill<'o>>,
    slice: turbonop_macho::SliceChoice,
) -> Result<(String, Option<Spill<'o>>), Error> {
    let info = turbonop_debuginfo::dwarf_backend::DwarfInfo::parse_with(debug, slice)
        .map_err(Error::damaged(path))?;
    let s = info.sections();
    let mut d = Dumper {
        s,
        arch: info.arch(),
        out: String::new(),
        spill,
        paths: std::cell::RefCell::new((usize::MAX, std::collections::HashMap::new())),
        index: std::rc::Rc::new(Index {
            units: Vec::new(),
            parents: Default::default(),
        }),
    };
    d.index = std::rc::Rc::new(Index {
        units: d.units(),
        parents: Default::default(),
    });
    if o.summary {
        d.summary(path, debug);
    }
    if o.info {
        d.info();
    }
    if let Some(name) = &o.find {
        d.find(name);
    }
    if let Some(addr) = o.lookup {
        d.lookup(addr);
    }
    if o.lines {
        d.lines();
    }
    if o.aranges {
        d.aranges();
    }
    if o.abbrev {
        d.abbrev();
    }
    if o.str {
        d.strings();
    }
    if o.frames {
        // (Call frame information is the image's, not the debug file's,
        // unless the debug file has .debug_frame.)
        d.frames(image, slice);
        if !std::ptr::eq(image.as_ptr(), debug.as_ptr()) {
            d.frames(debug, slice);
        }
    }
    Ok((d.out, d.spill))
}

struct Dumper<'d, 'o> {
    s: Sections<'d>,
    arch: Arch,
    out: String,
    /// Where to write `out` as it grows, if anywhere.
    spill: Option<Spill<'o>>,
    /// The files of a unit's line table that DIEs have named (by index),
    /// and the unit.
    paths: std::cell::RefCell<(usize, std::collections::HashMap<u64, Option<String>>)>,
    index: std::rc::Rc<Index<'d>>,
}

/// A unit, ready to read: its abbreviations and its first DIE's
/// attributes (which set its bases), and its line table.
pub struct Ready<'d> {
    /// The unit.
    pub unit: Unit<'d>,
    /// Its abbreviations.
    pub abbrevs: Abbrevs,
    line: Option<turbonop_dwarf::LineProgram<'d>>,
    comp_dir: Vec<u8>,
    /// Its `DW_AT_language`.
    pub language: Option<u64>,
}

/// Every unit of the file, ready to read, to find any DIE by its offset
/// (references across units, `DW_FORM_ref_addr`).
pub struct Index<'d> {
    /// The units, by section and offset.
    pub units: Vec<Ready<'d>>,
    /// Each unit's DIEs' parents, built when first asked for.
    parents: std::cell::RefCell<
        std::collections::HashMap<usize, std::rc::Rc<std::collections::HashMap<u64, u64>>>,
    >,
}

impl<'d> Index<'d> {
    /// The unit of `section` whose DIEs include `offset`.
    pub fn unit_of(&self, section: UnitSection, offset: u64) -> Option<usize> {
        let i = self
            .units
            .partition_point(|u| (u.unit.section, u.unit.offset) <= (section, offset));
        let i = i.checked_sub(1)?;
        let u = &self.units[i].unit;
        (u.section == section && u.contains(offset)).then_some(i)
    }

    /// The DIE an attribute of unit `from` refers to: its unit and offset.
    pub fn resolve(&self, from: usize, a: &Attr<'d>) -> Option<(usize, u64)> {
        let u = &self.units.get(from)?.unit;
        let off = u.reference(a)?;
        if a.form == DW_FORM_REF_ADDR {
            return Some((self.unit_of(UnitSection::Info, off)?, off));
        }
        Some((from, off))
    }

    /// The DIE at `offset` of unit `unit`'s section.
    pub fn node(&self, unit: usize, offset: u64) -> Option<types::Node<'d>> {
        let u = self.units.get(unit)?;
        let die = u.unit.entry(&u.abbrevs, offset)?;
        Some(types::Node { unit, die })
    }

    /// The parent of the DIE at `offset` of unit `unit`.
    pub fn parent(&self, unit: usize, offset: u64) -> Option<u64> {
        let map = {
            let mut all = self.parents.borrow_mut();
            std::rc::Rc::clone(
                all.entry(unit)
                    .or_insert_with(|| std::rc::Rc::new(self.build_parents(unit))),
            )
        };
        map.get(&offset).copied()
    }

    fn build_parents(&self, unit: usize) -> std::collections::HashMap<u64, u64> {
        let mut parents = std::collections::HashMap::new();
        let Some(u) = self.units.get(unit) else {
            return parents;
        };
        let mut stack: Vec<(i64, u64)> = Vec::new();
        let mut r = u.unit.dies();
        let mut attrs = Vec::new();
        while let Some(a) = r.next(&u.abbrevs) {
            let offset = r.offset;
            let depth = r.depth - i64::from(a.children);
            if r.attrs(&u.unit, a, &mut attrs).is_none() {
                break;
            }
            while stack.last().is_some_and(|&(d, _)| d >= depth) {
                stack.pop();
            }
            if let Some(&(_, p)) = stack.last() {
                parents.insert(offset, p);
            }
            if a.children {
                stack.push((depth, offset));
            }
        }
        parents
    }
}

impl<'d> Dumper<'d, '_> {
    fn units(&self) -> Vec<Ready<'d>> {
        let mut out = Vec::new();
        for section in [UnitSection::Info, UnitSection::Types] {
            for mut unit in Unit::iter(self.s, section, 0) {
                let Some(abbrevs) =
                    Abbrevs::parse(self.s.abbrev, unit.abbrev_offset, self.s.endian)
                else {
                    continue;
                };
                let mut r = unit.dies();
                let mut attrs = Vec::new();
                let mut comp_dir = Vec::new();
                let mut stmt = None;
                let mut language = None;
                if let Some(a) = r.next(&abbrevs)
                    && r.attrs(&unit, a, &mut attrs).is_some()
                {
                    unit.set_bases(&attrs);
                    for at in &attrs {
                        match at.name {
                            DW_AT_COMP_DIR => {
                                if let Some(sr) = unit.string(&at.value) {
                                    comp_dir = sr.bytes.to_vec();
                                }
                            }
                            DW_AT_STMT_LIST => stmt = unit.uint(&at.value),
                            DW_AT_LANGUAGE => language = unit.uint(&at.value),
                            _ => {}
                        }
                    }
                }
                let line = stmt
                    .and_then(|off| turbonop_dwarf::line_program(&self.s, off, unit.address_size));
                out.push(Ready {
                    unit,
                    abbrevs,
                    line,
                    comp_dir,
                    language,
                });
            }
        }
        // (Sorted, for finding a unit by offset.)
        out.sort_by_key(|u| (u.unit.section, u.unit.offset));
        out
    }

    fn summary(&mut self, path: &str, data: &[u8]) {
        let s = self.s;
        let _ = writeln!(
            self.out,
            "{path}: DWARF, {} bytes, {:?}, {}",
            data.len(),
            s.endian,
            self.arch.name()
        );
        let _ = writeln!(self.out, "\nsections:");
        for (name, bytes) in [
            ("info", s.info),
            ("types", s.types),
            ("abbrev", s.abbrev),
            ("line", s.line),
            ("str", s.str),
            ("line_str", s.line_str),
            ("str_offsets", s.str_offsets),
            ("addr", s.addr),
            ("ranges", s.ranges),
            ("rnglists", s.rnglists),
            ("loc", s.loc),
            ("loclists", s.loclists),
            ("aranges", s.aranges),
            ("pubnames", s.pubnames),
            ("pubtypes", s.pubtypes),
            ("names", s.names),
        ] {
            if !bytes.is_empty() {
                let _ = writeln!(self.out, "  .debug_{name:<12} {:>12} bytes", bytes.len());
            }
        }
        let index = std::rc::Rc::clone(&self.index);
        let units = &index.units;
        let _ = writeln!(self.out, "\n{} units:", units.len());
        let _ = writeln!(
            self.out,
            "  offset      version  type                   DIEs  name"
        );
        for u in units {
            let (count, name) = self.count_dies(u);
            let ut = spelling::unit_type(u64::from(u.unit.unit_type)).unwrap_or("DW_UT_?");
            let _ = writeln!(
                self.out,
                "  0x{:08x}  {:>7}  {:<21} {:>5}  {}",
                u.unit.offset, u.unit.version, ut, count, name
            );
        }
    }

    /// How many DIEs a unit has, and its first DIE's name.
    fn count_dies(&self, u: &Ready<'d>) -> (u64, String) {
        let mut r = u.unit.dies();
        let mut attrs = Vec::new();
        let mut n = 0u64;
        let mut name = String::new();
        while let Some(a) = r.next(&u.abbrevs) {
            if r.attrs(&u.unit, a, &mut attrs).is_none() {
                break;
            }
            if n == 0
                && let Some(v) = attrs.iter().find(|at| at.name == DW_AT_NAME)
            {
                name = u
                    .unit
                    .string(&v.value)
                    .map(|s| lossy(s.bytes))
                    .unwrap_or_default();
            }
            n += 1;
        }
        (n, name)
    }

    /// Writes out what the dump holds, if it is large, but for its last
    /// bytes (which the dump may look back at: a unit's last null entry).
    fn spill(&mut self) {
        if self.out.len() < SPILL_AT {
            return;
        }
        let Some(spill) = &mut self.spill else {
            return;
        };
        let mut cut = self.out.len() - 64;
        while !self.out.is_char_boundary(cut) {
            cut -= 1;
        }
        if spill.error.is_none()
            && let Err(e) = spill.out.write_all(&self.out.as_bytes()[..cut])
        {
            spill.error = Some(e);
        }
        self.out.drain(..cut);
    }

    fn info(&mut self) {
        let index = std::rc::Rc::clone(&self.index);
        let units = &index.units;
        if units.iter().any(|u| u.unit.section == UnitSection::Info) {
            self.out.push_str(".debug_info contents:\n");
        }
        let mut types_header = false;
        for (ui, u) in units.iter().enumerate() {
            if u.unit.section == UnitSection::Types && !types_header {
                self.out.push_str("\n.debug_types contents:\n");
                types_header = true;
            }
            self.unit_header(&u.unit);
            self.dies(ui, None);
        }
    }

    fn unit_header(&mut self, u: &Unit<'d>) {
        let kind = match u.unit_type {
            DW_UT_TYPE | DW_UT_SPLIT_TYPE => "Type Unit",
            DW_UT_PARTIAL => "Partial Unit",
            DW_UT_SKELETON => "Skeleton Unit",
            DW_UT_SPLIT_COMPILE => "Split Compile Unit",
            _ => "Compile Unit",
        };
        let initial = if u.dwarf64 { 12 } else { 4 };
        let length = u.end - u.offset - initial;
        let mut line = format!(
            "0x{:08x}: {kind}: length = 0x{:0w$x}, format = {}, version = 0x{:04x}",
            u.offset,
            length,
            if u.dwarf64 { "DWARF64" } else { "DWARF32" },
            u.version,
            w = if u.dwarf64 { 16 } else { 8 },
        );
        if u.version >= 5 {
            let _ = write!(
                line,
                ", unit_type = {}",
                spelling::unit_type(u64::from(u.unit_type)).unwrap_or("DW_UT_?")
            );
        }
        let _ = write!(
            line,
            ", abbr_offset = 0x{:04x}, addr_size = 0x{:02x}",
            u.abbrev_offset, u.address_size
        );
        if let Some(id) = u.dwo_id {
            let _ = write!(line, ", DWO_id = 0x{id:016x}");
        }
        if let Some((sig, at)) = u.type_signature() {
            let _ = write!(
                line,
                ", name = '', type_signature = 0x{sig:016x}, type_offset = 0x{:04x}",
                at - u.offset
            );
        }
        let _ = writeln!(self.out, "{line} (next unit at 0x{:08x})\n", u.end);
    }

    /// The unit's DIEs: all of them, or (`only`) those at and under the
    /// DIE offsets given.
    fn dies(&mut self, ui: usize, only: Option<&[u64]>) {
        let index = std::rc::Rc::clone(&self.index);
        let u = &index.units[ui];
        let types = Types::new(&index);
        let mut r = u.unit.dies();
        let mut attrs = Vec::new();
        let mut prev_end: Option<u64> = None;
        let mut depth_before: i64 = 0;
        // (With `only`: the depth of the DIE being shown, while under it.)
        let mut shown: Option<i64> = None;
        loop {
            self.spill();
            let before = r.depth;
            let Some(a) = r.next(&u.abbrevs) else { break };
            let offset = r.offset;
            // The null entries skipped (each ends one level of children).
            if let Some(end) = prev_end {
                let mut depth = depth_before;
                for at in end..offset {
                    depth -= 1;
                    if shown.is_some_and(|d| depth > d) || (only.is_none() && depth < MAX_DEPTH) {
                        let _ = writeln!(
                            self.out,
                            "0x{at:08x}: {}NULL\n",
                            "  ".repeat(usize::try_from(depth.max(0)).unwrap_or(0) + 1)
                        );
                    }
                    if shown.is_some_and(|d| depth <= d) {
                        shown = None;
                    }
                }
            }
            let _ = before;
            let depth = r.depth - i64::from(a.children);
            if r.attrs(&u.unit, a, &mut attrs).is_none() {
                break;
            }
            if let Some(list) = only
                && shown.is_none()
                && list.contains(&offset)
            {
                shown = Some(depth);
            }
            let show = match (only, shown) {
                (None, _) => depth < MAX_DEPTH,
                (Some(_), Some(d)) => depth >= d,
                (Some(_), None) => false,
            };
            if show {
                // (The attributes lent to the DIE, and taken back.)
                let die = Die {
                    offset,
                    tag: a.tag,
                    children: a.children,
                    attrs: std::mem::take(&mut attrs),
                    next: r.position(),
                };
                self.die(
                    ui,
                    u,
                    &types,
                    &die,
                    usize::try_from(depth.max(0)).unwrap_or(0),
                );
                attrs = die.attrs;
            }
            if let Some(d) = shown
                && depth <= d
                && !a.children
                && only.is_some_and(|l| l.contains(&offset))
            {
                shown = None;
            }
            prev_end = Some(r.position());
            depth_before = r.depth;
        }
        // The nulls at the end of the unit.
        if let Some(end) = prev_end {
            let mut depth = depth_before;
            let stop = u.unit.end;
            let data = self.unit_bytes(&u.unit);
            let mut at = end;
            while at < stop
                && depth > 0
                && data.get(usize::try_from(at).unwrap_or(usize::MAX)) == Some(&0)
            {
                depth -= 1;
                if only.is_none() || shown.is_some_and(|d| depth > d) {
                    let _ = writeln!(
                        self.out,
                        "0x{at:08x}: {}NULL\n",
                        "  ".repeat(usize::try_from(depth.max(0)).unwrap_or(0) + 1)
                    );
                }
                at += 1;
            }
            // (The unit's last null entry has no blank line after it.)
            if only.is_none()
                && self.out.ends_with(
                    "NULL

",
                )
            {
                self.out.pop();
            }
        }
    }

    fn unit_bytes(&self, u: &Unit<'d>) -> &'d [u8] {
        match u.section {
            UnitSection::Info => self.s.info,
            UnitSection::Types => self.s.types,
        }
    }

    fn die(
        &mut self,
        ui: usize,
        u: &Ready<'d>,
        types: &Types<'_, 'd>,
        die: &Die<'d>,
        depth: usize,
    ) {
        let _ = write!(self.out, "0x{:08x}: ", die.offset);
        spaces(&mut self.out, 2 * depth);
        match spelling::tag(u64::from(die.tag)) {
            Some(tag) => self.out.push_str(tag),
            None => {
                let _ = write!(self.out, "DW_TAG_unknown_{:x}", die.tag);
            }
        }
        self.out.push('\n');
        let indent = 12 + 2 * depth + 2;
        let low_pc = die.attr(DW_AT_LOW_PC).and_then(|a| self.address(u, a));
        for a in &die.attrs {
            spaces(&mut self.out, indent);
            match spelling::attribute(u64::from(a.name)) {
                Some(name) => self.out.push_str(name),
                None => {
                    let _ = write!(self.out, "DW_AT_unknown_{:x}", a.name);
                }
            }
            self.out.push_str("\t(");
            // (The value written straight to the output, which is lent out
            // for it.)
            let mut out = std::mem::take(&mut self.out);
            self.value_into(ui, u, types, die, a, low_pc, indent, &mut out);
            self.out = out;
            self.out.push_str(")\n");
        }
        self.out.push('\n');
    }

    /// A DIE's name, if it has one.
    fn die_name(&self, u: &Ready<'d>, offset: u64) -> Option<String> {
        let die = u.unit.entry(&u.abbrevs, offset)?;
        let a = die
            .attr(DW_AT_NAME)
            .or_else(|| die.attr(DW_AT_LINKAGE_NAME))?;
        u.unit.string(&a.value).map(|s| lossy(s.bytes))
    }

    /// A DIE's linkage name, else its name, from it or the DIEs its
    /// specification or abstract origin names (as LLVM's `findRecursively`),
    /// in any unit.
    fn linkage_or_name(&self, unit: usize, offset: u64, depth: usize) -> Option<String> {
        let node = self.index.node(unit, offset)?;
        let mut seen = vec![(unit, offset)];
        let name = self.find_recursively(
            &node,
            &[DW_AT_LINKAGE_NAME, DW_AT_MIPS_LINKAGE_NAME],
            &mut seen,
            depth,
        );
        if name.is_some() {
            return name;
        }
        seen.truncate(1);
        self.find_recursively(&node, &[DW_AT_NAME], &mut seen, depth)
    }

    /// A DWARF expression, operation by operation, as llvm-dwarfdump prints
    /// it (`DW_OP_reg7 RSP`, `DW_OP_consts +0, DW_OP_stack_value`).
    fn expression(&self, unit: &Unit<'d>, expr: &[u8]) -> String {
        let ui = self.index.unit_of(unit.section, unit.dies);
        let base = |rel: u64| -> Option<(u64, String)> {
            let ui = ui?;
            let at = unit.offset.checked_add(rel)?;
            let node = self.index.node(ui, at)?;
            let name = node
                .die
                .attr(DW_AT_NAME)
                .and_then(|a| unit.string(&a.value))
                .map(|s| lossy(s.bytes));
            Some((at, name.unwrap_or_default()))
        };
        expression_with(
            expr,
            self.s.endian,
            unit.address_size,
            unit.dwarf64,
            self.arch,
            0,
            &base,
        )
    }
}

/// Writes `n` spaces.
fn spaces(out: &mut String, n: usize) {
    out.extend(std::iter::repeat_n(' ', n));
}
