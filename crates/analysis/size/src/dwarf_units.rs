//! bloaty's `compileunits`: which compile unit each byte belongs to, from
//! the DWARF debug information (bloaty's `ReadDWARFCompileUnits`), for
//! ELF and Mach-O (the DWARF in the file, or in a separate debug file).
//!
//! A unit is charged the code and data its DIEs locate: `DW_AT_low_pc` /
//! `DW_AT_high_pc` pairs, range lists, and variables at fixed addresses
//! (sized by the symbol there); `.debug_aranges` entries; and the debug
//! information's own bytes: the unit, its abbreviations, line program,
//! strings, range and location lists, aranges and name-table entries,
//! and (DWARF 5) its contributions to the string-offset, address, range-
//! list, and location-list tables, which bloaty leaves unattributed.
//! The first unit to claim a byte keeps it. A skeleton unit (split DWARF)
//! goes by its `.dwo` file's name; the file itself isn't read.
//!
//! Where bloaty is wrong we are not: `DW_OP_addrx` locations (DWARF 5's
//! usual form) count, not only `DW_OP_addr`; range lists are relative to
//! the unit's base address, as the standard says (bloaty uses a DIE's own
//! `DW_AT_low_pc`, or for DWARF 5 the unit's address-table base); the
//! strings a unit's own name uses are charged to it (bloaty charges them
//! to an empty name); and strings include their terminating NUL.

use turbonop_hash::{Map as HashMap, Set};

use turbonop_dwarf::consts::*;
use turbonop_dwarf::{
    Abbrevs, Attr, Sections, StrSection, Unit, UnitSection, Value, aranges, contribution,
    line_header, line_program_len, name_sets,
};

use crate::rangemap::{DualMap, Label, Labels};

pub const MISSING_FILENAME: &str = "[DWARF is missing filename]";

/// Where each DWARF section starts in the input file.
#[derive(Default)]
struct Offsets {
    info: Option<u64>,
    types: Option<u64>,
    abbrev: Option<u64>,
    str: Option<u64>,
    line_str: Option<u64>,
    ranges: Option<u64>,
    rnglists: Option<u64>,
    loc: Option<u64>,
    loclists: Option<u64>,
    str_offsets: Option<u64>,
    addr: Option<u64>,
    line: Option<u64>,
    aranges: Option<u64>,
    pubnames: Option<u64>,
    pubtypes: Option<u64>,
}

/// Bytes a unit is charged: of the file, or of memory (start, end).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Charge {
    File(u64, u64),
    Memory(u64, u64),
}

/// Gathers what one unit is charged, in order, each charge once (its first:
/// the unit has the bytes then).
struct Charger<'m> {
    file_len: u64,
    /// See [`DwarfInput::code_at`].
    code_at: Option<u64>,
    /// See [`DwarfInput::moved`].
    moved: u64,
    /// See [`DwarfInput::first_section`].
    first_section: u64,
    /// See [`DwarfInput::thread_storage`].
    thread_storage: Option<u64>,
    /// See [`DwarfInput::data_at`].
    data_at: &'m [(u64, u64, u64)],
    charges: Vec<Charge>,
    seen: Set<Charge>,
}

impl<'m> Charger<'m> {
    fn new(input: &'m DwarfInput<'_>, file_len: u64) -> Self {
        Self {
            file_len,
            code_at: input.code_at,
            moved: input.moved,
            first_section: input.first_section,
            thread_storage: input.thread_storage,
            data_at: &input.data_at,
            charges: Vec::new(),
            seen: Set::default(),
        }
    }

    fn charge(&mut self, c: Charge) {
        if self.seen.insert(c) {
            self.charges.push(c);
        }
    }

    /// `len` bytes at `at` of a section that starts at `base` of the
    /// input (`None`: the section is not in the input, but in a separate
    /// debug file).
    fn file(&mut self, base: Option<u64>, at: u64, len: u64) {
        let Some(at) = base.and_then(|b| b.checked_add(at)) else {
            return;
        };
        let end = at.saturating_add(len).min(self.file_len);
        if at < end {
            self.charge(Charge::File(at, end));
        }
    }

    fn vm(&mut self, at: u64, len: u64) {
        if len == 0 {
            return;
        }
        // (A WebAssembly module's code: in its file, at its code section.)
        if let Some(code) = self.code_at {
            self.file(Some(code), at, len);
            return;
        }
        if at < self.first_section {
            return;
        }
        let at = at.saturating_add(self.moved);
        self.charge(Charge::Memory(at, at.saturating_add(len)));
    }

    /// A variable's `len` bytes at `at` (a WebAssembly module's: in its
    /// linear memory, in the file where its data segment is).
    fn data(&mut self, at: u64, len: u64) {
        if self.code_at.is_none() {
            return self.vm(at, len);
        }
        if let Some(&(addr, _, offset)) = self
            .data_at
            .iter()
            .find(|&&(addr, size, _)| at >= addr && at - addr < size)
        {
            self.file(Some(offset), at - addr, len);
        }
    }

    /// Charges what was gathered to `l`, and lets it go.
    fn charge_to(&mut self, l: Label, map: &mut DualMap, base: &DualMap) {
        charge_all(&self.charges, l, map, base);
        self.charges.clear();
        self.seen.clear();
    }
}

/// Labels the bytes `charges` says `l`, where they have no label yet.
fn charge_all(charges: &[Charge], l: Label, map: &mut DualMap, base: &DualMap) {
    for &c in charges {
        match c {
            Charge::File(start, end) => map.add_file(start, end, l, base),
            Charge::Memory(start, end) => map.add_vm(start, end, l, base),
        };
    }
}

/// The most bytes of units (or line programs) read at once, before what was
/// read is charged and let go: what bounds the charges held.
const READ_AT_ONCE: u64 = 16 << 20;

/// `items` in runs, in order, each of at most [`READ_AT_ONCE`] bytes by
/// `bytes` (or of one item).
fn runs<T>(items: &[T], bytes: impl Fn(&T) -> u64) -> Vec<&[T]> {
    let mut out = Vec::new();
    let (mut start, mut held) = (0, 0u64);
    for (i, item) in items.iter().enumerate() {
        let n = bytes(item);
        if i > start && held.saturating_add(n) > READ_AT_ONCE {
            out.push(&items[start..i]);
            (start, held) = (i, 0);
        }
        held = held.saturating_add(n);
    }
    if start < items.len() {
        out.push(&items[start..]);
    }
    out
}

/// How many units are held at once (each is some hundreds of bytes, and a
/// damaged file can have one in every eleven of its own).
const UNITS_AT_ONCE: usize = 1 << 14;

/// The units of `sections`, in order, in runs of [`UNITS_AT_ONCE`].
fn unit_runs<'d>(s: Sections<'d>, sections: &[UnitSection]) -> impl Iterator<Item = Vec<Unit<'d>>> {
    let mut units = sections
        .iter()
        .flat_map(move |&section| Unit::iter(s, section, 0));
    std::iter::from_fn(move || {
        let run: Vec<Unit<'d>> = units.by_ref().take(UNITS_AT_ONCE).collect();
        (!run.is_empty()).then_some(run)
    })
}

/// The abbreviation tables the units of `sections` name, by offset, each
/// read once, on every core (a damaged one left out).
fn abbrev_tables(s: &Sections<'_>, sections: &[UnitSection]) -> HashMap<u64, Abbrevs> {
    let mut wanted: Vec<u64> = sections
        .iter()
        .flat_map(|&section| Unit::iter(*s, section, 0))
        .map(|u| u.abbrev_offset)
        .collect();
    wanted.sort_unstable();
    wanted.dedup();
    let tables =
        turbonop_par::map_balanced(&wanted, 64, |&at| Abbrevs::parse(s.abbrev, at, s.endian));
    let tables = wanted.into_iter().zip(tables);
    tables.filter_map(|(at, t)| Some((at, t?))).collect()
}

/// A unit, its bases set, and what its own DIE says.
struct Root<'d> {
    unit: Unit<'d>,
    /// Its name, if it has one.
    name: String,
    /// Where its line program is (`DW_AT_stmt_list`), and that attribute's
    /// form.
    line: Option<(u64, u16)>,
}

/// `unit`'s [`Root`].
fn root<'d>(mut unit: Unit<'d>, tables: &HashMap<u64, Abbrevs>) -> Option<Root<'d>> {
    let abbrevs = tables.get(&unit.abbrev_offset)?;
    let mut dies = unit.dies();
    let top = dies.next(abbrevs)?;
    let mut attrs = Vec::new();
    dies.attrs(&unit, top, &mut attrs)?;
    unit.set_bases(&attrs);
    let line = attrs.iter().find(|a| a.name == DW_AT_STMT_LIST);
    Some(Root {
        name: name_of(&unit, &attrs).unwrap_or_default(),
        line: line.and_then(|a| Some((unit.uint(&a.value)?, a.form))),
        unit,
    })
}

/// A DWARF section: its name without the `.debug_`/`__debug_` prefix, its
/// contents (decompressed if need be), and where those start in the input
/// (`None` when they aren't the input's own bytes).
pub type DwarfSection<'d> = turbonop_debuginfo::decompress::DebugSection<'d>;

/// DWARF sections, each with where it starts in the input file (`None`
/// when it comes from a separate debug file: its bytes are not the
/// input's to charge).
pub struct DwarfInput<'d> {
    pub endian: turbonop_core::Endian,
    /// (name without its `.debug_`/`__debug_` prefix, bytes, offset).
    pub sections: Vec<DwarfSection<'d>>,
    /// A WebAssembly module's: its DWARF's addresses are its code
    /// section's offsets, and its code is in the file from here (it has no
    /// memory addresses of code; its variables', in linear memory, aren't
    /// the file's).
    pub code_at: Option<u64>,
    /// What to add to its addresses for the maps: where several images are
    /// mapped together (a universal file's), each is at its own.
    pub moved: u64,
    /// Where a linked image's first section is: nothing of the program lies
    /// before it. DWARF gives the functions the linker dropped addresses from
    /// 0 on, which in an image based at 0 are its headers'. 0 for an object.
    pub first_section: u64,
    /// What a thread-local variable's location is relative to: the address
    /// of the storage's initial values (ELF), or 0 (Mach-O, where it is a
    /// descriptor's address); none if there is no such storage.
    pub thread_storage: Option<u64>,
    /// A WebAssembly module's active data segments: each one's address in
    /// linear memory, its size, and where it is in the file (where its
    /// variables' bytes are).
    pub data_at: Vec<(u64, u64, u64)>,
    /// The linked ELF image (or its debug file) it is of, whose symbol table
    /// says whose the Rust statics are that no unit locates.
    pub elf: Option<&'d turbonop_elf::Elf<'d>>,
}

/// Charges code, data, and the DWARF's own bytes to compile units in
/// `map`. `sizes` gives symbol sizes by start address, for variables'
/// locations.
pub fn compile_units(
    input: &DwarfInput<'_>,
    sizes: &HashMap<u64, u64>,
    file_len: u64,
    labels: &mut Labels,
    map: &mut DualMap,
    base: &DualMap,
) {
    let mut s = Sections::new(input.endian);
    let mut off = Offsets::default();
    for (name, data, at) in &input.sections {
        let (name, at) = (*name, *at);
        if s.set(name, data) {
            let slot = match name {
                b"info" => &mut off.info,
                b"types" => &mut off.types,
                b"abbrev" => &mut off.abbrev,
                b"str" => &mut off.str,
                b"line_str" => &mut off.line_str,
                b"ranges" => &mut off.ranges,
                b"rnglists" => &mut off.rnglists,
                b"loc" => &mut off.loc,
                b"loclists" => &mut off.loclists,
                b"str_offsets" | b"str_offs" => &mut off.str_offsets,
                b"addr" => &mut off.addr,
                b"line" => &mut off.line,
                b"aranges" => &mut off.aranges,
                b"pubnames" => &mut off.pubnames,
                b"pubtypes" => &mut off.pubtypes,
                _ => continue,
            };
            *slot = at;
        }
    }
    if s.info.is_empty() {
        return;
    }
    let sections = [UnitSection::Info, UnitSection::Types];
    let tables = abbrev_tables(&s, &sections);
    let mut c = Charger::new(input, file_len);
    // The tables only a damaged reference to a unit leads to, read once too.
    let others: std::cell::RefCell<HashMap<u64, std::rc::Rc<Abbrevs>>> = Default::default();
    let name_at = |u: &Unit<'_>| -> Option<String> {
        if let Some(abbrevs) = tables.get(&u.abbrev_offset) {
            return top_name(u, abbrevs);
        }
        let known = others.borrow().get(&u.abbrev_offset).cloned();
        let abbrevs = match known {
            Some(a) => a,
            None => {
                let a = std::rc::Rc::new(Abbrevs::parse(s.abbrev, u.abbrev_offset, s.endian)?);
                others
                    .borrow_mut()
                    .insert(u.abbrev_offset, std::rc::Rc::clone(&a));
                a
            }
        };
        top_name(u, &abbrevs)
    };
    let mut names: HashMap<u64, Label> = HashMap::default();
    let mut unit_name = |labels: &mut Labels, info_offset: u64| -> Label {
        *names.entry(info_offset).or_insert_with(|| {
            let name = Unit::at(s, info_offset)
                .and_then(|u| name_at(&u))
                .unwrap_or_else(|| MISSING_FILENAME.into());
            labels.intern(&name)
        })
    };

    for e in aranges(s.aranges, s.endian) {
        let l = unit_name(labels, e.info_offset);
        let valid = e.address != 0
            && !(e.address_size == 4 && e.address == u64::from(u32::MAX))
            && e.address != u64::MAX;
        if valid {
            c.vm(e.address, e.length);
        }
        c.file(off.aranges, e.offset, e.size);
        c.charge_to(l, map, base);
    }
    // The sets' headers and terminators, to the unit too (bloaty leaves
    // them unattributed).
    for set in name_sets(s.aranges, s.endian) {
        let l = unit_name(labels, set.info_offset);
        c.file(off.aranges, set.offset, set.size);
        c.charge_to(l, map, base);
    }

    let mut stmt_names: HashMap<u64, String> = HashMap::default();
    let mut rust_units: Vec<String> = Vec::new();
    for units in unit_runs(s, &sections) {
        let roots = turbonop_par::map_balanced(&units, 64, |&u| root(u, &tables));
        let mut named: Vec<Root<'_>> = Vec::new();
        for mut root in roots.into_iter().flatten() {
            if let Some((sl, DW_FORM_SEC_OFFSET)) = root.line {
                if root.name.is_empty() {
                    root.name = stmt_names.get(&sl).cloned().unwrap_or_default();
                } else {
                    stmt_names.insert(sl, root.name.clone());
                }
            }
            if !root.name.is_empty() {
                named.push(root);
            }
        }
        // Each unit's charges gathered on every core, then charged in the
        // units' order (the first to claim a byte keeps it).
        let bytes = |r: &Root<'_>| r.unit.end.saturating_sub(r.unit.offset);
        for run in runs(&named, bytes) {
            let charges = turbonop_par::map_costed(
                run.len(),
                |i| bytes(&run[i]),
                |i| {
                    let mut c = Charger::new(input, file_len);
                    if let Some(abbrevs) = tables.get(&run[i].unit.abbrev_offset) {
                        charge_unit(&mut c, &run[i], abbrevs, sizes, &off);
                    }
                    c.charges
                },
            );
            for (root, charges) in run.iter().zip(charges) {
                if input.elf.is_some() && root.name.contains('@') {
                    rust_units.push(root.name.clone());
                }
                charge_all(&charges, labels.intern(&root.name), map, base);
            }
        }
    }

    if let Some(elf) = input.elf.filter(|_| !rust_units.is_empty()) {
        let units = rust_units.iter().map(String::as_str);
        for c in turbonop_debuginfo::rust_statics::statics(elf, units) {
            let l = labels.intern(&rust_units[c.compiland as usize]);
            let start = c.addr.saturating_add(input.moved);
            map.add_vm(start, start.saturating_add(c.size), l, base);
        }
    }

    for (data, at) in [(s.pubnames, off.pubnames), (s.pubtypes, off.pubtypes)] {
        for set in name_sets(data, s.endian) {
            let Some(u) = Unit::at(s, set.info_offset) else {
                continue;
            };
            let Some(name) = name_at(&u) else {
                continue;
            };
            let l = labels.intern(&name);
            c.file(at, set.offset, set.size);
            c.charge_to(l, map, base);
        }
    }
}

/// What the unit `root` is charged: its own bytes, and what its DIEs
/// locate and use (`abbrevs`: its abbreviations). `None` if its own DIE
/// can't be read.
fn charge_unit(
    c: &mut Charger<'_>,
    root: &Root<'_>,
    abbrevs: &Abbrevs,
    sizes: &HashMap<u64, u64>,
    off: &Offsets,
) -> Option<()> {
    let unit = &root.unit;
    let s = unit.sections();
    let mut attrs: Vec<Attr<'_>> = Vec::new();
    let mut dies = unit.dies();
    let top = dies.next(abbrevs)?;
    dies.attrs(unit, top, &mut attrs)?;
    let section = match unit.section {
        UnitSection::Info => off.info,
        UnitSection::Types => off.types,
    };
    c.file(section, unit.offset, unit.end - unit.offset);
    charge_strings(c, unit, &attrs, off);
    add_die(c, unit, &attrs, sizes, off);
    if let Some((sl, DW_FORM_SEC_OFFSET)) = root.line
        && let Some(len) = line_program_len(s.line, sl, s.endian)
    {
        c.file(off.line, sl, len);
        // (And the names of directories and files its header refers to.)
        if let Some(program) = line_header(s, sl, unit.address_size) {
            let files = program.files.iter().map(|f| f.name);
            for name in program.directories.iter().copied().chain(files) {
                for (section, at) in [(s.line_str, off.line_str), (s.str, off.str)] {
                    if let Some(within) = offset_within(section, name) {
                        c.file(at, within, name.len() as u64 + 1);
                    }
                }
            }
        }
    }
    c.file(off.abbrev, abbrevs.offset, abbrevs.len);
    // DWARF 5's per-unit tables belong to the unit whole.
    if unit.version >= 5 {
        for (present, data, base, header, at) in [
            (
                !s.str_offsets.is_empty(),
                s.str_offsets,
                unit.str_offsets_base,
                4,
                off.str_offsets,
            ),
            (!s.addr.is_empty(), s.addr, unit.addr_base, 4, off.addr),
            (
                !s.rnglists.is_empty(),
                s.rnglists,
                unit.rnglists_base,
                8,
                off.rnglists,
            ),
            (
                !s.loclists.is_empty(),
                s.loclists,
                unit.loclists_base,
                8,
                off.loclists,
            ),
        ] {
            if present && let Some((start, len)) = contribution(data, base, header, s.endian) {
                c.file(at, start, len);
            }
        }
    }
    while let Some(a) = dies.next(abbrevs) {
        if dies.attrs(unit, a, &mut attrs).is_none() {
            break;
        }
        charge_strings(c, unit, &attrs, off);
        let low = attrs
            .iter()
            .find(|x| x.name == DW_AT_LOW_PC)
            .and_then(|x| unit.uint(&x.value));
        let declaration = attrs
            .iter()
            .find(|x| x.name == DW_AT_DECLARATION)
            .and_then(|x| unit.uint(&x.value))
            .is_some_and(|v| v != 0);
        if low.is_some_and(|lo| !unit.is_valid_address(lo)) || declaration {
            // Discarded code, or a declaration: skip what it holds,
            // but for the strings and lists, which are its unit's in the
            // file all the same.
            add_lists(c, unit, &attrs, off, false);
            let held = |held: &[Attr<'_>]| {
                charge_strings(c, unit, held, off);
                add_lists(c, unit, held, off, false);
            };
            if dies.skip_children_with(unit, abbrevs, a, held).is_none() {
                break;
            }
        } else {
            add_die(c, unit, &attrs, sizes, off);
        }
    }
    Some(())
}

/// Where `part` starts in `section`, if it is a part of it.
fn offset_within(section: &[u8], part: &[u8]) -> Option<u64> {
    let at = part.as_ptr().addr().checked_sub(section.as_ptr().addr())?;
    (at < section.len()).then_some(at as u64)
}

/// bloaty's `inlines`: each unit's line table as spans of code, each
/// labeled `file:line` by the row that begins it (a span ends where a row
/// names another line, or its sequence ends). Discarded code's sequences
/// (at address 0) are left out.
pub fn inlines(input: &DwarfInput<'_>, labels: &mut Labels, map: &mut DualMap, base: &DualMap) {
    line_spans(input, labels, map, base, true);
}

/// Each span of code labeled by its source file (the `sourcefiles` source):
/// [`inlines`]'s spans, without their lines.
pub fn source_files(
    input: &DwarfInput<'_>,
    labels: &mut Labels,
    map: &mut DualMap,
    base: &DualMap,
) {
    line_spans(input, labels, map, base, false);
}

fn line_spans(
    input: &DwarfInput<'_>,
    labels: &mut Labels,
    map: &mut DualMap,
    base: &DualMap,
    with_line: bool,
) {
    let mut s = Sections::new(input.endian);
    for (name, data, _) in &input.sections {
        s.set(name, data);
    }
    let sections = [UnitSection::Info];
    let tables = abbrev_tables(&s, &sections);
    for units in unit_runs(s, &sections) {
        // Each unit's line program, and its size.
        let programs = turbonop_par::map_balanced(&units, 64, |&u| {
            let root = root(u, &tables)?;
            let (at, _) = root.line?;
            let len = line_program_len(s.line, at, s.endian).unwrap_or(0);
            Some((at, u.address_size, len))
        });
        let programs: Vec<(u64, u8, u64)> = programs.into_iter().flatten().collect();
        for run in runs(&programs, |p| p.2) {
            let spans = turbonop_par::map_costed(
                run.len(),
                |i| run[i].2,
                |i| program_spans(&s, run[i].0, run[i].1, with_line),
            );
            for spans in spans {
                for (start, end, name) in spans.spans {
                    let l = labels.intern(&spans.names[name]);
                    // (A WebAssembly module's code: in its file.)
                    match input.code_at {
                        Some(code) => map.add_file(
                            code.saturating_add(start),
                            code.saturating_add(end),
                            l,
                            base,
                        ),
                        None => map.add_vm(
                            start.saturating_add(input.moved),
                            end.saturating_add(input.moved),
                            l,
                            base,
                        ),
                    };
                }
            }
        }
    }
}

/// A line program's spans of code (start, end), each with the place in
/// `names` of its label.
struct Spans {
    names: Vec<String>,
    spans: Vec<(u64, u64, usize)>,
}

/// The spans of the line program at `at` (of a unit of `address_size`).
fn program_spans(s: &Sections<'_>, at: u64, address_size: u8, with_line: bool) -> Spans {
    // (The label before the first row's: none, the empty one.)
    let mut out = Spans {
        names: vec![String::new()],
        spans: Vec::new(),
    };
    let Some(program) = turbonop_dwarf::line_program(s, at, address_size) else {
        return out;
    };
    // Labels by their text, and by the rows' file and line (each made once).
    let mut by_name: HashMap<String, usize> = HashMap::default();
    by_name.insert(String::new(), 0);
    let mut by_row: HashMap<(u64, u64), usize> = HashMap::default();
    let mut start: Option<u64> = None;
    let mut last = 0;
    for row in program.rows.iter().filter(|r| !r.discarded) {
        let name = if row.end_sequence {
            last
        } else {
            let line = if with_line { row.line } else { 0 };
            *by_row.entry((row.file, line)).or_insert_with(|| {
                let mut name = program.file_name(row.file).unwrap_or_default();
                if with_line {
                    name = format!("{name}:{line}");
                }
                *by_name.entry(name).or_insert_with_key(|name| {
                    out.names.push(name.clone());
                    out.names.len() - 1
                })
            })
        };
        // (No label yet, or an empty one: a file without a name.)
        let labeled = !out.names[last].is_empty();
        match start {
            None => start = Some(row.address),
            Some(s) if row.end_sequence || (labeled && name != last) => {
                if row.address > s {
                    out.spans.push((s, row.address, last));
                }
                start = (!row.end_sequence).then_some(row.address);
            }
            Some(_) => {}
        }
        last = name;
    }
    out
}

/// A unit's name, as [`name_of`] gives it.
fn top_name(u: &Unit<'_>, abbrevs: &Abbrevs) -> Option<String> {
    let mut u = *u;
    let mut dies = u.dies();
    let a = dies.next(abbrevs)?;
    let mut attrs = Vec::new();
    dies.attrs(&u, a, &mut attrs)?;
    u.set_bases(&attrs);
    name_of(&u, &attrs)
}

/// A unit's name from its first DIE's attributes: `DW_AT_name`, or, for a
/// skeleton unit (split DWARF, whose names are in its `.dwo` file), that
/// file's.
fn name_of(u: &Unit<'_>, attrs: &[Attr<'_>]) -> Option<String> {
    [DW_AT_NAME, DW_AT_DWO_NAME, DW_AT_GNU_DWO_NAME]
        .iter()
        .find_map(|&name| {
            let a = attrs.iter().find(|a| a.name == name)?;
            u.string(&a.value).filter(|n| !n.bytes.is_empty())
        })
        .map(|n| String::from_utf8_lossy(n.bytes).into_owned())
}

/// The strings a DIE's attributes use, charged to the unit.
fn charge_strings(c: &mut Charger<'_>, unit: &Unit<'_>, attrs: &[Attr<'_>], off: &Offsets) {
    for a in attrs {
        if let Some(r) = unit.string(&a.value)
            && let Some((sec, at)) = r.at
        {
            let base = match sec {
                StrSection::Str => off.str,
                StrSection::LineStr => off.line_str,
            };
            c.file(base, at, r.bytes.len() as u64 + 1);
        }
    }
}

/// bloaty's `AddDIE`: the addresses and list bytes a DIE locates.
fn add_die(
    c: &mut Charger<'_>,
    unit: &Unit<'_>,
    attrs: &[Attr<'_>],
    sizes: &HashMap<u64, u64>,
    off: &Offsets,
) {
    let get = |n: u16| attrs.iter().find(|a| a.name == n);
    let low = get(DW_AT_LOW_PC).and_then(|a| unit.uint(&a.value));
    if let Some(lo) = low
        && let Some(hi) = get(DW_AT_HIGH_PC)
    {
        let size = match hi.value {
            Value::Addr(_) | Value::AddrIndex(_) => {
                unit.uint(&hi.value).and_then(|h| h.checked_sub(lo))
            }
            _ => unit.uint(&hi.value),
        };
        if let Some(size) = size {
            c.vm(lo, size);
        }
    }
    if let Some(loc) = get(DW_AT_LOCATION) {
        let thread_local = || {
            let at = unit.location_thread_local(&loc.value)?;
            c.thread_storage?.checked_add(at)
        };
        if let Some(addr) = unit.location_address(&loc.value).or_else(thread_local)
            && let Some(&size) = sizes.get(&addr)
        {
            c.data(addr, size);
        }
    }
    add_lists(c, unit, attrs, off, true);
}

/// The location and range lists a DIE uses, in the file; and, of one that
/// is `live` (not of discarded code), the addresses its ranges are.
fn add_lists(c: &mut Charger<'_>, unit: &Unit<'_>, attrs: &[Attr<'_>], off: &Offsets, live: bool) {
    let get = |n: u16| attrs.iter().find(|a| a.name == n);
    if unit.version < 5 {
        for loc in [DW_AT_LOCATION, DW_AT_FRAME_BASE]
            .into_iter()
            .filter_map(get)
        {
            if matches!(loc.form, DW_FORM_SEC_OFFSET | DW_FORM_DATA4 | DW_FORM_DATA8)
                && let Some(o) = unit.uint(&loc.value)
                && let Some(len) = unit.location_list_len(o)
            {
                c.file(off.loc, o, len);
            }
        }
    }
    let ranges = get(DW_AT_RANGES).or_else(|| {
        if unit.version < 5 {
            get(DW_AT_START_SCOPE)
        } else {
            None
        }
    });
    let Some(r) = ranges else { return };
    if unit.version >= 5 {
        let o = match r.value {
            Value::ListIndex(i) => unit.rnglist_offset(i),
            ref v => unit.uint(v),
        };
        if let Some(o) = o
            && let Some((list, len)) = unit.rnglist(o)
        {
            for (a, n) in list.into_iter().filter(|_| live) {
                c.vm(a, n);
            }
            c.file(off.rnglists, o, len);
        }
    } else if let Some(o) = unit.uint(&r.value)
        && let Some((list, len)) = unit.range_list(o, unit.low_pc)
    {
        for (a, n) in list.into_iter().filter(|_| live) {
            c.vm(a, n);
        }
        c.file(off.ranges, o, len);
    }
}
