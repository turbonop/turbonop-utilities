//! The data sources, written once for every format: a format says what its
//! files are made of ([`Format`]: which parts the file and memory have, and
//! whose addresses are whose) and what each image in one names
//! ([`Image`]: symbols, table entries, code, debug information), in its own
//! terms; what each source makes of it is here.
//!
//! An input is one or more images: an executable, an object, a library's
//! members, a universal file's images. An image is asked in its own
//! addresses and offsets; [`Input`] says where those are in the maps and in
//! the input.

use std::borrow::Cow;
use std::cell::OnceCell;

use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView};
use turbonop_listing::disasm::Reference;
use turbonop_program_model::frames;

use crate::attached::Attached;
use crate::charging::{self, LeaveOut, Named};
use crate::crates::Crates;
use crate::dwarf_units::{self, DwarfInput};
use crate::naming;
use crate::rangemap::{DualMap, Label, Labels, Starts};
use crate::remainder;
use crate::sources::{Maps, Source, UNMAPPED};

/// The parts a format divides its files and their memory into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    /// A library's own structures. (An architecture or an input file owns
    /// these too; to every other source they are themselves.)
    Archive,
    /// The `segments` source.
    Segments,
    /// What no segment has, and the base map names all the same.
    Unsegmented,
    /// The `sections` source.
    Sections,
    /// What is no symbol's, unit's, or line's, whatever those say: named
    /// before they are.
    Headers,
    /// What a source other than `segments` calls what it doesn't name.
    Fallback,
}

/// Where a part is: its memory, if it is loaded (start, size, at the maps'
/// addresses), and its bytes (start, end, in the input).
pub(crate) type Extent = (Option<(u64, u64)>, (u64, u64));

/// What a format says of a file of its own.
pub(crate) trait Format<'d> {
    /// Gives `add` each of the ranges of `part`, by name: the first to have
    /// a byte keeps it.
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent));

    /// The images in it.
    fn inputs(&self) -> Vec<Input<'_, 'd>>;

    fn architectures(&self) -> Vec<Architecture>;

    /// Where things that are not sections begin that padding doesn't run on
    /// into, in the input.
    fn starts(&self) -> Vec<u64> {
        Vec::new()
    }

    /// The library it is, or that says there is none, where a file says.
    fn library(&self) -> Option<&str> {
        None
    }

    /// The files after an image, in its file.
    fn attached(&self) -> Option<Attached> {
        None
    }

    /// Whether a short gap is what is before it's padding (as bloaty has
    /// it), and not its section's.
    fn absorbs_padding(&self) -> bool {
        true
    }
}

/// One architecture's part of the input.
pub(crate) struct Architecture {
    pub name: String,
    /// Its bytes (start, end).
    pub bytes: (u64, u64),
    /// Its memory (each start and end, at the maps' addresses).
    pub memory: Vec<(u64, u64)>,
}

/// One image of the input.
pub(crate) struct Input<'a, 'd> {
    pub image: &'a (dyn Image<'d> + 'a),
    /// Where it starts in the input.
    pub offset: u64,
    /// Added to its addresses in the maps, where several images have the
    /// same.
    pub moved: u64,
    /// The addresses in the maps that are its (start, end).
    pub memory: (u64, u64),
    /// Its name, if it is a library's member.
    pub member: Option<String>,
}

impl Input<'_, '_> {
    /// `[start, start + size)` of the image's bytes, clamped to it, in the
    /// input.
    pub fn file(&self, start: u64, size: u64) -> (u64, u64) {
        let len = self.image.data().len() as u64;
        let start = start.min(len);
        (
            self.offset + start,
            self.offset + start + size.min(len - start),
        )
    }

    /// Whether its code and debug information are as they will be loaded:
    /// not an object's, whose relocations are still to be applied.
    fn is_relocated(&self) -> bool {
        self.member.is_none() && self.image.is_relocated()
    }
}

/// Where something is: in the image's memory, or in its file alone (start,
/// end).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Memory(u64, u64),
    File(u64, u64),
}

/// A byte of the image's memory, or of its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum At {
    Memory(u64),
    File(u64),
}

/// What a symbol is called.
#[derive(Clone, Debug)]
pub(crate) enum Name<'d> {
    /// As the symbol table has it.
    Raw(Cow<'d, [u8]>),
    /// As it is shown, whatever the source.
    Shown(Cow<'d, str>),
    /// As the symbol so numbered (an earlier one) is.
    Same(usize),
    /// It names nothing (an assembler's label for a section's start).
    None,
}

/// What an image names.
#[derive(Clone, Debug)]
pub(crate) struct Symbol<'d> {
    pub name: Name<'d>,
    pub place: Place,
    /// Its address as the image's [`Crates`] know it, if they do.
    pub address: Option<u64>,
    /// Whether it is a function, all of it code in memory.
    pub is_function: bool,
    /// See [`Named::strong`].
    pub strong: bool,
}

/// An entry of a table that describes something else: a symbol's entry, or
/// its name; a relocation; a function's unwind information.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    /// Where what it describes is.
    pub of: At,
    /// Where it is in the image's file.
    pub at: u64,
    pub size: u64,
    /// Whether it says where a section starts, not what is there.
    pub of_section: bool,
}

impl Entry {
    pub fn new(of: At, at: u64, size: u64) -> Self {
        Self {
            of,
            at,
            size,
            of_section: false,
        }
    }
}

/// Gives `add` what in the linked ELF or Mach-O image `data` describes a
/// function by itself (see [`frames::descriptions`]).
pub(crate) fn descriptions(data: &[u8], add: &mut dyn FnMut(Entry)) {
    let Ok(image) = AnyImage::parse(data) else {
        return;
    };
    for d in frames::descriptions(&image) {
        if let Some(at) = image.address_to_offset(d.address) {
            add(Entry::new(At::Memory(d.function), at, d.size));
        }
    }
}

/// Memory whose data code refers to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Loaded {
    pub start: u64,
    pub end: u64,
    /// The linker's table of addresses: every line's that uses one of them,
    /// so no line's.
    pub is_pointers: bool,
}

/// An object's part of an image's memory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Piece {
    pub start: u64,
    pub end: u64,
    /// Which object's it is, by a number of its own.
    pub object: u32,
    /// What its bytes that nothing names are called; `None`: as its
    /// section's are.
    pub rest: Option<Label>,
}

/// What each source needs of an image.
pub(crate) trait Image<'d> {
    /// Its file.
    fn data(&self) -> &'d [u8];

    /// Whether its addresses are 64 bits.
    fn is_wide(&self) -> bool;

    /// See [`Input::is_relocated`].
    fn is_relocated(&self) -> bool {
        true
    }

    /// What it names: where two are at one address, the first is that
    /// byte's.
    fn symbols(&self) -> Vec<Symbol<'_>>;

    /// What its debug information says each object contributed, in order of
    /// their starts, for `source`, one that names symbols. Empty: nothing
    /// says.
    fn pieces(&self, _source: Source, _crates: &Crates, _labels: &mut Labels) -> Vec<Piece> {
        Vec::new()
    }

    /// Whether it is linked, and its symbol table has been removed (what is
    /// left names only what it exports).
    fn is_stripped(&self) -> bool {
        false
    }

    /// Whether its names, though it isn't stripped as [`Image::is_stripped`]
    /// has it, are only what is left of them (its exports').
    fn is_inferred(&self) -> bool {
        false
    }

    /// What its separate debug file names, if it has one with a symbol
    /// table: for a stripped image.
    fn debug_symbols(&self) -> Option<Vec<Symbol<'_>>> {
        None
    }

    /// `name`, a symbol's, as C++'s ABI has it (Mach-O puts a `_` before).
    fn abi_name<'n>(&self, name: &'n [u8]) -> &'n [u8] {
        name
    }

    /// What `source` (the crates, or the mangled names) calls a symbol whose
    /// name is only known as it is shown, if anything else.
    fn name_for(
        &self,
        _source: Source,
        _crates: &Crates,
        _shown: &str,
        _address: Option<u64>,
    ) -> Option<String> {
        None
    }

    /// Gives `add` the entries of its tables.
    fn entries(&self, _add: &mut dyn FnMut(Entry)) {}

    /// The memory whose data its code may refer to, and be charged for.
    fn loaded(&self) -> Vec<Loaded> {
        Vec::new()
    }

    /// Its bytes at `[start, end)` of its memory (fewer, if they end
    /// before).
    fn bytes(&self, _start: u64, _end: u64) -> Option<&'d [u8]> {
        None
    }

    /// Its debug information: a separate debug file's, then its own.
    /// `offset`, `moved`: see [`Input`].
    fn dwarf(&self, offset: u64, moved: u64) -> Vec<DwarfInput<'_>>;

    /// What something other than DWARF (a source map) says of `source`, one
    /// that DWARF would: whose each place is.
    fn stated(&self, _source: Source, _labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        None
    }

    /// The sizes of the variables its DWARF locates, by address, if not its
    /// symbols'.
    fn sizes(&self) -> Option<HashMap<u64, u64>> {
        None
    }

    /// Functions (start and end in its file) whose first bytes DWARF gives
    /// no one: all of each is its unit's.
    fn whole_functions(&self) -> Vec<(u64, u64)> {
        Vec::new()
    }
}

/// An input, and what more than one step asks of it.
struct Asked<'a, 'd> {
    input: Input<'a, 'd>,
    symbols: OnceCell<Vec<Symbol<'a>>>,
}

impl<'a> Asked<'a, '_> {
    /// What names the input's memory: its debug file's symbols, if it is
    /// stripped, then its own.
    fn symbols(&self) -> &[Symbol<'a>] {
        self.symbols.get_or_init(|| {
            let image = self.input.image;
            let own = image.symbols();
            if !image.is_stripped() {
                return own;
            }
            let mut all = image.debug_symbols().unwrap_or_default();
            // (What is left in a stripped image's own says where its
            // functions are, not where they end.)
            all.extend(own.into_iter().filter(|s| !s.is_function));
            all
        })
    }

    fn named(&self) -> Vec<Named<'_>> {
        self.symbols()
            .iter()
            .filter_map(|s| {
                let Place::Memory(start, end) = s.place else {
                    return None;
                };
                Some(Named {
                    start,
                    end,
                    name: match &s.name {
                        Name::Raw(n) => self.input.image.abi_name(n),
                        _ => b"",
                    },
                    strong: s.strong,
                })
            })
            .collect()
    }

    fn address(&self, a: u64) -> u64 {
        a.saturating_add(self.input.moved)
    }
}

/// The maps, as they are built.
struct Builder<'a, 'd> {
    format: &'a dyn Format<'d>,
    inputs: Vec<Asked<'a, 'd>>,
    file_name: &'a str,
    crates: &'a Crates,
    len: u64,
    labels: Labels,
    base: DualMap,
    attached: Option<Attached>,
    /// See [`Maps::inferred`].
    inferred: bool,
}

/// Labels `[start, end)` of the file: translated through `base` when
/// there is one (a source), directly when not (the base itself).
fn add_file(
    map: &mut DualMap,
    (start, end): (u64, u64),
    label: Label,
    base: Option<&DualMap>,
    len: u64,
) {
    let end = end.min(len);
    if start >= end {
        return;
    }
    match base {
        Some(b) => {
            map.add_file(start, end, label, b);
        }
        None => map.file.add(start, end, label),
    }
}

/// Adds the bytes of `attached`, as one, to `map`, which is the base or what
/// names its bytes.
fn attached_into(attached: Option<&Attached>, labels: &mut Labels, map: &mut DualMap, len: u64) {
    if let Some(attached) = attached {
        attached.parts(None, &mut |name, bytes| {
            add_file(map, bytes, labels.intern(name), None, len);
        });
    }
}

/// Adds `part` of `format` to `map`.
fn part_into(
    format: &dyn Format<'_>,
    part: Part,
    labels: &mut Labels,
    map: &mut DualMap,
    base: Option<&DualMap>,
    len: u64,
) {
    format.parts(part, &mut |name, (memory, (start, end))| {
        let label = labels.intern(name);
        match memory {
            Some((at, size)) => {
                let bytes = end.min(len).saturating_sub(start);
                map.add_range(at, size.min(u64::MAX - at), start, bytes, label);
            }
            None => add_file(map, (start, end), label, base, len),
        }
    });
}

impl<'d> Builder<'_, 'd> {
    fn part_into(&mut self, part: Part, map: &mut DualMap) {
        part_into(
            self.format,
            part,
            &mut self.labels,
            map,
            Some(&self.base),
            self.len,
        );
    }

    /// `source`'s map.
    fn source(&mut self, source: Source) -> DualMap {
        let mut map = DualMap::default();
        match source {
            Source::InputFiles => {
                let l = self.labels.intern(self.file_name);
                map.fill_from(&self.base, |_| l);
                return map;
            }
            Source::Libraries if let Some(library) = self.format.library() => {
                let l = self.labels.intern(library);
                map.fill_from(&self.base, |_| l);
                return map;
            }
            Source::Archs => {
                for a in self.format.architectures() {
                    let l = self.labels.intern(&a.name);
                    add_file(&mut map, a.bytes, l, Some(&self.base), self.len);
                    for (start, end) in a.memory {
                        map.add_vm(start, end, l, &self.base);
                    }
                }
                self.part_into(Part::Fallback, &mut map);
                self.unmapped_into(source, &mut map);
                return map;
            }
            _ => self.part_into(Part::Archive, &mut map),
        }
        match source {
            Source::Segments => {
                self.part_into(Part::Segments, &mut map);
                self.unmapped_into(source, &mut map);
                return map;
            }
            Source::Sections => {
                if self.attached.as_ref().is_some_and(|a| a.in_image) {
                    self.attached_into(source, &mut map);
                }
                self.part_into(Part::Sections, &mut map);
            }
            Source::ArMembers if self.stated_into(source, &mut map) => {}
            Source::ArMembers => {
                for i in &self.inputs {
                    let Some(member) = &i.input.member else {
                        continue;
                    };
                    let l = self.labels.intern(member);
                    let (start, end) = i.input.memory;
                    map.add_vm(start, end, l, &self.base);
                    let all = i.input.file(0, u64::MAX);
                    add_file(&mut map, all, l, Some(&self.base), self.len);
                }
                // (Outside a library, the file.)
                let l = self.labels.intern(self.file_name);
                map.fill_from(&self.base, |_| l);
                return map;
            }
            _ => {
                if self.attached.as_ref().is_some_and(|a| a.in_image) {
                    self.attached_into(source, &mut map);
                }
                self.part_into(Part::Headers, &mut map);
                self.contents_into(source, &mut map);
            }
        }
        self.part_into(Part::Fallback, &mut map);
        self.unmapped_into(source, &mut map);
        map
    }

    /// The files after the image, as `source` calls them.
    fn attached_into(&mut self, source: Source, map: &mut DualMap) {
        if let Some(attached) = &self.attached {
            attached.parts(Some(source), &mut |name, bytes| {
                let l = self.labels.intern(name);
                add_file(map, bytes, l, Some(&self.base), self.len);
            });
        }
    }

    fn unmapped_into(&mut self, source: Source, map: &mut DualMap) {
        self.attached_into(source, map);
        let l = self.labels.intern(UNMAPPED);
        add_file(map, (0, self.len), l, Some(&self.base), self.len);
    }

    /// Labels `place` of input `i`.
    fn place_into(&self, map: &mut DualMap, i: &Asked<'_, '_>, place: Place, label: Label) {
        match place {
            Place::Memory(start, end) => {
                map.add_vm(i.address(start), i.address(end), label, &self.base);
            }
            Place::File(start, end) => {
                let bytes = i.input.file(start, end.saturating_sub(start));
                add_file(map, bytes, label, Some(&self.base), self.len);
            }
        }
    }

    /// What `source`, one that goes by what images hold, says of them.
    fn contents_into(&mut self, source: Source, map: &mut DualMap) {
        match source {
            Source::Symbols
            | Source::RawSymbols
            | Source::FullSymbols
            | Source::Crates
            | Source::CrateOrigins => {
                let named = self.named(source);
                let pieces = self.pieces(source);
                let under = (!pieces.is_empty()).then(|| self.fallback());
                // The objects' pieces are laid out while the code is read for
                // references (which they don't depend on).
                std::thread::scope(|scope| {
                    let rest = under
                        .as_ref()
                        .map(|under| scope.spawn(|| remainder::lay_out(under, &pieces)));
                    for (input, place, label) in named {
                        self.place_into(map, &self.inputs[input], place, label);
                    }
                    self.references_into(map, LeaveOut::Nothing, &pieces);
                    self.entries_into(map, true);
                    if let Some((vm, file)) = rest.and_then(|r| r.join().ok()) {
                        map.fill_from_entries(&vm, &file);
                    }
                });
            }
            _ if self.stated_into(source, map) => {}
            Source::CompileUnits => {
                for i in self.inputs.iter().filter(|i| i.input.is_relocated()) {
                    let sizes = i.input.image.sizes();
                    let sizes = sizes.unwrap_or_else(|| charging::sizes(&i.named()));
                    for dwarf in i.input.image.dwarf(i.input.offset, i.input.moved) {
                        let (labels, base) = (&mut self.labels, &self.base);
                        dwarf_units::compile_units(&dwarf, &sizes, self.len, labels, map, base);
                    }
                    for (start, end) in i.input.image.whole_functions() {
                        let (start, end) = i.input.file(start, end.saturating_sub(start));
                        let unit = map.file.overlapping(start, end).next();
                        if let Some(e) = unit {
                            map.add_file(start, end, e.label, &self.base);
                        }
                    }
                }
                for i in self.inputs.iter().filter(|i| i.input.is_relocated()) {
                    charging::promoted(map, &self.base, &i.named(), i.input.moved);
                }
                self.references_into(map, LeaveOut::Strong, &[]);
                self.vtables_into(map);
                // (Last, so that the data only references give a unit
                // brings its entries along.)
                self.entries_into(map, false);
            }
            Source::Inlines | Source::SourceFiles => {
                for i in self.inputs.iter().filter(|i| i.input.is_relocated()) {
                    for dwarf in i.input.image.dwarf(i.input.offset, i.input.moved) {
                        let (labels, base) = (&mut self.labels, &self.base);
                        if source == Source::Inlines {
                            dwarf_units::inlines(&dwarf, labels, map, base);
                        } else {
                            dwarf_units::source_files(&dwarf, labels, map, base);
                        }
                    }
                }
                self.references_into(map, LeaveOut::Named, &[]);
                // (A symbol's entry, or an unwind entry, describes a
                // function: no line of it, but all of one file.)
                if source == Source::SourceFiles {
                    self.entries_into(map, false);
                }
            }
            _ => {}
        }
    }

    /// What images state of `source` (see [`Image::stated`]); whether any
    /// does.
    fn stated_into(&mut self, source: Source, map: &mut DualMap) -> bool {
        let mut any = false;
        for i in &self.inputs {
            if let Some(stated) = i.input.image.stated(source, &mut self.labels) {
                any = true;
                for (place, label) in stated {
                    self.place_into(map, i, place, label);
                }
            }
        }
        any
    }

    /// What names each byte of the base that `source`'s map has nothing for.
    fn fallback(&mut self) -> DualMap {
        let mut map = DualMap::default();
        // (What an image says is its own, but isn't, first.)
        let attached = self.attached.as_ref().filter(|a| a.in_image);
        attached_into(attached, &mut self.labels, &mut map, self.len);
        for part in [Part::Fallback, Part::Unsegmented] {
            part_into(
                self.format,
                part,
                &mut self.labels,
                &mut map,
                None,
                self.len,
            );
        }
        attached_into(self.attached.as_ref(), &mut self.labels, &mut map, self.len);
        let unmapped = self.labels.intern(UNMAPPED);
        map.file.add(0, self.len, unmapped);
        map
    }

    /// What the images' objects contributed (see [`Image::pieces`]), at the
    /// maps' addresses, in order.
    fn pieces(&mut self, source: Source) -> Vec<Piece> {
        let mut out: Vec<Piece> = Vec::new();
        for i in &self.inputs {
            let pieces = i.input.image.pieces(source, self.crates, &mut self.labels);
            // (Each input's objects are its own.)
            let before = out.iter().map(|p| p.object.saturating_add(1)).max();
            out.extend(pieces.into_iter().map(|p| Piece {
                start: i.address(p.start),
                end: i.address(p.end),
                object: p.object.saturating_add(before.unwrap_or(0)),
                rest: p.rest,
            }));
        }
        if self.inputs.len() > 1 {
            out.sort_by_key(|p| p.start);
        }
        out
    }

    /// Each symbol's place, and what `source` calls it, in the order they
    /// have them: with the number of the input that it is in.
    fn named(&mut self, source: Source) -> Vec<(usize, Place, Label)> {
        let mut out = Vec::new();
        // (The crates are one image's, at its addresses.)
        let alone = self.inputs.len() == 1;
        for (input, i) in self.inputs.iter().enumerate() {
            let image = i.input.image;
            // Stripped, with no debug file: what the image still shows.
            if image.is_stripped() && image.debug_symbols().is_none() {
                for (start, end, name) in crate::stripped::labels(image.data(), source, self.crates)
                {
                    self.inferred = true;
                    let l = self.labels.intern(&name);
                    out.push((input, Place::Memory(start, end), l));
                }
            }
            self.inferred |= image.is_inferred();
            let known = alone && i.input.member.is_none();
            // What is to be labeled: which symbol, by its name's place among
            // the raw ones.
            let symbols = i.symbols();
            let mut raw: Vec<naming::Raw<'_>> = Vec::with_capacity(symbols.len());
            let mut place = vec![usize::MAX; symbols.len()];
            for (n, s) in symbols.iter().enumerate() {
                let (Place::Memory(start, end) | Place::File(start, end)) = s.place;
                if let Name::Raw(name) = &s.name
                    && start < end
                {
                    place[n] = raw.len();
                    raw.push((name, s.address.filter(|_| known)));
                }
            }
            let shown = naming::shown(&raw, source, self.crates);
            let shown: Vec<&str> = shown.iter().map(String::as_str).collect();
            let raw = self.labels.intern_many(&shown);
            let names = symbols.iter().filter_map(|s| match &s.name {
                Name::Shown(name) => Some((name, s.address)),
                _ => None,
            });
            let whose: Vec<Cow<'_, str>> = names
                .map(|(name, address)| {
                    (source.is_crates() || source == Source::RawSymbols)
                        .then(|| image.name_for(source, self.crates, name, address))
                        .flatten()
                        .map_or(Cow::Borrowed(&**name), Cow::Owned)
                })
                .collect();
            let whose: Vec<&str> = whose.iter().map(|w| &**w).collect();
            let mut shown = self.labels.intern_many(&whose).into_iter();
            let mut given: Vec<Option<Label>> = Vec::with_capacity(symbols.len());
            for (n, s) in symbols.iter().enumerate() {
                let label = match &s.name {
                    Name::Raw(_) => raw.get(place[n]).copied(),
                    Name::Shown(_) => shown.next(),
                    Name::Same(as_) => given.get(*as_).copied().flatten(),
                    Name::None => None,
                };
                given.push(label);
                if let Some(label) = label {
                    out.push((input, s.place, label));
                }
            }
        }
        out
    }

    /// Tables' entries, to whoever has what they describe. `of_symbols`: a
    /// section's start is no symbol, and its entry no one's.
    fn entries_into(&self, map: &mut DualMap, of_symbols: bool) {
        for i in &self.inputs {
            i.input.image.entries(&mut |e| {
                if e.of_section && of_symbols {
                    return;
                }
                let owner = match e.of {
                    At::Memory(at) => map.vm.get(i.address(at)),
                    At::File(at) => map.file.get(i.input.offset.saturating_add(at)),
                };
                if let Some(owner) = owner {
                    let bytes = i.input.file(e.at, e.size);
                    add_file(map, bytes, owner.label, Some(&self.base), self.len);
                }
            });
        }
    }

    /// Data that nothing in `map` labels yet, referred to by code, to whoever
    /// has the code (the function, its compile unit, or its line), and what
    /// that data points to, but for
    /// what `but` leaves out, and never from one of `pieces` to another
    /// object's: that data is that object's, not a referrer's (an identical
    /// constant folded into it, say, or a table it exports).
    fn references_into(&self, map: &mut DualMap, but: LeaveOut, pieces: &[Piece]) {
        if map.vm.is_empty() {
            return;
        }
        let object = |at: u64| {
            let i = pieces.partition_point(|p| p.start <= at);
            let p = pieces.get(i.checked_sub(1)?)?;
            (at < p.end).then_some(p.object)
        };
        let objects: Vec<(u64, u64)> = pieces.iter().map(|p| (p.start, p.end)).collect();
        for i in self.inputs.iter().filter(|i| i.input.is_relocated()) {
            let image = &i.input.image;
            let functions: Vec<(u64, &[u8])> = i
                .symbols()
                .iter()
                .filter(|s| s.is_function)
                .filter_map(|s| match s.place {
                    Place::Memory(start, end) => Some((start, image.bytes(start, end)?)),
                    Place::File(..) => None,
                })
                .collect();
            let Ok(parsed) = AnyImage::parse(image.data()) else {
                continue;
            };
            let code = charging::Code::of(&parsed);
            let (vm, moved) = (&map.vm, i.input.moved);
            let mut refs = code.references(&functions, |r| {
                let to = r.to.saturating_add(moved);
                vm.get(to).is_none()
                    && object(to).is_none_or(|o| object(r.from.saturating_add(moved)) == Some(o))
            });
            let mut left_out = if but == LeaveOut::Nothing {
                Vec::new()
            } else {
                charging::leave_out(&mut refs, but.ranges(&i.named()))
            };
            // (Of an image whose objects' parts are known, all of what is no
            // referrer's is theirs.)
            let mut pointers = match pieces.is_empty() {
                true => charging::pointers(image.data(), &image.loaded()),
                false => Vec::new(),
            };
            if but != LeaveOut::Nothing {
                charging::leave_out(&mut pointers, but.ranges(&i.named()));
            }
            // (From here, at the maps' addresses.)
            for Reference { from, to } in refs.iter_mut().chain(&mut pointers) {
                (*from, *to) = (i.address(*from), i.address(*to));
            }
            for (start, end) in &mut left_out {
                (*start, *end) = (i.address(*start), i.address(*end));
            }
            let loaded: Vec<(u64, u64)> = image
                .loaded()
                .iter()
                .filter(|l| !(l.is_pointers && but == LeaveOut::Named))
                .map(|l| (i.address(l.start), i.address(l.end)))
                .collect();
            let bounds = if but == LeaveOut::Nothing {
                &objects
            } else {
                &left_out
            };
            charging::charge(map, &self.base, &refs, &pointers, &loaded, bounds);
        }
    }

    /// Vtables, to the compile unit that defines them.
    fn vtables_into(&self, map: &mut DualMap) {
        for i in self.inputs.iter().filter(|i| i.input.is_relocated()) {
            let image = &i.input.image;
            charging::vtables(
                map,
                &self.base,
                image.data(),
                image.is_wide(),
                &i.named(),
                i.input.moved,
            );
        }
    }
}

/// The maps of a file of `len` bytes, which `format` describes.
pub(crate) fn maps(
    format: &dyn Format<'_>,
    len: u64,
    file_name: &str,
    sources: &[Source],
    crates: &Crates,
) -> Maps {
    let mut labels = Labels::default();
    let mut base = DualMap::default();
    for part in [Part::Archive, Part::Segments, Part::Unsegmented] {
        part_into(format, part, &mut labels, &mut base, None, len);
    }
    let attached = format.attached();
    attached_into(attached.as_ref(), &mut labels, &mut base, len);
    let unmapped = labels.intern(UNMAPPED);
    base.file.add(0, len, unmapped);
    base.vm.compress();
    base.file.compress();

    let mut sections = DualMap::default();
    part_into(
        format,
        Part::Sections,
        &mut labels,
        &mut sections,
        None,
        len,
    );
    // (Headers may be between sections: padding is theirs all the same.)
    let mut headers = turbonop_hash::Set::default();
    format.parts(Part::Headers, &mut |name, _| {
        headers.insert(labels.intern(name));
    });
    let absorb_padding = format.absorbs_padding();
    let starts = if absorb_padding {
        Starts::of(&sections, |l| !headers.contains(&l), format.starts())
    } else {
        Starts::default()
    };

    let inputs = format.inputs().into_iter().map(|input| Asked {
        input,
        symbols: OnceCell::new(),
    });
    let mut b = Builder {
        format,
        inputs: inputs.collect(),
        file_name,
        crates,
        len,
        labels,
        base,
        attached,
        inferred: false,
    };
    let sources = sources
        .iter()
        .map(|&source| {
            let mut map = b.source(source);
            map.vm.compress();
            map.file.compress();
            (source, map)
        })
        .collect();
    Maps {
        inferred: b.inferred,
        refused: None,
        notes: Vec::new(),
        labels: b.labels,
        base: b.base,
        sources,
        file_size: len,
        absorb_padding,
        starts,
    }
}
