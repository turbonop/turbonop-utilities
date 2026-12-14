//! Exception-handling tables found in PE images, COFF objects, and
//! libraries' members, decoded to values and encoded back, byte for byte;
//! and IP-to-state maps and scope tables rebuilt for shuffled code. Shared
//! by the test `eh_round_trip` (testdata) and the example `eh_round_trip`
//! (any directories).
//!
//! - **Images:** `.pdata` → unwind information → the handler and its
//!   data. An image doesn't name its handlers, so each handler's data is
//!   taken as FH3, an SEH scope table, or FH4 (in that order) when every
//!   function that names the handler has data that decodes so; a handler
//!   for which no reading fits every function is left out and counted.
//! - **Objects:** `.pdata`'s relocations → `.xdata` → the handler's
//!   relocation, whose symbol names it, and its data, whose relocations
//!   lead to the tables. Every relocation inside an encoded table must be
//!   an `ADDR32NB` at a field the encoder lists as a reference.
//! - **Rebuilt maps** (images, where the functions' ends are known): each
//!   IP-to-state map, as ranges up to its functions' end, is built again
//!   (and counted when that gives the same entries); and, with the code
//!   cut at every transition and elsewhere and the pieces shuffled (the
//!   first kept first), the rebuilt map gives every byte's new address the
//!   state the original gives its old one. Likewise each scope table: cut
//!   at its scopes' bounds and elsewhere, shuffled, and rebuilt with
//!   [`ScopeTable::from_pieces`], every byte's new address is in the same
//!   scopes, in the same order, as its old one.

#![allow(
    clippy::cast_possible_truncation,
    reason = "pseudo-random numbers and test-sized offsets, truncated on purpose"
)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use turbonop_archive::Archive;
use turbonop_coff::Machine;
use turbonop_coff::raw::SectionHeader;
use turbonop_coff_object::ObjectFile;
use turbonop_core::Rva;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::eh_tables::{
    EhReference, EhSource, EhTableError, Fh3FuncInfo, Fh3Tables, Fh4CatchHandler, Fh4IpToState,
    Fh4Segment, Fh4Tables, Fh4TryBlock, Fh4UnwindEntry, PlacedScope, ScopeTable, StateRange,
    encode_fh3_records, ip_to_state_transitions, state_at, state_ranges,
};
use turbonop_pe_image::exception::{RuntimeFunction, arm_xdata_extent};

/// What the tables came to.
#[derive(Default, Debug)]
pub struct Counts {
    pub files: usize,
    /// Functions whose unwind information names a handler.
    pub functions_with_handlers: usize,
    /// FH3 `FuncInfo`s, and the tables they name (themselves included).
    pub fh3: usize,
    pub fh3_tables: usize,
    /// FH4 `FuncInfo4`s, those of separated functions, and the tables.
    pub fh4: usize,
    pub fh4_separated: usize,
    pub fh4_tables: usize,
    /// SEH scope tables, and their scopes.
    pub scope_tables: usize,
    pub scopes: usize,
    /// Objects: the functions by their handler's name.
    pub handlers: BTreeMap<String, usize>,
    /// Images: handlers whose data no reading fits for every function
    /// (`__GSHandlerCheck`'s, a language's own), and their functions.
    pub unclassified_handlers: usize,
    pub unclassified_functions: usize,
    /// Of those, handlers some of whose functions' data a reading fits
    /// (which may be tables the values don't read), and examples.
    pub unclassified_partly_fitting: usize,
    pub unclassified_partly_fitting_examples: Vec<String>,
    /// Rebuilt from their ranges, the same entries, or other ones.
    pub maps_rebuilt_same: usize,
    pub maps_rebuilt_otherwise: usize,
    pub maps_rebuilt_otherwise_examples: Vec<String>,
    /// Maps and scope tables checked shuffled, and the bytes checked.
    pub maps_shuffled: usize,
    pub scope_tables_shuffled: usize,
    pub bytes_checked: u64,
    /// What the values don't represent, by why.
    pub unsupported: BTreeMap<String, usize>,
    /// Tables that encoded to other bytes, references the encoder missed,
    /// and shuffles that changed what the tables mean.
    pub mismatches: Vec<String>,
}

impl Counts {
    pub fn add(&mut self, other: Counts) {
        self.files += other.files;
        self.functions_with_handlers += other.functions_with_handlers;
        self.fh3 += other.fh3;
        self.fh3_tables += other.fh3_tables;
        self.fh4 += other.fh4;
        self.fh4_separated += other.fh4_separated;
        self.fh4_tables += other.fh4_tables;
        self.scope_tables += other.scope_tables;
        self.scopes += other.scopes;
        for (k, v) in other.handlers {
            *self.handlers.entry(k).or_default() += v;
        }
        self.unclassified_handlers += other.unclassified_handlers;
        self.unclassified_functions += other.unclassified_functions;
        self.unclassified_partly_fitting += other.unclassified_partly_fitting;
        let room = 20usize.saturating_sub(self.unclassified_partly_fitting_examples.len());
        self.unclassified_partly_fitting_examples.extend(
            other
                .unclassified_partly_fitting_examples
                .into_iter()
                .take(room),
        );
        self.maps_rebuilt_same += other.maps_rebuilt_same;
        self.maps_rebuilt_otherwise += other.maps_rebuilt_otherwise;
        let room = 20usize.saturating_sub(self.maps_rebuilt_otherwise_examples.len());
        self.maps_rebuilt_otherwise_examples
            .extend(other.maps_rebuilt_otherwise_examples.into_iter().take(room));
        self.maps_shuffled += other.maps_shuffled;
        self.scope_tables_shuffled += other.scope_tables_shuffled;
        self.bytes_checked += other.bytes_checked;
        for (k, v) in other.unsupported {
            *self.unsupported.entry(k).or_default() += v;
        }
        self.mismatches.extend(other.mismatches);
    }

    fn unsupported(&mut self, what: &str, error: EhTableError) {
        *self
            .unsupported
            .entry(format!("{what}: {error}"))
            .or_default() += 1;
    }
}

/// A source of tables that can also say where its relocations are.
trait Source: EhSource {
    /// The offsets (from `place`) and types of the relocations in the
    /// `len` bytes at `place`; None for an image, which has none.
    fn relocations(&self, place: Self::Place, len: usize) -> Option<Vec<(u32, u16)>>;
    /// The `ADDR32NB` relocation type.
    fn addr32nb(&self) -> u16;
}

impl Source for ImageFile<'_> {
    fn relocations(&self, _: Rva, _: usize) -> Option<Vec<(u32, u16)>> {
        None
    }

    fn addr32nb(&self) -> u16 {
        0
    }
}

/// An object's tables: by section (its index) and offset; a field refers
/// where its relocation's symbol is, plus the field's value.
struct ObjectSource<'a, 'data> {
    object: &'a ObjectFile<'data>,
    sections: &'data [SectionHeader],
    /// Each section's relocations: offset, symbol, type; by offset.
    relocations: Vec<Vec<(u32, u32, u16)>>,
    /// Each symbol's section (from 0) and value, if it's defined.
    symbols: Vec<Option<(usize, u32)>>,
    names: Vec<String>,
    addr32nb: u16,
}

impl<'a, 'data> ObjectSource<'a, 'data> {
    fn new(object: &'a ObjectFile<'data>, addr32nb: u16) -> Option<Self> {
        let table = object.symbols().ok()??;
        let sections = object.sections();
        let relocations = sections
            .iter()
            .map(|s| {
                let mut r: Vec<(u32, u32, u16)> = object
                    .relocations(s)
                    .iter()
                    .map(|r| {
                        (
                            r.virtual_address.get(),
                            r.symbol_table_index.get(),
                            r.kind.get(),
                        )
                    })
                    .collect();
                r.sort_unstable();
                r
            })
            .collect();
        let mut symbols = Vec::with_capacity(table.len());
        let mut names = Vec::with_capacity(table.len());
        for i in 0..table.len() {
            match table.get(i) {
                Some(symbol) => {
                    let section = usize::try_from(symbol.section)
                        .ok()
                        .and_then(|s| s.checked_sub(1));
                    symbols.push(section.map(|s| (s, symbol.value)));
                    names.push(
                        table
                            .name(&symbol)
                            .map(|n| String::from_utf8_lossy(n).into_owned())
                            .unwrap_or_default(),
                    );
                }
                None => {
                    symbols.push(None);
                    names.push(String::new());
                }
            }
        }
        Some(ObjectSource {
            object,
            sections,
            relocations,
            symbols,
            names,
            addr32nb,
        })
    }

    /// The relocation at `offset` in section `section`.
    fn relocation(&self, section: usize, offset: u32) -> Option<(u32, u16)> {
        let r = self.relocations.get(section)?;
        let i = r.partition_point(|&(at, _, _)| at < offset);
        r.get(i)
            .filter(|&&(at, _, _)| at == offset)
            .map(|&(_, symbol, kind)| (symbol, kind))
    }

    fn name(&self, symbol: u32) -> &str {
        self.names.get(symbol as usize).map_or("", String::as_str)
    }
}

impl EhSource for ObjectSource<'_, '_> {
    type Place = (usize, u32);

    fn bytes(&self, (section, offset): (usize, u32)) -> Option<&[u8]> {
        self.object
            .section_data(self.sections.get(section)?)
            .get(offset as usize..)
    }

    fn follow(
        &self,
        (section, offset): (usize, u32),
        field: u32,
        value: u32,
    ) -> Option<(usize, u32)> {
        let (symbol, _) = self.relocation(section, offset.checked_add(field)?)?;
        let (section, base) = (*self.symbols.get(symbol as usize)?)?;
        Some((section, base.checked_add(value)?))
    }
}

impl Source for ObjectSource<'_, '_> {
    fn relocations(&self, (section, offset): (usize, u32), len: usize) -> Option<Vec<(u32, u16)>> {
        let r = self.relocations.get(section)?;
        let end = u64::from(offset) + len as u64;
        let first = r.partition_point(|&(at, _, _)| at < offset);
        Some(
            r[first..]
                .iter()
                .take_while(|&&(at, _, _)| u64::from(at) < end)
                .map(|&(at, _, kind)| (at - offset, kind))
                .collect(),
        )
    }

    fn addr32nb(&self) -> u16 {
        self.addr32nb
    }
}

/// What a handler's data holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Fh3,
    Fh4,
    Seh,
}

impl Kind {
    /// The kind of data the handler `name` has, if it has tables.
    fn from_name(name: &str) -> Option<Kind> {
        let name = name.trim_start_matches('#');
        match name {
            "__CxxFrameHandler"
            | "__CxxFrameHandler2"
            | "__CxxFrameHandler3"
            | "__GSHandlerCheck_EH" => Some(Kind::Fh3),
            "__CxxFrameHandler4" | "__GSHandlerCheck_EH4" => Some(Kind::Fh4),
            "__C_specific_handler"
            | "__C_specific_handler_noexcept"
            | "__GSHandlerCheck_SEH"
            | "__GSHandlerCheck_SEH_noexcept" => Some(Kind::Seh),
            _ => None,
        }
    }
}

fn word(bytes: Option<&[u8]>) -> Option<u32> {
    Some(u32::from_le_bytes(bytes?.get(..4)?.try_into().ok()?))
}

/// The offset of an ARM64 `.xdata` record's handler, if it has one.
fn arm64_handler_field(bytes: &[u8]) -> Option<usize> {
    let first = word(Some(bytes))?;
    if (first >> 20) & 1 == 0 {
        return None;
    }
    let e = (first >> 21) & 1 != 0;
    let (mut size, epilogs, codes) = match ((first >> 22) & 0x1F, (first >> 27) & 0x1F) {
        (0, 0) => {
            let second = word(bytes.get(4..))?;
            (8, second & 0xFFFF, (second >> 16) & 0xFF)
        }
        (epilogs, codes) => (4, epilogs, codes),
    };
    if !e {
        size += 4 * epilogs;
    }
    size += 4 * codes;
    Some(size as usize)
}

/// The offset of an x64 `UNWIND_INFO`'s handler, if it has one.
fn x64_handler_field(bytes: &[u8]) -> Option<usize> {
    let header = bytes.get(..4)?;
    let flags = header[0] >> 3;
    (flags & 3 != 0 && flags & 4 == 0).then(|| 4 + usize::from(header[2]).div_ceil(2) * 4)
}

/// A function that names a handler: its data, and its code.
#[derive(Clone, Copy)]
struct User {
    data: Rva,
    begin: u32,
    end: u32,
}

impl Counts {
    /// Encodes a table's value with `encode`, and checks it gives the bytes
    /// at `place`, with every relocation there at a reference.
    fn check<S: Source>(
        &mut self,
        name: &str,
        source: &S,
        place: S::Place,
        what: &str,
        encode: impl FnOnce(&mut Vec<u8>) -> Result<Vec<EhReference>, EhTableError>,
    ) {
        let mut out = Vec::new();
        let references = match encode(&mut out) {
            Ok(r) => r,
            Err(e) => {
                self.mismatches
                    .push(format!("{name}: {what} at {place:?} doesn't encode: {e}"));
                return;
            }
        };
        let original = source.bytes(place).and_then(|b| b.get(..out.len()));
        if original != Some(&out[..]) {
            self.mismatches.push(format!(
                "{name}: {what} at {place:?}: {original:02X?} encoded as {out:02X?}"
            ));
            return;
        }
        if let Some(relocations) = source.relocations(place, out.len()) {
            let offsets: HashSet<u32> = references.iter().map(|r| r.offset).collect();
            for (at, kind) in relocations {
                if kind != source.addr32nb() || !offsets.contains(&at) {
                    self.mismatches.push(format!(
                        "{name}: {what} at {place:?}: a relocation (type {kind}) at {at} \
                         that isn't a listed reference"
                    ));
                }
            }
        }
    }

    fn fh3<S: Source>(
        &mut self,
        name: &str,
        source: &S,
        place: S::Place,
    ) -> Option<Fh3Tables<S::Place>> {
        let tables = match Fh3Tables::read(source, place) {
            Ok(t) => t,
            Err(e) => {
                self.unsupported("FH3", e);
                return None;
            }
        };
        self.fh3 += 1;
        let before = self.mismatches.len();
        let info = tables.func_info.value;
        self.check(name, source, place, "FuncInfo", |out| info.encode(out));
        let mut n = 1;
        if let Some(t) = &tables.unwind_map {
            self.check(name, source, t.place, "unwind map", |out| {
                encode_fh3_records(&t.value, out)
            });
            n += 1;
        }
        if let Some(t) = &tables.try_block_map {
            self.check(name, source, t.place, "try block map", |out| {
                encode_fh3_records(&t.value, out)
            });
            n += 1;
        }
        for t in tables.handler_arrays.iter().flatten() {
            self.check(name, source, t.place, "handler array", |out| {
                encode_fh3_records(&t.value, out)
            });
            n += 1;
        }
        if let Some(t) = &tables.ip_to_state_map {
            self.check(name, source, t.place, "IP-to-state map", |out| {
                encode_fh3_records(&t.value, out)
            });
            n += 1;
        }
        if let Some(t) = &tables.exception_specification {
            self.check(name, source, t.place, "exception specification", |out| {
                encode_fh3_records(core::slice::from_ref(&t.value), out)
            });
            n += 1;
        }
        if let Some(t) = &tables.exception_specification_types {
            self.check(
                name,
                source,
                t.place,
                "exception specification types",
                |out| encode_fh3_records(&t.value, out),
            );
            n += 1;
        }
        self.fh3_tables += n;
        (self.mismatches.len() == before).then_some(tables)
    }

    fn fh4<S: Source>(
        &mut self,
        name: &str,
        source: &S,
        place: S::Place,
    ) -> Option<Fh4Tables<S::Place>> {
        let tables = match Fh4Tables::read(source, place) {
            Ok(t) => t,
            Err(e) => {
                self.unsupported("FH4", e);
                return None;
            }
        };
        self.fh4 += 1;
        let before = self.mismatches.len();
        let info = tables.func_info.value;
        self.check(name, source, place, "FuncInfo4", |out| Ok(info.encode(out)));
        let mut n = 1;
        if let Some(t) = &tables.unwind_map {
            self.check(name, source, t.place, "FH4 unwind map", |out| {
                Fh4UnwindEntry::encode_map(&t.value, out)
            });
            n += 1;
        }
        if let Some(t) = &tables.try_block_map {
            self.check(name, source, t.place, "FH4 try block map", |out| {
                Fh4TryBlock::encode_map(&t.value, out)
            });
            n += 1;
        }
        for t in &tables.handler_arrays {
            self.check(name, source, t.place, "FH4 handler array", |out| {
                Fh4CatchHandler::encode_array(&t.value, out)
            });
            n += 1;
        }
        let maps = match &tables.ip_to_state {
            Fh4IpToState::Map(map) => core::slice::from_ref(map),
            Fh4IpToState::Separated { segment_map, maps } => {
                self.fh4_separated += 1;
                self.check(name, source, segment_map.place, "FH4 segment map", |out| {
                    Fh4Segment::encode_map(&segment_map.value, out)
                });
                n += 1;
                &maps[..]
            }
        };
        for t in maps {
            self.check(name, source, t.place, "FH4 IP-to-state map", |out| {
                turbonop_pe_image::eh_tables::Fh4IpState::encode_map(&t.value, out)
                    .map(|()| Vec::new())
            });
            n += 1;
        }
        self.fh4_tables += n;
        (self.mismatches.len() == before).then_some(tables)
    }

    fn seh<S: Source>(&mut self, name: &str, source: &S, place: S::Place) -> Option<ScopeTable> {
        let table = match source
            .bytes(place)
            .ok_or(EhTableError::Truncated)
            .and_then(ScopeTable::decode)
        {
            Ok(t) => t,
            Err(e) => {
                self.unsupported("scope table", e);
                return None;
            }
        };
        self.scope_tables += 1;
        self.scopes += table.scopes.len();
        let before = self.mismatches.len();
        self.check(name, source, place, "scope table", |out| table.encode(out));
        (self.mismatches.len() == before).then_some(table)
    }

    pub fn image(&mut self, name: &str, data: &[u8]) {
        let Ok(pe) = ImageFile::parse(data) else {
            return;
        };
        if !matches!(
            pe.machine(),
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X | Machine::AMD64
        ) {
            return;
        }
        self.files += 1;
        // Each handler's functions.
        let mut handlers: BTreeMap<u32, Vec<User>> = BTreeMap::new();
        for entry in pe.runtime_functions() {
            let (handler, user) = match entry.function {
                RuntimeFunction::X64 { begin, end, unwind } => {
                    if unwind.get() & 1 != 0 {
                        continue;
                    }
                    let Some(field) = x64_handler_field(pe.bytes(unwind).unwrap_or(&[])) else {
                        continue;
                    };
                    let field = u32::try_from(field).unwrap_or(u32::MAX);
                    let Some(handler) = word(pe.bytes(Rva(unwind.get().saturating_add(field))))
                    else {
                        continue;
                    };
                    let data = Rva(unwind.get().saturating_add(field + 4));
                    (
                        handler,
                        User {
                            data,
                            begin: begin.get(),
                            end: end.get(),
                        },
                    )
                }
                RuntimeFunction::Arm { begin, unwind } if unwind & 3 == 0 => {
                    let Some((size, Some(handler))) = arm_xdata_extent(&pe, Rva(unwind), false)
                    else {
                        continue;
                    };
                    let Some(first) = word(pe.bytes(Rva(unwind))) else {
                        continue;
                    };
                    let length = (first & 0x3_FFFF) * 4;
                    let data = Rva(unwind.saturating_add(size));
                    let begin = begin.get();
                    (
                        handler.get(),
                        User {
                            data,
                            begin,
                            end: begin.saturating_add(length),
                        },
                    )
                }
                RuntimeFunction::Arm { .. } => continue,
            };
            self.functions_with_handlers += 1;
            handlers.entry(handler).or_default().push(user);
        }
        let executable = |rva: u32, end: bool| {
            pe.sections().iter().any(|s| {
                let start = s.virtual_address.get();
                let size = s.virtual_size.get().max(s.size_of_raw_data.get());
                s.characteristics.get() & turbonop_coff::section_characteristics::MEM_EXECUTE != 0
                    && rva >= start
                    && (rva - start < size || (end && rva - start == size))
            })
        };
        let plausible_scopes = |table: &ScopeTable| {
            !table.scopes.is_empty()
                && table.scopes.iter().all(|s| {
                    s.begin < s.end
                        && executable(s.begin, false)
                        && executable(s.end, true)
                        && (s.handler == 1 || executable(s.handler, false))
                        && (s.jump_target == 0 || executable(s.jump_target, false))
                })
        };
        let fits = |kind: Kind, user: &User| match kind {
            Kind::Fh3 => word(pe.bytes(user.data))
                .and_then(|w| pe.bytes(Rva(w)))
                .is_some_and(|b| Fh3FuncInfo::decode(b).is_ok()),
            Kind::Seh => pe
                .bytes(user.data)
                .and_then(|b| ScopeTable::decode(b).ok())
                .is_some_and(|t| plausible_scopes(&t)),
            Kind::Fh4 => {
                word(pe.bytes(user.data)).is_some_and(|w| Fh4Tables::read(&pe, Rva(w)).is_ok())
            }
        };
        let mut seen = HashSet::new();
        let mut fh3_spans: HashMap<u32, (u32, u32)> = HashMap::new();
        let mut fh3_found = Vec::new();
        for users in handlers.values() {
            let Some(kind) = [Kind::Fh3, Kind::Seh, Kind::Fh4]
                .into_iter()
                .find(|&k| users.iter().all(|u| fits(k, u)))
            else {
                let fitting: Vec<usize> = [Kind::Fh3, Kind::Seh, Kind::Fh4]
                    .into_iter()
                    .map(|k| users.iter().filter(|u| fits(k, u)).count())
                    .collect();
                if fitting.iter().any(|&n| n > 0) {
                    self.unclassified_partly_fitting += 1;
                    if self.unclassified_partly_fitting_examples.len() < 20 {
                        self.unclassified_partly_fitting_examples.push(format!(
                            "{name}: {} functions; FH3, SEH, FH4 fit {fitting:?}",
                            users.len()
                        ));
                    }
                }
                self.unclassified_handlers += 1;
                self.unclassified_functions += users.len();
                continue;
            };
            for user in users {
                match kind {
                    Kind::Fh3 => {
                        let Some(at) = word(pe.bytes(user.data)) else {
                            continue;
                        };
                        // (A function's catch funclets share its FuncInfo,
                        // whose map covers them all.)
                        let span = fh3_spans.entry(at).or_insert((user.begin, user.end));
                        span.0 = span.0.min(user.begin);
                        span.1 = span.1.max(user.end);
                        if seen.insert(at)
                            && let Some(tables) = self.fh3(name, &pe, Rva(at))
                        {
                            fh3_found.push((at, tables));
                        }
                    }
                    Kind::Fh4 => {
                        let Some(at) = word(pe.bytes(user.data)) else {
                            continue;
                        };
                        if !seen.insert(at) {
                            continue;
                        }
                        let Some(tables) = self.fh4(name, &pe, Rva(at)) else {
                            continue;
                        };
                        if let Fh4IpToState::Map(map) = &tables.ip_to_state {
                            let transitions: Vec<(u32, i32)> =
                                map.value.iter().map(|e| (e.offset, e.state)).collect();
                            let length = user.end.saturating_sub(user.begin);
                            self.rebuild_map(name, &transitions, 0, length, u64::from(at));
                        }
                    }
                    Kind::Seh => {
                        if !seen.insert(user.data.get()) {
                            continue;
                        }
                        if let Some(table) = self.seh(name, &pe, user.data) {
                            self.shuffle_scopes(name, &table, user, u64::from(user.data.get()));
                        }
                    }
                }
            }
        }
        for (at, tables) in fh3_found {
            if let (Some(map), Some(&(begin, end))) = (&tables.ip_to_state_map, fh3_spans.get(&at))
            {
                let transitions: Vec<(u32, i32)> =
                    map.value.iter().map(|e| (e.ip, e.state)).collect();
                self.rebuild_map(name, &transitions, begin, end, u64::from(at));
            }
        }
    }

    /// A map's `transitions` over code from `begin` to `end`: rebuilt from
    /// its ranges, and shuffled.
    fn rebuild_map(
        &mut self,
        name: &str,
        transitions: &[(u32, i32)],
        begin: u32,
        end: u32,
        seed: u64,
    ) {
        if !transitions.is_sorted_by_key(|t| t.0) || transitions.is_empty() {
            self.maps_rebuilt_otherwise += 1;
            return;
        }
        let begin = begin.min(transitions[0].0);
        let end = end.max(transitions[transitions.len() - 1].0.saturating_add(1));
        let ranges = state_ranges(transitions, end);
        match ip_to_state_transitions(&ranges) {
            Ok(again) if again == transitions => self.maps_rebuilt_same += 1,
            again => {
                self.maps_rebuilt_otherwise += 1;
                if self.maps_rebuilt_otherwise_examples.len() < 20 {
                    self.maps_rebuilt_otherwise_examples
                        .push(format!("{name}: {transitions:X?} to {end:#X}: {again:X?}"));
                }
            }
        }
        // Shuffled: cut at each transition, and between.
        let cuts = transitions.iter().map(|t| t.0);
        let Some(pieces) = shuffle(begin, end, cuts, seed) else {
            return;
        };
        let ranges: Vec<StateRange> = pieces
            .iter()
            .map(|p| StateRange {
                start: p.new,
                end: p.new + (p.old.end - p.old.start),
                state: state_at(transitions.iter().copied(), p.old.start),
            })
            .collect();
        let rebuilt = match ip_to_state_transitions(&ranges) {
            Ok(r) => r,
            Err(e) => {
                self.mismatches.push(format!("{name}: shuffled map: {e}"));
                return;
            }
        };
        self.maps_shuffled += 1;
        for p in &pieces {
            for old in p.old.clone() {
                let new = p.new + (old - p.old.start);
                let (was, is) = (
                    state_at(transitions.iter().copied(), old),
                    state_at(rebuilt.iter().copied(), new),
                );
                if was != is {
                    self.mismatches.push(format!(
                        "{name}: {transitions:X?} shuffled: state {is} at {new:#X}, \
                         {was} at {old:#X} before"
                    ));
                    return;
                }
            }
            self.bytes_checked += u64::from(p.old.end - p.old.start);
        }
    }

    /// A scope table's function's code, cut and shuffled, and the table
    /// rebuilt from its scopes' pieces.
    fn shuffle_scopes(&mut self, name: &str, table: &ScopeTable, user: &User, seed: u64) {
        let (begin, end) = (user.begin, user.end);
        let inside = table
            .scopes
            .iter()
            .all(|s| begin <= s.begin && s.end <= end);
        if !inside {
            return;
        }
        let cuts = table.scopes.iter().flat_map(|s| [s.begin, s.end]);
        let Some(pieces) = shuffle(begin, end, cuts, seed) else {
            return;
        };
        let placed: Vec<PlacedScope> = table
            .scopes
            .iter()
            .map(|s| PlacedScope {
                pieces: pieces
                    .iter()
                    .filter(|p| s.begin <= p.old.start && p.old.end <= s.end)
                    .map(|p| p.new..p.new + (p.old.end - p.old.start))
                    .collect(),
                handler: s.handler,
                jump_target: s.jump_target,
            })
            .collect();
        let rebuilt = match ScopeTable::from_pieces(&placed) {
            Ok(t) => t,
            Err(e) => {
                self.mismatches
                    .push(format!("{name}: shuffled scopes: {e}"));
                return;
            }
        };
        self.scope_tables_shuffled += 1;
        let found = |t: &ScopeTable, at: u32| -> Vec<(u32, u32)> {
            t.scopes_at(at)
                .map(|s| (s.handler, s.jump_target))
                .collect()
        };
        for p in &pieces {
            for old in p.old.clone() {
                let new = p.new + (old - p.old.start);
                if found(table, old) != found(&rebuilt, new) {
                    self.mismatches.push(format!(
                        "{name}: {table:X?} shuffled as {rebuilt:X?}: {new:#X} isn't in the \
                         scopes {old:#X} was"
                    ));
                    return;
                }
            }
            self.bytes_checked += u64::from(p.old.end - p.old.start);
        }
    }

    pub fn object(&mut self, name: &str, data: &[u8]) {
        let Ok(object) = ObjectFile::parse(data) else {
            return;
        };
        let (x64, addr32nb) = match object.machine() {
            Machine::AMD64 => (true, turbonop_coff::relocation::amd64::ADDR32NB),
            Machine::ARM64 | Machine::ARM64EC => {
                (false, turbonop_coff::relocation::arm64::ADDR32NB)
            }
            _ => return,
        };
        let Some(source) = ObjectSource::new(&object, addr32nb) else {
            return;
        };
        self.files += 1;
        let mut seen = HashSet::new();
        for (index, pdata) in source.sections.iter().enumerate() {
            if !object.section_name(pdata).starts_with(b".pdata") {
                continue;
            }
            let len = object.section_data(pdata).len();
            let (entry, unwind_field) = if x64 { (12, 8) } else { (8, 4) };
            for at in (0..len / entry).map(|i| i * entry) {
                let field = u32::try_from(at + unwind_field).unwrap_or(u32::MAX);
                let Some(unwind) = source.follow(
                    (index, 0),
                    field,
                    word(object.section_data(pdata).get(at + unwind_field..)).unwrap_or(0),
                ) else {
                    continue;
                };
                let Some(bytes) = source.bytes(unwind) else {
                    continue;
                };
                let handler_field = if x64 {
                    x64_handler_field(bytes)
                } else {
                    arm64_handler_field(bytes)
                };
                let Some(handler_field) = handler_field.and_then(|f| u32::try_from(f).ok()) else {
                    continue;
                };
                let Some((symbol, _)) = source.relocation(unwind.0, unwind.1 + handler_field)
                else {
                    continue;
                };
                self.functions_with_handlers += 1;
                let handler = source.name(symbol).to_string();
                let kind = Kind::from_name(&handler);
                *self.handlers.entry(handler).or_default() += 1;
                let data = (unwind.0, unwind.1 + handler_field + 4);
                match kind {
                    Some(Kind::Fh3 | Kind::Fh4) => {
                        let value = word(source.bytes(data)).unwrap_or(0);
                        let Some(info) = source.follow(data, 0, value) else {
                            self.unsupported("handler data", EhTableError::Missing("the FuncInfo"));
                            continue;
                        };
                        if !seen.insert(info) {
                            continue;
                        }
                        if kind == Some(Kind::Fh3) {
                            self.fh3(name, &source, info);
                        } else {
                            self.fh4(name, &source, info);
                        }
                    }
                    Some(Kind::Seh) if seen.insert(data) => {
                        self.seh(name, &source, data);
                    }
                    Some(Kind::Seh) | None => {}
                }
            }
        }
    }

    /// Any file: an image, an object, or a library of objects.
    pub fn file(&mut self, name: &str, data: &[u8]) {
        if data.starts_with(b"MZ") {
            self.image(name, data);
        } else if Archive::is_archive(data) {
            let Ok(archive) = Archive::parse(data) else {
                return;
            };
            for member in archive.files() {
                let member_name = format!("{name}({})", String::from_utf8_lossy(&member.name));
                self.object(&member_name, member.data);
            }
        } else {
            self.object(name, data);
        }
    }
}

/// A piece of code: where it was, and where it starts now.
struct Piece {
    old: core::ops::Range<u32>,
    new: u32,
}

/// The code from `begin` to `end` cut at `cuts` (those inside it) and at
/// pseudo-random places between, and the pieces shuffled, the first kept
/// first, laid out from `begin` again. None if there is nothing to move.
fn shuffle(begin: u32, end: u32, cuts: impl Iterator<Item = u32>, seed: u64) -> Option<Vec<Piece>> {
    if end <= begin || end - begin > 1 << 20 {
        return None;
    }
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut points: Vec<u32> = cuts.filter(|&c| begin < c && c < end).collect();
    for _ in 0..4 {
        points.push(begin + 1 + (random() % u64::from(end - begin)) as u32 % (end - begin).max(1));
    }
    points.retain(|&c| begin < c && c < end);
    points.push(begin);
    points.push(end);
    points.sort_unstable();
    points.dedup();
    let mut pieces: Vec<core::ops::Range<u32>> = points.windows(2).map(|w| w[0]..w[1]).collect();
    if pieces.len() < 2 {
        return None;
    }
    for i in (2..pieces.len()).rev() {
        let j = 1 + (random() % i as u64) as usize;
        pieces.swap(i, j);
    }
    let mut next = begin;
    Some(
        pieces
            .into_iter()
            .map(|old| {
                let piece = Piece {
                    new: next,
                    old: old.clone(),
                };
                next += old.end - old.start;
                piece
            })
            .collect(),
    )
}

pub fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if dir.is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Every file in `files`, read and checked, across the cores.
pub fn check(files: &[PathBuf]) -> Counts {
    let parts = turbonop_par::map(files, 1, |path| {
        let mut counts = Counts::default();
        if let Ok(data) = std::fs::read(path) {
            counts.file(&path.display().to_string(), &data);
        }
        counts
    });
    let mut counts = Counts::default();
    for part in parts {
        counts.add(part);
    }
    counts
}
