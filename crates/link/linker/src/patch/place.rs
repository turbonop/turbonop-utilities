//! Where everything a patch moves or adds goes: in its place while it fits,
//! else in the room that the incremental layout left after its kind.

use super::changes::Found;
use super::image::{ImageHead, LastImage, exported_addresses, import_room};
use super::last_link::LastLink;
use super::objects::{ChangedObject, key_of};
use super::patcher::{AddedImport, GrownTable, Patcher, section_at};
use super::walk::NewImport;
use super::{Declined, Write};
use crate::address::Rva;
use crate::config::Machine;
use crate::identity::{ContributionId, NameHash};
use crate::ilk::kind;
use crate::incremental::{Place, is_initializer_piece, section_identities};
use crate::index::{List, SectionId};
use crate::layout::Target;
use crate::object::{DefinedSymbols, Object, Section, SymbolKind, scn};
use crate::own_code::{Code, OwnCode};
use turbonop_hash::{Map, Set};

/// Thread-local variables' section's name.
const THREAD_LOCAL: &[u8] = b".tls$";

/// The most a thread-local variable is aligned to in the TLS template's
/// room, as the template is: its directory says.
const THREAD_LOCAL_ALIGNMENT: u32 = 8;

/// A pointer's size, in the import tables and the initializer tables.
const POINTER: u32 = 8;

/// An import's thunk: x64's, the one machine's whose images are patched.
const THUNK: &Code = &OwnCode::of(Machine::X64).thunk;

/// Where things go, as it's decided: what moved is the patcher's to say.
pub(super) struct Placing<'a, 'f> {
    pub last: &'a LastLink<'a>,
    pub found: &'f Found,
    pub head: &'f ImageHead,
    pub patcher: Patcher<'a>,
    /// How far each of the image's sections goes now.
    tails: Vec<Rva>,
    /// Each move: the old place, the new.
    pub moves: Vec<(Place, Place)>,
    /// Where each added section is.
    pub added: Set<Rva>,
    /// The places of initializer tables' pieces that shrank: their pieces
    /// now in them, not filled as gaps.
    pub reused: Set<Rva>,
    /// The pieces put in an initializer table's room: their base relocations
    /// are the room's.
    pub in_table_room: Set<Rva>,
    /// The last thread-local variable, which gives its room up.
    thread_local_last: Option<(ContributionId, Place)>,
    /// Each initializer table's last piece now, by its end marker's address.
    table_last: Map<Rva, (ContributionId, Place)>,
    /// The contributions that gave their room up, and what's left of it.
    pub rooms_taken: Vec<(ContributionId, Place)>,
    /// The names the added object gives to what it defines: each one's
    /// target, the name.
    pub aliases: Vec<(Vec<u8>, Vec<u8>)>,
    /// The added imports' bytes.
    pub writes: Vec<Write>,
}

/// An added import's thunk, to be placed.
struct Thunk {
    /// Its import's place among the added ones.
    import: usize,
    name: Vec<u8>,
    /// Its address entry's RVA.
    address: Rva,
}

/// Where `size` bytes aligned to `align` would be, from `from`, if they end
/// by `end`.
fn room_for(from: Rva, size: u32, align: u32, end: Rva) -> Option<Rva> {
    let at = u64::from(from).next_multiple_of(u64::from(align));
    let fits = at + u64::from(size) <= u64::from(end);
    u32::try_from(at).ok().filter(|_| fits).map(Rva::new)
}

impl<'a, 'f> Placing<'a, 'f> {
    /// Places what `found` has changed, added, and removed.
    pub fn all(
        last: &'a LastLink<'a>,
        found: &'f Found,
        patcher: Patcher<'a>,
        head: &'f ImageHead,
        image: &mut LastImage,
    ) -> Result<Placing<'a, 'f>, Declined> {
        let sections = &last.state.sections;
        let mut placing = Placing {
            last,
            found,
            head,
            patcher,
            tails: sections.iter().map(|s| s.rva + s.virtual_size).collect(),
            moves: Vec::new(),
            added: Set::default(),
            reused: Set::default(),
            in_table_room: Set::default(),
            thread_local_last: None,
            table_last: Map::default(),
            rooms_taken: Vec::new(),
            aliases: Vec::new(),
            writes: Vec::new(),
        };
        let thunks = placing.imports()?;
        for object in &found.objects {
            placing.grown(object)?;
        }
        for object in &found.objects {
            placing.added(object)?;
        }
        placing.shifted(image)?;
        placing.weak_externals();
        placing.aliases_move()?;
        placing.thunks(thunks)?;
        placing.removed();
        for (s, &tail) in sections.iter().zip(&placing.tails) {
            if tail > s.rva + s.virtual_size {
                placing.patcher.grow(s.rva, tail - s.rva);
            }
        }
        Ok(placing)
    }

    /// The imports added: each one's lookup and address entries in its DLL's
    /// next null slots, its hint/name entry after the names; `__imp_` its
    /// address entry, a public. The functions' thunks are to be placed with
    /// the added sections.
    fn imports(&mut self) -> Result<Vec<Thunk>, Declined> {
        let mut thunks = Vec::new();
        let new = self.found.new_imports();
        if new.is_empty() {
            return Ok(thunks);
        }
        let (tables, (mut names_at, names_end)) = import_room(self.last.image, &self.last.state)?;
        let mut used: Vec<u32> = tables.iter().map(|t| t.entries).collect();
        for import in new {
            let t = tables.get(import.dll);
            let t = t.ok_or("an import added to a DLL the image hasn't")?;
            let k = used[import.dll];
            // (Its terminator after it.)
            if k + 2 > t.slots {
                return Err("no room in a DLL's import tables".into());
            }
            let entry = hint_and_name(import);
            let len = crate::n32(entry.len());
            if room_for(names_at, len, 1, names_end).is_none() {
                return Err("no room for an added import's name".into());
            }
            let address = t.addresses + POINTER * k;
            for at in [t.lookup + POINTER * k, address] {
                let at = self.patcher.file_offset(at);
                let at = at.ok_or("an import table outside the image's file")?;
                let value = u64::from(names_at).to_le_bytes().to_vec();
                self.writes.push((at, value));
            }
            let at = self.patcher.file_offset(names_at);
            let at = at.ok_or("the import names outside the image's file")?;
            self.writes.push((at, entry));
            let symbol = [&b"__imp_"[..], &import.name].concat();
            self.patcher.moved_symbols.insert(symbol.clone(), address);
            self.patcher.added_symbols.insert(symbol, 0);
            if let Some(name) = &import.thunk {
                thunks.push(Thunk {
                    import: self.patcher.added_imports.len(),
                    name: name.clone(),
                    address,
                });
            }
            self.patcher.added_imports.push(AddedImport {
                dll: t.name.clone(),
                library: import.library.clone(),
                table: t.addresses,
                entry: k,
                name: (names_at, len),
                thunk: None,
            });
            names_at += len;
            used[import.dll] += 1;
        }
        for (t, &now) in tables.iter().zip(&used) {
            if now == t.entries {
                continue;
            }
            for rva in [t.lookup, t.addresses] {
                self.patcher.import_tables.push(GrownTable {
                    rva,
                    addresses: t.addresses,
                    was: t.entries,
                    now,
                });
            }
            // (The address table's terminator, a public, after them.)
            let dot = t.name.iter().rposition(|&c| c == b'.');
            let stem = &t.name[..dot.unwrap_or(t.name.len())];
            self.patcher.moved_symbols.insert(
                [&b"\x7f"[..], stem, b"_NULL_THUNK_DATA"].concat(),
                t.addresses + POINTER * now,
            );
        }
        Ok(thunks)
    }

    /// The last link's address of `name`, if it's in the image.
    fn address_of(&self, name: &[u8]) -> Option<Rva> {
        match self.last.symbols.place(name)?.target {
            Target::Rva(rva) => Some(rva),
            _ => None,
        }
    }

    /// The last of the last link's contributions that start in a range of
    /// addresses.
    fn last_between(&self, from: Rva, to: Rva) -> Option<(ContributionId, Place)> {
        let places = self.last.state.places.iter();
        places
            .filter(|(_, p)| p.rva >= from && p.rva < to)
            .max_by_key(|(_, p)| p.rva + p.size)
    }

    /// Notes that a contribution has only the room up to `at` left.
    fn take_room(&mut self, (id, place): (ContributionId, Place), at: Rva) {
        self.rooms_taken.retain(|x| x.0 != id);
        let room = at - (place.rva + place.size);
        self.rooms_taken.push((id, Place { room, ..place }));
    }

    /// The place for the thread-local variable `id` in the TLS template's
    /// room, if it fits: after the last variable, before `_tls_end`.
    fn in_template(&mut self, id: ContributionId, sec: &Section) -> Option<Place> {
        let end = self.address_of(b"_tls_end")?;
        let (start, _) = self.last.symbols.tls?;
        if sec.alignment() > THREAD_LOCAL_ALIGNMENT {
            return None;
        }
        let prior = self
            .thread_local_last
            .or_else(|| self.last_between(start, end))?;
        let used = prior.1.rva + prior.1.size;
        let at = room_for(used, sec.size, sec.alignment(), end)?;
        self.take_room(prior, at);
        let place = Place {
            rva: at,
            size: sec.size,
            room: end - (at + sec.size),
        };
        self.thread_local_last = Some((id, place));
        Some(place)
    }

    /// The place for the piece `id`, in a section named `name`, in its
    /// initializer table's room, if it fits: after the table's last piece,
    /// before its end marker, as a thread-local variable's. Its pointers'
    /// base relocations are there, skipped, to be made the pointers'.
    fn in_table(&mut self, name: &[u8], id: ContributionId, size: u32) -> Option<Place> {
        let (start, end) = initializer_markers(name)?;
        let (start, end) = (self.address_of(&start)?, self.address_of(&end)?);
        let prior = match self.table_last.get(&end) {
            Some(&prior) => prior,
            None => self.last_between(start, end)?,
        };
        let used = prior.1.rva + prior.1.size;
        let room_end = used + prior.1.room;
        let at = room_for(used, size, POINTER, room_end.min(end))?;
        self.take_room(prior, at);
        let place = Place {
            rva: at,
            size,
            room: room_end - (at + size),
        };
        self.table_last.insert(end, (id, place));
        self.in_table_room.insert(at);
        Some(place)
    }

    /// The place for `sec` after the last of the image's section `i`, if it
    /// fits. Uninitialized data has no bytes in the file, and may go up to
    /// the next section; else as far as the section's bytes in the file go.
    fn in_tail(&mut self, i: usize, sec: &Section) -> Option<Place> {
        let sections = &self.last.state.sections;
        let section = &sections[i];
        let next = sections.get(i + 1).map(|next| next.rva);
        let uninitialized = sec.characteristics & scn::CNT_UNINITIALIZED_DATA != 0;
        let end = if uninitialized {
            next.unwrap_or(section.rva + section.virtual_size)
        } else {
            let bytes_end = section.rva + section.raw_size;
            next.map_or(bytes_end, |next| next.min(bytes_end))
        };
        let at = room_for(self.tails[i], sec.size, sec.alignment(), end)?;
        self.tails[i] = at + sec.size;
        Some(Place {
            rva: at,
            size: sec.size,
            room: 0,
        })
    }

    /// The names `object` defines in its section `s`, which is at `at` now.
    /// One new to the image is added to its publics; one it has is moved (a
    /// copy that takes over a removed object's, say).
    fn define(&mut self, object: &Object, symbols: &DefinedSymbols, s: SectionId, at: Rva) {
        let thread_local = object.sections[s].name(object) == THREAD_LOCAL;
        for (sym, value) in symbols.in_section(object, s) {
            let name = sym.name(object);
            let now = at.wrapping_add(value);
            self.patcher.moved_symbols.insert(name.to_vec(), now);
            if self.last.symbols.place(name).is_none() {
                let ty = if thread_local { 0 } else { sym.ty };
                self.patcher.add_symbol(name, ty);
            }
        }
    }

    /// The sections of `changed` that their places don't hold any more:
    /// moved to the tail of their section (what its alignment leaves
    /// unused), where nothing outside the object reaches them but through
    /// stubs. (See the design, "Moving a function in a patch".)
    fn grown(&mut self, changed: &ChangedObject) -> Result<(), Declined> {
        let (path, object) = (&changed.path, &changed.object);
        let ids = section_identities(path, object);
        let places = self.patcher.places(path, object);
        let mut symbols = None;
        for (s, sec) in object.sections.enumerate() {
            let Some(was) = places[s] else { continue };
            // (In its place still, if it fits and the place has its
            // alignment.)
            let aligned = was.rva.is_aligned(sec.alignment());
            if sec.size <= was.size + was.room && aligned {
                continue;
            }
            let name = sec.name(object);
            let grew = match aligned {
                true => format!("{path}: a section grew past its room"),
                false => format!("{path}: a section's alignment grew past its place"),
            };
            let Some(i) = section_at(&self.last.state.sections, was.rva) else {
                return Err(grew.into());
            };
            // (An initializer table's piece: its old slots made null, its
            // base relocations the room's.)
            let in_table = match is_initializer_piece(name) && aligned {
                true => self.in_table(name, ids[s], sec.size),
                false => None,
            };
            let new = if let Some(place) = in_table {
                place
            } else if name == THREAD_LOCAL && aligned {
                let place = self.in_template(ids[s], sec);
                place.ok_or_else(|| format!("{grew} (of a table, .tls$)"))?
            } else if let Some(why) = self.cannot_move(object, sec, was) {
                let name = String::from_utf8_lossy(name);
                return Err(format!("{grew} ({why}, {name})").into());
            } else {
                self.in_tail(i, sec).ok_or_else(|| {
                    format!(
                        "{path}: a section grew past its room and its section's tail ({})",
                        String::from_utf8_lossy(&self.last.state.sections[i].name)
                    )
                })?
            };
            self.patcher.moved.insert(ids[s], new);
            let symbols = symbols.get_or_insert_with(|| DefinedSymbols::of(object));
            self.define(object, symbols, s, new.rva);
            self.moves.push((was, new));
        }
        Ok(())
    }

    /// Why `sec`, of `object`, can't be moved from `was` to its section's
    /// tail, if it can't: something has its address but its stub and the
    /// object's own references.
    fn cannot_move(&self, object: &Object, sec: &Section, was: Place) -> Option<&'static str> {
        let entry = self.head.entry;
        if !crate::incremental::is_plain(sec.name(object), sec.characteristics) {
            Some("of a table")
        } else if self.head.guarded || self.head.exports.0 != Rva::ZERO {
            Some("the image has guard tables or exports")
        } else if entry >= was.rva && entry < was.rva + was.size.max(1) {
            Some("the entry point")
        } else if sec.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
            Some("uninitialized")
        } else {
            None
        }
    }

    /// The sections that `changed` added: placed in the tail of the section
    /// their kind's in (where the object's others of their name are;
    /// `.pdata`'s, at the end of its table).
    fn added(&mut self, changed: &ChangedObject) -> Result<(), Declined> {
        if changed.changes.added.is_empty() {
            return Ok(());
        }
        let (path, object) = (&changed.path, &changed.object);
        let ids = section_identities(path, object);
        let places = self.patcher.places(path, object);
        let symbols = DefinedSymbols::of(object);
        for &s in &changed.changes.added {
            let sec = &object.sections[s];
            if sec.characteristics & scn::MEM_DISCARDABLE != 0 {
                continue;
            }
            let name = sec.name(object);
            let no_room = |why: &str| {
                let name = String::from_utf8_lossy(name);
                format!("{path}: no room for a section added ({name}){why}")
            };
            let place = if name == THREAD_LOCAL {
                if sec.alignment() > THREAD_LOCAL_ALIGNMENT {
                    return Err(format!("{path}: a thread-local variable aligned past 8").into());
                }
                self.in_template(ids[s], sec).ok_or_else(|| no_room(""))?
            } else if is_initializer_piece(name) {
                let place = self
                    .in_freed_slots(changed, name, sec.size)
                    .or_else(|| self.in_table(name, ids[s], sec.size));
                place.ok_or_else(|| {
                    let found = |name: &[u8]| self.last.symbols.place(name).is_some();
                    no_room(match initializer_markers(name) {
                        Some((start, end)) if found(&start) && found(&end) => {
                            " (its table's room full)"
                        }
                        _ => " (its table's markers not in the image)",
                    })
                })?
            } else {
                let i = self.section_for(object, &places, name);
                let place = i.and_then(|i| self.in_tail(i, sec));
                place.ok_or_else(|| no_room(""))?
            };
            self.patcher.moved.insert(ids[s], place);
            self.added.insert(place.rva);
            self.define(object, &symbols, s, place.rva);
        }
        Ok(())
    }

    /// The place of an initializer table's piece of `name` that `changed`
    /// had, if `size` fits it: its pointers first, as a full link's, the
    /// rest null.
    fn in_freed_slots(&mut self, changed: &ChangedObject, name: &[u8], size: u32) -> Option<Place> {
        let name = NameHash::of(&[name]);
        let removed = changed.changes.removed_initializers.iter();
        let mut places = removed
            .filter(|x| x.name == name)
            .filter_map(|x| self.last.state.places.get(&x.section));
        let place = places.next()?;
        (place.size >= size && self.reused.insert(place.rva)).then_some(place)
    }

    /// Which of the image's sections an added section named `name` of
    /// `object` (its sections at `places`) goes in.
    fn section_for(
        &self,
        object: &Object,
        places: &List<SectionId, Option<Place>>,
        name: &[u8],
    ) -> Option<usize> {
        let sections = &self.last.state.sections;
        let named = |name: &[u8]| sections.iter().position(|x| x.name == name);
        if name.starts_with(b".pdata") {
            return named(b".pdata");
        }
        let mut others = object.sections.iter().zip(places);
        let alike = others.find(|(o, p)| o.name(object) == name && p.is_some());
        // (None of its name in the object: the section a link puts it in,
        // `.text` for `.text$x`, `.rdata` for `.xdata`.)
        alike
            .and_then(|(_, p)| section_at(sections, p.map_or(Rva::ZERO, |p| p.rva)))
            .or_else(|| named(&crate::layout::output_section(name, self.last.config)))
    }

    /// The symbols that moved within their sections: where they are now; a
    /// function's stub pointed at it, a datum only where no other object
    /// refers to it; one new to the image, added (reached directly).
    fn shifted(&mut self, image: &mut LastImage) -> Result<(), Declined> {
        // (What the image exports, read if a symbol shifted.)
        let mut exported: Option<Set<Rva>> = None;
        for changed in &self.found.objects {
            if changed.changes.shifted.is_empty() {
                continue;
            }
            let (path, object) = (&changed.path, &changed.object);
            let ids = section_identities(path, object);
            let places = self.patcher.places(path, object);
            let symbols = DefinedSymbols::of(object);
            for id in &changed.changes.shifted {
                let section = ids.enumerate().find(|&(_, x)| x == id).map(|(s, _)| s);
                let Some((s, place)) = section.and_then(|s| Some((s, places[s]?))) else {
                    continue;
                };
                for (sym, value) in symbols.in_section(object, s) {
                    let name = sym.name(object);
                    if self.patcher.moved_symbols.contains_key(name) {
                        continue;
                    }
                    let now = place.rva.wrapping_add(value);
                    let was = self.last.symbols.place(name).map(|p| p.target);
                    if was == Some(Target::Rva(now)) {
                        continue;
                    }
                    // (What the image has its address in, not its stub's.)
                    if let Some(Target::Rva(was)) = was {
                        if self.head.exports.0 != Rva::ZERO && exported.is_none() {
                            exported =
                                Some(exported_addresses(image, &self.last.state, self.head)?);
                        }
                        let exported = exported.as_ref().is_some_and(|e| e.contains(&was));
                        let name = String::from_utf8_lossy(name);
                        if was == self.head.entry {
                            return Err(format!("{path}: the entry point, {name}, moved").into());
                        }
                        if self.head.guarded {
                            return Err(format!(
                                "{path}: {name} moved, and the image has guard tables"
                            )
                            .into());
                        }
                        if exported {
                            return Err(format!("{path}: {name}, exported, moved").into());
                        }
                    }
                    self.patcher.moved_symbols.insert(name.to_vec(), now);
                    if was.is_none() {
                        self.patcher.add_symbol(name, sym.ty);
                    }
                }
            }
        }
        Ok(())
    }

    /// The added object's weak externals nothing defines: their names at
    /// their defaults' addresses, publics as a full link makes them.
    fn weak_externals(&mut self) {
        let Some(added) = self.last.inputs.added().map(|p| key_of(p)) else {
            return;
        };
        let Some(changed) = self.found.objects.iter().find(|r| r.key == added) else {
            return;
        };
        let object = &changed.object;
        let places = self.patcher.places(&changed.path, object);
        for (i, sym) in object.symbols.enumerate() {
            let SymbolKind::Weak { default, .. } = sym.kind else {
                continue;
            };
            let default = object.symbols.get(default);
            let name = sym.name(object);
            if self.last.symbols.place(name).is_none()
                && !self.patcher.moved_symbols.contains_key(name)
                && let Target::Rva(at) = self.patcher.target(object, &places, i, false)
            {
                self.patcher.moved_symbols.insert(name.to_vec(), at);
                self.patcher.add_symbol(name, default.map_or(0, |d| d.ty));
            }
            if let Some(default) = default
                && self.patcher.added_symbols.contains_key(name)
            {
                let target = default.name(object).to_vec();
                self.aliases.push((target, name.to_vec()));
            }
        }
    }

    /// The other names of what moved, its weak externals' and
    /// `/ALTERNATENAME`s', move with it.
    fn aliases_move(&mut self) -> Result<(), Declined> {
        let symbols = &self.last.symbols;
        let target_of = |name: &[u8]| symbols.place(name).map(|p| p.target);
        let moved_symbols = &mut self.patcher.moved_symbols;
        if moved_symbols.is_empty() {
            return Ok(());
        }
        let moved: Map<NameHash, (Option<Target>, Rva)> = moved_symbols
            .iter()
            .map(|(name, &now)| (NameHash::of(&[name]), (target_of(name), now)))
            .collect();
        let of = moved.keys().copied().collect();
        let aliases = crate::incremental::aliases_of(&self.last.ilk.side(kind::ALIASES), &of);
        for (target, alias) in aliases.ok_or("no other names of the last link's globals")? {
            let (was, now) = moved[&target];
            // (Its own address the same as what it names: not given up
            // since, nor another's now.)
            if was.is_some() && target_of(&alias) == was && !moved_symbols.contains_key(&alias) {
                moved_symbols.insert(alias, now);
            }
        }
        Ok(())
    }

    /// The added imports' thunks: in the tail of `.text`, packed, as a full
    /// link packs them among the code; each one `jmp [its address entry]`,
    /// its name a function's public.
    fn thunks(&mut self, thunks: Vec<Thunk>) -> Result<(), Declined> {
        const NO_ROOM: &str = "no room for an added import's thunk";
        if thunks.is_empty() {
            return Ok(());
        }
        let sections = &self.last.state.sections;
        let i = sections.iter().position(|x| x.name == b".text");
        let i = i.ok_or(NO_ROOM)?;
        let end = sections[i].rva + sections[i].raw_size;
        let end = sections.get(i + 1).map_or(end, |next| next.rva.min(end));
        for thunk in thunks {
            let at = room_for(self.tails[i], THUNK.size(), THUNK.align, end).ok_or(NO_ROOM)?;
            self.tails[i] = at + THUNK.size();
            let mut code = THUNK.bytes.to_vec();
            for r in THUNK.references {
                let field = at + r.at;
                let distance = thunk.address.wrapping_sub(field + 4).to_le_bytes();
                code[r.at as usize..][..4].copy_from_slice(&distance);
            }
            let offset = self.patcher.file_offset(at).ok_or(NO_ROOM)?;
            self.writes.push((offset, code));
            let name = thunk.name;
            self.patcher.moved_symbols.insert(name.clone(), at);
            self.patcher
                .add_symbol(&name, turbonop_coff::symbol_type::FUNCTION);
            self.patcher.added_imports[thunk.import].thunk = Some((name, at));
        }
        Ok(())
    }

    /// What was removed: its places given up, its names gone.
    fn removed(&mut self) {
        let found = self.found;
        let object = found.removed.iter();
        let object = object.flat_map(|r| r.references.sections.iter().map(|s| &s.0));
        let sections = found.objects.iter().flat_map(|r| &r.changes.removed);
        for id in object.chain(sections) {
            if let Some(place) = self.last.state.places.get(id) {
                self.patcher.removed.push((*id, place));
            }
        }
        let names = found.removed.iter().flat_map(|r| &r.names);
        let others = found.objects.iter().flat_map(|r| &r.changes.removed_names);
        self.patcher.removed_names.extend(names.chain(others));
    }
}

/// `import`'s hint/name entry: an even number of bytes.
fn hint_and_name(import: &NewImport) -> Vec<u8> {
    let mut entry = import.hint.to_le_bytes().to_vec();
    entry.extend_from_slice(&import.name);
    entry.push(0);
    if entry.len() % 2 == 1 {
        entry.push(0);
    }
    entry
}

/// The names of the markers of an initializer table's piece's
/// (`.CRT$XCU`'s) table: its start's (`__xc_a`) and its end's (`__xc_z`).
fn initializer_markers(piece: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    // (The run-time checks': `__rtc_iaa` and `__rtc_izz`, `__rtc_taa` and
    // `__rtc_tzz`.)
    if let Some(rest) = piece.strip_prefix(b".rtc$") {
        let letter = rest.first()?.to_ascii_lowercase();
        if !matches!(letter, b'i' | b't') {
            return None;
        }
        return Some((
            [b"__rtc_", &[letter][..], b"aa"].concat(),
            [b"__rtc_", &[letter][..], b"zz"].concat(),
        ));
    }
    let letter = piece.get(6)?.to_ascii_lowercase();
    if !matches!(letter, b'c' | b'i' | b'p' | b't') {
        return None;
    }
    Some((
        vec![b'_', b'_', b'x', letter, b'_', b'a'],
        vec![b'_', b'_', b'x', letter, b'_', b'z'],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_found_only_in_the_room() {
        let room = |from, size, align, end| {
            room_for(Rva::new(from), size, align, Rva::new(end)).map(Rva::raw)
        };
        assert_eq!(room(0x1001, 8, 16, 0x1018), Some(0x1010));
        assert_eq!(room(0x1001, 9, 16, 0x1018), None);
        assert_eq!(room(0x1000, 0, 1, 0x1000), Some(0x1000));
        // (As large as a section's header may say.)
        assert_eq!(room(0x1000, u32::MAX, 16, u32::MAX), None);
        assert_eq!(room(u32::MAX, 0, 8192, u32::MAX), None);
    }

    #[test]
    fn an_initializer_tables_markers() {
        let names = |piece: &str| {
            initializer_markers(piece.as_bytes()).map(|(a, z)| {
                let text = |n: Vec<u8>| String::from_utf8(n).unwrap();
                (text(a), text(z))
            })
        };
        let both = |a: &str, z: &str| Some((a.to_owned(), z.to_owned()));
        assert_eq!(names(".CRT$XCU"), both("__xc_a", "__xc_z"));
        assert_eq!(names(".CRT$XTX"), both("__xt_a", "__xt_z"));
        assert_eq!(names(".rtc$IMZ"), both("__rtc_iaa", "__rtc_izz"));
        assert_eq!(names(".CRT$XLB"), None);
        assert_eq!(names(".CRT$"), None);
        assert_eq!(names(".rtc$"), None);
    }
}
