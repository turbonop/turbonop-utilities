//! The state for the next link, once a patch's image and PDB are written: the
//! last link's, with what the patch changed. Most of it is rewritten where it
//! is in the `.ilk`.

use super::changes::Found;
use super::last_link::{InputsNow, LastLink, LastReferences};
use super::objects::{ChangedObject, Member, key_of};
use super::patcher::{Grown, Patcher};
use super::{Failed, Laps};
use crate::address::Rva;
use crate::identity::{ContentHash, ContributionId, ObjectKey};
use crate::ilk::{Side, kind};
use crate::incremental::{
    ChangedRecords, GsiState, PchObject, PdbKey, Place, Stamp, pch_signature, section_identities,
    sections_hash, shape, stamp, stamp_of, types_hash,
};
use crate::pdb::BuiltPdb;
use std::path::Path;
use turbonop_hash::Map;

/// State being saved on a thread of its own: waited for whatever becomes
/// of the patch, not left writing into an `.ilk` the full link after it has.
pub(super) struct Saving(Option<turbonop_par::Aside<'static, std::io::Result<()>>>);

impl Saving {
    fn start(save: impl FnOnce() -> std::io::Result<()> + Send + 'static) -> Saving {
        Saving(Some(turbonop_par::aside(save)))
    }

    /// Saves the hashes and indices of `built`'s type servers, the PDB `key`'s,
    /// while that is written: the `.ilk`'s once it's committed, after.
    pub fn servers(built: &mut BuiltPdb, side: Side, key: PdbKey) -> Saving {
        let servers = std::mem::take(&mut built.servers);
        Saving::start(move || match servers.is_empty() {
            true => Ok(()),
            false => crate::incremental::save_server_hashes(&side, key, &servers),
        })
    }

    /// Saves `built`'s GSI's state, the PDB `key`'s.
    pub fn gsi(built: &mut BuiltPdb, side: Side, key: PdbKey) -> Saving {
        let (gsi, changes): (Option<GsiState>, _) = (built.gsi.take(), built.gsi_changes.take());
        let from = built.last.map(|last| last.0);
        Saving::start(move || match (gsi, changes, from) {
            (Some(gsi), Some((modules, shared)), Some(from)) => {
                crate::incremental::save_gsi_changes(&side, from, key, &gsi, &modules, &shared)
            }
            (Some(gsi), _, _) => crate::incremental::save_gsi(&side, key, &gsi),
            _ => Ok(()),
        })
    }

    pub fn join(mut self) -> std::io::Result<()> {
        let thread = self.0.take().map(turbonop_par::Aside::join);
        thread.map_or(Ok(()), |ended| {
            ended.unwrap_or_else(|_| Err(std::io::Error::other("not saved")))
        })
    }
}

impl Drop for Saving {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            let _ = thread.join();
        }
    }
}

/// What a patch moved, added and removed, for the state: the patcher's, once
/// it's done.
pub(super) struct Moved {
    /// Each moved or added contribution's place.
    places: Map<ContributionId, Place>,
    /// The removed ones.
    removed: Vec<ContributionId>,
    /// See [`Patcher::grown`].
    grown: Vec<Grown>,
    /// The symbol table's entries of the globals moved: where each is in it,
    /// and its RVA now; those added, by name; and where those gone are.
    entries: Vec<(usize, Rva)>,
    added: Vec<(Vec<u8>, Rva)>,
    gone: Vec<usize>,
    /// See [`super::place::Placing`].
    pub rooms_taken: Vec<(ContributionId, Place)>,
    pub aliases: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Moved {
    pub fn of(
        patcher: Patcher<'_>,
        rooms_taken: Vec<(ContributionId, Place)>,
        aliases: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Moved {
        let mut names: Vec<(&[u8], Rva)> = patcher
            .moved_symbols
            .iter()
            .map(|(name, &rva)| (&name[..], rva))
            .collect();
        // (The map's order is another in each process.)
        names.sort_unstable();
        let entries = patcher.syms.moved_entries(&names);
        let added = names
            .iter()
            .filter(|(name, _)| patcher.added_symbols.contains_key(*name))
            .map(|&(name, rva)| (name.to_vec(), rva))
            .collect();
        Moved {
            entries,
            added,
            places: patcher.moved,
            removed: patcher.removed.iter().map(|r| r.0).collect(),
            grown: patcher.grown,
            gone: patcher.syms.gone_entries(&patcher.removed_names),
            rooms_taken,
            aliases,
        }
    }
}

/// What the state has of a changed object: worked out before the PDB's maker
/// takes the object.
pub(super) struct ObjectRecords {
    path: String,
    key: ObjectKey,
    member: Option<Member>,
    /// Its sections' kept bits.
    kept: Vec<u8>,
    /// Its sections' identities and sizes.
    sections: Vec<(ContributionId, u32)>,
    /// Their contents' hash, its types', and its shape.
    contents: ContentHash,
    types: ContentHash,
    shape: ContentHash,
    /// Its signature, if it's a precompiled header's object.
    signature: Option<u32>,
}

impl ObjectRecords {
    pub fn of(objects: &[ChangedObject], last: &LastLink<'_>) -> Vec<ObjectRecords> {
        turbonop_par::map(objects, 1, |changed| {
            let ChangedObject { path, object, .. } = changed;
            let ids = section_identities(path, object);
            let sizes = object.sections.iter().map(|sec| sec.size);
            ObjectRecords {
                path: path.clone(),
                key: changed.key,
                member: changed.member,
                kept: changed.kept(last).into_iter().map(u8::from).collect(),
                sections: ids.into_iter().zip(sizes).collect(),
                contents: sections_hash(object),
                types: types_hash(object),
                shape: shape(object),
                signature: pch_signature(object),
            }
        })
    }
}

/// Saves what the next patch needs of the PDB `key`: `built`'s hashes and
/// globals.
pub(super) fn save_pdb_state(
    last: &LastLink<'_>,
    built: &mut BuiltPdb,
    key: PdbKey,
) -> std::io::Result<()> {
    let side = |kind| last.ilk.side(kind);
    crate::incremental::save_hashes(&side(kind::HASHES), key, &built.hashes, built.last)?;
    crate::incremental::save_globals(
        &side(kind::GLOBALS),
        key,
        &built.module_globals,
        built.last.map(|last| last.0),
        built.kept_globals.take(),
    )
}

/// Saves the rest, once the image is written.
pub(super) fn save(
    last: LastLink<'_>,
    objects: &[ObjectRecords],
    found: Found,
    mut references: LastReferences,
    moved: Moved,
    laps: &mut Laps,
) -> Result<(), Failed> {
    // (The removed globals gone, and the moved globals' addresses, before
    // the state that relies on them.)
    let symbols = last.ilk.side(kind::SYMBOLS);
    crate::incremental::write_gone(&symbols, &moved.gone)?;
    crate::incremental::write_moved(&symbols, &moved.entries)?;
    let added: Vec<(&[u8], Rva)> = moved.added.iter().map(|(n, r)| (&n[..], *r)).collect();
    crate::incremental::add_syms(&symbols, &added)?;
    let aliases: Vec<(&[u8], &[u8])> = moved
        .aliases
        .iter()
        .map(|(target, alias)| (&target[..], &alias[..]))
        .collect();
    crate::incremental::add_aliases(&last.ilk.side(kind::ALIASES), &aliases)?;
    laps.lap("symbol table updated");

    let mut update = Update {
        last,
        records: ChangedRecords::default(),
        whole: false,
    };
    update.all(objects, found, &moved);
    let Update {
        mut last,
        records,
        whole,
    } = update;
    laps.lap("state's records made");

    // (The changed references, before the state that relies on them.)
    if let Some(references) = references.changed() {
        crate::incremental::save_references(&last.ilk.side(kind::REFERENCES), references)?;
    }
    last.state.image = stamp_of(last.image);
    write(last, &records, whole, laps)
}

/// Writes the state: the `records` that changed where they are in its file,
/// and what only the overlay holds apart; or `whole`, the overlay folded in,
/// as once that grows past an eighth of the state (16 MB at least).
fn write(
    mut last: LastLink<'_>,
    records: &ChangedRecords,
    whole: bool,
    laps: &mut Laps,
) -> Result<(), Failed> {
    const OVERLAY: u64 = 16 << 20;
    /// An overlay with nothing in it: its magic, its link, and its counts.
    const EMPTY: usize = 8 + 16 + 4 + 3 * 4;
    let state = last.ilk.side(kind::STATE);
    let side = last.ilk.side(kind::OVERLAY);
    let overlay = (!whole).then(|| crate::incremental::encode_overlay(&last.state));
    let limit = (state.size().unwrap_or(0) / 8).max(OVERLAY);
    if let Some(overlay) = overlay.filter(|overlay| overlay.len() as u64 <= limit) {
        crate::incremental::update_records(&state, &last.state, &last.offsets, records)?;
        if overlay.len() <= EMPTY {
            side.remove();
        } else {
            side.write(&overlay)?;
        }
        laps.lap(&format!("overlay written ({} KB)", overlay.len() >> 10));
    } else {
        crate::incremental::read_stubs(&state, &mut last.state, &last.offsets)?;
        let encoded = crate::incremental::encode(&last.state);
        laps.lap(&format!("whole state encoded ({} MB)", encoded.len() >> 20));
        state.write(&encoded)?;
        side.remove();
    }
    laps.lap("state written (the GSI's still being)");
    Ok(())
}

/// The last link's state, as it's made this one's.
struct Update<'a> {
    last: LastLink<'a>,
    /// The records changed where they are.
    records: ChangedRecords,
    /// Whether the state is to be written whole: there are records more or
    /// fewer than it had.
    whole: bool,
}

impl Update<'_> {
    fn all(&mut self, objects: &[ObjectRecords], found: Found, moved: &Moved) {
        for object in objects {
            self.object(object, &found.libraries);
            self.places(object, &moved.places);
        }
        for id in &moved.removed {
            self.last.state.places.remove(*id);
        }
        if let Some(walk) = found.walk {
            self.last.state.layouts = walk.layouts;
            self.whole = true;
        }
        if let Some(key) = found.removed.and_then(|removed| removed.member) {
            self.forget(key);
        }
        if let InputsNow::Removed(path) = &self.last.inputs {
            let path = path.clone();
            self.forget(key_of(&path));
            self.last.state.inputs.retain(|x| x.0 != path);
            let now = &self.last.config.inputs;
            self.last.state.command_inputs.clone_from(now);
        }
        // (The TLS template's and initializer tables' last contribution's
        // room, given up to those added: unless this patch moved that
        // contribution, the last itself grown, its old place left behind.)
        for &(id, place) in &moved.rooms_taken {
            if !moved.places.contains_key(&id) {
                self.place(id, place);
            }
        }
        for (path, stamp) in found.same {
            self.input(&path, stamp);
        }
        let state = &mut self.last.state;
        for (i, stamp) in found.libraries {
            state.libraries[i].1 = stamp;
            self.records.libraries.push(i);
        }
        for (key, stamp) in found.members_same {
            if let Ok(i) = state.stamps.binary_search_by_key(&key, |x| x.0) {
                state.stamps[i].1 = stamp.unwrap_or_default();
                self.records.stamps.push(i);
            }
        }
        for &(rva, size) in &moved.grown {
            if let Some(i) = state.sections.iter().position(|x| x.rva == rva) {
                state.sections[i].virtual_size = size;
                self.records.sections.push(i);
            }
        }
    }

    /// The records of `changed`: its contents, stamps, types and kept bits.
    fn object(&mut self, changed: &ObjectRecords, libraries: &[(usize, Option<Stamp>)]) {
        let (path, key) = (&changed.path, changed.key);
        if self.last.inputs.added().is_some_and(|p| key_of(p) == key) {
            self.add(path, key);
        }
        self.kept(key, &changed.kept);
        self.precompiled_header(changed);
        let state = &mut self.last.state;
        if let Ok(i) = state.objects.binary_search_by_key(&key, |o| o.0) {
            let contents = changed.contents.to_le_bytes();
            state.objects[i].1 = ContentHash::of(&[&contents, &changed.kept]);
            self.records.objects.push(i);
        }
        if let Ok(i) = state.types.binary_search_by_key(&key, |o| o.0) {
            state.types[i].1 = changed.types;
            self.records.types.push(i);
        }
        // (A member's: its library's now.)
        let now = match changed.member {
            Some(member) => {
                let mut libraries = libraries.iter();
                let library = libraries.find(|x| x.0 == member.library as usize);
                library.and_then(|x| x.1)
            }
            None => stamp(Path::new(path), self.last.started),
        };
        // (In place: a stamp not to be trusted, all zeros, which no file's
        // is; an object with none gets none, and is hashed next time.)
        if let Ok(i) = state.stamps.binary_search_by_key(&key, |x| x.0) {
            state.stamps[i] = (
                key,
                now.unwrap_or_default(),
                changed.contents,
                changed.shape,
            );
            self.records.stamps.push(i);
        }
        if let Ok(i) = state.shapes.binary_search_by_key(&key, |x| x.0)
            && state.shapes[i].1 != changed.shape
        {
            state.shapes[i].1 = changed.shape;
            self.records.shapes.push(i);
        }
        self.input(path, now);
    }

    /// Gives the object added, `path` (its key `key`), its records, to be
    /// filled in as a changed one's are.
    fn add(&mut self, path: &str, key: ObjectKey) {
        fn insert<T>(
            records: &mut Vec<T>,
            key: ObjectKey,
            of: impl Fn(&T) -> ObjectKey,
            record: T,
        ) {
            let at = records.partition_point(|x| of(x) < key);
            records.insert(at, record);
        }
        let state = &mut self.last.state;
        insert(&mut state.kept, key, |k| k.0, (key, Vec::new()));
        insert(&mut state.objects, key, |o| o.0, (key, ContentHash::NONE));
        insert(&mut state.types, key, |o| o.0, (key, ContentHash::NONE));
        insert(
            &mut state.stamps,
            key,
            |o| o.0,
            (key, Stamp::default(), ContentHash::NONE, ContentHash::NONE),
        );
        insert(&mut state.shapes, key, |o| o.0, (key, ContentHash::NONE));
        state.inputs.push((path.to_owned(), None));
        state.command_inputs.clone_from(&self.last.config.inputs);
        self.whole = true;
    }

    /// The records of the object `key`, no longer in the link, gone.
    fn forget(&mut self, key: ObjectKey) {
        let state = &mut self.last.state;
        state.objects.retain(|o| o.0 != key);
        state.types.retain(|o| o.0 != key);
        state.stamps.retain(|o| o.0 != key);
        state.shapes.retain(|o| o.0 != key);
        state.kept.retain(|o| o.0 != key);
        self.whole = true;
    }

    /// The kept bits of the object `key`: the overlay's, if they changed.
    fn kept(&mut self, key: ObjectKey, kept: &[u8]) {
        let state = &mut self.last.state;
        if let Ok(i) = state.kept.binary_search_by_key(&key, |k| k.0)
            && state.kept[i].1 != kept
        {
            state.kept[i].1 = kept.to_vec();
            if let Err(at) = state.kept_overlay.binary_search(&key) {
                state.kept_overlay.insert(at, key);
            }
        }
    }

    /// A precompiled header compiled again: its signature now, for the next
    /// patch's users.
    fn precompiled_header(&mut self, changed: &ObjectRecords) {
        let Some(signature) = changed.signature else {
            return;
        };
        let headers = &mut self.last.state.pch;
        match headers.iter_mut().find(|p| p.path == changed.path) {
            Some(known) if known.signature == signature => return,
            Some(known) => known.signature = signature,
            None => headers.push(PchObject {
                signature,
                path: changed.path.clone(),
                member: changed.member.map(|m| (m.library, m.ordinal)),
            }),
        }
        self.whole = true;
    }

    /// Where the sections of `changed` are now: those in `moved` moved or
    /// added, the others' sizes in their places.
    fn places(&mut self, changed: &ObjectRecords, moved: &Map<ContributionId, Place>) {
        for &(id, size) in &changed.sections {
            let was = self.last.state.places.get(&id);
            match (moved.get(&id), was) {
                (Some(&now), Some(_)) => self.place(id, now),
                (Some(&now), None) => {
                    // (A place added: the overlay's. Or one the state's file
                    // has, removed by an earlier patch, back: written where
                    // it is, as a moved one's.)
                    let places = &mut self.last.state.places;
                    places.insert(id, now);
                    if let Some(i) = places.index_of(id).filter(|&i| places.in_file(i)) {
                        self.records.places.push(i);
                    }
                }
                (None, Some(was)) if was.size != size => {
                    let room = (was.size + was.room).saturating_sub(size);
                    self.place(id, Place { size, room, ..was });
                }
                (None, _) => {}
            }
        }
    }

    /// The contribution `id`'s place, if it has one, is `place` now.
    fn place(&mut self, id: ContributionId, place: Place) {
        let places = &mut self.last.state.places;
        if let Some(i) = places.index_of(id) {
            places.set(id, place);
            self.records.places.push(i);
        }
    }

    /// The stamp of the command line's object at `path`, now.
    fn input(&mut self, path: &str, stamp: Option<Stamp>) {
        let inputs = &mut self.last.state.inputs;
        if let Some(i) = inputs.iter().position(|x| x.0 == path) {
            inputs[i].1 = stamp;
            self.records.inputs.push(i);
        }
    }
}
