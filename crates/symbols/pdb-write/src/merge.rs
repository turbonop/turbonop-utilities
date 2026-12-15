//! Merging CodeView type and id records from many sources (objects'
//! `.debug$T`, and type server PDBs for `/Zi`) into one TPI and one IPI,
//! on every core.
//!
//! The approach is lld's GHASH: each record's hash covers its bytes and,
//! in place of each index it holds, the hash of the record that index
//! names, so that two records are the same exactly when their hashes are
//! (128 bits: a collision is far less likely than a cosmic ray). Each
//! source hashes its records in order (a record only refers to earlier
//! ones) and the sources hash in parallel. The hashes are then binned by
//! shard; each shard, on its own thread, keeps a hash's first occurrence
//! in (source, record) order; the winners, sorted into that order, are
//! numbered from 0x1000; and the records are rewritten with their indices
//! renumbered, in parallel, into the streams' buffers.

mod bins;
mod definitions;
mod emit;
mod hashing;
mod index;
mod merged;
mod numbering;
mod prehashed;
mod pruned;
mod reach;
mod records;

pub use hashing::{TypeHash, hash_records, is_id_kind, name_hash};
pub use index::{MergedIndex, SourceIndex, WinnerId};
pub use merged::{IndexMap, Merged, Prefix, RecordsOut, SourceLine, Stream, TypeTags};
pub use prehashed::{KnownIndices, Prehashed, SourceOrPrehashed};
pub use reach::Claim;
pub use records::{ObjectRecords, ObjectRecordsIter, Records};

use crate::msf::TooLarge;
use bins::Bins;
use definitions::{Definitions, find_definitions};
pub use emit::MOST_RECORD_BYTES;
use emit::Writer;
use numbering::{Numbered, number};
use pruned::{NewIndices, kept_of};
use reach::Unpruned;
use records::object_record;

/// The first index of a record: those below are simple types'.
const FIRST_RECORD: u32 = turbonop_codeview::types::TypeIndex::FIRST_NON_SIMPLE;

/// Where type records come from.
pub enum Source<'a> {
    /// An object's records (whole records: length, kind, body), in one
    /// index space from 0x1000 (for `/Yu`, the precompiled header's first).
    Object(ObjectRecords<'a>),
    /// A `/Yu` object's records as [`Source::Object`]'s, its precompiled
    /// header's (the first `n` of `head`) not copied: one list for all the
    /// header's users, then its own (`own`).
    Prefixed {
        head: std::sync::Arc<[&'a [u8]]>,
        n: usize,
        own: ObjectRecords<'a>,
    },
    /// A type server's (a PDB's) TPI and IPI records.
    Pdb {
        /// TPI records.
        types: Records<'a>,
        /// IPI records.
        ids: Records<'a>,
        /// Its `/names` (what its `LF_UDT_MOD_SRC_LINE` records name).
        names: Option<turbonop_pdb::StringTable<'a>>,
    },
    /// A PDB whose records are written already (an incremental link's last
    /// one, appended to): how many types and ids, known by their hashes
    /// alone ([`Prehashed::from_hashes`]). Numbered first, its records
    /// keep their indices; none of them is emitted (see
    /// [`Merged::known`]).
    Known { types: u32, ids: u32 },
}

/// What a [`Source::Known`]'s record reads as: a record of no kind, with
/// no references (it is written already, and never emitted).
const KNOWN_RECORD: &[u8] = &[2, 0, 0, 0];

/// Where a record is: its source, which of its tables (0: its types, or an
/// object's records; 1: a PDB's ids), and its place there.
#[derive(Clone, Copy)]
struct Place {
    source: u32,
    table: u8,
    index: u32,
}

/// A record that the merge keeps of those alike (the first): its place, its
/// shard, and its slot there.
#[derive(Clone, Copy)]
struct Winner {
    place: Place,
    shard: u32,
    slot: u32,
}

/// The record of winner `p` (of `sources`).
fn winner_record<'s>(sources: &[&'s Source<'_>], p: &Place) -> &'s [u8] {
    let (source, i) = (sources[p.source as usize], p.index as usize);
    match source {
        Source::Object(_) | Source::Prefixed { .. } => {
            object_record(source, i).expect("a winner's record")
        }
        // (Written already: no references to follow, and never emitted.)
        Source::Known { .. } => KNOWN_RECORD,
        Source::Pdb { types, ids, .. } => if p.table == 0 { types } else { ids }
            .get(i)
            .expect("a winner's record"),
    }
}

/// What a part of the image refers to: its types, its ids.
pub type IndicesFound = (Vec<MergedIndex>, Vec<MergedIndex>);

/// Merges `sources`' records. `roots` gives what the image refers to (the
/// symbols' types and ids, each source's indices mapped by the maps it is
/// given) in parts, as it finds them: types and ids, duplicates and all.
/// An error if the types' or the ids' records are more than a stream
/// holds ([`MOST_RECORD_BYTES`]): so is each way of finishing a merge.
pub fn merge(
    sources: &[Source<'_>],
    roots: impl FnOnce(&[IndexMap]) -> Vec<IndicesFound>,
) -> Result<Merged, TooLarge> {
    prepare(sources).finish(roots)
}

/// The merge's first part, which needs only the sources: their records
/// numbered (each source's map) and the first occurrences in order. A
/// linker can do it while it lays out the image; [`Prepared::finish`] then
/// takes what the image refers to.
pub struct Prepared<'s, 'a> {
    sources: Held<'s, 'a>,
    numbered: Numbered,
    /// The forward references' definitions, if found ahead
    /// ([`Prepared::find_definitions`]).
    definitions: Option<Vec<Definitions>>,
}

/// The sources a [`Prepared`] merge has: lent it, or its own.
enum Held<'s, 'a> {
    Lent(&'s [Source<'a>]),
    Own(Vec<SourceOrPrehashed<'a>>),
}

impl<'a> Held<'_, 'a> {
    /// The sources, in order.
    fn get(&self) -> Vec<&Source<'a>> {
        match self {
            Held::Lent(s) => s.iter().collect(),
            Held::Own(v) => v.iter().map(SourceOrPrehashed::source).collect(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Held::Lent(s) => s.len(),
            Held::Own(v) => v.len(),
        }
    }
}

/// The merge's first part ([`Prepared`]), of sources it is lent (their
/// records hashed by [`TypeHash::Folded`]).
pub fn prepare<'s, 'a>(sources: &'s [Source<'a>]) -> Prepared<'s, 'a> {
    prepare_hashed_by(sources, TypeHash::Folded)
}

/// [`prepare`], the records hashed by `kind`.
pub fn prepare_hashed_by<'s, 'a>(sources: &'s [Source<'a>], kind: TypeHash) -> Prepared<'s, 'a> {
    let refs: Vec<&Source<'a>> = sources.iter().collect();
    let numbered = number(
        &refs,
        &vec![None; sources.len()],
        (0..sources.len()).map(|_| None).collect(),
        kind,
        true,
    );
    Prepared {
        sources: Held::Lent(sources),
        numbered,
        definitions: None,
    }
}

/// The merge's first part ([`Prepared`]), of sources it keeps (and frees
/// with it).
pub fn prepare_owned<'a>(sources: Vec<Source<'a>>) -> Prepared<'a, 'a> {
    prepare_inputs(
        sources.into_iter().map(SourceOrPrehashed::Source).collect(),
        TypeHash::Folded,
    )
}

/// The merge's first part ([`Prepared`]), of inputs it keeps (and frees
/// with it): those hashed already aren't hashed again (by `kind`, as the
/// rest are hashed: the caller's to see).
pub fn prepare_inputs<'a>(inputs: Vec<SourceOrPrehashed<'a>>, kind: TypeHash) -> Prepared<'a, 'a> {
    prepare_inputs_keeping(inputs, kind, true)
}

/// [`prepare_inputs`]; `hashes_kept`: whether the merge's records' hashes
/// are wanted ([`Merged::hashes`], for a next merge): if not, none are
/// made or held (0.4 GB on chrome.dll, from numbering to the finish).
pub fn prepare_inputs_keeping<'a>(
    mut inputs: Vec<SourceOrPrehashed<'a>>,
    kind: TypeHash,
    hashes_kept: bool,
) -> Prepared<'a, 'a> {
    // (The bins of the hashed sources this merge alone has: taken, and
    // freed shard by shard as they're numbered. Those another holds too,
    // to merge again, lent.)
    let taken: Vec<Option<Bins>> = inputs
        .iter_mut()
        .map(|x| match x {
            SourceOrPrehashed::Prehashed(p) => {
                std::sync::Arc::get_mut(p).map(|p| std::mem::take(&mut p.bins))
            }
            SourceOrPrehashed::Source(_) => None,
        })
        .collect();
    let refs: Vec<&Source<'_>> = inputs.iter().map(SourceOrPrehashed::source).collect();
    let pre: Vec<Option<&Prehashed<'_>>> =
        inputs.iter().map(SourceOrPrehashed::prehashed).collect();
    let numbered = number(&refs, &pre, taken, kind, hashes_kept);
    Prepared {
        sources: Held::Own(inputs),
        numbered,
        definitions: None,
    }
}

impl Prepared<'_, '_> {
    /// Each source's map (its records' indices before what nothing refers
    /// to is left out).
    pub fn maps(&self) -> &[IndexMap] {
        &self.numbered.maps
    }

    /// How many sources.
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// Finds what [`Prepared::finish`] needs first of the records alone (not
    /// of the roots): each forward reference's definitions. A link does it
    /// while it lays out the image, before it knows the roots.
    pub fn find_definitions(&mut self) {
        let definitions = find_definitions(&self.sources.get(), &self.numbered.types);
        self.definitions = Some(definitions);
    }

    /// The rest of the merge: `roots` gives what the image refers to (see
    /// [`merge`]).
    pub fn finish(
        self,
        roots: impl FnOnce(&[IndexMap]) -> Vec<IndicesFound>,
    ) -> Result<Merged, TooLarge> {
        self.finish_claiming(|maps, claim| {
            roots(maps)
                .iter()
                .map(|(types, ids)| {
                    let types = types.iter().filter_map(|&t| claim.claim(t, false));
                    let ids = ids.iter().filter_map(|&t| claim.claim(t, true));
                    types.chain(ids).collect()
                })
                .collect()
        })
    }

    /// [`Prepared::finish`], the roots claimed as they're found: `roots`
    /// gives each index it finds to `claim` ([`Claim::claim`]) and keeps
    /// only what that gives back (an index's first finding: the rest,
    /// millions in a link, need never be held).
    pub fn finish_claiming(
        self,
        roots: impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, WinnerId)>>,
    ) -> Result<Merged, TooLarge> {
        self.finish_with(Some(roots), None)
    }

    /// [`Prepared::finish_claiming`], the types' records given to `out`
    /// as they are made, not held (the [`Merged`]'s `types.records` are
    /// empty; their offsets, hashes and sources are kept). (chrome.dll's
    /// are 2.2 GB, made while the link's memory is at its height.)
    pub fn finish_claiming_into(
        self,
        roots: impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, WinnerId)>>,
        out: &dyn RecordsOut,
    ) -> Result<Merged, TooLarge> {
        self.finish_with(Some(roots), Some(out))
    }

    /// The rest of the merge, every record kept (but source lines, written
    /// apart): what [`Prepared::finish`] keeps with every map's records as
    /// roots, without walking them (an incremental link's, whose records
    /// keep their indices from one link to the next).
    pub fn finish_all(self) -> Result<Merged, TooLarge> {
        self.finish_with(
            None::<fn(&[IndexMap], &Claim) -> Vec<Vec<(bool, WinnerId)>>>,
            None,
        )
    }

    fn finish_with(
        self,
        roots: Option<impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, WinnerId)>>>,
        out: Option<&dyn RecordsOut>,
    ) -> Result<Merged, TooLarge> {
        let Prepared {
            sources: held,
            numbered:
                Numbered {
                    types,
                    ids,
                    mut maps,
                    hashes,
                    base,
                },
            definitions,
        } = self;
        let sources = held.get();
        let mut lap = crate::laps("  merge");
        // 6. What the image refers to: the roots (from the maps), and what
        // they name, through the sources' records.
        let unpruned = Unpruned {
            sources: &sources,
            types: &types,
            ids: &ids,
            maps: &maps,
            base,
        };
        let keep = match roots {
            Some(roots) => unpruned.reached(definitions, roots, &mut lap),
            None => unpruned.all(),
        };
        let lines = unpruned.source_lines(&keep[0]);
        lap("reach: source lines");
        // 7. The kept records, renumbered, in order.
        let new = NewIndices::of(&keep, base);
        let found = lines.lines.into_iter();
        let src_lines = found.map(|(udt, file, line, source)| SourceLine {
            udt: new.types[udt.place()],
            file,
            line,
            source,
        });
        let src_lines = src_lines.collect();
        new.renumber(&mut maps);
        drop(new);
        let types = kept_of(&types, &keep[0]);
        let ids = kept_of(&ids, &keep[1]);
        lap("reach");
        // 8. The kept records, rewritten, in parallel.
        // (Not what a known source has: it is written already.)
        let writer = Writer {
            sources: &sources,
            maps: &maps,
        };
        let known = [
            writer.known_count(&types) + base[0],
            writer.known_count(&ids) + base[1],
        ];
        let (types, ids) = turbonop_par::join(|| writer.types(&types, out), || writer.ids(&ids));
        let ((types, tags), ids) = (types?, ids?);
        lap("emit");
        let [type_hashes, id_hashes] = hashes;
        // (None, if they weren't kept.)
        let kept_hashes = |h: Vec<u128>, keep: &[bool]| {
            if h.is_empty() { h } else { kept_of(&h, keep) }
        };
        Ok(Merged {
            types,
            ids,
            maps,
            src_lines,
            src_names: lines.names,
            hashes: [
                kept_hashes(type_hashes, &keep[0]),
                kept_hashes(id_hashes, &keep[1]),
            ],
            known,
            tags,
        })
    }
}
