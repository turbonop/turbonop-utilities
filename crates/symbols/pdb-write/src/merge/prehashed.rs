//! Sources hashed before their merge: a precompiled header's records, a
//! type server's, those of the PDB an incremental link updates.

use super::Source;
use super::bins::{Bins, NO_FIXED, bin};
use super::hashing::{
    DROPPED, HashedSource, HashedTable, ID, TypeHash, flags_of_record, hash_object, hash_pdb,
    hash_source, record_hash,
};
use super::index::MergedIndex;
use super::records::ObjectRecords;

/// A source's records' hashes binned by shard ([`bin`]); none if it
/// couldn't be hashed.
fn binned(
    hashed: &mut Result<HashedSource, String>,
    fixed: &[Vec<MergedIndex>; 2],
    skip: usize,
) -> Bins {
    match hashed {
        Ok(h) => bin(h, fixed, skip),
        Err(_) => Bins::default(),
    }
}

/// A source with its records hashed already: for a source that takes part
/// in many merges unchanged (a warm link server's type servers), hashed
/// once. It depends on the source's records only.
pub struct Prehashed<'a> {
    source: Source<'a>,
    pub(super) hashed: Result<HashedSource, String>,
    pub(super) bins: Bins,
    /// A known source's records' indices by hash ([`Prehashed::known`]).
    pub(super) table: Option<Box<dyn KnownIndices + 'a>>,
    /// The first records' indices, fixed (the types', the ids'; 0 for
    /// none): the known source's they were, not looked up again
    /// ([`Prehashed::pdb_with_prefix`]).
    pub(super) fixed: [Vec<MergedIndex>; 2],
    /// Its first records another source's (by place among the sources),
    /// how many: their indices that source's, not binned again (see
    /// [`Prehashed::with_shared_prefix`]).
    pub(super) prefix_from: Option<(usize, usize)>,
}

/// A known source's records' indices, by their hashes: an incremental
/// link's last PDB's, kept from one link to the next.
pub trait KnownIndices: Sync + Send {
    /// The index (in the TPI's or the IPI's space) of the
    /// record whose hash is `hash`, if it is known.
    fn index_of(&self, hash: u128) -> Option<MergedIndex>;
}

impl<'a> Prehashed<'a> {
    /// `source`, its records hashed by `kind` (the merges' it takes part
    /// in).
    pub fn new(source: Source<'a>, kind: TypeHash) -> Prehashed<'a> {
        let mut hashed = hash_source(&source, kind);
        let bins = binned(&mut hashed, &NO_FIXED, 0);
        Prehashed {
            source,
            hashed,
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: None,
        }
    }

    /// An object's `records` (as [`Source::Object`]'s) whose first ones'
    /// hashes and flags are `prefix` ([`hash_records`](super::hash_records): a precompiled
    /// header's, kept): only the rest hashed. `fixed`: the first records'
    /// indices (0 for none) in the merge's known source, which they map to
    /// without being looked up (the caller's to prove they're that
    /// source's: a precompiled header's records as the last link numbered
    /// them, in the PDB it updates). Hashed by `kind`, `prefix`'s.
    pub fn with_prefix(
        records: impl Into<ObjectRecords<'a>>,
        prefix: &[(u128, u8)],
        fixed: Vec<MergedIndex>,
        kind: TypeHash,
    ) -> Prehashed<'a> {
        let records = records.into();
        let fixed = [fixed, Vec::new()];
        let mut out = HashedTable::with_capacity(records.len());
        out.extend_from(&prefix[..prefix.len().min(records.len())]);
        let start = out.len();
        let mut hashed = hash_object(records.iter().skip(start), &mut out, &mut Vec::new(), kind)
            .map(|()| (out, HashedTable::default()));
        let bins = binned(&mut hashed, &fixed, 0);
        Prehashed {
            source: Source::Object(records),
            hashed,
            bins,
            table: None,
            fixed,
            prefix_from: None,
        }
    }

    /// [`Prehashed::with_prefix`], its first records (`prefix`'s) another
    /// source's: the source at `from` among the merge's, whose first
    /// records they are (a precompiled header's, its records once for all
    /// its users). They aren't binned again: their indices are that
    /// source's. So that a link's indices are as if each user had its
    /// own, `from` comes right before the first of them. Hashed by `kind`,
    /// `prefix`'s.
    pub fn with_shared_prefix(
        head: std::sync::Arc<[&'a [u8]]>,
        own: impl Into<ObjectRecords<'a>>,
        prefix: &[(u128, u8)],
        from: usize,
        hashing: TypeHash,
    ) -> Prehashed<'a> {
        let own = own.into();
        // (Nothing of the prefix: its hashes are read from `prefix` as the
        // rest are hashed, not copied (thousands of users of one header
        // each copied its tens of thousands); its flags are its source's.)
        let n = prefix.len().min(head.len());
        let mut out = HashedTable {
            hashes: Vec::with_capacity(own.len()),
            flags: Vec::with_capacity(own.len()),
            skipped: n,
        };
        let mut refs = Vec::new();
        let hashed = (|| -> Result<(), String> {
            for r in own.iter() {
                let flags = flags_of_record(r);
                if flags & DROPPED != 0 {
                    out.push(0, DROPPED);
                    continue;
                }
                let hash = record_hash(
                    r,
                    &mut refs,
                    |ti, _| {
                        let i = ti.record()?;
                        match prefix[..n].get(i) {
                            Some(&(h, f)) => (f & DROPPED == 0).then_some(h),
                            None => out.hash_of(ti),
                        }
                    },
                    hashing,
                )?;
                out.push(hash, flags);
            }
            Ok(())
        })();
        let mut hashed = hashed.map(|()| (out, HashedTable::default()));
        let bins = binned(&mut hashed, &NO_FIXED, n);
        Prehashed {
            source: Source::Prefixed { head, n, own },
            hashed,
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: Some((from, n)),
        }
    }

    /// A PDB `source` (a type server) whose first types' and ids' hashes are
    /// `types` and `ids` (kept from a link before: its records then, the
    /// same now), the rest hashed on from them; and all their hashes, to be
    /// kept for the next. `fixed`: the first records' indices (types', ids';
    /// 0 for none) in the merge's known source, which they map to without
    /// being looked up (the caller's to prove they're that source's). `None`
    /// if `source` isn't a PDB's. Hashed by `kind`, `types`' and `ids`'.
    #[allow(clippy::type_complexity)]
    pub fn pdb_with_prefix(
        source: Source<'a>,
        types: &[u128],
        ids: &[u128],
        fixed: [Vec<MergedIndex>; 2],
        kind: TypeHash,
    ) -> Option<(Prehashed<'a>, Result<[Vec<u128>; 2], String>)> {
        let Source::Pdb {
            types: tr, ids: dr, ..
        } = &source
        else {
            return None;
        };
        let hashed = hash_pdb(tr, dr, types, ids, kind);
        let all = hashed
            .as_ref()
            .map(|(t, d)| [t.hashes.clone(), d.hashes.clone()])
            .map_err(Clone::clone);
        let mut hashed = hashed;
        let bins = binned(&mut hashed, &fixed, 0);
        Some((
            Prehashed {
                source,
                hashed,
                bins,
                table: None,
                fixed,
                prefix_from: None,
            },
            all,
        ))
    }

    /// A known PDB's records (`types` and `ids` of them), by their indices'
    /// table (`table`): the first source of a merge, numbered first, each
    /// record its index. Unlike [`Prehashed::from_hashes`], its hashes
    /// aren't binned and its records aren't winners: another source's
    /// record is looked up in the table first, and the merge's winners
    /// (and its [`Merged::hashes`](super::Merged::hashes)) are the records after the known ones.
    pub fn known(types: u32, ids: u32, table: Box<dyn KnownIndices + 'a>) -> Prehashed<'a> {
        Prehashed {
            source: Source::Known { types, ids },
            hashed: Ok((HashedTable::default(), HashedTable::default())),
            bins: Bins::default(),
            table: Some(table),
            fixed: NO_FIXED,
            prefix_from: None,
        }
    }

    /// A PDB `source`, its records' hashes known (`types`, `ids`: a
    /// [`Merged::hashes`](super::Merged::hashes) of the merge that wrote it), not hashed again.
    /// `None` if their counts aren't its records'.
    pub fn from_hashes(
        source: Source<'a>,
        types: Vec<u128>,
        ids: Vec<u128>,
    ) -> Option<Prehashed<'a>> {
        let (t, d) = match &source {
            Source::Pdb {
                types: t, ids: d, ..
            } => (t.len(), d.len()),
            Source::Known { types: t, ids: d } => (*t as usize, *d as usize),
            Source::Object(_) | Source::Prefixed { .. } => return None,
        };
        if t != types.len() || d != ids.len() {
            return None;
        }
        let (n, m) = (types.len(), ids.len());
        let mut hashed: HashedSource = (
            HashedTable {
                hashes: types,
                flags: vec![0; n],
                skipped: 0,
            },
            HashedTable {
                hashes: ids,
                flags: vec![ID; m],
                skipped: 0,
            },
        );
        let bins = bin(&mut hashed, &NO_FIXED, 0);
        Some(Prehashed {
            source,
            hashed: Ok(hashed),
            bins,
            table: None,
            fixed: NO_FIXED,
            prefix_from: None,
        })
    }

    /// The source.
    pub fn source(&self) -> &Source<'a> {
        &self.source
    }
}

/// A merge's input: a source, or one hashed already ([`Prehashed`]).
pub enum SourceOrPrehashed<'a> {
    Source(Source<'a>),
    Prehashed(std::sync::Arc<Prehashed<'a>>),
}

impl<'a> SourceOrPrehashed<'a> {
    /// The source.
    pub fn source(&self) -> &Source<'a> {
        match self {
            SourceOrPrehashed::Source(s) => s,
            SourceOrPrehashed::Prehashed(p) => &p.source,
        }
    }

    /// Its hashes, if it has them already.
    pub(super) fn prehashed(&self) -> Option<&Prehashed<'a>> {
        match self {
            SourceOrPrehashed::Source(_) => None,
            SourceOrPrehashed::Prehashed(p) => Some(p),
        }
    }
}
