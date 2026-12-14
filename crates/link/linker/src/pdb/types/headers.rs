//! Precompiled headers' types: each header's records hashed once, for all
//! the objects that use it.

use super::{ObjectTypes, TypeRequest};
use crate::diagnostic::{Code, Diagnostic};
use crate::identity::ContentHash;
use crate::ilk::kind;
use crate::incremental::PdbKey;
use crate::pdb::modules::compiled_as;
use crate::pdb::type_servers::no_debug_info;
use crate::pdb_units::Unit;
use crate::resolve::FileKind;
use crate::type_records::{header_signature, type_records};
use std::sync::{Arc, Mutex};
use turbonop_hash::{Map, Set};
use turbonop_pdb_write::merge::{
    self, MergedIndex, ObjectRecords, Prehashed, Source, SourceOrPrehashed,
};

/// A header's records, as slices: one list, shared by the header and its
/// users' sources.
type Records = Arc<[&'static [u8]]>;

/// An object's use of a header, for the next link: the object's place among
/// the sources, what the header is kept by, and how many of the object's
/// first records are the header's.
pub type HeaderUse = (usize, ContentHash, usize);

/// Records' hashes and flags.
type Hashes = Vec<(u128, u8)>;

/// The types a precompiled header's object has for its users (its
/// `.debug$P`).
pub(super) struct Header {
    pub records: Records,
    /// Its signature (its `LF_ENDPRECOMP`'s), if it has one.
    signature: Option<u32>,
}

impl Header {
    /// The one in `section` (a `.debug$P`'s data), if it has any records.
    pub fn of_section(section: &'static [u8]) -> Option<Header> {
        let records = type_records(section);
        (!records.is_empty()).then(|| Header {
            signature: header_signature(&records),
            records: records.into(),
        })
    }
}

/// A precompiled header: its signature, the name its object was compiled to,
/// and its records.
type SignedHeader<'a> = (u32, &'a [u8], Records);

/// The link's precompiled headers, by signature. Where several have one
/// signature, the name each one's object was compiled to tells them apart,
/// as the objects that use it give it (in any case), as link.exe does. (A
/// header alone of its signature is the one, whatever its name: link.exe
/// wants the name to match then, too.)
#[derive(Default)]
struct Named {
    /// Each signature's: each one's key (its signature; or, for one after
    /// another of that signature, a number no signature has) and its
    /// object's name, in lower case.
    of_signature: Map<u32, Vec<(u32, Vec<u8>)>>,
    /// The signatures several have.
    shared: Set<u32>,
    /// Their records, by their keys.
    records: Map<u32, Records>,
}

impl Named {
    /// Those of `all`. (Two of one signature and name are one, made twice:
    /// the last.)
    fn of(all: Vec<SignedHeader<'_>>) -> Named {
        let taken: Set<u32> = all.iter().map(|h| h.0).collect();
        let mut unused = (0..=u32::MAX).filter(|k| !taken.contains(k));
        let mut headers = Named::default();
        for (signature, name, records) in all {
            let name = name.to_ascii_lowercase();
            let same = headers.of_signature.entry(signature).or_default();
            if !same.is_empty() {
                headers.shared.insert(signature);
            }
            let key = match same.iter().find(|(_, n)| *n == name) {
                Some(&(key, _)) => key,
                None => {
                    let key = if same.is_empty() {
                        signature
                    } else {
                        unused.next().expect("fewer headers than numbers")
                    };
                    same.push((key, name));
                    key
                }
            };
            headers.records.insert(key, records);
        }
        headers
    }

    /// The key of the one of `signature` whose object was compiled to
    /// `name`.
    fn find(&self, signature: u32, name: &[u8]) -> Option<u32> {
        self.of_signature
            .get(&signature)?
            .iter()
            .find(|(_, n)| !self.shared.contains(&signature) || n.eq_ignore_ascii_case(name))
            .map(|&(key, _)| key)
    }

    /// Whether `key` is the only one of its signature (which it is, then).
    fn is_alone(&self, key: u32) -> bool {
        self.of_signature.contains_key(&key) && !self.shared.contains(&key)
    }
}

/// What an object's `LF_PRECOMP` says: that its types go on from a
/// header's.
struct Precompiled<'a> {
    /// How many of the header's records it has.
    count: usize,
    signature: u32,
    /// The name the header's object was compiled to.
    name: &'a [u8],
}

impl<'a> Precompiled<'a> {
    /// That of `record`.
    fn read(record: &'a [u8]) -> Precompiled<'a> {
        let number = |at: usize| {
            let bytes = record.get(at..).and_then(<[u8]>::first_chunk);
            bytes.map_or(0, |b| u32::from_le_bytes(*b))
        };
        let name = record.get(16..).unwrap_or_default();
        Precompiled {
            count: number(8) as usize,
            signature: number(12),
            name: &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())],
        }
    }
}

/// A source whose first records are a header's.
#[derive(Clone, Copy)]
struct User {
    /// Its place among the sources.
    source: usize,
    /// The header, by its key.
    header: u32,
    /// How many of its records are the header's.
    count: usize,
}

/// The link's precompiled headers. (Each by its key, its signature where no
/// other has that: see [`Named`].)
pub(super) struct Headers {
    named: Named,
    /// Each one's records' hashes: its users' sources take them rather than
    /// hash the records again.
    hashes: Map<u32, Hashes>,
    /// What each one is kept by from one link to the next.
    ids: Map<u32, ContentHash>,
    /// The merge's hash.
    hashing: merge::TypeHash,
    /// Each one's records' indices as the last link gave them, in the PDB
    /// this link updates in place: not looked up again.
    indices: Map<ContentHash, Vec<MergedIndex>>,
    /// Else each one's records once, a source of their own right before
    /// their first user's: its users' first records theirs, not binned
    /// again.
    own: Map<u32, User>,
    /// The users, as their sources were made.
    users: Vec<User>,
}

impl Headers {
    /// Those that `found` (by object) has, their records hashed. In the
    /// incremental layout the hashes are kept beside the PDB from one link
    /// to the next; `last` is the last PDB's key, if this link updates it in
    /// place.
    pub fn new(
        request: &TypeRequest<'_>,
        found: &[ObjectTypes],
        hashing: merge::TypeHash,
        last: Option<PdbKey>,
        warnings: &mut Vec<Diagnostic>,
    ) -> Headers {
        let named = Named::of(
            request
                .objects
                .iter()
                .zip(found)
                .filter_map(|(unit, types)| {
                    let header = types.header.as_ref()?;
                    let FileKind::Object { object, .. } = &unit.file.kind else {
                        return None;
                    };
                    let name = compiled_as(object).unwrap_or_default();
                    Some((header.signature?, name, header.records.clone()))
                })
                .collect(),
        );
        // (By their records' hash, in the incremental layout: tens of
        // megabytes each, hashed on every core. Without an `.ilk`, which
        // nothing then reads, by their keys.)
        let ids: Vec<(u32, ContentHash)> = named
            .records
            .iter()
            .map(|(&key, records)| match request.ilk {
                Some(_) => (key, crate::incremental::hash_parallel(records)),
                None => (key, ContentHash::numbered(key)),
            })
            .collect();
        let hashes = hashes_of(request, &named, &ids, hashing, warnings);
        let indices = match (request.ilk, last) {
            (Some(ilk), Some(last)) => {
                crate::incremental::load_pch_indices(&ilk.side(kind::PCH_INDICES), last.guid)
            }
            _ => Map::default(),
        };
        Headers {
            named,
            hashes,
            ids: ids.into_iter().collect(),
            hashing,
            indices,
            own: Map::default(),
            users: Vec::new(),
        }
    }

    /// The last link's indices of the first `count` records of `header`.
    fn fixed(&self, header: u32, count: usize) -> Option<Vec<MergedIndex>> {
        let indices = self.indices.get(self.ids.get(&header)?)?;
        Some(indices.get(..count)?.to_vec())
    }

    /// Adds the source of an object whose records (`types`) begin with an
    /// `LF_PRECOMP`: its header's records first. Its place among the
    /// sources.
    pub fn add_user(
        &mut self,
        unit: &Unit<'_>,
        types: ObjectRecords<'static>,
        sources: &mut Vec<SourceOrPrehashed<'static>>,
    ) -> Result<usize, Diagnostic> {
        let precompiled = Precompiled::read(types.get(0).unwrap_or_default());
        let count = precompiled.count;
        // (One with fewer records than the object counts isn't the one it
        // was compiled with.)
        let found = self
            .named
            .find(precompiled.signature, precompiled.name)
            .map(|key| (key, &self.named.records[&key]))
            .filter(|(_, records)| count <= records.len());
        let Some((header, records)) = found else {
            let why = format!(
                "its precompiled header's types can't be found: '{}' isn't in the link, or has changed",
                String::from_utf8_lossy(precompiled.name)
            );
            let code = Code::PRECOMPILED_TYPES_NOT_FOUND;
            return Err(no_debug_info(code, &why, unit.name()));
        };
        // (Its own records only, for one whose header is hashed, as they are
        // (packed, not listed again): the header's put first on every core,
        // by `hash_users`, not here one object at a time.)
        let records = if self.hashes.contains_key(&header) {
            if self.fixed(header, count).is_none() && !self.own.contains_key(&header) {
                // (Its records listed as it's hashed, on every core.)
                let own = User {
                    source: sources.len(),
                    header,
                    count,
                };
                self.own.insert(header, own);
                let empty = Source::Object(ObjectRecords::default());
                sources.push(SourceOrPrehashed::Source(empty));
            }
            self.users.push(User {
                source: sources.len(),
                header,
                count,
            });
            types.skip_first()
        } else {
            let mut all: Vec<&'static [u8]> = records[..count].to_vec();
            all.extend(types.iter().skip(1));
            all.into()
        };
        sources.push(SourceOrPrehashed::Source(Source::Object(records)));
        Ok(sources.len() - 1)
    }

    /// Hashes the users' sources on from their headers', on every core; and
    /// the headers' own sources, all their records hashed already.
    pub fn hash_users(&self, sources: &mut [SourceOrPrehashed<'static>]) {
        // (Each one's records moved out, to be hashed: not copied.)
        let work: Vec<(User, Mutex<ObjectRecords<'static>>)> = self
            .users
            .iter()
            .chain(self.own.values())
            .filter_map(|&user| match &mut sources[user.source] {
                SourceOrPrehashed::Source(Source::Object(records)) => {
                    Some((user, Mutex::new(std::mem::take(records))))
                }
                _ => None,
            })
            .collect();
        // (Each header's records, one list for all its users.)
        let heads: Map<u32, Records> = self
            .own
            .iter()
            .map(|(&header, own)| {
                let records = &self.named.records[&header];
                // (The header's own list, where all of it is wanted.)
                let head = if own.count >= records.len() {
                    records.clone()
                } else {
                    Arc::from(&records[..own.count])
                };
                (header, head)
            })
            .collect();
        // (The objects with the most records first, each to the first thread
        // free: a few large ones, met last, left most threads idle.)
        let hashed = turbonop_par::map_costed(
            work.len(),
            // (A header's own source: its records listed as it's hashed.)
            |k| {
                let (user, records) = &work[k];
                let head = if self.is_own(*user) { user.count } else { 0 };
                (records.lock().map_or(0, |r| r.len()) + head) as u64
            },
            |k| {
                let (user, records) = &work[k];
                let records = records.lock().map(|mut r| std::mem::take(&mut *r));
                self.hashed(*user, records.unwrap_or_default(), &heads)
            },
        );
        for ((user, _), hashed) in work.iter().zip(hashed) {
            if let Some(p) = hashed {
                sources[user.source] = SourceOrPrehashed::Prehashed(Arc::new(p));
            }
        }
    }

    /// Whether `user` is its header's own source.
    fn is_own(&self, user: User) -> bool {
        let own = self.own.get(&user.header);
        own.is_some_and(|own| own.source == user.source)
    }

    /// The source `user`, whose own records are `own`, hashed on from its
    /// header's (`heads`: the list of each header with a source of its own).
    fn hashed(
        &self,
        user: User,
        own: ObjectRecords<'static>,
        heads: &Map<u32, Records>,
    ) -> Option<Prehashed<'static>> {
        let hashing = self.hashing;
        let hashes = self.hashes.get(&user.header)?;
        let prefix = &hashes[..user.count.min(hashes.len())];
        let fixed = self.fixed(user.header, user.count);
        let shared = self.own.get(&user.header).zip(heads.get(&user.header));
        if let Some((header, head)) = shared {
            // (The header's own source: its records alone.)
            if header.source == user.source {
                let head = head.to_vec();
                return Some(Prehashed::with_prefix(head, prefix, Vec::new(), hashing));
            }
            // (A user of a header merged once: the header's records not
            // copied, one list for all its users.)
            if fixed.is_none() && header.count == user.count {
                let (head, from) = (head.clone(), header.source);
                return Some(Prehashed::with_shared_prefix(
                    head, own, prefix, from, hashing,
                ));
            }
        }
        // (Else its header's records, then its own.)
        let head = self.named.records.get(&user.header);
        let head = head.map_or(&[][..], |h| &h[..user.count.min(h.len())]);
        let mut records = Vec::with_capacity(head.len() + own.len());
        records.extend_from_slice(head);
        records.extend(own.iter());
        let fixed = fixed.unwrap_or_default();
        Some(Prehashed::with_prefix(records, prefix, fixed, hashing))
    }

    /// What the next link wants of the headers: their uses, and the indices
    /// the last link gave.
    pub fn into_kept(self) -> (Vec<HeaderUse>, Map<ContentHash, Vec<MergedIndex>>) {
        let users = self
            .users
            .iter()
            .filter_map(|u| Some((u.source, *self.ids.get(&u.header)?, u.count)))
            .collect();
        (users, self.indices)
    }
}

/// The hashes of the records of `named`'s headers, by their keys (`ids`:
/// each key, and what its hashes are kept by), each header's made once, on
/// every core; kept for the next link, if any is new.
fn hashes_of(
    request: &TypeRequest<'_>,
    named: &Named,
    ids: &[(u32, ContentHash)],
    hashing: merge::TypeHash,
    warnings: &mut Vec<Diagnostic>,
) -> Map<u32, Hashes> {
    let side = request
        .last_pdb
        .and(request.ilk)
        .map(|ilk| ilk.side(kind::PCH));
    let kept = side
        .as_ref()
        .map(crate::incremental::load_pch_hashes)
        .unwrap_or_default();
    // (Each with whether it was made in this link.)
    let made: Vec<Option<(Hashes, bool)>> = turbonop_par::map_balanced(ids, 1, |(key, id)| {
        // (Kept from the last link; else hashed while symbols were resolved;
        // else now.)
        if let Some(h) = kept.get(id) {
            return Some((h.clone(), false));
        }
        // (Those hashed early are ours: taken, not copied.)
        let early = request
            .header_hashes
            .lock()
            .ok()
            .filter(|_| hashing == merge::TypeHash::Folded && named.is_alone(*key))
            .and_then(|mut m| m.remove(key));
        let hashes = early.or_else(|| merge::hash_records(&named.records[key], hashing).ok())?;
        Some((hashes, true))
    });
    if let Some(side) = &side
        && made.iter().flatten().any(|m| m.1)
    {
        let entries: Vec<(ContentHash, &[(u128, u8)])> = ids
            .iter()
            .zip(&made)
            .filter_map(|(&(_, id), m)| Some((id, m.as_ref()?.0.as_slice())))
            .collect();
        if let Err(e) = crate::incremental::save_pch_hashes(side, &entries) {
            let why = format!("the precompiled headers' hashes: {e}");
            warnings.push(Diagnostic::warning(Code::PDB_NOT_FOUND, why));
        }
    }
    ids.iter()
        .zip(made)
        .filter_map(|(&(key, _), m)| Some((key, m?.0)))
        .collect()
}
