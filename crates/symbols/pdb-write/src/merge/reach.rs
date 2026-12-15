//! What the image refers to: the records its roots reach, and the lines
//! its types are defined at.

use super::definitions::{Definitions, definitions_of, find_definitions, tag_key};
use super::index::{MergedIndex, SourceIndex, WinnerId};
use super::merged::IndexMap;
use super::records::{index_at, kind_of, object_record, source_index_at};
use super::{Place, Source, Winner, winner_record};
use std::sync::atomic::{AtomicBool, Ordering};
use turbonop_codeview::type_refs::{self, Ref};
use turbonop_codeview::types::leaf;

/// What a merge's roots reach from: each record (a winner, types' and
/// ids' apart) claimed once, by whichever finding comes first
/// ([`Prepared::finish_claiming`](super::Prepared::finish_claiming)).
pub struct Claim {
    /// Each type winner's, each id winner's: whether it is claimed. (A
    /// byte each: a bit each, 64 to a word and 512 to a line, had the
    /// threads' claims take lines from each other: 2 s more CPU on
    /// chrome.dll.)
    seen: [Vec<AtomicBool>; 2],
    /// How many types and ids a known table has (written already: never
    /// claimed).
    base: [u32; 2],
}

impl Claim {
    /// The record a merged index `ti` (an id's if `id`) names, if this is
    /// its first claim: (whether it is an id, its winner); `None` if
    /// claimed already, or not a merged record's.
    pub fn claim(&self, ti: MergedIndex, id: bool) -> Option<(bool, WinnerId)> {
        let g = ti.winner(self.base[usize::from(id)])?;
        self.claim_winner(id, g).then_some((id, g))
    }

    /// Whether winner `g` (of the ids if `id`) is claimed now, by this.
    pub(super) fn claim_winner(&self, id: bool, g: WinnerId) -> bool {
        // (Read first: most are claimed already, and a read leaves the
        // line shared where a swap takes it.)
        self.seen[usize::from(id)]
            .get(g.place())
            .is_some_and(|b| !b.load(Ordering::Relaxed) && !b.swap(true, Ordering::Relaxed))
    }

    /// Whether winner `g` (of the ids if `id`) is claimed.
    pub(super) fn is_claimed(&self, id: bool, g: usize) -> bool {
        self.seen[usize::from(id)]
            .get(g)
            .is_some_and(|b| b.load(Ordering::Relaxed))
    }

    /// Nothing claimed yet, of `types` type and `ids` id winners.
    pub(super) fn new(types: usize, ids: usize, base: [u32; 2]) -> Claim {
        let none = |n: usize| (0..n).map(|_| AtomicBool::new(false)).collect();
        Claim {
            seen: [none(types), none(ids)],
            base,
        }
    }
}

/// Whether `kind`'s records are UDTs' source lines (written apart:
/// [`super::Merged::src_lines`]).
fn is_source_line(kind: u16) -> bool {
    matches!(kind, leaf::LF_UDT_SRC_LINE | leaf::LF_UDT_MOD_SRC_LINE)
}

/// A merge's winners, before those that nothing refers to are left out.
pub(super) struct Unpruned<'x> {
    pub sources: &'x [&'x Source<'x>],
    pub types: &'x [Winner],
    pub ids: &'x [Winner],
    pub maps: &'x [IndexMap],
    /// How many types and ids a known table has.
    pub base: [u32; 2],
}

/// The kept UDTs' source lines: [`super::Merged::src_lines`] and
/// [`super::Merged::src_names`].
#[derive(Default)]
pub(super) struct SourceLines {
    pub lines: Vec<(WinnerId, std::ops::Range<u32>, u32, u32)>,
    pub names: Vec<u8>,
}

impl<'x> Unpruned<'x> {
    /// The record of winner `p`.
    fn record(&self, p: &Place) -> &'x [u8] {
        winner_record(self.sources, p)
    }

    /// Source `s`'s local index `ti` (in its types, or ids if `id`) as a
    /// winner: (whether it is an id, its index before pruning).
    fn target(&self, s: usize, ti: SourceIndex, id: bool) -> Option<(bool, WinnerId)> {
        let local = ti.record()?;
        let m = &self.maps[s];
        let (class, g) = if m.is_id.is_empty() && m.prefix.is_none() {
            (id, m.map(ti, id))
        } else {
            m.index_at(local)?
        };
        // (A known table's record: written already, never walked.)
        Some((class, g.winner(self.base[usize::from(class)])?))
    }

    /// Which type winners (id winners if `ids`) are kept: those `reached`,
    /// but source lines, written apart.
    ///
    /// (A type's record is read only if it is a PDB's: an object's records
    /// are types or ids by their kinds, and source lines are ids; a PDB's
    /// TPI stream might hold one.)
    fn kept(&self, ids: bool, reached: &(dyn Fn(usize) -> bool + Sync)) -> Vec<bool> {
        let list = if ids { self.ids } else { self.types };
        turbonop_par::map_range(list.len(), 4096, |g| {
            let p = &list[g].place;
            reached(g)
                && (!ids && !matches!(self.sources[p.source as usize], Source::Pdb { .. })
                    || !is_source_line(kind_of(self.record(p))))
        })
    }

    /// Every type and id kept, but source lines.
    pub fn all(&self) -> [Vec<bool>; 2] {
        [self.kept(false, &|_| true), self.kept(true, &|_| true)]
    }

    /// The types and ids kept: what the `roots` and they name, through the
    /// sources' records, but source lines. By whichever thread is free (the
    /// result is the same in any order): each record claimed once.
    ///
    /// `definitions`: each forward reference's, if they were found ahead
    /// ([`super::Prepared::find_definitions`]); else found while the roots
    /// are.
    pub fn reached(
        &self,
        definitions: Option<Vec<Definitions>>,
        roots: impl FnOnce(&[IndexMap], &Claim) -> Vec<Vec<(bool, WinnerId)>>,
        lap: &mut impl FnMut(&str),
    ) -> [Vec<bool>; 2] {
        let claims = Claim::new(self.types.len(), self.ids.len(), self.base);
        let (defs, found) = match definitions {
            Some(defs) => (defs, roots(self.maps, &claims)),
            None => turbonop_par::join(
                || find_definitions(self.sources, self.types),
                || roots(self.maps, &claims),
            ),
        };
        lap("reach: definitions");
        // (Each part's roots claimed as they were found: those claimed
        // first start the walk; the rest were duplicates, of which there
        // are millions.)
        let roots: Vec<(bool, WinnerId)> = found.concat();
        drop(found);
        self.walk(roots, &defs, &claims);
        drop(defs);
        let keep = [
            self.kept(false, &|g| claims.is_claimed(false, g)),
            self.kept(true, &|g| claims.is_claimed(true, g)),
        ];
        drop(claims);
        lap("reach: walk");
        keep
    }

    /// Claims everything that `roots` (claimed already) reach: what their
    /// records name, and a forward reference's definitions (`defs`: a key's
    /// list walked once, however many forward references name it).
    fn walk(&self, roots: Vec<(bool, WinnerId)>, defs: &[Definitions], claims: &Claim) {
        let claim = |(is_id, g): (bool, WinnerId)| claims.claim_winner(is_id, g);
        let parallel = self.types.len() + self.ids.len() >= 4096;
        // (Walked in batches, each step for a whole batch at once: a
        // record is found through misses one after another (its
        // winner, its start, its bytes), and a batch's are independent
        // of each other, so they overlap; one by one, each waited.)
        const BATCH: usize = 256;
        let batches: Vec<Vec<(bool, WinnerId)>> = roots.chunks(BATCH).map(<[_]>::to_vec).collect();
        drop(roots);
        type Scratch<'r> = (Vec<Ref>, Vec<(u32, &'r [u8])>, Vec<(bool, WinnerId)>);
        let new_scratch = || -> Scratch<'_> { (Vec::new(), Vec::new(), Vec::new()) };
        turbonop_par::traverse(batches, parallel, new_scratch, |batch, more, scratch| {
            let (refs, recs, next) = scratch;
            recs.clear();
            recs.extend(batch.iter().map(|&(is_id, g)| {
                let list = if is_id { self.ids } else { self.types };
                let p = &list[g.place()].place;
                (p.source, self.record(p))
            }));
            next.clear();
            for (&(is_id, _), &(s, r)) in batch.iter().zip(recs.iter()) {
                let kind = kind_of(r);
                // (Source lines are written apart.)
                if is_source_line(kind) {
                    continue;
                }
                refs.clear();
                let _ = type_refs::refs(kind, &r[4..], refs);
                for f in refs.iter() {
                    let o = 4 + f.offset as usize;
                    let ti = source_index_at(r, o);
                    if let Some(x) = self.target(s as usize, ti, f.id)
                        && claim(x)
                    {
                        next.push(x);
                    }
                }
                if !is_id
                    && let Some((class, key)) = tag_key(r, true)
                    && let Some(d) = definitions_of(defs, self.sources, self.types, class, key)
                    && !d.walked.load(Ordering::Relaxed)
                    && !d.walked.swap(true, Ordering::Relaxed)
                {
                    for d in d.list() {
                        if claim((false, d)) {
                            next.push((false, d));
                        }
                    }
                }
            }
            more.extend(next.chunks(BATCH).map(<[_]>::to_vec));
        });
    }

    /// Source lines of `kept` UDTs, one each (the first source's): each id's
    /// found in stretches on every core, then the first of each UDT's kept,
    /// in order.
    pub fn source_lines(&self, kept: &[bool]) -> SourceLines {
        const STRETCH: usize = 1 << 14;
        // (Each one: its UDT, its file's name, its line, its source.)
        type Found<'f> = Vec<(WinnerId, &'f [u8], u32, u32)>;
        let found: Vec<Found<'_>> =
            turbonop_par::map_range(self.ids.len().div_ceil(STRETCH), 1, |c| {
                let mut out = Vec::new();
                for w in &self.ids[c * STRETCH..((c + 1) * STRETCH).min(self.ids.len())] {
                    let p = &w.place;
                    let r = self.record(p);
                    let kind = kind_of(r);
                    // (After the record's length and kind: the UDT's
                    // index, its file's (a string id's, or a `/names`
                    // offset's), and its line.)
                    const UDT: usize = 4;
                    const FILE: usize = 8;
                    const LINE: usize = 12;
                    if !is_source_line(kind) || r.len() < LINE + 4 {
                        continue;
                    }
                    let s = p.source as usize;
                    let Some((false, udt)) = self.target(s, source_index_at(r, UDT), false) else {
                        continue;
                    };
                    if !kept[udt.place()] {
                        continue;
                    }
                    let Some(file) = self.udt_file(s, kind, index_at(r, FILE)) else {
                        continue;
                    };
                    out.push((udt, file, index_at(r, LINE), p.source));
                }
                out
            });
        let mut lined = vec![false; self.types.len()];
        let mut out = SourceLines::default();
        for (udt, file, line, source) in found.into_iter().flatten() {
            if !std::mem::replace(&mut lined[udt.place()], true) {
                // (A name the last line had too, as a source's UDTs' run
                // together, not added again.)
                let at = match out.lines.last() {
                    Some((_, r, _, _)) if &out.names[r.start as usize..r.end as usize] == file => {
                        r.clone()
                    }
                    _ => {
                        let start = crate::n32(out.names.len());
                        out.names.extend_from_slice(file);
                        start..crate::n32(out.names.len())
                    }
                };
                out.lines.push((udt, at, line, source));
            }
        }
        out
    }

    /// The name of the file that source `s`'s source line of `kind` gives as
    /// `file`: an `LF_STRING_ID`'s index, or (a PDB's) its `/names`' offset.
    fn udt_file(&self, s: usize, kind: u16, file: u32) -> Option<&'x [u8]> {
        let source = self.sources[s];
        if kind == leaf::LF_UDT_MOD_SRC_LINE {
            return match source {
                Source::Pdb {
                    names: Some(names), ..
                } => Some(names.get(file).unwrap_or_default()),
                _ => None,
            };
        }
        let at = SourceIndex::new(file).record()?;
        let string = match source {
            Source::Object(_) | Source::Prefixed { .. } => object_record(source, at),
            Source::Pdb { ids, .. } => ids.get(at),
            Source::Known { .. } => None,
        }?;
        // (The substring list, then the name.)
        let name = string.get(8..).filter(|n| !n.is_empty())?;
        (kind_of(string) == leaf::LF_STRING_ID)
            .then(|| &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
    }
}
