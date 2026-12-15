//! Identical COMDAT folding (`/OPT:ICF`): COMDATs that are read-only
//! (code, constant data) and the same — contents, characteristics, name,
//! relocations, what those refer to, and their associative sections
//! (unwind data) — are kept once.
//!
//! As mold's ICF does: every candidate's own parts are hashed (in
//! parallel); then, round by round, each candidate's hash is mixed with
//! the hashes of the candidates its relocations refer to, until the
//! number of distinct hashes stops growing. Candidates with one final
//! hash (128 bits: two independent 64-bit hashes) are one class, kept as
//! its member that comes first in the image (its group, then the link's
//! order: deterministic).

mod candidates;
mod classes;
mod hashing;

pub(crate) use candidates::is_candidate;

use crate::index::{FileId, List, Place, SectionId};
use crate::resolve::{FileKind, Resolved};
use candidates::Candidates;
use classes::{Classes, Referrers};
use hashing::Hashed;

/// What `/OPT:ICF` folds (see [`fold`]): each folded section's leader,
/// the section it is folded into, and each leader's class's largest
/// alignment. (Found by the section's number, without hashing: each
/// file's sections numbered from `base[file]`.)
#[derive(Default)]
pub struct Folds {
    /// Each file's first section's number; the number of sections last.
    base: Vec<usize>,
    /// Each section's candidate (by its number), or `u32::MAX`.
    index: Vec<u32>,
    /// The candidates: (file, section).
    candidates: Vec<(FileId, SectionId)>,
    /// Each candidate's leader (a candidate), or `u32::MAX` for one not
    /// folded.
    leader: Vec<u32>,
    /// Each leader's class's largest alignment (as link.exe places main's
    /// unwind data on 8 bytes when handlers.obj's, aligned on 8, is folded
    /// into it); 0 for a candidate that leads no class.
    align: Vec<u32>,
    /// How many sections are folded.
    folded: usize,
}

impl Folds {
    /// File `f`'s section `s`'s candidate, if it is one.
    fn candidate(&self, f: FileId, s: SectionId) -> Option<usize> {
        let (&b, &e) = (self.base.get(f.index())?, self.base.get(f.index() + 1)?);
        let i = b + s.index();
        let c = *self.index.get(i).filter(|_| i < e)?;
        (c != u32::MAX).then_some(c as usize)
    }

    /// Whether no section is folded.
    pub fn is_empty(&self) -> bool {
        self.folded == 0
    }

    /// The section file `f`'s section `s` is folded into (file, section),
    /// if it is folded.
    pub fn get(&self, f: FileId, s: SectionId) -> Option<(FileId, SectionId)> {
        let l = self.leader[self.candidate(f, s)?];
        (l != u32::MAX).then(|| self.candidates[l as usize])
    }

    /// Whether file `f`'s section `s` is folded.
    pub fn contains(&self, f: FileId, s: SectionId) -> bool {
        self.get(f, s).is_some()
    }

    /// The largest alignment of the class file `f`'s section `s` leads, if
    /// it leads one.
    pub fn leader_align(&self, f: FileId, s: SectionId) -> Option<u32> {
        let a = self.align[self.candidate(f, s)?];
        (a != 0).then_some(a)
    }

    /// Each folded section and its leader (both (file, section)).
    pub fn iter(&self) -> impl Iterator<Item = ((FileId, SectionId), (FileId, SectionId))> + '_ {
        self.leader
            .iter()
            .enumerate()
            .filter(|&(_, &l)| l != u32::MAX)
            .map(|(c, &l)| (self.candidates[c], self.candidates[l as usize]))
    }
}

/// The sections `/OPT:ICF` folds. `live` says which sections are in the
/// image.
pub fn fold(r: &Resolved, live: &List<FileId, List<SectionId, bool>>) -> Folds {
    let started = std::time::Instant::now();
    let candidates = Candidates::find(r, live);
    if candidates.list.len() < 2 {
        return Folds::default();
    }
    let gathered = started.elapsed();
    let Hashed {
        digests,
        aligns,
        edges,
    } = hashing::hash(r, &candidates);
    let hashed = started.elapsed();
    let (mut classes, runs) = Classes::of_digests(digests);
    // (A class is looked at again only when a candidate one of its members
    // refers to changed class.)
    let referrers = Referrers::of_edges(&edges);
    let classed = started.elapsed();
    let rounds = classes.refine(runs, &edges, &referrers);
    let refined = started.elapsed();
    let leaders = Leaders::of(r, &candidates.list, &aligns, &classes);
    if r.config.time {
        crate::tell(&format!(
            "turbonop-link:     ICF: {} candidates gathered {:.3} ms, hashed {:.3} ms, classes {:.3} ms, {rounds} rounds {:.3} ms, leaders {:.3} ms",
            candidates.list.len(),
            gathered.as_secs_f64() * 1e3,
            (hashed - gathered).as_secs_f64() * 1e3,
            (classed - hashed).as_secs_f64() * 1e3,
            (refined - classed).as_secs_f64() * 1e3,
            (started.elapsed() - refined).as_secs_f64() * 1e3,
        ));
    }
    // (Millions of small vectors freed on a thread of their own: the link
    // goes on.)
    let Candidates {
        base,
        index,
        list,
        scans,
    } = candidates;
    turbonop_par::aside(move || drop((edges, scans, referrers, classes)));
    Folds {
        base,
        index,
        candidates: list,
        leader: leaders.leader,
        align: leaders.align,
        folded: leaders.folded,
    }
}

/// The classes' leaders: see [`Folds`]'s fields.
struct Leaders {
    leader: Vec<u32>,
    align: Vec<u32>,
    folded: usize,
}

impl Leaders {
    /// Each class's leader: its member first in the image's order, as
    /// link.exe keeps (its group, by name, then the link's order: a
    /// `.text$di` copy before a `.text$mn` one). `aligns`: each candidate's
    /// alignment.
    fn of(
        r: &Resolved,
        candidates: &[(FileId, SectionId)],
        aligns: &[u32],
        classes: &Classes,
    ) -> Self {
        let name = |i: usize| {
            let (f, s) = candidates[i];
            match &r.files[f].kind {
                FileKind::Object { object, .. } => object.sections[s].name(object),
                FileKind::Import { .. } => &b""[..],
            }
        };
        let (order, class) = (&classes.order, &classes.class);
        let runs = classes.of_two_or_more();
        // (And its class's largest alignment.)
        let leaders = turbonop_par::map(&runs, 64, |&((a, b), _)| {
            let members = &order[a as usize..b as usize];
            let leader = members
                .iter()
                .copied()
                .min_by(|&x, &y| (name(x as usize), x).cmp(&(name(y as usize), y)))
                .unwrap_or(members[0]);
            let align = members
                .iter()
                .map(|&i| aligns[i as usize])
                .max()
                .unwrap_or(1);
            (leader, align)
        });
        // Each candidate's leader and alignment, by its class's (on every
        // core).
        let n = order.len();
        let mut class_leader = vec![(u32::MAX, 0u32); n];
        let mut folded = 0usize;
        for (&((a, b), c), &(leader, align)) in runs.iter().zip(&leaders) {
            class_leader[c as usize] = (leader, align);
            folded += (b - a) as usize - 1;
        }
        let leader: Vec<u32> = turbonop_par::map_range(n, 1 << 14, |i| {
            let l = class_leader[class[i] as usize].0;
            if l == crate::n32(i) { u32::MAX } else { l }
        });
        let align: Vec<u32> = turbonop_par::map_range(n, 1 << 14, |i| {
            let (l, a) = class_leader[class[i] as usize];
            if l == crate::n32(i) { a } else { 0 }
        });
        Self {
            leader,
            align,
            folded,
        }
    }
}
