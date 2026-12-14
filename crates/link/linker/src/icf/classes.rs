//! The candidates' classes: those with the same digest, then split, round by
//! round, by the classes their targets are in, until none splits. (As mixing
//! each digest with its targets' digests, round by round, would, but only the
//! classes of two or more are looked at again, by their targets' classes
//! exactly.)

use super::hashing::{Digest, Edges};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// A run of [`Classes::order`]: its start, and one past its end.
type Run = (u32, u32);

/// The candidates' classes. Each is a run of `order`, its number the run's
/// start.
pub(super) struct Classes {
    /// The candidates, class by class.
    pub(super) order: Vec<u32>,
    /// Each candidate's class.
    pub(super) class: Vec<u32>,
    /// Each class's end, by its number: one past it, for a class of one.
    end_of: Vec<u32>,
}

/// Who refers to each candidate: `c`'s referrers are
/// `list[first[c]..first[c + 1]]`.
pub(super) struct Referrers {
    first: Vec<u32>,
    list: Vec<u32>,
}

/// The candidates by their digest, in buckets by its low byte. (In parallel:
/// where a class's run is doesn't matter, only what's in it.)
fn by_digest(digests: Vec<Digest>) -> Vec<Vec<(Digest, u32)>> {
    let n = digests.len();
    let piece = n.div_ceil(turbonop_par::threads() * 4).max(4096);
    // (Each piece's candidates by bucket, in one list: each bucket's
    // start in it, counted first.)
    let byte = |i: usize| usize::from(digests[i].0.to_le_bytes()[0]);
    let scattered = turbonop_par::map_range(n.div_ceil(piece), 1, |p| {
        let range = p * piece..n.min((p + 1) * piece);
        let mut starts = [0u32; BUCKETS + 1];
        for i in range.clone() {
            starts[byte(i) + 1] += 1;
        }
        for k in 0..BUCKETS {
            starts[k + 1] += starts[k];
        }
        let mut at = starts;
        let mut flat = vec![0u32; range.len()];
        for i in range {
            let b = &mut at[byte(i)];
            flat[*b as usize] = crate::n32(i);
            *b += 1;
        }
        (starts, flat)
    });
    turbonop_par::map_range(BUCKETS, 1, |k| {
        /// Bucket `k`'s part of a piece's list.
        fn mine((starts, flat): &([u32; BUCKETS + 1], Vec<u32>), k: usize) -> &[u32] {
            &flat[starts[k] as usize..starts[k + 1] as usize]
        }
        let mut v: Vec<(Digest, u32)> =
            Vec::with_capacity(scattered.iter().map(|s| mine(s, k).len()).sum());
        for s in &scattered {
            v.extend(mine(s, k).iter().map(|&i| (digests[i as usize], i)));
        }
        v.sort_unstable();
        v
    })
}

/// How many buckets [`by_digest`] makes.
const BUCKETS: usize = 256;

impl Classes {
    /// The classes of one digest each, and the runs of those of two or more.
    pub(super) fn of_digests(digests: Vec<Digest>) -> (Self, Vec<Run>) {
        let n = digests.len();
        let buckets = by_digest(digests);
        // Each bucket's runs of equal digests (by their places in the order),
        // found on every core, each bucket's digests beside its candidates.
        let mut offsets = Vec::with_capacity(BUCKETS);
        let mut total = 0usize;
        for b in &buckets {
            offsets.push(total);
            total += b.len();
        }
        let bucket_runs = turbonop_par::map_range(BUCKETS, 1, |k| {
            let (v, base) = (&buckets[k], offsets[k]);
            let mut runs = Vec::new();
            let mut at = 0;
            while at < v.len() {
                let mut end = at + 1;
                while end < v.len() && v[end].0 == v[at].0 {
                    end += 1;
                }
                runs.push((crate::n32(base + at), crate::n32(base + end)));
                at = end;
            }
            runs
        });
        let mut order: Vec<u32> = Vec::with_capacity(n);
        for b in &buckets {
            order.extend(b.iter().map(|&(_, i)| i));
        }
        drop(buckets);
        let mut class = vec![0u32; n];
        // (Each class's end, by its number: one past it, for a class of one.)
        let mut end_of: Vec<u32> = (1..=crate::n32(n)).collect();
        let mut runs: Vec<(u32, u32)> = Vec::new();
        for (a, b) in bucket_runs.into_iter().flatten() {
            for &i in &order[a as usize..b as usize] {
                class[i as usize] = a;
            }
            end_of[a as usize] = b;
            if b - a >= 2 {
                runs.push((a, b));
            }
        }
        let classes = Self {
            order,
            class,
            end_of,
        };
        (classes, runs)
    }

    /// Splits the classes by their targets' until none splits, `runs` those
    /// to look at first. Returns how many rounds that took.
    pub(super) fn refine(
        &mut self,
        mut runs: Vec<Run>,
        edges: &Edges,
        referrers: &Referrers,
    ) -> usize {
        let mut queued = vec![false; self.order.len()];
        let mut rounds = 0;
        while !runs.is_empty() {
            rounds += 1;
            // (In parallel only when there's much to do: a round is little
            // work, and a parallel step waits for its slowest thread, which on
            // a busy machine costs more than the round. On chrome.dll, rounds
            // of tens of thousands of classes took 0.35 s on one thread.)
            let parts = turbonop_par::map(&runs, 1 << 13, |&run| self.parts(run, edges));
            let mut moved = Vec::new();
            for (&run, (members, cuts)) in runs.iter().zip(&parts) {
                self.split(run, members, cuts, &mut moved);
            }
            runs = self.affected(&moved, referrers, &mut queued);
        }
        rounds
    }

    /// The members of `run` by their targets' classes (then by number), and
    /// where it splits; neither if it doesn't.
    fn parts(&self, (a, b): Run, edges: &Edges) -> (Vec<u32>, Vec<u32>) {
        let class = &self.class;
        // Whether candidates `i` and `j`'s targets are in the same classes.
        let same = |i: u32, j: u32| {
            let (x, y) = (&edges[i as usize], &edges[j as usize]);
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|(&p, &q)| class[p as usize] == class[q as usize])
        };
        // (Most classes don't split: seen at a glance.)
        let members = &self.order[a as usize..b as usize];
        if members[1..].iter().all(|&i| same(i, members[0])) {
            return (Vec::new(), Vec::new());
        }
        // (By their targets' classes, compared in place: no key made.)
        let key = |i: u32| edges[i as usize].iter().map(|&t| class[t as usize]);
        let mut members = members.to_vec();
        members.sort_unstable_by(|&i, &j| key(i).cmp(key(j)).then(i.cmp(&j)));
        let mut cuts = Vec::new();
        for k in 1..members.len() {
            if !same(members[k], members[k - 1]) {
                cuts.push(a + crate::n32(k));
            }
        }
        (members, cuts)
    }

    /// Splits the class `run` before each of `cuts`, its members now in the
    /// order `members`; and adds to `moved` the candidates that changed class
    /// (all but the first part's: it keeps the class's number).
    fn split(&mut self, (a, b): Run, members: &[u32], cuts: &[u32], moved: &mut Vec<u32>) {
        if cuts.is_empty() {
            return;
        }
        self.order[a as usize..b as usize].copy_from_slice(members);
        let mut start = a;
        for &end in cuts.iter().chain(std::iter::once(&b)) {
            for &i in &self.order[start as usize..end as usize] {
                self.class[i as usize] = start;
                if start != a {
                    moved.push(i);
                }
            }
            self.end_of[start as usize] = end;
            start = end;
        }
    }

    /// The classes of two or more with a member that refers to a candidate of
    /// `moved`, those that changed class: no other can split. (`queued`: room
    /// to mark the classes, all false before and after.)
    fn affected(&self, moved: &[u32], referrers: &Referrers, queued: &mut [bool]) -> Vec<Run> {
        let mut next = Vec::new();
        for &m in moved {
            for &i in referrers.of(m) {
                let c = self.class[i as usize];
                let end = self.end_of[c as usize];
                if end - c >= 2 && !queued[c as usize] {
                    queued[c as usize] = true;
                    next.push((c, end));
                }
            }
        }
        for &(c, _) in &next {
            queued[c as usize] = false;
        }
        next
    }

    /// The classes of two or more: each one's run, and its number. (A run
    /// starts where a member's class isn't the one before it's: found by
    /// stretches, on every core.)
    pub(super) fn of_two_or_more(&self) -> Vec<(Run, u32)> {
        const STRETCH: usize = 1 << 15;
        let (order, class) = (&self.order, &self.class);
        let n = order.len();
        let starts: Vec<u32> = turbonop_par::map_range(n.div_ceil(STRETCH), 1, |k| {
            let end = ((k + 1) * STRETCH).min(n);
            (k * STRETCH..end)
                .filter(|&i| i == 0 || class[order[i] as usize] != class[order[i - 1] as usize])
                .map(crate::n32)
                .collect::<Vec<u32>>()
        })
        .concat();
        let ends = starts.iter().skip(1).copied();
        let ends = ends.chain(std::iter::once(crate::n32(n)));
        starts
            .iter()
            .zip(ends)
            .filter(|&(&a, b)| b - a >= 2)
            .map(|(&a, b)| ((a, b), class[order[a as usize] as usize]))
            .collect()
    }
}

impl Referrers {
    /// Those of `edges`. (Counted and filled on every core: the order of a
    /// candidate's referrers doesn't matter, only which they are.)
    pub(super) fn of_edges(edges: &Edges) -> Self {
        let n = edges.len();
        let counts: Vec<AtomicU32> = (0..=n).map(|_| AtomicU32::new(0)).collect();
        turbonop_par::map_range(n, 4096, |i| {
            for &t in &edges[i] {
                counts[t as usize + 1].fetch_add(1, Relaxed);
            }
        });
        let mut first: Vec<u32> = counts.into_iter().map(AtomicU32::into_inner).collect();
        for k in 0..n {
            first[k + 1] += first[k];
        }
        let next: Vec<AtomicU32> = first[..n].iter().map(|&f| AtomicU32::new(f)).collect();
        let filled: Vec<AtomicU32> = (0..first[n]).map(|_| AtomicU32::new(0)).collect();
        turbonop_par::map_range(n, 4096, |i| {
            for &t in &edges[i] {
                let at = next[t as usize].fetch_add(1, Relaxed);
                filled[at as usize].store(crate::n32(i), Relaxed);
            }
        });
        drop(next);
        let list = filled.into_iter().map(AtomicU32::into_inner).collect();
        Self { first, list }
    }

    /// Candidate `c`'s.
    fn of(&self, c: u32) -> &[u32] {
        &self.list[self.first[c as usize] as usize..self.first[c as usize + 1] as usize]
    }
}
