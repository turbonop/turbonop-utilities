//! `--max-members`: folding to a budget of synthesized members.
//!
//! A group of copies held by the set of members S is folded, without a
//! budget, into the synthesized member for S, which each member of S
//! anchors: so there is one synthesized member for each distinct set, and
//! a library of many members has thousands (`clangSema.lib`: 3,779).
//!
//! A group may instead fold into the member of any subset T of S with at
//! least two members ("a partial fold"): the members of T give up their
//! copies, and those of S \ T keep theirs, as if the group weren't folded
//! for them. The synthesized member for T is still loaded only when a
//! member of T is (through the anchors), and each of its copies was in
//! every one of T's members, so no link loads, defines, or keeps anything
//! it didn't: a link that loads a member of S \ T alone is the original
//! link for that group, and one that loads a member of T gets the copy
//! from T's synthesized member, as without a budget. Only the saving is
//! smaller: |T| - 1 copies of the group instead of |S| - 1.
//!
//! [`choose`] picks, for each library, at most `limit` sets (each a
//! synthesized member), and gives each group the largest chosen subset of
//! its own set: greedily, the set whose groups would gain the most bytes
//! next (estimated, net of an estimate of what a member costs), among the
//! groups' own sets and the intersections of the heaviest pairs of them
//! (members' sets nest: the inline functions of a header most of the
//! library includes are held by most of its members, each function by a
//! slightly different set). The gains only fall as sets are chosen, so the
//! choice is lazy (a set's gain is computed again only when it reaches the
//! top). Sets whose groups, once given, save less than `--min-saving` by
//! the estimate are dropped and the choice made again without them; the
//! accounting of [`cost`](super::cost) still decides, exactly, which of the
//! members chosen are made.
//!
//! Only groups whose copies are the same code (not `--fold=select-any`'s
//! differing copies) and whose first copy moves (not a copy kept for side
//! effects) fold partially; the others are chosen whole or not at all.

use super::{Parsed, Pending, Synth, cost, debug};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use turbonop_hash::Map as HashMap;

/// How many synthesized members a library may have (`--max-members`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaxMembers {
    /// At most this many.
    Count(u64),
    /// At most `percent` per hundred of the library's members (rounded
    /// up), but never fewer than `floor`, nor more than `cap` (when
    /// given; the cap wins over the floor).
    Percent {
        percent: u64,
        floor: u64,
        cap: Option<u64>,
    },
    /// By profitability ([`Auto`]): members are chosen in order of what
    /// each saves next, while it saves enough.
    Auto(Auto),
}

/// `--max-members=auto`'s rule: the greedy choice (members in order of
/// their estimated net saving next, which only falls) stops at the first
/// member that would save less than `min_bytes`, or less than `basis_points`
/// per ten thousand of what every member the choice would make saves in
/// all (the library's achievable saving, by the estimate), or at the knee
/// of the cumulative saving (`knee`: the farthest point from the chord
/// from nothing to everything, after the other two cuts), or after
/// `cap_percent` per hundred of the library's members; whichever comes
/// first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auto {
    pub min_bytes: u64,
    pub basis_points: u64,
    pub knee: bool,
    pub cap_percent: Option<u64>,
}

impl Auto {
    /// The default rule (`--max-members=auto`).
    pub const DEFAULT: Auto = Auto {
        min_bytes: 64 * 1024,
        basis_points: 50,
        knee: false,
        cap_percent: Some(100),
    };

    /// How many of the chosen members, whose gains (in order) are `gains`,
    /// to keep, in a library of `members` members.
    pub fn cut(&self, gains: &[i64], members: usize) -> usize {
        let total: i128 = gains.iter().map(|&g| i128::from(g.max(0))).sum();
        let relative = total * i128::from(self.basis_points) / 10_000;
        let least = relative.max(i128::from(self.min_bytes));
        let mut k = gains
            .iter()
            .take_while(|&&g| i128::from(g) >= least)
            .count();
        if let Some(p) = self.cap_percent {
            k = k.min(
                MaxMembers::Percent {
                    percent: p,
                    floor: 0,
                    cap: None,
                }
                .limit(members),
            );
        }
        if self.knee {
            k = k.min(knee(&gains[..k]));
        }
        k
    }
}

/// The knee of the cumulative sum of `gains` (each positive, falling): the
/// count k farthest above the chord from (0, 0) to (n, sum), in units
/// normalized to it (Kneedle); the first such k.
pub fn knee(gains: &[i64]) -> usize {
    let n = gains.len();
    let total: i128 = gains.iter().map(|&g| i128::from(g.max(0))).sum();
    if n < 2 || total == 0 {
        return n;
    }
    // (y_k / total - k / n), compared as y_k * n - k * total, exactly.
    let (mut best, mut at, mut y) = (0i128, n, 0i128);
    for (k, &g) in gains.iter().enumerate() {
        y += i128::from(g.max(0));
        let d = y * n as i128 - (k as i128 + 1) * total;
        if d > best {
            best = d;
            at = k + 1;
        }
    }
    at
}

impl MaxMembers {
    /// The limit for a library of `members` members.
    pub fn limit(self, members: usize) -> usize {
        match self {
            MaxMembers::Count(n) => usize::try_from(n).unwrap_or(usize::MAX),
            MaxMembers::Percent {
                percent,
                floor,
                cap,
            } => {
                let n = (members as u128 * u128::from(percent))
                    .div_ceil(100)
                    .max(u128::from(floor))
                    .min(cap.map_or(u128::MAX, u128::from));
                usize::try_from(n).unwrap_or(usize::MAX)
            }
            MaxMembers::Auto(a) => match a.cap_percent {
                Some(p) => MaxMembers::Percent {
                    percent: p,
                    floor: 0,
                    cap: None,
                }
                .limit(members),
                None => usize::MAX,
            },
        }
    }
}

/// What a synthesized member is estimated to cost the library, beyond its
/// copies: its headers, symbols, debug information's fixed records, and
/// index entries (`FIXED`), and in each member that anchors it, the
/// anchor's reference and the aliases' default (`PER_GIVER`). Only the
/// choice uses it; [`cost`] decides what is made.
const FIXED: i64 = 1024;
const PER_GIVER: i64 = 128;
/// How many of the heaviest sets are intersected pairwise for candidates.
const PAIRS: usize = 256;
/// Rounds of dropping the sets that save too little and choosing again.
const ROUNDS: usize = 4;

/// What [`choose`] did, for `--stats`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// The limit.
    pub limit: u64,
    /// Synthesized members before the budget (one per set), and chosen.
    pub before: u64,
    pub chosen: u64,
    /// Candidate sets considered (the groups' own and intersections).
    pub candidates: u64,
    /// Groups folded into a smaller set than their own, and the copies
    /// those kept.
    pub partial_groups: u64,
    pub kept_copies: u64,
    /// Groups no chosen set fits, unfolded, and their copies.
    pub dropped_groups: u64,
    pub dropped_copies: u64,
    /// What the groups would save by the estimate, without the budget and
    /// with it (all but one copy, each copy's own saving).
    pub estimate_before: i64,
    pub estimate_after: i64,
    /// The greedy choice's estimated net saving of each member it would
    /// make with no limit, in order (the first round's): the curve the
    /// limit and `auto`'s rule cut.
    pub curve: Vec<i64>,
}

/// A set of members (sorted member indices) in an environment and debug
/// key: what a synthesized member is for.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    environment: u128,
    debug: u64,
    members: Vec<u32>,
}

/// A candidate: a flexible set (any group whose set contains it may fold
/// into it), or a rigid synthesized member (its own groups alone).
struct Candidate {
    key: Key,
    /// The rigid synthesized member, if it is one.
    rigid: Option<usize>,
    /// The nodes (distinct sets of flexible groups) it fits: those whose
    /// set contains it.
    supersets: Vec<u32>,
}

/// The distinct sets of flexible groups, with their groups' weight.
struct Node {
    key: Key,
    /// What one more copy removed saves, summed over its groups.
    weight: i64,
}

/// Whether sorted `small` is a subset of sorted `big`.
fn subset(small: &[u32], big: &[u32]) -> bool {
    let mut j = 0;
    for &x in small {
        while j < big.len() && big[j] < x {
            j += 1;
        }
        if j == big.len() || big[j] != x {
            return false;
        }
        j += 1;
    }
    true
}

fn intersection(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::new();
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

/// The members of a pending group's copies, sorted, once each.
fn members_of(p: &Pending) -> Vec<u32> {
    let mut v: Vec<u32> = p.removed.iter().map(|&(m, _)| m as u32).collect();
    v.dedup();
    v
}

/// Whether a group may fold into a subset of its set.
fn flexible(p: &Pending) -> bool {
    !p.renamed && !p.differing && p.removed.first() == Some(&p.survivor)
}

/// The estimated saving of one more copy of group `p` removed: its first
/// copy's saving in its member, less what its member gains.
fn weight(parsed: &[Parsed<'_>], p: &Pending) -> i64 {
    let (m, u) = p.removed[0];
    let c = cost::copy(parsed, m, u, p.renamed);
    (c.saved_least - c.givers_most).max(0)
}

fn member_cost(n: usize) -> i64 {
    FIXED + PER_GIVER * n as i64
}

/// Chooses at most `limit` synthesized members for `pending`'s groups (see
/// the module's notes), with `min_saving` (bytes, by the estimate) as the
/// least a chosen member must save, and returns the synthesized members
/// and the groups, each group now in its member, with the copies it keeps
/// out of `removed`; groups no chosen member fits are returned apart.
pub(super) fn choose(
    parsed: &[Parsed<'_>],
    synths: Vec<Synth>,
    pending: Vec<Pending>,
    max: MaxMembers,
    members: usize,
    min_saving: i64,
) -> (Vec<Synth>, Vec<Pending>, Vec<Pending>, Stats) {
    let limit = max.limit(members);
    let mut stats = Stats {
        limit: limit as u64,
        before: synths.len() as u64,
        ..Stats::default()
    };
    let weights: Vec<i64> =
        turbonop_par::map_range(pending.len(), 256, |i| weight(parsed, &pending[i]));
    for (p, &w) in pending.iter().zip(&weights) {
        stats.estimate_before += w * (members_of(p).len() as i64 - 1);
    }

    // The distinct sets of flexible groups (nodes), and the rigid members.
    let mut nodes: Vec<Node> = Vec::new();
    let mut node_of_key: HashMap<Key, u32> = HashMap::default();
    let mut node_of: Vec<Option<u32>> = vec![None; pending.len()];
    let mut rigid_weight: HashMap<usize, i64> = HashMap::default();
    for (i, p) in pending.iter().enumerate() {
        let members = members_of(p);
        if flexible(p) {
            let key = Key {
                environment: synths[p.synth].environment,
                debug: debug::key(&parsed[members[0] as usize]),
                members,
            };
            let n = *node_of_key.entry(key.clone()).or_insert_with(|| {
                nodes.push(Node { key, weight: 0 });
                (nodes.len() - 1) as u32
            });
            nodes[n as usize].weight += weights[i];
            node_of[i] = Some(n);
        } else {
            *rigid_weight.entry(p.synth).or_default() += weights[i] * (members.len() as i64 - 1);
        }
    }

    // Candidates: each node's set, the intersections of the heaviest pairs,
    // and the rigid members.
    let mut keys: Vec<Key> = nodes.iter().map(|n| n.key.clone()).collect();
    {
        let mut heavy: Vec<u32> = (0..nodes.len() as u32).collect();
        let value = |n: u32| {
            let n = &nodes[n as usize];
            n.weight * (n.key.members.len() as i64 - 1)
        };
        heavy.sort_by_key(|&n| (Reverse(value(n)), n));
        heavy.truncate(PAIRS);
        let mut seen: turbonop_hash::Set<Key> = node_of_key.keys().cloned().collect();
        for (x, &a) in heavy.iter().enumerate() {
            for &b in &heavy[x + 1..] {
                let (ka, kb) = (&nodes[a as usize].key, &nodes[b as usize].key);
                if ka.environment != kb.environment {
                    continue;
                }
                let members = intersection(&ka.members, &kb.members);
                if members.len() < 2 {
                    continue;
                }
                let key = Key {
                    environment: ka.environment,
                    debug: debug::key(&parsed[members[0] as usize]),
                    members,
                };
                if seen.insert(key.clone()) {
                    keys.push(key);
                }
            }
        }
    }
    // Each candidate's supersets among the nodes, through the nodes of its
    // rarest member.
    let mut of_member: Vec<Vec<u32>> = vec![Vec::new(); parsed.len()];
    for (n, node) in nodes.iter().enumerate() {
        for &m in &node.key.members {
            of_member[m as usize].push(n as u32);
        }
    }
    let supersets: Vec<Vec<u32>> = turbonop_par::map_range(keys.len(), 64, |c| {
        let k = &keys[c];
        let rarest = k
            .members
            .iter()
            .min_by_key(|&&m| of_member[m as usize].len())
            .expect("a set has members");
        of_member[*rarest as usize]
            .iter()
            .copied()
            .filter(|&n| {
                let nk = &nodes[n as usize].key;
                // (Any node's groups may go to the set: the survivor is
                // then the set's first member's copy, and the debug key
                // its member's.)
                nk.environment == k.environment && subset(&k.members, &nk.members)
            })
            .collect()
    });
    let mut candidates: Vec<Candidate> = keys
        .into_iter()
        .zip(supersets)
        .map(|(key, supersets)| Candidate {
            key,
            rigid: None,
            supersets,
        })
        .collect();
    let mut rigid: Vec<usize> = rigid_weight.keys().copied().collect();
    rigid.sort_unstable();
    for &s in &rigid {
        candidates.push(Candidate {
            key: Key {
                environment: synths[s].environment,
                debug: 0,
                members: synths[s].givers.iter().map(|&m| m as u32).collect(),
            },
            rigid: Some(s),
            supersets: Vec::new(),
        });
    }
    stats.candidates = candidates.len() as u64;

    // The choice, made again without the sets that save too little.
    let mut excluded = vec![false; candidates.len()];
    let mut chosen: Vec<u32> = Vec::new();
    let mut best: Vec<Option<u32>> = Vec::new();
    for round in 0..ROUNDS {
        // The whole choice, then its first members: as many as the limit
        // or the rule allows (the choice is the same up to any count).
        let all = greedy(
            &nodes,
            &candidates,
            &rigid_weight,
            &excluded,
            usize::MAX,
            min_saving,
        );
        let gains: Vec<i64> = all.iter().map(|&(_, g)| g).collect();
        let k = match max {
            MaxMembers::Auto(a) => a.cut(&gains, members),
            _ => limit,
        }
        .min(all.len());
        if round == 0 {
            stats.curve = gains;
        }
        chosen = all[..k].iter().map(|&(c, _)| c).collect();
        best = assign(&nodes, &candidates, &chosen);
        // What each chosen set saves with the groups it was given.
        let mut value: HashMap<u32, i64> = HashMap::default();
        for (n, b) in best.iter().enumerate() {
            if let Some(c) = *b {
                let len = candidates[c as usize].key.members.len() as i64;
                *value.entry(c).or_default() += nodes[n].weight * (len - 1);
            }
        }
        let mut dropped = false;
        for &c in &chosen {
            let cand = &candidates[c as usize];
            let v = match cand.rigid {
                Some(s) => rigid_weight[&s],
                None => value.get(&c).copied().unwrap_or(0),
            };
            if v - member_cost(cand.key.members.len()) < min_saving {
                excluded[c as usize] = true;
                dropped = true;
            }
        }
        if !dropped {
            break;
        }
    }
    // (After the last round, a set left saving too little is still chosen:
    // the accounting drops it.)

    // The new synthesized members, in the order of their first group.
    let chosen_rigid: HashMap<usize, u32> = chosen
        .iter()
        .filter_map(|&c| candidates[c as usize].rigid.map(|s| (s, c)))
        .collect();
    let mut place: HashMap<u32, usize> = HashMap::default();
    let mut out_synths: Vec<Synth> = Vec::new();
    let mut out: Vec<Pending> = Vec::new();
    let mut unfolded: Vec<Pending> = Vec::new();
    let mut old: Vec<Option<Synth>> = synths.into_iter().map(Some).collect();
    for (i, mut p) in pending.into_iter().enumerate() {
        let c = match node_of[i] {
            Some(n) => best[n as usize],
            None => chosen_rigid.get(&p.synth).copied(),
        };
        let Some(c) = c else {
            stats.dropped_groups += 1;
            stats.dropped_copies += p.removed.len() as u64;
            unfolded.push(p);
            continue;
        };
        let cand = &candidates[c as usize];
        let s = *place.entry(c).or_insert_with(|| {
            out_synths.push(match cand.rigid {
                Some(s) => {
                    let mut s = old[s].take().expect("a rigid member once");
                    s.units.clear();
                    s
                }
                None => Synth {
                    environment: cand.key.environment,
                    givers: cand.key.members.iter().map(|&m| m as usize).collect(),
                    units: Vec::new(),
                    copies: Vec::new(),
                },
            });
            out_synths.len() - 1
        });
        if cand.rigid.is_none() {
            let before = p.removed.len();
            p.removed
                .retain(|&(m, _)| cand.key.members.binary_search(&(m as u32)).is_ok());
            if p.removed.len() < before {
                stats.partial_groups += 1;
                stats.kept_copies += (before - p.removed.len()) as u64;
            }
            p.survivor = p.removed[0];
        }
        stats.estimate_after += weights[i] * (cand.key.members.len() as i64 - 1);
        p.synth = s;
        out_synths[s]
            .units
            .push((p.survivor.0, p.survivor.1, p.renamed));
        out.push(p);
    }
    stats.chosen = out_synths.len() as u64;
    (out_synths, out, unfolded, stats)
}

/// The lazy greedy choice: at most `limit` candidates, each the one that
/// gains the most next, while that is at least `min_saving` over its
/// estimated cost, with each one's gain (net of that cost) when chosen:
/// they only fall.
fn greedy(
    nodes: &[Node],
    candidates: &[Candidate],
    rigid_weight: &HashMap<usize, i64>,
    excluded: &[bool],
    limit: usize,
    min_saving: i64,
) -> Vec<(u32, i64)> {
    // Each node's level: the copies (less one) its groups save so far.
    let mut level: Vec<i64> = vec![0; nodes.len()];
    let gain = |c: usize, level: &[i64]| -> i64 {
        let cand = &candidates[c];
        let len = cand.key.members.len() as i64;
        let saved = match cand.rigid {
            Some(s) => rigid_weight[&s],
            None => cand
                .supersets
                .iter()
                .map(|&n| nodes[n as usize].weight * (len - 1 - level[n as usize]).max(0))
                .sum(),
        };
        saved - member_cost(cand.key.members.len())
    };
    let mut heap: BinaryHeap<(i64, Reverse<u32>)> = (0..candidates.len())
        .filter(|&c| !excluded[c])
        .map(|c| (gain(c, &level), Reverse(c as u32)))
        .collect();
    let mut chosen = Vec::new();
    while chosen.len() < limit {
        let Some((g, Reverse(c))) = heap.pop() else {
            break;
        };
        let now = gain(c as usize, &level);
        if now < g {
            // Fallen since it was pushed: back, at its gain now.
            heap.push((now, Reverse(c)));
            continue;
        }
        if now < min_saving {
            break;
        }
        chosen.push((c, now));
        let cand = &candidates[c as usize];
        let len = cand.key.members.len() as i64;
        for &n in &cand.supersets {
            let l = &mut level[n as usize];
            *l = (*l).max(len - 1);
        }
    }
    chosen
}

/// Each node's chosen set: the largest chosen subset of its set (the first
/// chosen among equals).
fn assign(nodes: &[Node], candidates: &[Candidate], chosen: &[u32]) -> Vec<Option<u32>> {
    let mut best: Vec<Option<u32>> = vec![None; nodes.len()];
    for &c in chosen {
        let cand = &candidates[c as usize];
        let len = cand.key.members.len();
        for &n in &cand.supersets {
            let b = &mut best[n as usize];
            if b.is_none_or(|b| candidates[b as usize].key.members.len() < len) {
                *b = Some(c);
            }
        }
    }
    best
}

#[cfg(test)]
mod tests;
