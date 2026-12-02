//! String tables whose strings share their tails: each distinct string
//! once, and a string that ends another stored as the other's last bytes
//! (`f` inside `.text.f`), as LLVM's `StringTableBuilder` lays out COFF,
//! ELF and Mach-O string tables, and GNU `as` ELF ones.
//!
//! # The layout
//!
//! The strings are ordered by their bytes read from the end, larger first
//! (bytes compare unsigned; a string comes before every string it ends,
//! so the strings that end in the same bytes are together, longest
//! first). In that order each string is either a tail of the one before
//! it, and then stored in the last string written whole (at its end, less
//! its own length), or written whole, followed by a NUL. The bytes depend
//! only on the set of strings, not on their order or repetitions.
//!
//! What differs between the formats is the table's start, its padding,
//! and where an empty string goes; see [`Kind`].
//!
//! # Speed
//!
//! The order is a multikey sort of the reversed strings, seven bytes a
//! round: each string's next seven bytes (from the end) and how many of
//! them it has are one `u64`, the strings are sorted by it, and only the
//! strings whose keys tie (and go on) are sorted again by their next
//! seven, so most strings are read once. Whether a string is a tail of
//! the one before it is decided from the two keys in the round where they
//! first differ, so it costs no further reading. With the `parallel`
//! feature a large table is sorted on every core (a sample sort, then the
//! groups of ties dealt to the cores the largest first) and laid out on
//! every core (in pieces of strings, each piece's place found from the
//! sizes of those before it).
//!
//! # Provenance
//!
//! The order and tail sharing follow LLVM's
//! `llvm/lib/MC/StringTableBuilder.cpp` (`multikeySort` and
//! `finalizeStringTable`), as of LLVM 24 (llvm-project `c74b358f44c3`)
//! (Apache License 2.0 with LLVM Exceptions: see LICENSE-LLVM); the ELF
//! one is also GNU `as`'s, as measured (its output compared, its source
//! not read).

use alloc::vec;
use alloc::vec::Vec;

/// The format a table is laid out for: what it starts with, how it is
/// padded, and where an empty string goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A COFF string table (LLVM's `WinCOFF`): its size (itself
    /// included, 4 bytes little-endian), then the strings. An empty string
    /// shares the NUL that ends the last string written whole, or, with
    /// nothing else in the table, is written (a NUL of its own at 4).
    Coff,
    /// An ELF string table (LLVM's `ELF`, GNU `as`'s): a NUL, then the
    /// strings. An empty string is the NUL at 0.
    Elf,
    /// A 32-bit Mach-O object's string table (LLVM's `MachO`): a NUL,
    /// then the strings, padded with NULs to a multiple of 4 bytes. An
    /// empty string shares the NUL that ends the last string written
    /// whole, or is the NUL at 0.
    MachO32,
    /// A 64-bit Mach-O object's (LLVM's `MachO64`): as
    /// [`MachO32`](Kind::MachO32)'s, padded to a multiple of 8.
    MachO64,
}

impl Kind {
    /// Where the first string goes.
    const fn start(self) -> usize {
        match self {
            Kind::Coff => 4,
            Kind::Elf | Kind::MachO32 | Kind::MachO64 => 1,
        }
    }

    /// What the table's size is a multiple of.
    const fn alignment(self) -> usize {
        match self {
            Kind::Coff | Kind::Elf => 1,
            Kind::MachO32 => 4,
            Kind::MachO64 => 8,
        }
    }
}

/// A string table built: its bytes, and each string's offset in it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Table {
    /// The table, start and padding included.
    pub bytes: Vec<u8>,
    /// Each string's offset, in the order given (`u32::MAX` for one past
    /// 4 GiB, which no format can refer to).
    pub offsets: Vec<u32>,
}

/// The table of `strings` laid out for `kind` (see the module's notes).
/// A string with a NUL in it is laid out by its bytes all the same, and
/// reads back cut short.
///
/// # Panics
///
/// With 2^31 strings or more.
pub fn build(kind: Kind, strings: &[&[u8]]) -> Table {
    let entries = order(strings);
    let (bytes, places) = lay_out(kind, strings, &entries);
    let mut offsets = vec![0u32; strings.len()];
    for (e, &place) in entries.iter().zip(&places) {
        offsets[e.index()] = place;
    }
    Table { bytes, offsets }
}

/// Whether the string of `e` is written whole: unless it is a tail of the
/// one before it (and so of the last one written whole), or an empty
/// string alone in a table that starts with a NUL.
fn whole(kind: Kind, e: &Entry) -> bool {
    !e.tail() && (kind == Kind::Coff || e.len != 0)
}

/// The table of the strings of `entries` (in order), and each one's
/// offset: in pieces of strings, on every core for a large table.
fn lay_out(kind: Kind, strings: &[&[u8]], entries: &[Entry]) -> (Vec<u8>, Vec<u32>) {
    /// The fewest strings a piece has.
    const PIECE: usize = 16 * 1024;
    let threads = work::threads();
    let pieces = if threads > 1 && entries.len() >= 2 * PIECE {
        threads * 4
    } else {
        1
    };
    let parts: Vec<&[Entry]> = entries
        .chunks(entries.len().div_ceil(pieces).max(1))
        .collect();
    // Each piece's bytes, and the last string it writes whole: where in
    // the piece, and how long.
    let sizes: Vec<(usize, Option<(usize, usize)>)> = work::map(&parts, |part| {
        let mut at = 0;
        let mut last = None;
        for e in *part {
            if whole(kind, e) {
                let len = e.len(strings);
                last = Some((at, len));
                at += len + 1;
            }
        }
        (at, last)
    });
    let end = kind.start() + sizes.iter().map(|s| s.0).sum::<usize>();
    let mut table = vec![0u8; end.next_multiple_of(kind.alignment())];
    let mut places = vec![0u32; entries.len()];
    // Each piece: its strings, its part of the table and of the offsets,
    // where it starts, and the last string written whole before it.
    let mut jobs = Vec::with_capacity(parts.len());
    let mut table_rest = &mut table[kind.start()..end];
    let mut places_rest = &mut places[..];
    let mut start = kind.start();
    let mut last: Option<(usize, usize)> = None;
    for (part, &(size, part_last)) in parts.iter().zip(&sizes) {
        let (bytes, rest) = core::mem::take(&mut table_rest).split_at_mut(size);
        table_rest = rest;
        let (offsets, rest) = core::mem::take(&mut places_rest).split_at_mut(part.len());
        places_rest = rest;
        jobs.push((*part, bytes, offsets, start, last));
        if let Some((at, len)) = part_last {
            last = Some((start + at, len));
        }
        start += size;
    }
    work::for_each_mut(&mut jobs, |(part, bytes, offsets, start, last)| {
        let mut at = 0;
        for (e, offset) in part.iter().zip(offsets.iter_mut()) {
            let place = if whole(kind, e) {
                let s = strings[e.index()];
                bytes[at..at + s.len()].copy_from_slice(s);
                *last = Some((*start + at, s.len()));
                at += s.len() + 1;
                *start + at - s.len() - 1
            } else if e.len == 0 && kind == Kind::Elf {
                0
            } else {
                // (A tail: the last string written whole ends with it.)
                last.map_or(0, |(p, l)| p + l - e.len(strings))
            };
            *offset = u32::try_from(place).unwrap_or(u32::MAX);
        }
    });
    if kind == Kind::Coff {
        let size = u32::try_from(table.len()).unwrap_or(u32::MAX);
        table[..4].copy_from_slice(&size.to_le_bytes());
    }
    (table, places)
}

/// A string being sorted: its key at the round it is in, its index and
/// whether it is a tail of the string before it in the order (decided at
/// the round where the two first differ), and its length.
#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    key: u64,
    /// The index, and in the top bit whether it is a tail.
    index_and_tail: u32,
    /// The length (`u32::MAX`: that or more).
    len: u32,
}

/// The bit of [`Entry::index_and_tail`] that says it is a tail.
const TAIL: u32 = 1 << 31;

impl Entry {
    fn new(strings: &[&[u8]], i: usize) -> Self {
        let s = strings[i];
        let index = u32::try_from(i)
            .ok()
            .filter(|&i| i < TAIL)
            .expect("fewer than 2^31 strings");
        Entry {
            key: key(s, 0),
            index_and_tail: index,
            len: u32::try_from(s.len()).unwrap_or(u32::MAX),
        }
    }

    fn index(&self) -> usize {
        (self.index_and_tail & !TAIL) as usize
    }

    fn tail(&self) -> bool {
        self.index_and_tail & TAIL != 0
    }

    fn set_tail(&mut self, tail: bool) {
        self.index_and_tail = (self.index_and_tail & !TAIL) | if tail { TAIL } else { 0 };
    }

    fn len(&self, strings: &[&[u8]]) -> usize {
        match self.len {
            u32::MAX => strings[self.index()].len(),
            len => len as usize,
        }
    }
}

/// How many bytes a round of the sort takes.
const ROUND: usize = 7;

/// The key of `s` in round `round`: its bytes `7 round..7 round + 7`
/// counted from the end (the first the most significant), zero-filled,
/// then how many of them it has; inverted, so that keys ascending order
/// the strings descending. Two strings' keys are equal exactly when the
/// strings are equal so far, and then they go on (both have more bytes,
/// or both end with the round's seventh) when the count is seven.
fn key(s: &[u8], round: usize) -> u64 {
    let end = s.len().saturating_sub(ROUND * round);
    let key = match s[..end].last_chunk::<8>() {
        Some(word) => (u64::from_le_bytes(*word) & !0xFF) | ROUND as u64,
        None => {
            // Fewer than 8 bytes left: they fill the top, the count the
            // bottom.
            let mut word = [0u8; 8];
            word[8 - end..].copy_from_slice(&s[..end]);
            u64::from_le_bytes(word) | end as u64
        }
    };
    !key
}

/// Whether strings whose keys tie at `key` go on to another round.
fn goes_on(key: u64) -> bool {
    (!key & 0xFF) == ROUND as u64
}

/// Whether a string keyed `key` is a tail of the one before it, keyed
/// `before`, in a round before which the two are equal. (Equal keys: so
/// far; if they go on, a later round decides.)
fn is_tail(before: u64, key: u64) -> bool {
    let (before, key) = (!before, !key);
    let count = key & 0xFF;
    if before == key {
        return true;
    }
    if count == ROUND as u64 || before & 0xFF < count {
        return false;
    }
    // Its bytes this round are the first of those of the one before it.
    let mask = (!0u64).checked_shl(64 - 8 * count as u32).unwrap_or(0);
    (before ^ key) & mask == 0
}

/// Each of `part`'s entries but the first marked a tail of the one before
/// it or not, by their keys.
fn mark(part: &mut [Entry]) {
    for i in 1..part.len() {
        let tail = is_tail(part[i - 1].key, part[i].key);
        part[i].set_tail(tail);
    }
}

/// The entries of `strings` in the table's order: by their bytes read
/// from the end, descending.
fn order(strings: &[&[u8]]) -> Vec<Entry> {
    let mut entries: Vec<Entry> =
        work::map_range(strings.len(), 64 * 1024, |i| Entry::new(strings, i));
    work::sort(&mut entries);
    mark(&mut entries);
    resolve(&mut entries, strings, 0);
    entries
}

/// The ties in `entries` (sorted by their keys at `round`, and marked)
/// sorted by the rounds after: each group of ties on a core of its own,
/// the largest first, and a group too large for one core on all of them.
fn resolve(entries: &mut [Entry], strings: &[&[u8]], round: usize) {
    let threads = work::threads();
    // A group is too large for a core when it is over twice a core's
    // share.
    let large = (2 * entries.len() / threads).max(64 * 1024);
    let mut groups: Vec<&mut [Entry]> = Vec::new();
    let mut rest = entries;
    while !rest.is_empty() {
        let k = rest[0].key;
        let ties = rest.iter().position(|e| e.key != k).unwrap_or(rest.len());
        let (group, tail) = core::mem::take(&mut rest).split_at_mut(ties);
        rest = tail;
        if ties < 2 || !goes_on(k) || all_equal(group, strings) {
            continue;
        }
        if ties >= large && threads > 1 {
            // (The first is a tail or not of the string before the group,
            // whichever of the group comes first.)
            let first = group[0].tail();
            work::for_each_chunk_mut(group, 16 * 1024, |part| {
                for e in part {
                    e.key = key(strings[e.index()], round + 1);
                }
            });
            work::sort(group);
            mark(group);
            group[0].set_tail(first);
            resolve(group, strings, round + 1);
        } else {
            groups.push(group);
        }
    }
    work::for_each_costed(
        groups,
        |group| group.len(),
        |group| {
            sort_from(group, strings, round + 1);
        },
    );
}

/// Whether every entry of `group` is the same string (nothing to sort,
/// however many rounds they would take).
fn all_equal(group: &[Entry], strings: &[&[u8]]) -> bool {
    let first = strings[group[0].index()];
    group[1..].iter().all(|e| strings[e.index()] == first)
}

/// `group` (equal before `round`) sorted from `round` on, and marked, on
/// this core.
fn sort_from(group: &mut [Entry], strings: &[&[u8]], round: usize) {
    let mut stack = vec![(0usize, group.len(), round)];
    while let Some((start, end, round)) = stack.pop() {
        let part = &mut group[start..end];
        let first = part[0].tail();
        for e in part.iter_mut() {
            e.key = key(strings[e.index()], round);
        }
        part.sort_unstable_by_key(|e| e.key);
        mark(part);
        part[0].set_tail(first);
        let mut i = 0;
        while i < part.len() {
            let k = part[i].key;
            let mut j = i + 1;
            while j < part.len() && part[j].key == k {
                j += 1;
            }
            if j - i > 1 && goes_on(k) && !all_equal(&part[i..j], strings) {
                stack.push((start + i, start + j, round + 1));
            }
            i = j;
        }
    }
}

/// The work split across every core with the `parallel` feature, and on
/// the caller's thread without.
#[cfg(feature = "parallel")]
mod work {
    use super::Entry;
    use alloc::vec;
    use alloc::vec::Vec;

    pub(super) fn threads() -> usize {
        turbonop_par::threads()
    }

    pub(super) fn map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
        turbonop_par::map(items, 1, f)
    }

    pub(super) fn map_range<R: Send>(
        len: usize,
        min: usize,
        f: impl Fn(usize) -> R + Sync,
    ) -> Vec<R> {
        turbonop_par::map_range(len, min, f)
    }

    pub(super) fn for_each_mut<T: Send>(items: &mut [T], f: impl Fn(&mut T) + Sync) {
        turbonop_par::for_each_chunk_mut(items, 1, |part| part.iter_mut().for_each(&f));
    }

    pub(super) fn for_each_chunk_mut<T: Send>(
        items: &mut [T],
        min: usize,
        f: impl Fn(&mut [T]) + Sync,
    ) {
        turbonop_par::for_each_chunk_mut(items, min, f);
    }

    /// `f` of each of `items`, whose costs `cost` estimates: dealt to the
    /// cores the dearest first, each to the core with the least so far.
    pub(super) fn for_each_costed<T: Send>(
        items: Vec<T>,
        cost: impl Fn(&T) -> usize,
        f: impl Fn(T) + Sync,
    ) {
        let threads = threads();
        let mut items: Vec<(usize, T)> = items.into_iter().map(|t| (cost(&t), t)).collect();
        if threads < 2 || items.iter().map(|i| i.0).sum::<usize>() < 16 * 1024 {
            items.into_iter().for_each(|(_, t)| f(t));
            return;
        }
        items.sort_unstable_by_key(|i| core::cmp::Reverse(i.0));
        let mut bins: Vec<(usize, Vec<T>)> = (0..threads).map(|_| (0, Vec::new())).collect();
        for (c, t) in items {
            if let Some(bin) = bins.iter_mut().min_by_key(|b| b.0) {
                bin.0 += c;
                bin.1.push(t);
            }
        }
        turbonop_par::map_into(bins, 1, |(_, bin)| bin.into_iter().for_each(&f));
    }

    /// `entries` sorted by key (of equal keys, in no particular order): a
    /// sample sort, the entries dealt into buckets between keys sampled,
    /// each bucket sorted on its own core.
    pub(super) fn sort(entries: &mut [Entry]) {
        let n = entries.len();
        let threads = threads();
        if n < 64 * 1024 || threads < 2 {
            entries.sort_unstable_by_key(|e| e.key);
            return;
        }
        let buckets = threads * 8;
        let mut sample: Vec<u64> = entries
            .iter()
            .step_by((n / (buckets * 16)).max(1))
            .map(|e| e.key)
            .collect();
        sample.sort_unstable();
        let splitters: Vec<u64> = (1..buckets)
            .map(|b| sample[b * sample.len() / buckets])
            .collect();
        let bucket_of = |key: u64| splitters.partition_point(|&s| s <= key);
        // Each piece's entries, dealt into buckets: the entries in bucket
        // order, and where each bucket starts.
        let pieces: Vec<&[Entry]> = entries.chunks(n.div_ceil(threads * 2)).collect();
        let dealt: Vec<(Vec<Entry>, Vec<usize>)> = map(&pieces, |piece| {
            let ids: Vec<usize> = piece.iter().map(|e| bucket_of(e.key)).collect();
            let mut starts = vec![0usize; buckets + 1];
            for &b in &ids {
                starts[b + 1] += 1;
            }
            for b in 0..buckets {
                starts[b + 1] += starts[b];
            }
            let mut next = starts.clone();
            let mut out = vec![Entry::default(); piece.len()];
            for (e, &b) in piece.iter().zip(&ids) {
                out[next[b]] = *e;
                next[b] += 1;
            }
            (out, starts)
        });
        let mut jobs: Vec<(usize, &mut [Entry])> = Vec::with_capacity(buckets);
        let mut rest = entries;
        for b in 0..buckets {
            let size: usize = dealt.iter().map(|(_, s)| s[b + 1] - s[b]).sum();
            let (bucket, tail) = core::mem::take(&mut rest).split_at_mut(size);
            rest = tail;
            jobs.push((b, bucket));
        }
        for_each_mut(&mut jobs, |(b, bucket)| {
            let mut at = 0;
            for (out, starts) in &dealt {
                let part = &out[starts[*b]..starts[*b + 1]];
                bucket[at..at + part.len()].copy_from_slice(part);
                at += part.len();
            }
            bucket.sort_unstable_by_key(|e| e.key);
        });
    }
}

/// The work on the caller's thread (no `parallel` feature).
#[cfg(not(feature = "parallel"))]
mod work {
    use super::Entry;
    use alloc::vec::Vec;

    pub(super) fn threads() -> usize {
        1
    }

    pub(super) fn map<T, R>(items: &[T], f: impl Fn(&T) -> R) -> Vec<R> {
        items.iter().map(f).collect()
    }

    pub(super) fn map_range<R>(len: usize, _min: usize, f: impl Fn(usize) -> R) -> Vec<R> {
        (0..len).map(f).collect()
    }

    pub(super) fn for_each_mut<T>(items: &mut [T], f: impl Fn(&mut T)) {
        items.iter_mut().for_each(f);
    }

    pub(super) fn for_each_chunk_mut<T>(items: &mut [T], _min: usize, f: impl Fn(&mut [T])) {
        f(items);
    }

    pub(super) fn for_each_costed<T>(items: Vec<T>, _cost: impl Fn(&T) -> usize, f: impl Fn(T)) {
        items.into_iter().for_each(f);
    }

    /// `entries` sorted by key (of equal keys, in no particular order).
    pub(super) fn sort(entries: &mut [Entry]) {
        entries.sort_unstable_by_key(|e| e.key);
    }
}
